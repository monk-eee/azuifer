# Save and restore local test state

Use a checkpoint when an integration test needs to return to a baseline that clients built through the storage APIs. Use [fixture seeding](fixture-seeding.md) instead when the baseline can be declared in configuration.

Start Azuifer with `azuifer serve --location ./data --admin-checkpoints`, or use `--in-memory` for a disposable run. Keep the admin listener private: anyone who can reach it can replace all running storage state. The routes have no separate authentication and are not mounted on the storage listeners.

After setting up the baseline, run these against the admin address printed at startup:

```sh
admin=http://127.0.0.1:10005
curl -fsS -X POST "$admin/_admin/checkpoints/before-import"
curl -fsS "$admin/_admin/checkpoints"
# Run the workload, then rewind. Restore can be repeated.
curl -fsS -X POST "$admin/_admin/checkpoints/before-import/restore"
# Replace the baseline explicitly, or delete it to reclaim its storage.
curl -fsS -X POST "$admin/_admin/checkpoints/before-import?overwrite=true"
curl -fsS -X DELETE "$admin/_admin/checkpoints/before-import"
```

Create and overwrite return `201` with the name, UTC creation time, service names, whether this version can restore it (`restorable`), SQLite bytes, and external extent count and bytes. List returns the same entries by name in `{"checkpoints":[...]}`; extent bytes are logical sizes, not a measure of free space. With `--in-memory` the extents are the content the checkpoint shares with the running stores. Restore and delete return `204`. Check `GET /status` for the effective settings:

| CLI flag | Environment variable | TOML key | Default |
| --- | --- | --- | --- |
| `--admin-checkpoints` | `AZUIFER_ADMIN_CHECKPOINTS` | `admin_checkpoints` | `false` (routes return `404`) |
| `--max-checkpoints` | `AZUIFER_MAX_CHECKPOINTS` | `max_checkpoints` | `8` (valid: `1` to `32`) |

Names are 1 to 64 lowercase ASCII letters, digits, hyphens or underscores; the first character must be a letter or digit. A bad name or create option returns `400`. A missing checkpoint returns `404`. A duplicate name or full catalog returns `409`; overwriting at capacity is allowed and never evicts another checkpoint. Delete old names before lowering the limit below the number already saved.

## What rewinds

Capture waits for admitted requests. New requests wait while Azuifer copies or restores state; downloads already streaming keep their original bytes. A checkpoint includes the shared Blob/DFS namespace, Files, Queue and Table databases for the running services, referenced content and pending Blob copies. It includes the test clock: a running clock keeps its `--test-clock` offset, so elapsed wall time still counts towards expiry, and a frozen one returns to the time it stood at. v0.6.1 and older ignore that: if you go back to one of them, a checkpoint of a frozen clock restores as running. It also retains fault rules in order with their remaining hits. Restore with the same services and the same clock and fault-injection settings (`409` otherwise). Account configuration, authentication keys, request history and telemetry do not rewind.

## Persistence and failure

A checkpoint can only be restored by a version with the same database layout. After an upgrade that changes it, older checkpoints stay in the list with `"restorable": false`, and restoring one answers `409`. Delete them, or restore the one you need before you upgrade.

With `--in-memory`, names and data disappear on exit. With `--location`, names survive restart in a private catalog below the data directory. Treat this directory as storage data: don't edit it, share it with untrusted users, or use these checkpoints as an independent backup. Changed data can require another full database copy; immutable external extents use hard links where supported. The count limit is not a byte quota. Leave room for an additional temporary copy of the current state during restore.

A failed restore rolls back before requests resume. If rollback cannot finish, the instance returns `503` rather than expose mixed data. Fix the storage problem and restart with the same location: Azuifer replays an interrupted restore before serving, even with checkpoint routes disabled. Test-only clock and fault settings still start fresh on ordinary process restart; explicitly restore a saved name to reinstate them. A live reset does not delete checkpoints. Stopping the instance and running `azuifer reset --location ./data --yes` removes saved checkpoints as well as live data.
