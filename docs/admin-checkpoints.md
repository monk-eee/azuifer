# Save and restore local test state

Use a checkpoint when an integration test needs to return to a baseline that clients built through the storage APIs. Use [fixture seeding](fixture-seeding.md) instead when the baseline can be declared in configuration.

Start Azuifer with `azuifer serve --location ./data --admin-checkpoints`, or use `--in-memory` for a disposable run. Keep the admin listener private. The checkpoint routes are not mounted on the storage listeners.

## Admin access

Azuifer v0.7.0 and later require `Authorization: Bearer <token>` on admin calls, including `/status`, `/metrics` and checkpoint routes ([ADR-0089](adr.d/0089-authenticate-the-admin-listener.md)). `/healthz` and `/readyz` remain open. The token is not an Azure Storage credential. Azuifer v0.6.2 and older do not require it.

- Set `--admin-token-file` or one of `AZUIFER_ADMIN_TOKEN` and `AZUIFER_ADMIN_TOKEN_FILE`. A file flag wins over the environment. Without either source, the private token is generated into `admin-token` under `--location`, or into a private temporary directory for `--in-memory`. The server logs the path, not its contents.
- Use `azuifer status --location ./data` to read status using the generated token, or pass the same configured token source the server uses. An explicit non-loopback `--admin-url` needs an explicit credential source. Use `azuifer status --ready` for unauthenticated probes.
- With a non-loopback `--bind`, the admin listener defaults to loopback. `--admin-bind same`, `AZUIFER_ADMIN_BIND=same` or TOML `admin_bind = "same"` opts in to the data listener's bind, in that precedence order. The image sets `AZUIFER_ADMIN_BIND=same` to preserve explicit container binds; override it with `loopback` for a private admin port. Azurite mode always keeps admin on loopback. Keep the admin port off untrusted networks.
- When registering with Azuniverse, set `AZUNIVERSE_ADMIN_URL` to its loopback admin URL and supply its token via `AZUNIVERSE_ADMIN_TOKEN` or `AZUNIVERSE_ADMIN_TOKEN_FILE`. `azuniverse up` sets these for its child processes. Do not use the same token for the host and the product.

For a `--read-only` container running with `--in-memory` or Azurite's `--inMemoryPersistence`, mount a pre-created secret file read-only (for example at `/data/admin-token`) and set `AZUIFER_ADMIN_TOKEN_FILE` to that path. Use a fresh random token and make the mount readable by the image's UID `65532` while keeping the source private on the host. This needs no writable mount and does not change how storage persists. If you prefer automatic generation instead, mount a private writable temporary filesystem and point `TMPDIR` at it; a read-only `/tmp` cannot hold a generated token.

After setting up the baseline, run these against the admin address printed at startup:

```sh
admin=http://127.0.0.1:10005
admin_curl() {
  printf 'header = "Authorization: Bearer %s"\n' "$(cat ./data/admin-token)" |
    curl -fsS --config - "$@"
}
admin_curl -X POST "$admin/_admin/checkpoints/before-import"
admin_curl "$admin/_admin/checkpoints"
# Run the workload, then rewind. Restore can be repeated.
admin_curl -X POST "$admin/_admin/checkpoints/before-import/restore"
# Replace the baseline explicitly, or delete it to reclaim its storage.
admin_curl -X POST "$admin/_admin/checkpoints/before-import?overwrite=true"
admin_curl -X DELETE "$admin/_admin/checkpoints/before-import"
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
