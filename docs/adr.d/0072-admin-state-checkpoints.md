# ADR-0072: Named local state checkpoints on the admin listener

- **Status:** Accepted

## Context

[Live reset](0063-opt-in-admin-live-reset.md) starts a test from empty stores or configured fixtures. It cannot rewind to a state built by a client, including leases, staged writes, delivered queue messages, or a particular point in a fault sequence. Copying an open SQLite file misses its WAL, and copying one service at a time while accepting writes does not define a single point in time.

## Decision and scope

- `--admin-checkpoints` (`AZUIFER_ADMIN_CHECKPOINTS`, TOML `admin_checkpoints`, default false) enables the routes only on the admin listener. They have no separate authentication: keep the listener private. Warn on non-loopback binds. `--max-checkpoints` (`AZUIFER_MAX_CHECKPOINTS`, TOML `max_checkpoints`) defaults to 8, range 1 through 32. Report both settings in `/status`.
- `POST /_admin/checkpoints/{name}` captures all running services. Names are 1–64 lowercase ASCII letters, digits, hyphens or underscores, starting with a letter or digit. Duplicate names return 409 unless `?overwrite=true`; new names at capacity return 409, without evicting anything. `GET /_admin/checkpoints` lists names, creation times, services and size information. `POST /_admin/checkpoints/{name}/restore` reuses, rather than consumes, the image. `DELETE /_admin/checkpoints/{name}` releases it. Invalid input is 400; absent names are 404. No endpoint accepts a server filesystem path.
- Only opted-in instances install a shared request gate. Storage operations and ordinary admin operations may run concurrently, but capture and restore have exclusive access. An operation that has started keeps its guard even if the caller disconnects. Streaming downloads keep their immutable content. Checkpoint work, including filesystem cleanup and SQLite online backups, runs on the blocking pool.
- Capture one database for the shared Blob/DFS namespace and one for each other running store. In memory, copy databases into private in-memory SQLite connections. On disk, save consistent SQLite backups and the referenced immutable extents, not a live database file, lock file or WAL sidecar. Retain the staged payloads of pending Blob copies. Capture the shared test-clock **offset** (wall time still advances), for a frozen clock also the time it stands at, and fault rules including their IDs, order and remaining counts. Request history, telemetry, credentials, listener configuration and checkpoints themselves are not storage state.
- In-memory checkpoints live only for that instance and never spill to disk. Persistent checkpoints live below the selected data directory. Publish a completed image before replacing a name. Restore requires the same running services and clock/fault settings. Keep a before-image during restore: if an engine fails, roll back before admitting more requests. On disk, record the before-image durably before the first live database changes and recover an interrupted restore before accepting traffic on restart. Do not serve a mixed state on failed recovery.

## Alternatives and consequences

Stopping the server or swapping open database files would invalidate store locks and in-flight reads. Replaying HTTP requests would lose generated identities, ETags, timers and uncommitted data. SQLite backup plus immutable extents preserves them without a second implementation of each service's operations. Copy time and storage are proportional to saved data; the count limit is not a byte quota. A live reset does not delete checkpoints. These are local test controls, not Azure operations or a substitute for an off-machine backup.

See the [operator guide](../admin-checkpoints.md) for commands, storage limits and recovery.

## Verification criteria

Run the built server with checkpoints off and on, in memory and on disk. Check isolation of the admin routes, validation and capacity, visibility of Blob/DFS data through both listeners, FileREST bytes, Queue and Table state, clock and fault replay, repeated restore, overwrite, deletion, persistence and concurrent requests. Exercise restore failures as well as successful rewinds.
