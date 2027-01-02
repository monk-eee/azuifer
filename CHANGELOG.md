# Changelog

User-facing highlights and upgrade notes for Azuifer. The tagged source and each release's full PR changelog retain the detailed development history.
Releases use [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Plain `0.x.y` releases are stable from v0.2.0 onward; v0.1.0 was published as a prerelease. Versions with a hyphen suffix are prereleases.

[Unreleased]: https://github.com/monk-eee/azuifer/compare/v0.7.0...HEAD
[v0.7.0]: https://github.com/monk-eee/azuifer/releases/tag/v0.7.0
[v0.6.2]: https://github.com/monk-eee/azuifer/releases/tag/v0.6.2
[v0.6.1]: https://github.com/monk-eee/azuifer/releases/tag/v0.6.1
[v0.6.0]: https://github.com/monk-eee/azuifer/releases/tag/v0.6.0
[v0.5.3]: https://github.com/monk-eee/azuifer/releases/tag/v0.5.3
[v0.5.2]: https://github.com/monk-eee/azuifer/releases/tag/v0.5.2
[v0.5.0]: https://github.com/monk-eee/azuifer/releases/tag/v0.5.0
[v0.4.0]: https://github.com/monk-eee/azuifer/releases/tag/v0.4.0
[v0.3.1]: https://github.com/monk-eee/azuifer/releases/tag/v0.3.1
[v0.3.0]: https://github.com/monk-eee/azuifer/releases/tag/v0.3.0
[v0.2.0]: https://github.com/monk-eee/azuifer/releases/tag/v0.2.0
[v0.1.0]: https://github.com/monk-eee/azuifer/releases/tag/v0.1.0

## [Unreleased]

<!-- Before tagging, create ## [vX.Y.Z] with 3–5 plain-language lines covering
what's new, what's fixed and upgrade notes. Keep this Unreleased template. -->

- **Blob events.** `--event-webhook <url>` posts Azure's `Microsoft.Storage.BlobCreated` and `BlobDeleted` events for Put Blob, Put Block List, Copy Blob, Data Lake flush with close, and Delete Blob to a loopback or HTTPS webhook, in the Event Grid or CloudEvents 1.0 schema. The `[events]` TOML table adds subject and event-type filters, retries and a dead-letter directory. It's off by default and never slows or fails a storage request. See [Blob events](docs/compatibility/blob.md#blob-events) and [ADR-0090](docs/adr.d/0090-publish-blob-events-to-local-webhooks.md).
- **The README's commands are checked.** CI replays its marked `azuifer --version`, `azuifer --help` and in-memory `serve` examples against the build on Linux, Windows and macOS with Azuniverse's shared replay script and a new [replay.toml](replay.toml); see [CONTRIBUTING](CONTRIBUTING.md#replaying-documented-commands).
- **The examples use v0.7.0.** The README, guides and both Compose files now pin `v0.7.0`. Container recipes that are read-only and in memory, and `docker exec ... azuifer status` on an in-memory container, now set `AZUIFER_ADMIN_TOKEN`, and the checkpoint and inspector examples send the admin token.
- **Finishing an interrupted checkpoint restore keeps the data private.** At startup, before it replays the restore, Azuifer now closes each restored store's folder, content and SQLite files to other users of the computer, as a normal start already does. Before, on a shared computer, files left open by an earlier version stayed readable by other accounts while the restore was finished, and until the stores opened later in startup, or the next successful start if startup failed first.

## [v0.7.0]

- **Admin requests now need a token.** This includes status, metrics and test-clock calls. Health and readiness probes still work without one.
- **The admin port stays on loopback by default** when the storage ports bind to a non-loopback address. Opt in with `--admin-bind same` if admin clients need to reach it.
- **Azure Storage clients and stored data are unchanged.** Keep your existing storage credentials and data directory; no data migration is needed.
- **Updated the shared platform and XML parser.** Azuifer uses Azuniverse 0.4.0 and quick-xml 0.43; registration with an Azuniverse host now uses admin credentials.
- **More reliable checks.** The Blob size-limit test waits for the server's reply, upload and shutdown failures report more detail, and nightly fuzzing uses a tested compiler version.

**Upgrading from v0.6.2**

1. Update admin scripts and metrics scrapers to send `Authorization: Bearer <token>`. For a persistent server, Azuifer generates a private `admin-token` in the data directory, and `azuifer status` and `azuifer doctor` can find it using the same `--location` or configuration as `serve`. To supply your own token, use `--admin-token-file`, `AZUIFER_ADMIN_TOKEN_FILE`, or `AZUIFER_ADMIN_TOKEN`.
2. If admin clients used a non-loopback address, switch local clients to loopback or explicitly choose `--admin-bind same` and keep the port on a trusted network. The container image sets `AZUIFER_ADMIN_BIND=same` for explicit non-loopback binds; Azurite mode still keeps admin on loopback. For a read-only container using in-memory storage, mount a private token file read-only and set `AZUIFER_ADMIN_TOKEN_FILE`, or give automatic token generation a private writable temporary directory.
3. If you register with Azuniverse, use a 0.4.0 host. `azuniverse up` passes the host credential to its child. For a separate launch, set `AZUNIVERSE_ADMIN_URL` to the host's loopback URL and provide its token with `AZUNIVERSE_ADMIN_TOKEN_FILE` or `AZUNIVERSE_ADMIN_TOKEN`. Keep the host and Azuifer tokens separate.

## [v0.6.2]

Released on 24 December 2026.

**Upgrading from v0.6.1:** replace the program or the image and restart it. The data folder keeps its format, so you can go back to v0.6.1. **Coming from v0.5.3 or older?** First read "What may break" and "Before you upgrade" in the [v0.6.0 notes](https://github.com/monk-eee/azuifer/releases/tag/v0.6.0).

**Security: stored data and keys are now private to you.** This matters if other people have an account on the same computer. On Linux and macOS they could read your databases, blobs and files. On Windows they could read and change everything in a data folder outside your user folder, for example on `D:`.

- **The next start protects what is already there.** On Windows that takes about 0.3 milliseconds per stored blob, once. If a folder, a database or the key can't be protected, a warning names it at every start. Azuifer doesn't check stored blobs one by one.
- **Starting takes longer on Windows with a data folder:** about 0.6 seconds, or 0.8 in a folder that others can change. On Linux it takes as long as before.
- **If you see "other users of this computer can add and rename files in ...",** stop Azuifer and run the command in that warning, or on Windows use a copy as described below. On Windows, `--log-format text` shows the command without doubled backslashes. Azuifer doesn't change the permissions of a folder that you made. One that it creates on Windows is private.
- **If another user or container reads the data folder directly on Linux or macOS,** run it as the same user from now on. The certificate from `--tls-generate` stays readable. Exceptions are `--in-memory`, and on Windows a data folder that Azuifer creates.
- **`azuifer seed export --include-keys`** writes `azuifer.toml` so that only you can read it. While an export ran on Linux, others could read your account keys from a temporary file.
- **If others may have had access:** delete the folder `tls` in your data folder, start again, and trust the new certificate instead of the old one. Change account keys that you also use elsewhere.

If you can't update yet, stop Azuifer and protect the data folder yourself:

- **On Windows**, copy it into your user profile, use the copy and delete the old one. Don't move it, because a moved folder keeps its old permissions. If you don't trust the other users, start with a new, empty data folder there instead, because a copy keeps anything they changed.
- **On Linux and macOS**, run `chmod 700` on it. Other users then can't read the certificate from `--tls-generate` in it either.

**Also new**

- **Move the test clock to any time, or stop it.** With `--test-clock`, the admin API now has `GET /clock` and `POST /clock/set?at=...`, `/clock/advance?by=PT1H`, `/clock/freeze` and `/clock/resume`, the same as the other Azuniverse products. `azuniverse serve --test-clock` can now move Azuifer's time together with theirs. `/_azuifer/clock` works as before, and a checkpoint remembers if the clock was stopped. The Azure SDKs keep working with an account key or `UseDevelopmentStorage=true`, however far you move the clock.
- **What is a bit slower:** small downloads beside large uploads typically take up to half a millisecond longer, for example 1.1 ms instead of 0.6 on Linux. On Windows, a small upload beside one large one typically takes 5 ms instead of 2, and with 32 clients that only upload small files about 11% fewer finish. We're working on this for the next version.

## [v0.6.1]

Released on 24 December 2026.

**Upgrading from v0.6.0:** replace the program or the image and restart it. The data folder keeps its format, so you can go back to v0.6.0.

**Coming from v0.5.3 or older?** First read "What may break" and "Before you upgrade" in the [v0.6.0 notes](https://github.com/monk-eee/azuifer/releases/tag/v0.6.0). That upgrade changes the Blob and Data Lake database, and you can't go back to v0.5.3 without a copy of your data folder.

- **A bug in one request no longer blocks a whole service.** If Azuifer hit an internal error (a panic) during a database call, every later request to that service was refused until a restart. The failed request is now undone and later ones work. If Azuifer can't put its data right, it stops and says why. We know of no request that causes this today.
- **Azure Files keeps new content if a clean-up fails.** If Azuifer hit such an error just after saving a file, while it removed the old content, it deleted the new content too.
- **A crash is reported even if nobody reads the log,** and no longer hangs Azuifer when standard error is a full pipe.
- **Old data that can't be removed no longer stops everything.** If a blob had passed its expiry time, or the retention of a deleted container had ended, and removing it failed, for example on a full disk, every Blob and Data Lake request got `500`, even a delete that would have freed space. Other requests now go on, the expired data stays out of reach, and Azuifer tries again later.
- **Blobs under a legal hold no longer keep others from being cleaned up.** Azuifer keeps a protected blob past its expiry time. With 100 of these, other expired blobs could stay on disk or in memory for good, and even one made every read wait for running writes.
- **Small writes no longer wait behind large uploads.** While large files were being uploaded, a small upload, a queue message or a table row could take half a second or more. Small writes now go first, and one slow job no longer holds up all others. Beside four large uploads, several small clients together write two to four times as much. On Windows a typical small write is about three times faster there. On Linux the longest waits drop from about half a second or more to about 50 ms.
- **What that costs:** on Linux with a slower disk, a typical small upload beside one or two large ones can take about 20 ms instead of 6 to 9, and a queue message about 10 ms instead of 3 to 4, although the slowest ones are far faster and more of them finish. Beside four large uploads and several other small uploads it can take up to 1.7 times as long there. Large uploads can be up to 10% slower while many small files are written through Azure Files. Clients that only send small files can be up to 7% slower. With 256 busy clients Azuifer uses up to 6 MiB more memory and several times as many threads, and on Windows the slowest writes take about 0.7 seconds instead of 0.5. macOS keeps the way it writes large uploads.
- **The warning about CORS rules for every website now covers patterns.** With the public key, `http://*` and `https://*` open your data to any website you visit, just like `*`, but only `*` was logged.
- **Dependencies are updated** to their newest compatible versions.

## [v0.6.0]

### What may break

- **Requests from other websites, and to names Azuifer doesn't know, get `403`.** Until now any website you visited could send commands to the admin API on `10005`, for example to delete all data where `--admin-reset` is on. These names always work: `localhost`, `127.0.0.1` and `[::1]`; in a container also IP addresses, service names such as `http://azuifer:10005`, and `host.docker.internal`; and for storage `*.localhost` and `*.core.windows.net`. Compose files, health checks and scrapers need no change. You need `--allow-host`, or `--allow-admin-host` for the admin API, if your clients use a custom domain, an Azure government or China domain, `*.storage.azure.net`, a Docker `container.network` name, or `azuifer.my-namespace` in Kubernetes. See the [names table](docs/integrations.md#the-container-contract).
- **Blocks can't replace a file made through the Data Lake API.** On accounts with a hierarchical namespace, Put Block and Put Block List answer `409 BlobOperationNotSupported`, as Azure does. Upload with the Data Lake SDK, or with a single Put Blob. Files already in your folder keep accepting blocks until the Data Lake API creates them again. See the [Data Lake notes](docs/compatibility/dfs.md#replacing-data-lake-files-through-the-blob-api).
- **Tests that provoke `413` through the old, smaller limits** need `--max-blob-bytes` or `--max-assembled-blob-bytes`. Put Block now stops at Azure's 4,000 MiB; it used to accept 5,000.
- **`--in-memory` in a container with less than 256 MiB holds less than before,** because the limit is now a quarter of the memory: 32 MiB in a 128 MiB container instead of 64. If that is too little, give the container more memory or store data on disk with `--location`. A higher `--memory-limit` in such a small container risks that the system kills it.

### Before you upgrade

1. **Copy your data folder if you might want to go back.** v0.6.0 upgrades the Blob and Data Lake database the first time it opens a folder, and that can't be undone.
2. **Restore any checkpoint you still need, with the version you have now.** v0.6.0 can't restore checkpoints saved by an earlier version. They stay in the list with `"restorable": false`.
3. **Set your own key if you use a CORS rule for `*`.** `UseDevelopmentStorage=true` uses a public key, and together with such a rule any website you visit can read, overwrite and delete your data. Set `AZUIFER_ACCOUNT_KEY`, or name your origins in the rule. This was so in earlier versions too. Azuifer now logs a warning.

If you start v0.5.3 or older on an upgraded folder, it stops with "written by a newer Azuifer (schema 16; this build reads up to 13)". That isn't damage: nothing in the folder is changed or lost. Start v0.6.0 on it again, or use v0.5.3 with your copy. Folders from v0.1.0 onwards can be upgraded, and `--in-memory` isn't affected.

**One reason not to wait:** v0.5.3 could lose a Data Lake append that wasn't flushed yet, if the client sent it again and the database reported an error right after saving it. Data that had been flushed was safe in our tests.

### New

- **Large uploads work with the default settings.** A single Put Blob used to stop at 256 MiB, a committed blob or Data Lake file at 512 MiB, and a Data Lake append at 100 MiB. The limits are now Azure's: 5,000 MiB, about 190.7 TiB and 4,000 MiB.
- **Slow uploads finish.** An upload was cut off after 60 seconds even while it was still sending. `--upload-timeout-seconds` now counts only the time in which nothing arrives, and it can be longer than 600.
- **Busy servers no longer answer `503 ServerBusy`.** Only 16 Blob, Data Lake or Files requests ran at once, so a few slow uploads could block everything else. That cap is gone.
- **`--in-memory` holds a quarter of the memory of your machine or container** instead of 64 MiB. All services and uploads in progress share that limit, so replacing a blob needs room for both versions until it finishes. When it is full, clients get `507 InsufficientStorage` and the message says which setting to change. You can raise `--memory-limit`, but from a third of the memory on, a busy small container can be killed.
- **Abandoned uploads are cleaned up.** Blocks that were never committed used to stay forever. They are now removed a week after the last Put Block on that blob, as in Azure. Blocks already in your folder get a week from the first start of this version. If removing them fails, for example on a full disk, other requests go on and Azuifer tries again later. See [ADR-0086](docs/adr.d/0086-expire-uncommitted-blocks.md).
- **Fixtures can be larger than 4 MiB.** They now count against `--memory-limit`, because Azuifer keeps them in memory for resets. With `--in-memory` they take twice their size. An error names the fixture that doesn't fit and what to do.

### Faster

- **Small downloads on Linux** took over 40 ms when the file was on disk. They now take about a millisecond.
- **Several uploads at once on Windows** are more than twice as fast. With eight clients, Azuifer stored about 500 blobs of 64 KiB a second; now it is about 1,270.
- **Data Lake files** are created, flushed and renamed 15 to 60% faster.
- **Large transfers** are faster too: a flush no longer copies the file, uploads reach the disk while they arrive, and downloads read ahead. Each upload in progress uses up to 2 MiB of memory for this, whatever its size. See the [measurements](docs/benchmarks.md#large-transfers).

### Fixed

- Replacing an append that wasn't flushed yet could lose both versions, as described above. Other writes could answer `500` although they had been saved.
- A Data Lake flush with `retainUncommittedData=true` could delete the data it was told to keep. A later flush of that data then failed with `400`.
- A script that started Azuifer with a pipe for its log and never read it soon got no more answers; on Windows after about five requests. Log lines that nobody takes are now dropped, and the log says how many. A start that fails now also writes its last log lines and its error. If you kill Azuifer, the last 20 ms of its log can be missing; errors and crash messages are written at once.
- Clients on Windows often saw a dropped connection when Azuifer refused an upload over 1 MiB. They now see the error.
- A full disk answers `507 InsufficientStorage`.
- Stopping Azuifer waits at most 5 seconds for open requests, so one slow upload can't hold it up. Uploads still running then are cut off, and their clients get a connection error.
- Some Data Lake renames failed with `500` when unfinished uploads used the same block ID under both names.
- `commit_block_list([])` in the Python SDK works and creates an empty blob.
- A Query Blob over malformed JSON returns the rows before the bad record, then the error.
- Requests that Azuifer refused could leave unused content behind, on disk until the next start.

## [v0.5.3]

- **Opt-in `AZUNIVERSE_ADMIN_URL` host discovery registration (`#284`):** `azuifer serve` automatically registers all active storage endpoints (`blob`, `queue`, `table`, `dfs`, `files`) and its admin port with a supervising loopback `azuniverse` host on startup and deregisters cleanly on shutdown, lighting up the Azuniverse Workbench UI Storage Explorer out of the box without affecting standalone startup.
- **Homebrew `brew audit`-clean formula generation (`#282`):** Omitted the redundant explicit `version` line from generated `azuifer.rb` formulas and updated `packaging/homebrew_tap.py` to derive versions from release URLs.
- **Documentation (`#283`):** Refreshed `README.md` with standalone Homebrew/crates.io/GHCR usage, Azuniverse interoperability (Azguard JWKS + Azcipher CSE + family table), and copy-pasteable GitHub Actions + Azure DevOps Pipelines CI recipes.

## [v0.5.1] - 2026-12-18

- **Azuniverse =0.3.0 & Microsoft Oxidizer lockstep (#279):** Upgraded all 10 pinned zuniverse-* platform crates to =0.3.0 alongside rty 0.8, nyspawn 0.13, ytesbuf 0.16, etch 0.23, etch_hyper 0.14, http_extensions 0.17, observed 0.32, seismograph 0.7, 	emplated_uri 0.8, and 	ick 0.11.
- **Blob SQL LIKE & comparison hardening (#278):** Made LIKE evaluation structurally terminating and expanded regression tests killing SQL compare/LIKE mutants.

## [v0.5.2]

What's new: All 10 pinned Azuniverse platform crates move to =0.3.0 alongside the Microsoft Oxidizer lockstep (rty 0.8, nyspawn 0.13, ytesbuf 0.16, etch 0.23, etch_hyper 0.14, http_extensions 0.17, observed 0.32, seismograph 0.7, 	emplated_uri 0.8, and 	ick 0.11).
What's fixed: Blob SQL LIKE evaluation is structurally terminating and covered by regression tests killing SQL compare/LIKE mutants.
Upgrade notes: drop-in for data directories written by v0.1.0 through v0.5.0 with no CLI, admin API, or wire behavior changes.
Compatibility: no live-Azure recordings or wire-ledger entries changed since v0.5.0.

## [v0.5.0]

What's new: Azuifer now serves requests thread-per-core on every CPU core, with opt-in runtime telemetry through `--seismograph-monitor`; a root `action.yml` lets workflows install it with `uses: monk-eee/azuifer@v0.5.0`. Shared clock, fault, seed, HTTP, TLS, store, runtime, identity and request-log redaction plumbing now comes from the published `Azuniverse` 0.2.1 crates, with no change to the CLI, admin API or wire behavior.
What's fixed: `serde_json` 1.0.157 closes RUSTSEC-2026-0649 and RUSTSEC-2026-0650, `rustls` moves to 0.23.48, and Blob/Data Lake block-list commits retire replaced blocks atomically, with their unlinks moved off the writer.
Upgrade notes: drop-in for data directories written by v0.1.0 through v0.4.0. Linux release archives still need glibc 2.36 or newer, and the container image still runs on Azure Linux 3.0 distroless.
Compatibility: no live-Azure recordings or wire-ledger entries changed since v0.4.0; this is not a claim of full Azure parity, and every recorded difference stays in the wire ledger.

### Details

- Azuifer runs thread-per-core on `arty` across all cores: HTTP connections, spawned and balanced work run on `azuifer-async-*` workers, blocking SQLite and filesystem work runs on `azuifer-blocking-*` threads, and Tokio only drives the socket and timer reactor. The Seismograph runtime monitor is off by default; enable it with `--seismograph-monitor` or `AZUIFER_SEISMOGRAPH_MONITOR=true` ([ADR-0082](docs/adr.d/0082-thread-per-core-arty-execution.md)).
- Nine published `Azuniverse` crates sit behind Azuifer's existing core seams, pinned exactly (`=0.2.1`) from crates.io: `azuniverse-clock`, `azuniverse-faults`, `azuniverse-seed`, `azuniverse-http`, `azuniverse-tls`, `azuniverse-store`, `azuniverse-runtime`, `azuniverse-identity` and `azuniverse-trace`. The request inspector's redactor and log now come from `azuniverse-trace`; a 2M-input differential run found no credential Azuifer masked that it keeps, and it masks chained and quoted values more strictly. `azuniverse-testkit` (`=0.2.1`) is a dev-only dependency: it decodes all 187 reviewed cassettes unchanged and backstops fixtures before they are written ([ADR-0083](docs/adr.d/0083-adopt-azuniverse-foundation-crates.md)).
- The root [action.yml](action.yml) is GitHub Actions Marketplace-ready and shares `.github/actions/setup/setup_azuifer.py` with the in-repo setup action, so both keep identical inputs and outputs.
- Blob and Data Lake block-list retirement is atomic, replaced-block unlinks move off the writer, and download overhead drops; the 64 KiB staging and commit-tail measurements are recorded in [ADR-0080](docs/adr.d/0080-concurrent-blob-dfs-storage-engine.md).
- crates.io packaging and the OIDC Trusted Publishing workflow (`publish-crates.yml`) and the `monk-eee/homebrew-tap` sync workflow (`sync-homebrew-tap.yml`) are in place but stay off until a maintainer completes the one-time bootstrap; Azuifer is not on crates.io or the tap yet ([ADR-0081](docs/adr.d/0081-crates-io-trusted-publishing-and-homebrew-tap.md)).
- Reliability work: Query Blob tests decode Avro records instead of scanning raw bytes for sync markers, the nightly mutation run's 33 missed SAS, auth and POSIX mutants are now killed, each Linux mutant test binary runs under a 4 GiB `RLIMIT_AS` cap, the Table filter lexer walks a `Peekable<Chars>` so no mutant can loop allocating without bound, Java SDK CI caches Maven and retries Central `429` responses, and Gate 4 consolidations removed duplicated test helpers and shaved oversized modules.
- A yanked `pin-project-lite` was replaced, and `fs4` and `sha2` were bumped alongside `rustls`.

## [v0.4.0]

What's new: `azuifer azurite --with-dfs --with-files` adds Data Lake (`10003`) and Files (`10004`) next to Blob, Queue and Table, and the Compose recipes in `packaging/` pull the published image instead of building a checkout (set `AZUIFER_IMAGE` to override). Blob and Data Lake handle concurrent writers better, and a weekly job now checks the newest GA Azure SDKs, CLI and AzCopy against the API versions Azuifer accepts.
What's fixed: recorded live-Azure edge cases now match, including repeated Blob query parameters, recursive Data Lake deletes of leased files, breaking-lease Files shares and Table filters on a missing property; the recorded authorization coverage grew to 1,585 matching exchanges in 187 cassettes, with 138 logged wire discrepancies.
Upgrade notes: drop-in for data directories written by v0.1.0, v0.2.0, v0.3.0 and v0.3.1. Linux release archives change from static `linux-musl` to `linux-gnu` (glibc 2.36 or newer), and the multi-architecture container image now runs on Azure Linux 3.0 distroless (glibc); Alpine/musl is no longer a supported native target. The setup action still falls back to the musl archive for v0.3.1 and earlier.
Compatibility: this is not a claim of full Azure parity; every recorded difference is in the wire ledger.

### Details

- Blob and Data Lake uploads are prepared off the store lock, a block list commit re-uses the staged bytes without copying them, and read requests share a pool of SQLite WAL connections ([ADR-0080](docs/adr.d/0080-concurrent-blob-dfs-storage-engine.md)).
- The runtime and edge now use the Microsoft Oxidizer crates ([ADR-0078](docs/adr.d/0078-full-oxidizer-platform-migration.md)): `arty`, `rallocator`, `seismograph`, `observed`, the ring-only `fetch` client, `ohno` errors, `fundle`, and `routerama` path splitting for every service, with raw paths, headers and signatures unchanged.
- A weekly workflow probes the newest GA Python, .NET, JavaScript, Java and Go SDKs, the Azure CLI and AzCopy and opens an issue when one sends an API version above the accepted ceiling ([ADR-0079](docs/adr.d/0079-api-version-drift-watch-and-ceiling-bumps.md)). The nightly mutation run now uses 0-based shards.
- Three live-Azure cassettes (21 exchanges, rows D-05, D-15 and T-07) record DFS access control and recursive ACL changes with a second, role-less identity, and Table Bearer reader versus contributor roles.
- Ten live-Azure FileREST cassettes (rows F-46 to F-55) cover the advertised Shared Key, Shared Key Lite, Account SAS, share-scoped service SAS, user delegation SAS and Bearer credentials, plus NFS link calls.
- FileREST List Handles and Force Close Handles accept a directory path without `restype=directory` instead of returning `409 ResourceTypeMismatch`. Get Share ACL and Set Share ACL refuse Account SAS with `403 AuthorizationFailure`.
- Blob container service SAS and Account SAS authorization refusals, service-property fields, and Snapshot Blob encryption headers now match the B-61 to B-65 recordings; rows B-66 to B-70 (108 exchanges across five cassettes) confirm page, append, copy, lease, tier, query and user delegation SAS answers, align anonymous Get Block List of uncommitted/all blocks on `401 NoAuthenticationInformation`, and include the correlated CORS preflight `MessageDetails` element.
- DFS refuses Shared Key Lite on the DFS host, returns anonymous `401 NoAuthenticationInformation`, restricts filesystem-management and ACL mutation SAS credentials, and retains applicable issuer data roles for unbound user-delegation SAS without bypassing signed permissions or user-bound ACL checks. Shared error timestamps retain seven fractional digits; DFS HEAD errors omit Content-Length.
- DFS paths created with a Bearer token are owned by the caller (and take it as group when the parent's group is `$superuser`), extended ACLs mark `x-ms-permissions` with `+`, and malformed ACLs return `400 InvaldAccessControlList`, matching Azure's spelling. Recursive ACL changes skip descendants the caller cannot search, refuse an unsearchable requested directory with `403`, and return no continuation after failure without `forceFlag`.
- Four live-Azure cassettes (27 exchanges, rows B-71, D-26, F-56 and T-23) record edge cases an audit raised. Azuifer now matches them: a recursive DFS delete removes a leased file below the directory; a share whose lease is breaking refuses metadata, property and delete requests without the lease ID with `LeaseIdMissing`; a Table filter comparison on a missing property is false, `ne` included; Blob accepts a repeated query name and signs it as `name:v1,v2`; and a container list with `include=deleted` always shows `ImmutableStorageWithVersioningEnabled`. Azure also ignores an unknown query name, which strict mode still refuses on purpose.
- Table correctly refuses a Bearer reader's write with `403 AuthorizationPermissionMismatch` instead of `AuthorizationFailure`.

## [v0.3.1]

What's new: the GA Azure SDK, Azure CLI and AzCopy API versions current at this release work without `--skip-api-version-check`.
What's fixed: browser and React Native JavaScript SDK requests accept `x-ms-useragent` in default strict mode, and macOS `seed export` reliably reports reader startup failures.
Upgrade notes: the single-binary CLI and storage contract stay unchanged from v0.3.0; Linux downloads are still static musl builds, not the upcoming glibc archives.
Compatibility: recorded Queue, Table and Blob fixes improve SAS authorization, pending copies and listings; this is not a claim of full Azure parity.

### Details

- Other unknown `x-ms-*` headers are still refused in strict mode. API-version acceptance is distinct from recorded behavior and response version stamps ([ADR-0045](https://github.com/monk-eee/azuifer/blob/v0.3.1/docs/adr.d/0045-data-driven-api-version-policy.md)).
- Table service SAS can authorize `$batch` transactions when `tn` and permissions cover the change set. Queue ACL operations correctly refuse Account SAS with `AuthorizationPermissionMismatch`; List Queues only repeats `MaxResults` when requested.
- Writes, metadata updates, snapshots, leases and deletes on a pending Blob copy match the recorded Azure behavior; aborting a nil copy ID returns `InvalidInput`. Container version-level immutability is reported even when false, and Create Container ignores the unimplemented control-plane setting.
- Shared foundations and Queue were extracted into workspace crates without changing the user-facing executable. The release recorded 1,066 matching exchanges out of 1,610 planned; see the [tagged changelog](https://github.com/monk-eee/azuifer/blob/v0.3.1/CHANGELOG.md) for the historical evidence inventory.

## [v0.3.0]

What's new: seed Blob and Files payloads, Queue messages and typed Table entities from declarative fixtures; save named checkpoints with `--admin-checkpoints`; export stopped data with `azuifer seed export`.
What's fixed: Data Lake SDK restores accept a deletion ID alone, Java can restore CPK-protected paths without an unsolicited digest header, and recorded Blob, DFS and FileREST responses more closely match Azure.
Upgrade notes: existing configurations still work; fixtures and checkpoints are opt-in, and seed export is a portable starting dataset rather than a full-fidelity backup.
Compatibility: the official Python, .NET, JavaScript, Java and Go SDK workflows exercise fixtures and checkpoints; the release does not promise every operation/auth combination.

### Details

- `azuifer seed export --location <data> --out <bundle>` exports containers, block blobs, visible Queue messages, typed Table entities and SMB share files. It refuses an in-use directory and replaces account keys with the public development key unless `--include-keys` is given. Snapshots, versions, soft-deleted data, page/append blobs, ETags and timestamps are not exported; fixture-limit omissions are reported ([ADR-0073](https://github.com/monk-eee/azuifer/blob/v0.3.0/docs/adr.d/0073-exportable-seed-bundles.md)).
- [Named checkpoints](https://github.com/monk-eee/azuifer/blob/v0.3.0/docs/admin-checkpoints.md) save all running stores, test-clock offsets and fault rules together. Disk checkpoints survive a restart; memory checkpoints do not. Declarative fixtures preserve runtime changes on restart.
- Queue `popreceipt` values are redacted in the request inspector and telemetry. Concurrent remote JWKS refreshes are coalesced with bounded retries while cached signing keys remain available.
- Recorded fixes cover Blob anonymous denial, CPK mismatch and version-root retention; HNS deleted paths list and restore through Blob; FileREST share-snapshot copy sources, binary descriptors with SACL/callback ACEs, SAS diagnostics, NFS properties, links and protocol gates. The release recorded 950 matching exchanges out of 1,610 planned; the [tagged changelog](https://github.com/monk-eee/azuifer/blob/v0.3.0/CHANGELOG.md) retains the detailed fixes and evidence.

## [v0.2.0]

What's new: startup resource seeding and `azuifer init`, opt-in live reset and request inspection, Blob/DFS encryption scopes and customer-provided keys, DFS soft delete, and Queue/Table/FileREST delegation SAS.
What's fixed: host-style Data Lake SDK soft-delete calls reach DFS, repeated delegation-key requests reuse the same key, and malformed admin immutability-policy requests return JSON errors.
Upgrade notes: ports and the `2023-11-03` baseline stay unchanged, but persistent Blob/DFS stores migrate forward; stop the server and back up the data directory before upgrading from v0.1.0.
Compatibility: the new encryption, soft-delete, pending-copy and delegation features shipped with SDK/local tests, not new live-Azure recordings; the 678 matched exchanges were unchanged from v0.1.0.

### Upgrade and scope details

- Blob/DFS schema migrations V9, V10 and V11 add encryption state, retained DFS paths, pending-copy state and the version-level immutability flag. Queue, Table and Files remain at schema 1. Migrations are forward-only: v0.1.0 refuses the newer Blob/DFS store. Restore the backup or use another `--location` to downgrade ([ADR-0034](https://github.com/monk-eee/azuifer/blob/v0.2.0/docs/adr.d/0034-refuse-newer-schemas-and-linked-storage.md)).
- `--admin-reset`, `--request-log-size N` and `--async-copy-delay-seconds N` are off by default. Reset can reseed resources; inspection keeps redacted request metadata, not request bodies. Startup seeding only ensures resource existence and does not overwrite existing data.
- Encryption scopes model data-plane policy, not ARM scope provisioning; only the SHA-256 digest of a supplied key is stored. The version-level immutability flag reports seeded state without adding enforcement. Pending copies fail on process restart; some pending-destination refusals were corrected in v0.3.1.
- Delegation SAS covers Queue, Table and FileREST, with service isolation. No official SDK exposes a Table delegation API; Go `azfile` v1.7.2's File delegation SAS layout is not supported. DFS soft-delete listing/restore forms were refined by recordings in v0.3.0; filesystem recreation delay is not modeled.
- Plain versions become stable releases; image publication remains version-tag-only, never `latest`. The [tagged changelog](https://github.com/monk-eee/azuifer/blob/v0.2.0/CHANGELOG.md) retains the full feature, migration and verification record.

## [v0.1.0]

What's new: the initial single Rust executable serves Blob, Data Lake Gen2/DFS, Files FileREST, Queue and Table, with persistent or in-memory storage, TLS, SAS/Shared Key/Bearer auth and an Azurite-style CLI.
What's fixed: pre-release hardening corrects SQL apostrophe formatting, bare `--debug` parsing and startup with blank optional environment variables.
Upgrade notes: this is the first published version, marked prerelease; native Linux archives are static musl executables, with macOS and Windows downloads on x64 and ARM64 too.
Compatibility: five services does not mean full Azure parity: ARM management, SMB/NFS network mounts and multi-node replication are out of scope, and recognized unsupported operations fail explicitly.

### Initial scope

- Blob supports block/page/append data, snapshots, versions, soft delete, leases, tags, batch operations and a Query Blob Contents SQL subset. DFS shares Blob content/metadata/ETags and adds hierarchical paths, atomic rename, ACLs and expiry. FileREST covers SMB/NFS HTTP semantics, not mounted filesystems.
- Queue covers messages, visibility, TTL and pop receipts; Table covers typed entities, OData filters, paging, ETags and entity-group batches. Blob Rename Container and Table Atom XML are recognized but not implemented.
- `serve`, `azurite`, the single-service Azurite commands, `status`, `doctor`, `reset` and `conformance export` ship with health/readiness endpoints, optional metrics, test clock and fault injection. Packaging includes six archives, checksums, a Homebrew formula, a Cargo SBOM, build provenance and a non-root Azure Linux container.
- At release, 678 of 684 recorded exchanges matched (out of 1,510 planned); Blob version-tombstone cleanup differed from Azure, and several NFS, intent and trailing-dot combinations were unrecorded. No operation was rated `exact`. The [tagged changelog](https://github.com/monk-eee/azuifer/blob/v0.1.0/CHANGELOG.md) preserves the initial operation and known-deviation inventory.
