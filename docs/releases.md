# Release Azuifer

The [release workflow](../.github/workflows/release.yml) packages Linux, macOS, and Windows on x64 and ARM64. From the release after v0.3.1, Linux archives contain a glibc executable built on Debian 12 (glibc 2.36) and need glibc 2.36 or newer. The workflow smoke-tests it on Debian 12, Ubuntu 24.04, and Azure Linux 3.0 base. Releases up to v0.3.1 are static musl executables. These are portable archives, not `.deb` or `.rpm` packages.

When a weekly [SDK/CLI API-version drift watch](../.github/workflows/sdk-version-watch.yml) issue reports a newer GA Azure Storage client version, follow [Raising API-version ceilings](compatibility/raising-api-version-ceilings.md) ([ADR-0079](adr.d/0079-api-version-drift-watch-and-ceiling-bumps.md)) before cutting a patch release.

The same Linux build stage supplies the executable for the [Azure Linux image](../Dockerfile). The runtime is distroless, non-root, and can run with a read-only root filesystem.

## Preview and publish

1. Run **Release** manually from the intended branch to build a `release-preview` bundle without creating a GitHub release or publishing an image. The [checks workflow](../.github/workflows/rust.yml) runs first.
2. Confirm the source commit and version in [Cargo.toml](../Cargo.toml) and the lockfile. Only tag a reviewed, tested commit. Restrict who can create `v*` tags on the public repository.
3. Push a tag matching the package version, such as `v0.3.1`. A version mismatch or a missing archive fails the workflow. The tag publishes the six native archives, `SHA256SUMS`, a generated Homebrew formula (`azuifer.rb`), a Cargo workspace SPDX SBOM, and signed GitHub build provenance. Only a version with a prerelease suffix, such as `0.3.1-rc.1`, is marked as a prerelease; a plain `0.x.y` version publishes as a stable release.

Verify a downloaded archive from the public repo with `gh attestation verify <archive> --repo monk-eee/azuifer`. Attestations are not Windows Authenticode signatures or macOS notarization. Verify the checksum against `SHA256SUMS` before extracting.

## Post-tag release verification checklist

Right after pushing tag `vX.Y.Z`, complete these checks so `main` never keeps stale previous-version or local-build image pins:

1. **Release pipeline and assets:** confirm [release.yml](../.github/workflows/release.yml) succeeds across `metadata`, `verify`, all six native `archives`, `bundle`, `publish`, `ghcr-build` (`linux/amd64` and `linux/arm64`), and `ghcr`, and confirm GitHub Release `Azuifer X.Y.Z` is marked **Latest** (stable for plain `0.x.y`) with all six archives, `SHA256SUMS`, `azuifer.rb`, `azuifer-X.Y.Z-cargo.spdx.json`, and signed build provenance.
2. **Live provenance and cross-OS smoke:** run `gh attestation verify oci://ghcr.io/monk-eee/azuifer:X.Y.Z --repo monk-eee/azuifer` and trigger [release-smoke.yml](../.github/workflows/release-smoke.yml) with `version=vX.Y.Z` to confirm green setup, startup, and readiness on Linux, macOS, and Windows.
3. **Post-release pin PR:** branch off `origin/main` and update:
   - `packaging/fixtures/v<version>/SHA256SUMS` (downloaded from the published release) and `PUBLISHED_VERSIONS` in [packaging/test_setup_action.py](../packaging/test_setup_action.py), keeping historical checksum fixtures intact;
   - [README.md](../README.md) — including the `## Run locally` quickstart so it runs `ghcr.io/monk-eee/azuifer:X.Y.Z` directly without requiring a repository clone or `docker build`;
   - [docs/integrations.md](integrations.md), [docs/migrating-from-azurite.md](migrating-from-azurite.md), `docs/releases.md`, and [docs/testcontainers.md](testcontainers.md);
   - [.github/workflows/release-smoke.yml](../.github/workflows/release-smoke.yml) (`default: vX.Y.Z`) and [.github/actions/setup/](../.github/actions/setup/action.yml) (`action.yml`, `setup_azuifer.py`).
4. **Zero-stale-pin audit:** grep across `README.md`, `docs/`, `packaging/`, and `.github/` to confirm zero stale previous-version tags or `azuifer:local` / `azuifer:quickstart` placeholders remain in active recipes (keep historical changelog entries, checksum fixtures, upgrade-rehearsal descriptions, and ADR records intact), and run `python scripts/audit-docs.py` and `python -m unittest discover -s packaging`.

## Native package managers (`cargo-binstall` and Homebrew)

Tagged releases (currently [`v0.3.1`](https://github.com/monk-eee/azuifer/releases/tag/v0.3.1)) publish all six native archives, `SHA256SUMS`, `azuifer.rb`, and signed build provenance:

- **`cargo-binstall`:** [Cargo.toml](../Cargo.toml) declares `[package.metadata.binstall]` pointing at the tagged GitHub Release archives (`azuifer-<version>-<target>.tar.gz` on Unix and `azuifer-<version>-<target>.zip` on Windows). Because `publish = false` in `Cargo.toml`, Azuifer is not on crates.io yet; `cargo-binstall` users can install directly from the repository manifest without compiling from source:

  ```sh
  cargo binstall --git https://github.com/monk-eee/azuifer azuifer
  ```

- **Homebrew formula (`azuifer.rb`):** Every release workflow run (including manual `workflow_dispatch` previews) runs [homebrew.py](../packaging/homebrew.py) against the verified `SHA256SUMS` manifest to emit `azuifer.rb` covering macOS (`aarch64-apple-darwin`, `x86_64-apple-darwin`) and Linux (`aarch64-unknown-linux-gnu`, `x86_64-unknown-linux-gnu`). The formula is attached as a GitHub Release asset and covered by the workflow's build-provenance attestation so it can be verified with `gh attestation verify` and installed directly or synced into a Homebrew tap.

## GitHub Container Registry

Every tagged release (`v*`) publishes the multi-architecture Azure Linux image (`linux/amd64` and `linux/arm64`) to `ghcr.io/<owner>/<repo>:<version>` after the GitHub release succeeds (for example, [`ghcr.io/monk-eee/azuifer:0.3.1`](https://github.com/monk-eee/azuifer/pkgs/container/azuifer)). Each platform builds natively on its matching Linux runner, attaches BuildKit SBOM and max-level provenance, and is assembled into a single OCI image index signed with GitHub build provenance. The workflow uses the job's `GITHUB_TOKEN` with `packages: write` — no extra secrets or repository variables are needed — and does not overwrite a `latest` tag. Manual `workflow_dispatch` preview runs do not push to GHCR.

When publishing for the first time from a personal GitHub account (or fork), GHCR may create the new container package as **Private** even when the repository is public and linked via `org.opencontainers.image.source`. Confirm the package visibility is **Public** once in GitHub package settings; subsequent version tags inherit public visibility.

Verify a published GHCR image before running it:

```sh
gh attestation verify oci://ghcr.io/monk-eee/azuifer:<version> --repo monk-eee/azuifer
```

## Opt in to Docker Hub

Create a public Docker Hub repository in your namespace. In GitHub Actions settings, set these repository variables:

| Variable | Value |
| --- | --- |
| `DOCKERHUB_IMAGE` | The Docker Hub `namespace/repository` to publish to, without a tag |
| `DOCKERHUB_USERNAME` | The Docker Hub account authorized to write to that repository |

Set `DOCKERHUB_TOKEN` as a secret in the `dockerhub` GitHub environment. Use a scoped access token with write access to the chosen repository. Do not put it in a workflow, a command-line example, or version control. Add a deployment approval to the environment if you want to review the image publish separately.

With the destination configured, the tag workflow also publishes `linux/amd64` and `linux/arm64` to Docker Hub under one version tag after the GitHub release succeeds. Buildx attaches image SBOM and provenance; GitHub also attests the published image digest. The workflow does not overwrite a `latest` tag. Without a Docker Hub destination, only the GitHub release and GHCR image are published.

## Upgrade rehearsal

`tests/upgrade_rehearsal_sdk.py` checks that a data directory written by a released binary opens under the current build. It downloads the selected release archive for the host platform, checks it against the pinned [`v0.1.0` checksums](../packaging/fixtures/v0.1.0/SHA256SUMS), [`v0.2.0` checksums](../packaging/fixtures/v0.2.0/SHA256SUMS) or [`v0.3.0` checksums](../packaging/fixtures/v0.3.0/SHA256SUMS), and fills a `--location` directory with Blob (block, page and append blobs, a snapshot, versions, tags, a copy and an infinite lease), Data Lake (a tree with ACLs), Queue, Table and Files (a share snapshot). It then starts the current build on that directory and requires:

- the same ETags, times, metadata and SHA-256 of every byte, and payloads that equal the seeded generator rather than only what the released binary returned;
- every SQLite store at the schema version and definition a fresh directory gets, and an unchanged schema and row counts after a second restart;
- features added since v0.1.0 working on the old data: Data Lake soft delete and `Undelete Path` of a file and a subtree, no version-level immutability flag on old containers, the held lease, and new writes beside old ones.

Run it with `python tests/upgrade_rehearsal_sdk.py --binary target/debug/azuifer` after `cargo build` for the default v0.1.0 path. Add `--from-version v0.2.0` or `--from-version v0.3.0` for a newer baseline; all three run in the same Linux CI job without rebuilding. To rehearse v0.2.0 to the published v0.3.0 rather than the current checkout, supply the downloaded v0.3.0 executable with `--binary` and select `--from-version v0.2.0`. The script lists the SDK packages it needs and runs on macOS, Linux and Windows (use `target/debug/azuifer.exe` on Windows). `--old-binary` supplies an already downloaded binary instead of the checksum-verified download.

The v0.2.0 and v0.3.0 paths additionally write container encryption scopes, a customer-provided-key blob and a soft-deleted DFS path through the released binary over verified TLS. Their properties, encryption-key requirement and deletion identifier must survive upgrade and the second restart. On that upgraded directory the rehearsal creates `from-v020` through the checkpoint API, mutates all five services, restores and compares the full fingerprint, then undeletes the retained path and checks its original bytes, ETag and metadata through DFS and its bytes through Blob. Finally it runs `azuifer seed export` and `azuifer config validate`, checks the exported account and resources and a scoped blob's bytes, and verifies that CPK, page and append payloads are omitted as documented in [ADR-0073](adr.d/0073-exportable-seed-bundles.md). Seed export is not a full-fidelity backup of the directory.