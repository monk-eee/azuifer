# Release Azuifer

The [release workflow](../.github/workflows/release.yml) packages Linux, macOS, and Windows on x64 and ARM64. Since v0.4.0, Linux archives contain a glibc executable built on Debian 12 (glibc 2.36) and need glibc 2.36 or newer ([ADR-0078](adr.d/0078-full-oxidizer-platform-migration.md)). The workflow smoke-tests it on Debian 12, Ubuntu 24.04, and Azure Linux 3.0 base. Alpine/musl is no longer a supported native target from that release on. Published releases up to v0.3.1 remain static musl executables. These are portable archives, not `.deb` or `.rpm` packages.

When a weekly [SDK/CLI API-version drift watch](../.github/workflows/sdk-version-watch.yml) issue reports a newer GA Azure Storage client version, follow [Raising API-version ceilings](compatibility/raising-api-version-ceilings.md) ([ADR-0079](adr.d/0079-api-version-drift-watch-and-ceiling-bumps.md)) before cutting a patch release.

The same glibc build stage supplies the executable for the [Azure Linux image](../Dockerfile) from v0.4.0; the published v0.3.1 image and earlier still contain a musl executable. The runtime is distroless, non-root, and can run with a read-only root filesystem.

## Preview and publish

1. **Before tagging**, add an exact `## [vX.Y.Z]` section to [CHANGELOG.md](../CHANGELOG.md) matching the package version. Start with **3–5 plain-language lines for users** covering what's new (services, CLI flags, SDK/API coverage), what's fixed, and upgrade notes (drop-in versus breaking). Keep useful historical notes and the `## [Unreleased]` template; never describe untagged work as already shipped.
2. Confirm the source commit and version in [Cargo.toml](../Cargo.toml) and the lockfile. Extract the notes locally with `python packaging/release_notes.py --version vX.Y.Z --output release-notes.md`. The stdlib-only helper requires an exact version heading and fails nonzero for missing, duplicate or empty sections and invalid versions. Whitespace, HTML comments and subheadings alone are empty; notes need actual content. It preserves UTF-8 text and Markdown formatting, normalizing line endings to LF.
3. Run **Release** manually from the intended branch (`gh workflow run release.yml --ref <branch>`) to preview without creating a GitHub release or publishing any GHCR/Docker Hub image. The `metadata` job validates/extracts the **Cargo package version's** section on manual runs too, shows it in the job summary, and uploads a `release-notes` artifact before the long builds. Preview does not fall back to `Unreleased`: prepare the matching version section first. After metadata, the [checks workflow](../.github/workflows/rust.yml) and archive jobs build a `release-preview` bundle. The shared checks use an Intel Mac; the `aarch64-apple-darwin` archive job runs the full Rust tests and the built-binary tests on Apple silicon before packaging. Check the extraction step and artifact, not just dispatch acceptance; a green metadata job alone does not establish a successful release build.
4. Only tag a reviewed, tested commit. Restrict who can create `v*` tags on the public repository. Push a tag matching the package version, such as `v0.5.0` once that version is prepared. A version mismatch, missing/empty notes or missing archive fails the workflow. The tag publishes the six native archives, `SHA256SUMS`, a generated Homebrew formula (`azuifer.rb`), a Cargo workspace SPDX SBOM, and signed GitHub build provenance. Only a version with a prerelease suffix, such as `0.5.0-rc.1`, is marked as a prerelease; a plain `0.x.y` version publishes as a stable release.

The same validated `release-notes` artifact feeds publication; it is not regenerated in the publish job. `gh release create --notes-file ... --generate-notes` prepends the file to GitHub's generated notes. The file ends with a `---` separator and `### Full PR Changelog`, so the curated user summary stays above the generated categories, PR list and comparison link. Neither the generated notes nor release assets are replaced.

Verify a downloaded archive from the public repo with `gh attestation verify <archive> --repo monk-eee/azuifer`. Attestations are not Windows Authenticode signatures or macOS notarization. Verify the checksum against `SHA256SUMS` before extracting.

## Generated PR categories

[GitHub's release-note configuration](../.github/release.yml) uses existing repository **labels**, not PR-title matching. Apply the relevant user-facing label before merge:

1. **User-Facing Features** — `enhancement`.
2. **Compatibility & Bug Fixes** — `bug`.
3. **Documentation** — `documentation`.
4. **Internal & Refactoring** — catch-all for everything else, including refactors, tests, CI, bots and dependency updates (`dependencies`, `github_actions`, `docker`, and language labels alone do not describe user impact).

GitHub assigns the first matching category. Prefer one primary category label; add `bug` or `enhancement` to a bot/dependency PR only if it actually fixes or adds user-visible behavior. The final catch-all retains unlabelled historical PRs rather than hiding them, but cannot infer features/fixes from their titles. There is no bulk historical relabeling requirement.

## Backfill existing published notes after merge

The summaries in [CHANGELOG.md](../CHANGELOG.md) are derived from published release bodies and tagged source/history, not from changes on unreleased `main`. **Only after the curated-notes PR has merged**, backfill `v0.1.0`, `v0.2.0`, `v0.3.0` and `v0.3.1` with `gh release edit <tag> --repo monk-eee/azuifer --notes-file <prepared-file>`. This PR does not itself edit those release bodies.

For each tag:

1. Fetch the current body with `gh release view <tag> --repo monk-eee/azuifer --json body` and retain it verbatim as the generated tail, including every PR entry and the **Full Changelog** comparison link. Do not regenerate old notes, reorder PRs, or change assets, title, prerelease or Latest status.
2. Extract that tag's summary from the merged changelog using `packaging/release_notes.py`. Prepare `summary + "\n---\n\n### Full PR Changelog\n\n" + original_body`. On a repeated run, if the body already has that separator/heading, replace only the prefix before it and reuse the tail byte-for-byte; never prepend a second copy. If the boundary is ambiguous or the tail differs from the saved body, stop rather than guessing.
3. Compare the prepared tail against the original before editing, then read the saved body back and compare the entire intended body. A second preparation must produce exactly the same bytes. Keep the four tags' before/after evidence and report completion only after all four saved bodies have been checked.

## Post-tag release verification checklist

Right after pushing tag `vX.Y.Z`, complete these checks so `main` never keeps stale previous-version or local-build image pins:

1. **Release pipeline and assets:** confirm [release.yml](../.github/workflows/release.yml) succeeds across `metadata`, `verify`, all six native `archives`, `bundle`, `publish`, `ghcr-build` (`linux/amd64` and `linux/arm64`), and `ghcr`, and confirm GitHub Release `Azuifer X.Y.Z` is marked **Latest** (stable for plain `0.x.y`) with all six archives, `SHA256SUMS`, `azuifer.rb`, `azuifer-X.Y.Z-cargo.spdx.json`, and signed build provenance.
2. **Live provenance and cross-OS smoke:** run `gh attestation verify oci://ghcr.io/monk-eee/azuifer:X.Y.Z --repo monk-eee/azuifer` and trigger [release-smoke.yml](../.github/workflows/release-smoke.yml) with `version=vX.Y.Z` to confirm green setup, startup, and readiness on Linux, macOS, and Windows through both the root action (`uses: ./`) and the `.github/actions/setup` path.
3. **GitHub Marketplace listing (manual, one click):** the root [action.yml](../action.yml) makes each release that contains it eligible for the Marketplace; no workflow can publish it. On the release page choose **Edit release**, select **Publish this Action to the GitHub Marketplace**, pick a primary category (for example *Testing*), and click **Update release**. The first time, the repository owner must accept the GitHub Marketplace Developer Agreement from the link beside that checkbox, and publishing requires two-factor authentication. Confirm the form shows "Everything looks good!" before saving. Releases that predate the root `action.yml` (`v0.4.0` and earlier) cannot be listed; `v0.5.0` is the first release that contains it.
4. **Post-release pin PR:** branch off `origin/main` and update:
   - `packaging/fixtures/v<version>/SHA256SUMS` (downloaded from the published release) and `PUBLISHED_VERSIONS` in [packaging/test_setup_action.py](../packaging/test_setup_action.py), keeping historical checksum fixtures intact;
   - [README.md](../README.md) — including the `## Run locally` quickstart so it runs `ghcr.io/monk-eee/azuifer:X.Y.Z` directly without requiring a repository clone or `docker build`;
   - [docs/integrations.md](integrations.md), [docs/migrating-from-azurite.md](migrating-from-azurite.md), `docs/releases.md`, and [docs/testcontainers.md](testcontainers.md);
   - **both** [packaging/compose.yaml](../packaging/compose.yaml) and [packaging/compose.azurite.yaml](../packaging/compose.azurite.yaml) — update their default image pins and preserve the `AZUIFER_IMAGE` override. Both recipes should default to the current published image, `ghcr.io/monk-eee/azuifer:X.Y.Z` (currently `0.5.0`); until a containing release is published, test unreleased CLI extensions with `AZUIFER_IMAGE` set to a local build or the containing release, not by implying they shipped in the pinned release;
   - [.github/workflows/release-smoke.yml](../.github/workflows/release-smoke.yml) (`default: vX.Y.Z`), the root [action.yml](../action.yml), and [.github/actions/setup/](../.github/actions/setup/action.yml) (`action.yml`, `setup_azuifer.py`). Both manifests run the same script and must keep identical inputs and outputs; `packaging/test_setup_action.py` enforces this.
5. **Zero-stale-pin audit:** search across `README.md`, `docs/`, `packaging/`, and `.github/`, explicitly including **both** `packaging/compose.yaml` and `packaging/compose.azurite.yaml`, to confirm zero stale previous-version tags or `azuifer:local` / `azuifer:quickstart` placeholders remain in active recipes. Check default pins and examples, not just one Compose recipe; preserve intentional `AZUIFER_IMAGE` overrides. Keep historical changelog entries, published-release descriptions, checksum fixtures, upgrade-rehearsal descriptions, and ADR records intact. Run `python scripts/audit-docs.py` and `python -m unittest discover -s packaging`; a green docs audit does not replace inspecting image pins. Record the search scope and findings before claiming zero stale recipes.

## Native package managers (`cargo-binstall` and Homebrew)

Tagged releases (currently [`v0.5.0`](https://github.com/monk-eee/azuifer/releases/tag/v0.5.0)) publish all six native archives, `SHA256SUMS`, `azuifer.rb`, and signed build provenance:

- **`cargo-binstall`:** [Cargo.toml](../Cargo.toml) declares `[package.metadata.binstall]` pointing at the tagged GitHub Release archives (`azuifer-<version>-<target>.tar.gz` on Unix and `azuifer-<version>-<target>.zip` on Windows). Azuifer is not on crates.io until the [ADR-0081](adr.d/0081-crates-io-trusted-publishing-and-homebrew-tap.md) rollout publishes it; `cargo-binstall` users can install directly from the repository manifest without compiling from source:

  ```sh
  cargo binstall --git https://github.com/monk-eee/azuifer azuifer
  ```

- **Homebrew formula (`azuifer.rb`):** Every release workflow run (including manual `workflow_dispatch` previews) runs [homebrew.py](../packaging/homebrew.py) against the verified `SHA256SUMS` manifest to emit `azuifer.rb` covering macOS (`aarch64-apple-darwin`, `x86_64-apple-darwin`) and Linux (`aarch64-unknown-linux-gnu`, `x86_64-unknown-linux-gnu`). The formula is attached as a GitHub Release asset and covered by the workflow's build-provenance attestation so it can be verified with `gh attestation verify` and installed directly or synced into a Homebrew tap.

- **Planned crates.io and shared Homebrew tap rollout:** Neither crates.io publication nor a synced Homebrew tap is live yet. [ADR-0081](adr.d/0081-crates-io-trusted-publishing-and-homebrew-tap.md) (Proposed) defines the planned rollout — crates.io Trusted Publishing via GitHub OIDC (enabling `cargo install azuifer` and plain `cargo binstall azuifer`) and the shared `monk-eee/homebrew-tap` repository (`brew install monk-eee/tap/azuifer`). The crates.io packaging gate and the [publish-crates.yml](../.github/workflows/publish-crates.yml) workflow are in place; no crate is published until a maintainer runs the one-time bootstrap described in the ADR. The tap sync workflow, [sync-homebrew-tap.yml](../.github/workflows/sync-homebrew-tap.yml), is also in place. It stays off until `monk-eee/homebrew-tap` exists, its `homebrew-tap` environment holds `HOMEBREW_TAP_TOKEN`, and the repository variable `HOMEBREW_TAP_SYNC` is `true`.

## GitHub Container Registry

Every tagged release (`v*`) publishes the multi-architecture Azure Linux image (`linux/amd64` and `linux/arm64`) to `ghcr.io/<owner>/<repo>:<version>` after the GitHub release succeeds (for example, [`ghcr.io/monk-eee/azuifer:0.5.0`](https://github.com/monk-eee/azuifer/pkgs/container/azuifer)). Each platform builds natively on its matching Linux runner, attaches BuildKit SBOM and max-level provenance, and is assembled into a single OCI image index signed with GitHub build provenance. The workflow uses the job's `GITHUB_TOKEN` with `packages: write` — no extra secrets or repository variables are needed — and does not overwrite a `latest` tag. Manual `workflow_dispatch` preview runs do not push to GHCR.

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