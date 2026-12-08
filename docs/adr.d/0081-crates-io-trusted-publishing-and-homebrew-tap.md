# ADR-0081: crates.io Trusted Publishing and shared `az*` family Homebrew tap (`monk-eee/homebrew-tap`)

- **Status:** Proposed

## Context

On `v0.4.0`, Azuifer ships six native release archives, `SHA256SUMS`, a generated `azuifer.rb` Homebrew formula, an SPDX SBOM, build-provenance attestations, and a multi-architecture container image on GHCR, while all six workspace crates (`azuifer-core`, `azuifer-blob`, `azuifer-files`, `azuifer-queue`, `azuifer-table`, and root `azuifer`) keep `publish = false`. As a result, users cannot run `cargo install azuifer`, plain `cargo binstall azuifer` (without `--git`), or `brew install monk-eee/tap/azuifer`.

At the same time, shared Rust infrastructure is being extracted incrementally from Azuifer into the sibling `Azuniverse` repository (`monk-eee/azuniverse`: `azuniverse-clock`, `azuniverse-store`, `azuniverse-runtime`, `azuniverse-faults`, `azuniverse-seed`, `azuniverse-testkit`) to serve both Azuifer and `Azcipher` (`monk-eee/azcipher`, local Azure Key Vault emulator). Publishing `azuifer-core` to crates.io before those extractions land would freeze pre-extraction module boundaries in a permanent public registry namespace and force immediate breaking churn on early embedders.

Empirical baseline verified on 2026-12-04:

- **crates.io name availability:** querying the crates.io API returned `404` (available) for all eight planned names: `azuifer`, `azuifer-core`, `azuifer-blob`, `azuifer-files`, `azuifer-queue`, `azuifer-table`, `azuniverse`, and `azcipher`. None of these crates are published yet.
- **Current workspace manifests (`v0.4.0`):** all six Azuifer crates declare `publish = false`; `[workspace.dependencies]` in `Cargo.toml` declares the five internal crates with `path` only (no `version` requirement); sub-crates omit `readme`, `keywords`, and `categories`. Root `Cargo.toml` already carries `[package.metadata.binstall]`, `keywords`, `categories`, `description`, `license = "MIT OR Apache-2.0"`, `readme = "README.md"`, and `repository = "https://github.com/monk-eee/azuifer"`.
- **Current Homebrew generation:** `packaging/homebrew.py` already renders `azuifer.rb` for all four Homebrew targets (`aarch64-apple-darwin`, `x86_64-apple-darwin`, `aarch64-unknown-linux-gnu`, `x86_64-unknown-linux-gnu`) from verified `SHA256SUMS` and attaches it to every GitHub Release with build-provenance attestation. No public Homebrew tap repository is synced yet.

This record locks in the packaging, security, and rollout contract now while intentionally holding implementation until the `Azuniverse` crate extractions land.

## Decision and scope

Hold publication on `v0.4.0` and execute crates.io publication and shared Homebrew tap sync in coordinated tracks once `Azuniverse` crate boundaries settle.

### Part 1: crates.io Trusted Publishing (GitHub OIDC, zero long-lived tokens)

1. **Prerequisite registry dependencies.** Before Azuifer publishes to crates.io, every extracted `Azuniverse` crate that Azuifer depends on (`azuniverse-clock`, `azuniverse-store`, `azuniverse-runtime`, `azuniverse-faults`, `azuniverse-seed`, `azuniverse-testkit`, as adopted) must be published on crates.io and declared with an exact version pin (`=x.y.z`). Registry crates cannot depend on unpublished `path` or `git` dependencies. Azuifer adopts `azuniverse-*` crates under [ADR-0083](0083-adopt-azuniverse-foundation-crates.md), starting with `azuniverse-clock = "=0.1.0"` and `azuniverse-faults = "=0.1.0"`, both resolved from crates.io, so `cargo package --workspace --locked` keeps passing; each later adoption must land its registry pins before the next crates.io release.
2. **Workspace manifest readiness.**
   - Declare both `version` and `path` on all five internal entries in `[workspace.dependencies]` (`azuifer-core`, `azuifer-blob`, `azuifer-files`, `azuifer-queue`, `azuifer-table`), keeping `[package] version` in root `Cargo.toml` as a literal string in sync with `[workspace.package] version` (as required by `packaging/release.py`).
   - Remove `publish = false` from all six workspace manifests once packaging verification passes.
   - Add `readme`, `keywords`, and `categories` to the five sub-crate manifests (`crates/azuifer-*/Cargo.toml`).
   - Add an explicit `exclude` list in root `Cargo.toml` covering `tests/contracts/cassettes/`, `assets/`, `packaging/`, and `fuzz/` so every packaged `.crate` tarball stays well below crates.io's 10 MiB compressed upload limit. The implemented list drops all of `tests/`, `docs/`, `scripts/`, and dotfiles (`.github/`, `.env*`) as well; `specs/` stays because the binary embeds the conformance manifests.
   - Gate packaging in CI with `cargo package --workspace --locked` (and tarball size verification) before any release tag is cut.
   - Keep every compile-time input inside its crate's package root. `azuifer-core` embeds the API-version policy, so the policy file lives at `crates/azuifer-core/specs/versions.json` (moved from the repository-root `specs/` directory), and each library crate carries copies of `LICENSE-MIT` and `LICENSE-APACHE` that a packaging test keeps byte-identical to the root texts.
3. **Strict DAG topological publish order.** Publish the six crates in three waves matching the workspace DAG enforced by [ADR-0076](0076-lean-six-crate-workspace.md) and `scripts/audit-workspace-dag.py`, waiting for crates.io sparse-index visibility between waves:
   - **Wave 1:** `azuifer-core`
   - **Wave 2:** `azuifer-blob`, `azuifer-files`, `azuifer-queue`, `azuifer-table`
   - **Wave 3:** `azuifer`
4. **Authentication via crates.io Trusted Publishing (GitHub OIDC).**
   - Run the crates.io publish job in `.github/workflows/release.yml` only on `push` of `v*` tags (`github.event_name == 'push'`), gated `needs: [metadata, publish]`, and never on `workflow_dispatch` preview runs.
   - The job calls the reusable [publish-crates.yml](../../.github/workflows/publish-crates.yml) with `auth_mode: oidc` and `dry_run: false`, skips prerelease versions (containing `-`), and stays off until the repository variable `CRATES_IO_TRUSTED_PUBLISHING` is `true`, so tags cut before the bootstrap do not fail. The same workflow runs by hand (`workflow_dispatch`) as a dry run (the default), as the one-time `bootstrap_token` publish, or as an `oidc` rerun. crates.io matches the OIDC token's `workflow_ref`, which names the calling workflow, so each crate's Trusted Publisher lists both `release.yml` and `publish-crates.yml` with environment `crates-io`.
   - Bind the job to a protected `crates-io` GitHub environment with `permissions: { contents: read, id-token: write }` and pin any third-party OIDC exchange action by full commit SHA.
   - **One-time initial crate bootstrap:** crates.io currently requires a crate to exist before a Trusted Publishing OIDC rule can be attached to it. For each brand-new crate name, perform a one-time bootstrap publish using a short-lived maintainer token scoped strictly to `publish-new` (and immediately revoke the token), register the `monk-eee/azuifer` workflow/environment as each crate's Trusted Publisher on crates.io, and use zero stored crates.io tokens for all subsequent releases. Account for crates.io's initial new-crate burst limit when bootstrapping the six crates.
5. **User-facing outcome.** Once published, Rust users can install via `cargo install azuifer` or plain `cargo binstall azuifer` (removing the `--git` flag currently required while `publish = false`).

### Part 2: Shared `az*` family Homebrew tap (`monk-eee/homebrew-tap`)

1. **One shared tap for the `az*` emulator family.** Create one public GitHub repository, `monk-eee/homebrew-tap`, hosting formulae under `Formula/` for the entire family: `Formula/azuifer.rb`, followed later by `Formula/azcipher.rb` and optionally `Formula/azuniverse.rb`. Users install Azuifer via:
   - `brew install monk-eee/tap/azuifer`, or
   - `brew tap monk-eee/tap && brew install azuifer`.
2. **Reuse existing deterministic formula generation.** Reuse `packaging/homebrew.py` and the verified `SHA256SUMS` bundle already produced in `.github/workflows/release.yml` (covering macOS `aarch64-apple-darwin` / `x86_64-apple-darwin` and Linux `aarch64-unknown-linux-gnu` / `x86_64-unknown-linux-gnu`). Do not maintain a second hand-edited formula generator.
3. **Automated post-publish tap sync.**
   - Add a dedicated job in `.github/workflows/release.yml` (`needs: [metadata, publish]`, `if: github.event_name == 'push'`, skipping prerelease tags containing `-` so prereleases never overwrite the stable Homebrew formula, and never running on `workflow_dispatch` previews).
   - Authenticate to `monk-eee/homebrew-tap` using a least-privilege credential scoped exclusively to `monk-eee/homebrew-tap` (`contents: write`), stored in a protected `homebrew-tap` GitHub environment (prefer a dedicated GitHub App installation token over a personal access token).
   - Commit the generated `Formula/azuifer.rb` (or open an auto-merging PR) in `monk-eee/homebrew-tap` so the tap's own CI validates the formula before users pull it.
   - Implemented as the reusable [sync-homebrew-tap.yml](../../.github/workflows/sync-homebrew-tap.yml) workflow, called from the `homebrew-tap` job in release.yml with the run's `release-bundle` artifact. Like the crates.io job, it stays off until the repository variable `HOMEBREW_TAP_SYNC` is `true`, so tags cut before the tap exists do not fail. The workflow verifies the archives against `SHA256SUMS`, checks that `azuifer.rb` names exactly the four release URLs and digests, refuses prereleases and downgrades, and pushes nothing when the formula is unchanged. It pushes to the tap's default branch, or opens a PR when the repository variable `HOMEBREW_TAP_PUSH_MODE` is `pull_request`. Maintainers can run it by hand (`version`, `dry_run`) to backfill an existing stable release from its GitHub Release assets.
4. **Tap repository CI.** Run CI in `monk-eee/homebrew-tap` on every PR and push covering `brew audit --strict` and real binary smoke tests (`azuifer --version` and `azuifer doctor`) on macOS and Linux.
5. **Rollout independence.** Track C (`monk-eee/homebrew-tap`) has no technical dependency on `Azuniverse` extraction (Track A) or crates.io publication (Track B) because it consumes only GitHub Release archives and `SHA256SUMS`. The planned rollout bundles Tracks B and C together after Track A lands so package-manager announcements happen once, but Track C may ship earlier as an explicitly declared independent track if needed.

### Out of scope

- Publishing `Azuniverse` or `Azcipher` crates themselves (owned by `monk-eee/azuniverse` and `monk-eee/azcipher`; Track A is an external prerequisite to Track B).
- Submitting to `homebrew-core`, `winget`, `scoop`, `.deb`/`.rpm` repositories, or macOS notarization / Windows Authenticode signing.
- Re-enabling static Linux `musl` archives (native Linux releases remain `glibc` >= 2.36 per [ADR-0078](0078-full-oxidizer-platform-migration.md)).

### Tracks & Dependencies

| Track | Scope | PR | Explicit prerequisites | Implementation / merge status |
| --- | --- | --- | --- | --- |
| A | Publish extracted `Azuniverse` foundation crates (`azuniverse-*`) to crates.io and adopt exact `=x.y.z` registry pins in Azuifer | External (`monk-eee/azuniverse`) + Azuifer adoption under [ADR-0083](0083-adopt-azuniverse-foundation-crates.md) (Wave 1: #259, #260, #258, #262; Wave 3: #271, #269, #270; Wave 4: #276, #275) | None | Done for the current dependency set: after ADR-0083 Wave 4, Azuifer depends on nine production `azuniverse-*` crates (`clock`, `faults`, `seed`, `http`, `tls`, `store`, `runtime`, `identity`, `trace`) and the dev-only `azuniverse-testkit`, all pinned at `=0.2.1` and resolved from crates.io. `monk-eee/homebrew-tap` already exists (Track C) |
| B | Azuifer crates.io packaging metadata, tarball exclusions, `cargo package --workspace --locked` CI check, and OIDC publish job in `.github/workflows/release.yml` | #253 | None for the current dependency set; Track A pins only once `azuniverse-*` crates are adopted | Packaging gate and publish workflow implemented; bootstrap, Trusted Publisher registration, and live publication not yet done |
| C | Create `monk-eee/homebrew-tap` (with `brew audit --strict` + macOS/Linux smoke CI) and add post-publish tap sync job to `.github/workflows/release.yml` | External (`monk-eee/homebrew-tap`) + #255 | **Independent track — no dependency on Track A** (or on Track B #253): it consumes only GitHub Release archives, `SHA256SUMS`, and the generated `azuifer.rb` | Azuifer-side sync implemented: [homebrew_tap.py](../../packaging/homebrew_tap.py) validates the released formula against `SHA256SUMS` and updates `Formula/azuifer.rb` idempotently; [sync-homebrew-tap.yml](../../.github/workflows/sync-homebrew-tap.yml) runs by hand (dry run by default, for backfills such as `v0.4.0`) and from release.yml on stable tags once `HOMEBREW_TAP_SYNC` is `true`. `monk-eee/homebrew-tap`, its audit/smoke CI, the `homebrew-tap` environment token, and a live sync are not yet done |

Track C ships as an **Independent track — no dependency on Track A**, as Part 2 item 5 allows.

## Alternatives and consequences

- **Publish `v0.4.0` to crates.io immediately before `Azuniverse` extraction:** Rejected. Crates.io versions are immutable once published; shipping pre-extraction `azuifer-core` APIs would immediately force breaking removals when `azuniverse-*` crates split out, creating avoidable churn for library embedders.
- **Store a long-lived `CARGO_REGISTRY_TOKEN` secret in GitHub Actions:** Rejected. Long-lived API tokens expand blast radius if leaked and require manual rotation. crates.io Trusted Publishing issues short-lived OIDC tokens bound to the exact repository, workflow file, and protected GitHub environment, leaving zero standing secrets after the one-time new-crate bootstrap.
- **Separate Homebrew tap per repository (`monk-eee/homebrew-azuifer`, `monk-eee/homebrew-azcipher`):** Rejected. One shared `monk-eee/homebrew-tap` gives users a single tap (`monk-eee/tap`) across the whole `az*` local Azure emulator family with uniform formula conventions and shared audit CI.
- **Consequences and rollback/yank policy:**
  - Crates.io releases cannot be deleted or overwritten; if a broken version is published, maintainers must `cargo yank --version <ver>` all affected crates in reverse wave order (Wave 3 → Wave 2 → Wave 1) and cut a patch release.
  - Because `azuifer` depends on all five internal crates, a partial failure mid-wave leaves lower waves published while higher waves fail. Keeping the publish job idempotent (checking whether each `name@version` already exists on crates.io before running `cargo publish`) allows safe reruns without bumping the version.
  - Homebrew tap updates are normal Git commits on `monk-eee/homebrew-tap`, so rolling back a faulty formula update is a single `git revert`.

## Verification criteria

Acceptance of this ADR requires all of the following to be verified and linked from the implementing PRs:

1. **Tarball and packaging gate (Track B):** `cargo package --workspace --locked` succeeds cleanly in CI with all six crates publishable, every `.crate` archive verified strictly under 10 MiB (confirming `tests/contracts/cassettes/`, `assets/`, `packaging/`, and `fuzz/` are excluded), and zero path-only or git dependencies in published manifests.
2. **Workspace DAG and dependency compliance (Track B):** `python scripts/audit-workspace-dag.py` and `cargo deny --all-features --locked check` pass, and all `Azuniverse` dependencies resolve from crates.io with exact `=x.y.z` pins.
3. **OIDC publication rehearsal and live release (Track B):** `workflow_dispatch` preview runs execute packaging checks without publishing to crates.io; a tagged `v*` release publishes Wave 1 → Wave 2 → Wave 3 using GitHub OIDC (`id-token: write`, `crates-io` environment) with zero long-lived `CARGO_REGISTRY_TOKEN` secret, and both `cargo install azuifer` and `cargo binstall azuifer` install the published version cleanly.
4. **Homebrew tap audit and install smoke (Track C):** `monk-eee/homebrew-tap` passes `brew audit --strict` and runs `azuifer --version` and `azuifer doctor` on macOS and Linux; a tagged stable release automatically updates `Formula/azuifer.rb` via the post-publish `.github/workflows/release.yml` job without touching the tap on `workflow_dispatch` previews or prerelease tags; `brew install monk-eee/tap/azuifer` succeeds end-to-end.
5. **Documentation sync:** [docs/releases.md](../releases.md) and [README.md](../../README.md) are updated only after live publication succeeds, and `python scripts/audit-docs.py` passes with zero errors.
