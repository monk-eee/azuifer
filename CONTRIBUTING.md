# Contributing to Azuifer

Start with the [onboarding guide](ONBOARDING.md) and [product and technical specification](docs/specs/azuifer.md). Discuss a material change to protocol behavior, storage, security, or distribution in a public GitHub issue before implementing it. For security reports, use the [private reporting path](SECURITY.md) instead. Participation in this project is governed by the [Code of Conduct](CODE_OF_CONDUCT.md).

## Design and review

- Check the [ADR index](docs/adr.d/README.md) for existing rationale. If no record covers a new architectural decision, draft a focused proposal with a falsifiable verification criterion. No new ADR is needed for an editorial fix.
- Open a focused pull request against `main`. Explain the problem, what changed, and how you checked it. Link the applicable spec, ADR, and tests or fixtures; identify behavior that remains unverified.
- Use `git commit --signoff` for contributions you can certify under the [Developer Certificate of Origin](https://developercertificate.org/). Submit only work you have the right to publish under the repository's [dual license](README.md).

## Validation

Run the [merge checks](AGENTS.md#ci-and-completion) and applicable build checks on the pinned toolchain. Follow the [testing rules](AGENTS.md#tests): write the regression before fixing a bug and cover the observable contract, not implementation calls. The [Blob HTTP tests](tests/protocol/blob_http.rs) run against the real service on ephemeral loopback ports and require no Azure credentials. For a persistence change, include restart or crash-recovery tests where applicable.

The [Azure CLI matrix](tests/azure_cli_matrix.py) runs actual `az storage` commands from four consecutive CLI releases against the Azure Linux image in [CI](.github/workflows/rust.yml), including the gate reused before releases. Keep it testing real data and error outcomes, not `--help` or mocked command output. Use `cargo llvm-cov --workspace --all-features --locked` with `cargo-llvm-cov` and the Rust LLVM tools component to inspect line and region coverage. Normal test subprocesses close stdin and exit cleanly so the report includes the server; the crash test still kills it on purpose.

Update the matching [service manifest](specs/conformance) alongside changes to supported behavior. An operation records its state and working auth modes; implemented operations explain the evidence or known difference in `notes`. Run `cargo run --locked -- conformance export` to check the catalog, and add `--format markdown` to generate the operation tables for docs or release notes. The exporter rejects `exact` until Azure differential evidence is wired in.

Use the [Azure contract tests](docs/compatibility/azure-contracts.md) to record a scenario against a dedicated test account and replay its response contract offline. Never publish raw traffic or live credentials. Review the normalized cassette and verify its provenance before promoting it to an offline fixture.

For docs-only changes, run `python scripts/audit-docs.py`: it checks that links, anchors and code-formatted paths resolve, ADRs are indexed, and documented operation, cassette, exchange and discrepancy counts match the conformance manifests, and release pins name the latest release tag (see [step 5 of the release checklist](docs/releases.md#post-tag-release-verification-checklist) for `keep-version` markers). Also confirm that public docs contain no credentials or private references.

## Replaying documented commands

A `console` block whose line before the fence is `<!-- replay -->` is checked against the build. CI replays every marked block after the Rust tests on each system it checks, through Azuniverse's shared `replay-docs` action, which runs its [`replay-docs.py`](https://github.com/monk-eee/azuniverse/blob/242d415a8dc68de64cd3573f4098f30339ea68f6/scripts/replay-docs.py) pinned to a commit ([Azuniverse ADR-0032](https://github.com/monk-eee/azuniverse/blob/242d415a8dc68de64cd3573f4098f30339ea68f6/docs/adr.d/0032-replay-documented-commands-in-every-product.md)). A line starting `$ ` is a command and the lines after it are its output; `[..]` matches any text within a line, a line of `...` any number of lines, and `[version]` the workspace version. Only `azuifer` and loopback `curl` run, without a shell. [replay.toml](replay.toml) names the binary, the ports `serve` announces and the line after which it is ready. When a block fails, correct the page, not the product. To replay locally from the repository root:

```sh
uv run https://raw.githubusercontent.com/monk-eee/azuniverse/242d415a8dc68de64cd3573f4098f30339ea68f6/scripts/replay-docs.py --repo-root .
```

To skip the build, pass `--binary target/debug/azuifer`; otherwise the script runs `cargo build --locked`. Don't copy the script into this repository; move the pin in this section and in [rust.yml](.github/workflows/rust.yml) to take a fix.

## Mac checks

Macs are scarce, so neither pull requests nor merges run the Mac checks. A change
that breaks macOS shows up the next night or in a release preview:

- **Every night** they run on `main`, but only if its newest commit hasn't passed them
  yet. If they fail, hang or never get a Mac, an issue opens automatically.
  Cancelling a run by hand doesn't open one.
- **A release preview** runs them on the exact commit to release.

Run them before merging if you change:

- how files or folders are read, written, renamed, locked or deleted
- paths, links or temporary folders
- HTTPS, certificates or keys
- starting or stopping processes
- signals, sockets, pipes or shutdown

To do that, add the `mac` label to the pull request before your next push. The
label keeps the Mac checks on until you remove it. To test a branch without
pushing, run `gh workflow run rust.yml --ref your-branch` and link the run in the
pull request.

## Governor and wire evidence

The [governor rules](.github/governor.md) and [configuration](.github/governor.json)
extend the installed multi-agent governor without changing its four core gates.
Add scoped evidence to the [wire discrepancy ledger](docs/compatibility/wire-discrepancies.json)
when Learn, an official SDK, and live Azure disagree. Documented matches and
unsubstantiated leads belong in `observations`, not the running discrepancy tally.
Ledger validation does not establish Azuifer parity.

Run these stdlib-only checks with an active virtualenv's Python (or use `uv run`
for the audit scripts):

```sh
python scripts/audit-azure-recording-plan.py
python scripts/audit-wire-discrepancies.py
python scripts/audit-docs.py
python -m unittest discover -s scripts -p "test_*.py"
```

These run in CI on Linux and Windows, and on macOS at night. A newer push to a PR cancels
that PR's older checks only. The wire ledger audit and its tests
are also available through the [local pre-commit hooks](.pre-commit-config.yaml)
with `pre-commit run --all-files`.
