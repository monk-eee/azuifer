# ADR-0065: `azuifer init` configuration scaffolder

- **Status:** Accepted

## Context

[ADR-0043](0043-per-account-toml-configuration.md) and [ADR-0062](0062-declarative-startup-resource-seeding.md) gave `azuifer.toml` accounts, per-account `hns`, `versioning` and `services`, and startup seeding. The format is strict (`deny_unknown_fields`, a Shared Key is required for every `[[accounts]]` entry), so a new user must read two ADRs to write a file that loads. There is also no way to produce a starter file from a script or a CI step.

## Decision and scope

Add `azuifer init`, which writes a commented starter configuration.

```sh
azuifer init [--out <path>] [--force] [--hns] [--versioning] [--seed]
```

- **`--out <path>`** defaults to `azuifer.toml` in the current directory. `--out -` writes the file to standard output and nothing else, so it can be piped.
- **No overwrite by default.** The file is created with `create_new`, so an existing file (or a file that appears between the check and the write) is refused with a non-zero exit and a message that names the path and `--force`. `--force` replaces the file. A missing parent directory, or a directory in place of the file, is an ordinary error. Nothing is created in either case.
- **Plain file, no side effects.** `init` reads no configuration, starts no listener and creates no data directory. It accepts Azuifer's global options only because clap shares them across subcommands, and ignores them.
- **Settings.** The file sets loopback binding (`bind = "127.0.0.1"`), the default ports, a persistent `location`, and `skip_api_version_check = true` (the README quickstart's setting, which SDKs newer than the `2023-11-03` baseline need). Everything else appears only as a commented example of a documented key, so the generated file never enables a feature the user did not ask for.
- **Accounts.** With none of `--hns`, `--versioning` or `--seed`, the file has no `[[accounts]]` entry and the built-in `devstoreaccount1` account applies. With any of them it declares `devstoreaccount1` with the public development Shared Key, because per-account switches live on `[[accounts]]` and an entry needs a key. `--hns` sets `hns = true`, `--versioning` sets `versioning = true`, and `--seed` adds one example each of `containers`, `queues`, `tables` and `shares` (ADR-0062).
- **The public key stays loopback-only.** The comment above it says so, and the file keeps [ADR-0006](0006-default-to-local-only.md)'s boundary: with a non-loopback `bind` Azuifer refuses it. The comment shows how to keep the account and change the key: set `AZUIFER_ACCOUNT_KEY` (the account name defaults to `devstoreaccount1`) ([ADR-0043](0043-per-account-toml-configuration.md)), which replace only that account's keys and keep its seeds.
- **Validity is a tested invariant.** Every flag combination, written to a file or to standard output, must pass `azuifer config validate --config <path>`.

## Alternatives and consequences

- **Generate a random key.** Rejected: it needs a random source the CLI does not otherwise have (the project adds no dependencies for this), and a generated secret in a file invites committing it. The public key plus the loopback rule is the existing development contract.
- **Interactive prompts.** Rejected: the command is meant for scripts, CI and containers.
- **Merge into an existing file.** Rejected: rewriting a user's TOML loses comments and ordering. `--force` replaces it whole.
- **Consequence:** the file must stay in step with the accepted keys. The validity test catches a key that is renamed or removed.

## Not verified

- Nothing here is Azure behavior, so no conformance manifest or recording-plan row changes.

## Verification criteria

- `tests/runtime/cli_commands/init.rs` runs the real binary for all eight flag combinations to a file and to standard output and validates each result with `config validate`; checks refusal without `--force`, replacement with it, a missing parent directory, a directory in place of the file, and that nothing but TOML reaches standard output with `--out -`.
- Unit tests in `src/commands/init.rs` load every combination through `Config::load` and check the seeded resources and `hns`/`versioning` switches.
