# ADR-0043: Configure hierarchical namespace, versioning and services per account

- **Status:** Accepted

## Context

[Spec §5](../specs/azuifer.md) says each account configures its name, its Shared Keys, its enabled services, hierarchical namespace (HNS) and versioning, and that rotating a key does not discard stored data. Before this record a `[[accounts]]` entry held only `name` and `keys`. HNS and versioning came from two process-wide lists (`--hns-accounts`, `--versioning-accounts`), and every account was served by every running service. A test or a Compose file that wants one account with a namespace, one with versioning, and one that only has queues had to spread that across three settings, and could not say "this account has no Blob service".

Key rotation was already supported by two keys per account and verified only in unit form. Verifying it against all four data services across real restarts is part of this change.

## Decision and scope

- **Three optional fields on `[[accounts]]`**, with `deny_unknown_fields` kept, so a typo is an error and an existing `name` + `keys` file means exactly what it did:
  - `hns = true|false` (default `false`) enables the hierarchical namespace.
  - `versioning = true|false` (default `false`) enables Blob versioning.
  - `services = ["blob", "dfs", ...]` limits the account to those services. Omitting it means every service the process runs.
- **Union with the lists.** An account has a namespace if it is named in `--hns-accounts` (or `AZUIFER_HNS_ACCOUNTS`, or TOML `hns_accounts`) **or** sets `hns = true`; versioning likewise. Naming an account in both is not a duplicate. The lists keep their own checks (a name must be a configured account, and may appear once), and their error text is unchanged.
- **Validation at startup and `config validate`:** `services` must be a non-empty list of known names (`blob`, `queue`, `table`, `dfs`, `file`) with no repeats, and the error names the account. An account that lists `dfs` must have a namespace after the union, because Data Lake runs on it. Keys keep their rules (one or two Base64 keys of 32 to 64 bytes, the public development key only on loopback), and account names stay unique.
- **A service not enabled for an account answers as an unknown account.** One middleware, `src/account_guard.rs`, is attached to each storage listener beside fault injection and only when some account lists `services`. It reads the account from the host (`{account}.{service}.{domain}`, including `-secondary`) or the first path segment, which is what every service already does, and for an account that is configured but not enabled on that listener it answers `403` with that service's own unknown-account code and text (`AuthenticationFailed` for Blob, Queue, Table and Files; `AuthorizationFailure` for Data Lake), in that service's format (XML, or JSON for Data Lake and Table). A request that names no configured account passes on unchanged, as do the Blob test-clock endpoint and static-website hosts (`{account}.web.…`), whose path begins with a container.
  The refusal is identical to the answer for an account that does not exist, so a client without the key cannot learn which accounts exist or what they enable. No service's authentication or storage code changed for this: the guard is one place, outside every service.
- **Copy sources follow the same rule.** A Blob copy source (`blob_copy`) and a Files copy or range source (`files`) in another account are readable only if that account is enabled on that service, so a copy cannot reach through a service the operator turned off. The answer is the existing `CopySourceDenied` / `CopySourceNotAuthorized`.
- **An environment key replaces only the keys.** `AZUIFER_ACCOUNT_KEY` (with `AZUIFER_ACCOUNT_NAME`) used to drop the whole `[[accounts]]` entry of that name. It now replaces that entry's keys and keeps its `hns`, `versioning` and `services`; with no such entry it adds one as before.
- **Status without secrets.** `GET /status` gains `accounts`, a list sorted by name of `{name, hns, versioning, services}`, where `services` is what actually answers for the account: its list or all running services, limited to those running, with Data Lake only for an account that has a namespace. `azuifer status` prints one line per account. No key and no key count appears anywhere in status, in `config validate` errors, or in logs.
- **Key rotation (Spec §5).** An account takes one or two keys. The documented rotation is `[k1]`, then `[k1, k2]`, then `[k2]`. Both keys authenticate while both are configured, a key that is dropped is refused with `403`, and stored data is untouched because it never depended on a key.

## Unverified

- Azure has no equivalent of an account whose Blob or Queue service is disabled on a running endpoint, so the choice to answer as an unknown account is a design decision, not a recorded Azure behavior, and no recording-plan row is added. The conformance manifests are unchanged.
- Whether a client expects a more specific code (`AccountIsDisabled` exists in Azure's error list for a disabled account) is not known; see the alternative below.

## Alternatives and consequences

- **`403 AccountIsDisabled`** would tell an operator more, but it confirms to anyone who can reach the port that the account exists, and it needs an authenticated answer, which means touching every service's authentication. Answering as an unknown account keeps one place and leaks nothing.
- **Rejecting `services` entries for a service the process does not run** was not done, so one configuration can be reused under `--services blob` and `--services blob,queue`. The status reports only what is running.
- **Checking the limit in each service's authentication** was rejected: five places, two of them in the Blob and Data Lake code other work is changing, and a Data Lake path that shares Blob's authentication.
- A per-account quota, persistence backend and fault profile (also named in Spec §5) are not part of this record.

## Verification criteria

- Unit tests in `src/config.rs` cover parsing (defaults, all three fields, unknown fields and wrong types), account uniqueness and key rules, every `services` rejection naming the account, and the Data Lake namespace rule.
- `tests/runtime/ops_http/accounts.rs` starts one process with three accounts of different profiles and checks, on all five services, that each account works where it is enabled and is refused where it is not with the same status, code and text as an unknown account; that a host-style request is limited the same way; that status lists capabilities and never a key; that the lists and the flags union; that a copy cannot read through a disabled Blob service; and that the data written with `[k1]` in Blob, Queue, Table and Files is read with `k1` and `k2` under `[k1, k2]`, and with only `k2` under `[k2]`, where `k1` is refused with `403`.
- `tests/runtime/cli_commands/accounts.rs` covers `config validate` for each rejection, the environment-key rule, and `azuifer status` output.
