# ADR-0089: Authenticate the admin listener

- **Status:** Accepted

## Context

[ADR-0087](0087-check-host-and-origin-headers.md) protects browser access to the
admin API, but Host and Origin are not credentials. The admin API can inspect
requests and change or restore local state. Azuniverse 0.4.0 supplies shared
admin binding, token lifecycle and client behavior, and its host now authenticates
discovery registration.

## Decision

- Use the exact published Azuniverse 0.4.0 crates. Match their runtime, HTTP and
  SQLite dependency types without changing Azuifer's Azure Storage contracts.
- Require the shared admin bearer token on every admin route except `/healthz`
  and `/readyz`, and on the existing test-clock routes on the Blob listener.
  Keep Host and Origin checks, early-response body handling, and the existing
  loopback-only constraints on the test clock and fault injection.
- A non-loopback data bind leaves the admin listener on loopback by default.
  `--admin-bind same` explicitly shares the data bind. Azurite mode still keeps
  admin on loopback. `status` and `doctor` use the configured listener and token.
- `--admin-token-file` takes precedence over either `AZUIFER_ADMIN_TOKEN` or
  `AZUIFER_ADMIN_TOKEN_FILE`; setting both variables without the flag is an
  error. Without an explicit source, a persistent run keeps its private
  `admin-token` in the data directory, and an in-memory run uses a private
  temporary file. Report the file path, not its contents. Startup refuses
  invalid credentials rather than substituting a new one.
- Registration with a supervising Azuniverse host remains loopback-only and
  best-effort. Use the host's credential for registration and deregistration,
  and supply Azuifer's own credential only in the private registration request.

## Consequences and verification

Admin scripts and metrics scrapers must supply a token. Readiness probes and
Azure SDK credentials do not change, and stored user data needs no migration.
Verify both bind choices, token source precedence and lifecycle, authenticated
and refused admin calls, the uncredentialed probes, authenticated registration
with the published host, and normal Azure data-plane SDK calls.

Accepted on 2026-12-31: the implementing change [#335](https://github.com/monk-eee/azuifer/pull/335) merged and shipped in
[v0.7.0](https://github.com/monk-eee/azuifer/releases/tag/v0.7.0). The published release passes the authenticated
[Release smoke](https://github.com/monk-eee/azuifer/actions/runs/52865552353) on Linux, macOS and Windows, and
[#337](https://github.com/monk-eee/azuifer/pull/337) taught that smoke to send the admin token.
