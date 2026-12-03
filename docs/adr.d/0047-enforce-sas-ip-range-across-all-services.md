# ADR-0047: Enforce SAS signed IP ranges (`sip`) across all five storage services

- **Status:** Accepted

## Context

Azure Storage Shared Access Signatures (Account SAS, Service SAS, and User Delegation SAS, from signed version `2015-04-05` onward) accept an optional `sip` field restricting accepted requests to a single IP address or an inclusive `start-end` IP range. Microsoft Learn's [Shared access signature error codes](https://learn.microsoft.com/en-us/rest/api/storageservices/sas-error-codes) specify `403 Forbidden` with `AuthorizationSourceIPMismatch` when the request originates from an IP outside `sip`, and `403 AuthenticationFailed` for malformed SAS fields.

Previously in Azuifer:

- `src/server.rs` served all five listeners with `axum::serve(listener, router)` without `into_make_service_with_connect_info::<SocketAddr>()`, so `ConnectInfo<SocketAddr>` was never populated in request extensions — causing even Blob and DFS to observe `client_ip = None` and skip `sip` enforcement.
- Queue (`crates/azuifer-queue/src/auth.rs`), Table (`crates/azuifer-table/src/auth.rs`), and FileREST (`crates/azuifer-files/src/auth.rs`) included `sip` in their strings-to-sign but never validated or enforced it at all.
- Malformed or reversed `sip` values (such as `sip=not-an-ip` or `sip=10.0.0.5-10.0.0.1`) were not distinguished from valid non-matching ranges when `client_ip` was absent.

## Decision and scope

### 1. One shared `sip` validator in `crates/azuifer-core/src/sas.rs`

- Add `sas::check_ip(sip: &str, client_ip: Option<IpAddr>) -> Result<()>` and `Sas::check_ip(&self, client_ip: Option<IpAddr>) -> Result<()>` in `crates/azuifer-core/src/sas.rs`, removing the Blob-only `ip_in_range` helper from `crates/azuifer-blob/src/blob/sas.rs`.
- Behavior:
  - Empty `sip` returns `Ok(())`.
  - Parse `sip` as either a single IP address or `start-end` (split on one `-`), canonicalizing IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d` -> `a.b.c.d`) via `IpAddr::to_canonical()`.
  - Reject unparseable addresses, extra `-` separators, mismatched address families (`IPv4-IPv6`), and reversed ranges (`end < start`) with `Error::AuthenticationFailed` (`403 AuthenticationFailed`), even when `client_ip` is `None`.
  - When `client_ip` is `Some(peer)`, canonicalize `peer` and return `Ok(())` if it equals the single IP or falls within `[start, end]` inclusively, or `Err(Error::SourceIpMismatch)` (`403 AuthorizationSourceIPMismatch`) otherwise.

### 2. Expose peer addresses on every listener (`crates/azuifer-core/src/sas.rs`, `src/server.rs`)

- Define a crate-local `sas::Peer(IpAddr)` connect-info type in `crates/azuifer-core/src/sas.rs` implementing `axum::extract::connect_info::Connected` for both `IncomingStream<'_, TcpListener>` and `IncomingStream<'_, TlsListener>` (solving Rust's orphan rule for `SocketAddr` on the custom `TlsListener`), plus `sas::peer_ip(&Parts) -> Option<IpAddr>` reading `ConnectInfo<Peer>` with a `ConnectInfo<SocketAddr>` fallback.
- Serve every storage listener (plain HTTP and TLS) in `src/server.rs` using `router.into_make_service_with_connect_info::<crate::sas::Peer>()`, and wire `into_make_service_with_connect_info::<SocketAddr>()` in `crates/azuifer-queue/src/lib.rs`'s in-process test server helper.

### 3. Enforce `sip` consistently across all five services

- **Blob and DFS (`crates/azuifer-blob/src/blob/sas.rs`, `src/server.rs`, `crates/azuifer-blob/src/dfs/mod.rs`):** call `self.sas.check_ip(connection.client_ip)?` in `Token::check_connection` (covering Account SAS, Service SAS, Stored Access Policy SAS, User Delegation SAS, and Blob copy-source SAS; `server.rs` and `dfs/mod.rs` extract `sas::peer_ip(parts)` and map `Error::SourceIpMismatch` to `403 AuthorizationSourceIPMismatch`, while `Error::AuthenticationFailed` maps to `403 AuthenticationFailed` on Blob and `403 AuthorizationFailure` on DFS).
- **Queue (`crates/azuifer-queue/src/auth.rs`, `crates/azuifer-queue/src/error.rs`):** extract `sas::peer_ip(parts)` in `queue::auth::authorize`, call `sas.check_ip(client_ip)?` on both Account SAS and Service SAS, and add `QueueError::SourceIpMismatch` (`403 AuthorizationSourceIPMismatch`).
- **Table (`crates/azuifer-table/src/lib.rs`, `crates/azuifer-table/src/auth.rs`, `crates/azuifer-table/src/error.rs`):** extract `sas::peer_ip(parts)` into `table::auth::Presented`, call `token.check_ip(request.client_ip)?` on both Account SAS and Service SAS, and add `Kind::AuthorizationSourceIPMismatch` (`403 AuthorizationSourceIPMismatch`).
- **FileREST (`crates/azuifer-files/src/lib.rs`, `crates/azuifer-files/src/auth.rs`, `crates/azuifer-files/src/ops.rs`, `crates/azuifer-files/src/ops/content.rs`, `crates/azuifer-files/src/error.rs`):** extract `sas::peer_ip(parts)` into `files::auth::Signed` and `files::ops::Context`, call `sas.check_ip(request.client_ip)` in `verify_sas` (for both Account SAS and Service SAS, and copy-source SAS verification), and add `Error::AuthorizationSourceIPMismatch` (`403 AuthorizationSourceIPMismatch`).

## Unverified until live Azure recording

- Microsoft Learn states that Azure Storage supports IPv4 addresses only for `sip`. Azuifer also allows IPv6 addresses (including `::1`) so IPv6-only loopback setups work locally while canonicalizing IPv4-mapped IPv6 addresses to IPv4.
- Live Azure's exact error code for a malformed/reversed `sip` (whether `AuthenticationFailed` across all five services or a different detail message) and exact `AuthorizationSourceIPMismatch` message formatting (Azure interpolates the caller IP `{SourceIP}`, whereas Azuifer returns a fixed message without echoing network addresses) are not yet verified by live recordings.

## Alternatives and consequences

- **Per-service IP parsing helpers** were rejected under the repository's "one concept, one implementation" rule; sharing `sas::check_ip` guarantees identical parsing, canonicalization, and range checks across all five services.
- **Ignoring `sip` when `client_ip` is `None` without validating syntax** was rejected so malformed or reversed `sip` tokens fail deterministically in unit tests as well as over TCP.
- Local tests that previously set an arbitrary non-loopback `sip` (for example `10.9.8.7`) and expected `200` now receive `403 AuthorizationSourceIPMismatch`, matching Azure.

## Verification criteria

- Unit tests in `crates/azuifer-core/src/sas.rs` verify single IPv4, IPv4 inclusive range bounds (low, mid, high, outside), IPv6, IPv4-mapped IPv6 canonicalization (`::ffff:127.0.0.1` matching `127.0.0.1`), reversed range, malformed IP, extra dash, and mixed address families.
- Failing-first HTTP integration tests across Blob (`tests/protocol/blob_http.rs`), DFS (`tests/protocol/dfs_http.rs`), Queue (`tests/protocol/queue_http.rs`), Table (`tests/protocol/table_http.rs`), and FileREST (`tests/protocol/files_http.rs`) verify that valid `sip=127.0.0.1` and `sip=127.0.0.0-127.0.0.255` succeed for Account SAS and Service SAS, non-matching `sip=203.0.113.10` and `sip=10.0.0.1-10.0.0.5` return `403 AuthorizationSourceIPMismatch`, and malformed/reversed `sip` returns `403 AuthenticationFailed` (`403 AuthorizationFailure` on DFS).
- `tests/tls_auth_http.rs` verifies User Delegation SAS `sip` enforcement over HTTPS (`TlsListener`).
