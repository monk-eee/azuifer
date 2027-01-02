# Security policy

## Private reporting

Use [GitHub's private vulnerability reporting form](https://github.com/monk-eee/azuifer/security/advisories/new) for suspected vulnerabilities in Azuifer. Do not disclose a security issue in a public issue or pull request. Describe the affected component or revision, the observed impact, and the minimum information needed to reproduce it with synthetic data. Remove keys, tokens, SAS query strings, and identifying data from attachments.

## Scope and support

Azuifer is for local development and testing, not for direct exposure to an untrusted network. Releases are listed on the [releases page](https://github.com/monk-eee/azuifer/releases). Report issues in other products to their respective maintainers.

## External copy sources

External copies are off by default. Allow only the sources your test needs; an exact address can grant access to a private service. Equivalent IPv6 spellings match the same address, but an explicit port must still match. The configured fetch timeout covers name resolution and the response transfer. See the [external copy decision](docs/adr.d/0024-fetch-external-copy-sources-only-from-allowlisted-hosts.md).

## Host names and websites

Listeners bind to loopback by default and check the `Host` header; the admin listener also refuses requests from other websites. That is not authentication: any local program can use the admin API, and anyone with an account key, including the public development key, can use the storage listeners. The storage listeners accept requests from websites, as Azure does. With the public development key, any website you visit can add queue messages and table rows, and with a CORS rule for `*` it can read, overwrite and delete everything. Set `AZUIFER_ACCOUNT_KEY` for data that matters, and never combine the public key with a `*` rule. Add names with `--allow-host` and `--allow-admin-host` only if you control them. See the [decision](docs/adr.d/0087-check-host-and-origin-headers.md).

## Release verification

The [release workflow](.github/workflows/release.yml) checks that the SPDX SBOM includes every registry package and version pinned in `Cargo.lock` before creating `SHA256SUMS`. See the [release guide](docs/releases.md) for verifying checksums and signed build provenance. GitHub attestations are not operating-system code signatures.
