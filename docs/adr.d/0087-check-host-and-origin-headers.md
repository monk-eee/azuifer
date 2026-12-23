# ADR-0087: Check the Host and Origin headers

- **Status:** Proposed

## Context

Azuifer listens on loopback by default, which keeps other machines out. It did not look at the `Host` or `Origin` a request carries, on any listener. The admin listener can reset data, restore checkpoints, inject faults and move the clock, so it should only act on requests that are addressed to it and do not come from another website.

## Decision and scope

**Admin listener.** `Host` must be `localhost`, a loopback address or a name given with `--allow-admin-host`. A listener that isn't bound to loopback is there for other containers or machines, so it also answers to IP addresses, names without a dot, and names under `.localhost`, `.internal`, `.local` and `.invalid`, which cannot be published in the public DNS. If there is an `Origin`, it must be the listener's own address. `/healthz` and `/readyz` skip the `Host` rule when there is no `Origin`, because container probes use a service name or an address of their own. The test clock's routes on the Blob listener follow this rule too. This is the policy that `azuniverse-runtime` is preparing for every product; Azuifer switches to the shared code once it is published.

**Storage listeners.** Clients address storage by account and container names, so the rule is wider. Accepted are IP addresses, names without a dot (a container or Compose service), the private names above and `.home.arpa`, `*.core.windows.net`, and names given with `--allow-host`, which also takes `*.domain`. `Origin` is not checked: browser applications use the storage CORS rules, and Azure also carries out a signed request from any origin and only withholds the CORS headers.

A missing or repeated `Host` is refused on both. Refusals are 403 and name the flag. On the storage listeners the code is `AuthorizationFailure`, which Azure uses when its firewall refuses a request.

Both flags can be repeated, and have an environment variable (`AZUIFER_ALLOW_HOST`, `AZUIFER_ALLOW_ADMIN_HOST`) and a TOML key that take a comma-separated list.

## Alternatives and consequences

- **Loopback names only on every admin listener.** Compose services and metrics scrapers would each need a flag, although no website can have such a name.
- **Refuse a foreign `Origin` on the storage listeners.** This breaks browser applications that Azure accepts. The public development key works from a page as it does from any other client; the documentation says so.
- **A switch that turns the check off.** `*.domain` covers proxies and tunnels without giving up the rule.

Callers that use a public name need a flag, for example storage clients with a custom domain. So does anything that reaches a loopback-bound admin listener by another name. This isn't authentication; a local program can send any header.

## Verification criteria

- Every admin route refuses a foreign or `null` `Origin` and a foreign `Host`, and the state is unchanged.
- Each storage service refuses a correctly signed request to an unknown public name and creates nothing.
- The SDK, Azure CLI and AzCopy suites, container probes and host-style addresses pass without a flag.
