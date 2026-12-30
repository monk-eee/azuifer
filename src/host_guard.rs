//! Which `Host`, and on the admin listener which `Origin`, a request may carry (ADR-0087).
//!
//! This is not authentication: a local program can send whatever it likes.
//!
//! The admin rule comes from `azuniverse-runtime`, which all products share. The rule for the storage
//! listeners is Azuifer's own, because it knows how clients address storage accounts.

use crate::{
    config::{Config, Service},
    error::{AppError, Result, ensure},
};
use axum::{
    Router,
    extract::{Request, State},
    http::{
        HeaderMap, HeaderValue, Method, StatusCode, Uri,
        header::{CONTENT_TYPE, HOST},
    },
    middleware::{self, Next},
    response::{IntoResponse as _, Response},
};
use azuifer_core::{
    cors::AnySite,
    faults::{FaultSpec, error_response},
};
use azuniverse_runtime::{AdminAccess, AdminAuth, AdminRefusal, AllowedHost};
use std::{
    net::{Ipv4Addr, Ipv6Addr},
    sync::{Arc, Once},
};

/// Names under which nobody can publish an address in the public DNS.
const PRIVATE_SUFFIXES: [&str; 5] = [".localhost", ".internal", ".local", ".test", ".invalid"];
/// What the storage listeners accept besides: home networks (RFC 8375), and Azure's own storage
/// domain, where only Azure can publish.
const DATA_SUFFIXES: [&str; 2] = [".home.arpa", ".core.windows.net"];

const DATA_HOST: &str = "Azuifer does not answer to the name in the Host header. To use a name you trust, start Azuifer with --allow-host NAME.";

/// Names given in `--allow-host`. An entry is an exact name or `*.domain`.
#[derive(Clone, Default)]
pub(crate) struct Names(Vec<String>);

impl Names {
    pub(crate) fn parse(entries: &[String]) -> Result<Self> {
        let mut names = Vec::new();
        for entry in entries.iter().map(|entry| entry.trim()) {
            if entry.is_empty() {
                continue;
            }
            ensure!(
                is_name(entry.strip_prefix("*.").unwrap_or(entry)),
                "allow-host `{entry}` is not a host name: leave out the scheme, port and path"
            );
            names.push(entry.trim_start_matches('*').to_ascii_lowercase());
        }
        Ok(Self(names))
    }

    /// `name` must be in lower case.
    fn contain(&self, name: &str) -> bool {
        self.0
            .iter()
            .any(|entry| name == entry || (entry.starts_with('.') && name.ends_with(entry)))
    }
}

fn is_name(name: &str) -> bool {
    name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
}

/// The one name and port the client addressed. HTTP/2 and absolute-form requests carry them in the
/// URI; a `Host` header must then agree.
fn target<'a>(uri: &'a Uri, headers: &'a HeaderMap) -> Option<(&'a str, u16)> {
    let mut hosts = headers.get_all(HOST).iter();
    let header = match hosts.next() {
        Some(value) => Some(split_authority(value.to_str().ok()?)?),
        None => None,
    };
    if hosts.next().is_some() {
        return None;
    }
    let Some(authority) = uri.authority() else {
        return header;
    };
    let addressed = split_authority(authority.as_str())?;
    header
        .is_none_or(|(name, port)| name.eq_ignore_ascii_case(addressed.0) && port == addressed.1)
        .then_some(addressed)
}

/// Splits `name[:port]`. The name keeps any user info, so it matches nothing.
fn split_authority(value: &str) -> Option<(&str, u16)> {
    let end = if value.starts_with('[') {
        value.find(']')? + 1
    } else {
        value.find(':').unwrap_or(value.len())
    };
    let (name, rest) = value.split_at_checked(end)?;
    if rest.is_empty() {
        return Some((name, 80));
    }
    let digits = rest.strip_prefix(':')?;
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = digits.parse().ok().filter(|port| *port != 0)?;
    Some((name, port))
}

fn ipv6(name: &str) -> Option<Ipv6Addr> {
    name.strip_prefix('[')?.strip_suffix(']')?.parse().ok()
}

/// Whether `name`, in lower case, is an IP address, has no dots (a container or Compose service) or
/// is private. No website can have such a name.
fn is_private(name: &str) -> bool {
    ipv6(name).is_some()
        || is_name(name)
            && (!name.contains('.')
                || name.parse::<Ipv4Addr>().is_ok()
                || PRIVATE_SUFFIXES.iter().any(|suffix| name.ends_with(suffix)))
}

/// The admin rule with the names given in `--allow-admin-host`.
pub(crate) fn admin_access(entries: &[String]) -> Result<AdminAccess> {
    let mut hosts = Vec::new();
    for entry in entries.iter().map(|entry| entry.trim()) {
        if !entry.is_empty() {
            let host = entry.parse::<AllowedHost>();
            hosts.push(
                host.map_err(|error| {
                    AppError::new(format!("allow-admin-host `{entry}`: {error}"))
                })?,
            );
        }
    }
    Ok(AdminAccess::new().allow_hosts(hosts))
}

/// Checks every admin request, including those for unknown paths, before it is routed.
pub(crate) fn protect_admin(router: Router, access: AdminAccess, auth: AdminAuth) -> Router {
    router.layer(middleware::from_fn_with_state(
        Arc::new(AdminGuard { access, auth }),
        |State(guard): State<Arc<AdminGuard>>, request: Request, next: Next| {
            // A refused client may still be sending its body.
            azuifer_core::wire::drain_unread_body(request, move |request| async move {
                match guard.refusal(&request, true) {
                    Some(refusal) => refusal,
                    None => next.run(request).await,
                }
            })
        },
    ))
}

struct AdminGuard {
    access: AdminAccess,
    auth: AdminAuth,
}

impl AdminGuard {
    fn refusal(&self, request: &Request, authenticate: bool) -> Option<Response> {
        if let Err(refusal) = self.access.check(request.uri(), request.headers()) {
            return Some(admin_refusal(refusal));
        }
        if !authenticate {
            return None;
        }
        self.auth
            .check(request.uri().path(), request.headers())
            .err()
            .map(|refusal| refusal.into_response().map(axum::body::Body::from))
    }
}

fn admin_refusal(refusal: AdminRefusal) -> Response {
    let json = [(CONTENT_TYPE, "application/json")];
    (StatusCode::FORBIDDEN, json, refusal.to_json()).into_response()
}

/// Whether a storage listener answers to `name`: a private or Azure name, or one the user added.
/// `Origin` is left to the storage CORS rules, as in Azure.
fn is_data_host(name: &str, names: &Names) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    is_private(&name)
        || is_name(&name)
            && (DATA_SUFFIXES.iter().any(|suffix| name.ends_with(suffix)) || names.contain(&name))
}

struct DataGuard {
    names: Names,
    admin: Arc<AdminGuard>,
    service: Service,
    version: HeaderValue,
    public_key: bool,
    test_clock: bool,
}

/// Guards one storage listener, and deals with bodies that were not read when the answer is known
/// (`wire::drain_unread_body`). The test clock, which also answers on the Blob listener, keeps the
/// admin rule there.
pub(crate) fn attach(
    router: Router,
    service: Service,
    version: HeaderValue,
    config: &Config,
    admin: &AdminAccess,
    auth: &AdminAuth,
) -> Router {
    let guard = Arc::new(DataGuard {
        names: config.data_hosts.clone(),
        admin: Arc::new(AdminGuard {
            access: admin.clone(),
            auth: auth.clone(),
        }),
        service,
        version,
        public_key: config.public_dev_key,
        test_clock: config.test_clock,
    });
    // One layer for both, because axum copies every inner layer for each layer of each request.
    router.layer(middleware::from_fn_with_state(
        guard,
        |State(guard): State<Arc<DataGuard>>, request: Request, next: Next| {
            azuifer_core::wire::drain_unread_body(request, move |request| {
                check(guard, request, next)
            })
        },
    ))
}

async fn check(guard: Arc<DataGuard>, request: Request, next: Next) -> Response {
    let (uri, headers) = (request.uri(), request.headers());
    if uri.path().starts_with("/_azuifer/") {
        if let Some(refusal) = guard.admin.refusal(&request, guard.test_clock) {
            return refusal;
        }
    } else if !target(uri, headers).is_some_and(|(name, _)| is_data_host(name, &guard.names)) {
        // What Azure answers when the storage firewall refuses a request.
        let fault = FaultSpec::new(StatusCode::FORBIDDEN, "AuthorizationFailure", DATA_HOST);
        return error_response(
            guard.service,
            request.method() == Method::HEAD,
            headers
                .get("x-ms-client-request-id")
                .filter(|value| value.as_bytes().len() <= 1024),
            (&guard.version, std::time::SystemTime::now()),
            &fault,
        );
    }
    let response = next.run(request).await;
    // A CORS rule can come from a client or an earlier run; what it answers shows it either way.
    if guard.public_key && response.extensions().get::<AnySite>().is_some() {
        static WARNED: Once = Once::new();
        WARNED.call_once(|| {
            azuifer_core::observability::record(
                azuifer_core::observability::DevKeyAnyOriginEvent {
                    service: guard.service.name(),
                },
            );
        });
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(entries: &[&str]) -> Result<Names> {
        let entries: Vec<_> = entries.iter().map(|entry| (*entry).to_owned()).collect();
        Names::parse(&entries)
    }

    fn headers(values: &[(&'static str, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in values {
            headers.append(*name, HeaderValue::from_str(value).unwrap());
        }
        headers
    }

    #[test]
    fn a_data_listener_answers_to_local_private_and_azure_names_only() {
        let extra = names(&["storage.example.com", "*.example.org", ""]).unwrap();
        for (host, accepted) in [
            ("127.0.0.1", true),
            ("192.168.1.20", true),
            ("[fd00::1]", true),
            ("localhost", true),
            ("LOCALHOST", true),
            ("azuifer", true),
            ("azuifer_1", true),
            ("account.blob.localhost", true),
            ("host.docker.internal", true),
            ("azuifer.default.svc.cluster.local", true),
            ("azuifer.default.svc.cluster.local.", true),
            ("account.blob.core.windows.net", true),
            ("Storage.Example.com", true),
            ("account.blob.example.org", true),
            ("example.org", false),
            ("other.example.com", false),
            ("x.storage.example.com", false),
            ("azuifer.test", true),
            ("devstoreaccount1.example.com", false),
            ("account.blob.core.windows.net.example.com", false),
            ("core.windows.net", false),
            ("notcore.windows.net", false),
            ("localhost.example.com", false),
            ("127.0.0.1.example.com", false),
            ("user@127.0.0.1", false),
            ("[::1", false),
            ("", false),
            (".", false),
            ("a..localhost", false),
        ] {
            assert_eq!(is_data_host(host, &extra), accepted, "{host}");
        }
    }

    #[test]
    fn a_request_must_name_exactly_one_host() {
        let own = ("host", "127.0.0.1:10000");
        let path = Uri::from_static("/account");
        let absolute = Uri::from_static("http://127.0.0.1:10000/account");
        for (uri, values, named) in [
            (&path, vec![own], true),
            (&path, vec![("host", "127.0.0.1")], true),
            (&path, vec![], false),
            (&path, vec![own, own], false),
            (&path, vec![("host", "127.0.0.1:")], false),
            (&path, vec![("host", "127.0.0.1:0")], false),
            (&path, vec![("host", "127.0.0.1:99999")], false),
            (&path, vec![("host", "[::1]x")], false),
            (&absolute, vec![], true),
            (&absolute, vec![own], true),
            (&absolute, vec![("host", "other.example:10000")], false),
        ] {
            let headers = headers(&values);
            assert_eq!(target(uri, &headers).is_some(), named, "{uri} {values:?}");
        }
    }

    #[test]
    fn an_added_name_is_a_plain_host_name() {
        for bad in ["*", "http://a", "a:1", "a/b", "-a", "a b", "*.*.a", "a..b"] {
            assert!(names(&[bad]).is_err(), "{bad}");
            assert!(admin_access(&[bad.to_owned()]).is_err(), "{bad}");
        }
        assert!(admin_access(&["*.a".to_owned()]).is_err());
        assert!(admin_access(&["a".to_owned(), String::new()]).is_ok());
    }
}
