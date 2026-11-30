//! Path-style and host-style addressing for every service.
//!
//! `http://127.0.0.1:10000/{account}/{container}/{blob}` names the account in
//! the first path segment. `http://{account}.blob.localhost:10000/{container}/{blob}`
//! (and any `{account}.{service}.{domain}`, with `blob`, `queue`, `table`, `file`
//! or `dfs` as the service) names it in the host. Either way the rest of the
//! code sees the path-style form; Shared Key and SAS verification sign the path
//! exactly as sent, so only the logical path gains the account.

use crate::domain::AccountName;
use axum::http::request::Parts;

/// The authority a client addressed, from `Host` or an HTTP/2 `:authority`.
pub(crate) fn request_host(parts: &Parts) -> Option<&str> {
    parts
        .uri
        .authority()
        .map(|authority| authority.as_str())
        .or_else(|| {
            parts
                .headers
                .get("host")
                .and_then(|value| value.to_str().ok())
        })
}

/// The lowercased first label of a host-style authority for `service`, if the
/// authority is `{label}.{service}.{domain}`.
pub(crate) fn host_label(service: &str, host: Option<&str>) -> Option<String> {
    let host = host?;
    let name = if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next()?
    } else {
        host.split(':').next()?
    };
    let mut labels = name.split('.');
    let label = labels.next()?;
    if !labels.next()?.eq_ignore_ascii_case(service) || labels.next().is_none() {
        return None;
    }
    Some(label.to_ascii_lowercase())
}

/// The account named by a host-style authority for `service`, if it has that form.
pub(crate) fn host_account(service: &str, host: Option<&str>) -> Option<AccountName> {
    AccountName::parse(&host_label(service, host)?).ok()
}

/// The suffix of the read-only secondary endpoint of a geo-redundant account.
pub(crate) const SECONDARY: &str = "-secondary";

/// Like [`host_account`], and also the account of a `{account}-secondary` host.
pub(crate) fn host_account_or_secondary(service: &str, host: Option<&str>) -> Option<AccountName> {
    let label = host_label(service, host)?;
    AccountName::parse(label.strip_suffix(SECONDARY).unwrap_or(&label)).ok()
}

/// The path-style form of a request path, given the account from the host if any.
pub(crate) fn logical_path(host_account: Option<&AccountName>, path: &str) -> String {
    match host_account {
        Some(account) => format!("/{}{path}", account.as_str()),
        None => path.to_owned(),
    }
}

/// A resolved request address: logical path-style URI (with any `-secondary`
/// suffix removed from the account segment), host header when host-style, and
/// whether the request targeted the read-only `-secondary` endpoint.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Resolved<'a> {
    pub(crate) path: String,
    pub(crate) host: Option<&'a str>,
    pub(crate) secondary: bool,
}

/// Resolves host-style (`{account}[-secondary].{service}.{domain}`) or
/// path-style (`/{account}[-secondary]/...`) addressing for `service`.
#[cfg(test)]
pub(crate) fn resolve_endpoint<'a>(service: &str, parts: &'a Parts) -> Resolved<'a> {
    resolve_endpoint_with_host(service, parts, true)
}

/// Like [`resolve_endpoint`], disabling host-style account extraction when
/// `allow_host_style` is `false` (Azurite `--disableProductStyleUrl`, ADR-0061).
pub(crate) fn resolve_endpoint_with_host<'a>(
    service: &str,
    parts: &'a Parts,
    allow_host_style: bool,
) -> Resolved<'a> {
    if allow_host_style {
        let host = request_host(parts);
        if let Some(label) = host_label(service, host) {
            let (name, secondary) = label
                .strip_suffix(SECONDARY)
                .map_or((label.as_str(), false), |primary| (primary, true));
            if let Ok(account) = AccountName::parse(name) {
                return Resolved {
                    path: logical_path(Some(&account), parts.uri.path()),
                    host,
                    secondary,
                };
            }
        }
    }
    let raw = parts.uri.path();
    if let Some(rest) = raw.strip_prefix('/') {
        let (first, tail) = rest
            .split_once('/')
            .map_or((rest, None), |(a, b)| (a, Some(b)));
        if let Some(primary) = first.strip_suffix(SECONDARY)
            && let Ok(account) = AccountName::parse(primary)
        {
            let path = match tail {
                Some(tail) => format!("/{}/{tail}", account.as_str()),
                None => format!("/{}", account.as_str()),
            };
            return Resolved {
                path,
                host: None,
                secondary: true,
            };
        }
    }
    Resolved {
        path: raw.to_owned(),
        host: None,
        secondary: false,
    }
}

/// The account a request addresses on `service`, stripping any `-secondary` suffix
/// on either a host-style authority or a path-style first segment.
#[cfg(test)]
pub(crate) fn account_of_or_secondary(service: &str, parts: &Parts) -> Option<AccountName> {
    account_of_or_secondary_with_host(service, parts, true)
}

/// Like [`account_of_or_secondary`], skipping host-style account lookup when
/// `allow_host_style` is `false`.
pub(crate) fn account_of_or_secondary_with_host(
    service: &str,
    parts: &Parts,
    allow_host_style: bool,
) -> Option<AccountName> {
    let host_match =
        allow_host_style.then(|| host_account_or_secondary(service, request_host(parts)));
    host_match.flatten().or_else(|| {
        let first = parts.uri.path().trim_start_matches('/').split('/').next()?;
        let first = first.strip_suffix(SECONDARY).unwrap_or(first);
        AccountName::parse(first).ok()
    })
}

/// For a path-style `-secondary` URI (`/{account}-secondary...`), returns the
/// equivalent primary-account path (`/{account}...`) so Shared Key verification
/// accepts clients that sign either path form (ADR-0051).
pub(crate) fn primary_signing_path(account: &AccountName, raw_path: &str) -> Option<String> {
    let prefix = format!("/{}{SECONDARY}", account.as_str());
    let rest = raw_path.strip_prefix(&prefix)?;
    if rest.is_empty() || rest.starts_with('/') {
        Some(format!("/{}{rest}", account.as_str()))
    } else {
        None
    }
}

/// The request path in path-style form for `service`, and the host when the
/// request used host-style addressing.
pub(crate) fn resolve<'a>(service: &str, parts: &'a Parts) -> (String, Option<&'a str>) {
    let host = request_host(parts);
    match host_account(service, host) {
        Some(account) => (logical_path(Some(&account), parts.uri.path()), host),
        None => (parts.uri.path().to_owned(), None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account(service: &str, host: &str) -> Option<String> {
        host_account(service, Some(host)).map(|account| account.as_str().to_owned())
    }

    #[test]
    fn host_style_names_the_account_before_the_service_label() {
        assert_eq!(
            account("blob", "devstoreaccount1.blob.localhost:10000").as_deref(),
            Some("devstoreaccount1")
        );
        assert_eq!(
            account("blob", "myacct.blob.core.windows.net").as_deref(),
            Some("myacct")
        );
        for service in ["queue", "table", "file", "dfs"] {
            let host = format!("acct1.{service}.localhost:10001");
            assert_eq!(account(service, &host).as_deref(), Some("acct1"));
            assert_eq!(account("blob", &host), None);
        }
        assert_eq!(account("blob", "127.0.0.1:10000"), None);
        assert_eq!(account("blob", "localhost:10000"), None);
        assert_eq!(account("blob", "acct.queue.localhost"), None);
        assert_eq!(account("blob", "blob.localhost"), None);
        assert_eq!(account("blob", "[::1]:10000"), None);
        assert_eq!(
            account("blob", "UPPER.BLOB.localhost").as_deref(),
            Some("upper")
        );
        assert_eq!(account("blob", "not-an-account.blob.localhost"), None);
        assert!(host_account("blob", None).is_none());
    }

    #[test]
    fn host_labels_keep_the_secondary_suffix() {
        assert_eq!(
            host_label("table", Some("Acct-secondary.table.localhost:1")).as_deref(),
            Some("acct-secondary")
        );
        assert_eq!(
            host_label("queue", Some("acct-secondary.table.localhost")),
            None
        );
    }

    #[test]
    fn logical_paths_prefix_the_account_only_for_host_style() {
        let account = AccountName::parse("acct1").unwrap();
        assert_eq!(logical_path(Some(&account), "/c/b"), "/acct1/c/b");
        assert_eq!(logical_path(Some(&account), "/"), "/acct1/");
        assert_eq!(logical_path(None, "/acct1/c"), "/acct1/c");
    }

    #[test]
    fn resolve_reads_the_host_header_or_the_authority() {
        let parts = |uri: &str, host: Option<&str>| {
            let mut request = axum::http::Request::builder().uri(uri);
            if let Some(host) = host {
                request = request.header("host", host);
            }
            request.body(()).unwrap().into_parts().0
        };
        let styled = parts("/q/messages", Some("acct1.queue.localhost:10001"));
        assert_eq!(
            resolve("queue", &styled),
            (
                "/acct1/q/messages".to_owned(),
                Some("acct1.queue.localhost:10001")
            )
        );
        let styled = parts("http://acct1.queue.localhost:10001/q", None);
        assert_eq!(
            resolve("queue", &styled),
            ("/acct1/q".to_owned(), Some("acct1.queue.localhost:10001"))
        );
        let plain = parts("/acct1/q", Some("127.0.0.1:10001"));
        assert_eq!(resolve("queue", &plain), ("/acct1/q".to_owned(), None));
        let other = parts("/acct1/q", Some("acct1.table.localhost:10001"));
        assert_eq!(resolve("queue", &other), ("/acct1/q".to_owned(), None));
    }

    #[test]
    fn resolve_endpoint_handles_host_and_path_style_secondary() {
        let parts = |uri: &str, host: Option<&str>| {
            let mut request = axum::http::Request::builder().uri(uri);
            if let Some(host) = host {
                request = request.header("host", host);
            }
            request.body(()).unwrap().into_parts().0
        };
        let host_sec = parts("/q/messages", Some("acct1-secondary.queue.localhost:10001"));
        assert_eq!(
            resolve_endpoint("queue", &host_sec),
            Resolved {
                path: "/acct1/q/messages".into(),
                host: Some("acct1-secondary.queue.localhost:10001"),
                secondary: true,
            }
        );
        assert_eq!(
            account_of_or_secondary("queue", &host_sec)
                .as_ref()
                .map(AccountName::as_str),
            Some("acct1")
        );

        let path_sec = parts("/acct1-secondary/acct1/blob.txt", Some("127.0.0.1:10000"));
        assert_eq!(
            resolve_endpoint("blob", &path_sec),
            Resolved {
                path: "/acct1/acct1/blob.txt".into(),
                host: None,
                secondary: true,
            }
        );
        assert_eq!(
            account_of_or_secondary("blob", &path_sec)
                .as_ref()
                .map(AccountName::as_str),
            Some("acct1")
        );

        let path_root = parts("/acct1-secondary", Some("127.0.0.1:10001"));
        assert_eq!(
            resolve_endpoint("queue", &path_root),
            Resolved {
                path: "/acct1".into(),
                host: None,
                secondary: true,
            }
        );

        let acct = AccountName::parse("acct1").unwrap();
        assert_eq!(
            primary_signing_path(&acct, "/acct1-secondary/q").as_deref(),
            Some("/acct1/q")
        );
        assert_eq!(
            primary_signing_path(&acct, "/acct1-secondary").as_deref(),
            Some("/acct1")
        );
        assert_eq!(primary_signing_path(&acct, "/acct1/q"), None);
        assert_eq!(primary_signing_path(&acct, "/acct1-secondaryextra/q"), None);
    }
}
