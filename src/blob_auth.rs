//! Blob request authentication: Shared Key, Shared Key Lite, SAS, and
//! anonymous access (ADR-0011, ADR-0019).
//!
//! Credentials are verified before the operation is parsed, so a bad signature
//! never reveals whether an operation is supported. Authorization (SAS
//! permissions, stored access policies, public access) runs after parsing,
//! because it depends on the operation and on stored container state.

use crate::{
    auth::{self, Query, header},
    blob_sas::{Connection, Need, Overrides, Public, Resource, Token, VerifyRequest},
    config::Service,
    delegation::Keys,
    domain::{AccountName, BlobKey, ContainerKey, Error, PublicAccess, Result},
    oauth::{self, OAuth, Principal},
    store::Store,
};
use axum::http::{HeaderMap, Method};
use std::time::SystemTime;

/// The resource a request addresses.
#[derive(Clone)]
pub(crate) enum Target {
    Account(AccountName),
    Container(ContainerKey),
    Blob(BlobKey),
}

impl Target {
    pub(crate) fn account(&self) -> &AccountName {
        match self {
            Self::Account(account) => account,
            Self::Container(key) => &key.account,
            Self::Blob(key) => &key.container.account,
        }
    }

    pub(crate) fn container(&self) -> Option<&ContainerKey> {
        match self {
            Self::Account(_) => None,
            Self::Container(key) => Some(key),
            Self::Blob(key) => Some(&key.container),
        }
    }

    fn resource(&self) -> Resource<'_> {
        Resource {
            account: self.account(),
            container: self.container().map(|key| key.name.as_str()),
            blob: match self {
                Self::Blob(key) => Some(key.path.as_str()),
                _ => None,
            },
        }
    }
}

pub(crate) enum Credentials {
    /// A verified Shared Key or Shared Key Lite signature.
    Key,
    Sas(Box<Token>),
    /// A validated OAuth bearer token.
    Bearer(Principal),
    Anonymous,
}

impl Credentials {
    pub(crate) fn overrides(&self) -> Option<&Overrides> {
        match self {
            Self::Sas(token) => Some(&token.overrides),
            _ => None,
        }
    }

    /// Whether a blob-creating operation may overwrite an existing blob (ADR-0044).
    /// A SAS holding `c` without `w` may create a new blob but cannot overwrite.
    pub(crate) fn allows_overwrite(&self) -> bool {
        match self {
            Self::Sas(token) => token.allows_overwrite(),
            Self::Key | Self::Bearer(_) | Self::Anonymous => true,
        }
    }

    /// How HNS POSIX access checks treat the caller: Shared Key and key-backed SAS
    /// bypass ACLs (a user-delegation SAS carries the delegating user), and so do
    /// bearer tokens with a data role; a bearer token without one is checked against
    /// the ACLs by its object id.
    pub(crate) fn dfs_caller(&self) -> crate::store::Caller {
        match self {
            Self::Key => crate::store::Caller::Superuser,
            Self::Sas(token) => token
                .delegated_oid()
                .map_or(crate::store::Caller::Superuser, |oid| {
                    crate::store::Caller::Principal(Some(oid.to_owned()))
                }),
            Self::Bearer(principal) if principal.has_roles() => crate::store::Caller::Superuser,
            Self::Bearer(principal) => crate::store::Caller::Principal(principal.oid.clone()),
            Self::Anonymous => crate::store::Caller::Principal(None),
        }
    }
}

pub(crate) struct Presented<'a> {
    pub(crate) keys: &'a [Vec<u8>],
    pub(crate) oauth: &'a OAuth,
    pub(crate) delegation: &'a Keys,
    pub(crate) method: &'a Method,
    /// The path as the client sent it, which Shared Key signs.
    pub(crate) signing_path: &'a str,
    pub(crate) query: &'a Query,
    /// Raw percent-encoded URI query string, used to split `srh`/`srq` before decoding keys.
    pub(crate) raw_query: Option<&'a str>,
    pub(crate) headers: &'a HeaderMap,
    pub(crate) target: &'a Target,
    pub(crate) now: SystemTime,
}

/// Verifies whichever credential the request carries.
pub(crate) async fn credentials(request: &Presented<'_>) -> Result<Credentials> {
    credentials_for_endpoint(request, false).await
}

/// Like [`credentials`], accepting either raw or primary-account Shared Key
/// signing paths when `secondary` is true (ADR-0051).
pub(crate) async fn credentials_for_endpoint(
    request: &Presented<'_>,
    secondary: bool,
) -> Result<Credentials> {
    let account = request.target.account();
    let authorization = header(request.headers, "authorization")?;
    let signed = request.query.contains_key("sig");
    match (authorization, signed) {
        (Some(value), true) => {
            // User-bound user-delegation SAS (`sduoid`, sv >= 2025-07-05) requires BOTH a
            // Bearer token identifying the end user AND a valid user-delegation SAS.
            if !request.query.contains_key("sduoid") {
                return Err(Error::AuthenticationFailed);
            }
            let bearer = oauth::bearer(value).ok_or(Error::AuthenticationFailed)?;
            let principal = request
                .oauth
                .authenticate(
                    bearer,
                    &oauth::Request {
                        account: account.as_str(),
                        host: header(request.headers, "host")?,
                        now: request.now,
                    },
                )
                .await
                .map_err(|_| Error::AuthenticationFailed)?;
            let token = Token::verify(
                &VerifyRequest {
                    query: request.query,
                    raw_query: request.raw_query,
                    headers: request.headers,
                    principal: Some(&principal),
                },
                &request.target.resource(),
                request.keys,
                request.delegation,
            )?
            .ok_or(Error::AuthenticationFailed)?;
            Ok(Credentials::Sas(Box::new(token)))
        }
        (Some(value), false) => match value.split_once(' ').map(|(scheme, _)| scheme) {
            Some("SharedKey") => {
                if secondary {
                    auth::verify_secondary(
                        account,
                        request.keys,
                        request.method,
                        request.signing_path,
                        request.query,
                        request.headers,
                        request.now,
                    )?;
                } else {
                    auth::verify(
                        account,
                        request.keys,
                        request.method,
                        request.signing_path,
                        request.query,
                        request.headers,
                        request.now,
                    )?;
                }
                Ok(Credentials::Key)
            }
            Some("SharedKeyLite") => {
                verify_lite(request, value, secondary)?;
                Ok(Credentials::Key)
            }
            Some(scheme) if scheme.eq_ignore_ascii_case("bearer") => {
                verify_bearer(request, value).await
            }
            Some(_) => Err(Error::Unsupported),
            None => Err(Error::AuthenticationFailed),
        },
        (None, true) => {
            let token = Token::verify(
                &VerifyRequest {
                    query: request.query,
                    raw_query: request.raw_query,
                    headers: request.headers,
                    principal: None,
                },
                &request.target.resource(),
                request.keys,
                request.delegation,
            )?
            .ok_or(Error::AuthenticationFailed)?;
            Ok(Credentials::Sas(Box::new(token)))
        }
        (None, false) => Ok(Credentials::Anonymous),
    }
}

/// Validates an OAuth bearer token. Reader roles may not change data; Get User
/// Delegation Key checks [`Principal::permits_delegation`] (delegator, account
/// contributor, or Blob data roles, ADR-0066).
async fn verify_bearer(request: &Presented<'_>, authorization: &str) -> Result<Credentials> {
    let token = oauth::bearer(authorization).ok_or(Error::InvalidAuthenticationInfo)?;
    let delegation_key = request.query.get("comp").map(String::as_str) == Some("userdelegationkey");
    let oauth_req = oauth::Request {
        account: request.target.account().as_str(),
        host: header(request.headers, "host")?,
        now: request.now,
    };
    if delegation_key {
        let principal = request
            .oauth
            .authenticate(token, &oauth_req)
            .await
            .map_err(|_| Error::InvalidAuthenticationInfo)?;
        if !principal.permits_delegation(Service::Blob) {
            return Err(Error::PermissionMismatch);
        }
        return Ok(Credentials::Bearer(principal));
    }
    authenticate_bearer(
        request.oauth,
        token,
        &oauth_req,
        oauth::is_write(request.method),
    )
    .await
}

pub(crate) async fn authenticate_bearer(
    oauth: &OAuth,
    token: &str,
    request: &oauth::Request<'_>,
    write: bool,
) -> Result<Credentials> {
    let principal = oauth
        .authenticate(token, request)
        .await
        .map_err(|_| Error::InvalidAuthenticationInfo)?;
    if !principal.permits(Service::Blob, write) {
        return Err(Error::PermissionMismatch);
    }
    Ok(Credentials::Bearer(principal))
}

/// Shared Key Lite signs the verb, `Content-MD5`, `Content-Type`, the date, the
/// `x-ms-*` headers, and the resource with only its `comp` parameter.
fn verify_lite(request: &Presented<'_>, authorization: &str, secondary: bool) -> Result<()> {
    let account = request.target.account();
    let (_, credentials) = authorization
        .split_once(' ')
        .ok_or(Error::AuthenticationFailed)?;
    let (name, signature) = credentials
        .split_once(':')
        .ok_or(Error::AuthenticationFailed)?;
    if name != account.as_str() {
        return Err(Error::AuthenticationFailed);
    }
    let date = header(request.headers, "x-ms-date")?
        .or(header(request.headers, "date")?)
        .ok_or(Error::AuthenticationFailed)?;
    auth::check_skew(date, request.now)?;
    let own_date = if request.headers.contains_key("x-ms-date") {
        ""
    } else {
        date
    };
    let build = |path: &str| -> Result<String> {
        let mut text = format!(
            "{}\n{}\n{}\n{own_date}\n{}/{}{path}",
            request.method.as_str(),
            header(request.headers, "content-md5")?.unwrap_or_default(),
            header(request.headers, "content-type")?.unwrap_or_default(),
            auth::canonical_headers(request.headers)?,
            account.as_str(),
        );
        if let Some(comp) = request.query.get("comp") {
            text.push_str("?comp=");
            text.push_str(comp);
        }
        Ok(text)
    };
    if auth::verify_signature(request.keys, &build(request.signing_path)?, signature).is_ok() {
        return Ok(());
    }
    if secondary
        && let Some(primary) = crate::address::primary_signing_path(account, request.signing_path)
    {
        return auth::verify_signature(request.keys, &build(&primary)?, signature);
    }
    Err(Error::AuthenticationFailed)
}

pub(crate) struct Authorization<'a> {
    pub(crate) credentials: &'a Credentials,
    pub(crate) target: &'a Target,
    pub(crate) need: &'a Need,
    pub(crate) connection: &'a Connection,
}

/// Decides whether the verified credentials may perform the operation.
pub(crate) async fn authorize(store: &Store, request: Authorization<'_>) -> Result<()> {
    match request.credentials {
        Credentials::Key | Credentials::Bearer(_) => Ok(()),
        Credentials::Sas(token) => {
            let policy = match (token.identifier(), request.target.container()) {
                (Some(id), Some(container)) => {
                    let (_, identifiers) = store
                        .container_access(container.clone())
                        .await
                        .map_err(|error| match error {
                            Error::ContainerMissing => Error::AuthenticationFailed,
                            other => other,
                        })?;
                    identifiers.into_iter().find(|policy| policy.id == id)
                }
                _ => None,
            };
            token.authorize(request.need, policy.as_ref(), request.connection)
        }
        Credentials::Anonymous => anonymous(store, request.target, request.need).await,
    }
}

async fn anonymous(store: &Store, target: &Target, need: &Need) -> Result<()> {
    let denied = match need.public {
        Public::Never => return Err(Error::AuthenticationFailed),
        Public::Blob => Error::ResourceNotFound,
        Public::Container => Error::AuthenticationFailed,
    };
    let Some(container) = target.container() else {
        return Err(denied);
    };
    let (access, _) =
        store
            .container_access(container.clone())
            .await
            .map_err(|error| match error {
                Error::ContainerMissing => denied,
                other => other,
            })?;
    let allowed = matches!(
        (need.public, access),
        (Public::Blob, PublicAccess::Blob | PublicAccess::Container)
            | (Public::Container, PublicAccess::Container)
    );
    // Azure answers an anonymous request to an existing private container with a 401.
    if allowed {
        Ok(())
    } else {
        Err(Error::NoAuthenticationInformation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use hmac::{Hmac, KeyInit as _, Mac as _};
    use sha2::Sha256;

    const KEY: [u8; 32] = [3; 32];

    async fn lite(date: &str, path: &str, signed: &str) -> Result<Credentials> {
        let mut mac = Hmac::<Sha256>::new_from_slice(&KEY).unwrap();
        mac.update(signed.as_bytes());
        let signature = STANDARD.encode(mac.finalize().into_bytes());
        let mut headers = HeaderMap::new();
        for (name, value) in [
            (
                "authorization",
                format!("SharedKeyLite testaccount:{signature}"),
            ),
            ("x-ms-date", date.to_owned()),
            ("x-ms-version", "2023-11-03".to_owned()),
        ] {
            headers.insert(name, HeaderValue::from_str(&value).unwrap());
        }
        let target = Target::Account(AccountName::parse("testaccount").unwrap());
        let query = Query::from([
            ("comp".into(), "list".into()),
            ("prefix".into(), "unsigned".into()),
        ]);
        credentials(&Presented {
            keys: &[KEY.to_vec()],
            oauth: &OAuth::default(),
            delegation: &Keys::default(),
            method: &Method::GET,
            signing_path: path,
            query: &query,
            raw_query: None,
            headers: &headers,
            target: &target,
            now: SystemTime::now(),
        })
        .await
    }

    #[tokio::test]
    async fn shared_key_lite_signs_only_the_comp_parameter() {
        let date = httpdate::fmt_http_date(SystemTime::now());
        let signed = format!(
            "GET\n\n\n\nx-ms-date:{date}\nx-ms-version:2023-11-03\n/testaccount/testaccount/?comp=list"
        );
        assert!(matches!(
            lite(&date, "/testaccount/", &signed).await,
            Ok(Credentials::Key)
        ));
        let other = signed.replace("?comp=list", "?comp=list&prefix=unsigned");
        assert!(lite(&date, "/testaccount/", &other).await.is_err());
        assert!(lite(&date, "/testaccount/other", &signed).await.is_err());
        let stale = "Fri, 26 Jun 2015 23:39:12 GMT";
        let stale_signed = signed.replace(&date, stale);
        assert!(lite(stale, "/testaccount/", &stale_signed).await.is_err());
    }

    #[test]
    fn credentials_allows_overwrite_tracks_write_permission_and_stored_policy() {
        assert!(Credentials::Key.allows_overwrite());
        assert!(Credentials::Anonymous.allows_overwrite());
        let account = AccountName::parse("testaccount").unwrap();
        let resource = Resource {
            account: &account,
            container: Some("box"),
            blob: Some("a.txt"),
        };
        let create_need = Need {
            service: Some("wc"),
            account: Some(('o', "wc")),
            public: Public::Never,
            scope: crate::blob_sas::ScopePolicy::Standard,
        };
        let conn = Connection {
            now: crate::sas::parse_time("2029-01-01T00:00:00Z").unwrap(),
            client_ip: None,
            https: true,
        };
        let make_query = |pairs: &[(&str, &str)], signed: &str| {
            let mut mac = Hmac::<Sha256>::new_from_slice(&KEY).unwrap();
            mac.update(signed.as_bytes());
            let sig = STANDARD.encode(mac.finalize().into_bytes());
            let mut q: Query = pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect();
            q.insert("sig".into(), sig);
            q
        };
        for (sp, expected) in [("c", false), ("w", true), ("cw", true)] {
            let signed = format!(
                "{sp}\n\n2030-01-01T00:00:00Z\n/blob/testaccount/box/a.txt\n\n\n\n2023-11-03\nb\n\n\n\n\n\n\n"
            );
            let q = make_query(
                &[
                    ("sv", "2023-11-03"),
                    ("sr", "b"),
                    ("sp", sp),
                    ("se", "2030-01-01T00:00:00Z"),
                ],
                &signed,
            );
            let token = Token::verify(
                &VerifyRequest {
                    query: &q,
                    raw_query: None,
                    headers: &HeaderMap::new(),
                    principal: None,
                },
                &resource,
                &[KEY.to_vec()],
                &Keys::default(),
            )
            .unwrap()
            .unwrap();
            assert_eq!(token.authorize(&create_need, None, &conn), Ok(()));
            let creds = Credentials::Sas(Box::new(token));
            assert_eq!(creds.allows_overwrite(), expected, "sp={sp}");
        }
        let signed = "\n\n\n/blob/testaccount/box\npol\n\n\n2023-11-03\nc\n\n\n\n\n\n\n";
        let q = make_query(&[("sv", "2023-11-03"), ("sr", "c"), ("si", "pol")], signed);
        let token = Token::verify(
            &VerifyRequest {
                query: &q,
                raw_query: None,
                headers: &HeaderMap::new(),
                principal: None,
            },
            &resource,
            &[KEY.to_vec()],
            &Keys::default(),
        )
        .unwrap()
        .unwrap();
        let policy = |perm: &str| crate::domain::SignedIdentifier {
            id: "pol".into(),
            start: None,
            expiry: Some("2030-01-01T00:00:00Z".into()),
            permission: Some(perm.into()),
        };
        assert_eq!(
            token.authorize(&create_need, Some(&policy("c")), &conn),
            Ok(())
        );
        assert!(!token.allows_overwrite());
        assert_eq!(
            token.authorize(&create_need, Some(&policy("cw")), &conn),
            Ok(())
        );
        assert!(token.allows_overwrite());
    }
}
