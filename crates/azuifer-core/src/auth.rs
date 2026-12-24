use crate::{
    clock::Clock,
    domain::{AccountName, Error, Result},
};
use axum::http::{HeaderMap, Method};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::Sha256;
use std::{
    collections::BTreeMap,
    time::{Duration, SystemTime},
};

const SIGNED_HEADERS: [&str; 11] = [
    "content-encoding",
    "content-language",
    "content-length",
    "content-md5",
    "content-type",
    "date",
    "if-modified-since",
    "if-match",
    "if-none-match",
    "if-unmodified-since",
    "range",
];

pub type Query = BTreeMap<String, String>;

/// Folds decoded query pairs into a `Query`. A name that repeats keeps its values sorted and
/// joined by commas, which is the form Shared Key signs (B-71), so signing and parsing agree.
pub fn fold_query(pairs: impl IntoIterator<Item = (String, String)>) -> Query {
    let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, value) in pairs {
        grouped.entry(name).or_default().push(value);
    }
    grouped
        .into_iter()
        .map(|(name, mut values)| {
            values.sort();
            (name, values.join(","))
        })
        .collect()
}

pub fn header<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>> {
    let mut values = headers.get_all(name).iter();
    let first = values.next();
    if values.next().is_some() {
        return Err(Error::InvalidHeader);
    }
    first
        .map(|v| v.to_str().map_err(|_| Error::InvalidHeader))
        .transpose()
}

pub fn key_credentials<'a>(
    account: &AccountName,
    credentials: &'a str,
    headers: &'a HeaderMap,
    now: SystemTime,
) -> Result<(&'a str, &'a str)> {
    let (name, signature) = credentials
        .split_once(':')
        .ok_or(Error::AuthenticationFailed)?;
    if name != account.as_str() {
        return Err(Error::AuthenticationFailed);
    }
    let date = signed_date(headers)?;
    check_skew(date, now)?;
    Ok((date, signature))
}

fn signed_date(headers: &HeaderMap) -> Result<&str> {
    header(headers, "x-ms-date")?
        .or(header(headers, "date")?)
        .ok_or(Error::AuthenticationFailed)
}

/// The time that the date of a request signed with an account key is compared with. It is the
/// clock's, or with `--test-clock` the real one if the client signed with that: SDKs know no other
/// time, wherever a test moves the clock (ADR-0088).
pub fn signing_time(clock: &Clock, headers: &HeaderMap) -> SystemTime {
    clock
        .real_time()
        .filter(|real| signed_date(headers).is_ok_and(|date| check_skew(date, *real).is_ok()))
        .unwrap_or_else(|| clock.now())
}

pub fn oauth_request<'a>(
    account: &'a AccountName,
    headers: &'a HeaderMap,
    now: SystemTime,
) -> Result<crate::oauth::Request<'a>> {
    Ok(crate::oauth::Request {
        account: account.as_str(),
        host: header(headers, "host")?,
        now,
    })
}

pub fn verify(
    account: &AccountName,
    keys: &[Vec<u8>],
    method: &Method,
    raw_path: &str,
    query: &Query,
    headers: &HeaderMap,
    now: SystemTime,
) -> Result<()> {
    verify_paths(account, keys, method, &[raw_path], query, headers, now)
}

/// Like [`verify`], and on a `-secondary` path-style request also accepts a
/// signature built from the primary-account path (without `-secondary`).
pub fn verify_secondary(
    account: &AccountName,
    keys: &[Vec<u8>],
    method: &Method,
    raw_path: &str,
    query: &Query,
    headers: &HeaderMap,
    now: SystemTime,
) -> Result<()> {
    if let Some(primary) = crate::address::primary_signing_path(account, raw_path) {
        verify_paths(
            account,
            keys,
            method,
            &[raw_path, primary.as_str()],
            query,
            headers,
            now,
        )
    } else {
        verify_paths(account, keys, method, &[raw_path], query, headers, now)
    }
}

fn verify_paths(
    account: &AccountName,
    keys: &[Vec<u8>],
    method: &Method,
    paths: &[&str],
    query: &Query,
    headers: &HeaderMap,
    now: SystemTime,
) -> Result<()> {
    let authorization = header(headers, "authorization")?.ok_or(Error::AuthenticationFailed)?;
    let (scheme, credentials) = authorization
        .split_once(' ')
        .ok_or(Error::AuthenticationFailed)?;
    if scheme != "SharedKey" {
        return Err(Error::Unsupported);
    }
    let (_, signature) = key_credentials(account, credentials, headers, now)?;
    for path in paths {
        let message = canonical(account, method, path, query, headers)?;
        if verify_signature(keys, &message, signature).is_ok() {
            return Ok(());
        }
    }
    Err(Error::AuthenticationFailed)
}

/// Rejects a request date more than 15 minutes away from `now`.
pub fn check_skew(date: &str, now: SystemTime) -> Result<()> {
    let date = httpdate::parse_http_date(date).map_err(|_| Error::AuthenticationFailed)?;
    if now
        .duration_since(date)
        .or_else(|_| date.duration_since(now))
        .map_err(|_| Error::AuthenticationFailed)?
        > Duration::from_secs(900)
    {
        return Err(Error::AuthenticationFailed);
    }
    Ok(())
}

/// Checks a Base64 HMAC-SHA256 signature of `message` against any account key
/// in constant time, so either of two rotating keys validates.
pub fn verify_signature(keys: &[Vec<u8>], message: &str, signature: &str) -> Result<()> {
    let signature = STANDARD
        .decode(signature)
        .map_err(|_| Error::AuthenticationFailed)?;
    let mut valid = false;
    for key in keys {
        let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| Error::Internal)?;
        mac.update(message.as_bytes());
        valid |= mac.verify_slice(&signature).is_ok();
    }
    if !valid {
        return Err(Error::AuthenticationFailed);
    }
    Ok(())
}

pub fn canonical(
    account: &AccountName,
    method: &Method,
    raw_path: &str,
    query: &Query,
    headers: &HeaderMap,
) -> Result<String> {
    let mut text = method.as_str().to_owned();
    for name in SIGNED_HEADERS {
        text.push('\n');
        let value = header(headers, name)?.unwrap_or_default();
        if !(name == "content-length" && value == "0"
            || name == "date" && headers.contains_key("x-ms-date"))
        {
            text.push_str(value);
        }
    }
    text.push('\n');
    text.push_str(&canonical_headers(headers)?);
    text.push('/');
    text.push_str(account.as_str());
    text.push_str(raw_path);
    for (name, value) in query {
        text.push('\n');
        text.push_str(name);
        text.push(':');
        text.push_str(value);
    }
    Ok(text)
}

/// Blob and Queue Shared Key Lite sign only `comp` from the query; Table uses
/// a different date and header layout and keeps its own canonicalization.
pub fn canonical_lite(
    account: &AccountName,
    method: &Method,
    raw_path: &str,
    query: &Query,
    headers: &HeaderMap,
) -> Result<String> {
    let value = |name| header(headers, name).map(Option::unwrap_or_default);
    let date = if headers.contains_key("x-ms-date") {
        ""
    } else {
        value("date")?
    };
    let mut text = format!(
        "{}\n{}\n{}\n{}\n{}/{}{raw_path}",
        method.as_str(),
        value("content-md5")?,
        value("content-type")?,
        date,
        canonical_headers(headers)?,
        account.as_str(),
    );
    if let Some(comp) = query.get("comp") {
        text.push_str("?comp=");
        text.push_str(comp);
    }
    Ok(text)
}

/// The canonicalized `x-ms-*` header block shared by Shared Key and Shared Key
/// Lite: lowercase names in order, folded values, one line each.
pub fn canonical_headers(headers: &HeaderMap) -> Result<String> {
    let mut extension_headers = BTreeMap::new();
    for (name, value) in headers {
        let name = name.as_str();
        if name.starts_with("x-ms-") {
            let value = value.to_str().map_err(|_| Error::InvalidHeader)?;
            if extension_headers.insert(name, value).is_some() {
                return Err(Error::InvalidHeader);
            }
        }
    }
    let mut text = String::new();
    for (name, value) in extension_headers {
        text.push_str(name);
        text.push(':');
        text.push_str(&fold_whitespace(value));
        text.push('\n');
    }
    Ok(text)
}

pub fn fold_whitespace(value: &str) -> String {
    let mut out = String::new();
    let mut quoted = false;
    let mut escaped = false;
    let mut space = false;
    for ch in value.trim_matches([' ', '\t']).chars() {
        if !quoted && matches!(ch, ' ' | '\t') {
            space = true;
            continue;
        }
        if space {
            out.push(' ');
            space = false;
        }
        out.push(ch);
        if escaped {
            escaped = false;
        } else if quoted && ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            quoted = !quoted;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn shared_key_credentials_preserve_account_and_date_validation_order() {
        let account = AccountName::parse("testaccount").unwrap();
        let date = "Fri, 26 Jun 2015 23:39:12 GMT";
        let now = httpdate::parse_http_date(date).unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("x-ms-date", HeaderValue::from_static(date));
        headers.append("date", HeaderValue::from_static("ignored"));
        headers.append("date", HeaderValue::from_static("duplicate"));
        assert_eq!(
            key_credentials(&account, "other:signature", &headers, now),
            Err(Error::AuthenticationFailed)
        );
        assert_eq!(
            key_credentials(&account, "testaccount:signature", &headers, now),
            Err(Error::InvalidHeader)
        );
        headers.remove("date");
        assert_eq!(
            key_credentials(&account, "testaccount:signature", &headers, now),
            Ok((date, "signature"))
        );
        headers.remove("x-ms-date");
        headers.insert("date", HeaderValue::from_static(date));
        assert_eq!(
            key_credentials(&account, "testaccount:signature", &headers, now),
            Ok((date, "signature"))
        );
        assert_eq!(
            key_credentials(
                &account,
                "testaccount:signature",
                &headers,
                now + Duration::from_secs(901),
            ),
            Err(Error::AuthenticationFailed)
        );
    }

    #[test]
    fn a_repeated_query_name_folds_into_the_form_shared_key_signs() {
        let pair = |name: &str, value: &str| (name.to_owned(), value.to_owned());
        let query = fold_query([
            pair("comp", "list"),
            pair("foo", "b"),
            pair("foo", "a"),
            pair("bar", "b,a"),
            pair("empty", ""),
            pair("empty", "x"),
        ]);
        assert_eq!(query["foo"], "a,b");
        assert_eq!(query["bar"], "b,a", "a single value is never reordered");
        assert_eq!(query["empty"], ",x");
        assert_eq!(query["comp"], "list");
        let account = AccountName::parse("acct").unwrap();
        let text = canonical(&account, &Method::GET, "/", &query, &HeaderMap::new()).unwrap();
        assert!(
            text.ends_with("/acct/\nbar:b,a\ncomp:list\nempty:,x\nfoo:a,b"),
            "{text}"
        );
    }

    #[test]
    fn canonical_request_preserves_path_and_orders_headers_and_query() {
        let account = AccountName::parse("testaccount").unwrap();
        let mut headers = HeaderMap::new();
        for (name, value) in [
            ("x-ms-version", "2023-11-03"),
            ("x-ms-date", "Fri, 26 Jun 2015 23:39:12 GMT"),
            ("content-length", "0"),
            ("date", "ignored"),
            ("x-ms-meta-note", "one   \"two\\\"  three\" \t four"),
        ] {
            headers.insert(name, HeaderValue::from_static(value));
        }
        let query = Query::from([
            ("restype".into(), "container".into()),
            ("comp".into(), "list".into()),
        ]);
        let actual = canonical(
            &account,
            &Method::GET,
            "/testaccount/container%2Fname",
            &query,
            &headers,
        )
        .unwrap();
        let expected = concat!(
            "GET\n\n\n\n\n\n\n\n\n\n\n\n",
            "x-ms-date:Fri, 26 Jun 2015 23:39:12 GMT\n",
            "x-ms-meta-note:one \"two\\\"  three\" four\n",
            "x-ms-version:2023-11-03\n",
            "/testaccount/testaccount/container%2Fname\ncomp:list\nrestype:container",
        );
        assert_eq!(actual, expected);
    }

    const DATE: &str = "Fri, 26 Jun 2015 23:39:12 GMT";

    fn signed(account: &AccountName, key: &[u8], signed_path: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("x-ms-date", HeaderValue::from_static(DATE));
        let message =
            canonical(account, &Method::GET, signed_path, &Query::new(), &headers).unwrap();
        let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
        mac.update(message.as_bytes());
        let signature = STANDARD.encode(mac.finalize().into_bytes());
        let value = format!("SharedKey {}:{signature}", account.as_str());
        headers.insert("authorization", HeaderValue::from_str(&value).unwrap());
        headers
    }

    #[test]
    fn shared_key_verification_accepts_only_a_signature_of_the_request_path() {
        let account = AccountName::parse("acct").unwrap();
        let keys = [b"primary-key".to_vec(), b"rotated-key".to_vec()];
        let now = httpdate::parse_http_date(DATE).unwrap();
        let check = |headers: &HeaderMap, path: &str| {
            verify(
                &account,
                &keys,
                &Method::GET,
                path,
                &Query::new(),
                headers,
                now,
            )
        };
        assert_eq!(
            check(&signed(&account, b"primary-key", "/c/b"), "/c/b"),
            Ok(())
        );
        assert_eq!(
            check(&signed(&account, b"rotated-key", "/c/b"), "/c/b"),
            Ok(())
        );
        assert_eq!(
            check(&signed(&account, b"other-key", "/c/b"), "/c/b"),
            Err(Error::AuthenticationFailed)
        );
        assert_eq!(
            check(&signed(&account, b"primary-key", "/c/other"), "/c/b"),
            Err(Error::AuthenticationFailed)
        );
        let mut bearer = signed(&account, b"primary-key", "/c/b");
        bearer.insert("authorization", HeaderValue::from_static("Bearer token"));
        assert_eq!(check(&bearer, "/c/b"), Err(Error::Unsupported));
    }

    #[test]
    fn a_secondary_request_may_be_signed_with_its_primary_path() {
        let account = AccountName::parse("acct").unwrap();
        let keys = [b"key".to_vec()];
        let now = httpdate::parse_http_date(DATE).unwrap();
        let secondary = "/acct-secondary/c";
        type Verifier = fn(
            &AccountName,
            &[Vec<u8>],
            &Method,
            &str,
            &Query,
            &HeaderMap,
            SystemTime,
        ) -> Result<()>;
        let check = |verifier: Verifier, headers: &HeaderMap| {
            verifier(
                &account,
                &keys,
                &Method::GET,
                secondary,
                &Query::new(),
                headers,
                now,
            )
        };
        let primary_signed = signed(&account, b"key", "/acct/c");
        assert_eq!(check(verify_secondary, &primary_signed), Ok(()));
        assert_eq!(
            check(verify, &primary_signed),
            Err(Error::AuthenticationFailed)
        );
        assert_eq!(
            check(verify_secondary, &signed(&account, b"key", secondary)),
            Ok(())
        );
        assert_eq!(
            check(verify_secondary, &signed(&account, b"key", "/acct/other")),
            Err(Error::AuthenticationFailed)
        );
    }

    #[test]
    fn the_request_date_may_be_exactly_fifteen_minutes_away_but_no_more() {
        let date = httpdate::parse_http_date(DATE).unwrap();
        let limit = Duration::from_secs(900);
        let past_limit = Duration::from_secs(901);
        assert_eq!(check_skew(DATE, date + limit), Ok(()));
        assert_eq!(check_skew(DATE, date - limit), Ok(()));
        assert_eq!(
            check_skew(DATE, date + past_limit),
            Err(Error::AuthenticationFailed)
        );
        assert_eq!(
            check_skew(DATE, date - past_limit),
            Err(Error::AuthenticationFailed)
        );
        assert_eq!(
            check_skew("not a date", date),
            Err(Error::AuthenticationFailed)
        );
    }

    #[test]
    fn only_a_test_clock_lets_clients_sign_with_the_real_time_too() {
        const YEAR: Duration = Duration::from_secs(365 * 86_400);
        let accepts = |clock: &Clock, date: SystemTime| {
            let date = httpdate::fmt_http_date(date);
            let headers = HeaderMap::from_iter([(
                axum::http::HeaderName::from_static("x-ms-date"),
                date.parse().unwrap(),
            )]);
            check_skew(&date, signing_time(clock, &headers)).is_ok()
        };
        let real = SystemTime::now();
        for adjustable in [true, false] {
            let clock = Clock::adjustable(adjustable);
            clock.advance(YEAR);
            assert!(accepts(&clock, real + YEAR));
            assert_eq!(accepts(&clock, real), adjustable);
            assert_eq!(accepts(&clock, real - Duration::from_secs(890)), adjustable);
            assert!(!accepts(&clock, real - Duration::from_secs(960)));
            assert!(!accepts(&clock, real + YEAR / 2));
        }
    }

    #[test]
    fn a_nonzero_content_length_and_a_date_without_x_ms_date_are_signed() {
        let account = AccountName::parse("acct").unwrap();
        let mut headers = HeaderMap::new();
        for (name, value) in [
            ("content-length", "5"),
            ("content-type", "0"),
            ("date", DATE),
        ] {
            headers.insert(name, HeaderValue::from_static(value));
        }
        let text = canonical(&account, &Method::PUT, "/c", &Query::new(), &headers).unwrap();
        let expected = format!("PUT\n\n\n5\n\n0\n{DATE}\n\n\n\n\n\n/acct/c");
        assert_eq!(text, expected);
    }

    #[test]
    fn shared_key_lite_signs_md5_type_date_extension_headers_and_comp_only() {
        let account = AccountName::parse("acct").unwrap();
        let mut headers = HeaderMap::new();
        for (name, value) in [
            ("content-md5", "bWQ1"),
            ("content-type", "text/plain"),
            ("content-length", "5"),
            ("date", DATE),
            ("x-ms-version", "2023-11-03"),
        ] {
            headers.insert(name, HeaderValue::from_static(value));
        }
        let query = Query::from([
            ("comp".into(), "metadata".into()),
            ("restype".into(), "container".into()),
        ]);
        let lite = |headers: &HeaderMap| {
            canonical_lite(&account, &Method::PUT, "/c", &query, headers).unwrap()
        };
        assert_eq!(
            lite(&headers),
            format!(
                "PUT\nbWQ1\ntext/plain\n{DATE}\nx-ms-version:2023-11-03\n/acct/c?comp=metadata"
            )
        );
        headers.insert("x-ms-date", HeaderValue::from_static(DATE));
        assert_eq!(
            lite(&headers),
            format!(
                "PUT\nbWQ1\ntext/plain\n\nx-ms-date:{DATE}\nx-ms-version:2023-11-03\n/acct/c?comp=metadata"
            )
        );
    }
}
