use super::signing::{SharedKey, sign};
use std::time::{SystemTime, UNIX_EPOCH};

pub type Pairs = Vec<(String, String)>;

/// Append an already-encoded token without reserializing the path or its existing query.
pub fn with_token(target: &str, token: &str) -> String {
    let separator = if target.contains('?') { '&' } else { '?' };
    format!("{target}{separator}{token}")
}

fn resource(service: &str, account: &str, parent: &str, path: Option<&str>) -> String {
    let mut name = format!("/{service}/{account}/{parent}");
    if let Some(path) = path {
        name.push('/');
        name.push_str(path);
    }
    name
}

pub fn blob_resource(account: &str, container: &str, blob: Option<&str>) -> (&'static str, String) {
    (
        if blob.is_some() { "b" } else { "c" },
        resource("blob", account, container, blob),
    )
}

pub fn file_sas(
    key: SharedKey<'_>,
    version: &str,
    share: &str,
    path: Option<&str>,
    permissions: &str,
    expiry: &str,
) -> Pairs {
    let kind = if path.is_some() { "f" } else { "s" };
    service_sas(
        Service::File,
        &resource("file", key.0, share, path),
        key.1,
        &[
            ("sv", version),
            ("sr", kind),
            ("sp", permissions),
            ("se", expiry),
        ],
    )
}

pub fn queue_sas(key: SharedKey<'_>, version: &str, queue: &str, fields: &[(&str, &str)]) -> Pairs {
    let mut params = vec![("sv", version)];
    params.extend_from_slice(fields);
    service_sas(
        Service::Queue,
        &format!("/queue/{}/{queue}", key.0),
        key.1,
        &params,
    )
}

pub fn timestamp(seconds: u64) -> String {
    utc((seconds / 86_400) as i64, seconds % 86_400)
}

pub fn time_from_now(offset: i64) -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        + offset;
    utc(
        seconds.div_euclid(86_400),
        seconds.rem_euclid(86_400) as u64,
    )
}

// Gregorian civil-from-days; SAS timestamps are always UTC, including on Windows.
fn utc(days: i64, rest: u64) -> String {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        (rest % 3600) / 60,
        rest % 60
    )
}

fn field<'a>(fields: &[(&str, &'a str)], name: &str) -> &'a str {
    fields
        .iter()
        .find(|(k, _)| *k == name)
        .map_or("", |(_, value)| *value)
}

fn token(fields: &[(&str, &str)], signature: String) -> Pairs {
    fields
        .iter()
        .map(|(k, v)| ((*k).into(), (*v).into()))
        .chain([("sig".into(), signature)])
        .collect()
}

pub fn account_sas(account: &str, key: &[u8], fields: &[(&str, &str)]) -> Pairs {
    token(fields, account_signature(account, key, fields))
}

pub fn account_signature(account: &str, key: &[u8], fields: &[(&str, &str)]) -> String {
    let [sp, ss, srt, st, se, sip, spr, sv, ses] =
        ["sp", "ss", "srt", "st", "se", "sip", "spr", "sv", "ses"].map(|k| field(fields, k));
    let text = [account, sp, ss, srt, st, se, sip, spr, sv, ses, ""].join("\n");
    sign(key, &text)
}

pub fn account_query(
    key: super::signing::SharedKey<'_>,
    version: &str,
    permissions: &str,
    services: &str,
    types: &str,
    expiry: &str,
) -> String {
    query(&account_sas(
        key.0,
        key.1,
        &[
            ("sv", version),
            ("ss", services),
            ("srt", types),
            ("sp", permissions),
            ("se", expiry),
        ],
    ))
}

pub enum Service<'a> {
    Blob { selector: &'a str },
    File,
    Queue,
    Table,
}

pub fn service_sas(
    service: Service<'_>,
    canonical: &str,
    key: &[u8],
    fields: &[(&str, &str)],
) -> Pairs {
    token(fields, service_signature(service, canonical, key, fields))
}

pub fn service_signature(
    service: Service<'_>,
    canonical: &str,
    key: &[u8],
    fields: &[(&str, &str)],
) -> String {
    let f = |k| field(fields, k);
    let mut lines = vec![
        f("sp"),
        f("st"),
        f("se"),
        canonical,
        f("si"),
        f("sip"),
        f("spr"),
        f("sv"),
    ];
    match service {
        Service::Blob { selector } => lines.extend([f("sr"), selector, f("ses")]),
        Service::File | Service::Queue => {}
        Service::Table => lines.extend([f("spk"), f("srk"), f("epk"), f("erk")]),
    }
    if matches!(service, Service::Blob { .. } | Service::File) {
        lines.extend(["rscc", "rscd", "rsce", "rscl", "rsct"].map(f));
    }
    sign(key, &lines.join("\n"))
}

pub fn encode(value: &str) -> String {
    value
        .bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (byte as char).to_string()
            }
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

pub fn query(fields: &[(String, String)]) -> String {
    query_with(fields, |_, v| encode(v))
}

pub fn form_query<K: AsRef<str>, V: AsRef<str>>(fields: &[(K, V)]) -> String {
    let mut url = reqwest::Url::parse("http://localhost/").unwrap();
    url.query_pairs_mut()
        .extend_pairs(fields.iter().map(|(k, v)| (k.as_ref(), v.as_ref())));
    url.query().unwrap().to_owned()
}

pub fn query_with(
    fields: &[(String, String)],
    encode_value: impl Fn(&str, &str) -> String,
) -> String {
    fields
        .iter()
        .map(|(k, v)| format!("{k}={}", encode_value(k, v)))
        .collect::<Vec<_>>()
        .join("&")
}

// Some raw request fixtures escape only the signature and send literal ISO timestamps.
pub fn literal_query(fields: &[(String, String)]) -> String {
    query_with(
        fields,
        |k, v| if k == "sig" { encode(v) } else { v.to_owned() },
    )
}
