use super::signing::sign;

pub type Pairs = Vec<(String, String)>;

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
