use base64::{Engine as _, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit as _, Mac as _};
use reqwest::Url;
use sha2::Sha256;
use std::{collections::BTreeMap, time::SystemTime};

pub type Headers = BTreeMap<String, String>;

pub fn sign(key: &[u8], text: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("fixture HMAC key");
    mac.update(text.as_bytes());
    STANDARD.encode(mac.finalize().into_bytes())
}

#[derive(Clone, Copy)]
pub struct SharedKey<'a>(pub &'a str, pub &'a [u8]);

#[derive(Clone, Copy)]
pub enum KeyScheme {
    Full,
    Lite,
}

impl SharedKey<'_> {
    pub fn authorization(
        self,
        scheme: KeyScheme,
        method: &str,
        url: &Url,
        headers: &Headers,
        length: &str,
    ) -> String {
        self.storage(
            scheme,
            method,
            url.path(),
            url.query_pairs(),
            headers,
            length,
        )
    }

    // Raw-wire tests supply their own path and query rather than letting Url decode them.
    pub fn storage<K: AsRef<str>, V: AsRef<str>>(
        self,
        scheme: KeyScheme,
        method: &str,
        path: &str,
        pairs: impl IntoIterator<Item = (K, V)>,
        headers: &Headers,
        length: &str,
    ) -> String {
        let value = |name| headers.get(name).map_or("", String::as_str);
        let extensions: String = headers
            .iter()
            .filter(|(name, _)| name.starts_with("x-ms-"))
            .map(|(name, value)| format!("{name}:{value}\n"))
            .collect();
        let mut resource = format!("/{}{path}", self.0);
        let lines = match scheme {
            KeyScheme::Full => {
                let mut query = BTreeMap::<_, Vec<_>>::new();
                for (name, value) in pairs {
                    query
                        .entry(name.as_ref().to_ascii_lowercase())
                        .or_default()
                        .push(value.as_ref().to_owned());
                }
                for (name, mut values) in query {
                    values.sort();
                    resource.push_str(&format!("\n{name}:{}", values.join(",")));
                }
                [
                    method,
                    value("content-encoding"),
                    value("content-language"),
                    length,
                    value("content-md5"),
                    value("content-type"),
                    "",
                    value("if-modified-since"),
                    value("if-match"),
                    value("if-none-match"),
                    value("if-unmodified-since"),
                    value("range"),
                ]
                .join("\n")
            }
            KeyScheme::Lite => {
                if let Some((_, comp)) = pairs.into_iter().find(|(k, _)| k.as_ref() == "comp") {
                    resource.push_str(&format!("?comp={}", comp.as_ref()));
                }
                [method, value("content-md5"), value("content-type"), ""].join("\n")
            }
        };
        self.finish(scheme, &format!("{lines}\n{extensions}{resource}"))
    }

    // Table signs the date, not the canonical x-ms headers used by the other services.
    pub fn table(
        self,
        scheme: KeyScheme,
        method: &str,
        content_type: &str,
        date: &str,
        resource: &str,
    ) -> String {
        let text = match scheme {
            KeyScheme::Full => format!("{method}\n\n{content_type}\n{date}\n{resource}"),
            KeyScheme::Lite => format!("{date}\n{resource}"),
        };
        self.finish(scheme, &text)
    }

    fn finish(self, scheme: KeyScheme, text: &str) -> String {
        let name = match scheme {
            KeyScheme::Full => "SharedKey",
            KeyScheme::Lite => "SharedKeyLite",
        };
        format!("{name} {}:{}", self.0, sign(self.1, text))
    }

    pub fn headers(
        self,
        method: &str,
        url: &Url,
        extra: &[(&str, &str)],
        length: Option<usize>,
        version: Option<&str>,
        now: SystemTime,
    ) -> Headers {
        let mut headers = Headers::from([("x-ms-date".into(), httpdate::fmt_http_date(now))]);
        if let Some(version) = version {
            headers.insert("x-ms-version".into(), version.into());
        }
        if let Some(length) = length {
            headers.insert("content-length".into(), length.to_string());
        }
        headers.extend(
            extra
                .iter()
                .map(|(name, value)| ((*name).into(), (*value).into())),
        );
        let length = length
            .filter(|n| *n > 0)
            .map_or("", |_| headers["content-length"].as_str());
        let auth = self.authorization(KeyScheme::Full, method, url, &headers, length);
        headers.insert("authorization".into(), auth);
        headers
    }
}
