use base64::{Engine as _, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit as _, Mac as _};
use reqwest::{
    Method, Url,
    blocking::{Client, RequestBuilder},
};
use sha2::Sha256;
use std::{collections::BTreeMap, time::SystemTime};

pub type Headers = BTreeMap<String, String>;

pub fn request_headers(
    now: SystemTime,
    version: Option<&str>,
    length: Option<usize>,
    extra: &[(&str, &str)],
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
    headers
}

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

impl<'a> SharedKey<'a> {
    pub fn at(self, version: &'a str, now: SystemTime) -> RequestSigner<'a> {
        RequestSigner {
            key: self,
            version: Some(version),
            now,
        }
    }

    pub fn sign_declared(
        self,
        scheme: KeyScheme,
        method: &Method,
        url: &Url,
        headers: &Headers,
    ) -> String {
        self.authorization(
            scheme,
            method.as_str(),
            url,
            headers,
            headers.get("content-length").map_or("", String::as_str),
        )
    }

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
        RequestSigner {
            key: self,
            version,
            now,
        }
        .headers(KeyScheme::Full, method, url, extra, length)
    }
}

#[derive(Clone, Copy)]
pub struct RequestSigner<'a> {
    key: SharedKey<'a>,
    version: Option<&'a str>,
    now: SystemTime,
}

impl RequestSigner<'_> {
    pub fn headers(
        self,
        scheme: KeyScheme,
        method: &str,
        url: &Url,
        extra: &[(&str, &str)],
        length: Option<usize>,
    ) -> Headers {
        let mut headers = request_headers(self.now, self.version, length, extra);
        let length = length
            .filter(|n| *n > 0)
            .map_or("", |_| headers["content-length"].as_str());
        let auth = self
            .key
            .authorization(scheme, method, url, &headers, length);
        headers.insert("authorization".into(), auth);
        headers
    }

    pub fn signed(
        self,
        client: &Client,
        method: Method,
        url: Url,
        extra: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> RequestBuilder {
        let headers = self.headers(
            KeyScheme::Full,
            method.as_str(),
            &url,
            extra,
            body.map(<[u8]>::len),
        );
        super::http::request(client, method, url, headers, body)
    }

    /// These clients sign the payload length but let reqwest supply the wire header.
    pub fn implicit_length(
        self,
        client: &Client,
        method: Method,
        url: Url,
        extra: &[(&str, &str)],
        body: &[u8],
    ) -> RequestBuilder {
        let mut headers = request_headers(self.now, self.version, None, &[]);
        headers.extend(
            extra
                .iter()
                .map(|(name, value)| (name.to_ascii_lowercase(), (*value).to_owned())),
        );
        let length = if body.is_empty() {
            String::new()
        } else {
            body.len().to_string()
        };
        let auth =
            self.key
                .authorization(KeyScheme::Full, method.as_str(), &url, &headers, &length);
        super::http::request(client, method, url, headers, Some(body)).header("authorization", auth)
    }
}
