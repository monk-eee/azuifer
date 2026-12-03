//! The Table endpoint of a [`Node`]: Shared Key and Shared Key Lite requests built from a
//! [`Call`], and the replies tests inspect.

use super::{ACCOUNT, KEY, Node};
use crate::common::signing::{KeyScheme, SharedKey};
use reqwest::Method;
use serde_json::{Value, json};
use std::time::SystemTime;

pub const JSON: &str = "application/json";

/// How a request proves who sent it.
pub enum Auth {
    SharedKey,
    Lite,
    WrongKey,
    None,
}

pub struct Call<'a> {
    pub method: &'a str,
    pub target: &'a str,
    pub headers: Vec<(&'a str, &'a str)>,
    pub body: Vec<u8>,
    pub auth: Auth,
    pub date: Option<SystemTime>,
}

impl<'a> Call<'a> {
    pub fn new(method: &'a str, target: &'a str) -> Self {
        Self {
            method,
            target,
            headers: Vec::new(),
            body: Vec::new(),
            auth: Auth::SharedKey,
            date: None,
        }
    }

    pub fn json(mut self, body: &Value) -> Self {
        self.headers.push(("content-type", JSON));
        self.body = body.to_string().into_bytes();
        self
    }

    pub fn header(mut self, name: &'a str, value: &'a str) -> Self {
        self.headers.push((name, value));
        self
    }

    pub fn auth(mut self, auth: Auth) -> Self {
        self.auth = auth;
        self
    }
}

pub struct Reply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub text: String,
}

impl Reply {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(candidate, _)| candidate.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub fn json(&self) -> Value {
        serde_json::from_str(&self.text).unwrap_or_else(|_| panic!("JSON body: {}", self.text))
    }

    pub fn error_code(&self) -> String {
        if let Some(code) = self.header("x-ms-error-code") {
            return code.to_owned();
        }
        self.json()["odata.error"]["code"]
            .as_str()
            .expect("OData error code")
            .to_owned()
    }

    /// Asserts the status and returns the reply for further checks.
    #[track_caller]
    pub fn expect(self, status: u16) -> Self {
        assert_eq!(self.status, status, "{}", self.text);
        self
    }
}

pub struct TableClient<'a>(pub(super) &'a Node);

impl<'a> TableClient<'a> {
    pub fn endpoint(&self) -> &'a str {
        self.0.table.as_deref().expect("Table listener URL")
    }

    /// A request under `/{ACCOUNT}`.
    pub fn send(&self, call: Call) -> Reply {
        let (path, query) = call.target.split_once('?').unwrap_or((call.target, ""));
        let full = format!("/{ACCOUNT}{path}");
        self.send_full(call, &full, query)
    }

    /// A request to the exact path in the target, for path-style and malformed-path tests.
    pub fn send_raw(&self, call: Call) -> Reply {
        let (full, query) = call.target.split_once('?').unwrap_or((call.target, ""));
        let full = full.to_owned();
        self.send_full(call, &full, query)
    }

    fn send_full(&self, call: Call, full: &str, query: &str) -> Reply {
        let mut url = format!("{}{full}", self.endpoint());
        if !query.is_empty() {
            url = format!("{url}?{query}");
        }
        let date = httpdate::fmt_http_date(call.date.unwrap_or_else(SystemTime::now));
        let comp = query
            .split('&')
            .find_map(|pair| pair.strip_prefix("comp="))
            .map(|value| format!("?comp={value}"))
            .unwrap_or_default();
        let content_type = call
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
            .map_or("", |(_, value)| *value);
        let resource = format!("/{ACCOUNT}{full}{comp}");
        let method = Method::from_bytes(call.method.as_bytes()).unwrap();
        let mut request = self
            .0
            .client
            .request(method, url)
            .header("x-ms-date", &date);
        if !call
            .headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("x-ms-version"))
        {
            request = request.header("x-ms-version", "2023-11-03");
        }
        let credentials = match call.auth {
            Auth::SharedKey => Some((KeyScheme::Full, &KEY)),
            Auth::Lite => Some((KeyScheme::Lite, &KEY)),
            Auth::WrongKey => Some((KeyScheme::Full, &[1; 32])),
            Auth::None => None,
        };
        if let Some((scheme, key)) = credentials {
            let signature =
                SharedKey(ACCOUNT, key).table(scheme, call.method, content_type, &date, &resource);
            request = request.header("authorization", signature);
        }
        for (name, value) in call.headers {
            request = request.header(name, value);
        }
        if !call.body.is_empty() {
            request = request.body(call.body);
        }
        let response = request.send().expect("HTTP request completed");
        Reply {
            status: response.status().as_u16(),
            headers: response
                .headers()
                .iter()
                .map(|(name, value)| {
                    (
                        name.as_str().to_owned(),
                        value.to_str().unwrap_or_default().to_owned(),
                    )
                })
                .collect(),
            text: response.text().unwrap_or_default(),
        }
    }

    pub fn get(&self, target: &str) -> Reply {
        self.send(Call::new("GET", target))
    }

    pub fn post_json(
        &self,
        target: &str,
        body: &Value,
        extra: &[(&'static str, &'static str)],
    ) -> Reply {
        let mut call = Call::new("POST", target).json(body);
        call.headers.extend_from_slice(extra);
        self.send(call)
    }

    pub fn create_table(&self, name: &str) {
        self.post_json(
            "/Tables",
            &json!({ "TableName": name }),
            &[("prefer", "return-no-content")],
        )
        .expect(204);
    }

    pub fn insert(&self, table: &str, entity: &Value) -> Reply {
        self.post_json(
            &format!("/{table}"),
            entity,
            &[("prefer", "return-no-content")],
        )
    }
}
