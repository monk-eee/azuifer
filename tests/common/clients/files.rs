//! The FileREST endpoint of a [`Node`]: Shared Key requests whose every response is checked for
//! the request id, date and version headers Azure always sends.

use super::{ACCOUNT, KEY, Node, VERSION};
use crate::common::{
    http::{self, Reply},
    signing::{KeyScheme, SharedKey},
};
use reqwest::{Method, Url};
use std::collections::BTreeMap;

pub struct FilesClient<'a>(pub(super) &'a Node);

impl<'a> FilesClient<'a> {
    pub fn endpoint(&self) -> &'a str {
        self.0.file.as_deref().expect("File listener URL")
    }

    pub fn url(&self, target: &str) -> Url {
        Url::parse(&format!("{}{target}", self.endpoint())).unwrap()
    }

    pub fn send(&self, method: &str, target: &str, headers: &[(&str, &str)], body: &[u8]) -> Reply {
        self.send_signed(method, target, headers, body, &KEY, false)
    }

    /// A request signed with `key`, as Shared Key Lite when `lite`.
    pub fn send_signed(
        &self,
        method: &str,
        target: &str,
        extra: &[(&str, &str)],
        body: &[u8],
        key: &[u8],
        lite: bool,
    ) -> Reply {
        let method = Method::from_bytes(method.as_bytes()).unwrap();
        let url = self.url(target);
        let length = (method == Method::PUT).then_some(body.len());
        let scheme = if lite {
            KeyScheme::Lite
        } else {
            KeyScheme::Full
        };
        let headers = SharedKey(ACCOUNT, key).at(VERSION, self.0.now()).headers(
            scheme,
            method.as_str(),
            &url,
            extra,
            length,
        );
        self.dispatch(method, url, headers, length.map(|_| body))
    }

    /// Sends exactly the given headers, for requests that carry their own credentials.
    pub fn send_raw(&self, method: &str, target: &str, headers: &[(&str, &str)]) -> Reply {
        let method = Method::from_bytes(method.as_bytes()).unwrap();
        let headers = headers
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect();
        let body = (method == Method::PUT).then_some(b"".as_slice());
        self.dispatch(method, self.url(target), headers, body)
    }

    pub fn dispatch(
        &self,
        method: Method,
        url: Url,
        headers: BTreeMap<String, String>,
        body: Option<&[u8]>,
    ) -> Reply {
        let reply: Reply = http::request(&self.0.client, method, url, headers, body)
            .send()
            .expect("HTTP request completed")
            .into();
        assert_eq!(reply.header("x-ms-request-id").len(), 32);
        assert!(reply.headers.contains_key("date"));
        assert!(
            reply.header("x-ms-version") == VERSION,
            "every response reports the effective version"
        );
        reply
    }
}
