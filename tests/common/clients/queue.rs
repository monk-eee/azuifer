//! The Queue endpoint of a [`Node`]: Shared Key and Shared Key Lite requests, the secondary
//! endpoint, and the SAS requests queue tests repeat.

use super::{ACCOUNT, Expect as _, KEY, Node, VERSION};
use crate::common::{
    http,
    signing::{KeyScheme, SharedKey, request_headers},
};
use reqwest::{Method, Url, blocking::Response};
use std::{collections::BTreeMap, time::SystemTime};

/// Which Shared Key flavour signs a request.
#[derive(Clone, Copy)]
pub enum Scheme<'a> {
    SharedKey(&'a [u8]),
    SharedKeyLite(&'a [u8]),
}

fn authorize(
    method: &Method,
    url: &Url,
    headers: &BTreeMap<String, String>,
    scheme: Scheme,
) -> String {
    let (scheme, key) = match scheme {
        Scheme::SharedKey(key) => (KeyScheme::Full, key),
        Scheme::SharedKeyLite(key) => (KeyScheme::Lite, key),
    };
    SharedKey(ACCOUNT, key).sign_declared(scheme, method, url, headers)
}

pub fn message_xml(text: &str) -> String {
    let escaped = text
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    format!("<QueueMessage><MessageText>{escaped}</MessageText></QueueMessage>")
}

pub struct QueueClient<'a>(pub(super) &'a Node);

impl<'a> QueueClient<'a> {
    pub fn endpoint(&self) -> &'a str {
        self.0.queue.as_deref().expect("Queue listener URL")
    }

    pub fn url(&self, target: &str) -> Url {
        Url::parse(&format!("{}/{ACCOUNT}{target}", self.endpoint())).unwrap()
    }

    /// A request signed as `now`; `sign_primary` signs the secondary URL as its primary path.
    pub fn send_at(
        &self,
        method: Method,
        (url, sign_primary): (Url, bool),
        extra: &[(&str, &str)],
        body: &str,
        scheme: Scheme,
        now: SystemTime,
    ) -> Response {
        let has_body = !body.is_empty();
        let mut headers = request_headers(now, Some(VERSION), has_body.then_some(body.len()), &[]);
        if has_body {
            headers.insert("content-type".into(), "application/xml".into());
        }
        for (name, value) in extra {
            headers.insert((*name).into(), (*value).into());
        }
        let mut sign_url = url.clone();
        if sign_primary {
            let primary =
                url.path()
                    .replacen(&format!("/{ACCOUNT}-secondary"), &format!("/{ACCOUNT}"), 1);
            sign_url.set_path(&primary);
        }
        let signature = authorize(&method, &sign_url, &headers, scheme);
        headers.insert("authorization".into(), signature);
        http::request(
            &self.0.client,
            method,
            url,
            headers,
            has_body.then_some(body.as_bytes()),
        )
        .send()
        .expect("HTTP request completed")
    }

    pub fn send(
        &self,
        method: Method,
        target: &str,
        extra: &[(&str, &str)],
        body: &str,
        scheme: Scheme,
    ) -> Response {
        self.send_at(
            method,
            (self.url(target), false),
            extra,
            body,
            scheme,
            SystemTime::now(),
        )
    }

    /// A Shared Key request.
    pub fn call(
        &self,
        method: Method,
        target: &str,
        extra: &[(&str, &str)],
        body: &str,
    ) -> Response {
        self.send(method, target, extra, body, Scheme::SharedKey(&KEY))
    }

    /// A request carrying a SAS token and no Authorization header.
    pub fn sas(
        &self,
        method: Method,
        target: &str,
        token: &[(String, String)],
        body: &str,
    ) -> Response {
        let mut url = self.url(target);
        url.query_pairs_mut().extend_pairs(token);
        let mut request = self.0.client.request(method, url);
        if !body.is_empty() {
            request = request.body(body.to_owned());
        }
        request.send().expect("HTTP request completed")
    }

    pub fn create_queue(&self, name: &str) {
        let body = self
            .call(Method::PUT, &format!("/{name}"), &[], "")
            .expect(201)
            .text()
            .unwrap();
        assert_eq!(body, "");
    }

    /// Put Message with `text` as the message text.
    pub fn put(&self, queue: &str, query: &str, text: &str) -> Response {
        let target = format!("/{queue}/messages{query}");
        self.call(Method::POST, &target, &[], &message_xml(text))
    }

    pub fn messages(&self, queue: &str, query: &str) -> String {
        let target = format!("/{queue}/messages{query}");
        self.call(Method::GET, &target, &[], "")
            .expect(200)
            .text()
            .unwrap()
    }
}
