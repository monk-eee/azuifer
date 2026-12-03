use reqwest::{
    IntoUrl, Method,
    blocking::{Client, RequestBuilder, Response},
    header::HeaderMap,
};

/// `Some(&[])` attaches an empty body; `None` leaves it absent.
pub fn request<K: AsRef<str>, V: AsRef<str>>(
    client: &Client,
    method: Method,
    url: impl IntoUrl,
    headers: impl IntoIterator<Item = (K, V)>,
    body: Option<&[u8]>,
) -> RequestBuilder {
    let mut request = client.request(method, url);
    for (name, value) in headers {
        request = request.header(name.as_ref(), value.as_ref());
    }
    if let Some(bytes) = body {
        request = request.body(bytes.to_vec());
    }
    request
}

pub struct Reply {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl From<Response> for Reply {
    fn from(response: Response) -> Self {
        Self {
            status: response.status().as_u16(),
            headers: response.headers().clone(),
            body: response.bytes().expect("response body").to_vec(),
        }
    }
}

impl Reply {
    pub fn header(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .unwrap_or_else(|| panic!("missing header {name}: {:?}", self.headers))
            .to_str()
            .unwrap()
    }

    pub fn header_opt(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|value| value.to_str().ok())
    }

    pub fn lacks(&self, name: &str) -> bool {
        !self.headers.contains_key(name)
    }

    pub fn error_code(&self) -> Option<&str> {
        self.header_opt("x-ms-error-code")
    }

    pub fn text(&self) -> String {
        String::from_utf8(self.body.clone()).unwrap()
    }

    /// Asserts the status and returns the reply for further checks.
    #[track_caller]
    pub fn expect(self, status: u16) -> Self {
        assert_eq!(self.status, status, "body: {}", self.text());
        self
    }

    /// Asserts status and `x-ms-error-code` by reference.
    #[track_caller]
    pub fn assert_error(&self, status: u16, code: &str) {
        assert_eq!(self.status, status, "{}", self.text());
        assert_eq!(self.header("x-ms-error-code"), code, "{}", self.text());
    }

    /// Asserts an Azure error: the status and the `x-ms-error-code` header, plus the XML code
    /// when there is a body (HEAD responses carry none).
    #[track_caller]
    pub fn expect_error(self, status: u16, code: &str) {
        self.expect(status).assert_code(code);
    }

    #[track_caller]
    fn assert_code(&self, code: &str) {
        assert_eq!(self.header("x-ms-error-code"), code);
        assert!(
            self.body.is_empty() || self.text().contains(&format!("<Code>{code}</Code>")),
            "HEAD responses carry no body"
        );
    }
}

pub fn header_text(response: &Response, name: &str) -> String {
    response
        .headers()
        .get(name)
        .unwrap_or_else(|| panic!("missing header {name}"))
        .to_str()
        .unwrap()
        .to_owned()
}

pub fn etag(response: &Response) -> String {
    header_text(response, "etag")
}

pub fn has_header(response: &Response, name: &str) -> bool {
    response.headers().contains_key(name)
}

pub fn body(response: Response) -> Vec<u8> {
    response.bytes().unwrap().to_vec()
}
