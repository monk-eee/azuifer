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

    pub fn text(&self) -> String {
        String::from_utf8(self.body.clone()).unwrap()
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
