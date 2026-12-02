use reqwest::{
    Method, Url,
    blocking::{Client, Response},
};

pub fn unsigned(
    client: &Client,
    endpoint: &str,
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Response {
    let url = Url::parse(&format!("{endpoint}{path}")).unwrap();
    let body = (method == Method::PUT).then_some(body);
    super::http::request(client, method, url, headers.iter().copied(), body)
        .send()
        .expect("HTTP request completed")
}

/// The two page/append suites supply different clocks and transport retry policies.
pub trait PageRequests {
    fn request(&self, method: Method, path: &str, extra: &[(&str, &str)], body: &[u8]) -> Response;

    fn create_page(&self, path: &str, size: u64, extra: &[(&str, &str)]) -> Response {
        let size = size.to_string();
        let mut headers = vec![
            ("x-ms-blob-type", "PageBlob"),
            ("x-ms-blob-content-length", size.as_str()),
        ];
        headers.extend_from_slice(extra);
        self.request(Method::PUT, path, &headers, b"")
    }

    fn create_append(&self, path: &str, extra: &[(&str, &str)]) -> Response {
        let mut headers = vec![("x-ms-blob-type", "AppendBlob")];
        headers.extend_from_slice(extra);
        self.request(Method::PUT, path, &headers, b"")
    }

    fn put_block_blob(&self, path: &str, body: &[u8]) -> Response {
        self.request(Method::PUT, path, &[("x-ms-blob-type", "BlockBlob")], body)
    }

    fn write_pages(&self, path: &str, start: u64, body: &[u8], extra: &[(&str, &str)]) -> Response {
        let range = format!("bytes={start}-{}", start + body.len() as u64 - 1);
        let mut headers = vec![
            ("x-ms-page-write", "update"),
            ("x-ms-range", range.as_str()),
        ];
        headers.extend_from_slice(extra);
        self.request(Method::PUT, &format!("{path}?comp=page"), &headers, body)
    }

    fn clear_pages(&self, path: &str, start: u64, length: u64, extra: &[(&str, &str)]) -> Response {
        let range = format!("bytes={start}-{}", start + length - 1);
        let mut headers = vec![("x-ms-page-write", "clear"), ("x-ms-range", range.as_str())];
        headers.extend_from_slice(extra);
        self.request(Method::PUT, &format!("{path}?comp=page"), &headers, b"")
    }

    fn append(&self, path: &str, body: &[u8], extra: &[(&str, &str)]) -> Response {
        self.request(
            Method::PUT,
            &format!("{path}?comp=appendblock"),
            extra,
            body,
        )
    }

    fn page_ranges(&self, path: &str, query: &str, extra: &[(&str, &str)]) -> Response {
        self.request(
            Method::GET,
            &format!("{path}?comp=pagelist{query}"),
            extra,
            b"",
        )
    }

    fn read(&self, path: &str, range: Option<&str>) -> Response {
        let extra: Vec<_> = range
            .map(|range| ("x-ms-range", range))
            .into_iter()
            .collect();
        self.request(Method::GET, path, &extra, b"")
    }

    fn head(&self, path: &str) -> Response {
        self.request(Method::HEAD, path, &[], b"")
    }

    fn set_properties(&self, path: &str, extra: &[(&str, &str)]) -> Response {
        self.request(Method::PUT, &format!("{path}?comp=properties"), extra, b"")
    }
}

pub fn expect_error(response: Response, status: u16, code: &str) {
    assert_eq!(response.status().as_u16(), status);
    assert_eq!(response.headers()["x-ms-error-code"], code);
    assert!(
        response
            .text()
            .unwrap()
            .contains(&format!("<Code>{code}</Code>"))
    );
}
