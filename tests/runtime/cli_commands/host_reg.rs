use super::{azuifer, key};
use crate::common::server;
use azuniverse_runtime::AdminToken;
use serde_json::Value;
use std::{
    io::{Read as _, Write as _},
    net::{SocketAddr, TcpListener, TcpStream},
    process::Stdio,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

#[derive(Clone)]
struct RecordedRequest {
    request_line: String,
    headers: String,
    body: String,
}

struct StubHost {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl StubHost {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let recorded = Arc::clone(&requests);
        let flag = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        let req = read_request(&mut stream);
                        let response = if req.request_line.starts_with("POST /discovery/register ")
                        {
                            "HTTP/1.1 200 OK\r\nContent-Length: 18\r\nConnection: close\r\n\r\n{\"replaced\":false}"
                        } else {
                            "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        };
                        recorded.lock().unwrap().push(req);
                        let _ = stream.write_all(response.as_bytes());
                        let _ = stream.flush();
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            requests,
            stop,
            handle: Some(handle),
        }
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn recorded(&self) -> Vec<RecordedRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for StubHost {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn read_request(stream: &mut TcpStream) -> RecordedRequest {
    let mut raw = Vec::new();
    let mut buf = [0u8; 1024];
    let mut header_end = None;
    let mut content_length = 0usize;
    loop {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if header_end.is_none()
                    && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    header_end = Some(pos + 4);
                    let head = String::from_utf8_lossy(&raw[..pos]);
                    content_length = head
                        .lines()
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                }
                if let Some(end) = header_end
                    && raw.len() >= end + content_length
                {
                    break;
                }
            }
        }
    }
    let end = header_end.unwrap_or(raw.len());
    let headers = String::from_utf8_lossy(&raw[..end]).into_owned();
    let request_line = headers.lines().next().unwrap_or("").to_owned();
    let body = String::from_utf8_lossy(&raw[end..]).into_owned();
    RecordedRequest {
        request_line,
        headers,
        body,
    }
}

#[test]
fn serve_registers_all_bound_endpoints_and_deregisters_on_stdin_eof() {
    let stub = StubHost::start();
    let host_token = AdminToken::generate().unwrap();
    let mut command = azuifer();
    command
        .env("AZUNIVERSE_ADMIN_URL", stub.url())
        .env("AZUNIVERSE_ADMIN_TOKEN", host_token.expose())
        .args(["serve", "--in-memory", "--port", "0", "--admin-port", "0"])
        .stderr(Stdio::null());
    let (mut process, listeners) = server::spawn(&mut command);

    let after_start = stub.recorded();
    assert_eq!(after_start.len(), 1);
    assert_eq!(
        after_start[0].request_line,
        "POST /discovery/register HTTP/1.1"
    );
    assert!(
        after_start[0]
            .headers
            .to_ascii_lowercase()
            .contains("x-azuniverse-ui: 1")
    );
    assert!(sent_host_token(&after_start[0], &host_token));

    let payload: Value = serde_json::from_str(&after_start[0].body).unwrap();
    assert_eq!(payload["name"], "azuifer");
    assert_eq!(payload["admin_url"], listeners.url("admin"));
    assert!(
        payload["admin_token"]
            .as_str()
            .is_some_and(|token| server::admin_token().matches(token.as_bytes()))
    );

    let endpoints = payload["endpoints"].as_array().unwrap();
    assert_eq!(endpoints.len(), 5);
    for (discovery_name, announced_name) in [
        ("blob", "blob"),
        ("queue", "queue"),
        ("table", "table"),
        ("dfs", "dfs"),
        ("files", "file"),
    ] {
        let entry = endpoints
            .iter()
            .find(|e| e["name"] == discovery_name)
            .unwrap_or_else(|| panic!("missing endpoint {discovery_name}"));
        let expected_url = listeners.url(announced_name);
        let expected_port: u16 = expected_url.rsplit_once(':').unwrap().1.parse().unwrap();
        assert_eq!(entry["url"], expected_url);
        assert_eq!(entry["port"], expected_port);
    }

    let conn_strings = payload["connection_strings"].as_array().unwrap();
    assert_eq!(conn_strings.len(), 1);
    assert_eq!(conn_strings[0]["env"], "AZURE_STORAGE_CONNECTION_STRING");
    let conn_val = conn_strings[0]["value"].as_str().unwrap();
    assert!(conn_val.contains(&format!(
        "BlobEndpoint={}/devstoreaccount1;",
        listeners.url("blob")
    )));
    assert!(conn_val.contains(&format!(
        "QueueEndpoint={}/devstoreaccount1;",
        listeners.url("queue")
    )));
    assert!(conn_val.contains(&format!(
        "TableEndpoint={}/devstoreaccount1;",
        listeners.url("table")
    )));
    assert!(conn_val.contains(&format!(
        "FileEndpoint={}/devstoreaccount1;",
        listeners.url("file")
    )));

    let status = process
        .shutdown()
        .unwrap()
        .expect("graceful exit on stdin EOF");
    assert!(status.success(), "{status}");

    let after_stop = stub.recorded();
    assert_eq!(after_stop.len(), 2);
    assert_eq!(
        after_stop[1].request_line,
        "DELETE /discovery/register/azuifer HTTP/1.1"
    );
    assert!(
        after_stop[1]
            .headers
            .to_ascii_lowercase()
            .contains("x-azuniverse-ui: 1")
    );
    assert!(sent_host_token(&after_stop[1], &host_token));
}

fn sent_host_token(request: &RecordedRequest, token: &AdminToken) -> bool {
    let header = format!("Authorization: {}", token.bearer());
    request.headers.lines().any(|line| line == header)
}

#[test]
fn serve_omits_connection_string_for_custom_key_and_respects_selected_services_and_tls() {
    let stub = StubHost::start();
    let host_token = AdminToken::generate().unwrap();
    let custom_key = key(0x42);
    let mut command = azuifer();
    command
        .env("AZUNIVERSE_ADMIN_URL", stub.url())
        .env("AZUNIVERSE_ADMIN_TOKEN", host_token.expose())
        .env("AZUIFER_ACCOUNT_KEY", &custom_key)
        .args([
            "serve",
            "--in-memory",
            "--port",
            "0",
            "--admin-port",
            "0",
            "--services",
            "blob,file",
            "--tls-generate",
        ])
        .stderr(Stdio::null());
    let (mut process, listeners) = server::spawn(&mut command);

    let after_start = stub.recorded();
    assert_eq!(after_start.len(), 1);
    let payload: Value = serde_json::from_str(&after_start[0].body).unwrap();
    let endpoints = payload["endpoints"].as_array().unwrap();
    let names: Vec<&str> = endpoints
        .iter()
        .map(|e| e["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["blob", "files"]);
    assert!(
        endpoints
            .iter()
            .all(|e| e["url"].as_str().unwrap().starts_with("https://"))
    );
    assert_eq!(endpoints[0]["url"], listeners.url("blob"));
    assert_eq!(endpoints[1]["url"], listeners.url("file"));
    assert!(payload["connection_strings"].as_array().unwrap().is_empty());
    assert!(!after_start[0].body.contains(&custom_key));

    let status = process.shutdown().unwrap().expect("graceful exit");
    assert!(status.success());
    assert_eq!(stub.recorded().len(), 2);
}

#[test]
fn serve_continues_standalone_when_host_url_is_non_loopback_or_unreachable() {
    let client = server::client(5);
    let closed = TcpListener::bind("127.0.0.1:0").unwrap();
    let unreachable = format!("http://{}", closed.local_addr().unwrap());
    drop(closed);

    for bad_url in [
        "http://10.0.0.5:10010",
        "https://127.0.0.1:10010",
        "http://user:pass@127.0.0.1:10010",
        unreachable.as_str(),
    ] {
        let mut command = azuifer();
        command
            .env("AZUNIVERSE_ADMIN_URL", bad_url)
            .env(
                "AZUNIVERSE_ADMIN_TOKEN",
                AdminToken::generate().unwrap().expose(),
            )
            .args([
                "serve",
                "--in-memory",
                "--port",
                "0",
                "--admin-port",
                "0",
                "--services",
                "blob",
            ])
            .stderr(Stdio::null());
        let (mut process, listeners) = server::spawn(&mut command);

        let ready = client
            .get(format!("{}/readyz", listeners.url("admin")))
            .send()
            .unwrap();
        assert_eq!(ready.status(), 200, "failed for {bad_url}");

        let status = process.shutdown().unwrap().expect("graceful exit");
        assert!(status.success(), "failed shutdown for {bad_url}");
    }
}
