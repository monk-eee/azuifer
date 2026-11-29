use super::*;

fn run(args: &[&str]) -> (bool, String) {
    let output = command(args).output().expect("run azuifer");
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    (output.status.success(), text)
}

#[test]
fn status_and_doctor_work_for_an_ipv6_server() {
    let server = Server::start(&["--test-clock"]);
    let admin = server.url("admin").to_owned();
    assert!(admin.starts_with("http://[::1]:"), "{admin}");
    let (ok, text) = run(&["status", "--admin-url", &admin]);
    assert!(ok, "{text}");
    assert!(text.contains(&admin), "{text}");
    let (ok, json) = run(&["status", "--admin-url", &admin, "--json"]);
    assert!(ok, "{json}");
    let status: Value = serde_json::from_str(&json).unwrap_or_else(|e| panic!("{e}: {json}"));
    assert_eq!(status["admin_url"], admin.as_str());

    let (ok, text) = run(&["--bind", "::1", "--in-memory", "doctor"]);
    assert!(ok, "{text}");
    assert!(text.contains("admin [::1]:10005"), "{text}");
    assert!(!text.contains("[FAIL]"), "{text}");
}

#[test]
fn the_test_clock_and_fault_injection_are_served_on_the_ipv6_admin_listener() {
    let server = Server::start(&["--test-clock", "--fault-injection"]);
    let admin = server.url("admin");
    let clock = server.send(Method::GET, &format!("{admin}/_azuifer/clock"), &[], b"");
    assert_eq!(clock.status, 200, "{}", clock.body);
    let advanced = server.send(
        Method::POST,
        &format!("{admin}/_azuifer/clock/advance?seconds=3600"),
        &[],
        b"",
    );
    assert_eq!(advanced.status, 200, "{}", advanced.body);

    expect(server.call("queue", "PUT", "/jobs", &[], b""), 201);
    let rule = r#"{"service":"queue","method":"GET","path_prefix":"/testaccount/jobs","remaining":1,"status":503,"error_code":"ServerBusy"}"#;
    let created = server.send(
        Method::POST,
        &format!("{admin}/_admin/faults"),
        &[("content-type", "application/json")],
        rule.as_bytes(),
    );
    assert_eq!(created.status, 201, "{}", created.body);
    let injected = server.call("queue", "GET", "/jobs?comp=metadata", &[], b"");
    assert_eq!((injected.status, injected.code()), (503, "ServerBusy"));
    expect(
        server.call("queue", "GET", "/jobs?comp=metadata", &[], b""),
        200,
    );
    let cleared = server.send(Method::DELETE, &format!("{admin}/_admin/faults"), &[], b"");
    assert!(cleared.status < 300, "{}", cleared.body);
}

#[test]
fn a_generated_certificate_names_the_ipv6_loopback() {
    require_ipv6_loopback();
    let pem_holder = tempfile::tempdir().unwrap();
    let location: PathBuf = pem_holder.path().to_owned();
    let mut command = command(&[
        "serve",
        "--bind",
        "::1",
        "--port",
        "0",
        "--admin-port",
        "0",
        "--location",
        location.to_str().unwrap(),
        "--tls-generate",
        "--hns-accounts",
        ACCOUNT,
        "--shutdown-on-stdin-eof",
    ]);
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("start Azuifer");
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut urls = BTreeMap::new();
    let mut certificate = String::new();
    for line in lines.by_ref() {
        let line = line.unwrap();
        let (name, value) = line.split_once('=').unwrap();
        if name == "tls_cert" {
            certificate = value.to_owned();
        }
        if let Some(service) = name.strip_suffix("_url") {
            urls.insert(service.to_owned(), value.to_owned());
        }
        if name == "admin_url" {
            break;
        }
    }
    thread::spawn(move || lines.for_each(drop));
    let pem = std::fs::read(&certificate).unwrap();
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .add_root_certificate(reqwest::Certificate::from_pem(&pem).unwrap())
        .build()
        .unwrap();
    for (service, target) in [
        ("blob", "?comp=list"),
        ("queue", "?comp=list"),
        ("table", "/Tables"),
        ("dfs", "?resource=account"),
        ("file", "?comp=list"),
    ] {
        let url = &urls[service];
        assert!(url.starts_with("https://[::1]:"), "{url}");
        let separator = if target.contains('?') { '&' } else { '?' };
        // The handshake verifies that the certificate names ::1.
        let reply = client
            .get(format!(
                "{url}/{ACCOUNT}{target}{separator}{}",
                sas_query(service, None)
            ))
            .header("x-ms-version", VERSION)
            .header("accept", "application/json;odata=nometadata")
            .send()
            .unwrap_or_else(|error| panic!("{service}: {error}"));
        assert_eq!(reply.status().as_u16(), 200, "{service}");
    }
    drop(child.stdin.take());
    let _ = child.wait();
}

#[test]
fn doctor_recognises_an_instance_listening_on_the_ipv6_wildcard() {
    let server = Server::start_on("::", &[], Client::builder());
    // A wildcard address is not connectable everywhere; the probe must use the loopback of
    // the family the listener is bound to.
    let (blob, admin) = (server.url("blob"), server.url("admin"));
    let port = |url: &str| url.rsplit(':').next().unwrap().to_owned();
    assert!(blob.starts_with("http://[::]:"), "{blob}");
    let output = command(&[
        "doctor",
        "--bind",
        "::",
        "--in-memory",
        "--hns-accounts",
        ACCOUNT,
        "--port",
        &port(blob),
        "--admin-port",
        &port(admin),
    ])
    .output()
    .unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{text}");
    assert!(
        text.contains("is served by the running Azuifer instance"),
        "{text}"
    );
}
