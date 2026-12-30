use crate::common::server;
use base64::{Engine as _, engine::general_purpose::STANDARD};

use std::{
    io::{BufReader, Read as _, Write as _},
    net::TcpListener,
    path::Path,
    process::{Command, Output, Stdio},
};

#[path = "cli_commands/accounts.rs"]
mod accounts;
#[path = "cli_commands/async_copy.rs"]
mod async_copy;
#[path = "cli_commands/azurite_compat.rs"]
mod azurite_compat;
#[path = "cli_commands/compat.rs"]
mod compat;
#[path = "cli_commands/doctor_edges.rs"]
mod doctor_edges;
#[path = "cli_commands/host_reg.rs"]
mod host_reg;
#[path = "cli_commands/init.rs"]
mod init;
#[path = "cli_commands/log_output.rs"]
mod log_output;
#[path = "cli_commands/seeding.rs"]
mod seeding;
#[path = "cli_commands/versions.rs"]
mod versions;

fn azuifer() -> Command {
    server::command(&["AZURITE_"])
}

fn run(args: &[&str]) -> Output {
    azuifer().args(args).output().expect("run Azuifer")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// A base64 account key of 32 copies of `byte`.
fn key(byte: u8) -> String {
    STANDARD.encode([byte; 32])
}

struct Server {
    _child: server::Process,
    admin: String,
}

impl Server {
    fn start(args: &[&str]) -> Self {
        Self::spawn(azuifer(), args)
    }

    fn spawn(mut command: Command, args: &[&str]) -> Self {
        let (child, listeners) = server::spawn(
            command
                .args(["serve", "--port", "0", "--admin-port", "0"])
                .args(args)
                .stderr(Stdio::null()),
        );
        Self {
            _child: child,
            admin: listeners.url("admin").into(),
        }
    }
}

fn path(path: &Path) -> &str {
    path.to_str().expect("UTF-8 path")
}

#[test]
fn conformance_exports_embedded_evidence_outside_the_checkout() {
    let cwd = tempfile::tempdir().unwrap();
    let output = azuifer()
        .current_dir(cwd.path())
        .env("AZUIFER_LOCATION", cwd.path().join("not-created"))
        .args(["conformance", "export"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["azure_differential_verified"], false);
    let matched = json["live_azure_evidence"]["matched_exchanges"]
        .as_u64()
        .unwrap();
    let planned = json["live_azure_evidence"]["target_exchanges"]
        .as_u64()
        .unwrap();
    assert!(
        matched > 0 && matched < planned,
        "scoped Azure evidence, not full parity"
    );
    assert_eq!(
        std::fs::read_dir(cwd.path()).unwrap().count(),
        0,
        "export leaves no runtime state"
    );
}

#[test]
fn status_reports_a_running_instance() {
    let server = Server::start(&["--in-memory", "--services", "queue,table", "--prometheus"]);
    let output = run(&["status", "--admin-url", &server.admin]);
    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(
        text.contains(&format!("Azuifer {} is running", env!("CARGO_PKG_VERSION"))),
        "{text}"
    );
    assert!(text.contains("Storage:   in-memory"), "{text}");
    assert!(
        text.contains("queue  http://127.0.0.1:") && text.contains("table  http://127.0.0.1:"),
        "{text}"
    );
    assert!(!text.contains("blob "), "{text}");
    assert!(
        text.contains(&format!("Metrics:   {}/metrics", server.admin)),
        "{text}"
    );
    assert!(text.contains("Compat:    strict\n"), "{text}");

    let output = run(&["status", "--admin-url", &server.admin, "--json"]);
    let json: serde_json::Value = serde_json::from_str(&stdout(&output)).unwrap();
    assert_eq!(json["services"].as_array().unwrap().len(), 2);
    assert_eq!(json["prometheus"], true);

    let output = run(&["status", "--admin-url", &server.admin, "--ready"]);
    assert!(output.status.success() && output.stdout.is_empty());
}

#[test]
fn status_finds_the_persisted_admin_token_after_a_restart() {
    let data = tempfile::tempdir().unwrap();
    let start = || {
        let mut command = azuifer();
        command.env_remove("AZUIFER_ADMIN_TOKEN");
        Server::spawn(
            command,
            &["--location", path(data.path()), "--services", "blob"],
        )
    };
    let token_file = data.path().join(azuniverse_runtime::ADMIN_TOKEN_FILE);
    let first = start();
    let token = azuniverse_runtime::AdminToken::read_file(&token_file).unwrap();
    drop(first);
    let restarted = start();
    let output = azuifer()
        .env_remove("AZUIFER_ADMIN_TOKEN")
        .args([
            "--location",
            path(data.path()),
            "status",
            "--admin-url",
            &restarted.admin,
            "--json",
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        !stdout(&output).contains(token.expose()),
        "status must not return an admin token"
    );
    let current = azuniverse_runtime::AdminToken::read_file(&token_file).unwrap();
    assert!(
        token.matches(current.expose().as_bytes()),
        "restart must preserve the token"
    );
}

#[test]
fn status_fails_when_nothing_is_listening() {
    let closed = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", closed.local_addr().unwrap());
    drop(closed);
    let output = run(&["status", "--admin-url", &url]);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("not reachable"),
        "{}",
        stderr(&output)
    );
    assert!(
        !run(&["status", "--ready", "--admin-url", &url])
            .status
            .success()
    );
}

#[test]
fn doctor_passes_for_in_memory_and_persistent_storage() {
    let output = run(&["doctor", "--in-memory", "--port", "0", "--admin-port", "0"]);
    assert!(
        output.status.success(),
        "{}{}",
        stdout(&output),
        stderr(&output)
    );
    let text = stdout(&output);
    assert!(text.contains("[PASS] Configuration: valid"), "{text}");
    assert!(text.contains("[PASS] Storage: in-memory"), "{text}");

    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let output = run(&[
        "doctor",
        "--location",
        path(&data),
        "--port",
        "0",
        "--admin-port",
        "0",
    ]);
    assert!(
        output.status.success(),
        "{}{}",
        stdout(&output),
        stderr(&output)
    );
    let text = stdout(&output);
    for expected in [
        "[PASS] Data directory:",
        "[PASS] SQLite WAL:",
        "[PASS] Directory lock:",
        "[PASS] Free disk:",
        "[PASS] Telemetry: no external export is configured",
    ] {
        assert!(text.contains(expected), "missing `{expected}` in:\n{text}");
    }
    assert!(!data.exists(), "doctor must not create the data directory");
    assert_eq!(
        std::fs::read_dir(dir.path()).unwrap().count(),
        0,
        "probe files are removed"
    );
}

#[test]
fn doctor_fails_on_invalid_configuration() {
    let output = run(&["doctor", "--in-memory", "--services", "nonsense"]);
    assert!(!output.status.success());
    assert!(
        stdout(&output).contains("[FAIL] Configuration:"),
        "{}",
        stdout(&output)
    );
}

#[test]
fn doctor_fails_when_a_port_is_taken() {
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port().to_string();
    let output = run(&[
        "doctor",
        "--in-memory",
        "--services",
        "blob",
        "--port",
        &port,
        "--admin-port",
        "0",
    ]);
    assert!(!output.status.success());
    let text = stdout(&output);
    assert!(text.contains("[FAIL] Port: blob"), "{text}");
    assert!(text.contains("already in use"), "{text}");
}

#[test]
fn doctor_and_reset_see_the_directory_lock_of_a_running_instance() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let _server = Server::start(&["--location", path(&data), "--services", "blob"]);

    let output = run(&[
        "doctor",
        "--location",
        path(&data),
        "--services",
        "blob",
        "--port",
        "0",
        "--admin-port",
        "0",
    ]);
    assert!(!output.status.success());
    assert!(
        stdout(&output).contains("[FAIL] Directory lock:"),
        "{}",
        stdout(&output)
    );

    let output = run(&["reset", "--location", path(&data), "--yes"]);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("held by a running Azuifer process"),
        "{}",
        stderr(&output)
    );
    assert!(
        data.join("metadata.sqlite3").exists(),
        "a locked directory is left intact"
    );
}

#[test]
fn doctor_fails_when_the_location_is_not_a_directory() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("occupied");
    std::fs::write(&file, b"x").unwrap();
    let output = run(&[
        "doctor",
        "--location",
        path(&file),
        "--port",
        "0",
        "--admin-port",
        "0",
    ]);
    assert!(!output.status.success());
    assert!(
        stdout(&output).contains("[FAIL] Storage:"),
        "{}",
        stdout(&output)
    );
}

#[test]
fn reset_requires_confirmation_then_removes_only_emulator_state() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    drop(Server::start(&["--location", path(&data)]));
    std::fs::write(data.join("notes.txt"), b"mine").unwrap();
    assert!(data.join("metadata.sqlite3").exists());
    assert!(data.join("queue").is_dir() && data.join("table").is_dir());

    let output = run(&["reset", "--location", path(&data)]);
    assert!(!output.status.success());
    assert!(stderr(&output).contains("--yes"), "{}", stderr(&output));
    assert!(
        data.join("metadata.sqlite3").exists(),
        "nothing is deleted without --yes"
    );

    let output = run(&["reset", "--location", path(&data), "--yes"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let mut left: Vec<_> = std::fs::read_dir(&data)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    left.sort();
    assert_eq!(left, ["notes.txt"]);

    let output = run(&["reset", "--location", path(&data), "--yes"]);
    assert!(output.status.success());
    assert!(
        stdout(&output).contains("No emulator state"),
        "{}",
        stdout(&output)
    );
}

#[test]
fn reset_in_memory_mode_has_nothing_to_delete() {
    let output = run(&["reset", "--in-memory", "--yes"]);
    assert!(output.status.success());
    assert!(
        stdout(&output).contains("Nothing persists"),
        "{}",
        stdout(&output)
    );
}

/// A stand-in admin listener: answers each request with the canned reply for its path, and
/// the first reply in `replies` named `*` for any other.
fn fake_admin(replies: &[(&'static str, &'static str)]) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let replies = replies.to_vec();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            // The client writes its request in pieces: read it all before answering, or
            // closing on unread data would reset the connection.
            let mut request = Vec::new();
            let mut chunk = [0; 256];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(read) => request.extend_from_slice(&chunk[..read]),
                }
            }
            let head = String::from_utf8_lossy(&request);
            let target = head.split_whitespace().nth(1).unwrap_or("").to_owned();
            let reply = replies
                .iter()
                .find(|(path, _)| *path == target)
                .or_else(|| replies.iter().find(|(path, _)| *path == "*"));
            if let Some((_, reply)) = reply {
                let _ = stream.write_all(reply.as_bytes());
            }
        }
    });
    url
}

fn http(status: &str, body: &str) -> &'static str {
    Box::leak(
        format!(
            "HTTP/1.0 {status}\r\nContent-Length: {}\r\nContent-Type: text/plain\r\n\r\n{body}",
            body.len()
        )
        .into_boxed_str(),
    )
}

#[test]
fn status_names_what_is_wrong_with_an_admin_listener_that_answers_badly() {
    let unhealthy = fake_admin(&[("*", http("503 Service Unavailable", "starting"))]);
    let output = run(&["status", "--admin-url", &unhealthy]);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains(&format!("{unhealthy}/healthz returned HTTP 503")),
        "{}",
        stderr(&output)
    );

    let no_status = fake_admin(&[
        ("/healthz", http("200 OK", "ok")),
        ("*", http("500 Internal Server Error", "boom")),
    ]);
    let output = run(&["status", "--admin-url", &no_status]);
    assert!(
        stderr(&output).contains("/status returned HTTP 500"),
        "{}",
        stderr(&output)
    );

    let not_json = fake_admin(&[("*", http("200 OK", "not json"))]);
    let output = run(&["status", "--admin-url", &not_json]);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("unexpected /status response"),
        "{}",
        stderr(&output)
    );
    let output = run(&["status", "--admin-url", &not_json, "--json"]);
    assert_eq!(
        stdout(&output).trim(),
        "not json",
        "--json prints the body as sent"
    );

    let not_http = fake_admin(&[("*", "garbage with no header terminator")]);
    let output = run(&["status", "--admin-url", &not_http]);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("malformed admin response"),
        "{}",
        stderr(&output)
    );
    let no_code = fake_admin(&[("*", "HTTP/1.0\r\n\r\nbody")]);
    let output = run(&["status", "--admin-url", &no_code]);
    assert!(
        stderr(&output).contains("malformed admin response"),
        "{}",
        stderr(&output)
    );

    let starting = fake_admin(&[("*", http("200 OK", "starting"))]);
    let output = run(&["status", "--admin-url", &starting, "--ready"]);
    assert!(
        stderr(&output).contains("is not ready"),
        "a 200 that does not say ready is not ready: {}",
        stderr(&output)
    );

    let args = ["status", "--admin-url", "https://127.0.0.1:1"];
    for flags in [&[][..], &["--ready"][..]] {
        let output = run(&[args.as_slice(), flags].concat());
        assert!(!output.status.success());
        assert!(
            stderr(&output).contains("must start with http://"),
            "{}",
            stderr(&output)
        );
    }
}

#[test]
fn status_reports_storage_exporters_and_a_long_uptime() {
    let body = r#"{"version":"9.9.9","uptime_seconds":7384,"storage":"persistent",
        "location":"/var/lib/azuifer","services":[{"name":"blob","url":"http://127.0.0.1:1"}],
        "admin_url":"http://127.0.0.1:2","prometheus":false,"otlp":true}"#;
    let admin = fake_admin(&[("*", http("200 OK", body))]);
    let output = run(&["status", "--admin-url", &admin]);
    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(
        text.contains("Azuifer 9.9.9 is running at http://127.0.0.1:2 (up 2h 3m 4s)"),
        "{text}"
    );
    assert!(
        text.contains("Storage:   persistent (/var/lib/azuifer)"),
        "{text}"
    );
    assert!(
        text.contains("OTLP:      exporting traces and metrics"),
        "{text}"
    );
    assert!(!text.contains("Metrics:"), "{text}");
}

#[test]
fn doctor_recognises_the_running_instance_it_is_asked_about() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let mut command = azuifer();
    command.current_dir(dir.path());
    let server = Server::spawn(command, &["--location", "data", "--services", "blob"]);
    let admin_port = server.admin.rsplit(':').next().unwrap().to_owned();
    let status = run(&["status", "--admin-url", &server.admin, "--json"]);
    assert!(status.status.success(), "{}", stderr(&status));
    let status: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    let port = status["services"][0]["url"]
        .as_str()
        .unwrap()
        .rsplit(':')
        .next()
        .unwrap();

    let output = run(&[
        "doctor",
        "--location",
        path(&data),
        "--services",
        "blob",
        "--port",
        port,
        "--admin-port",
        &admin_port,
    ]);
    let text = stdout(&output);
    assert!(output.status.success(), "{text}{}", stderr(&output));
    assert!(
        text.lines()
            .any(|line| line.starts_with("[PASS] Port: blob ")
                && line.contains("is served by the running Azuifer instance")),
        "{text}"
    );
    assert!(
        text.contains("[PASS] Directory lock: held by the running Azuifer instance"),
        "{text}"
    );
}

#[test]
fn doctor_does_not_credit_an_unrelated_port_or_storage_lock_to_a_healthy_instance() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("intended");
    let unrelated = dir.path().join("other");
    let server = Server::start(&["--location", path(&unrelated), "--services", "blob"]);
    let _holder = Server::start(&["--location", path(&data), "--services", "file"]);
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = occupied.local_addr().unwrap().port().to_string();
    let admin_port = server.admin.rsplit(':').next().unwrap();

    let output = run(&[
        "doctor",
        "--location",
        path(&data),
        "--services",
        "file",
        "--file-port",
        &port,
        "--admin-port",
        admin_port,
    ]);
    let text = stdout(&output);
    assert!(!output.status.success(), "{text}");
    assert!(
        text.lines()
            .any(|line| line.starts_with("[FAIL] Port: file ") && line.contains("already in use")),
        "{text}"
    );
    assert!(
        text.lines()
            .any(|line| line.starts_with("[FAIL] Directory lock: ")
                && line.contains("another process")),
        "{text}"
    );

    let same_data = Server::start(&["--location", path(&data), "--services", "blob"]);
    let admin_port = same_data.admin.rsplit(':').next().unwrap();
    let output = run(&[
        "doctor",
        "--location",
        path(&data),
        "--services",
        "blob",
        "--port",
        "0",
        "--admin-port",
        admin_port,
    ]);
    let text = stdout(&output);
    assert!(!output.status.success(), "{text}");
    assert!(
        text.lines()
            .any(|line| line.starts_with("[FAIL] Directory lock: ")
                && line
                    .replace('\\', "/")
                    .contains("file/azuifer.lock is held by another process")),
        "{text}"
    );
}

#[test]
fn doctor_plans_a_missing_data_directory_and_reports_the_telemetry_transport() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("a").join("b");
    for (protocol, label) in [("grpc", "OTLP/gRPC"), ("http", "OTLP/HTTP")] {
        let output = run(&[
            "doctor",
            "--location",
            path(&data),
            "--port",
            "0",
            "--admin-port",
            "0",
            "--otlp-endpoint",
            "http://127.0.0.1:1",
            "--otlp-protocol",
            protocol,
        ]);
        let text = stdout(&output);
        assert!(output.status.success(), "{text}{}", stderr(&output));
        assert!(
            text.contains(&format!(
                "[PASS] Telemetry: {label} export is configured; the collector is not contacted by doctor"
            )),
            "{text}"
        );
        assert!(
            text.contains(&format!(
                "(it will be created under {})",
                dir.path().display()
            )),
            "{text}"
        );
    }
    assert!(!data.exists());
}

#[cfg(unix)]
#[test]
fn reset_removes_a_symlinked_state_entry_without_following_it() {
    let dir = tempfile::tempdir().unwrap();
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("keep.txt"), b"precious").unwrap();
    let data = dir.path().join("data");
    std::fs::create_dir_all(&data).unwrap();
    std::os::unix::fs::symlink(&outside, data.join("content")).unwrap();
    std::fs::write(data.join("metadata.sqlite3"), b"x").unwrap();

    let output = run(&["reset", "--location", path(&data), "--yes"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(data.join("content").symlink_metadata().is_err());
    assert!(!data.join("metadata.sqlite3").exists());
    assert_eq!(
        std::fs::read(outside.join("keep.txt")).unwrap(),
        b"precious",
        "the link is removed, not what it points at"
    );
}

#[test]
fn doctor_reports_each_store_directory_and_fails_on_a_newer_corrupt_or_linked_one() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    drop(Server::start(&[
        "--location",
        path(&data),
        "--services",
        "blob,queue,table,file",
    ]));
    let doctor = |data: &Path| {
        run(&[
            "doctor",
            "--location",
            path(data),
            "--port",
            "0",
            "--admin-port",
            "0",
        ])
    };
    let healthy = doctor(&data);
    for store in ["Blob and DFS", "Files", "Queue", "Table"] {
        assert!(
            stdout(&healthy).contains(&format!("[PASS] {store} store:")),
            "{}",
            stdout(&healthy)
        );
    }

    let queue = data.join("queue").join("queue.sqlite3");
    rusqlite::Connection::open(&queue)
        .unwrap()
        .pragma_update(None, "user_version", 9999)
        .unwrap();
    let newer = doctor(&data);
    assert!(!newer.status.success());
    assert!(
        stdout(&newer).contains("[FAIL] Queue store:") && stdout(&newer).contains("newer Azuifer"),
        "{}",
        stdout(&newer)
    );

    std::fs::write(data.join("table").join("table.sqlite3"), vec![7u8; 8192]).unwrap();
    for suffix in ["-wal", "-shm"] {
        let _ = std::fs::remove_file(data.join("table").join(format!("table.sqlite3{suffix}")));
    }
    let corrupt = doctor(&data);
    assert!(
        stdout(&corrupt).contains("[FAIL] Table store:")
            && stdout(&corrupt).contains("table.sqlite3"),
        "{}",
        stdout(&corrupt)
    );

    let blob = data.join("content");
    let moved = data.join("content.real");
    std::fs::rename(&blob, &moved).unwrap();
    if link_to(&moved, &blob) {
        let linked = doctor(&data);
        assert!(
            stdout(&linked).contains("[FAIL] Blob and DFS store:")
                && stdout(&linked).contains("is a link"),
            "{}",
            stdout(&linked)
        );
    }
}

/// Links `at` to the directory `target`, with a junction where Windows will not make a symbolic
/// link. False when neither can be made.
fn link_to(target: &Path, at: &Path) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, at).is_ok()
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_dir(target, at).is_ok()
            || Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(at)
                .arg(target)
                .stdout(Stdio::null())
                .status()
                .is_ok_and(|status| status.success())
    }
}
