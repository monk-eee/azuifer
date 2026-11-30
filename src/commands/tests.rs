use super::*;
use std::fs::File;

#[test]
fn uptime_is_human_readable() {
    assert_eq!(uptime(5), "5s");
    assert_eq!(uptime(125), "2m 5s");
    assert_eq!(uptime(3725), "1h 2m 5s");
}

#[test]
fn a_wildcard_listener_is_probed_on_loopback() {
    let probe = |address: &str| probe_address(address.parse().unwrap());
    assert_eq!(probe("0.0.0.0:10005"), "http://127.0.0.1:10005");
    assert_eq!(probe("[::]:10005"), "http://[::1]:10005");
    assert_eq!(probe("[::1]:10005"), "http://[::1]:10005");
    assert_eq!(probe("192.168.1.5:10005"), "http://192.168.1.5:10005");
}

#[test]
fn the_report_counts_each_outcome_and_only_failures_fail_it() {
    let mut report = Report::default();
    report.add(Outcome::Pass, "a", "ok");
    report.add(Outcome::Warn, "b", "careful");
    report.add(Outcome::Warn, "c", "careful");
    report.add(Outcome::Fail, "d", "broken");
    assert_eq!((report.passed, report.warned, report.failed), (1, 2, 1));
}

#[test]
fn a_path_that_is_not_there_is_not_a_mount_point() {
    let dir = tempfile::tempdir().unwrap();
    assert!(!is_mount_point(&dir.path().join("missing")));
}

#[test]
fn remove_tree_keeps_locked_files_until_released() {
    let dir = tempfile::tempdir().unwrap();
    let queue = dir.path().join("queue");
    fs::create_dir_all(queue.join("nested")).unwrap();
    fs::write(queue.join("queue.sqlite3"), b"x").unwrap();
    fs::write(queue.join("nested").join("f"), b"x").unwrap();
    let lock = queue.join("queue.lock");
    let file = File::create(&lock).unwrap();
    remove_tree(&queue, std::slice::from_ref(&lock)).unwrap();
    assert!(lock.exists() && !queue.join("nested").exists());
    drop(file);
    remove_tree(&queue, &[]).unwrap();
    assert!(!queue.exists());
}

fn serve_once(reply: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            // Read the whole request first: closing with unread data resets the connection.
            let mut request = Vec::new();
            let mut chunk = [0; 256];
            while !request.ends_with(b"\r\n\r\n") {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(read) => request.extend_from_slice(&chunk[..read]),
                }
            }
            let _ = stream.write_all(reply.as_bytes());
        }
    });
    url
}

fn config_at(location: Option<&Path>) -> Config {
    let mut options = Options::default();
    options.location = location.map(Path::to_path_buf);
    options.in_memory = location.is_none().then_some(true);
    Config::load(options).unwrap()
}

#[test]
fn http_get_refuses_a_url_that_is_not_plain_http() {
    let error = http_get("https://127.0.0.1:10005", "/readyz").unwrap_err();
    assert!(error.to_string().contains("must start with http://"));
}

#[test]
fn http_get_reports_a_malformed_response() {
    let error = http_get(&serve_once("not http at all"), "/readyz").unwrap_err();
    assert!(error.to_string().contains("malformed admin response"));
    let error = http_get(&serve_once("HTTP/1.0 oops\r\n\r\n"), "/readyz").unwrap_err();
    assert!(error.to_string().contains("malformed admin status line"));
}

#[test]
fn status_ready_needs_a_200_with_the_body_ready() {
    let busy = serve_once("HTTP/1.0 503 Service Unavailable\r\n\r\nready");
    let error = status(&busy, false, true).unwrap_err();
    assert!(error.to_string().contains("is not ready"));
    let starting = serve_once("HTTP/1.0 200 OK\r\n\r\nstarting");
    assert!(status(&starting, false, true).is_err());
    let ready = serve_once("HTTP/1.0 200 OK\r\n\r\nready\n");
    status(&ready, false, true).unwrap();
}

#[test]
fn status_reports_an_unreachable_instance_and_a_failing_health_check() {
    let closed = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}", listener.local_addr().unwrap())
    };
    let error = status(&closed, false, true).unwrap_err();
    assert!(error.to_string().contains("is not reachable"));
    let unhealthy = serve_once("HTTP/1.0 500 Internal Server Error\r\n\r\n");
    let error = status(&unhealthy, false, false).unwrap_err();
    assert!(error.to_string().contains("/healthz returned HTTP 500"));
}

#[test]
fn reset_has_nothing_to_do_in_memory_or_without_state() {
    reset(&config_at(None), true).unwrap();
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("unrelated.txt"), b"keep").unwrap();
    reset(&config_at(Some(dir.path())), true).unwrap();
    assert!(dir.path().join("unrelated.txt").exists());
}

#[test]
fn reset_refuses_without_yes_and_deletes_only_emulator_state_with_it() {
    let dir = tempfile::tempdir().unwrap();
    let content = dir.path().join("content");
    fs::create_dir_all(&content).unwrap();
    fs::write(content.join("extent"), b"x").unwrap();
    fs::write(dir.path().join("metadata.sqlite3"), b"x").unwrap();
    fs::write(dir.path().join("unrelated.txt"), b"keep").unwrap();
    let config = config_at(Some(dir.path()));

    let error = reset(&config, false).unwrap_err();
    assert!(error.to_string().contains("rerun with --yes"));
    assert!(content.join("extent").exists());

    reset(&config, true).unwrap();
    assert!(!content.exists() && !dir.path().join("metadata.sqlite3").exists());
    assert!(dir.path().join("unrelated.txt").exists());
}

#[test]
fn reset_refuses_while_another_process_holds_a_lock() {
    let dir = tempfile::tempdir().unwrap();
    let queue = dir.path().join("queue");
    fs::create_dir_all(&queue).unwrap();
    let lock = queue.join("queue.lock");
    let held = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock)
        .unwrap();
    held.lock().unwrap();
    fs::write(queue.join("queue.sqlite3"), b"x").unwrap();

    let error = reset(&config_at(Some(dir.path())), true).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("held by a running Azuifer process")
    );
    assert!(queue.join("queue.sqlite3").exists());
}
