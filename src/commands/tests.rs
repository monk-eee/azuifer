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

fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    (listener, url)
}

/// Answers the next connection on `listener` with `reply`, then stops.
fn answer(listener: TcpListener, reply: String) {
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
}

fn serve_once(reply: &'static str) -> String {
    let (listener, url) = listener();
    answer(listener, reply.to_owned());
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
    let unrelated = dir.path().join(".azuifer-checkpoints");
    fs::create_dir(&unrelated).unwrap();
    fs::write(unrelated.join("notes"), b"keep").unwrap();
    reset(&config_at(Some(dir.path())), true).unwrap();
    assert!(dir.path().join("unrelated.txt").exists());
    assert_eq!(fs::read(unrelated.join("notes")).unwrap(), b"keep");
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

fn admin_config(port: u16) -> Config {
    let mut options = Options::default();
    options.in_memory = Some(true);
    options.admin_port = Some(port);
    Config::load(options).unwrap()
}

fn status_json(admin_url: &str, location: Option<&str>, services: &[&str]) -> String {
    serde_json::to_string(&Status {
        version: "0.0.0".into(),
        uptime_seconds: 1,
        storage: "persistent".into(),
        location: location.map(str::to_owned),
        services: services
            .iter()
            .map(|name| crate::admin::ServiceStatus {
                name: (*name).into(),
                url: format!("http://127.0.0.1:1/{name}"),
            })
            .collect(),
        admin_url: admin_url.into(),
        prometheus: false,
        otlp: false,
        fault_injection: false,
        admin_reset: false,
        admin_checkpoints: false,
        max_checkpoints: 8,
        request_log_size: 0,
        compatibility: None,
        accounts: Vec::new(),
    })
    .unwrap()
}

fn http_reply(code: &str, body: &str) -> String {
    format!("HTTP/1.0 {code}\r\n\r\n{body}")
}

fn port_of(url: &str) -> u16 {
    url.rsplit(':').next().unwrap().parse().unwrap()
}

#[test]
fn running_instance_needs_a_200_status_that_names_this_admin_address() {
    assert!(running_instance(&admin_config(0)).is_none());

    let cases = [
        ("not found", http_reply("404 Not Found", "{}"), false),
        ("not json", http_reply("200 OK", "nope"), false),
        ("another instance", String::new(), false),
        ("this instance", String::new(), true),
    ];
    for (label, reply, expected) in cases {
        let (socket, url) = listener();
        let port = port_of(&url);
        let reply = match label {
            "another instance" => {
                http_reply("200 OK", &status_json("http://127.0.0.1:1", None, &[]))
            }
            "this instance" => http_reply("200 OK", &status_json(&url, Some("/data"), &["blob"])),
            _ => reply,
        };
        answer(socket, reply);
        let found = running_instance(&admin_config(port));
        assert_eq!(found.is_some(), expected, "{label}");
    }
}

#[test]
fn http_get_names_an_address_that_cannot_be_resolved() {
    let error = http_get("http://not a host:80", "/readyz").unwrap_err();
    assert!(
        error.to_string().contains("invalid admin address"),
        "{error:#}"
    );
}

#[test]
fn the_nearest_existing_ancestor_falls_back_to_the_working_directory() {
    let dir = tempfile::tempdir().unwrap();
    let deep = dir.path().join("a").join("b");
    assert_eq!(nearest_existing(&deep), dir.path());
    assert_eq!(
        nearest_existing(Path::new("no-such-dir-azuifer/x")),
        Path::new(".")
    );
}

#[test]
fn a_mount_point_is_found_by_its_mountinfo_field() {
    let mountinfo = "36 35 98:0 /mnt1 /data rw,noatime - ext3 /dev/sda1 rw\n\
                     37 35 98:0 /mnt2 /other/data rw - ext4 /dev/sdb rw\n\
                     malformed\n";
    assert!(mounted_in(mountinfo, Path::new("/data")));
    assert!(mounted_in(mountinfo, Path::new("/other/data")));
    assert!(!mounted_in(mountinfo, Path::new("/mnt1")));
    assert!(!mounted_in(mountinfo, Path::new("/dat")));
    assert!(!mounted_in("", Path::new("/data")));
}

fn counts(report: &Report) -> (usize, usize, usize) {
    (report.passed, report.warned, report.failed)
}

#[test]
fn free_space_is_judged_by_how_much_is_left() {
    let path = Path::new("/data");
    let judge = |free: std::io::Result<u64>| {
        let mut report = Report::default();
        space_report(free, path, &mut report);
        counts(&report)
    };
    assert_eq!(judge(Ok(50 * MIB)), (0, 0, 1));
    assert_eq!(judge(Ok(500 * MIB)), (0, 1, 0));
    assert_eq!(judge(Ok(5 * GIB)), (1, 0, 0));
    assert_eq!(judge(Err(std::io::Error::other("no stat"))), (0, 1, 0));
}

#[test]
fn only_wal_mode_passes_the_journal_check() {
    let judge = |journal: rusqlite::Result<String>| {
        let mut report = Report::default();
        wal_report(journal, &mut report);
        counts(&report)
    };
    assert_eq!(judge(Ok("wal".into())), (1, 0, 0));
    assert_eq!(judge(Ok("WAL".into())), (1, 0, 0));
    assert_eq!(judge(Ok("delete".into())), (0, 0, 1));
    assert_eq!(judge(Err(rusqlite::Error::InvalidQuery)), (0, 0, 1));
}

#[test]
fn a_container_is_warned_about_loopback_binds_and_unmounted_storage() {
    let dir = tempfile::tempdir().unwrap();
    let judge = |config: &Config, mounted: bool| {
        let mut report = Report::default();
        container_report(config, |_| mounted, &mut report);
        counts(&report)
    };
    let persistent = |bind: Option<&str>| {
        let mut options = Options::default();
        options.location = Some(dir.path().to_path_buf());
        options.bind = bind.map(|address| address.parse().unwrap());
        options.allow_dev_key_on_bind = Some(true);
        Config::load(options).unwrap()
    };
    assert_eq!(judge(&persistent(None), false), (0, 2, 0));
    assert_eq!(judge(&persistent(None), true), (1, 1, 0));
    assert_eq!(judge(&persistent(Some("0.0.0.0")), true), (2, 0, 0));
    assert_eq!(judge(&persistent(Some("0.0.0.0")), false), (1, 1, 0));
    assert_eq!(judge(&admin_config(0), false), (0, 1, 0));
}

#[test]
fn a_held_lock_fails_the_check_unless_the_running_instance_owns_it() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("queue")).unwrap();
    let held = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.path().join("queue").join("queue.lock"))
        .unwrap();
    held.lock().unwrap();
    let judge = |running: Option<&Status>| {
        let mut report = Report::default();
        check_lock(dir.path(), running, &mut report);
        counts(&report)
    };
    let status = |location: Option<&str>, services: &[&str]| -> Status {
        serde_json::from_str(&status_json("http://127.0.0.1:1", location, services)).unwrap()
    };
    let here = dir.path().to_str().unwrap();

    assert_eq!(judge(None), (0, 0, 1));
    assert_eq!(judge(Some(&status(None, &["queue"]))), (0, 0, 1));
    assert_eq!(judge(Some(&status(Some(here), &["blob"]))), (0, 0, 1));
    assert_eq!(
        judge(Some(&status(Some("/elsewhere"), &["queue"]))),
        (0, 0, 1)
    );
    assert_eq!(judge(Some(&status(Some(here), &["queue"]))), (1, 0, 0));
}
