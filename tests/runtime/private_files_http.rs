//! Other people with an account on the same computer can't open stored data or keys, even when
//! an earlier version left them open. Folders that the user chose stay as they are.

use crate::common::server;
use crate::seed_export_http::{Server, binary, export, payload, seed_config, stderr};
use std::{fs, path::Path};

/// Anybody may see these: they hold no data.
const PUBLIC: [&str; 2] = ["azuifer.lock", "tls/azuifer-dev.crt"];

#[cfg(unix)]
mod system {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    fn walk(path: &Path, visit: &mut impl FnMut(&Path) -> bool) {
        if visit(path) && path.is_dir() {
            for entry in fs::read_dir(path).unwrap() {
                walk(&entry.unwrap().path(), visit);
            }
        }
    }

    /// Gives a new folder the permissions of one on a shared computer.
    pub(super) fn share(folder: &Path) {
        fs::set_permissions(folder, fs::Permissions::from_mode(0o755)).unwrap();
    }

    pub(super) fn let_others_change(folder: &Path) {
        fs::set_permissions(folder, fs::Permissions::from_mode(0o777)).unwrap();
    }

    /// Leaves everything in `location` as earlier versions did with umask 022.
    pub(super) fn loosen(location: &Path) {
        walk(location, &mut |path| {
            let mode = if path.is_dir() { 0o755 } else { 0o644 };
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
            true
        });
    }

    /// The files in `location` that another user can open.
    pub(super) fn open_files(location: &Path) -> Vec<String> {
        assert_eq!(mode(location), 0o755, "the user's folder stays as it is");
        let mut open = Vec::new();
        walk(location, &mut |path| {
            let reachable = mode(path) & 0o077 != 0;
            if reachable && path.is_file() {
                open.push(name(location, path));
            }
            reachable
        });
        open.sort();
        open
    }

    fn name(location: &Path, path: &Path) -> String {
        path.strip_prefix(location)
            .unwrap()
            .to_string_lossy()
            .into_owned()
    }
}

#[cfg(windows)]
mod system {
    use super::*;
    use std::process::Command;

    fn icacls(path: &Path, arguments: &[&str]) {
        let output = Command::new("icacls")
            .arg(path)
            .args(arguments)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
    }

    /// Gives a new folder the permissions of one on a second drive.
    pub(super) fn share(folder: &Path) {
        icacls(
            folder,
            &[
                "/grant",
                "*S-1-5-32-545:(OI)(CI)RX",
                "*S-1-5-11:(OI)(CI)M",
                "/q",
            ],
        );
    }

    pub(super) fn let_others_change(folder: &Path) {
        share(folder);
    }

    /// Leaves everything in `location` as earlier versions did: with the folder's permissions.
    pub(super) fn loosen(location: &Path) {
        icacls(location, &["/reset", "/t", "/q"]);
    }

    /// The files in `location` that another user can open. `icacls` writes each path, and its
    /// access list on the next line.
    pub(super) fn open_files(location: &Path) -> Vec<String> {
        let scratch = tempfile::tempdir().unwrap();
        let saved = scratch.path().join("saved");
        icacls(location, &["/save", &saved.to_string_lossy(), "/t", "/q"]);
        let bytes = fs::read(saved).unwrap();
        let text: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        let text = String::from_utf16(&text).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        let root = location.file_name().unwrap().to_string_lossy();
        let mut open = Vec::new();
        for [path, access] in lines.as_chunks::<2>().0 {
            let everybody = [";;;BU)", ";;;AU)", ";;;WD)"];
            let is_open = everybody.iter().any(|group| access.contains(group));
            let Some(name) = path.strip_prefix(&format!("{root}\\")) else {
                assert!(is_open, "the user's folder stays as it is");
                continue;
            };
            if is_open && location.join(name).is_file() {
                open.push(name.replace('\\', "/"));
            }
        }
        open.sort();
        open
    }
}

fn checkpoint(server: &Server, method: reqwest::Method, path: &str) {
    let url = format!("{}/_admin/checkpoints/{path}", server.urls["admin"]);
    let response = server::admin(server::client(60).request(method, url))
        .send()
        .unwrap();
    assert!(response.status().is_success(), "{}", response.status());
}

fn upload(server: &Server, name: &str) {
    let headers = [("x-ms-blob-type", "BlockBlob")];
    let response = server.request("PUT", "blob", name, &headers, payload());
    assert_eq!(response.status(), 201);
}

fn generate_certificate(location: &Path) {
    let mut command = server::serve(binary(), Some("blob"), Some(location));
    let (mut child, _) = server::spawn(command.arg("--tls-generate"));
    assert!(child.shutdown().unwrap().expect("timely stop").success());
}

#[test]
fn stored_data_is_private_and_data_from_earlier_versions_becomes_so() {
    let home = tempfile::tempdir().unwrap();
    system::share(home.path());
    let config = seed_config(home.path());
    let settings = fs::read_to_string(&config).unwrap();
    fs::write(&config, format!("admin_checkpoints = true\n{settings}")).unwrap();
    let data = home.path().join("data");
    fs::create_dir(&data).unwrap();
    generate_certificate(&data);

    let server = Server::start(&config, &data);
    upload(&server, "assets/new.bin");
    checkpoint(&server, reqwest::Method::POST, "first");
    // On Windows nobody else can open the new `tls` folder at all.
    let new = if cfg!(windows) { &PUBLIC[..1] } else { &PUBLIC };
    assert_eq!(system::open_files(&data), new, "while it runs");
    server.stop();
    assert_eq!(system::open_files(&data), new, "after a stop");

    system::loosen(&data);
    let open = system::open_files(&data);
    assert!(open.contains(&"file/metadata.sqlite3".into()), "{open:?}");
    assert!(
        open.iter().any(|name| name.starts_with("content/")),
        "{open:?}"
    );
    // Without TLS, so that a key which isn't used now is protected too.
    let server = Server::start(&config, &data);
    assert_eq!(system::open_files(&data), PUBLIC, "after the update");
    upload(&server, "assets/later.bin");
    checkpoint(&server, reqwest::Method::POST, "first/restore");
    assert_eq!(system::open_files(&data), PUBLIC, "after a restore");
    for name in ["assets/new.bin", "assets/images/logo.bin"] {
        let content = server.get("blob", name, &[]).bytes().unwrap();
        assert_eq!(content.to_vec(), payload());
    }
    assert_eq!(
        server.get("file", "docs/top.txt", &[]).text().unwrap(),
        "top"
    );
    server.stop();
    generate_certificate(&data);
    assert_eq!(
        system::open_files(&data),
        PUBLIC,
        "with the old certificate"
    );
}

#[test]
fn a_folder_that_others_can_change_gives_a_warning_in_the_log_file() {
    const WARNING: &str = "other users of this computer can add";
    let home = tempfile::tempdir().unwrap();
    system::share(home.path());
    // The log file is in the data folder, which doesn't exist at the first start.
    let data = home.path().join("data");
    let log = data.join("azuifer.log");
    let start = || {
        let mut command = server::serve(binary(), Some("blob"), Some(&data));
        let (mut child, _) = server::spawn(command.arg("--log-file").arg(&log));
        assert!(child.shutdown().unwrap().expect("timely stop").success());
        fs::read_to_string(&log).unwrap()
    };
    let text = start();
    assert!(!text.contains(WARNING), "a new folder is safe: {text}");
    system::let_others_change(&data);
    let text = start();
    assert_eq!(text.matches(WARNING).count(), 1, "{text}");
}

#[test]
fn an_export_is_private_only_if_it_holds_the_account_keys() {
    let home = tempfile::tempdir().unwrap();
    system::share(home.path());
    let config = seed_config(home.path());
    let data = home.path().join("data");
    Server::start(&config, &data).stop();
    for (extra, expected) in [(&[][..], true), (&["--include-keys", "--force"][..], false)] {
        let bundle = home.path().join("bundle");
        let output = export(&config, &data, &bundle, extra);
        assert!(output.status.success(), "{}", stderr(&output));
        let open = system::open_files(&bundle);
        assert_eq!(open.contains(&"azuifer.toml".into()), expected, "{open:?}");
        assert!(open.contains(&"fixtures/0001.bin".into()), "{open:?}");
    }
}
