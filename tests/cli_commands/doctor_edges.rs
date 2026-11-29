//! `azuifer doctor`, `status` and `reset` on the environments that break them: a data
//! directory the image user cannot write, an address that cannot be bound, a lock path that
//! cannot be opened, and an admin URL without a port.

use super::*;

fn doctor_in(dir: &Path, extra: &[&str]) -> Output {
    let mut args = vec![
        "doctor",
        "--location",
        path(dir),
        "--services",
        "blob",
        "--port",
        "0",
        "--admin-port",
        "0",
    ];
    args.extend_from_slice(extra);
    run(&args)
}

#[cfg(unix)]
#[test]
fn doctor_names_a_data_directory_the_image_user_cannot_write() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    let volume = dir.path().join("volume");
    std::fs::create_dir(&volume).unwrap();
    std::fs::set_permissions(&volume, std::fs::Permissions::from_mode(0o555)).unwrap();
    // Root (as in some containers) writes anywhere, so there is nothing to observe then.
    let denied = std::fs::write(volume.join("probe"), b"x").is_err();
    let output = doctor_in(&volume, &[]);
    std::fs::set_permissions(&volume, std::fs::Permissions::from_mode(0o755)).unwrap();
    if !denied {
        return;
    }
    let text = stdout(&output);
    assert!(!output.status.success(), "{text}");
    assert!(text.contains("[FAIL] Data directory"), "{text}");
    assert!(text.contains("is not writable"), "{text}");
    assert!(
        text.contains("writable by the image user (65532)"),
        "the message says what to fix: {text}"
    );
}

#[test]
fn doctor_reports_an_address_that_cannot_be_bound() {
    // 192.0.2.0/24 is reserved for documentation, so no interface owns an address in it.
    let output = azuifer()
        .env(
            "AZUIFER_ACCOUNT_KEY",
            "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
        )
        .args([
            "doctor",
            "--in-memory",
            "--services",
            "blob",
            "--bind",
            "192.0.2.1",
            "--port",
            "45123",
            "--admin-port",
            "0",
        ])
        .output()
        .expect("run Azuifer");
    let text = stdout(&output);
    assert!(!output.status.success(), "{text}");
    assert!(text.contains("[FAIL] Port: blob"), "{text}");
    assert!(text.contains("cannot be bound"), "{text}");
    assert!(
        !text.contains("already in use"),
        "an unbindable address is not a busy port: {text}"
    );
}

#[test]
fn doctor_and_reset_report_a_lock_path_that_cannot_be_opened() {
    let dir = tempfile::tempdir().unwrap();
    // A directory where the lock file belongs: it exists, so it is not "no lock yet", and
    // it cannot be opened as a file on any platform.
    std::fs::create_dir(dir.path().join("azuifer.lock")).unwrap();

    let output = doctor_in(dir.path(), &[]);
    let text = stdout(&output);
    assert!(!output.status.success(), "{text}");
    assert!(text.contains("[FAIL] Directory lock"), "{text}");
    assert!(text.contains("could not open"), "{text}");
    assert!(text.contains("azuifer.lock"), "{text}");

    let output = run(&["reset", "--location", path(dir.path()), "--yes"]);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("could not open"),
        "reset names the file it could not open: {}",
        stderr(&output)
    );
    assert!(
        dir.path().join("azuifer.lock").exists(),
        "a failed reset removes nothing"
    );
}

#[test]
fn status_assumes_port_80_for_an_admin_url_without_one() {
    // Nothing of Azuifer's listens there. Whatever does answer, or nothing, is not a healthy
    // instance, so the command fails and says which address it tried.
    let output = run(&["status", "--admin-url", "http://127.0.0.1"]);
    assert!(!output.status.success());
    let error = stderr(&output);
    assert!(
        !error.contains("invalid admin address"),
        "a host without a port is still a valid address: {error}"
    );
}
