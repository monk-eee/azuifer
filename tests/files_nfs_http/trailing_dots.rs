//! Trailing dots on NFS shares: hard links and symbolic links preserve trailing dots
//! without requiring `x-ms-allow-trailing-dot`, including when it is `false` (ADR-0057).

use super::*;

const TRAILING: &str = "x-ms-allow-trailing-dot";

fn create_file(emulator: &Emulator, path: &str, data: &[u8]) {
    let length = data.len().to_string();
    expect(
        emulator.send(
            "PUT",
            &format!("/{ACCOUNT}/dots/{path}"),
            &[("x-ms-type", "file"), ("x-ms-content-length", &length)],
            b"",
        ),
        201,
    );
    expect(
        emulator.send(
            "PUT",
            &format!("/{ACCOUNT}/dots/{path}?comp=range"),
            &[
                ("x-ms-range", &format!("bytes=0-{}", data.len() - 1)),
                ("x-ms-write", "update"),
            ],
            data,
        ),
        201,
    );
}

#[test]
fn nfs_hard_links_and_symlinks_preserve_trailing_dots_without_header() {
    let emulator = Emulator::start(None);
    nfs_share(&emulator, "dots");
    expect(
        emulator.send(
            "PUT",
            &format!("/{ACCOUNT}/dots/dir.?restype=directory"),
            &[],
            b"",
        ),
        201,
    );
    create_file(&emulator, "dir./tgt", b"plain!");
    create_file(&emulator, "dir./tgt.", b"dotted");

    let target_url = format!("{}/{ACCOUNT}/dots/dir./tgt.", emulator.base);
    // Both URL form and relative path form of x-ms-file-target-file keep trailing dots on
    // NFS regardless of whether x-ms-allow-trailing-dot is absent, false, or true.
    for (link, target, header) in [
        ("dir./from-url-absent.", target_url.as_str(), None),
        ("dir./from-url-false.", target_url.as_str(), Some("false")),
        ("dir./from-url-true.", target_url.as_str(), Some("true")),
        ("dir./from-path-absent.", "dir./tgt.", None),
        ("dir./from-path-false.", "dir./tgt.", Some("false")),
    ] {
        let mut headers = vec![("x-ms-type", "file"), ("x-ms-file-target-file", target)];
        if let Some(value) = header {
            headers.push((TRAILING, value));
        }
        expect(
            emulator.send(
                "PUT",
                &format!("/{ACCOUNT}/dots/{link}?restype=hardlink"),
                &headers,
                b"",
            ),
            201,
        );
        assert_eq!(
            expect(
                emulator.send("GET", &format!("/{ACCOUNT}/dots/{link}"), &[], b""),
                200,
            )
            .body,
            b"dotted",
            "{link}"
        );
        // The trimmed name does not exist because the link name kept its trailing dot.
        let trimmed = link.trim_end_matches('.');
        expect_error(
            emulator.send("GET", &format!("/{ACCOUNT}/dots/{trimmed}"), &[], b""),
            404,
            "ResourceNotFound",
        );
    }

    // Symbolic link create and read preserve trailing dots on both link path and target text
    // without x-ms-allow-trailing-dot (and with x-ms-allow-trailing-dot: false).
    expect(
        emulator.send(
            "PUT",
            &format!("/{ACCOUNT}/dots/dir./sym.?restype=symboliclink"),
            &[("x-ms-link-text", "../dir./tgt."), (TRAILING, "false")],
            b"",
        ),
        201,
    );
    let sym = expect(
        emulator.send(
            "GET",
            &format!("/{ACCOUNT}/dots/dir./sym.?restype=symboliclink"),
            &[],
            b"",
        ),
        200,
    );
    assert_eq!(sym.header("x-ms-link-text"), "../dir./tgt.");
    expect_error(
        emulator.send(
            "GET",
            &format!("/{ACCOUNT}/dots/dir./sym?restype=symboliclink"),
            &[],
            b"",
        ),
        404,
        "ResourceNotFound",
    );
}
