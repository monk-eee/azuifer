//! The hard-link target's trailing dots (ADR-0057).

use super::*;

const TRAILING: &str = "x-ms-allow-trailing-dot";

fn dotted(emulator: &Emulator, path: &str, data: &[u8]) {
    let length = data.len().to_string();
    expect(
        emulator.send(
            "PUT",
            &format!("/{ACCOUNT}/dots/{path}"),
            &[
                ("x-ms-type", "file"),
                ("x-ms-content-length", &length),
                (TRAILING, "true"),
            ],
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
                (TRAILING, "true"),
            ],
            data,
        ),
        201,
    );
}

#[test]
fn a_hard_link_target_url_keeps_its_dots_only_with_the_request_header() {
    let emulator = Emulator::start(None);
    nfs_share(&emulator, "dots");
    dotted(&emulator, "tgt", b"plain!");
    dotted(&emulator, "tgt.", b"dotted");
    let target = format!("{}/{ACCOUNT}/dots/tgt.", emulator.base);
    for (link, headers, content) in [
        ("kept", vec![(TRAILING, "true")], b"dotted"),
        ("trimmed", vec![], b"plain!"),
    ] {
        let mut all = vec![("x-ms-type", "file"), ("x-ms-file-target-file", &target)];
        all.extend(headers);
        let created = emulator.send(
            "PUT",
            &format!("/{ACCOUNT}/dots/{link}?restype=hardlink"),
            &all,
            b"",
        );
        expect(created, 201);
        assert_eq!(read(&emulator, "dots", link), content, "{link}");
    }
}
