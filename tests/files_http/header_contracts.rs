//! `x-ms-file-request-intent` and the separate source and destination trailing-dot headers
//! (ADR-0057).

use super::*;

const TRAILING: &str = "x-ms-allow-trailing-dot";
const SOURCE_TRAILING: &str = "x-ms-source-allow-trailing-dot";
const INTENT: &str = "x-ms-file-request-intent";
/// The content of `src`, and of `src.`: two different files that differ only by a trailing dot.
const PLAIN: &[u8] = b"aaaaaa";
const DOTTED: &[u8] = b"bbbbbb";

type Flags<'a> = (Option<&'a str>, Option<&'a str>);

/// Every way the two headers can be set: absent, `false` or `true`, each on its own.
const CASES: [Flags<'static>; 6] = [
    (None, None),
    (Some("true"), None),
    (Some("true"), Some("false")),
    (None, Some("true")),
    (Some("false"), Some("true")),
    (Some("true"), Some("true")),
];

fn kept(flag: Option<&str>) -> bool {
    flag == Some("true")
}

fn with_flags<'a>(
    mut headers: Vec<(&'a str, &'a str)>,
    (destination, source): Flags<'a>,
) -> Vec<(&'a str, &'a str)> {
    if let Some(value) = destination {
        headers.push((TRAILING, value));
    }
    if let Some(value) = source {
        headers.push((SOURCE_TRAILING, value));
    }
    headers
}

fn create(emulator: &Emulator, share: &str, path: &str, data: &[u8]) {
    expect(
        emulator.send(
            "PUT",
            &format!("/{ACCOUNT}/{share}/{path}"),
            &[
                ("x-ms-type", "file"),
                ("x-ms-content-length", &data.len().to_string()),
                (TRAILING, "true"),
            ],
            b"",
        ),
        201,
    );
    if !data.is_empty() {
        expect(
            emulator.send(
                "PUT",
                &format!("/{ACCOUNT}/{share}/{path}?comp=range"),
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
}

fn make_directory(emulator: &Emulator, share: &str, path: &str) {
    expect(
        emulator.send(
            "PUT",
            &format!("/{ACCOUNT}/{share}/{path}?restype=directory"),
            &[(TRAILING, "true")],
            b"",
        ),
        201,
    );
}

fn read(emulator: &Emulator, share: &str, path: &str, dots: bool) -> Reply {
    let headers: Vec<_> = dots.then_some((TRAILING, "true")).into_iter().collect();
    emulator.send("GET", &format!("/{ACCOUNT}/{share}/{path}"), &headers, b"")
}

/// `{stem}.{suffix}` holds `content` when the destination kept its dot and `{stem}{suffix}`
/// when it did not, and the other name does not exist.
fn assert_at(
    emulator: &Emulator,
    share: &str,
    (stem, suffix): (&str, &str),
    kept: bool,
    content: &[u8],
    label: &str,
) {
    let name = |dot: bool| format!("{stem}{}{suffix}", if dot { "." } else { "" });
    let here = read(emulator, share, &name(kept), kept);
    assert_eq!(here.status, 200, "{label}: {}", here.text());
    assert_eq!(here.body, content, "{label}");
    let there = read(emulator, share, &name(!kept), !kept);
    assert_eq!(there.status, 404, "{label}: {}", there.text());
}

/// `stem` holds `PLAIN` and `stem.` holds `DOTTED`.
fn pair(emulator: &Emulator, share: &str, stem: &str) {
    create(emulator, share, stem, PLAIN);
    create(emulator, share, &format!("{stem}."), DOTTED);
}

/// What the source named by `flag` holds: `src.` when the source header kept the dot.
fn source_content(flag: Option<&str>) -> &'static [u8] {
    if kept(flag) { DOTTED } else { PLAIN }
}

/// The file of `pair(stem)` that an operation named by `flag` left alone.
fn untouched(flag: Option<&str>, stem: &str) -> (String, &'static [u8]) {
    if kept(flag) {
        (stem.to_owned(), PLAIN)
    } else {
        (format!("{stem}."), DOTTED)
    }
}

#[test]
fn copy_file_reads_its_source_and_writes_its_destination_by_separate_headers() {
    let emulator = Emulator::start(None, &[]);
    share(&emulator, "dots");
    pair(&emulator, "dots", "src");
    let source = format!("{}/{ACCOUNT}/dots/src.", emulator.base);
    for (index, flags) in CASES.into_iter().enumerate() {
        let headers = with_flags(vec![("x-ms-copy-source", &source)], flags);
        let copied = emulator.send(
            "PUT",
            &format!("/{ACCOUNT}/dots/out{index}."),
            &headers,
            b"",
        );
        expect(copied, 202);
        assert_at(
            &emulator,
            "dots",
            (&format!("out{index}"), ""),
            kept(flags.0),
            source_content(flags.1),
            &format!("{flags:?}"),
        );
    }
}

#[test]
fn put_range_from_url_reads_its_source_and_writes_its_destination_by_separate_headers() {
    let emulator = Emulator::start(None, &[]);
    share(&emulator, "dots");
    pair(&emulator, "dots", "src");
    let source = format!("{}/{ACCOUNT}/dots/src.", emulator.base);
    for (index, flags) in CASES.into_iter().enumerate() {
        let stem = format!("dst{index}");
        pair(&emulator, "dots", &stem);
        let headers = with_flags(
            vec![
                ("x-ms-copy-source", &source),
                ("x-ms-source-range", "bytes=0-5"),
                ("x-ms-range", "bytes=0-5"),
                ("x-ms-write", "update"),
            ],
            flags,
        );
        let written = emulator.send(
            "PUT",
            &format!("/{ACCOUNT}/dots/{stem}.?comp=range"),
            &headers,
            b"",
        );
        expect(written, 201);
        let label = format!("{flags:?}");
        // The destination the request names took the source's bytes ...
        let target = if kept(flags.0) {
            format!("{stem}.")
        } else {
            stem.clone()
        };
        let written = read(&emulator, "dots", &target, kept(flags.0));
        assert_eq!(written.body, source_content(flags.1), "{label}");
        // ... and the file that differs from it only by a dot kept its own.
        let (other, content) = untouched(flags.0, &stem);
        let other = read(&emulator, "dots", &other, true);
        assert_eq!(other.body, content, "{label}");
    }
}

#[test]
fn rename_file_moves_its_source_to_its_destination_by_separate_headers() {
    let emulator = Emulator::start(None, &[]);
    share(&emulator, "dots");
    for (index, flags) in CASES.into_iter().enumerate() {
        let stem = format!("from{index}");
        pair(&emulator, "dots", &stem);
        let source = format!("{}/{ACCOUNT}/dots/{stem}.", emulator.base);
        let headers = with_flags(vec![("x-ms-file-rename-source", &source)], flags);
        let renamed = emulator.send(
            "PUT",
            &format!("/{ACCOUNT}/dots/to{index}.?comp=rename"),
            &headers,
            b"",
        );
        expect(renamed, 200);
        let label = format!("{flags:?}");
        assert_at(
            &emulator,
            "dots",
            (&format!("to{index}"), ""),
            kept(flags.0),
            source_content(flags.1),
            &label,
        );
        // The source that was not named is still there.
        let (left, content) = untouched(flags.1, &stem);
        let left = read(&emulator, "dots", &left, true);
        assert_eq!((left.status, left.body), (200, content.to_vec()), "{label}");
    }
}

#[test]
fn rename_directory_moves_its_source_to_its_destination_by_separate_headers() {
    let emulator = Emulator::start(None, &[]);
    share(&emulator, "dots");
    for (index, flags) in CASES.into_iter().enumerate() {
        let stem = format!("dir{index}");
        make_directory(&emulator, "dots", &stem);
        make_directory(&emulator, "dots", &format!("{stem}."));
        create(&emulator, "dots", &format!("{stem}/f"), PLAIN);
        create(&emulator, "dots", &format!("{stem}./f"), DOTTED);
        let source = format!("{}/{ACCOUNT}/dots/{stem}.", emulator.base);
        let headers = with_flags(vec![("x-ms-file-rename-source", &source)], flags);
        let renamed = emulator.send(
            "PUT",
            &format!("/{ACCOUNT}/dots/moved{index}.?restype=directory&comp=rename"),
            &headers,
            b"",
        );
        expect(renamed, 200);
        assert_at(
            &emulator,
            "dots",
            (&format!("moved{index}"), "/f"),
            kept(flags.0),
            source_content(flags.1),
            &format!("{flags:?}"),
        );
    }
}

#[test]
fn the_intent_header_accepts_only_backup_on_every_credential() {
    let emulator = Emulator::start(None, &[]);
    for (name, value) in [("accepted", "backup"), ("also-accepted", "Backup")] {
        expect(
            emulator.send(
                "PUT",
                &format!("/{ACCOUNT}/{name}?restype=share"),
                &[(INTENT, value)],
                b"",
            ),
            201,
        );
    }
    // An empty value counts as absent, so Shared Key needs no intent and accepts it.
    expect(
        emulator.send(
            "PUT",
            &format!("/{ACCOUNT}/empty?restype=share"),
            &[(INTENT, "")],
            b"",
        ),
        201,
    );
    for value in ["bogus", "backup,backup", "restore"] {
        expect_error(
            emulator.send(
                "PUT",
                &format!("/{ACCOUNT}/refused?restype=share"),
                &[(INTENT, value)],
                b"",
            ),
            400,
            "InvalidHeaderValue",
        );
    }
    expect_error(
        emulator.send(
            "HEAD",
            &format!("/{ACCOUNT}/refused?restype=share"),
            &[],
            b"",
        ),
        404,
        "ShareNotFound",
    );
    // Before 2022-11-02 the service does not know the header, so it is not read.
    expect(
        emulator.send(
            "PUT",
            &format!("/{ACCOUNT}/legacy?restype=share"),
            &[(INTENT, "bogus"), ("x-ms-version", "2021-10-04")],
            b"",
        ),
        201,
    );
}
