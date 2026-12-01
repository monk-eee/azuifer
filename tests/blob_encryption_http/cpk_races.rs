//! Concurrent customer-provided key (CPK) writes, reads and metadata updates (ADR-0064): one
//! exclusive create has one winner, a key opens only its own blobs however the requests
//! interleave, and neither a key nor its base64 form reaches the data directory, before or
//! after a restart.

use super::{Emulator, cpk_pair, header_str};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use reqwest::Method;
use std::{fs, path::Path, sync::Barrier, thread};

const WRITERS: usize = 16;
const KEYS: usize = 4;
const ROUNDS: usize = 5;

type Pair = (String, String);

/// Runs `work(i)` for `i` in `0..count` on as many threads, released together.
fn race<T: Send>(count: usize, work: impl Fn(usize) -> T + Sync) -> Vec<T> {
    let start = Barrier::new(count);
    thread::scope(|scope| {
        let pending: Vec<_> = (0..count)
            .map(|i| {
                let (start, work) = (&start, &work);
                scope.spawn(move || {
                    start.wait();
                    work(i)
                })
            })
            .collect();
        pending
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect()
    })
}

fn cpk(pair: &Pair) -> [(&str, &str); 3] {
    [
        ("x-ms-encryption-key", pair.0.as_str()),
        ("x-ms-encryption-key-sha256", pair.1.as_str()),
        ("x-ms-encryption-algorithm", "AES256"),
    ]
}

/// A request's status and Azure error code.
fn outcome(
    emulator: &Emulator,
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String) {
    let response = emulator.send(method, path, headers, body);
    let code = header_str(&response, "x-ms-error-code")
        .unwrap_or("")
        .to_owned();
    (response.status().as_u16(), code)
}

fn read(
    emulator: &Emulator,
    path: &str,
    headers: &[(&str, &str)],
) -> (u16, String, Option<String>) {
    let response = emulator.send(Method::GET, path, headers, b"");
    let status = response.status().as_u16();
    let code = header_str(&response, "x-ms-error-code")
        .unwrap_or("")
        .to_owned();
    let meta = header_str(&response, "x-ms-meta-owner").map(str::to_owned);
    let body = if status == 200 {
        response.text().unwrap()
    } else {
        String::new()
    };
    (status, if status == 200 { body } else { code }, meta)
}

fn files_below(directory: &Path, found: &mut Vec<std::path::PathBuf>) {
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files_below(&path, found);
        } else {
            found.push(path);
        }
    }
}

#[test]
fn concurrent_cpk_writes_reads_and_metadata_updates_stay_consistent_across_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let keys: Vec<Pair> = (0..KEYS as u8).map(|n| cpk_pair(0x40 + n * 0x11)).collect();
    let attached = |i: usize| keys[i % KEYS].clone();
    let winner;

    {
        let emulator = Emulator::start(Some(dir.path()));
        assert_eq!(
            emulator
                .send(Method::PUT, "/race?restype=container", &[], b"")
                .status(),
            201
        );

        // Every writer makes its own blob with its key and races for one exclusive create.
        let created = race(WRITERS, |i| {
            let key = attached(i);
            let mut headers = vec![("x-ms-blob-type", "BlockBlob")];
            headers.extend(cpk(&key));
            let own = outcome(
                &emulator,
                Method::PUT,
                &format!("/race/own-{i}"),
                &headers,
                format!("own-{i}").as_bytes(),
            );
            headers.push(("if-none-match", "*"));
            let shared = outcome(
                &emulator,
                Method::PUT,
                "/race/shared",
                &headers,
                format!("shared-{i}").as_bytes(),
            );
            (own, shared)
        });
        for (i, (own, _)) in created.iter().enumerate() {
            assert_eq!(own.0, 201, "own-{i}: {}", own.1);
        }
        let winners: Vec<_> = created
            .iter()
            .enumerate()
            .filter(|(_, (_, s))| s.0 == 201)
            .collect();
        assert_eq!(
            winners.len(),
            1,
            "one exclusive create wins: {:?}",
            created.iter().map(|(_, s)| s).collect::<Vec<_>>()
        );
        winner = winners[0].0;
        for (i, (_, shared)) in created.iter().enumerate().filter(|(i, _)| *i != winner) {
            assert_eq!(shared.0, 409, "writer {i} lost: {}", shared.1);
        }

        // Each writer then updates, reads and misreads its own blob, and every writer also
        // reads and updates the shared one.
        let wrong_sha = |key: &Pair, other: &Pair| {
            [
                ("x-ms-encryption-key", key.0.clone()),
                ("x-ms-encryption-key-sha256", other.1.clone()),
                ("x-ms-encryption-algorithm", "AES256".to_owned()),
            ]
        };
        let winner_key = attached(winner);
        let checks = race(WRITERS, |i| {
            let (key, other) = (attached(i), attached(i + 1));
            let path = format!("/race/own-{i}");
            let mut seen = Vec::new();
            for round in 0..ROUNDS {
                let value = format!("v{i}-{round}");
                let mut headers = vec![("x-ms-meta-owner", value.as_str())];
                headers.extend(cpk(&key));
                seen.push((
                    "set",
                    outcome(
                        &emulator,
                        Method::PUT,
                        &format!("{path}?comp=metadata"),
                        &headers,
                        b"",
                    ),
                ));
                seen.push((
                    "shared set",
                    outcome(
                        &emulator,
                        Method::PUT,
                        "/race/shared?comp=metadata",
                        &{
                            let mut shared = vec![("x-ms-meta-owner", value.as_str())];
                            shared.extend(cpk(&winner_key));
                            shared
                        },
                        b"",
                    ),
                ));
                let (status, body, _) = read(&emulator, &path, &cpk(&key));
                seen.push(("read", (status, body)));
                let (status, code, _) = read(&emulator, &path, &cpk(&other));
                seen.push(("wrong key", (status, code)));
                let mismatched = wrong_sha(&key, &other);
                let borrowed: Vec<(&str, &str)> =
                    mismatched.iter().map(|(n, v)| (*n, v.as_str())).collect();
                seen.push((
                    "wrong digest",
                    outcome(&emulator, Method::GET, &path, &borrowed, b""),
                ));
                let (status, body, _) = read(&emulator, "/race/shared", &cpk(&winner_key));
                seen.push(("shared read", (status, body)));
            }
            seen
        });
        for (i, seen) in checks.iter().enumerate() {
            for (what, (status, detail)) in seen {
                match *what {
                    "set" | "shared set" => assert_eq!(*status, 200, "writer {i} {what}: {detail}"),
                    "read" => assert_eq!(
                        (*status, detail.as_str()),
                        (200, format!("own-{i}").as_str())
                    ),
                    "shared read" => assert_eq!(
                        (*status, detail.as_str()),
                        (200, format!("shared-{winner}").as_str())
                    ),
                    "wrong key" => assert_eq!(
                        (*status, detail.as_str()),
                        (409, "BlobCustomerSpecifiedEncryptionMismatch"),
                        "writer {i}"
                    ),
                    _ => assert_eq!(*status, 400, "writer {i} {what}: {detail}"),
                }
            }
        }

        // Each writer was the only one to touch its own blob, so its last metadata survives.
        for i in 0..WRITERS {
            let (status, body, meta) =
                read(&emulator, &format!("/race/own-{i}"), &cpk(&attached(i)));
            assert_eq!((status, body.as_str()), (200, format!("own-{i}").as_str()));
            assert_eq!(
                meta,
                Some(format!("v{i}-{}", ROUNDS - 1)),
                "metadata of own-{i}"
            );
        }
        // The shared blob's metadata is whatever one writer set last, never a mixture.
        let (_, _, meta) = read(&emulator, "/race/shared", &cpk(&winner_key));
        let meta = meta.expect("the shared blob keeps its metadata");
        let valid = (0..WRITERS).any(|i| (0..ROUNDS).any(|round| meta == format!("v{i}-{round}")));
        assert!(valid, "shared metadata `{meta}` was never written");
    }

    // No key, raw or base64, reaches the data directory; the digests identify them instead.
    let mut files = Vec::new();
    files_below(dir.path(), &mut files);
    let mut digests = 0;
    for path in &files {
        let bytes = fs::read(path).unwrap();
        for (key, sha) in &keys {
            let raw = STANDARD.decode(key).unwrap();
            let leaked = |needle: &[u8]| bytes.windows(needle.len()).any(|window| window == needle);
            assert!(!leaked(&raw), "a raw key leaked into {}", path.display());
            assert!(
                !leaked(key.as_bytes()),
                "a base64 key leaked into {}",
                path.display()
            );
            digests += usize::from(leaked(sha.as_bytes()));
        }
    }
    assert!(
        digests >= KEYS,
        "the key digests are kept in metadata: {digests}"
    );

    // After a restart each key still opens exactly its own blobs.
    let emulator = Emulator::start(Some(dir.path()));
    for i in 0..WRITERS {
        let path = format!("/race/own-{i}");
        let (status, body, meta) = read(&emulator, &path, &cpk(&attached(i)));
        assert_eq!(
            (status, body.as_str()),
            (200, format!("own-{i}").as_str()),
            "own-{i} after the restart"
        );
        assert_eq!(meta, Some(format!("v{i}-{}", ROUNDS - 1)));
        let (status, code, _) = read(&emulator, &path, &cpk(&attached(i + 1)));
        assert_eq!(
            (status, code.as_str()),
            (409, "BlobCustomerSpecifiedEncryptionMismatch")
        );
        let (status, code, _) = read(&emulator, &path, &[]);
        assert_eq!(
            (status, code.as_str()),
            (409, "BlobUsesCustomerSpecifiedEncryption")
        );
    }
    let (status, body, _) = read(&emulator, "/race/shared", &cpk(&attached(winner)));
    assert_eq!(
        (status, body.as_str()),
        (200, format!("shared-{winner}").as_str())
    );
}
