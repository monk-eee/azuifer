//! `POST /_admin/reset?reseed=true` racing with live traffic on Blob, Queue, Table and Files
//! (ADR-0063): no request fails with a server error or an authentication error, nothing
//! deadlocks, and once the traffic stops one more reset leaves exactly the seeded baseline,
//! usable, with no extent left behind, and the same after a restart.

use super::admin_reset::{ACCOUNT, DEV_KEY, extent_count, parse_json, send_signed};
use super::*;
use crate::common::server::AdminRequest as _;
use std::{path::Path, sync::Barrier, thread};

const TRAFFIC: usize = 8;
const ROUNDS: usize = 10;
const RESETTERS: usize = 2;
const RESETS: usize = 6;

const JSON: &[(&str, &str)] = &[("accept", "application/json;odata=nometadata")];

fn call(server: &Server, service: &str, method: &str, target: &str) -> (u16, String) {
    request(server, service, method, target, &[], None, vec![])
}

fn request(
    server: &Server,
    service: &str,
    method: &str,
    target: &str,
    extra: &[(&str, &str)],
    content_type: Option<&str>,
    body: Vec<u8>,
) -> (u16, String) {
    let response = send_signed(server, service, method, target, extra, content_type, body);
    (
        response.status().as_u16(),
        response.text().unwrap_or_default(),
    )
}

/// One round of valid traffic against the seeded resources of every service.
fn traffic(server: &Server, thread: usize, round: usize) -> Vec<(String, u16)> {
    let name = format!("{thread}-{round}");
    let blob = format!("/{ACCOUNT}/seeded/b{name}");
    let file = format!("/{ACCOUNT}/docs/f{name}");
    let message = format!("<QueueMessage><MessageText>m{name}</MessageText></QueueMessage>");
    let entity = format!(r#"{{"PartitionKey":"p","RowKey":"r{name}","V":"{name}"}}"#);
    let mut seen = Vec::new();
    let mut note = |what: &str, (status, _): (u16, String)| seen.push((what.to_owned(), status));
    note(
        "put blob",
        request(
            server,
            "blob",
            "PUT",
            &blob,
            &[("x-ms-blob-type", "BlockBlob")],
            Some("text/plain"),
            name.clone().into_bytes(),
        ),
    );
    note("get blob", call(server, "blob", "GET", &blob));
    note(
        "list blobs",
        call(
            server,
            "blob",
            "GET",
            &format!("/{ACCOUNT}/seeded?restype=container&comp=list"),
        ),
    );
    note(
        "add message",
        request(
            server,
            "queue",
            "POST",
            &format!("/{ACCOUNT}/jobs/messages"),
            &[],
            Some("application/xml"),
            message.into_bytes(),
        ),
    );
    note(
        "peek messages",
        call(
            server,
            "queue",
            "GET",
            &format!("/{ACCOUNT}/jobs/messages?peekonly=true"),
        ),
    );
    note(
        "insert entity",
        request(
            server,
            "table",
            "POST",
            &format!("/{ACCOUNT}/Items"),
            JSON,
            Some("application/json"),
            entity.into_bytes(),
        ),
    );
    note(
        "query entities",
        request(
            server,
            "table",
            "GET",
            &format!("/{ACCOUNT}/Items()"),
            JSON,
            None,
            vec![],
        ),
    );
    note(
        "create file",
        request(
            server,
            "file",
            "PUT",
            &file,
            &[("x-ms-type", "file"), ("x-ms-content-length", "8")],
            None,
            vec![],
        ),
    );
    note(
        "write range",
        request(
            server,
            "file",
            "PUT",
            &format!("{file}?comp=range"),
            &[("x-ms-write", "update"), ("x-ms-range", "bytes=0-7")],
            Some("application/octet-stream"),
            b"12345678".to_vec(),
        ),
    );
    note(
        "list files",
        call(
            server,
            "file",
            "GET",
            &format!("/{ACCOUNT}/docs?restype=directory&comp=list"),
        ),
    );
    seen
}

/// The seeded resources, and nothing else, exist and answer.
fn assert_baseline(server: &Server, at: &str) {
    let (status, body) = call(
        server,
        "blob",
        "GET",
        &format!("/{ACCOUNT}/seeded?restype=container&comp=list"),
    );
    assert_eq!(status, 200, "{at}: {body}");
    assert!(!body.contains("<Blob>"), "{at}: blobs left behind: {body}");
    let (status, body) = call(
        server,
        "queue",
        "GET",
        &format!("/{ACCOUNT}/jobs/messages?peekonly=true"),
    );
    assert_eq!(status, 200, "{at}: {body}");
    assert!(
        !body.contains("<QueueMessage>"),
        "{at}: messages left behind: {body}"
    );
    let (status, body) = request(
        server,
        "table",
        "GET",
        &format!("/{ACCOUNT}/Items()"),
        JSON,
        None,
        vec![],
    );
    assert_eq!(status, 200, "{at}: {body}");
    let rows = serde_json::from_str::<serde_json::Value>(&body).unwrap();
    assert_eq!(
        rows["value"].as_array().map(Vec::len),
        Some(0),
        "{at}: {body}"
    );
    let (status, body) = call(
        server,
        "file",
        "GET",
        &format!("/{ACCOUNT}/docs?restype=directory&comp=list"),
    );
    assert_eq!(status, 200, "{at}: {body}");
    assert!(!body.contains("<File>"), "{at}: files left behind: {body}");
}

fn run(location: Option<&Path>) {
    let scratch = tempfile::tempdir().unwrap();
    let config = scratch.path().join("races.toml");
    std::fs::write(
        &config,
        format!(
            "admin_reset = true\n[[accounts]]\nname = \"{ACCOUNT}\"\nkeys = [\"{DEV_KEY}\"]\n\
             containers = [\"seeded\"]\nqueues = [\"jobs\"]\ntables = [\"Items\"]\nshares = [\"docs\"]\n"
        ),
    )
    .unwrap();
    let location = location.map(|path| path.to_str().unwrap().to_owned());
    let mut args = vec![
        "--config",
        config.to_str().unwrap(),
        "--services",
        "blob,file,queue,table",
        "--queue-port",
        "0",
        "--table-port",
        "0",
        "--file-port",
        "0",
    ];
    if let Some(location) = &location {
        args.extend(["--location", location.as_str()]);
    }
    let reset = |server: &Server| {
        client()
            .post(format!("{}/_admin/reset?reseed=true", server.url("admin")))
            .with_admin_token()
            .send()
            .unwrap()
    };

    {
        let server = Server::start(&args, &[]);
        assert_baseline(&server, "at startup");

        let start = Barrier::new(TRAFFIC + RESETTERS);
        let (seen, resets) = thread::scope(|scope| {
            let (start, server) = (&start, &server);
            let writers: Vec<_> = (0..TRAFFIC)
                .map(|n| {
                    scope.spawn(move || {
                        start.wait();
                        (0..ROUNDS)
                            .flat_map(|round| traffic(server, n, round))
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            let resetters: Vec<_> = (0..RESETTERS)
                .map(|_| {
                    scope.spawn(move || {
                        start.wait();
                        (0..RESETS)
                            .map(|_| {
                                let response = client()
                                    .post(format!(
                                        "{}/_admin/reset?reseed=true",
                                        server.url("admin")
                                    ))
                                    .with_admin_token()
                                    .send()
                                    .unwrap();
                                (response.status().as_u16(), parse_json(response))
                            })
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            let seen: Vec<_> = writers
                .into_iter()
                .flat_map(|w| w.join().unwrap())
                .collect();
            let resets: Vec<_> = resetters
                .into_iter()
                .flat_map(|r| r.join().unwrap())
                .collect();
            (seen, resets)
        });

        for (what, status) in &seen {
            assert!(
                *status < 500 && !matches!(*status, 400 | 401 | 403),
                "{what} answered {status} while a reset raced it"
            );
        }
        for (status, body) in &resets {
            assert_eq!(
                (*status, &body["status"], &body["reseeded"]),
                (200, &"ok".into(), &true.into()),
                "{body}"
            );
        }

        // With the traffic over, one more reset leaves exactly the baseline and no extent.
        assert_eq!(reset(&server).status(), 200);
        assert_baseline(&server, "after the final reset");
        if let Some(location) = &location {
            let root = Path::new(location);
            assert_eq!(
                extent_count(&root.join("content")),
                0,
                "blob extents left behind"
            );
            assert_eq!(
                extent_count(&root.join("file").join("content")),
                0,
                "file extents left behind"
            );
        }

        // The baseline is usable: one write to each service.
        assert_eq!(
            request(
                &server,
                "blob",
                "PUT",
                &format!("/{ACCOUNT}/seeded/after"),
                &[("x-ms-blob-type", "BlockBlob")],
                Some("text/plain"),
                b"after".to_vec()
            )
            .0,
            201
        );
        assert_eq!(
            request(
                &server,
                "queue",
                "POST",
                &format!("/{ACCOUNT}/jobs/messages"),
                &[],
                Some("application/xml"),
                b"<QueueMessage><MessageText>after</MessageText></QueueMessage>".to_vec()
            )
            .0,
            201
        );
        assert_eq!(
            request(
                &server,
                "table",
                "POST",
                &format!("/{ACCOUNT}/Items"),
                JSON,
                Some("application/json"),
                br#"{"PartitionKey":"p","RowKey":"after"}"#.to_vec()
            )
            .0,
            201
        );
        assert_eq!(
            request(
                &server,
                "file",
                "PUT",
                &format!("/{ACCOUNT}/docs/after"),
                &[("x-ms-type", "file"), ("x-ms-content-length", "5")],
                None,
                vec![]
            )
            .0,
            201
        );
    }

    if location.is_some() {
        // A restart keeps the seeded resources and what was written after the reset, once each.
        let server = Server::start(&args, &[]);
        let (status, body) = call(&server, "blob", "GET", &format!("/{ACCOUNT}/seeded/after"));
        assert_eq!((status, body.as_str()), (200, "after"));
        let (_, listing) = call(
            &server,
            "blob",
            "GET",
            &format!("/{ACCOUNT}/seeded?restype=container&comp=list"),
        );
        assert_eq!(listing.matches("<Blob>").count(), 1, "{listing}");
        let (status, _) = call(
            &server,
            "file",
            "GET",
            &format!("/{ACCOUNT}/docs/after?comp=metadata"),
        );
        assert_eq!(status, 200);
        let (_, listing) = call(&server, "queue", "GET", &format!("/{ACCOUNT}?comp=list"));
        assert_eq!(listing.matches("<Name>jobs</Name>").count(), 1, "{listing}");
    }
}

#[test]
fn reset_with_reseed_racing_live_traffic_leaves_the_seeded_baseline_in_memory() {
    run(None);
}

#[test]
fn reset_with_reseed_racing_live_traffic_leaves_the_seeded_baseline_on_disk() {
    let directory = tempfile::tempdir().unwrap();
    run(Some(directory.path()));
}
