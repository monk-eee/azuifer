//! Concurrent Get User Delegation Key and User Delegation SAS requests across Queue, Table and
//! FileREST (ADR-0066): every caller gets a working key, each key signs only for its own
//! service however the requests interleave, and a SAS the clock has expired is refused to all.

use super::{
    ACCOUNT, DELEGATION_VERSION, DelegationKey, SasOpts, TEST_OID, TEST_TID, advance_clock,
    issue_key, sign_file, sign_queue, sign_table, start_basic_clock_server,
};
use crate::error_code;
use serde_json::{Value, json};
use std::{collections::BTreeSet, sync::Barrier, thread};

const WIDTH: usize = 12;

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

#[test]
fn concurrent_delegation_keys_and_sas_requests_stay_independent_across_services() {
    let (server, http, w, token) = start_basic_clock_server();
    let (qurl, turl, furl) = (server.url("queue"), server.url("table"), server.url("file"));
    let bearer = format!("Bearer {token}");

    assert_eq!(
        http.put(format!("{qurl}/{ACCOUNT}/jobs"))
            .header("x-ms-version", DELEGATION_VERSION)
            .header("authorization", &bearer)
            .send()
            .unwrap()
            .status(),
        201
    );
    assert_eq!(
        http.post(format!("{turl}/{ACCOUNT}/Tables"))
            .header("x-ms-version", DELEGATION_VERSION)
            .header("accept", "application/json;odata=nometadata")
            .header("content-type", "application/json")
            .header("authorization", &bearer)
            .body(json!({ "TableName": "Items" }).to_string())
            .send()
            .unwrap()
            .status(),
        201
    );
    assert_eq!(
        http.put(format!("{furl}/{ACCOUNT}/docs?restype=share"))
            .header("x-ms-version", "2024-11-04")
            .header("authorization", &bearer)
            .send()
            .unwrap()
            .status(),
        201
    );

    // WIDTH callers ask each service for a key at once.
    let issued = race(3 * WIDTH, |i| match i % 3 {
        0 => issue_key(&http, qurl, DELEGATION_VERSION, &token, &w, None).1,
        1 => issue_key(&http, turl, DELEGATION_VERSION, &token, &w, None).1,
        _ => issue_key(&http, furl, "2023-11-03", &token, &w, None).1,
    });
    let keys = |service: &str| -> Vec<&DelegationKey> {
        let found: Vec<_> = issued.iter().filter(|key| key.service == service).collect();
        assert_eq!(found.len(), WIDTH, "keys issued for `{service}`");
        for key in &found {
            assert_eq!((key.oid.as_str(), key.tid.as_str()), (TEST_OID, TEST_TID));
            assert_eq!(key.secret.len(), 32, "a 256-bit key");
        }
        found
    };
    let (queue_keys, table_keys, file_keys) = (keys("q"), keys("t"), keys("f"));

    // Every key works for its own service while WIDTH more callers replay a Queue key
    // against Table, which no interleaving may allow.
    let default = SasOpts::default();
    let used = race(4 * WIDTH, |i| {
        let n = i % WIDTH;
        match i / WIDTH {
            0 => {
                let sas = sign_queue(queue_keys[n], "jobs", "a", &w, &default);
                let body =
                    format!("<QueueMessage><MessageText>msg-{n}</MessageText></QueueMessage>");
                http.post(format!("{qurl}/{ACCOUNT}/jobs/messages?{sas}"))
                    .body(body)
                    .send()
                    .unwrap()
            }
            1 | 3 => {
                let key = if i / WIDTH == 1 {
                    table_keys[n]
                } else {
                    queue_keys[n]
                };
                let sas = sign_table(key, "Items", "a", &w, &default);
                http.post(format!("{turl}/{ACCOUNT}/Items?{sas}"))
                    .header("accept", "application/json;odata=nometadata")
                    .header("content-type", "application/json")
                    .body(json!({ "PartitionKey": "p", "RowKey": format!("r{n}") }).to_string())
                    .send()
                    .unwrap()
            }
            _ => {
                let sas = sign_file(file_keys[n], "s", "docs", None, "c", &w, &default);
                http.put(format!("{furl}/{ACCOUNT}/docs/f{n}.txt?{sas}"))
                    .header("x-ms-type", "file")
                    .header("x-ms-content-length", "4")
                    .send()
                    .unwrap()
            }
        }
    });
    for (i, response) in used.iter().enumerate() {
        let (status, code) = (response.status().as_u16(), error_code(response));
        if i / WIDTH == 3 {
            assert_eq!(status, 403, "a Queue key must not sign for Table: {code}");
            assert!(!code.is_empty());
        } else {
            assert_eq!(status, 201, "request {i}: {code}");
        }
    }

    // What the winners wrote is exactly what was sent, no more and no less.
    let read = sign_queue(queue_keys[0], "jobs", "r", &w, &default);
    let peeked = http
        .get(format!(
            "{qurl}/{ACCOUNT}/jobs/messages?peekonly=true&numofmessages=32&{read}"
        ))
        .send()
        .unwrap()
        .text()
        .unwrap();
    let texts: BTreeSet<_> = peeked
        .split("<MessageText>")
        .skip(1)
        .filter_map(|part| part.split("</MessageText>").next())
        .collect();
    assert_eq!(texts.len(), WIDTH, "{peeked}");
    assert!((0..WIDTH).all(|n| texts.contains(format!("msg-{n}").as_str())));

    let read = sign_table(table_keys[0], "Items", "r", &w, &default);
    let rows: Value = serde_json::from_str(
        &http
            .get(format!("{turl}/{ACCOUNT}/Items()?{read}"))
            .header("accept", "application/json;odata=nometadata")
            .send()
            .unwrap()
            .text()
            .unwrap(),
    )
    .unwrap();
    let row_keys: BTreeSet<_> = rows["value"]
        .as_array()
        .expect("a value array")
        .iter()
        .filter_map(|row| row["RowKey"].as_str())
        .collect();
    assert_eq!(row_keys.len(), WIDTH, "{rows}");

    let listing = sign_file(file_keys[0], "s", "docs", None, "rcwdl", &w, &default);
    let listed = http
        .get(format!(
            "{furl}/{ACCOUNT}/docs?restype=directory&comp=list&{listing}"
        ))
        .send()
        .unwrap()
        .text()
        .unwrap();
    assert_eq!(listed.matches("<File>").count(), WIDTH, "{listed}");

    // Past the SAS expiry but inside the key's, every SAS is refused, however many at once.
    advance_clock(&http, &server, 1900);
    let late = race(3 * WIDTH, |i| {
        let n = i / 3;
        match i % 3 {
            0 => {
                let sas = sign_queue(queue_keys[n], "jobs", "r", &w, &default);
                http.get(format!(
                    "{qurl}/{ACCOUNT}/jobs/messages?peekonly=true&{sas}"
                ))
            }
            1 => {
                let sas = sign_table(table_keys[n], "Items", "r", &w, &default);
                http.get(format!("{turl}/{ACCOUNT}/Items()?{sas}"))
                    .header("accept", "application/json;odata=nometadata")
            }
            _ => {
                let sas = sign_file(file_keys[n], "s", "docs", None, "rcwdl", &w, &default);
                http.get(format!(
                    "{furl}/{ACCOUNT}/docs?restype=directory&comp=list&{sas}"
                ))
            }
        }
        .send()
        .unwrap()
    });
    for (i, response) in late.iter().enumerate() {
        let (status, code) = (response.status().as_u16(), error_code(response));
        assert_eq!(status, 403, "request {i} with an expired SAS: {code}");
        assert!(!code.is_empty());
    }
}
