//! Queue and Table end-to-end User Delegation SAS HTTP tests (ADR-0066).

use super::{
    ACCOUNT, DELEGATION_VERSION, DEV_KEY, SasOpts, advance_clock, encode, fixed_claims, hmac_sign,
    issue_key, key_info_body, request_key, shared_key_header, sign_queue, sign_table,
    start_basic_clock_server, tag,
};
use crate::{error_code, unsigned};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::json;

#[test]
fn queue_user_delegation_sas_end_to_end_and_security_boundaries() {
    let (server, http, w, token) = start_basic_clock_server();
    let qurl = server.url("queue");

    // Shared Key and wrong verb rejected on Get User Delegation Key; >7d expiry returns 400.
    let sk = http
        .post(format!(
            "{qurl}/{ACCOUNT}?restype=service&comp=userdelegationkey"
        ))
        .header("x-ms-version", DELEGATION_VERSION)
        .header("x-ms-date", &w.http_date)
        .header(
            "authorization",
            shared_key_header(&format!("/{ACCOUNT}"), &w.http_date),
        )
        .body(key_info_body(&w.key_start, &w.key_expiry, None))
        .send()
        .unwrap();
    assert_eq!(
        (sk.status().as_u16(), error_code(&sk).as_str()),
        (403, "AuthenticationFailed")
    );
    assert_eq!(
        http.get(format!(
            "{qurl}/{ACCOUNT}?restype=service&comp=userdelegationkey"
        ))
        .header("x-ms-version", DELEGATION_VERSION)
        .header("authorization", format!("Bearer {token}"))
        .send()
        .unwrap()
        .status(),
        405
    );
    assert_eq!(
        request_key(
            &http,
            qurl,
            DELEGATION_VERSION,
            &token,
            &w.key_start,
            &w.too_long_expiry,
            None,
        )
        .0,
        400
    );

    let (_, qkey) = issue_key(&http, qurl, DELEGATION_VERSION, &token, &w, None);
    assert_eq!(qkey.service, "q");
    let (_, bkey) = issue_key(
        &http,
        server.url("blob"),
        DELEGATION_VERSION,
        &token,
        &w,
        None,
    );
    assert_eq!(bkey.service, "b");

    assert_eq!(
        http.put(format!("{qurl}/{ACCOUNT}/jobs"))
            .header("x-ms-version", DELEGATION_VERSION)
            .header("authorization", format!("Bearer {token}"))
            .send()
            .unwrap()
            .status(),
        201
    );

    // Add-only SAS puts message, cannot peek or delete queue.
    let add = sign_queue(&qkey, "jobs", "a", &w, &SasOpts::default());
    assert_eq!(
        http.post(format!("{qurl}/{ACCOUNT}/jobs/messages?{add}"))
            .body("<QueueMessage><MessageText>hello</MessageText></QueueMessage>")
            .send()
            .unwrap()
            .status(),
        201
    );
    let denied_peek = http
        .get(format!(
            "{qurl}/{ACCOUNT}/jobs/messages?peekonly=true&{add}"
        ))
        .send()
        .unwrap();
    assert_eq!(
        (
            denied_peek.status().as_u16(),
            error_code(&denied_peek).as_str()
        ),
        (403, "AuthorizationPermissionMismatch")
    );
    assert_eq!(
        http.delete(format!("{qurl}/{ACCOUNT}/jobs?{add}"))
            .send()
            .unwrap()
            .status(),
        403
    );

    // Read-only SAS peeks and reads metadata, cannot dequeue.
    let read = sign_queue(&qkey, "jobs", "r", &w, &SasOpts::default());
    let peek = http
        .get(format!(
            "{qurl}/{ACCOUNT}/jobs/messages?peekonly=true&{read}"
        ))
        .send()
        .unwrap();
    assert_eq!(peek.status(), 200);
    assert!(
        peek.text()
            .unwrap()
            .contains("<MessageText>hello</MessageText>")
    );
    assert_eq!(
        http.head(format!("{qurl}/{ACCOUNT}/jobs?comp=metadata&{read}"))
            .send()
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        http.get(format!("{qurl}/{ACCOUNT}/jobs/messages?{read}"))
            .send()
            .unwrap()
            .status(),
        403
    );

    // Process+Update SAS dequeues, updates, and deletes the message.
    let pu = sign_queue(&qkey, "jobs", "pu", &w, &SasOpts::default());
    let got = http
        .get(format!("{qurl}/{ACCOUNT}/jobs/messages?{pu}"))
        .send()
        .unwrap();
    assert_eq!(got.status(), 200);
    let xml = got.text().unwrap();
    let (id, receipt) = (
        tag(&xml, "MessageId").unwrap(),
        tag(&xml, "PopReceipt").unwrap(),
    );
    let upd = http
        .put(format!(
            "{qurl}/{ACCOUNT}/jobs/messages/{id}?popreceipt={}&visibilitytimeout=0&{pu}",
            encode(receipt)
        ))
        .body("<QueueMessage><MessageText>updated</MessageText></QueueMessage>")
        .send()
        .unwrap();
    assert_eq!(upd.status(), 204);
    let next_receipt = upd.headers()["x-ms-popreceipt"]
        .to_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        http.delete(format!(
            "{qurl}/{ACCOUNT}/jobs/messages/{id}?popreceipt={}&{pu}",
            encode(&next_receipt)
        ))
        .send()
        .unwrap()
        .status(),
        204
    );

    // Security boundaries: si forbidden, sks=b replay, forged sks=q with Blob key, spr=https.
    let cases = [
        (
            sign_queue(
                &qkey,
                "jobs",
                "r",
                &w,
                &SasOpts {
                    si: "p1",
                    ..Default::default()
                },
            ),
            "AuthenticationFailed",
        ),
        (
            sign_queue(
                &bkey,
                "jobs",
                "r",
                &w,
                &SasOpts {
                    sks: Some("b"),
                    ..Default::default()
                },
            ),
            "AuthorizationServiceMismatch",
        ),
        (
            sign_queue(
                &bkey,
                "jobs",
                "r",
                &w,
                &SasOpts {
                    sks: Some("q"),
                    ..Default::default()
                },
            ),
            "AuthenticationFailed",
        ),
        (
            sign_queue(
                &qkey,
                "jobs",
                "r",
                &w,
                &SasOpts {
                    spr: "https",
                    ..Default::default()
                },
            ),
            "AuthorizationProtocolMismatch",
        ),
    ];
    for (sas, expected_code) in cases {
        let resp = http
            .get(format!(
                "{qurl}/{ACCOUNT}/jobs/messages?peekonly=true&{sas}"
            ))
            .send()
            .unwrap();
        assert_eq!(
            (resp.status().as_u16(), error_code(&resp).as_str()),
            (403, expected_code)
        );
    }

    // User-bound delegation SAS (sduoid + skdutid).
    let (dutid, bound_oid) = (
        "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        "99999999-8888-7777-6666-555555555555",
    );
    let (_, bound_key) = issue_key(&http, qurl, DELEGATION_VERSION, &token, &w, Some(dutid));
    assert_eq!(bound_key.delegated_user_tid.as_deref(), Some(dutid));
    let bound = sign_queue(
        &bound_key,
        "jobs",
        "r",
        &w,
        &SasOpts {
            sduoid: bound_oid,
            ..Default::default()
        },
    );
    let url = format!("{qurl}/{ACCOUNT}/jobs/messages?peekonly=true&{bound}");
    assert_eq!(http.get(&url).send().unwrap().status(), 403);
    let wrong = unsigned(&fixed_claims(
        w.now_secs,
        "00000000-0000-0000-0000-000000000001",
        dutid,
    ));
    assert_eq!(
        http.get(&url)
            .header("authorization", format!("Bearer {wrong}"))
            .send()
            .unwrap()
            .status(),
        403
    );
    let right = unsigned(&fixed_claims(w.now_secs, bound_oid, dutid));
    assert_eq!(
        http.get(&url)
            .header("authorization", format!("Bearer {right}"))
            .send()
            .unwrap()
            .status(),
        200
    );

    // Advancing clock past ske invalidates even a SAS with a later se.
    let long = sign_queue(
        &qkey,
        "jobs",
        "r",
        &w,
        &SasOpts {
            se: &w.far_expiry,
            ..Default::default()
        },
    );
    advance_clock(&http, &server, 4000);
    let expired = http
        .get(format!(
            "{qurl}/{ACCOUNT}/jobs/messages?peekonly=true&{long}"
        ))
        .send()
        .unwrap();
    assert_eq!(
        (expired.status().as_u16(), error_code(&expired).as_str()),
        (403, "AuthenticationFailed")
    );
}

#[test]
fn table_user_delegation_sas_end_to_end_and_security_boundaries() {
    let (server, http, w, token) = start_basic_clock_server();
    let turl = server.url("table");
    let sk_secret = STANDARD.decode(DEV_KEY).unwrap();
    let sk_msg = format!(
        "POST\n\napplication/xml\n{}\n/{ACCOUNT}/{ACCOUNT}?comp=userdelegationkey",
        w.http_date
    );
    let sk = http
        .post(format!(
            "{turl}/{ACCOUNT}?restype=service&comp=userdelegationkey"
        ))
        .header("x-ms-version", DELEGATION_VERSION)
        .header("x-ms-date", &w.http_date)
        .header("content-type", "application/xml")
        .header(
            "authorization",
            format!("SharedKey {ACCOUNT}:{}", hmac_sign(&sk_secret, &sk_msg)),
        )
        .body(key_info_body(&w.key_start, &w.key_expiry, None))
        .send()
        .unwrap();
    assert_eq!(
        (sk.status().as_u16(), error_code(&sk).as_str()),
        (403, "AuthenticationFailed")
    );
    assert_eq!(
        http.get(format!(
            "{turl}/{ACCOUNT}?restype=service&comp=userdelegationkey"
        ))
        .header("x-ms-version", DELEGATION_VERSION)
        .header("authorization", format!("Bearer {token}"))
        .send()
        .unwrap()
        .status(),
        405
    );

    let (headers, tkey) = issue_key(&http, turl, DELEGATION_VERSION, &token, &w, None);
    assert!(!headers.contains_key("dataserviceversion"));
    assert_eq!(tkey.service, "t");
    assert_eq!(tkey.version, headers["x-ms-version"].to_str().unwrap());
    let (_, qkey) = issue_key(
        &http,
        server.url("queue"),
        DELEGATION_VERSION,
        &token,
        &w,
        None,
    );

    for table in ["Items", "Other"] {
        assert_eq!(
            http.post(format!("{turl}/{ACCOUNT}/Tables"))
                .header("x-ms-version", DELEGATION_VERSION)
                .header("accept", "application/json;odata=nometadata")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .body(json!({ "TableName": table }).to_string())
                .send()
                .unwrap()
                .status(),
            201
        );
    }

    let ranged = sign_table(
        &tkey,
        "Items",
        "raud",
        &w,
        &SasOpts {
            spk: "b",
            epk: "d",
            ..Default::default()
        },
    );
    assert_eq!(
        http.post(format!("{turl}/{ACCOUNT}/Items?{ranged}"))
            .header("accept", "application/json;odata=nometadata")
            .header("content-type", "application/json")
            .body(json!({ "PartitionKey": "c", "RowKey": "1", "Val": 42 }).to_string())
            .send()
            .unwrap()
            .status(),
        201
    );
    assert_eq!(
        http.post(format!("{turl}/{ACCOUNT}/Items?{ranged}"))
            .header("accept", "application/json;odata=nometadata")
            .header("content-type", "application/json")
            .body(json!({ "PartitionKey": "a", "RowKey": "1" }).to_string())
            .send()
            .unwrap()
            .status(),
        403
    );
    let qry = http
        .get(format!("{turl}/{ACCOUNT}/Items()?{ranged}"))
        .header("accept", "application/json;odata=nometadata")
        .send()
        .unwrap();
    assert_eq!(qry.status(), 200);
    assert!(qry.text().unwrap().contains("\"Val\":42"));
    assert_eq!(
        http.put(format!(
            "{turl}/{ACCOUNT}/Items(PartitionKey='c',RowKey='1')?{ranged}"
        ))
        .header("accept", "application/json;odata=nometadata")
        .header("content-type", "application/json")
        .header("if-match", "*")
        .body(json!({ "Val": 99 }).to_string())
        .send()
        .unwrap()
        .status(),
        204
    );

    // $batch on signed table succeeds; $batch targeting Other is denied.
    let batch_body = |table: &str| {
        let entity = json!({ "PartitionKey": "b", "RowKey": "2", "V": 7 }).to_string();
        format!(
            "--batch_1\r\nContent-Type: multipart/mixed; boundary=cs_1\r\n\r\n\
--cs_1\r\nContent-Type: application/http\r\nContent-Transfer-Encoding: binary\r\n\r\n\
POST {turl}/{ACCOUNT}/{table} HTTP/1.1\r\nAccept: application/json;odata=nometadata\r\nContent-Type: application/json\r\n\r\n\
{entity}\r\n--cs_1--\r\n--batch_1--\r\n"
        )
    };
    let batch_ok = http
        .post(format!("{turl}/{ACCOUNT}/$batch?{ranged}"))
        .header("content-type", "multipart/mixed; boundary=batch_1")
        .body(batch_body("Items"))
        .send()
        .unwrap();
    assert_eq!(batch_ok.status(), 202);
    assert!(batch_ok.text().unwrap().contains("201 Created"));
    assert_eq!(
        http.post(format!("{turl}/{ACCOUNT}/$batch?{ranged}"))
            .header("content-type", "multipart/mixed; boundary=batch_1")
            .body(batch_body("Other"))
            .send()
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        http.get(format!("{turl}/{ACCOUNT}/Tables?{ranged}"))
            .header("accept", "application/json;odata=nometadata")
            .send()
            .unwrap()
            .status(),
        403
    );

    let ro = sign_table(&tkey, "Items", "r", &w, &SasOpts::default());
    assert_eq!(
        http.post(format!("{turl}/{ACCOUNT}/Items?{ro}"))
            .header("accept", "application/json;odata=nometadata")
            .header("content-type", "application/json")
            .body(json!({ "PartitionKey": "c", "RowKey": "9" }).to_string())
            .send()
            .unwrap()
            .status(),
        403
    );

    let cases = [
        (
            sign_table(
                &qkey,
                "Items",
                "r",
                &w,
                &SasOpts {
                    sks: Some("q"),
                    ..Default::default()
                },
            ),
            "AuthorizationServiceMismatch",
        ),
        (
            sign_table(
                &qkey,
                "Items",
                "r",
                &w,
                &SasOpts {
                    sks: Some("t"),
                    ..Default::default()
                },
            ),
            "AuthenticationFailed",
        ),
        (
            sign_table(
                &tkey,
                "Items",
                "r",
                &w,
                &SasOpts {
                    spr: "https",
                    ..Default::default()
                },
            ),
            "AuthorizationProtocolMismatch",
        ),
    ];
    for (sas, expected_code) in cases {
        let resp = http
            .get(format!("{turl}/{ACCOUNT}/Items()?{sas}"))
            .header("accept", "application/json;odata=nometadata")
            .send()
            .unwrap();
        assert_eq!(
            (resp.status().as_u16(), error_code(&resp).as_str()),
            (403, expected_code)
        );
    }

    let (dutid, bound_oid) = (
        "12121212-3434-5656-7878-909090909090",
        "abcdefab-cdef-abcd-efab-cdefabcdefab",
    );
    let (_, bound_key) = issue_key(&http, turl, DELEGATION_VERSION, &token, &w, Some(dutid));
    let bound = sign_table(
        &bound_key,
        "Items",
        "r",
        &w,
        &SasOpts {
            sduoid: bound_oid,
            ..Default::default()
        },
    );
    let url = format!("{turl}/{ACCOUNT}/Items()?{bound}");
    assert_eq!(
        http.get(&url)
            .header("accept", "application/json;odata=nometadata")
            .send()
            .unwrap()
            .status(),
        403
    );
    let right = unsigned(&fixed_claims(w.now_secs, bound_oid, dutid));
    assert_eq!(
        http.get(&url)
            .header("accept", "application/json;odata=nometadata")
            .header("authorization", format!("Bearer {right}"))
            .send()
            .unwrap()
            .status(),
        200
    );

    let long = sign_table(
        &tkey,
        "Items",
        "r",
        &w,
        &SasOpts {
            se: &w.far_expiry,
            ..Default::default()
        },
    );
    advance_clock(&http, &server, 4000);
    let expired = http
        .get(format!("{turl}/{ACCOUNT}/Items()?{long}"))
        .header("accept", "application/json;odata=nometadata")
        .send()
        .unwrap();
    assert_eq!(
        (expired.status().as_u16(), error_code(&expired).as_str()),
        (403, "AuthenticationFailed")
    );
}
