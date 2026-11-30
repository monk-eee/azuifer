//! HTTP protocol tests for Query Blob Contents SQL extensions (ADR-0056):
//! CASE, IS [NOT] MISSING, SQL-standard TRIM/SUBSTRING, LIKE ... ESCAPE, and
//! TIMESTAMP / date functions including deterministic UTCNOW() on --test-clock.

use super::*;

fn post_query(server: &Emulator, name: &str, sql: &str, input: &str, output: &str) -> Response {
    let escaped = sql
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    let body = query_body(&escaped, input, output);
    server.send(
        Method::POST,
        &format!("{}?comp=query", blob(name)),
        &[],
        body.as_bytes(),
    )
}

#[test]
fn query_sql_extensions_case_missing_trim_substring_like_escape_and_dates() {
    let server = Emulator::memory();
    server.create_container();

    // JSON rows distinguishing absent key (MISSING), explicit null (NULL), and present value.
    let json_rows = concat!(
        r#"{"id":1,"name":"1112211Microsoft22211122","code":"50%_off","when":"2018-11-09T00:00+05:30"}"#,
        "\n",
        r#"{"id":2,"note":null,"name":"  alpha  ","code":"50a_off","when":"2018-11-09T01:00:23-08:00"}"#,
        "\n",
        r#"{"id":3,"note":"ok","name":"beta","code":"100%","when":"1969-07-20T20:18Z"}"#,
        "\n",
    );
    assert_eq!(
        server
            .put("events.json", &[], json_rows.as_bytes())
            .status(),
        201
    );

    // 1. IS MISSING vs explicit null JSON projection: missing key is omitted ({}), null is written.
    let proj_resp = post_query(
        &server,
        "events.json",
        "SELECT note FROM BlobStorage",
        JSON_LINES,
        JSON_LINES,
    );
    assert_eq!(proj_resp.status(), 200);
    let proj = decode_query(&proj_resp.bytes().unwrap());
    assert!(proj.errors.is_empty(), "{:?}", proj.errors);
    assert_eq!(proj.data, "{}\n{\"note\":null}\n{\"note\":\"ok\"}\n");

    // Filter with IS MISSING and IS NOT MISSING distinguishes absent (id=1) from null (id=2) and present (id=3).
    let missing_resp = post_query(
        &server,
        "events.json",
        "SELECT id FROM BlobStorage WHERE note IS MISSING",
        JSON_LINES,
        CSV_PLAIN,
    );
    assert_eq!(missing_resp.status(), 200);
    assert_eq!(decode_query(&missing_resp.bytes().unwrap()).data, "1\n");

    let not_missing_resp = post_query(
        &server,
        "events.json",
        "SELECT id FROM BlobStorage WHERE note IS NOT MISSING",
        JSON_LINES,
        CSV_PLAIN,
    );
    assert_eq!(not_missing_resp.status(), 200);
    assert_eq!(
        decode_query(&not_missing_resp.bytes().unwrap()).data,
        "2\n3\n"
    );

    // 2. TRIM(BOTH/LEADING/TRAILING ... FROM ...), 0-based SUBSTRING(str, start, len), and LIKE ... ESCAPE.
    let str_resp = post_query(
        &server,
        "events.json",
        "SELECT TRIM(BOTH '123' FROM name), SUBSTRING(TRIM(BOTH '123' FROM name), 0, 5) \
         FROM BlobStorage WHERE code LIKE '50!%!_off' ESCAPE '!'",
        JSON_LINES,
        CSV_PLAIN,
    );
    assert_eq!(str_resp.status(), 200);
    let str_out = decode_query(&str_resp.bytes().unwrap());
    assert!(str_out.errors.is_empty(), "{:?}", str_out.errors);
    assert_eq!(str_out.data, "Microsoft,Micro\n");

    // 3. Date functions: TO_TIMESTAMP, CAST AS TIMESTAMP, EXTRACT (including timezone parts),
    //    bare & quoted date parts in DATE_ADD / DATE_DIFF, and TO_STRING.
    let date_resp = post_query(
        &server,
        "events.json",
        "SELECT \
         EXTRACT(YEAR FROM \"when\") AS yr, \
         EXTRACT(TIMEZONE_HOUR FROM \"when\") AS tzh, \
         EXTRACT(TIMEZONE_MINUTE FROM \"when\") AS tzm, \
         TO_STRING(CAST(\"when\" AS TIMESTAMP), 'MMMM d, y') AS pretty, \
         DATE_DIFF(hour, '2018-11-09T00:00+05:30', '2018-11-09T01:00:23-08:00') AS diff_h, \
         TO_STRING(DATE_ADD(minute, 1, CAST('2017-01-02T03:04:05.006Z' AS TIMESTAMP)), 'yyyy-MM-dd HH:mm:ss.SSS X') AS added \
         FROM BlobStorage WHERE id = 3",
        JSON_LINES,
        CSV_PLAIN,
    );
    assert_eq!(date_resp.status(), 200);
    let date_out = decode_query(&date_resp.bytes().unwrap());
    assert!(date_out.errors.is_empty(), "{:?}", date_out.errors);
    assert_eq!(
        date_out.data,
        "1969,0,0,\"July 20, 1969\",14,2017-01-02 03:05:05.006 Z\n"
    );

    // 4. Live Azure B-57 refusals: CASE, IS NULL, table aliases, SUBSTRING FROM/FOR, malformed ESCAPE -> 400.
    for rejected in [
        "SELECT CASE WHEN id = 1 THEN 'one' ELSE 'other' END FROM BlobStorage",
        "SELECT id FROM BlobStorage WHERE note IS NULL",
        "SELECT s.id FROM BlobStorage s",
        "SELECT SUBSTRING(code FROM 1 FOR 2) FROM BlobStorage",
        "SELECT id FROM BlobStorage WHERE code LIKE 'a' ESCAPE 'ab'",
    ] {
        let resp = post_query(&server, "events.json", rejected, JSON_LINES, CSV_PLAIN);
        assert_eq!(resp.status(), 400, "{rejected}");
        assert_eq!(error_code(resp), "ErrorProcessingQueryExpression");
    }

    // 5. Fatal ClientError record on bad TO_TIMESTAMP string.
    let bad_ts_resp = post_query(
        &server,
        "events.json",
        "SELECT TO_TIMESTAMP(code) FROM BlobStorage WHERE id = 3",
        JSON_LINES,
        CSV_PLAIN,
    );
    assert_eq!(bad_ts_resp.status(), 200);
    let bad_ts = decode_query(&bad_ts_resp.bytes().unwrap());
    assert_eq!(bad_ts.errors.len(), 1);
    assert!(bad_ts.errors[0].0);
    assert_eq!(bad_ts.errors[0].1, "ClientError");
}

#[test]
fn query_utcnow_follows_test_clock_deterministically() {
    let server = Emulator::clocked();
    server.create_container();
    assert_eq!(server.put("one.csv", &[], b"row1\n").status(), 201);

    let read_now = || {
        let resp = post_query(
            &server,
            "one.csv",
            "SELECT DATE_DIFF('second', TO_TIMESTAMP('2020-01-01T00:00:00Z'), UTCNOW()) FROM BlobStorage",
            CSV_PLAIN,
            CSV_PLAIN,
        );
        assert_eq!(resp.status(), 200);
        let decoded = decode_query(&resp.bytes().unwrap());
        assert!(decoded.errors.is_empty(), "{:?}", decoded.errors);
        decoded.data.trim().parse::<i64>().expect("integer seconds")
    };

    let before = read_now();
    // Advance --test-clock by exactly 10 days (864_000 s).
    server.advance(864_000);
    let after = read_now();
    let delta = after - before;
    assert!(
        (864_000..=864_010).contains(&delta),
        "expected UTCNOW() to advance by ~864000s on --test-clock, got {delta} (before={before}, after={after})"
    );
}
