//! Unit tests for ADR-0056 Query Blob Contents SQL extensions aligned with live Azure B-57:
//! IS [NOT] MISSING, SQL-standard TRIM, 0-based SUBSTRING, LIKE ... ESCAPE, TIMESTAMP/date
//! functions (including bare date parts), live syntax rejections, and 1 MiB stack bounds.

use super::*;

fn csv(fields: &[&str]) -> Row {
    Row::Csv(fields.iter().map(|field| (*field).to_owned()).collect())
}

fn eval_with(expr: &str, row: &Row, now_ms: i64) -> Result<Value, SqlError> {
    let query = Query::parse(&format!("SELECT {expr} FROM BlobStorage"))?;
    let scope = Scope {
        headers: None,
        now_ms,
    };
    let mut columns = query.project(row, &scope)?;
    Ok(columns.remove(0).1)
}

fn eval_csv(expr: &str) -> Result<Value, SqlError> {
    eval_with(expr, &csv(&["5", "abc", ""]), 1_700_000_000_000)
}

#[test]
fn azure_disallowed_sql_extensions_are_rejected_at_parse_time() {
    // Live Azure B-57 (WD-062) refuses CASE, IS [NOT] NULL, table aliases,
    // and SUBSTRING(... FROM ... FOR ...) with a syntax error.
    for rejected in [
        "SELECT CASE WHEN _1 = 5 THEN 'five' ELSE 'other' END FROM BlobStorage",
        "SELECT CASE _2 WHEN 'abc' THEN 1 ELSE 0 END FROM BlobStorage",
        "SELECT _1 FROM BlobStorage WHERE _3 IS NULL",
        "SELECT _1 FROM BlobStorage WHERE _1 IS NOT NULL",
        "SELECT s._1 FROM BlobStorage s",
        "SELECT SUBSTRING(_2 FROM 1 FOR 2) FROM BlobStorage",
    ] {
        assert_eq!(
            Query::parse(rejected).unwrap_err().name,
            "ParseError",
            "{rejected}"
        );
    }
    // Live Azure B-57 (WD-063) refuses a malformed ESCAPE literal at parse time.
    for bad_escape in [
        "SELECT _1 FROM BlobStorage WHERE _2 LIKE 'a' ESCAPE ''",
        "SELECT _1 FROM BlobStorage WHERE _2 LIKE 'a' ESCAPE 'ab'",
    ] {
        let err = Query::parse(bad_escape).unwrap_err();
        assert_eq!(err.name, "InvalidEscape", "{bad_escape}");
        assert_eq!(
            err.message,
            "An invalid escape character was specified in the LIKE predicate."
        );
    }
}

#[test]
fn is_missing_distinguishes_absent_json_fields_from_explicit_null() {
    let absent = Row::Json(serde_json::json!({"a": 1, "arr": [10]}));
    let explicit_null = Row::Json(serde_json::json!({"a": 1, "b": null, "arr": [null]}));
    let present = Row::Json(serde_json::json!({"a": 1, "b": "hi", "arr": [10, 20]}));

    // Absent JSON object key & out-of-bounds array index.
    assert_eq!(eval_with("b IS MISSING", &absent, 0), Ok(Value::Bool(true)));
    assert_eq!(
        eval_with("b IS NOT MISSING", &absent, 0),
        Ok(Value::Bool(false))
    );
    assert_eq!(
        eval_with("arr[1] IS MISSING", &absent, 0),
        Ok(Value::Bool(true))
    );
    assert_eq!(
        eval_with("nested.deep IS MISSING", &absent, 0),
        Ok(Value::Bool(true))
    );

    // Explicit JSON null is NULL, NOT MISSING.
    assert_eq!(
        eval_with("b IS MISSING", &explicit_null, 0),
        Ok(Value::Bool(false))
    );
    assert_eq!(
        eval_with("b IS NOT MISSING", &explicit_null, 0),
        Ok(Value::Bool(true))
    );
    assert_eq!(
        eval_with("arr[0] IS MISSING", &explicit_null, 0),
        Ok(Value::Bool(false))
    );

    // Present non-null value is not MISSING.
    assert_eq!(
        eval_with("b IS MISSING", &present, 0),
        Ok(Value::Bool(false))
    );
    assert_eq!(
        eval_with("b IS NOT MISSING", &present, 0),
        Ok(Value::Bool(true))
    );

    // Missing CSV column behaves consistently, and COALESCE / NULLIF handle Missing like Null.
    assert_eq!(eval_csv("_9 IS MISSING"), Ok(Value::Bool(true)));
    assert_eq!(eval_csv("_1 IS MISSING"), Ok(Value::Bool(false)));
    assert_eq!(eval_csv("_3 IS MISSING"), Ok(Value::Bool(false)));
    assert_eq!(
        eval_with("COALESCE(b, 'fallback')", &absent, 0),
        Ok(Value::Str("fallback".into()))
    );
    assert_eq!(eval_with("NULLIF(b, 'x')", &absent, 0), Ok(Value::Null));
    assert_eq!(eval_with("b || 'x'", &absent, 0), Ok(Value::Null));

    // Unreserved contextual keyword: a JSON field named `missing` still works unquoted.
    let named = Row::Json(serde_json::json!({"missing": 42}));
    assert_eq!(eval_with("missing", &named, 0), Ok(Value::Int(42)));
}

#[test]
fn structured_json_values_are_not_compared_as_serialized_text() {
    let row = Row::Json(serde_json::json!({"object": {}, "array": []}));
    for expr in ["object = '{}'", "'{}' = object", "array = '[]'"] {
        assert_eq!(eval_with(expr, &row, 0), Ok(Value::Null), "{expr}");
    }
}

#[test]
fn sql_standard_trim_substring_and_like_escape() {
    let text = |s: &str| Value::Str(s.to_owned());
    for (expr, expected) in [
        // Exact Microsoft Learn TRIM example and variants.
        (
            "TRIM(BOTH '123' FROM '1112211Microsoft22211122')",
            text("Microsoft"),
        ),
        (
            "TRIM(LEADING '123' FROM '1112211Microsoft22211122')",
            text("Microsoft22211122"),
        ),
        (
            "TRIM(TRAILING '123' FROM '1112211Microsoft22211122')",
            text("1112211Microsoft"),
        ),
        ("TRIM('xy' FROM 'xyxhelloyxy')", text("hello")),
        ("TRIM(LEADING FROM '  hi  ')", text("hi  ")),
        ("TRIM(TRAILING FROM '  hi  ')", text("  hi")),
        ("TRIM(BOTH FROM '  hi  ')", text("hi")),
        ("TRIM(BOTH NULL FROM 'abc')", Value::Null),
        ("TRIM(BOTH 'a' FROM NULL)", Value::Null),
        // 0-based SUBSTRING(str, start[, len]) matching live Azure B-57 & Learn.
        ("SUBSTRING('123456789', 1, 5)", text("23456")),
        ("SUBSTRING('a%b', 1, 2)", text("%b")),
        ("SUBSTRING('hello', 1)", text("ello")),
        ("SUBSTRING('hello', 1, NULL)", Value::Null),
        // LIKE ... ESCAPE.
        ("'50%_off' LIKE '50!%!_off' ESCAPE '!'", Value::Bool(true)),
        ("'50a_off' LIKE '50!%!_off' ESCAPE '!'", Value::Bool(false)),
        ("'50!a' LIKE '50!!_' ESCAPE '!'", Value::Bool(true)),
        (
            "'50a_off' NOT LIKE '50!%!_off' ESCAPE '!'",
            Value::Bool(true),
        ),
        ("'abc' LIKE 'a%' ESCAPE NULL", Value::Null),
        // Multi-byte Unicode escape char.
        ("'a%b' LIKE 'a§%b' ESCAPE '§'", Value::Bool(true)),
    ] {
        assert_eq!(eval_csv(expr), Ok(expected), "{expr}");
    }

    // Contextual unreserved column names `both`, `leading`, `trailing`, `escape` still work!
    let cols = Row::Json(serde_json::json!({
        "both": "  ok  ",
        "leading": "L",
        "trailing": "T",
        "escape": "!"
    }));
    assert_eq!(eval_with("TRIM(both)", &cols, 0), Ok(text("ok")));
    assert_eq!(
        eval_with("'a%b' LIKE 'a!%b' ESCAPE escape", &cols, 0),
        Ok(Value::Bool(true))
    );

    // Dangling escape at runtime returns InvalidInput.
    let err = eval_csv("'abc' LIKE 'abc!' ESCAPE '!'").unwrap_err();
    assert_eq!(err.name, "InvalidInput");
    assert!(!err.fatal);
}

#[test]
fn timestamps_and_learn_date_functions_work_and_handle_edge_cases() {
    let text = |s: &str| Value::Str(s.to_owned());
    // Exact UTCNOW() from Scope.now_ms (2024-06-15T12:34:56.789Z).
    let fixed_now = datetime::Timestamp::parse_iso8601("2024-06-15T12:34:56.789Z")
        .unwrap()
        .unix_ms;
    assert_eq!(
        eval_with(
            "TO_STRING(UTCNOW(), 'yyyy-MM-dd HH:mm:ss.SSS X')",
            &csv(&[]),
            fixed_now
        ),
        Ok(text("2024-06-15 12:34:56.789 Z"))
    );

    for (expr, expected) in [
        // Learn examples verbatim!
        ("EXTRACT(YEAR FROM '2010-01-01T')", Value::Int(2010)),
        ("EXTRACT(YEAR FROM TO_TIMESTAMP('2007T'))", Value::Int(2007)),
        ("EXTRACT(MONTH FROM TO_TIMESTAMP('2007T'))", Value::Int(1)),
        ("EXTRACT(DAY FROM TO_TIMESTAMP('2007T'))", Value::Int(1)),
        (
            "EXTRACT(TIMEZONE_HOUR FROM '2018-11-09T00:00+05:30')",
            Value::Int(5),
        ),
        (
            "EXTRACT(TIMEZONE_MINUTE FROM '2018-11-09T00:00+05:30')",
            Value::Int(30),
        ),
        (
            "EXTRACT(TIMEZONE_HOUR FROM '2018-11-09T01:00:23-08:30')",
            Value::Int(-8),
        ),
        (
            "EXTRACT(TIMEZONE_MINUTE FROM '2018-11-09T01:00:23-08:30')",
            Value::Int(-30),
        ),
        ("EXTRACT(TIMEZONE_HOUR FROM '2010-01-01T')", Value::Null),
        (
            "TO_STRING(CAST('1969-07-20T20:18Z' AS TIMESTAMP), 'MMMM d, y')",
            text("July 20, 1969"),
        ),
        (
            "TO_STRING(CAST('1969-07-20T20:18:05.070+05:30' AS TIMESTAMP), 'yy-MMM-dd hh:mm:ss.SS a xxx')",
            text("69-Jul-20 08:18:05.07 PM +05:30"),
        ),
        (
            "TO_STRING(CAST('2020-01-05T00:05:09.500Z' AS TIMESTAMP), 'H:m:s.S a h xx X ''UTC''')",
            text("0:5:9.5 AM 12 +0000 Z UTC"),
        ),
        (
            "TO_STRING(CAST('2024-06-15T00:00:00Z' AS TIMESTAMP), 'yyyy''''MM ''o''''clock''')",
            text("2024'06 o'clock"),
        ),
        (
            "TO_STRING(DATE_ADD('minute', 1, CAST('2017-01-02T03:04:05.006Z' AS TIMESTAMP)), 'yyyy-MM-dd HH:mm:ss.SSS')",
            text("2017-01-02 03:05:05.006"),
        ),
        // Leap-year clamping in DATE_ADD.
        (
            "TO_STRING(DATE_ADD('month', 1, TO_TIMESTAMP('2024-01-31T')), 'yyyy-MM-dd')",
            text("2024-02-29"),
        ),
        (
            "TO_STRING(DATE_ADD('year', 1, TO_TIMESTAMP('2024-02-29T')), 'yyyy-MM-dd')",
            text("2025-02-28"),
        ),
        // Learn DATE_DIFF example & all 6 date parts.
        (
            "DATE_DIFF('hour', '2018-11-09T00:00+05:30', '2018-11-09T01:00:23-08:00')",
            Value::Int(14),
        ),
        (
            "DATE_DIFF('year', '2020-01-01T', '2023-01-01T')",
            Value::Int(3),
        ),
        (
            "DATE_DIFF('year', '2020-06-01T', '2021-01-01T')",
            Value::Int(0),
        ),
        (
            "DATE_DIFF('year', '2023-01-01T', '2020-01-01T')",
            Value::Int(-3),
        ),
        (
            "DATE_DIFF('month', '2020-01-15T', '2020-03-14T')",
            Value::Int(1),
        ),
        (
            "DATE_DIFF('month', '2020-01-15T', '2020-03-15T')",
            Value::Int(2),
        ),
        (
            "DATE_DIFF('day', '2024-02-28T00:00Z', '2024-03-01T00:00Z')",
            Value::Int(2),
        ),
        // Timestamp comparisons across different offsets & operator `+` / `-` days.
        (
            "CAST('2018-11-09T00:00+05:30' AS TIMESTAMP) = CAST('2018-11-08T18:30:00Z' AS TIMESTAMP)",
            Value::Bool(true),
        ),
        (
            "TO_TIMESTAMP('2024-06-15T00:00Z') = '2024-06-15T01:00+01:00'",
            Value::Bool(true),
        ),
        (
            "'2024-06-14T23:59Z' < TO_TIMESTAMP('2024-06-15T00:00Z')",
            Value::Bool(true),
        ),
        (
            "TO_STRING(TO_TIMESTAMP('2024-02-28T00:00Z') + 2, 'yyyy-MM-dd')",
            text("2024-03-01"),
        ),
        (
            "TO_STRING(TO_TIMESTAMP('2024-03-01T00:00Z') - 2, 'yyyy-MM-dd')",
            text("2024-02-28"),
        ),
        // Null propagation.
        ("TO_TIMESTAMP(NULL)", Value::Null),
        ("CAST(NULL AS TIMESTAMP)", Value::Null),
        ("EXTRACT(YEAR FROM NULL)", Value::Null),
        ("DATE_ADD('day', 1, NULL)", Value::Null),
        ("DATE_DIFF('day', NULL, '2024-01-01T')", Value::Null),
        ("TO_STRING(NULL, 'yyyy')", Value::Null),
    ] {
        assert_eq!(eval_csv(expr), Ok(expected), "{expr}");
    }

    // Aggregates MIN / MAX work on TIMESTAMP values, and bare date parts work in DATE_ADD/DATE_DIFF.
    assert_eq!(
        eval_csv(
            "TO_STRING(DATE_ADD(day, 1, TO_TIMESTAMP('2024-01-15T10:30:00+05:30')), 'yyyy-MM-dd')"
        ),
        Ok(text("2024-01-16"))
    );
    assert_eq!(
        eval_csv(
            "DATE_DIFF(day, TO_TIMESTAMP('2024-01-15T10:30:00+05:30'), TO_TIMESTAMP('2024-12-31T00:00:00Z'))"
        ),
        Ok(Value::Int(350))
    );
    let q = Query::parse(
        "SELECT MIN(CAST(t AS TIMESTAMP)), MAX(CAST(t AS TIMESTAMP)) FROM BlobStorage",
    )
    .unwrap();
    let scope = Scope {
        headers: None,
        now_ms: 0,
    };
    let mut acc = q.accumulators();
    for t in [
        "2024-05-02T00:00Z",
        "2024-05-01T12:00+05:00",
        "2024-05-03T00:00Z",
    ] {
        q.accumulate(&mut acc, &Row::Json(serde_json::json!({"t": t})), &scope)
            .unwrap();
    }
    let out: Vec<String> = acc.into_iter().map(|a| a.finish().to_text()).collect();
    assert_eq!(out, ["2024-05-01T12:00:00+05:00", "2024-05-03T00:00:00Z"]);

    // Invalid timestamp / format / datepart / overflow errors.
    for (expr, expected_err) in [
        ("TO_TIMESTAMP('not-a-date')", "ClientError"),
        ("TO_TIMESTAMP('2023-02-29T')", "ClientError"),
        ("TO_TIMESTAMP('2024-01-01T25:00Z')", "ClientError"),
        ("TO_TIMESTAMP('2024-01-01T00:00:00.Z')", "ClientError"),
        ("CAST(123 AS TIMESTAMP)", "InvalidTypeConversion"),
        (
            "CAST(TO_TIMESTAMP('2024-01-01T') AS INT)",
            "InvalidTypeConversion",
        ),
        ("DATE_ADD('century', 1, '2024-01-01T')", "InvalidInput"),
        (
            "DATE_DIFF('timezone_hour', '2024-01-01T', '2024-01-02T')",
            "InvalidInput",
        ),
        ("DATE_ADD('year', 20000, '2024-01-01T')", "Overflow"),
        ("TO_STRING('2024-01-01T', 'qqq')", "InvalidInput"),
        ("TO_STRING('2024-01-01T', '''unterminated')", "InvalidInput"),
    ] {
        assert_eq!(eval_csv(expr).unwrap_err().name, expected_err, "{expr}");
    }
}

#[test]
fn datetime_parsing_offsets_arithmetic_and_format_failure_paths() {
    use datetime::{DatePart, Timestamp};

    // Valid ISO-8601 forms: YYYY-MM[T], leap century 2000, offset-less local time,
    // 2-digit / 4-digit / lowercase-z / -00:00 offsets, and fractional seconds.
    assert_eq!(
        Timestamp::parse_iso8601("2024-03").unwrap().to_iso8601(),
        "2024-03-01T00:00:00Z"
    );
    assert_eq!(
        Timestamp::parse_iso8601("2024-03T").unwrap().to_iso8601(),
        "2024-03-01T00:00:00Z"
    );
    assert_eq!(
        Timestamp::parse_iso8601("2000-02-29T12:34:56.789z")
            .unwrap()
            .to_iso8601(),
        "2000-02-29T12:34:56.789Z"
    );
    assert_eq!(
        Timestamp::parse_iso8601("2024-06-15T12:34:56.050-00:00")
            .unwrap()
            .to_iso8601(),
        "2024-06-15T12:34:56.050Z"
    );
    assert_eq!(
        Timestamp::parse_iso8601("2024-06-15T12:34:56+05")
            .unwrap()
            .to_iso8601(),
        "2024-06-15T12:34:56+05:00"
    );
    assert_eq!(
        Timestamp::parse_iso8601("2024-06-15T12:34:56-0530")
            .unwrap()
            .to_iso8601(),
        "2024-06-15T12:34:56-05:30"
    );
    let local_only = Timestamp::parse_iso8601("2024-06-15T09:08:07.123456789").unwrap();
    assert_eq!(local_only.offset_minutes, None);
    assert_eq!(local_only.to_iso8601(), "2024-06-15T09:08:07.123Z");
    assert_eq!(local_only.extract(DatePart::Hour), Value::Int(9));
    assert_eq!(local_only.extract(DatePart::Minute), Value::Int(8));
    assert_eq!(local_only.extract(DatePart::Second), Value::Int(7));
    assert_eq!(local_only.extract(DatePart::TimezoneHour), Value::Null);
    assert_eq!(local_only.extract(DatePart::TimezoneMinute), Value::Null);

    // Exhaustive malformed and out-of-range ISO-8601 inputs fail as fatal ClientError.
    for bad in [
        "",
        "2024",
        "0000-01-01T",
        "2007T12",
        "2007/01",
        "2024-00-01T",
        "2024-13-01T",
        "2024-0a-01T",
        "2024-01/01",
        "1900-02-29T",
        "2024-02-30T",
        "2024-04-31T",
        "2024-01-01 12:00Z",
        "2024-01-01T12:60Z",
        "2024-01-01T12:00:60Z",
        "2024-01-01T12:00:00.1234567890Z",
        "2024-01-01T12:00:00Zextra",
        "2024-01-01T12:00:00X",
        "2024-01-01T12:00:00+5",
        "2024-01-01T12:00:00+24:00",
        "2024-01-01T12:00:00+05:60",
        "0001-01-01T00:00:00+05:00",
        "9999-12-31T23:59:59-05:00",
    ] {
        let err = Timestamp::parse_iso8601(bad).unwrap_err();
        assert_eq!(err.name, "ClientError", "{bad}");
        assert!(err.fatal, "{bad}");
    }

    // EXTRACT(HOUR/MINUTE/SECOND), DATE_ADD(hour/second), DATE_DIFF(minute/second/equal),
    // and MISSING propagation through SQL date functions.
    let absent = Row::Json(serde_json::json!({"present": "2024-06-15T09:08:07Z"}));
    for (expr, expected) in [
        ("EXTRACT(HOUR FROM present)", Value::Int(9)),
        ("EXTRACT(MINUTE FROM present)", Value::Int(8)),
        ("EXTRACT(SECOND FROM present)", Value::Int(7)),
        (
            "TO_STRING(DATE_ADD(hour, 2, present), 'yyyy-M-d HH:mm:ss')",
            Value::Str("2024-6-15 11:08:07".into()),
        ),
        (
            "TO_STRING(DATE_ADD(second, 53, present), 'HH:mm:ss')",
            Value::Str("09:09:00".into()),
        ),
        (
            "DATE_DIFF(minute, '2024-06-15T09:00:00Z', present)",
            Value::Int(8),
        ),
        (
            "DATE_DIFF(second, '2024-06-15T09:08:00Z', present)",
            Value::Int(7),
        ),
        ("DATE_DIFF(year, present, present)", Value::Int(0)),
        ("DATE_DIFF(month, present, present)", Value::Int(0)),
        ("TO_TIMESTAMP(missing_col)", Value::Null),
        ("CAST(missing_col AS TIMESTAMP)", Value::Null),
        ("EXTRACT(YEAR FROM missing_col)", Value::Null),
        ("DATE_ADD(day, 1, missing_col)", Value::Null),
        ("DATE_DIFF(day, missing_col, present)", Value::Null),
        ("TO_STRING(missing_col, 'yyyy')", Value::Null),
    ] {
        assert_eq!(eval_with(expr, &absent, 0), Ok(expected), "{expr}");
    }

    // DATE_ADD / DATE_DIFF / add_days overflow, underflow, and invalid-part paths.
    let base = Timestamp::parse_iso8601("2024-06-15T00:00:00Z").unwrap();
    let epoch_min = Timestamp::parse_iso8601("0001-01-01T00:00:00Z").unwrap();
    assert_eq!(
        base.add_part(DatePart::Month, 120_000).unwrap_err().name,
        "Overflow"
    );
    assert_eq!(
        epoch_min.add_part(DatePart::Month, -1).unwrap_err().name,
        "Overflow"
    );
    assert_eq!(
        base.add_part(DatePart::Day, 10_000_000).unwrap_err().name,
        "Overflow"
    );
    assert_eq!(
        base.add_part(DatePart::Second, i64::MAX).unwrap_err().name,
        "Overflow"
    );
    for tz_part in [DatePart::TimezoneHour, DatePart::TimezoneMinute] {
        assert_eq!(base.add_part(tz_part, 1).unwrap_err().name, "InvalidInput");
        assert_eq!(
            Timestamp::diff(tz_part, base, base).unwrap_err().name,
            "InvalidInput"
        );
    }
    for bad_days in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 1e20, -1e20, 4e6] {
        assert_eq!(
            base.add_days(bad_days).unwrap_err().name,
            "Overflow",
            "{bad_days}"
        );
    }

    // Format offset edge cases (None, +HH, +HHmm) and MAX_FORMAT_OUTPUT across all 3 emitters.
    assert_eq!(local_only.format("yyyy X x").unwrap(), "2024  ");
    let whole_hour = Timestamp::parse_iso8601("2024-06-15T12:00:00+05:00").unwrap();
    assert_eq!(whole_hour.format("X x").unwrap(), "+05 +05");
    let half_hour = Timestamp::parse_iso8601("2024-06-15T12:00:00-05:30").unwrap();
    assert_eq!(half_hour.format("X x").unwrap(), "-0530 -0530");
    assert_eq!(whole_hour.format("''").unwrap(), "'");

    let quoted_too_long = format!("'{}'", "a".repeat(1025));
    let quotes_only_too_long = "''".repeat(1025);
    let punct_too_long = "-".repeat(1025);
    let tokens_too_long = "MMMM ".repeat(260);
    for pattern in [
        quoted_too_long,
        quotes_only_too_long,
        punct_too_long,
        tokens_too_long,
    ] {
        assert_eq!(base.format(&pattern).unwrap_err().name, "InvalidInput");
    }
}

#[test]
fn hostile_deep_trim_and_date_expressions_respect_1mib_stack() {
    type Shape = (&'static str, fn(usize) -> String, usize);
    let shapes: [Shape; 2] = [
        (
            "nested TRIM",
            |n| {
                format!(
                    "SELECT {}'x'{} FROM BlobStorage",
                    "TRIM(BOTH 'a' FROM ".repeat(n),
                    ")".repeat(n)
                )
            },
            15,
        ),
        (
            "nested DATE_ADD",
            |n| {
                format!(
                    "SELECT {}'2020-01-01T'{} FROM BlobStorage",
                    "DATE_ADD(day, 1, ".repeat(n),
                    ")".repeat(n)
                )
            },
            15,
        ),
    ];
    let on_small_stack = |sql: String| {
        std::thread::Builder::new()
            .stack_size(1 << 20)
            .spawn(move || {
                Query::parse(&sql)
                    .map(|query| {
                        let scope = Scope {
                            headers: None,
                            now_ms: 0,
                        };
                        let row = csv(&["1"]);
                        let _ = query.matches(&row, &scope);
                        let _ = query.project(&row, &scope);
                    })
                    .map_err(|error| error.name)
            })
            .unwrap()
            .join()
            .expect("no stack overflow")
    };
    for (shape, build, fine) in shapes {
        assert_eq!(on_small_stack(build(fine)), Ok(()), "{shape} {fine} deep");
        assert_eq!(
            on_small_stack(build(20_000)),
            Err("ParseError"),
            "{shape} 20000 deep"
        );
    }
}
