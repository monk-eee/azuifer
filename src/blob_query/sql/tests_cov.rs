//! Boundary and error paths of the Query Blob Contents SQL evaluator: comparisons across
//! types, timestamp arithmetic with non-numbers, escape characters that are not literals,
//! unsupported function shapes, and format output limits.

use super::*;

fn csv(fields: &[&str]) -> Row {
    Row::Csv(fields.iter().map(|field| (*field).to_owned()).collect())
}

fn eval_row(expr: &str, row: &Row) -> Result<Value, SqlError> {
    let query = Query::parse(&format!("SELECT {expr} FROM BlobStorage"))?;
    let scope = Scope {
        headers: None,
        now_ms: 1_700_000_000_000,
    };
    let mut columns = query.project(row, &scope)?;
    Ok(columns.remove(0).1)
}

fn eval(expr: &str) -> Result<Value, SqlError> {
    eval_row(expr, &csv(&["5", "abc", ""]))
}

fn error_name(expr: &str) -> &'static str {
    match eval(expr) {
        Err(error) => error.name,
        Ok(value) => panic!("{expr} gave {value:?}"),
    }
}

const TS: &str = "TO_TIMESTAMP('2020-01-01T00:00:00Z')";

#[test]
fn a_csv_column_path_with_a_member_is_missing_not_an_error() {
    assert_eq!(eval("_1.x"), Ok(Value::Missing));
    assert_eq!(eval("_9"), Ok(Value::Missing));
    assert_eq!(eval("_0"), Ok(Value::Missing));
    assert_eq!(eval("name"), Ok(Value::Missing), "no header row to name it");
}

#[test]
fn a_timestamp_compares_only_with_timestamps_and_iso_text() {
    assert_eq!(eval(&format!("{TS} = 5")), Ok(Value::Null));
    assert_eq!(eval(&format!("{TS} < 'not a date'")), Ok(Value::Null));
    assert_eq!(
        eval(&format!("{TS} = '2020-01-01T00:00:00Z'")),
        Ok(Value::Bool(true))
    );
    assert_eq!(
        eval(&format!("'2019-01-01T00:00:00Z' < {TS}")),
        Ok(Value::Bool(true))
    );
}

#[test]
fn booleans_and_numbers_do_not_compare() {
    let row = Row::Json(serde_json::json!({"flag": true, "n": 1}));
    assert_eq!(eval_row("flag = n", &row), Ok(Value::Null));
    assert_eq!(eval_row("flag = flag", &row), Ok(Value::Bool(true)));
}

#[test]
fn timestamp_arithmetic_needs_a_number_of_days() {
    assert_eq!(error_name(&format!("{TS} + 'x'")), "TypeMismatch");
    assert_eq!(error_name(&format!("{TS} - 'x'")), "TypeMismatch");
    assert_eq!(error_name(&format!("'x' + {TS}")), "TypeMismatch");
    assert!(matches!(
        eval(&format!("{TS} + 1")),
        Ok(Value::Timestamp(_))
    ));
    assert!(matches!(
        eval(&format!("{TS} - 1")),
        Ok(Value::Timestamp(_))
    ));
}

#[test]
fn date_add_needs_a_whole_quantity_and_a_known_part() {
    assert_eq!(
        error_name(&format!("DATE_ADD(day, 1.5, {TS})")),
        "TypeMismatch"
    );
    assert_eq!(
        error_name(&format!("DATE_ADD(day, 'x', {TS})")),
        "TypeMismatch"
    );
    assert!(matches!(
        eval(&format!("DATE_ADD(day, 2, {TS})")),
        Ok(Value::Timestamp(_))
    ));
    assert_eq!(
        error_name(&format!("DATE_ADD('fortnight', 1, {TS})")),
        "InvalidInput"
    );
    assert_eq!(
        error_name(&format!("DATE_ADD(year, 1000000, {TS})")),
        "Overflow"
    );
}

#[test]
fn a_like_escape_that_is_not_one_character_is_refused_when_it_is_computed() {
    // A literal is refused at parse time; a column value is only known at evaluation.
    assert_eq!(error_name("_2 LIKE 'a%' ESCAPE _3"), "InvalidInput");
    assert_eq!(error_name("_2 LIKE 'a%' ESCAPE _2"), "InvalidInput");
    assert_eq!(eval("_2 LIKE 'a%' ESCAPE NULL"), Ok(Value::Null));
}

#[test]
fn trim_with_a_computed_character_set_and_a_null_target_is_null() {
    assert_eq!(eval("TRIM(NULL)"), Ok(Value::Null));
    assert_eq!(eval("TRIM(BOTH _3 FROM _2)"), Ok(Value::Str("abc".into())));
    assert_eq!(eval("TRIM(_1 FROM _2)"), Ok(Value::Str("abc".into())));
}

#[test]
fn an_aggregate_cannot_be_nested_in_a_scalar_function() {
    let error = Query::parse("SELECT LOWER(COUNT(*)) FROM BlobStorage")
        .and_then(|query| {
            query.project(
                &csv(&["1"]),
                &Scope {
                    headers: None,
                    now_ms: 0,
                },
            )
        })
        .unwrap_err();
    assert_eq!(error.name, "ParseError");
}

#[test]
fn function_calls_check_their_argument_counts_and_names() {
    for bad in [
        "DATE_ADD(day, 1)",
        "DATE_DIFF(day, _1)",
        "LOWER()",
        "UPPER(_1, _2)",
        "UTCNOW(1)",
        "COALESCE()",
        "NULLIF(_1)",
        "NOSUCHFUNCTION(_1)",
    ] {
        assert_eq!(
            Query::parse(&format!("SELECT {bad} FROM BlobStorage"))
                .unwrap_err()
                .name,
            "ParseError",
            "{bad}"
        );
    }
    assert!(Query::parse("SELECT DATE_DIFF('day', _1, _2) FROM BlobStorage").is_ok());
}

#[test]
fn extract_needs_a_date_part_word_and_a_known_one() {
    for bad in [
        "EXTRACT(1 FROM _1)",
        "EXTRACT(FORTNIGHT FROM _1)",
        "EXTRACT(YEAR _1)",
    ] {
        assert_eq!(
            Query::parse(&format!("SELECT {bad} FROM BlobStorage"))
                .unwrap_err()
                .name,
            "ParseError",
            "{bad}"
        );
    }
}

#[test]
fn cast_to_an_unknown_type_is_a_parse_error() {
    assert_eq!(
        Query::parse("SELECT CAST(_1 AS GUID) FROM BlobStorage")
            .unwrap_err()
            .name,
        "ParseError"
    );
}

#[test]
fn truncated_timestamps_are_invalid_input_never_a_panic() {
    let full = "2020-01-02T03:04:05.678Z";
    for end in 0..full.len() {
        let _ = Timestamp::parse_iso8601(&full[..end]);
    }
    assert!(Timestamp::parse_iso8601(full).is_ok());
    for bad in [
        "2020-1",
        "2020-01-0",
        "2020-01-01T0",
        "2020-01-01T00:0",
        "20",
    ] {
        assert!(Timestamp::parse_iso8601(bad).is_err(), "{bad}");
    }
}

#[test]
fn a_timestamp_format_that_grows_past_the_output_limit_is_refused() {
    let pattern = "MMMM".repeat(200);
    assert_eq!(
        error_name(&format!("TO_STRING({TS}, '{pattern}')")),
        "InvalidInput"
    );
    let quoted = "''a''".repeat(2000);
    assert_eq!(
        error_name(&format!("TO_STRING({TS}, '{quoted}')")),
        "InvalidInput"
    );
}
