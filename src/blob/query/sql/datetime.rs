//! ISO-8601 `TIMESTAMP` parsing, civil-calendar arithmetic, and formatting for
//! Query Blob Contents SQL date functions (ADR-0056). Pure Rust, zero new crates.

use super::{SqlError, Value, runtime_error};

const MIN_YEAR: i32 = 1;
const MAX_YEAR: i32 = 9999;
const MS_PER_SECOND: i64 = 1_000;
const MS_PER_MINUTE: i64 = 60 * MS_PER_SECOND;
const MS_PER_HOUR: i64 = 60 * MS_PER_MINUTE;
const MS_PER_DAY: i64 = 24 * MS_PER_HOUR;
const MAX_FORMAT_OUTPUT: usize = 1024;

const MONTHS_FULL: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

const MONTHS_ABBR: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// A point in time with its optional parsed UTC offset in minutes (`+330` for `+05:30`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::blob::query) struct Timestamp {
    pub(super) unix_ms: i64,
    pub(super) offset_minutes: Option<i16>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum DatePart {
    Year,
    Month,
    Day,
    Hour,
    Minute,
    Second,
    TimezoneHour,
    TimezoneMinute,
}

impl DatePart {
    pub(super) fn parse_extract(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "year" => Some(Self::Year),
            "month" => Some(Self::Month),
            "day" => Some(Self::Day),
            "hour" => Some(Self::Hour),
            "minute" => Some(Self::Minute),
            "second" => Some(Self::Second),
            "timezone_hour" => Some(Self::TimezoneHour),
            "timezone_minute" => Some(Self::TimezoneMinute),
            _ => None,
        }
    }

    pub(super) fn parse_arith(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "year" => Some(Self::Year),
            "month" => Some(Self::Month),
            "day" => Some(Self::Day),
            "hour" => Some(Self::Hour),
            "minute" => Some(Self::Minute),
            "second" => Some(Self::Second),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Parts {
    year: i32,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
    millisecond: u16,
}

impl Timestamp {
    pub(super) fn from_utc_ms(unix_ms: i64) -> Self {
        Self {
            unix_ms,
            offset_minutes: Some(0),
        }
    }

    /// Parses an ISO-8601 timestamp string (W3C NOTE-datetime and Learn forms such as
    /// `2007T`, `2010-01-01T`, `1969-07-20T20:18Z`, `2017-01-02T03:04:05.006Z`,
    /// `2018-11-09T00:00+05:30`).
    pub(super) fn parse_iso8601(raw: &str) -> Result<Self, SqlError> {
        Self::parse_iso8601_inner(raw).map_err(|_| SqlError {
            name: "ClientError",
            message: format!("String can't be converted to TimeStamp: {raw}"),
            fatal: true,
        })
    }

    fn parse_iso8601_inner(raw: &str) -> Result<Self, SqlError> {
        let s = raw.trim();
        let bytes = s.as_bytes();
        if !bytes.is_ascii() || bytes.len() < 5 {
            return invalid_timestamp();
        }
        let year = parse_digits(bytes, 0, 4)? as i32;
        if !(MIN_YEAR..=MAX_YEAR).contains(&year) {
            return invalid_timestamp();
        }
        let mut at = 4;
        // `YYYYT`
        if bytes.get(at) == Some(&b'T') || bytes.get(at) == Some(&b't') {
            if at + 1 != bytes.len() {
                return invalid_timestamp();
            }
            return from_parts(
                Parts {
                    year,
                    month: 1,
                    day: 1,
                    hour: 0,
                    minute: 0,
                    second: 0,
                    millisecond: 0,
                },
                None,
            );
        }
        if bytes.get(at) != Some(&b'-') {
            return invalid_timestamp();
        }
        at += 1;
        let month = parse_digits(bytes, at, 2)? as u8;
        at += 2;
        if !(1..=12).contains(&month) {
            return invalid_timestamp();
        }
        // `YYYY-MM` or `YYYY-MMT`
        if at == bytes.len() || ((bytes[at] == b'T' || bytes[at] == b't') && at + 1 == bytes.len())
        {
            return from_parts(
                Parts {
                    year,
                    month,
                    day: 1,
                    hour: 0,
                    minute: 0,
                    second: 0,
                    millisecond: 0,
                },
                None,
            );
        }
        if bytes[at] != b'-' {
            return invalid_timestamp();
        }
        at += 1;
        let day = parse_digits(bytes, at, 2)? as u8;
        at += 2;
        if day < 1 || day > days_in_month(year, month) {
            return invalid_timestamp();
        }
        // `YYYY-MM-DD` or `YYYY-MM-DDT`
        if at == bytes.len() || ((bytes[at] == b'T' || bytes[at] == b't') && at + 1 == bytes.len())
        {
            return from_parts(
                Parts {
                    year,
                    month,
                    day,
                    hour: 0,
                    minute: 0,
                    second: 0,
                    millisecond: 0,
                },
                None,
            );
        }
        if bytes[at] != b'T' && bytes[at] != b't' {
            return invalid_timestamp();
        }
        at += 1;
        let hour = parse_digits(bytes, at, 2)? as u8;
        at += 2;
        if hour > 23 || bytes.get(at) != Some(&b':') {
            return invalid_timestamp();
        }
        at += 1;
        let minute = parse_digits(bytes, at, 2)? as u8;
        at += 2;
        if minute > 59 {
            return invalid_timestamp();
        }
        let mut second = 0u8;
        let mut millisecond = 0u16;
        if bytes.get(at) == Some(&b':') {
            at += 1;
            second = parse_digits(bytes, at, 2)? as u8;
            at += 2;
            if second > 59 {
                return invalid_timestamp();
            }
            if bytes.get(at) == Some(&b'.') {
                at += 1;
                let frac_start = at;
                while at < bytes.len() && bytes[at].is_ascii_digit() {
                    at += 1;
                }
                let digits = at - frac_start;
                if digits == 0 || digits > 9 {
                    return invalid_timestamp();
                }
                millisecond = parse_millis(&bytes[frac_start..at]);
            }
        }
        let offset_minutes = if at == bytes.len() {
            None
        } else {
            Some(parse_offset(&bytes[at..])?)
        };
        from_parts(
            Parts {
                year,
                month,
                day,
                hour,
                minute,
                second,
                millisecond,
            },
            offset_minutes,
        )
    }

    pub(super) fn to_iso8601(self) -> String {
        let local = self.local_parts();
        let mut out = if local.millisecond == 0 {
            format!(
                "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
                local.year, local.month, local.day, local.hour, local.minute, local.second
            )
        } else {
            format!(
                "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}",
                local.year,
                local.month,
                local.day,
                local.hour,
                local.minute,
                local.second,
                local.millisecond
            )
        };
        match self.offset_minutes {
            None | Some(0) => out.push('Z'),
            Some(mins) => {
                let sign = if mins < 0 { '-' } else { '+' };
                let abs = mins.unsigned_abs();
                out.push_str(&format!("{sign}{:02}:{:02}", abs / 60, abs % 60));
            }
        }
        out
    }

    pub(super) fn extract(self, part: DatePart) -> Value {
        let local = self.local_parts();
        match part {
            DatePart::Year => Value::Int(i64::from(local.year)),
            DatePart::Month => Value::Int(i64::from(local.month)),
            DatePart::Day => Value::Int(i64::from(local.day)),
            DatePart::Hour => Value::Int(i64::from(local.hour)),
            DatePart::Minute => Value::Int(i64::from(local.minute)),
            DatePart::Second => Value::Int(i64::from(local.second)),
            DatePart::TimezoneHour => self
                .offset_minutes
                .map_or(Value::Null, |mins| Value::Int(i64::from(mins / 60))),
            DatePart::TimezoneMinute => self
                .offset_minutes
                .map_or(Value::Null, |mins| Value::Int(i64::from(mins % 60))),
        }
    }

    pub(super) fn add_part(self, part: DatePart, qty: i64) -> Result<Self, SqlError> {
        match part {
            DatePart::Year => {
                let mut parts = self.local_parts();
                let new_year = i128::from(parts.year) + i128::from(qty);
                if !(i128::from(MIN_YEAR)..=i128::from(MAX_YEAR)).contains(&new_year) {
                    return runtime_error("Overflow", "timestamp out of range");
                }
                parts.year = new_year as i32;
                parts.day = parts.day.min(days_in_month(parts.year, parts.month));
                from_parts(parts, self.offset_minutes)
            }
            DatePart::Month => {
                let mut parts = self.local_parts();
                let total =
                    i128::from(parts.year - 1) * 12 + i128::from(parts.month - 1) + i128::from(qty);
                let new_year = total.div_euclid(12) + 1;
                let new_month = (total.rem_euclid(12) + 1) as u8;
                if !(i128::from(MIN_YEAR)..=i128::from(MAX_YEAR)).contains(&new_year) {
                    return runtime_error("Overflow", "timestamp out of range");
                }
                parts.year = new_year as i32;
                parts.month = new_month;
                parts.day = parts.day.min(days_in_month(parts.year, parts.month));
                from_parts(parts, self.offset_minutes)
            }
            DatePart::Day | DatePart::Hour | DatePart::Minute | DatePart::Second => {
                let unit = match part {
                    DatePart::Day => MS_PER_DAY,
                    DatePart::Hour => MS_PER_HOUR,
                    DatePart::Minute => MS_PER_MINUTE,
                    _ => MS_PER_SECOND,
                };
                let shifted = i128::from(self.unix_ms) + i128::from(qty) * i128::from(unit);
                checked_timestamp(shifted, self.offset_minutes)
            }
            DatePart::TimezoneHour | DatePart::TimezoneMinute => invalid_input("invalid date part"),
        }
    }

    pub(super) fn add_days(self, days: f64) -> Result<Self, SqlError> {
        if !days.is_finite() {
            return runtime_error("Overflow", "timestamp out of range");
        }
        let delta = (days * MS_PER_DAY as f64).round();
        if !delta.is_finite() || delta < i64::MIN as f64 || delta > i64::MAX as f64 {
            return runtime_error("Overflow", "timestamp out of range");
        }
        let shifted = i128::from(self.unix_ms) + i128::from(delta as i64);
        checked_timestamp(shifted, self.offset_minutes)
    }

    pub(super) fn diff(part: DatePart, start: Self, end: Self) -> Result<i64, SqlError> {
        match part {
            DatePart::Second | DatePart::Minute | DatePart::Hour | DatePart::Day => {
                let unit = match part {
                    DatePart::Second => MS_PER_SECOND,
                    DatePart::Minute => MS_PER_MINUTE,
                    DatePart::Hour => MS_PER_HOUR,
                    _ => MS_PER_DAY,
                };
                let delta = i128::from(end.unix_ms) - i128::from(start.unix_ms);
                Ok((delta / i128::from(unit)) as i64)
            }
            DatePart::Year | DatePart::Month => {
                if start.unix_ms == end.unix_ms {
                    return Ok(0);
                }
                let (lo, hi, sign) = if start.unix_ms < end.unix_ms {
                    (start.utc_parts(), end.utc_parts(), 1i64)
                } else {
                    (end.utc_parts(), start.utc_parts(), -1i64)
                };
                let lo_tod = (lo.hour, lo.minute, lo.second, lo.millisecond);
                let hi_tod = (hi.hour, hi.minute, hi.second, hi.millisecond);
                if part == DatePart::Year {
                    let mut years = i64::from(hi.year) - i64::from(lo.year);
                    if (hi.month, hi.day, hi_tod) < (lo.month, lo.day, lo_tod) {
                        years -= 1;
                    }
                    Ok(sign * years)
                } else {
                    let mut months = (i64::from(hi.year) - i64::from(lo.year)) * 12
                        + (i64::from(hi.month) - i64::from(lo.month));
                    if (hi.day, hi_tod) < (lo.day, lo_tod) {
                        months -= 1;
                    }
                    Ok(sign * months)
                }
            }
            DatePart::TimezoneHour | DatePart::TimezoneMinute => invalid_input("invalid date part"),
        }
    }

    pub(super) fn format(self, pattern: &str) -> Result<String, SqlError> {
        let local = self.local_parts();
        let chars: Vec<char> = pattern.chars().collect();
        let mut out = String::new();
        let mut at = 0;
        while at < chars.len() {
            let c = chars[at];
            if c == '\'' {
                if chars.get(at + 1) == Some(&'\'') {
                    out.push('\'');
                    at += 2;
                    if out.len() > MAX_FORMAT_OUTPUT {
                        return invalid_input("format output is too long");
                    }
                    continue;
                }
                at += 1;
                let mut closed = false;
                while at < chars.len() {
                    if chars[at] == '\'' {
                        if chars.get(at + 1) == Some(&'\'') {
                            out.push('\'');
                            at += 2;
                        } else {
                            at += 1;
                            closed = true;
                            break;
                        }
                    } else {
                        out.push(chars[at]);
                        at += 1;
                    }
                    if out.len() > MAX_FORMAT_OUTPUT {
                        return invalid_input("format output is too long");
                    }
                }
                if !closed {
                    return invalid_input("unterminated literal in TO_STRING format");
                }
                continue;
            }
            if !c.is_ascii_alphabetic() {
                out.push(c);
                at += 1;
                if out.len() > MAX_FORMAT_OUTPUT {
                    return invalid_input("format output is too long");
                }
                continue;
            }
            let start = at;
            while at < chars.len() && chars[at] == c {
                at += 1;
            }
            let count = at - start;
            let piece = format_token(c, count, local, self.offset_minutes)?;
            out.push_str(&piece);
            if out.len() > MAX_FORMAT_OUTPUT {
                return invalid_input("format output is too long");
            }
        }
        Ok(out)
    }

    fn local_parts(self) -> Parts {
        let shifted =
            i128::from(self.unix_ms) + i128::from(self.offset_minutes.unwrap_or(0)) * 60_000;
        decompose_ms(shifted)
    }

    fn utc_parts(self) -> Parts {
        decompose_ms(i128::from(self.unix_ms))
    }
}

fn format_token(
    letter: char,
    count: usize,
    local: Parts,
    offset_minutes: Option<i16>,
) -> Result<String, SqlError> {
    let hour12 = match local.hour % 12 {
        0 => 12,
        other => other,
    };
    Ok(match (letter, count) {
        ('y', 1 | 4) => format!("{:04}", local.year),
        ('y', 2) => format!("{:02}", local.year.rem_euclid(100)),
        ('M', 1) => local.month.to_string(),
        ('M', 2) => format!("{:02}", local.month),
        ('M', 3) => MONTHS_ABBR[usize::from(local.month - 1)].to_owned(),
        ('M', 4) => MONTHS_FULL[usize::from(local.month - 1)].to_owned(),
        ('d', 1) => local.day.to_string(),
        ('d', 2) => format!("{:02}", local.day),
        ('a', 1) => if local.hour < 12 { "AM" } else { "PM" }.to_owned(),
        ('h', 1) => hour12.to_string(),
        ('h', 2) => format!("{hour12:02}"),
        ('H', 1) => local.hour.to_string(),
        ('H', 2) => format!("{:02}", local.hour),
        ('m', 1) => local.minute.to_string(),
        ('m', 2) => format!("{:02}", local.minute),
        ('s', 1) => local.second.to_string(),
        ('s', 2) => format!("{:02}", local.second),
        ('S', 1) => format!("{}", local.millisecond / 100),
        ('S', 2) => format!("{:02}", local.millisecond / 10),
        ('S', 3) => format!("{:03}", local.millisecond),
        ('X', 1..=5) => format_offset(offset_minutes, count, true),
        ('x', 1..=5) => format_offset(offset_minutes, count, false),
        _ => return invalid_input(format!("unsupported TO_STRING format token '{letter}'")),
    })
}

fn format_offset(offset_minutes: Option<i16>, count: usize, zero_as_z: bool) -> String {
    let Some(mins) = offset_minutes else {
        return String::new();
    };
    if zero_as_z && mins == 0 {
        return "Z".to_owned();
    }
    let sign = if mins < 0 { '-' } else { '+' };
    let abs = mins.unsigned_abs();
    let (h, m) = (abs / 60, abs % 60);
    match count {
        1 => {
            if m == 0 {
                format!("{sign}{h:02}")
            } else {
                format!("{sign}{h:02}{m:02}")
            }
        }
        2 | 4 => format!("{sign}{h:02}{m:02}"),
        _ => format!("{sign}{h:02}:{m:02}"),
    }
}

fn invalid_timestamp<T>() -> Result<T, SqlError> {
    Err(SqlError {
        name: "InvalidTypeConversion",
        message: "Invalid timestamp conversion.".into(),
        fatal: false,
    })
}

pub(super) fn invalid_input<T>(message: impl Into<String>) -> Result<T, SqlError> {
    Err(SqlError {
        name: "InvalidInput",
        message: message.into(),
        fatal: false,
    })
}

fn parse_digits(bytes: &[u8], start: usize, len: usize) -> Result<u32, SqlError> {
    let Some(slice) = start.checked_add(len).and_then(|end| bytes.get(start..end)) else {
        return invalid_timestamp();
    };
    let mut value = 0u32;
    for &b in slice {
        if !b.is_ascii_digit() {
            return invalid_timestamp();
        }
        value = value * 10 + u32::from(b - b'0');
    }
    Ok(value)
}

fn parse_millis(slice: &[u8]) -> u16 {
    let mut value = 0u16;
    for i in 0..3 {
        let digit = slice.get(i).map_or(0, |b| u16::from(b - b'0'));
        value = value * 10 + digit;
    }
    value
}

fn parse_offset(bytes: &[u8]) -> Result<i16, SqlError> {
    if bytes == b"Z" || bytes == b"z" {
        return Ok(0);
    }
    let sign: i16 = match bytes.first() {
        Some(b'+') => 1,
        Some(b'-') => -1,
        _ => return invalid_timestamp(),
    };
    let rest = &bytes[1..];
    let (hours, minutes) = match rest.len() {
        2 => (parse_digits(rest, 0, 2)?, 0),
        4 => (parse_digits(rest, 0, 2)?, parse_digits(rest, 2, 2)?),
        5 if rest[2] == b':' => (parse_digits(rest, 0, 2)?, parse_digits(rest, 3, 2)?),
        _ => return invalid_timestamp(),
    };
    if hours > 23 || minutes > 59 {
        return invalid_timestamp();
    }
    Ok(sign * (hours as i16 * 60 + minutes as i16))
}

fn from_parts(parts: Parts, offset_minutes: Option<i16>) -> Result<Timestamp, SqlError> {
    let days = days_from_civil(parts.year, parts.month, parts.day);
    let local_ms = i128::from(days) * i128::from(MS_PER_DAY)
        + i128::from(parts.hour) * i128::from(MS_PER_HOUR)
        + i128::from(parts.minute) * i128::from(MS_PER_MINUTE)
        + i128::from(parts.second) * i128::from(MS_PER_SECOND)
        + i128::from(parts.millisecond);
    let utc_ms = local_ms - i128::from(offset_minutes.unwrap_or(0)) * i128::from(MS_PER_MINUTE);
    checked_timestamp(utc_ms, offset_minutes)
}

fn checked_timestamp(utc_ms: i128, offset_minutes: Option<i16>) -> Result<Timestamp, SqlError> {
    let local_ms = utc_ms + i128::from(offset_minutes.unwrap_or(0)) * i128::from(MS_PER_MINUTE);
    let local = decompose_ms(local_ms);
    let utc = decompose_ms(utc_ms);
    if !(MIN_YEAR..=MAX_YEAR).contains(&local.year) || !(MIN_YEAR..=MAX_YEAR).contains(&utc.year) {
        return runtime_error("Overflow", "timestamp out of range");
    }
    let Ok(unix_ms) = i64::try_from(utc_ms) else {
        return runtime_error("Overflow", "timestamp out of range");
    };
    Ok(Timestamp {
        unix_ms,
        offset_minutes,
    })
}

fn decompose_ms(ms: i128) -> Parts {
    let days = ms.div_euclid(i128::from(MS_PER_DAY));
    let rem = ms.rem_euclid(i128::from(MS_PER_DAY)) as i64;
    let (year, month, day) = civil_from_days(days);
    let hour = (rem / MS_PER_HOUR) as u8;
    let minute = ((rem % MS_PER_HOUR) / MS_PER_MINUTE) as u8;
    let second = ((rem % MS_PER_MINUTE) / MS_PER_SECOND) as u8;
    let millisecond = (rem % MS_PER_SECOND) as u16;
    Parts {
        year,
        month,
        day,
        hour,
        minute,
        second,
        millisecond,
    }
}

fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        _ => 28,
    }
}

fn days_from_civil(year: i32, month: u8, day: u8) -> i64 {
    let y = i64::from(year) - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(month);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(days: i128) -> (i32, u8, u8) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + i128::from(m <= 2);
    let clamped = year.clamp(i128::from(i32::MIN), i128::from(i32::MAX)) as i32;
    (clamped, m as u8, d as u8)
}
