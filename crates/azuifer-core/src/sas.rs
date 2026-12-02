use crate::auth::{self, Query};
use crate::{
    domain::{AccountName, Error, Result},
    privacy::Credential,
};
use axum::{
    extract::{ConnectInfo, connect_info::Connected},
    http::request::Parts,
    serve::IncomingStream,
};
use std::{
    net::{IpAddr, SocketAddr},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// Peer IP attached to requests by both plain-TCP and TLS Axum listeners (ADR-0047).
#[derive(Clone, Copy, Debug)]
pub struct Peer(pub IpAddr);

impl Connected<IncomingStream<'_, tokio::net::TcpListener>> for Peer {
    fn connect_info(stream: IncomingStream<'_, tokio::net::TcpListener>) -> Self {
        Self(stream.remote_addr().ip())
    }
}

impl Connected<IncomingStream<'_, crate::tls::TlsListener>> for Peer {
    fn connect_info(stream: IncomingStream<'_, crate::tls::TlsListener>) -> Self {
        Self(stream.remote_addr().ip())
    }
}

/// Extracts the caller's peer IP address from Axum's `ConnectInfo` extension.
pub fn peer_ip(parts: &Parts) -> Option<IpAddr> {
    parts
        .extensions
        .get::<ConnectInfo<Peer>>()
        .map(|info| info.0.0)
        .or_else(|| {
            parts
                .extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map(|info| info.0.ip())
        })
}

/// Service-independent view of a Shared Access Signature (ADR-0011).
///
/// Each service builds its own string-to-sign from the raw fields and then
/// calls [`Sas::verify`]; the window, permission, and signature checks are shared.
pub struct Sas {
    fields: Query,
    signature: Credential<String>,
    start: Option<SystemTime>,
    expiry: Option<SystemTime>,
}

impl Sas {
    /// Returns `None` when the query carries no `sig`, so the caller falls back
    /// to header authentication. A stored access policy may supply `se`, so its
    /// absence is only an error when [`Sas::check_window`] needs it.
    pub fn from_query(query: &Query) -> Result<Option<Self>> {
        if !query.contains_key("sig") {
            return Ok(None);
        }
        let mut fields = query.clone();
        let signature = fields.remove("sig").ok_or(Error::AuthenticationFailed)?;
        let time = |name: &str| query.get(name).map(|value| parse_time(value)).transpose();
        Ok(Some(Self {
            start: time("st")?,
            expiry: time("se")?,
            fields,
            signature: Credential::new(signature),
        }))
    }

    pub fn start(&self) -> Option<SystemTime> {
        self.start
    }

    pub fn expiry(&self) -> Option<SystemTime> {
        self.expiry
    }

    /// The field exactly as sent, or an empty string. String-to-sign values must
    /// echo the client's text, not a re-serialised form.
    pub fn field(&self, name: &str) -> &str {
        if name == "sig" {
            return self.signature();
        }
        self.fields.get(name).map_or("", String::as_str)
    }

    pub fn has(&self, name: &str) -> bool {
        name == "sig" || self.fields.contains_key(name)
    }

    /// Validity window of this token; used by the Queue and Table services.
    pub fn check_window(&self, now: SystemTime) -> Result<()> {
        check_window(self.start, self.expiry, now)
    }

    /// Enforces `sip` against the caller's peer address (ADR-0047).
    pub fn check_ip(&self, client_ip: Option<IpAddr>) -> Result<()> {
        check_ip(self.field("sip"), client_ip)
    }

    /// True when `sp` grants every letter in `required`.
    pub fn allows(&self, required: &str) -> bool {
        let granted = self.field("sp");
        required.chars().all(|letter| granted.contains(letter))
    }

    pub fn signature(&self) -> &str {
        self.signature.expose()
    }

    pub fn account_string(&self, account: &AccountName) -> String {
        account_string(account.as_str(), &self.fields)
    }

    /// Checks the signature against any configured key.
    pub fn verify(&self, keys: &[Vec<u8>], string_to_sign: &str) -> Result<()> {
        auth::verify_signature(keys, string_to_sign, self.signature())
    }
}

/// Account SAS signing is shared across services; encryption scope joined the
/// signed fields in version 2020-12-06, including its trailing newline.
pub fn account_string(account: &str, query: &Query) -> String {
    let field = |name| query.get(name).map_or("", String::as_str);
    let mut text = format!(
        "{account}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
        field("sp"),
        field("ss"),
        field("srt"),
        field("st"),
        field("se"),
        field("sip"),
        field("spr"),
        field("sv"),
    );
    if field("sv") >= "2020-12-06" {
        text.push_str(field("ses"));
        text.push('\n');
    }
    text
}

/// A token is valid from `start` (inclusive) until `expiry` (exclusive); an expiry is required.
pub fn check_window(
    start: Option<SystemTime>,
    expiry: Option<SystemTime>,
    now: SystemTime,
) -> Result<()> {
    let expiry = expiry.ok_or(Error::AuthenticationFailed)?;
    if start.is_some_and(|start| now < start) || now >= expiry {
        return Err(Error::AuthenticationFailed);
    }
    Ok(())
}

/// Checks an optional SAS signed IP or inclusive `start-end` IP range (`sip`) against
/// the caller's peer address (ADR-0047).
///
/// Malformed addresses, mixed address families, and reversed ranges (`end < start`)
/// fail with [`Error::AuthenticationFailed`] even when `client_ip` is absent. A valid
/// `sip` that excludes `client_ip` fails with [`Error::SourceIpMismatch`]. IPv4-mapped
/// IPv6 addresses (`::ffff:a.b.c.d`) are canonicalized to IPv4 before comparison.
pub fn check_ip(sip: &str, client_ip: Option<IpAddr>) -> Result<()> {
    if sip.is_empty() {
        return Ok(());
    }
    let canonical = |text: &str| {
        text.parse::<IpAddr>()
            .map(|ip| ip.to_canonical())
            .map_err(|_| Error::AuthenticationFailed)
    };
    let client = client_ip.map(|ip| ip.to_canonical());
    let allowed = match sip.split_once('-') {
        Some((low, high)) => match (canonical(low)?, canonical(high)?) {
            (IpAddr::V4(low), IpAddr::V4(high)) if low <= high => client.is_none_or(|client| {
                matches!(client, IpAddr::V4(ip) if (u32::from(low)..=u32::from(high)).contains(&u32::from(ip)))
            }),
            (IpAddr::V6(low), IpAddr::V6(high)) if low <= high => client.is_none_or(|client| {
                matches!(client, IpAddr::V6(ip) if (u128::from(low)..=u128::from(high)).contains(&u128::from(ip)))
            }),
            _ => return Err(Error::AuthenticationFailed),
        },
        None => {
            let expected = canonical(sip)?;
            client.is_none_or(|client| client == expected)
        }
    };
    if allowed {
        Ok(())
    } else {
        Err(Error::SourceIpMismatch)
    }
}

/// Parses the ISO 8601 UTC forms SAS tokens use: `YYYY-MM-DD`,
/// `YYYY-MM-DDThh:mmZ`, and `YYYY-MM-DDThh:mm:ss[.fff]Z`.
pub fn parse_time(value: &str) -> Result<SystemTime> {
    let bad = Error::AuthenticationFailed;
    let (date, time) = match value.split_once('T') {
        Some((date, time)) => (date, Some(time.strip_suffix('Z').ok_or(bad)?)),
        None => (value, None),
    };
    // Every field is a fixed number of ASCII digits: `str::parse` would also take a sign.
    let field = |part: Option<&str>, digits: usize| -> Result<i64> {
        let part = part.ok_or(bad)?;
        if part.len() != digits || !part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(bad);
        }
        part.parse().map_err(|_| bad)
    };
    let mut parts = date.split('-');
    let (year, month, day) = (
        field(parts.next(), 4)?,
        field(parts.next(), 2)?,
        field(parts.next(), 2)?,
    );
    if parts.next().is_some()
        || !(1..=12).contains(&month)
        || !(1..=days_in(year, month)).contains(&day)
    {
        return Err(bad);
    }
    let mut seconds = days_from_civil(year, month, day) * 86_400;
    let mut millis = 0;
    if let Some(time) = time {
        let (clock, fraction) = match time.split_once('.') {
            Some((clock, fraction)) if (1..=7).contains(&fraction.len()) => (clock, fraction),
            Some(_) => return Err(bad),
            None => (time, ""),
        };
        let mut fields = clock.split(':');
        let hour = field(fields.next(), 2)?;
        let minute = field(fields.next(), 2)?;
        let second = match fields.next() {
            Some(value) => field(Some(value), 2)?,
            None => 0,
        };
        if fields.next().is_some() || hour > 23 || minute > 59 || second > 59 {
            return Err(bad);
        }
        if !fraction.bytes().all(|b| b.is_ascii_digit()) {
            return Err(bad);
        }
        let padded = format!("{fraction:0<3}");
        millis = padded[..3].parse::<u64>().map_err(|_| bad)?;
        seconds += hour * 3600 + minute * 60 + second;
    }
    let seconds = u64::try_from(seconds).map_err(|_| bad)?;
    Ok(UNIX_EPOCH + Duration::from_secs(seconds) + Duration::from_millis(millis))
}

fn days_in(year: i64, month: i64) -> i64 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

// Howard Hinnant's days-from-civil algorithm.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let shifted = (month + 9) % 12;
    let day_of_year = (153 * shifted + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// Formats a time as `YYYY-MM-DDThh:mm:ssZ`, dropping fractions of a second.
pub fn format_time(time: SystemTime) -> String {
    let seconds = time
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    let (days, rest) = (
        i64::try_from(seconds / 86_400).unwrap_or(0),
        seconds % 86_400,
    );
    // Howard Hinnant's civil-from-days algorithm.
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

/// Query parameters that belong to a SAS rather than to the operation.
const SAS_PARAMS: [&str; 34] = [
    "sv",
    "ss",
    "srt",
    "sp",
    "st",
    "se",
    "sip",
    "spr",
    "sig",
    "sr",
    "si",
    "ses",
    "sst",
    "rscc",
    "rscd",
    "rsce",
    "rscl",
    "rsct",
    "skoid",
    "sktid",
    "skt",
    "ske",
    "sks",
    "skv",
    "saoid",
    "suoid",
    "scid",
    "skdutid",
    "sduoid",
    "srh",
    "srq",
    "sdd",
    "sdddd",
    "snapshot-time",
];

pub fn is_sas_param(name: &str) -> bool {
    SAS_PARAMS.contains(&name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hostile_sweep as hostile;

    fn secs(value: &str) -> u64 {
        parse_time(value)
            .unwrap()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    #[test]
    fn parses_every_sas_time_form() {
        assert_eq!(secs("1970-01-01"), 0);
        assert_eq!(secs("2023-11-03T12:30Z"), 1_699_014_600);
        assert_eq!(secs("2023-11-03T12:30:15Z"), 1_699_014_615);
        assert_eq!(secs("2024-02-29T00:00:00.123Z"), 1_709_164_800);
        assert!(parse_time("2023-11-03T12:30:15").is_err());
        assert!(parse_time("2023-13-01").is_err());
        assert!(parse_time("garbage").is_err());
    }

    #[test]
    fn sas_dates_only_admit_century_leap_days_in_years_divisible_by_400() {
        assert_eq!(secs("2000-02-29") + 86_400, secs("2000-03-01"));
        assert_eq!(parse_time("2100-02-29"), Err(Error::AuthenticationFailed));
    }

    #[test]
    fn formats_whole_seconds_and_round_trips() {
        let time = |seconds| UNIX_EPOCH + Duration::from_secs(seconds);
        assert_eq!(format_time(time(0)), "1970-01-01T00:00:00Z");
        assert_eq!(format_time(time(1_699_014_615)), "2023-11-03T12:30:15Z");
        assert_eq!(format_time(time(1_709_164_800)), "2024-02-29T00:00:00Z");
        for seconds in [0, 86_399, 1_699_014_615, 4_102_444_800] {
            assert_eq!(
                parse_time(&format_time(time(seconds))).unwrap(),
                time(seconds)
            );
        }
    }

    #[test]
    fn window_is_enforced_and_unsigned_queries_are_not_sas() {
        let query = Query::from([
            ("se".into(), "2030-01-01T00:00:00Z".into()),
            ("st".into(), "2029-01-01T00:00:00Z".into()),
            ("sp".into(), "rw".into()),
            ("sig".into(), "x".into()),
        ]);
        let sas = Sas::from_query(&query).unwrap().unwrap();
        let window = |now| check_window(sas.start(), sas.expiry(), parse_time(now).unwrap());
        assert!(window("2028-06-01").is_err());
        assert!(window("2029-06-01").is_ok());
        assert!(window("2030-06-01").is_err());
        assert!(check_window(None, None, parse_time("2029-06-01").unwrap()).is_err());
        assert!(Sas::from_query(&Query::new()).unwrap().is_none());
    }

    #[test]
    fn window_enforces_exact_millisecond_start_and_expiry_boundaries() {
        let start = parse_time("2029-01-01T00:00:00.000Z").unwrap();
        let expiry = parse_time("2029-01-01T00:00:05.000Z").unwrap();
        let clock = crate::clock::Clock::fixed(start - Duration::from_millis(1));
        assert!(
            check_window(Some(start), Some(expiry), clock.now()).is_err(),
            "1 ms before start must be rejected"
        );
        clock.advance(Duration::from_millis(1));
        assert!(
            check_window(Some(start), Some(expiry), clock.now()).is_ok(),
            "exact start must be accepted"
        );
        clock.advance(Duration::from_millis(4_999));
        assert!(
            check_window(Some(start), Some(expiry), clock.now()).is_ok(),
            "1 ms before expiry must be accepted"
        );
        clock.advance(Duration::from_millis(1));
        assert!(
            check_window(Some(start), Some(expiry), clock.now()).is_err(),
            "exact expiry must be rejected"
        );
    }

    #[test]
    fn hostile_times_are_refused_and_hostile_text_never_panics() {
        for bad in [
            "2023-11-03T-9223372036854775808:00Z",
            "2023-11-03T-1:00Z",
            "2023-11-03T+1:00Z",
            "2023-11-03T12:-5Z",
            "2023-11-03T12:30:+5Z",
            "2023-11-03T1:30Z",
            "2023-11-03T12:3Z",
            "2023-11-03T12:30:5Z",
            "2023-11-03T12:30:15.Z",
            "2023-11-03T24:00Z",
            "2023-02-31",
            "2023-02-29",
            "2023-04-31",
            "2023-00-10",
            "0000-01-01",
            "2023-11-03T12:30:15.1234567890123456789012345678901234567890Z",
            "+023-11-03",
            "2023-11-03TZ",
            "T12:30Z",
        ] {
            assert!(parse_time(bad).is_err(), "{bad}");
        }
        assert!(parse_time("2024-02-29").is_ok(), "a leap day is a day");
        for text in hostile::variants("2023-11-03T12:30:15.123Z") {
            if let Ok(time) = parse_time(&text) {
                let seconds = time.duration_since(UNIX_EPOCH).unwrap().as_secs();
                assert_eq!(secs(&format_time(time)), seconds, "{text:?}");
            }
        }
    }

    #[test]
    fn check_ip_enforces_single_ranges_ipv6_canonicalization_and_malformed_inputs() {
        let ip = |text: &str| Some(text.parse::<IpAddr>().unwrap());

        assert_eq!(check_ip("", ip("127.0.0.1")), Ok(()));
        assert_eq!(check_ip("127.0.0.1", ip("127.0.0.1")), Ok(()));
        assert_eq!(
            check_ip("127.0.0.1", ip("203.0.113.10")),
            Err(Error::SourceIpMismatch)
        );
        // Inclusive range boundaries.
        assert_eq!(check_ip("10.0.0.1-10.0.0.9", ip("10.0.0.1")), Ok(()));
        assert_eq!(check_ip("10.0.0.1-10.0.0.9", ip("10.0.0.5")), Ok(()));
        assert_eq!(check_ip("10.0.0.1-10.0.0.9", ip("10.0.0.9")), Ok(()));
        assert_eq!(
            check_ip("10.0.0.1-10.0.0.9", ip("10.0.0.0")),
            Err(Error::SourceIpMismatch)
        );
        assert_eq!(
            check_ip("10.0.0.1-10.0.0.9", ip("10.0.0.10")),
            Err(Error::SourceIpMismatch)
        );
        // IPv6 and IPv4-mapped IPv6 canonicalization.
        assert_eq!(check_ip("::1", ip("::1")), Ok(()));
        assert_eq!(check_ip("::1-::5", ip("::3")), Ok(()));
        assert_eq!(check_ip("::1-::5", ip("::9")), Err(Error::SourceIpMismatch));
        assert_eq!(check_ip("127.0.0.1", ip("::ffff:127.0.0.1")), Ok(()));
        assert_eq!(check_ip("::ffff:127.0.0.1", ip("127.0.0.1")), Ok(()));
        assert_eq!(
            check_ip("127.0.0.0-127.0.0.255", ip("::ffff:127.0.0.42")),
            Ok(())
        );
        // Family mismatch between valid sip and peer is SourceIpMismatch.
        assert_eq!(
            check_ip("127.0.0.1", ip("::1")),
            Err(Error::SourceIpMismatch)
        );
        // Malformed, reversed, extra-dash, or mixed-family ranges are AuthenticationFailed even without client_ip.
        for bad in [
            "not-an-ip",
            "10.0.0.9-10.0.0.1",
            "::5-::1",
            "10.0.0.1-::1",
            "10.0.0.1-10.0.0.2-10.0.0.3",
            "10.0.0.1-",
            "-10.0.0.1",
        ] {
            assert_eq!(
                check_ip(bad, ip("10.0.0.5")),
                Err(Error::AuthenticationFailed),
                "{bad}"
            );
            assert_eq!(
                check_ip(bad, None),
                Err(Error::AuthenticationFailed),
                "{bad} without client_ip"
            );
        }
        assert_eq!(check_ip("10.0.0.1-10.0.0.9", None), Ok(()));
    }
}
