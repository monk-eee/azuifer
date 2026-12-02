//! Request bodies: stored access policies (XML) and share permissions (JSON).

use super::{
    error::{Error, Result},
    model::AccessPolicy,
    time,
};
use quick_xml::{Reader, events::Event};

const MAX_POLICIES: usize = 5;

/// Parses a `SignedIdentifiers` document.
pub(super) fn parse_access_policies(body: &[u8]) -> Result<Vec<AccessPolicy>> {
    let text = std::str::from_utf8(body).map_err(|_| Error::InvalidXmlDocument)?;
    let mut reader = Reader::from_str(text);
    reader.config_mut().trim_text(true);
    let mut policies: Vec<AccessPolicy> = Vec::new();
    let mut open: Vec<String> = Vec::new();
    let mut current: Option<AccessPolicy> = None;
    let mut seen_root = false;
    loop {
        let event = reader.read_event().map_err(|_| Error::InvalidXmlDocument)?;
        let empty = matches!(event, Event::Empty(_));
        match event {
            Event::Decl(_) | Event::Comment(_) => {}
            Event::Eof => break,
            Event::Start(tag) | Event::Empty(tag) => {
                let name = tag.name().as_ref().to_owned();
                match (open.len(), name.as_str()) {
                    (0, "SignedIdentifiers") if !seen_root => {
                        seen_root = true;
                        if empty {
                            continue;
                        }
                        open.push(name);
                    }
                    (1, "SignedIdentifier") => {
                        if policies.len() == MAX_POLICIES {
                            return Err(Error::InvalidXmlDocument);
                        }
                        current = Some(AccessPolicy {
                            id: String::new(),
                            start: None,
                            expiry: None,
                            permission: None,
                        });
                        if !empty {
                            open.push(name);
                        }
                    }
                    (2, "AccessPolicy") if !empty => open.push(name),
                    (2, "Id") | (3, "Start" | "Expiry" | "Permission") => {
                        let value = if empty {
                            String::new()
                        } else {
                            reader
                                .read_text(tag.name())
                                .map_err(|_| Error::InvalidXmlDocument)?
                                .trim()
                                .to_owned()
                        };
                        let policy = current.as_mut().ok_or(Error::InvalidXmlDocument)?;
                        match name.as_str() {
                            "Id" => policy.id = value,
                            "Start" => policy.start = Some(value).filter(|v| !v.is_empty()),
                            "Expiry" => policy.expiry = Some(value).filter(|v| !v.is_empty()),
                            _ => policy.permission = Some(value).filter(|v| !v.is_empty()),
                        }
                    }
                    _ => return Err(Error::InvalidXmlDocument),
                }
            }
            Event::End(_) => match open.pop().as_deref() {
                Some("SignedIdentifier") => {
                    let policy = current.take().ok_or(Error::InvalidXmlDocument)?;
                    validate(&policy, &policies)?;
                    policies.push(policy);
                }
                Some(_) => {}
                None => return Err(Error::InvalidXmlDocument),
            },
            _ => return Err(Error::InvalidXmlDocument),
        }
    }
    if !seen_root || !open.is_empty() {
        return Err(Error::InvalidXmlDocument);
    }
    Ok(policies)
}

fn validate(policy: &AccessPolicy, earlier: &[AccessPolicy]) -> Result<()> {
    if policy.id.is_empty()
        || policy.id.chars().count() > 64
        || earlier.iter().any(|other| other.id == policy.id)
    {
        return Err(Error::InvalidXmlDocument);
    }
    for value in [&policy.start, &policy.expiry].into_iter().flatten() {
        if time::parse_iso(value).is_none() {
            return Err(Error::InvalidXmlDocument);
        }
    }
    if let Some(permission) = &policy.permission
        && !permission.chars().all(|letter| "rcwdl".contains(letter))
    {
        return Err(Error::InvalidXmlDocument);
    }
    Ok(())
}

/// Reads a Create Permission body: `{"permission": "...", "format": "sddl" | "binary"}`.
pub(super) fn parse_permission(body: &[u8]) -> Result<(String, Option<String>)> {
    #[derive(serde::Deserialize)]
    struct Body {
        permission: String,
        format: Option<String>,
    }
    serde_json::from_slice::<Body>(body)
        .map(|body| (body.permission, body.format))
        .map_err(|_| Error::InvalidInput)
}

/// True for Unicode scalar values that XML 1.0 Fifth Edition §2.2 forbids (`U+FFFE`, `U+FFFF`,
/// and control characters other than tab, LF, and CR).
fn is_xml_illegal(ch: char) -> bool {
    matches!(
        ch,
        '\u{0000}'..='\u{0008}'
            | '\u{000B}'
            | '\u{000C}'
            | '\u{000E}'..='\u{001F}'
            | '\u{FFFE}'
            | '\u{FFFF}'
    )
}

/// Percent-encodes a FileREST XML listing value (`Name`, `Prefix`, or `DirectoryPath`) when
/// it contains any character invalid in XML 1.0 (ADR-0046). Returns `None` when the value
/// needs no encoding so callers omit `Encoded="true"`.
pub(super) fn encode_xml_value(value: &str, keep_slash: bool) -> Option<String> {
    if !value.chars().any(is_xml_illegal) {
        return None;
    }
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        let keep = byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'_' | b'.' | b'~')
            || (keep_slash && *byte == b'/');
        if keep {
            out.push(*byte as char);
        } else {
            out.push('%');
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_file_acl_corpus() {
        azuifer_core::hostile_sweep::replay("xml_bodies/file_acl", |input| {
            parse_access_policies(input).is_ok()
        });
    }

    const DOCUMENT: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
        <SignedIdentifiers><SignedIdentifier><Id>policy1</Id><AccessPolicy>\
        <Start>2023-01-01T00:00:00.0000000Z</Start><Expiry>2030-01-01T00:00:00Z</Expiry>\
        <Permission>rwdl</Permission></AccessPolicy></SignedIdentifier>\
        <SignedIdentifier><Id>empty</Id></SignedIdentifier></SignedIdentifiers>";

    #[test]
    fn parses_signed_identifiers() {
        let policies = parse_access_policies(DOCUMENT.as_bytes()).unwrap();
        assert_eq!(policies.len(), 2);
        assert_eq!(policies[0].id, "policy1");
        assert_eq!(policies[0].permission.as_deref(), Some("rwdl"));
        assert_eq!(policies[1].expiry, None);
        assert!(
            parse_access_policies(b"<SignedIdentifiers/>")
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn rejects_malformed_or_invalid_policies() {
        let duplicate = DOCUMENT.replace("<Id>empty</Id>", "<Id>policy1</Id>");
        for bad in [
            "",
            "<Other/>",
            "<SignedIdentifiers><Bogus/></SignedIdentifiers>",
            "<SignedIdentifiers><SignedIdentifier><Id></Id></SignedIdentifier></SignedIdentifiers>",
            "<SignedIdentifiers><SignedIdentifier><Id>a</Id><AccessPolicy><Permission>x</Permission></AccessPolicy></SignedIdentifier></SignedIdentifiers>",
            "<SignedIdentifiers><SignedIdentifier><Id>a</Id><AccessPolicy><Expiry>soon</Expiry></AccessPolicy></SignedIdentifier></SignedIdentifiers>",
            "<SignedIdentifiers>",
            duplicate.as_str(),
        ] {
            assert_eq!(
                parse_access_policies(bad.as_bytes()),
                Err(Error::InvalidXmlDocument),
                "{bad}"
            );
        }
        let six = format!(
            "<SignedIdentifiers>{}</SignedIdentifiers>",
            (0..6)
                .map(|n| format!("<SignedIdentifier><Id>p{n}</Id></SignedIdentifier>"))
                .collect::<String>()
        );
        assert_eq!(
            parse_access_policies(six.as_bytes()),
            Err(Error::InvalidXmlDocument)
        );
    }

    #[test]
    fn permission_body_is_json() {
        assert_eq!(
            parse_permission(br#"{"permission":"O:SYG:SYD:"}"#).unwrap(),
            ("O:SYG:SYD:".to_owned(), None)
        );
        assert_eq!(
            parse_permission(br#"{"format":"binary","permission":"AQ=="}"#).unwrap(),
            ("AQ==".to_owned(), Some("binary".to_owned()))
        );
        assert_eq!(parse_permission(b"nope"), Err(Error::InvalidInput));
    }

    #[test]
    fn encode_xml_value_only_encodes_values_with_xml_illegal_characters() {
        assert_eq!(encode_xml_value("plain-file_1.txt", false), None);
        assert_eq!(encode_xml_value("café/résumé.txt", true), None);
        assert_eq!(
            encode_xml_value("a\u{FFFE}b\u{FFFF}%+.txt", false).as_deref(),
            Some("a%EF%BF%BEb%EF%BF%BF%25%2B.txt")
        );
        assert_eq!(
            encode_xml_value("dir\u{FFFE}a/sub\u{FFFF}b", true).as_deref(),
            Some("dir%EF%BF%BEa/sub%EF%BF%BFb")
        );
        assert_eq!(
            encode_xml_value("dir\u{FFFE}a/sub", false).as_deref(),
            Some("dir%EF%BF%BEa%2Fsub")
        );
        assert_eq!(
            encode_xml_value("ctrl\u{0001}x", false).as_deref(),
            Some("ctrl%01x")
        );
    }

    #[test]
    fn hostile_documents_are_answered_without_panic() {
        let acl = "<SignedIdentifiers><SignedIdentifier><Id>a</Id><AccessPolicy><Start>2020-01-01T00:00:00Z</Start><Expiry>2099-01-01T00:00:00Z</Expiry><Permission>rcwdl</Permission></AccessPolicy></SignedIdentifier></SignedIdentifiers>";
        azuifer_core::hostile_sweep::sweep(
            &[acl],
            ("<SignedIdentifier>", "</SignedIdentifier>"),
            |text| {
                let _ = parse_access_policies(text.as_bytes());
            },
        );
        azuifer_core::hostile_sweep::sweep(
            &[r#"{"permission":"O:SYG:SYD:","format":"binary"}"#],
            ("{", "}"),
            |text| {
                let _ = parse_permission(text.as_bytes());
            },
        );
    }
}
