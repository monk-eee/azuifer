//! Security descriptors in two forms: the base64 binary self-relative form of MS-DTYP 2.4.6
//! that FileREST 2024-11-04 and later accepts, and the SDDL text Azuifer stores (ADR-0032).
//!
//! Only descriptors with an owner, a group, a DACL of allow, deny or callback entries and an
//! optional SACL of audit entries convert. An object entry or an unknown control flag is
//! refused, as is a conversion that cannot be reversed exactly.

use super::error::{Error, Result};
use base64::{Engine as _, engine::general_purpose::STANDARD};

const SELF_RELATIVE: u16 = 0x8000;
const DACL_PRESENT: u16 = 0x0004;
const DACL_AUTO_INHERIT_REQ: u16 = 0x0100;
const DACL_AUTO_INHERITED: u16 = 0x0400;
const DACL_PROTECTED: u16 = 0x1000;
const SACL_PRESENT: u16 = 0x0010;
const SACL_AUTO_INHERIT_REQ: u16 = 0x0200;
const SACL_AUTO_INHERITED: u16 = 0x0800;
const SACL_PROTECTED: u16 = 0x2000;
/// Bitwise union of `SELF_RELATIVE | DACL_PRESENT | DACL_AUTO_INHERIT_REQ | DACL_AUTO_INHERITED
/// | DACL_PROTECTED | SACL_PRESENT | SACL_AUTO_INHERIT_REQ | SACL_AUTO_INHERITED | SACL_PROTECTED`.
const KNOWN_CONTROL: u16 = 0xbf14;
/// Bitwise union of `SELF_RELATIVE | DACL_PRESENT`.
const BASE_CONTROL: u16 = 0x8004;
/// Bitwise union of every bit in [`ACE_FLAGS`].
const KNOWN_ACE_FLAGS: u8 = 0xdf;
const HEADER: usize = 20;
const MAX_ACES: usize = 1000;

const SID_ALIASES: [(&str, &str); 22] = [
    ("SY", "S-1-5-18"),
    ("BA", "S-1-5-32-544"),
    ("BU", "S-1-5-32-545"),
    ("BG", "S-1-5-32-546"),
    ("PU", "S-1-5-32-547"),
    ("SO", "S-1-5-32-549"),
    ("PO", "S-1-5-32-550"),
    ("BO", "S-1-5-32-551"),
    ("RU", "S-1-5-32-554"),
    ("WD", "S-1-1-0"),
    ("CO", "S-1-3-0"),
    ("CG", "S-1-3-1"),
    ("OW", "S-1-3-4"),
    ("NU", "S-1-5-2"),
    ("IU", "S-1-5-4"),
    ("SU", "S-1-5-6"),
    ("AN", "S-1-5-7"),
    ("AU", "S-1-5-11"),
    ("LS", "S-1-5-19"),
    ("NS", "S-1-5-20"),
    ("ED", "S-1-5-9"),
    ("PS", "S-1-5-10"),
];

/// Whole-mask aliases first, then the single-bit ones SDDL also writes.
const RIGHTS: [(&str, u32); 17] = [
    ("FA", 0x001f_01ff),
    ("FR", 0x0012_0089),
    ("FW", 0x0012_0116),
    ("FX", 0x0012_00a0),
    ("GA", 0x1000_0000),
    ("GR", 0x8000_0000),
    ("GW", 0x4000_0000),
    ("GX", 0x2000_0000),
    ("SD", 0x0001_0000),
    ("RC", 0x0002_0000),
    ("WD", 0x0004_0000),
    ("WO", 0x0008_0000),
    ("CC", 0x0000_0001),
    ("DC", 0x0000_0002),
    ("LC", 0x0000_0004),
    ("SW", 0x0000_0008),
    ("RP", 0x0000_0010),
];

const ACE_FLAGS: [(&str, u8); 7] = [
    ("OI", 0x01),
    ("CI", 0x02),
    ("NP", 0x04),
    ("IO", 0x08),
    ("ID", 0x10),
    ("SA", 0x40),
    ("FA", 0x80),
];

fn invalid<T>() -> Result<T> {
    Err(Error::FileInvalidPermission)
}

fn le16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn le32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

/// Reads the SID at `at`, returning its SDDL form and its length in bytes.
fn read_sid(bytes: &[u8], at: usize) -> Result<(String, usize)> {
    let head = bytes.get(at..at + 8).ok_or(Error::FileInvalidPermission)?;
    let count = usize::from(head[1]);
    if head[0] != 1 || count == 0 || count > 15 {
        return invalid();
    }
    let length = 8 + 4 * count;
    let raw = bytes
        .get(at..at + length)
        .ok_or(Error::FileInvalidPermission)?;
    let authority = u64::from_be_bytes([0, 0, raw[2], raw[3], raw[4], raw[5], raw[6], raw[7]]);
    let mut text = if authority < 1 << 32 {
        format!("S-1-{authority}")
    } else {
        format!("S-1-0x{authority:012x}")
    };
    for chunk in raw[8..].as_chunks::<4>().0 {
        let value = u32::from_le_bytes(*chunk);
        text.push_str(&format!("-{value}"));
    }
    let alias = SID_ALIASES.iter().find(|(_, sid)| *sid == text);
    Ok((alias.map_or(text, |(name, _)| (*name).to_owned()), length))
}

fn write_sid(text: &str, out: &mut Vec<u8>) -> Result<()> {
    let text = SID_ALIASES
        .iter()
        .find(|(name, _)| *name == text)
        .map_or(text, |(_, sid)| *sid);
    let mut parts = text.split('-');
    if parts.next() != Some("S") || parts.next() != Some("1") {
        return invalid();
    }
    let authority = parts.next().ok_or(Error::FileInvalidPermission)?;
    let authority = match authority.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => authority.parse(),
    }
    .map_err(|_| Error::FileInvalidPermission)?;
    if authority >= 1 << 48 {
        return invalid();
    }
    let subs = parts
        .map(|part| {
            part.parse::<u32>()
                .map_err(|_| Error::FileInvalidPermission)
        })
        .collect::<Result<Vec<_>>>()?;
    if subs.is_empty() || subs.len() > 15 {
        return invalid();
    }
    out.extend([
        1,
        u8::try_from(subs.len()).map_err(|_| Error::FileInvalidPermission)?,
    ]);
    out.extend(&authority.to_be_bytes()[2..]);
    for sub in subs {
        out.extend(sub.to_le_bytes());
    }
    Ok(())
}

fn rights_text(mask: u32) -> String {
    match RIGHTS.iter().take(4).find(|(_, value)| *value == mask) {
        Some((name, _)) => (*name).to_owned(),
        None => format!("0x{mask:x}"),
    }
}

fn parse_rights(text: &str) -> Result<u32> {
    if let Some(hex) = text.strip_prefix("0x") {
        return u32::from_str_radix(hex, 16).map_err(|_| Error::FileInvalidPermission);
    }
    if text.is_empty() {
        return invalid();
    }
    let mut mask = 0;
    for pair in text.as_bytes().chunks(2) {
        let (_, value) = RIGHTS
            .iter()
            .find(|(alias, _)| alias.as_bytes() == pair)
            .ok_or(Error::FileInvalidPermission)?;
        mask |= value;
    }
    Ok(mask)
}

/// The SDDL of one ACL: its entries, in order. A callback entry carries its opaque condition
/// bytes as a trailing `0x…` field, which is not real SDDL but converts back exactly.
fn read_acl(bytes: &[u8], at: usize, audit: bool) -> Result<String> {
    let head = bytes.get(at..at + 8).ok_or(Error::FileInvalidPermission)?;
    let size = usize::from(le16(head, 2).ok_or(Error::FileInvalidPermission)?);
    let count = usize::from(le16(head, 4).ok_or(Error::FileInvalidPermission)?);
    if !matches!(head[0], 2 | 4) || size < 8 || count > MAX_ACES {
        return invalid();
    }
    let body = bytes
        .get(at..at + size)
        .ok_or(Error::FileInvalidPermission)?;
    let known = KNOWN_ACE_FLAGS;
    let mut text = String::new();
    let mut at = 8;
    for _ in 0..count {
        let head = body.get(at..at + 8).ok_or(Error::FileInvalidPermission)?;
        let (kind, flags) = (head[0], head[1]);
        let ace_size = usize::from(le16(head, 2).ok_or(Error::FileInvalidPermission)?);
        let mask = le32(head, 4).ok_or(Error::FileInvalidPermission)?;
        // Azure refuses an object ACE as an invalid permission (live, F-26).
        if (5..=8).contains(&kind) {
            return invalid();
        }
        let name = match (kind, audit) {
            (0, false) => "A",
            (1, false) => "D",
            (9, false) => "XA",
            (10, false) => "XD",
            (2, true) => "AU",
            _ => return Err(Error::CannotConvertToSddlDueToCustomAce),
        };
        if flags & !known != 0 {
            return Err(Error::CannotConvertToSddlDueToCustomAce);
        }
        let (sid, length) = read_sid(body, at + 8)?;
        if ace_size < 8 + length || at + ace_size > size {
            return invalid();
        }
        let tail = &body[at + 8 + length..at + ace_size];
        let callback = matches!(kind, 9 | 10);
        if !callback && !tail.is_empty() {
            return invalid();
        }
        let flags: String = ACE_FLAGS
            .iter()
            .filter(|(_, bit)| flags & bit != 0)
            .map(|(name, _)| *name)
            .collect();
        let condition = if callback {
            let hex: String = tail.iter().map(|byte| format!("{byte:02x}")).collect();
            format!(";0x{hex}")
        } else {
            String::new()
        };
        text.push_str(&format!(
            "({name};{flags};{};;;{sid}{condition})",
            rights_text(mask)
        ));
        at += ace_size;
    }
    if at != size {
        return invalid();
    }
    Ok(text)
}

fn acl_flags(control: u16, flags: [(u16, &str); 3]) -> String {
    flags
        .iter()
        .filter(|(bit, _)| control & bit != 0)
        .map(|(_, name)| *name)
        .collect()
}

/// The SDDL of a base64 binary self-relative security descriptor.
pub(super) fn sddl_from_binary(text: &str) -> Result<String> {
    let bytes = STANDARD
        .decode(text)
        .map_err(|_| Error::FileInvalidPermission)?;
    let control = le16(&bytes, 2).ok_or(Error::FileInvalidPermission)?;
    let offset = |at| le32(&bytes, at).and_then(|value| usize::try_from(value).ok());
    let (owner, group, sacl, dacl) = (
        offset(4).ok_or(Error::FileInvalidPermission)?,
        offset(8).ok_or(Error::FileInvalidPermission)?,
        offset(12).ok_or(Error::FileInvalidPermission)?,
        offset(16).ok_or(Error::FileInvalidPermission)?,
    );
    if bytes[0] != 1
        || control & SELF_RELATIVE == 0
        || control & DACL_PRESENT == 0
        || control & !KNOWN_CONTROL != 0
        || (control & SACL_PRESENT != 0) != (sacl != 0)
        || owner < HEADER
        || group < HEADER
        || dacl < HEADER
        || (sacl != 0 && sacl < HEADER)
    {
        return invalid();
    }
    let (owner, _) = read_sid(&bytes, owner)?;
    let (group, _) = read_sid(&bytes, group)?;
    let mut text = format!("O:{owner}G:{group}D:");
    text.push_str(&acl_flags(
        control,
        [
            (DACL_PROTECTED, "P"),
            (DACL_AUTO_INHERIT_REQ, "AR"),
            (DACL_AUTO_INHERITED, "AI"),
        ],
    ));
    text.push_str(&read_acl(&bytes, dacl, false)?);
    if sacl != 0 {
        text.push_str("S:");
        text.push_str(&acl_flags(
            control,
            [
                (SACL_PROTECTED, "P"),
                (SACL_AUTO_INHERIT_REQ, "AR"),
                (SACL_AUTO_INHERITED, "AI"),
            ],
        ));
        text.push_str(&read_acl(&bytes, sacl, true)?);
    }
    Ok(text)
}

/// Splits `flags(ace)(ace)` into the control letters and the entries after them.
fn take_flags<'a>(section: &'a str, names: [(&str, u16); 3], control: &mut u16) -> Result<&'a str> {
    let letters = section.find('(').unwrap_or(section.len());
    let (flags, aces) = section.split_at(letters);
    let mut remaining = flags;
    for (name, flag) in names {
        if let Some(after) = remaining.strip_prefix(name) {
            *control |= flag;
            remaining = after;
        }
    }
    if remaining.is_empty() {
        Ok(aces)
    } else {
        invalid()
    }
}

/// The binary ACL of the entries in `aces`.
fn write_acl(aces: &str, audit: bool) -> Result<Vec<u8>> {
    let mut entries: Vec<u8> = Vec::new();
    let mut count = 0u16;
    let mut rest = aces;
    while !rest.is_empty() {
        let inner = rest.strip_prefix('(').ok_or(Error::FileInvalidPermission)?;
        let (ace, after) = inner.split_once(')').ok_or(Error::FileInvalidPermission)?;
        rest = after;
        let fields: Vec<&str> = ace.split(';').collect();
        let (kind, flags, rights, object, inherited, sid, condition) = match fields[..] {
            [kind, flags, rights, object, inherited, sid] => {
                (kind, flags, rights, object, inherited, sid, None)
            }
            [kind, flags, rights, object, inherited, sid, condition] => {
                (kind, flags, rights, object, inherited, sid, Some(condition))
            }
            _ => return invalid(),
        };
        if !object.is_empty() || !inherited.is_empty() || usize::from(count) == MAX_ACES {
            return invalid();
        }
        let kind: u8 = match (kind, audit, condition.is_some()) {
            ("A", false, false) => 0,
            ("D", false, false) => 1,
            ("XA", false, true) => 9,
            ("XD", false, true) => 10,
            ("AU", true, false) => 2,
            _ => return invalid(),
        };
        let mut bits = 0u8;
        let mut left = flags;
        while !left.is_empty() {
            let (_, bit) = ACE_FLAGS
                .iter()
                .find(|(name, _)| left.starts_with(name))
                .ok_or(Error::FileInvalidPermission)?;
            bits |= bit;
            left = &left[2..];
        }
        let mut body = Vec::new();
        write_sid(sid, &mut body)?;
        if let Some(condition) = condition {
            let hex = condition
                .strip_prefix("0x")
                .filter(|hex| hex.len().is_multiple_of(2) && hex.is_ascii())
                .ok_or(Error::FileInvalidPermission)?;
            for pair in hex.as_bytes().chunks(2) {
                let pair = std::str::from_utf8(pair).map_err(|_| Error::FileInvalidPermission)?;
                body.push(u8::from_str_radix(pair, 16).map_err(|_| Error::FileInvalidPermission)?);
            }
        }
        let size = u16::try_from(8 + body.len()).map_err(|_| Error::FileInvalidPermission)?;
        entries.extend([kind, bits]);
        entries.extend(size.to_le_bytes());
        entries.extend(parse_rights(rights)?.to_le_bytes());
        entries.extend(body);
        count += 1;
    }
    let size = u16::try_from(8 + entries.len()).map_err(|_| Error::FileInvalidPermission)?;
    let mut out = vec![2, 0];
    out.extend(size.to_le_bytes());
    out.extend(count.to_le_bytes());
    out.extend([0, 0]);
    out.extend(entries);
    Ok(out)
}

/// Where the `S:` section of `dacl_and_sacl` starts, outside any entry.
fn sacl_start(text: &str) -> Option<usize> {
    let mut depth = 0u32;
    for (at, byte) in text.bytes().enumerate() {
        match byte {
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            b'S' if depth == 0 && text[at..].starts_with("S:") => return Some(at),
            _ => {}
        }
    }
    None
}

/// The base64 binary self-relative form of an SDDL string with the same restrictions.
/// `S:NO_ACCESS_CONTROL` and a missing `S:` both mean no SACL.
pub(super) fn binary_from_sddl(sddl: &str) -> Result<String> {
    let rest = sddl
        .strip_prefix("O:")
        .ok_or(Error::FileInvalidPermission)?;
    let (owner, rest) = rest.split_once("G:").ok_or(Error::FileInvalidPermission)?;
    let (group, rest) = rest.split_once("D:").ok_or(Error::FileInvalidPermission)?;
    let (dacl, sacl) = match sacl_start(rest) {
        Some(at) => (&rest[..at], Some(&rest[at + 2..])),
        None => (rest, None),
    };
    let mut control = BASE_CONTROL;
    let dacl = write_acl(
        take_flags(
            dacl,
            [
                ("P", DACL_PROTECTED),
                ("AR", DACL_AUTO_INHERIT_REQ),
                ("AI", DACL_AUTO_INHERITED),
            ],
            &mut control,
        )?,
        false,
    )?;
    let sacl = match sacl {
        Some("NO_ACCESS_CONTROL") | None => None,
        Some(section) => {
            control |= SACL_PRESENT;
            Some(write_acl(
                take_flags(
                    section,
                    [
                        ("P", SACL_PROTECTED),
                        ("AR", SACL_AUTO_INHERIT_REQ),
                        ("AI", SACL_AUTO_INHERITED),
                    ],
                    &mut control,
                )?,
                true,
            )?)
        }
    };
    let (mut owner_bytes, mut group_bytes) = (Vec::new(), Vec::new());
    write_sid(owner, &mut owner_bytes)?;
    write_sid(group, &mut group_bytes)?;
    let sacl_len = sacl.as_ref().map_or(0, Vec::len);
    let dacl_at = HEADER;
    let sacl_at = dacl_at + dacl.len();
    let owner_at = sacl_at + sacl_len;
    let group_at = owner_at + owner_bytes.len();
    let to_u32 = |value: usize| u32::try_from(value).map_err(|_| Error::FileInvalidPermission);
    let mut out = vec![1, 0];
    out.extend(control.to_le_bytes());
    out.extend(to_u32(owner_at)?.to_le_bytes());
    out.extend(to_u32(group_at)?.to_le_bytes());
    out.extend(to_u32(if sacl.is_some() { sacl_at } else { 0 })?.to_le_bytes());
    out.extend(to_u32(dacl_at)?.to_le_bytes());
    out.extend(dacl);
    out.extend(sacl.unwrap_or_default());
    out.extend(owner_bytes);
    out.extend(group_bytes);
    Ok(STANDARD.encode(out))
}

/// The form Azure stores for a descriptor posted as SDDL: rewritten through its binary form,
/// with a null SACL named when there is none (live, F-26). Text that does not convert is kept.
pub(super) fn canonical_sddl(sddl: &str) -> String {
    match binary_from_sddl(sddl).and_then(|binary| sddl_from_binary(&binary)) {
        Ok(text) if sacl_start(&text).is_some() => text,
        Ok(text) => format!("{text}S:NO_ACCESS_CONTROL"),
        Err(_) => sddl.to_owned(),
    }
}

#[cfg(test)]
mod tests_cov;

#[cfg(test)]
mod tests {
    use super::*;

    const SIMPLE: &str = "O:SYG:SYD:(A;;FA;;;SY)";

    fn simple_binary() -> Vec<u8> {
        let sid = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
        let mut bytes = vec![1, 0, 0x04, 0x80];
        bytes.extend(48u32.to_le_bytes());
        bytes.extend(60u32.to_le_bytes());
        bytes.extend(0u32.to_le_bytes());
        bytes.extend(20u32.to_le_bytes());
        bytes.extend([2, 0, 28, 0, 1, 0, 0, 0]);
        bytes.extend([0, 0, 20, 0]);
        bytes.extend(0x001f_01ffu32.to_le_bytes());
        bytes.extend(sid);
        bytes.extend(sid);
        bytes.extend(sid);
        bytes
    }

    #[test]
    fn a_known_descriptor_converts_both_ways() {
        let binary = STANDARD.encode(simple_binary());
        assert_eq!(sddl_from_binary(&binary).as_deref(), Ok(SIMPLE));
        assert_eq!(binary_from_sddl(SIMPLE), Ok(binary));
    }

    #[test]
    fn control_masks_rights_sacl_offsets_and_sacl_start_boundaries_hold() {
        assert_eq!(
            KNOWN_CONTROL,
            SELF_RELATIVE
                | DACL_PRESENT
                | DACL_AUTO_INHERIT_REQ
                | DACL_AUTO_INHERITED
                | DACL_PROTECTED
                | SACL_PRESENT
                | SACL_AUTO_INHERIT_REQ
                | SACL_AUTO_INHERITED
                | SACL_PROTECTED
        );
        assert_eq!(BASE_CONTROL, SELF_RELATIVE | DACL_PRESENT);
        assert_eq!(
            KNOWN_ACE_FLAGS,
            ACE_FLAGS.iter().fold(0, |all, (_, bit)| all | bit)
        );

        // Two-byte non-ASCII rights string has even length but must still be rejected.
        assert_eq!(parse_rights("\u{00e9}"), Err(Error::FileInvalidPermission));

        // sacl_start must ignore "S:" occurring inside parenthesized ACE text.
        assert_eq!(sacl_start("(A;;FA;;;S:fake)S:(AU;SA;FA;;;WD)"), Some(16));
        assert_eq!(sacl_start("(A;;FA;;;S:fake)"), None);

        // Binary SACL right at offset HEADER (20) must succeed, while offset 19 (< HEADER) must fail.
        let original = simple_binary();
        let dacl = &original[20..48];
        let sid = &original[48..60];
        let mut sacl_acl = dacl.to_vec();
        sacl_acl[8] = 2; // AU ACE
        sacl_acl[9] = 0x40; // SA flag
        let control = SELF_RELATIVE | DACL_PRESENT | SACL_PRESENT;

        // Place SACL at offset HEADER (20), DACL at 48, owner at 76, group at 88.
        let mut sacl_at_header = vec![1, 0];
        sacl_at_header.extend(control.to_le_bytes());
        sacl_at_header.extend(76u32.to_le_bytes());
        sacl_at_header.extend(88u32.to_le_bytes());
        sacl_at_header.extend(20u32.to_le_bytes());
        sacl_at_header.extend(48u32.to_le_bytes());
        sacl_at_header.extend(&sacl_acl);
        sacl_at_header.extend(dacl);
        sacl_at_header.extend(sid);
        sacl_at_header.extend(sid);
        assert_eq!(
            sddl_from_binary(&STANDARD.encode(&sacl_at_header)).as_deref(),
            Ok("O:SYG:SYD:(A;;FA;;;SY)S:(AU;SA;FA;;;SY)")
        );

        // Overlap a syntactically valid empty ACL [2, 0, 8, 0, 0, 0, 0, 0] at offset 16
        // (dacl = 0x0008_0002 = 524290, followed by 4 zero bytes) so removing or weakening
        // `sacl < HEADER` would otherwise decode as Ok.
        let dacl_at: usize = 0x0008_0002;
        let mut sacl_in_header = vec![0u8; dacl_at + dacl.len()];
        sacl_in_header[0..2].copy_from_slice(&[1, 0]);
        sacl_in_header[2..4].copy_from_slice(&control.to_le_bytes());
        sacl_in_header[4..8].copy_from_slice(&24u32.to_le_bytes());
        sacl_in_header[8..12].copy_from_slice(&36u32.to_le_bytes());
        sacl_in_header[12..16].copy_from_slice(&16u32.to_le_bytes());
        sacl_in_header[16..20].copy_from_slice(&(dacl_at as u32).to_le_bytes());
        sacl_in_header[24..36].copy_from_slice(sid);
        sacl_in_header[36..48].copy_from_slice(sid);
        sacl_in_header[dacl_at..dacl_at + dacl.len()].copy_from_slice(dacl);
        assert_eq!(
            sddl_from_binary(&STANDARD.encode(&sacl_in_header)),
            Err(Error::FileInvalidPermission)
        );
    }

    #[test]
    fn descriptors_with_many_entries_and_flags_round_trip() {
        let sddl = "O:S-1-5-21-1-2-3-4G:BAD:PAI(A;OICI;FA;;;SY)(D;CIIO;0x1200a9;;;S-1-5-21-1-2-3-500)(A;;FRFX;;;WD)";
        let binary = binary_from_sddl(sddl).unwrap();
        let back = sddl_from_binary(&binary).unwrap();
        assert_eq!(
            back,
            "O:S-1-5-21-1-2-3-4G:BAD:PAI(A;OICI;FA;;;SY)(D;CIIO;0x1200a9;;;S-1-5-21-1-2-3-500)(A;;0x1200a9;;;WD)"
        );
        assert_eq!(binary_from_sddl(&back).unwrap(), binary);
    }

    #[test]
    fn sid_authorities_and_subauthority_limits_preserve_the_wire_value() {
        for (text, authority) in [
            ("S-1-4294967295-1", [0, 0, 255, 255, 255, 255]),
            ("S-1-0x000100000000-1", [0, 1, 0, 0, 0, 0]),
            ("S-1-0xffffffffffff-1", [255; 6]),
        ] {
            let mut raw = vec![1, 1];
            raw.extend(authority);
            raw.extend(1u32.to_le_bytes());
            assert_eq!(read_sid(&raw, 0), Ok((text.to_owned(), 12)));
            let mut encoded = Vec::new();
            write_sid(text, &mut encoded).unwrap();
            assert_eq!(encoded, raw, "{text}");
        }

        let text = format!("S-1-5{}-4294967295", "-1".repeat(14));
        let mut raw = vec![1, 15, 0, 0, 0, 0, 0, 5];
        raw.extend([1, 0, 0, 0].repeat(14));
        raw.extend(u32::MAX.to_le_bytes());
        assert_eq!(read_sid(&raw, 0), Ok((text.clone(), 68)));
        let mut encoded = Vec::new();
        write_sid(&text, &mut encoded).unwrap();
        assert_eq!(encoded, raw);

        raw[1] = 16;
        raw.extend(1u32.to_le_bytes());
        assert_eq!(read_sid(&raw, 0), Err(Error::FileInvalidPermission));
        for invalid in [
            format!("{text}-1"),
            "S-1-5".to_owned(),
            "S-1-281474976710656-1".to_owned(),
            "S-1-5-4294967296".to_owned(),
        ] {
            assert_eq!(
                write_sid(&invalid, &mut Vec::new()),
                Err(Error::FileInvalidPermission),
                "{invalid}"
            );
        }
    }

    #[test]
    fn self_relative_components_can_appear_in_different_orders() {
        let original = simple_binary();
        let owner = &original[48..60];
        let group = [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        for owner_first in [true, false] {
            let mut raw = original[..20].to_vec();
            let (owner_at, group_at): (u32, u32) = if owner_first { (20, 32) } else { (32, 20) };
            raw[4..8].copy_from_slice(&owner_at.to_le_bytes());
            raw[8..12].copy_from_slice(&group_at.to_le_bytes());
            raw[16..20].copy_from_slice(&44u32.to_le_bytes());
            if owner_first {
                raw.extend(owner);
                raw.extend(group);
            } else {
                raw.extend(group);
                raw.extend(owner);
            }
            raw.extend(&original[20..48]);
            assert_eq!(
                sddl_from_binary(&STANDARD.encode(raw)).as_deref(),
                Ok("O:SYG:WDD:(A;;FA;;;SY)")
            );
        }
    }

    #[test]
    fn invalid_headers_are_rejected_even_when_the_payload_would_decode() {
        for (at, byte) in [(0, 2), (3, 0), (2, 0x24), (20, 3)] {
            let mut raw = simple_binary();
            raw[at] = byte;
            assert_eq!(
                sddl_from_binary(&STANDARD.encode(raw)),
                Err(Error::FileInvalidPermission),
                "byte {at} = {byte}"
            );
        }
        // These offsets make a syntactically valid SID overlap the descriptor header.
        for (owner, group) in [(8u32, 257u32), (257, 4)] {
            let mut raw = simple_binary();
            raw.resize(269, 0);
            raw[257..269].copy_from_slice(&simple_binary()[48..60]);
            raw[4..8].copy_from_slice(&owner.to_le_bytes());
            raw[8..12].copy_from_slice(&group.to_le_bytes());
            assert_eq!(
                sddl_from_binary(&STANDARD.encode(raw)),
                Err(Error::FileInvalidPermission),
                "owner {owner}, group {group}"
            );
        }
    }

    #[test]
    fn the_ace_limit_is_enforced_for_complete_binary_and_sddl_descriptors() {
        let original = simple_binary();
        for count in [1000u16, 1001] {
            let sddl = format!("O:SYG:SYD:{}", "(A;;FA;;;SY)".repeat(usize::from(count)));
            let acl_size = 8 + 20 * count;
            let owner_at = 20 + u32::from(acl_size);
            let mut raw = original[..20].to_vec();
            raw[4..8].copy_from_slice(&owner_at.to_le_bytes());
            raw[8..12].copy_from_slice(&(owner_at + 12).to_le_bytes());
            raw.extend([2, 0]);
            raw.extend(acl_size.to_le_bytes());
            raw.extend(count.to_le_bytes());
            raw.extend([0, 0]);
            raw.extend(original[28..48].repeat(usize::from(count)));
            raw.extend(&original[48..72]);
            let binary = STANDARD.encode(raw);
            if count == 1000 {
                assert_eq!(binary_from_sddl(&sddl), Ok(binary.clone()));
                assert_eq!(sddl_from_binary(&binary), Ok(sddl));
            } else {
                assert_eq!(binary_from_sddl(&sddl), Err(Error::FileInvalidPermission));
                assert_eq!(sddl_from_binary(&binary), Err(Error::FileInvalidPermission));
            }
        }
    }

    #[test]
    fn descriptors_that_do_not_convert_are_refused() {
        let mut sacl = simple_binary();
        sacl[12] = 20;
        let mut object_ace = simple_binary();
        object_ace[20 + 8] = 5;
        let mut callback_ace = simple_binary();
        callback_ace[20 + 8] = 3;
        let mut no_dacl = simple_binary();
        no_dacl[2] = 0;
        for (text, error) in [
            (STANDARD.encode(&sacl), Error::FileInvalidPermission),
            (STANDARD.encode(&no_dacl), Error::FileInvalidPermission),
            (STANDARD.encode(&object_ace), Error::FileInvalidPermission),
            (
                STANDARD.encode(&callback_ace),
                Error::CannotConvertToSddlDueToCustomAce,
            ),
            (
                STANDARD.encode(&simple_binary()[..30]),
                Error::FileInvalidPermission,
            ),
            ("not base64!".to_owned(), Error::FileInvalidPermission),
            (String::new(), Error::FileInvalidPermission),
        ] {
            assert_eq!(sddl_from_binary(&text), Err(error), "{text}");
        }
        for sddl in [
            "junk",
            "O:SYG:SY",
            "O:SYG:SYD:(OA;;FA;bf967aba-0de6-11d0-a285-00aa003049e9;;SY)",
            "O:SYG:SYD:(A;;FA;;;SY",
            "O:SYG:SYD:(A;;ZZ;;;SY)",
            "O:SYG:SYD:(A;;;;;SY)",
            "O:SYG:SYD:(A;;FA;bf967aba-0de6-11d0-a285-00aa003049e9;;SY)",
            "O:SYG:SYD:(A;;FA;;bf967aba-0de6-11d0-a285-00aa003049e9;SY)",
            "O:SYG:SYD:(A;;FA;;;XX)",
            "O:SYG:SYD:(AU;;FA;;;SY)",
            "O:SYG:SYS:(AU;;FA;;;SY)D:",
        ] {
            assert_eq!(
                binary_from_sddl(sddl),
                Err(Error::FileInvalidPermission),
                "{sddl}"
            );
        }
    }

    #[test]
    fn hostile_descriptors_are_refused_or_convert_back_exactly() {
        let good = simple_binary();
        let mut forged: Vec<Vec<u8>> = (0..good.len())
            .flat_map(|at| {
                [0x00u8, 0x01, 0x7f, 0x80, 0xff].map(|byte| {
                    let mut bytes = good.clone();
                    bytes[at] = byte;
                    bytes
                })
            })
            .collect();
        forged.extend((0..good.len()).map(|length| good[..length].to_vec()));
        let mut many = good.clone();
        many[24..26].copy_from_slice(&u16::MAX.to_le_bytes());
        forged.push(many);
        let mut huge = vec![1, 0, 0x04, 0x80];
        huge.extend([0xff; 16]);
        forged.push(huge);
        for bytes in forged {
            if let Ok(sddl) = sddl_from_binary(&STANDARD.encode(&bytes)) {
                let back = binary_from_sddl(&sddl).expect("an SDDL it produced converts back");
                assert_eq!(sddl_from_binary(&back).as_deref(), Ok(sddl.as_str()));
            }
        }
        azuifer_core::hostile_sweep::sweep(
            &[
                "O:S-1-5-21-1-2-3-4G:BAD:PAI(A;OICI;FA;;;SY)(D;CIIO;0x1200a9;;;S-1-5-21-1-2-3-500)(A;;FRFX;;;WD)",
            ],
            ("(A;;FA;;;SY)", ""),
            |text| {
                if let Ok(binary) = binary_from_sddl(text) {
                    assert!(sddl_from_binary(&binary).is_ok(), "{text:?}");
                }
            },
        );
        azuifer_core::hostile_sweep::sweep(&["AQAEgDA8AAA="], ("A", "="), |text| {
            let _ = sddl_from_binary(text);
        });
    }
}
