//! SACL, callback entry and SDDL-rewrite conversions (ADR-0032, live F-26): round trips,
//! refusals, and the shape of the binary form each refusal is judged on.

use super::*;

const SACL: &str = "O:SYG:BAD:PAI(A;OICI;FA;;;SY)(D;;FR;;;WD)S:AI(AU;SAFA;FA;;;WD)";
const CALLBACK: &str = "O:SYG:SYD:(XA;;FA;;;SY;0x0a0b)(XD;;FR;;;BA;0x)S:NO_ACCESS_CONTROL";

fn binary(sddl: &str) -> Vec<u8> {
    STANDARD.decode(binary_from_sddl(sddl).unwrap()).unwrap()
}

fn sddl(bytes: &[u8]) -> Result<String> {
    sddl_from_binary(&STANDARD.encode(bytes))
}

fn control(bytes: &[u8]) -> u16 {
    u16::from_le_bytes([bytes[2], bytes[3]])
}

fn offset(bytes: &[u8], field: usize) -> usize {
    u32::from_le_bytes(bytes[field..field + 4].try_into().unwrap()) as usize
}

#[test]
fn a_sacl_of_audit_entries_round_trips_with_its_control_flags() {
    let bytes = binary(SACL);
    assert_eq!(sddl(&bytes).as_deref(), Ok(SACL));
    let control = control(&bytes);
    assert_ne!(control & SACL_PRESENT, 0);
    assert_ne!(control & SACL_AUTO_INHERITED, 0);
    assert_ne!(control & DACL_PROTECTED, 0);
    assert_eq!(control & SACL_PROTECTED, 0);
}

#[test]
fn an_empty_sacl_is_present_but_a_null_one_is_absent() {
    let empty = binary("O:SYG:SYD:(A;;FA;;;SY)S:");
    assert_ne!(control(&empty) & SACL_PRESENT, 0);
    assert_eq!(sddl(&empty).as_deref(), Ok("O:SYG:SYD:(A;;FA;;;SY)S:"));
    let null = binary("O:SYG:SYD:(A;;FA;;;SY)S:NO_ACCESS_CONTROL");
    assert_eq!(control(&null) & SACL_PRESENT, 0);
    assert_eq!(sddl(&null).as_deref(), Ok("O:SYG:SYD:(A;;FA;;;SY)"));
    let protected = binary("O:SYG:SYD:(A;;FA;;;SY)S:PAR");
    assert_eq!(
        sddl(&protected).as_deref(),
        Ok("O:SYG:SYD:(A;;FA;;;SY)S:PAR")
    );
}

#[test]
fn callback_entries_keep_their_condition_bytes() {
    let bytes = binary(CALLBACK);
    let converted = "O:SYG:SYD:(XA;;FA;;;SY;0x0a0b)(XD;;FR;;;BA;0x)";
    assert_eq!(sddl(&bytes).as_deref(), Ok(converted));
    assert_eq!(
        canonical_sddl(CALLBACK),
        format!("{converted}S:NO_ACCESS_CONTROL")
    );
}

#[test]
fn the_sddl_rewrite_names_a_null_sacl_and_keeps_an_existing_one() {
    assert_eq!(
        canonical_sddl("O:SYG:BAD:(A;;FA;;;SY)(A;OICI;FRFX;;;WD)"),
        "O:SYG:BAD:(A;;FA;;;SY)(A;OICI;0x1200a9;;;WD)S:NO_ACCESS_CONTROL"
    );
    assert_eq!(canonical_sddl(SACL), SACL);
    // Text that does not convert is stored as sent.
    assert_eq!(canonical_sddl("not sddl"), "not sddl");
    assert_eq!(
        canonical_sddl("O:SYG:SYD:(OA;;FA;;;SY)"),
        "O:SYG:SYD:(OA;;FA;;;SY)"
    );
}

#[test]
fn sddl_sections_that_do_not_fit_their_acl_are_refused() {
    for bad in [
        // A callback entry needs a condition, and a plain one may not carry one.
        "O:SYG:SYD:(XA;;FA;;;SY)",
        "O:SYG:SYD:(A;;FA;;;SY;0x00)",
        // Audit entries belong in the SACL, allow and deny entries in the DACL.
        "O:SYG:SYD:(AU;;FA;;;SY)",
        "O:SYG:SYD:(A;;FA;;;SY)S:(A;;FA;;;SY)",
        "O:SYG:SYD:(A;;FA;;;SY)S:(XA;;FA;;;SY;0x00)",
        // Conditions are hex bytes.
        "O:SYG:SYD:(XA;;FA;;;SY;00)",
        "O:SYG:SYD:(XA;;FA;;;SY;0x0)",
        "O:SYG:SYD:(XA;;FA;;;SY;0xzz)",
        "O:SYG:SYD:(XA;;FA;;;SY;0x\u{e9}\u{e9})",
        // Unknown flags and section letters.
        "O:SYG:SYD:(A;ZZ;FA;;;SY)",
        "O:SYG:SYD:(A;;FA;;;SY)S:X(AU;;FA;;;SY)",
        "O:SYG:SYD:X(A;;FA;;;SY)",
    ] {
        assert_eq!(
            binary_from_sddl(bad),
            Err(Error::FileInvalidPermission),
            "{bad}"
        );
    }
}

#[test]
fn a_binary_descriptor_is_judged_on_its_acl_headers_and_entries() {
    let good = binary(SACL);
    let (sacl, dacl) = (offset(&good, 12), offset(&good, 16));
    // A SACL offset with no SACL_PRESENT control flag, and the flag with no offset.
    let mut no_flag = good.clone();
    no_flag[2..4].copy_from_slice(&(control(&good) & !SACL_PRESENT).to_le_bytes());
    assert_eq!(sddl(&no_flag), Err(Error::FileInvalidPermission));
    let mut no_offset = good.clone();
    no_offset[12..16].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(sddl(&no_offset), Err(Error::FileInvalidPermission));
    // A SACL inside the 20-byte header.
    let mut early = good.clone();
    early[12..16].copy_from_slice(&4u32.to_le_bytes());
    assert_eq!(sddl(&early), Err(Error::FileInvalidPermission));
    // An allow entry in the SACL, and an audit entry in the DACL, are not convertible.
    let mut allow_in_sacl = good.clone();
    allow_in_sacl[sacl + 8] = 0;
    assert_eq!(
        sddl(&allow_in_sacl),
        Err(Error::CannotConvertToSddlDueToCustomAce)
    );
    let mut audit_in_dacl = good.clone();
    audit_in_dacl[dacl + 8] = 2;
    assert_eq!(
        sddl(&audit_in_dacl),
        Err(Error::CannotConvertToSddlDueToCustomAce)
    );
    // An unknown ACE flag bit.
    let mut flag = good.clone();
    flag[dacl + 9] = 0x20;
    assert_eq!(sddl(&flag), Err(Error::CannotConvertToSddlDueToCustomAce));
    // An entry that claims to be smaller than its SID, or to run past its ACL.
    let mut small = good.clone();
    small[dacl + 10..dacl + 12].copy_from_slice(&9u16.to_le_bytes());
    assert_eq!(sddl(&small), Err(Error::FileInvalidPermission));
    let mut long = good.clone();
    long[dacl + 10..dacl + 12].copy_from_slice(&0x7fffu16.to_le_bytes());
    assert_eq!(sddl(&long), Err(Error::FileInvalidPermission));
    // A tail after a plain entry's SID.
    let mut tail = binary("O:SYG:SYD:(XA;;FA;;;SY;0x00)");
    let at = offset(&tail, 16);
    tail[at + 8] = 0;
    assert_eq!(sddl(&tail), Err(Error::FileInvalidPermission));
}

#[test]
fn audit_flag_bits_convert_in_both_directions() {
    for flags in ["SA", "FA", "SAFA", "OICIIDSAFA"] {
        let text = format!("O:SYG:SYD:(A;;FA;;;SY)S:(AU;{flags};FA;;;SY)");
        assert_eq!(sddl(&binary(&text)), Ok(text));
    }
}
