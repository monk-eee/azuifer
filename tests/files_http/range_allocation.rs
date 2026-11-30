//! 512-byte sector allocation semantics for FileREST `Clear Range` and `List Ranges`
//! (live Azure row F-39 / WD-071).

use super::*;

#[test]
fn clear_range_allocates_partial_512_byte_sectors_and_frees_complete_sectors() {
    let emulator = Emulator::start(None, &[]);
    share(&emulator, "sectors");
    file(&emulator, "sectors", "sparse.bin", 1 << 20);
    put(&emulator, "sectors", "sparse.bin", 0, b"ABCDEFGH");
    put(&emulator, "sectors", "sparse.bin", 512, b"IJKLMNOP");
    put(&emulator, "sectors", "sparse.bin", 10_000, b"QRSTUVWX");

    let list = |path: &str, extra: &[(&str, &str)]| {
        let reply = expect(emulator.send("GET", path, extra, b""), 200);
        (pairs(&reply, "Start"), pairs(&reply, "End"))
    };
    let clear = |path: &str, range: &str| {
        expect(
            emulator.send(
                "PUT",
                &format!("{path}?comp=range"),
                &[("x-ms-range", range), ("x-ms-write", "clear")],
                b"",
            ),
            201,
        );
    };

    // Partial clear 100..=1999: keeps left partial sector 0-511, frees full middle sectors
    // 512-1535, and allocates right partial unallocated sector 1536-2047 (WD-071 / F-39).
    clear(&format!("/{ACCOUNT}/sectors/sparse.bin"), "bytes=100-1999");
    assert_eq!(
        list(
            &format!("/{ACCOUNT}/sectors/sparse.bin?comp=rangelist"),
            &[]
        ),
        (
            vec!["0".into(), "1536".into(), "9728".into()],
            vec!["511".into(), "2047".into(), "10239".into()],
        )
    );
    // Windowed List Ranges clips the allocated sectors accurately.
    assert_eq!(
        list(
            &format!("/{ACCOUNT}/sectors/sparse.bin?comp=rangelist"),
            &[("x-ms-range", "bytes=100-2000")],
        ),
        (
            vec!["100".into(), "1536".into()],
            vec!["511".into(), "2000".into()],
        )
    );
    // Untouched bytes at 0..8 survive, cleared bytes at 512..520 and 1536..2000 read zeros.
    let read_head = expect(
        emulator.send(
            "GET",
            &format!("/{ACCOUNT}/sectors/sparse.bin"),
            &[("x-ms-range", "bytes=0-2047")],
            b"",
        ),
        206,
    );
    assert_eq!(&read_head.body[..8], b"ABCDEFGH");
    assert!(read_head.body[8..2048].iter().all(|&b| b == 0));

    // Clearing exactly the written bytes 0..=7 zeros them while keeping sector 0-511 allocated.
    clear(&format!("/{ACCOUNT}/sectors/sparse.bin"), "bytes=0-7");
    assert_eq!(
        list(
            &format!("/{ACCOUNT}/sectors/sparse.bin?comp=rangelist"),
            &[]
        ),
        (
            vec!["0".into(), "1536".into(), "9728".into()],
            vec!["511".into(), "2047".into(), "10239".into()],
        )
    );
    let read_zeroed = expect(
        emulator.send(
            "GET",
            &format!("/{ACCOUNT}/sectors/sparse.bin"),
            &[("x-ms-range", "bytes=0-15")],
            b"",
        ),
        206,
    );
    assert_eq!(read_zeroed.body, [0; 16]);

    // Full-sector aligned clears completely free every covered sector.
    clear(&format!("/{ACCOUNT}/sectors/sparse.bin"), "bytes=0-511");
    clear(&format!("/{ACCOUNT}/sectors/sparse.bin"), "bytes=1536-2047");
    clear(
        &format!("/{ACCOUNT}/sectors/sparse.bin"),
        "bytes=9728-10239",
    );
    assert_eq!(
        list(
            &format!("/{ACCOUNT}/sectors/sparse.bin?comp=rangelist"),
            &[]
        ),
        (Vec::<String>::new(), Vec::<String>::new())
    );

    // Non-512-aligned EOF: file length 1000 has sectors 0..512 and 512..1000.
    file(&emulator, "sectors", "tail.bin", 1000);
    put(&emulator, "sectors", "tail.bin", 0, &[7; 1000]);
    // Partial clear 600..=999 keeps tail sector 512-999 allocated and zeros 600..1000.
    clear(&format!("/{ACCOUNT}/sectors/tail.bin"), "bytes=600-999");
    assert_eq!(
        list(&format!("/{ACCOUNT}/sectors/tail.bin?comp=rangelist"), &[]),
        (vec!["0".into()], vec!["999".into()])
    );
    let tail_body = expect(
        emulator.send("GET", &format!("/{ACCOUNT}/sectors/tail.bin"), &[], b""),
        200,
    )
    .body;
    assert!(tail_body[..600].iter().all(|&b| b == 7));
    assert!(tail_body[600..].iter().all(|&b| b == 0));

    // Full tail sector clear 512..=999 (aligned start, ending at exact EOF) frees 512-999.
    clear(&format!("/{ACCOUNT}/sectors/tail.bin"), "bytes=512-999");
    assert_eq!(
        list(&format!("/{ACCOUNT}/sectors/tail.bin?comp=rangelist"), &[]),
        (vec!["0".into()], vec!["511".into()])
    );
    clear(&format!("/{ACCOUNT}/sectors/tail.bin"), "bytes=0-511");
    assert_eq!(
        list(&format!("/{ACCOUNT}/sectors/tail.bin?comp=rangelist"), &[]),
        (Vec::<String>::new(), Vec::<String>::new())
    );
}
