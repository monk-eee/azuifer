//! NFS FileREST shares always preserve trailing dots in path segments without requiring
//! `x-ms-allow-trailing-dot` or `x-ms-source-allow-trailing-dot`, while SMB shares trim
//! trailing dots unless explicitly allowed (Microsoft Learn, ADR-0057).

use super::*;

const TRAILING: &str = "x-ms-allow-trailing-dot";
const SOURCE_TRAILING: &str = "x-ms-source-allow-trailing-dot";
const PLAIN: &[u8] = b"plain!";
const DOTTED: &[u8] = b"dotted";

fn nfs_share(emulator: &Emulator, name: &str) {
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/{name}?restype=share"),
            &[("x-ms-enabled-protocols", "NFS")],
            b"",
        )
        .expect(201);
}

fn put_file(emulator: &Emulator, share: &str, path: &str, data: &[u8], extra: &[(&str, &str)]) {
    let length = data.len().to_string();
    let mut create_headers = vec![("x-ms-type", "file"), ("x-ms-content-length", &length)];
    create_headers.extend_from_slice(extra);
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/{share}/{path}"),
            &create_headers,
            b"",
        )
        .expect(201);
    if !data.is_empty() {
        let range = format!("bytes=0-{}", data.len() - 1);
        let mut range_headers = vec![("x-ms-range", range.as_str()), ("x-ms-write", "update")];
        range_headers.extend_from_slice(extra);
        emulator
            .send(
                "PUT",
                &format!("/{ACCOUNT}/{share}/{path}?comp=range"),
                &range_headers,
                data,
            )
            .expect(201);
    }
}

#[test]
fn nfs_shares_preserve_trailing_dots_without_headers_while_smb_trims_them() {
    let emulator = Emulator::start(None, &[]);
    nfs_share(&emulator, "nfsdots");
    share(&emulator, "smbdots");

    // Create dotted directory and nested dotted directory on NFS with NO trailing-dot header.
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/nfsdots/dir.?restype=directory"),
            &[],
            b"",
        )
        .expect(201);
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/nfsdots/dir./sub..?restype=directory"),
            &[(TRAILING, "false")],
            b"",
        )
        .expect(201);
    // Directory properties and metadata preserve trailing dots without headers and with false.
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/nfsdots/dir.?restype=directory&comp=metadata"),
            &[("x-ms-meta-kind", "dotted")],
            b"",
        )
        .expect(200);
    let dmeta = emulator
        .send(
            "HEAD",
            &format!("/{ACCOUNT}/nfsdots/dir.?restype=directory&comp=metadata"),
            &[(TRAILING, "false")],
            b"",
        )
        .expect(200);
    assert_eq!(dmeta.header("x-ms-meta-kind"), "dotted");
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/nfsdots/dir.?restype=directory&comp=properties"),
            &[("x-ms-mode", "0750")],
            b"",
        )
        .expect(200);
    let dprops = emulator
        .send(
            "HEAD",
            &format!("/{ACCOUNT}/nfsdots/dir.?restype=directory"),
            &[],
            b"",
        )
        .expect(200);
    assert_eq!(dprops.header("x-ms-mode"), "0750");

    // Plain `dir` does not exist because `dir.` was NOT trimmed.
    emulator
        .send(
            "HEAD",
            &format!("/{ACCOUNT}/nfsdots/dir?restype=directory"),
            &[],
            b"",
        )
        .expect_error(404, "ResourceNotFound");

    // Create `file`, `file.`, and `...` under `dir.` with NO trailing-dot header (and `false`).
    put_file(&emulator, "nfsdots", "dir./file", PLAIN, &[]);
    put_file(&emulator, "nfsdots", "dir./file.", DOTTED, &[]);
    put_file(
        &emulator,
        "nfsdots",
        "dir./...",
        b"triple",
        &[(TRAILING, "false")],
    );

    // Read, properties, metadata, and range list all address the exact dotted file without header.
    assert_eq!(
        emulator
            .send("GET", &format!("/{ACCOUNT}/nfsdots/dir./file"), &[], b"")
            .expect(200)
            .body,
        PLAIN
    );
    assert_eq!(
        emulator
            .send("GET", &format!("/{ACCOUNT}/nfsdots/dir./file."), &[], b"")
            .expect(200)
            .body,
        DOTTED
    );
    assert_eq!(
        emulator
            .send(
                "GET",
                &format!("/{ACCOUNT}/nfsdots/dir./file."),
                &[(TRAILING, "false")],
                b"",
            )
            .expect(200)
            .body,
        DOTTED
    );
    assert_eq!(
        emulator
            .send("GET", &format!("/{ACCOUNT}/nfsdots/dir./..."), &[], b"")
            .expect(200)
            .body,
        b"triple"
    );
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/nfsdots/dir./file.?comp=metadata"),
            &[("x-ms-meta-note", "kept")],
            b"",
        )
        .expect(200);
    assert_eq!(
        emulator
            .send(
                "GET",
                &format!("/{ACCOUNT}/nfsdots/dir./file.?comp=metadata"),
                &[],
                b"",
            )
            .expect(200)
            .header("x-ms-meta-note"),
        "kept"
    );
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/nfsdots/dir./file.?comp=properties"),
            &[("x-ms-mode", "0600")],
            b"",
        )
        .expect(200);
    assert_eq!(
        emulator
            .send("HEAD", &format!("/{ACCOUNT}/nfsdots/dir./file."), &[], b"")
            .expect(200)
            .header("x-ms-mode"),
        "0600"
    );
    let ranges = emulator
        .send(
            "GET",
            &format!("/{ACCOUNT}/nfsdots/dir./file.?comp=rangelist"),
            &[],
            b"",
        )
        .expect(200)
        .text();
    assert!(ranges.contains("<Start>0</Start>"), "{ranges}");

    // Listing root and `dir.` returns the literal trailing-dot names.
    let root_listing = emulator
        .send(
            "GET",
            &format!("/{ACCOUNT}/nfsdots?restype=directory&comp=list"),
            &[],
            b"",
        )
        .expect(200)
        .text();
    assert!(root_listing.contains("<Name>dir.</Name>"), "{root_listing}");
    let dir_listing = emulator
        .send(
            "GET",
            &format!("/{ACCOUNT}/nfsdots/dir.?restype=directory&comp=list"),
            &[],
            b"",
        )
        .expect(200)
        .text();
    for expected in [
        "<Name>sub..</Name>",
        "<Name>file</Name>",
        "<Name>file.</Name>",
        "<Name>...</Name>",
    ] {
        assert!(
            dir_listing.contains(expected),
            "{expected} missing from {dir_listing}"
        );
    }

    // Invalid boolean value in x-ms-allow-trailing-dot is still rejected as InvalidHeaderValue.
    emulator
        .send(
            "HEAD",
            &format!("/{ACCOUNT}/nfsdots/dir./file."),
            &[(TRAILING, "bogus")],
            b"",
        )
        .expect_error(400, "InvalidHeaderValue");

    // Deleting `dir./file.` removes only the dotted file and leaves `dir./file` intact.
    emulator
        .send(
            "DELETE",
            &format!("/{ACCOUNT}/nfsdots/dir./file."),
            &[(TRAILING, "false")],
            b"",
        )
        .expect(202);
    emulator
        .send("HEAD", &format!("/{ACCOUNT}/nfsdots/dir./file."), &[], b"")
        .expect_error(404, "ResourceNotFound");
    assert_eq!(
        emulator
            .send("GET", &format!("/{ACCOUNT}/nfsdots/dir./file"), &[], b"")
            .expect(200)
            .body,
        PLAIN
    );
    emulator
        .send(
            "DELETE",
            &format!("/{ACCOUNT}/nfsdots/dir./sub..?restype=directory"),
            &[],
            b"",
        )
        .expect(202);

    // Control check: an SMB share in the same emulator STILL trims trailing dots without header.
    put_file(&emulator, "smbdots", "item.", PLAIN, &[]);
    assert_eq!(
        emulator
            .send("GET", &format!("/{ACCOUNT}/smbdots/item"), &[], b"")
            .expect(200)
            .body,
        PLAIN
    );
    emulator
        .send(
            "GET",
            &format!("/{ACCOUNT}/smbdots/item."),
            &[(TRAILING, "true")],
            b"",
        )
        .expect_error(404, "ResourceNotFound");
}

#[test]
fn copy_and_put_range_from_url_apply_trailing_dot_rules_per_source_and_destination_share_protocol()
{
    let emulator = Emulator::start(None, &[]);
    nfs_share(&emulator, "nfs1");
    nfs_share(&emulator, "nfs2");
    share(&emulator, "smb1");

    // Seed plain and dotted pairs in both NFS and SMB shares.
    put_file(&emulator, "nfs1", "src", PLAIN, &[]);
    put_file(&emulator, "nfs1", "src.", DOTTED, &[]);
    put_file(&emulator, "smb1", "src", PLAIN, &[(TRAILING, "true")]);
    put_file(&emulator, "smb1", "src.", DOTTED, &[(TRAILING, "true")]);

    let nfs_source = format!("{}/{ACCOUNT}/nfs1/src.", emulator.base());
    let smb_source = format!("{}/{ACCOUNT}/smb1/src.", emulator.base());

    // 1. NFS -> NFS Copy File: keeps both source and dest trailing dots with no headers and with false.
    for (idx, flags) in [
        vec![],
        vec![(TRAILING, "false"), (SOURCE_TRAILING, "false")],
    ]
    .into_iter()
    .enumerate()
    {
        let mut headers = vec![("x-ms-copy-source", nfs_source.as_str())];
        headers.extend(flags);
        emulator
            .send(
                "PUT",
                &format!("/{ACCOUNT}/nfs2/copied{idx}."),
                &headers,
                b"",
            )
            .expect(202);
        assert_eq!(
            emulator
                .send("GET", &format!("/{ACCOUNT}/nfs2/copied{idx}."), &[], b"")
                .expect(200)
                .body,
            DOTTED
        );
        emulator
            .send("GET", &format!("/{ACCOUNT}/nfs2/copied{idx}"), &[], b"")
            .expect_error(404, "ResourceNotFound");
    }

    // 2. NFS -> SMB Copy File: NFS source keeps its dot even without/false source header,
    //    while SMB destination still obeys x-ms-allow-trailing-dot.
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/smb1/from-nfs-trimmed."),
            &[
                ("x-ms-copy-source", &nfs_source),
                (SOURCE_TRAILING, "false"),
            ],
            b"",
        )
        .expect(202);
    assert_eq!(
        emulator
            .send(
                "GET",
                &format!("/{ACCOUNT}/smb1/from-nfs-trimmed"),
                &[],
                b"",
            )
            .expect(200)
            .body,
        DOTTED
    );
    emulator
        .send(
            "GET",
            &format!("/{ACCOUNT}/smb1/from-nfs-trimmed."),
            &[(TRAILING, "true")],
            b"",
        )
        .expect_error(404, "ResourceNotFound");

    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/smb1/from-nfs-kept."),
            &[("x-ms-copy-source", &nfs_source), (TRAILING, "true")],
            b"",
        )
        .expect(202);
    assert_eq!(
        emulator
            .send(
                "GET",
                &format!("/{ACCOUNT}/smb1/from-nfs-kept."),
                &[(TRAILING, "true")],
                b"",
            )
            .expect(200)
            .body,
        DOTTED
    );

    // 3. SMB -> NFS Copy File: NFS destination keeps its dot even without/false dest header,
    //    while SMB source still obeys x-ms-source-allow-trailing-dot.
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/nfs2/from-smb-plain."),
            &[("x-ms-copy-source", &smb_source), (TRAILING, "false")],
            b"",
        )
        .expect(202);
    assert_eq!(
        emulator
            .send("GET", &format!("/{ACCOUNT}/nfs2/from-smb-plain."), &[], b"",)
            .expect(200)
            .body,
        PLAIN
    );
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/nfs2/from-smb-dotted."),
            &[("x-ms-copy-source", &smb_source), (SOURCE_TRAILING, "true")],
            b"",
        )
        .expect(202);
    assert_eq!(
        emulator
            .send(
                "GET",
                &format!("/{ACCOUNT}/nfs2/from-smb-dotted."),
                &[],
                b"",
            )
            .expect(200)
            .body,
        DOTTED
    );

    // 4. Put Range From URL: NFS source -> SMB dest (no source header reads DOTTED; SMB dest trims)
    //    and SMB source -> NFS dest (no dest header writes dotted NFS file; SMB source trims).
    put_file(&emulator, "smb1", "range-dst", b"000000", &[]);
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/smb1/range-dst.?comp=range"),
            &[
                ("x-ms-copy-source", &nfs_source),
                ("x-ms-source-range", "bytes=0-5"),
                ("x-ms-range", "bytes=0-5"),
                ("x-ms-write", "update"),
                (SOURCE_TRAILING, "false"),
            ],
            b"",
        )
        .expect(201);
    assert_eq!(
        emulator
            .send("GET", &format!("/{ACCOUNT}/smb1/range-dst"), &[], b"")
            .expect(200)
            .body,
        DOTTED
    );

    put_file(&emulator, "nfs2", "range-dst", b"111111", &[]);
    put_file(&emulator, "nfs2", "range-dst.", b"222222", &[]);
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/nfs2/range-dst.?comp=range"),
            &[
                ("x-ms-copy-source", &smb_source),
                ("x-ms-source-range", "bytes=0-5"),
                ("x-ms-range", "bytes=0-5"),
                ("x-ms-write", "update"),
                (TRAILING, "false"),
            ],
            b"",
        )
        .expect(201);
    assert_eq!(
        emulator
            .send("GET", &format!("/{ACCOUNT}/nfs2/range-dst."), &[], b"")
            .expect(200)
            .body,
        PLAIN
    );
    assert_eq!(
        emulator
            .send("GET", &format!("/{ACCOUNT}/nfs2/range-dst"), &[], b"")
            .expect(200)
            .body,
        b"111111"
    );
}

#[test]
fn nfs_share_snapshots_preserve_trailing_dots_without_headers() {
    let emulator = Emulator::start(None, &[]);
    nfs_share(&emulator, "nfssnap");
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/nfssnap/dir.?restype=directory"),
            &[],
            b"",
        )
        .expect(201);
    put_file(&emulator, "nfssnap", "dir./snap.", DOTTED, &[]);
    let snapshot = emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/nfssnap?restype=share&comp=snapshot"),
            &[],
            b"",
        )
        .expect(201)
        .header("x-ms-snapshot")
        .to_owned();
    let encoded_snapshot = utf8_percent_encode(&snapshot, NON_ALPHANUMERIC).to_string();

    // Remove the live file, then read, list, and copy from the NFS share snapshot with no dot headers.
    emulator
        .send(
            "DELETE",
            &format!("/{ACCOUNT}/nfssnap/dir./snap."),
            &[],
            b"",
        )
        .expect(202);
    let snap_listing = emulator.send(
            "GET",
            &format!(
                "/{ACCOUNT}/nfssnap/dir.?restype=directory&comp=list&sharesnapshot={encoded_snapshot}"
            ),
            &[],
            b"",
        ).expect(200)
    .text();
    assert!(
        snap_listing.contains("<Name>snap.</Name>"),
        "{snap_listing}"
    );
    assert_eq!(
        emulator
            .send(
                "GET",
                &format!("/{ACCOUNT}/nfssnap/dir./snap.?sharesnapshot={encoded_snapshot}"),
                &[],
                b"",
            )
            .expect(200)
            .body,
        DOTTED
    );
    emulator
        .send(
            "GET",
            &format!("/{ACCOUNT}/nfssnap/dir./snap?sharesnapshot={encoded_snapshot}"),
            &[],
            b"",
        )
        .expect_error(404, "ResourceNotFound");
    let snap_source = format!(
        "{}/{ACCOUNT}/nfssnap/dir./snap.?sharesnapshot={encoded_snapshot}",
        emulator.base()
    );
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/nfssnap/dir./restored."),
            &[("x-ms-copy-source", &snap_source)],
            b"",
        )
        .expect(202);
    assert_eq!(
        emulator
            .send(
                "GET",
                &format!("/{ACCOUNT}/nfssnap/dir./restored."),
                &[],
                b"",
            )
            .expect(200)
            .body,
        DOTTED
    );
    emulator
        .send(
            "GET",
            &format!("/{ACCOUNT}/nfssnap/dir./restored"),
            &[],
            b"",
        )
        .expect_error(404, "ResourceNotFound");
}
