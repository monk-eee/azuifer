//! FileREST journeys behind recording-plan rows F-03 (service properties), F-25 (copy with a
//! tampered source SAS), F-26 (binary permissions), F-27 (binary permission headers) and F-41
//! (source CRC64 errors). All are signed with the account key.

use super::{
    Expect, Show,
    probe::{Call, Probe},
};
use anyhow::{Context as _, Result};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use reqwest::Method;

const PUT: Method = Method::PUT;
const GET: Method = Method::GET;
const HEAD: Method = Method::HEAD;

const SOURCE: &[u8] = b"AZUIFER-";
const FAR: &str = "2099-01-01T00:00:00Z";
const PAST: &str = "2020-01-01T00:00:00Z";
const COPY_ERRORS: &str = "2024-02-04";
const BINARY_FORMAT: &str = "2024-11-04";
const HEADER_FORMAT: &str = "2025-01-05";
const CRC_VERSION: &str = "2025-07-05";
/// Steps whose Azure answers Azuifer does not yet give (WD-094, WD-095): Azure stores a SACL and a
/// callback ACE, and rewrites a posted SDDL (hex rights, a trailing `S:NO_ACCESS_CONTROL`).
pub(super) const PERMISSION_GAPS: &[&str] = &[
    "Create Permission from a descriptor with a SACL",
    "Create Permission from a descriptor with a callback ACE",
    "Get Permission at the baseline",
];
const PROPERTIES_PATH: &str = "?restype=service&comp=properties";
const PERMISSION_PATH: &str = "?restype=share&comp=filepermission";
/// Leaves of a service properties document that carry settings, not names.
const SETTINGS: &[&str] = &["Version", "Enabled", "IncludeAPIs", "Days"];
const METRICS_ON: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?><StorageServiceProperties><MinuteMetrics><Version>1.0</Version><Enabled>true</Enabled><IncludeAPIs>true</IncludeAPIs><RetentionPolicy><Enabled>true</Enabled><Days>3</Days></RetentionPolicy></MinuteMetrics></StorageServiceProperties>";
const METRICS_OFF: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?><StorageServiceProperties><MinuteMetrics><Version>1.0</Version><Enabled>false</Enabled><RetentionPolicy><Enabled>false</Enabled></RetentionPolicy></MinuteMetrics></StorageServiceProperties>";
const EQUIVALENT_SDDL: &str = "O:SYG:BAD:(A;;FA;;;SY)(A;OICI;FRFX;;;WD)";

const PROPERTIES_READ: Show<'static> = Show {
    present: &[],
    exact: &["content-type"],
    body: Expect::LeavesWith(SETTINGS),
};
const ACCEPTED: Show<'static> = Show {
    present: &[],
    exact: &[],
    body: Expect::Empty,
};
const KEYED: Show<'static> = Show {
    present: &["x-ms-file-permission-key"],
    exact: &[],
    body: Expect::Empty,
};
const STORED: Show<'static> = Show {
    present: &[
        "etag",
        "last-modified",
        "x-ms-file-change-time",
        "x-ms-file-creation-time",
        "x-ms-file-last-write-time",
        "x-ms-file-permission-key",
        "x-ms-file-id",
        "x-ms-file-parent-id",
    ],
    exact: &["x-ms-file-attributes"],
    body: Expect::Empty,
};
const SOURCE_ERROR: Show<'static> = Show {
    present: &[],
    exact: &[
        "x-ms-copy-source-status-code",
        "x-ms-copy-source-error-code",
    ],
    body: Expect::Empty,
};
const UNWRITTEN: Show<'static> = Show {
    present: &["etag", "last-modified"],
    exact: &["content-length", "x-ms-type"],
    body: Expect::Bytes(&[0; 8]),
};

/// One access control entry of a hand-built security descriptor.
struct Ace {
    kind: u8,
    flags: u8,
    mask: u32,
    /// Bytes between the mask and the SID (an object ACE's flags).
    before: Vec<u8>,
    sid: Vec<u8>,
    /// Bytes after the SID (a callback ACE's condition).
    after: Vec<u8>,
}

impl Ace {
    fn allow(flags: u8, mask: u32, sid: Vec<u8>) -> Self {
        Self {
            kind: 0,
            flags,
            mask,
            before: Vec::new(),
            sid,
            after: Vec::new(),
        }
    }

    fn bytes(&self) -> Vec<u8> {
        let size = 8 + self.before.len() + self.sid.len() + self.after.len();
        let mut out = vec![self.kind, self.flags];
        out.extend((size as u16).to_le_bytes());
        out.extend(self.mask.to_le_bytes());
        out.extend(&self.before);
        out.extend(&self.sid);
        out.extend(&self.after);
        out
    }
}

fn sid(authority: u8, subs: &[u32]) -> Vec<u8> {
    let mut out = vec![1, subs.len() as u8, 0, 0, 0, 0, 0, authority];
    for sub in subs {
        out.extend(sub.to_le_bytes());
    }
    out
}

fn acl(aces: &[Ace]) -> Vec<u8> {
    let body: Vec<u8> = aces.iter().flat_map(Ace::bytes).collect();
    let mut out = vec![2, 0];
    out.extend(((body.len() + 8) as u16).to_le_bytes());
    out.extend((aces.len() as u16).to_le_bytes());
    out.extend([0, 0]);
    out.extend(body);
    out
}

/// A self-relative descriptor of the system as owner and the administrators as group.
fn descriptor(aces: &[Ace], with_sacl: bool) -> Vec<u8> {
    let sacl = with_sacl.then(|| acl(&[]));
    let dacl = acl(aces);
    let (owner, group) = (sid(5, &[18]), sid(5, &[32, 544]));
    let mut at = 20;
    let sacl_at = sacl.as_ref().map_or(0, |bytes| {
        at += bytes.len();
        20
    });
    let dacl_at = at;
    let owner_at = dacl_at + dacl.len();
    let group_at = owner_at + owner.len();
    let control: u16 = 0x8004 | if with_sacl { 0x0010 } else { 0 };
    let mut out = vec![1, 0];
    out.extend(control.to_le_bytes());
    for offset in [owner_at, group_at, sacl_at, dacl_at] {
        out.extend((offset as u32).to_le_bytes());
    }
    out.extend(sacl.unwrap_or_default());
    out.extend(dacl);
    out.extend(owner);
    out.extend(group);
    out
}

fn encode(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

/// The descriptor behind `EQUIVALENT_SDDL`.
fn known() -> Vec<u8> {
    descriptor(
        &[
            Ace::allow(0, 0x001f_01ff, sid(5, &[18])),
            Ace::allow(0x03, 0x0012_00a9, sid(1, &[0])),
        ],
        false,
    )
}

fn other() -> Vec<u8> {
    descriptor(&[Ace::allow(0, 0x0012_0089, sid(5, &[18]))], false)
}

/// A descriptor of exactly `len` bytes made of many small entries and one with a long SID.
fn sized(len: usize) -> Vec<u8> {
    let small = Ace::allow(0, 0x0012_0089, sid(5, &[18]));
    let base = descriptor(&[], false).len();
    let room = len - base;
    let small_len = small.bytes().len();
    let tail = 4 * (room % small_len / 4) + small_len;
    let count = (room - tail) / small_len;
    let mut aces: Vec<Ace> = (0..count)
        .map(|_| Ace::allow(0, 0x0012_0089, sid(5, &[18])))
        .collect();
    aces.push(Ace::allow(
        0,
        0x0012_0089,
        sid(5, &vec![1; 1 + (tail - small_len) / 4]),
    ));
    descriptor(&aces, false)
}

fn permission_json(format: &str, permission: &str) -> String {
    format!("{{\"format\":\"{format}\",\"permission\":\"{permission}\"}}")
}

fn crc64(bytes: &[u8]) -> String {
    use crc::{CRC_64_NVME, Crc};
    encode(&Crc::<u64>::new(&CRC_64_NVME).checksum(bytes).to_le_bytes())
}

impl Probe<'_> {
    /// Row F-03: the File service's own properties.
    pub(super) fn service_properties(&mut self) -> Result<()> {
        let service = |call: Call| call.account().intent(None).shared_key();
        self.step(
            "Get File Service Properties",
            service(Call::new(GET, PROPERTIES_PATH)),
            PROPERTIES_READ,
        )?;
        self.step(
            "Set File Service Properties with minute metrics",
            service(
                Call::new(PUT, PROPERTIES_PATH)
                    .header("content-type", "application/xml")
                    .body(METRICS_ON.as_bytes()),
            ),
            ACCEPTED,
        )?;
        self.step(
            "Get File Service Properties shows the metrics",
            service(Call::new(GET, PROPERTIES_PATH)),
            PROPERTIES_READ,
        )?;
        self.step(
            "Set File Service Properties restores the metrics",
            service(
                Call::new(PUT, PROPERTIES_PATH)
                    .header("content-type", "application/xml")
                    .body(METRICS_OFF.as_bytes()),
            ),
            ACCEPTED,
        )?;
        Ok(())
    }

    /// Row F-25: a source SAS that does not verify, for Copy File and Put Range From URL.
    pub(super) fn copy_with_tampered_source_sas(&mut self) -> Result<()> {
        self.sk_file("/src", true)?;
        self.sk_file("/dst", false)?;
        let read = self.file_sas("src", "r", FAR)?;
        let at = read.find("sig=").context("no signature")? + 4;
        let flipped = if read[at..].starts_with('A') {
            "B"
        } else {
            "A"
        };
        let tampered = format!("{}{flipped}{}", &read[..at], &read[at + 1..]);
        let url = self.source_url("/src", &tampered);
        self.step(
            "Copy File with a tampered source SAS",
            Self::sk(Call::new(PUT, "/refused").header("x-ms-copy-source", &url))
                .version(COPY_ERRORS),
            SOURCE_ERROR,
        )?;
        self.step(
            "Get File Properties of the refused copy",
            Self::sk(Call::new(HEAD, "/refused")).version(COPY_ERRORS),
            Show::default(),
        )?;
        let expired = self.source_url("/src", &self.file_sas("src", "r", PAST)?);
        self.step(
            "Put Range From URL with an expired source SAS",
            Self::sk(Call::new(PUT, "/dst?comp=range"))
                .version(COPY_ERRORS)
                .header("x-ms-write", "update")
                .header("x-ms-range", "bytes=0-7")
                .header("x-ms-copy-source", &expired)
                .header("x-ms-source-range", "bytes=0-7"),
            SOURCE_ERROR,
        )?;
        self.step(
            "Get File shows the destination unchanged",
            Self::sk(Call::new(GET, "/dst")).version(COPY_ERRORS),
            UNWRITTEN,
        )?;
        Ok(())
    }

    /// Row F-41: the source CRC64 checks of Put Range From URL.
    pub(super) fn range_crc64_errors(&mut self) -> Result<()> {
        self.sk_file("/src", true)?;
        self.sk_file("/dst", false)?;
        let url = self.source_url("/src", &self.file_sas("src", "r", FAR)?);
        let (right, wrong) = (crc64(SOURCE), crc64(&[0; 8]));
        let range = |header: &'static str, value: &str| {
            Self::sk(Call::new(PUT, "/dst?comp=range"))
                .version(CRC_VERSION)
                .header("x-ms-write", "update")
                .header("x-ms-range", "bytes=0-7")
                .header("x-ms-copy-source", &url)
                .header("x-ms-source-range", "bytes=0-7")
                .header(header, value)
        };
        self.step(
            "Put Range From URL with a wrong source CRC64",
            range("x-ms-source-content-crc64", &wrong),
            Show::default(),
        )?;
        self.step(
            "Put Range From URL with a source-if-match CRC64 that differs",
            range("x-ms-source-if-match-crc64", &wrong),
            Show::default(),
        )?;
        self.step(
            "Put Range From URL with a source-if-none-match CRC64 that matches",
            range("x-ms-source-if-none-match-crc64", &right),
            Show::default(),
        )?;
        Ok(())
    }

    fn permission_call(&self, version: &'static str, body: &str) -> Call {
        Self::sk(
            Call::new(PUT, PERMISSION_PATH)
                .version(version)
                .header("content-type", "application/json")
                .body(body.as_bytes()),
        )
    }

    fn get_permission(&self, version: &'static str, key: &str, format: Option<&str>) -> Call {
        let call = Self::sk(
            Call::new(GET, PERMISSION_PATH)
                .version(version)
                .header("x-ms-file-permission-key", key),
        );
        match format {
            Some(format) => call.header("x-ms-file-permission-format", format),
            None => call,
        }
    }

    /// Row F-26: Create Permission and Get Permission in both formats.
    pub(super) fn binary_permissions(&mut self) -> Result<()> {
        let binary = encode(&known());
        let created = self.step(
            "Create Permission from a binary descriptor",
            self.permission_call(BINARY_FORMAT, &permission_json("binary", &binary)),
            KEYED,
        )?;
        let key = created
            .field("x-ms-file-permission-key")
            .context("the permission key")?
            .to_owned();
        let fields = Show {
            body: Expect::Fields,
            ..Show::default()
        };
        self.step(
            "Get Permission as binary",
            self.get_permission(BINARY_FORMAT, &key, Some("binary")),
            fields,
        )?;
        self.step(
            "Get Permission as SDDL",
            self.get_permission(BINARY_FORMAT, &key, Some("sddl")),
            fields,
        )?;
        let same = self.fetch(
            self.permission_call(BINARY_FORMAT, &permission_json("sddl", EQUIVALENT_SDDL)),
        )?;
        let verdict = if same.field("x-ms-file-permission-key") == Some(key.as_str()) {
            "the same key"
        } else {
            "a different key"
        };
        self.step(
            &format!("Create Permission from the equivalent SDDL returns {verdict}"),
            self.permission_call(BINARY_FORMAT, &permission_json("sddl", EQUIVALENT_SDDL)),
            KEYED,
        )?;
        let rejected = |name: &str, body: String| {
            (name.to_owned(), self.permission_call(BINARY_FORMAT, &body))
        };
        let sacl = encode(&descriptor(
            &[Ace::allow(0, 0x001f_01ff, sid(5, &[18]))],
            true,
        ));
        let object = Ace {
            kind: 5,
            before: vec![0; 4],
            ..Ace::allow(0, 0x001f_01ff, sid(5, &[18]))
        };
        let callback = Ace {
            kind: 9,
            after: vec![0; 4],
            ..Ace::allow(0, 0x001f_01ff, sid(5, &[18]))
        };
        for (name, body) in [
            rejected(
                "Create Permission from a malformed binary descriptor",
                permission_json("binary", &encode(&known()[..30])),
            ),
            rejected(
                "Create Permission from a descriptor with a SACL",
                permission_json("binary", &sacl),
            ),
            rejected(
                "Create Permission from a descriptor with an object ACE",
                permission_json("binary", &encode(&descriptor(&[object], false))),
            ),
            rejected(
                "Create Permission from a descriptor with a callback ACE",
                permission_json("binary", &encode(&descriptor(&[callback], false))),
            ),
            rejected(
                "Create Permission with an unknown body format",
                permission_json("xml", &binary),
            ),
        ] {
            self.step(&name, body, Show::default())?;
        }
        self.step(
            "Get Permission with an unknown header format",
            self.get_permission(BINARY_FORMAT, &key, Some("bogus")),
            Show::default(),
        )?;
        let older = self.step(
            "Create Permission from SDDL labelled binary at the baseline",
            self.permission_call(
                super::probe::BASELINE,
                &permission_json("binary", EQUIVALENT_SDDL),
            ),
            KEYED,
        )?;
        let older_key = older
            .field("x-ms-file-permission-key")
            .context("the permission key")?
            .to_owned();
        self.step(
            "Get Permission at the baseline",
            self.get_permission(super::probe::BASELINE, &older_key, None),
            fields,
        )?;
        Ok(())
    }

    fn keyed_file(&self, path: &str, permission: &str, format: Option<&str>) -> Call {
        let call = Self::sk(
            Call::new(PUT, path)
                .version(HEADER_FORMAT)
                .header("x-ms-type", "file")
                .header("x-ms-content-length", "8")
                .header("x-ms-file-permission", permission),
        );
        match format {
            Some(format) => call.header("x-ms-file-permission-format", format),
            None => call,
        }
    }

    fn keyed_properties(&self, path: &str, permission: &str) -> Call {
        Self::sk(
            Call::new(PUT, path)
                .version(HEADER_FORMAT)
                .header("x-ms-file-permission", permission)
                .header("x-ms-file-permission-format", "binary")
                .header("x-ms-file-attributes", "preserve")
                .header("x-ms-file-creation-time", "preserve")
                .header("x-ms-file-last-write-time", "preserve"),
        )
    }

    /// Row F-27: the binary permission header of Create and Set File and Directory.
    pub(super) fn binary_permission_headers(&mut self) -> Result<()> {
        let (first, second) = (encode(&known()), encode(&other()));
        self.step(
            "Create File with a binary permission",
            self.keyed_file("/pf", &first, Some("binary")),
            STORED,
        )?;
        let head = |path: &str| Self::sk(Call::new(HEAD, path)).version(HEADER_FORMAT);
        self.step("Get File Properties shows the key", head("/pf"), STORED)?;
        self.step(
            "Set File Properties with a different binary permission",
            self.keyed_properties("/pf?comp=properties", &second),
            STORED,
        )?;
        self.step("Get File Properties shows the new key", head("/pf"), STORED)?;
        let directory = |call: Call| call.header("x-ms-file-permission-format", "binary");
        self.step(
            "Create Directory with a binary permission",
            directory(
                Self::sk(Call::new(PUT, "/pd?restype=directory"))
                    .version(HEADER_FORMAT)
                    .header("x-ms-file-permission", &first),
            ),
            STORED,
        )?;
        self.step(
            "Get Directory Properties shows the key",
            head("/pd?restype=directory"),
            STORED,
        )?;
        self.step(
            "Set Directory Properties with a different binary permission",
            self.keyed_properties("/pd?restype=directory&comp=properties", &second),
            STORED,
        )?;
        self.step(
            "Get Directory Properties shows the new key",
            head("/pd?restype=directory"),
            STORED,
        )?;
        self.step(
            "Create File with a permission at the 8 KiB boundary",
            self.keyed_file("/at", &encode(&sized(6144)), Some("binary")),
            STORED,
        )?;
        self.step(
            "Create File with a permission above the 8 KiB boundary",
            self.keyed_file("/above", &encode(&sized(6148)), Some("binary")),
            Show::default(),
        )?;
        let sddl = Self::sk(
            Call::new(PUT, "/sd")
                .version(BINARY_FORMAT)
                .header("x-ms-type", "file")
                .header("x-ms-content-length", "8")
                .header("x-ms-file-permission", EQUIVALENT_SDDL)
                .header("x-ms-file-permission-format", "binary"),
        );
        self.step(
            "Create File with SDDL and the binary format header at the older version",
            sddl,
            STORED,
        )?;
        self.step(
            "Get File Properties shows the SDDL key",
            Self::sk(Call::new(HEAD, "/sd")).version(BINARY_FORMAT),
            STORED,
        )?;
        Ok(())
    }
}
