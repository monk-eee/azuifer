//! FileREST journeys behind recording-plan rows F-01 (share lifecycle), F-03 (service
//! properties), F-24 (copy and Put Range From URL with source SAS) and F-28 (source CRC64).

use super::{
    Expect, Show,
    probe::{Call, Probe},
};
use anyhow::{Context as _, Result};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use crc::{CRC_64_NVME, Crc};
use hmac::{Hmac, KeyInit as _, Mac as _};
use reqwest::Method;
use sha2::Sha256;

const PUT: Method = Method::PUT;
const GET: Method = Method::GET;
const HEAD: Method = Method::HEAD;
const DELETE: Method = Method::DELETE;
const MANAGEMENT: &str = "2024-11-04";
const SOURCE: &[u8] = b"AZUIFER-";
const FAR: &str = "2099-01-01T00:00:00Z";
const PAST: &str = "2020-01-01T00:00:00Z";

/// A share listing differs in properties Azuifer has no model of; only its status and paging matter.
const SHARES: Show<'static> = Show {
    present: &[],
    exact: &["content-type"],
    body: Expect::Opaque,
};
const READ: Show<'static> = Show {
    present: &["etag", "last-modified"],
    exact: &["content-length"],
    body: Expect::Bytes(SOURCE),
};
const RANGE_WRITTEN: Show<'static> = Show {
    present: &["etag", "last-modified", "x-ms-content-crc64"],
    exact: &["content-length", "x-ms-request-server-encrypted"],
    body: Expect::Empty,
};

fn escape(text: &str) -> String {
    text.replace('+', "%2B")
        .replace('/', "%2F")
        .replace('=', "%3D")
        .replace(':', "%3A")
}

fn crc64() -> String {
    STANDARD.encode(Crc::<u64>::new(&CRC_64_NVME).checksum(SOURCE).to_le_bytes())
}

/// A share-management call at the first version that lets a Bearer token manage shares.
fn managed(method: Method, path: &str) -> Call {
    Call::new(method, path).version(MANAGEMENT).account()
}

impl Probe<'_> {
    /// A service SAS for a file of the test share, signed with the account key.
    pub(super) fn file_sas(&self, path: &str, permission: &str, expiry: &str) -> Result<String> {
        let key = self.account_key().context("no account key to sign a SAS")?;
        let account = super::probe::signing_account(self.endpoint());
        let version = super::probe::BASELINE;
        let canonical = format!("/file/{account}/{}/{path}", self.share());
        let to_sign = format!("{permission}\n\n{expiry}\n{canonical}\n\n\n\n{version}\n\n\n\n\n");
        let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| anyhow::anyhow!("key"))?;
        mac.update(to_sign.as_bytes());
        let sig = escape(&STANDARD.encode(mac.finalize().into_bytes()));
        Ok(format!(
            "sv={version}&sr=f&sp={permission}&se={}&sig={sig}",
            escape(expiry)
        ))
    }

    pub(super) fn sk(call: Call) -> Call {
        call.intent(None).shared_key()
    }

    pub(super) fn sk_file(&self, path: &str, written: bool) -> Result<()> {
        self.setup(
            Self::sk(
                Call::new(PUT, path)
                    .header("x-ms-type", "file")
                    .header("x-ms-content-length", "8"),
            ),
            201,
            "create the test file",
        )?;
        if written {
            self.setup(
                Self::sk(
                    Call::new(PUT, &format!("{path}?comp=range"))
                        .header("x-ms-write", "update")
                        .header("x-ms-range", "bytes=0-7")
                        .body(SOURCE),
                ),
                201,
                "write the test file",
            )?;
        }
        Ok(())
    }

    pub(super) fn source_url(&self, path: &str, sas: &str) -> String {
        format!("{}{}{path}?{sas}", self.endpoint(), self.share())
    }

    /// Row F-01: a share's whole life through the data plane, at the first Bearer-capable version.
    pub(super) fn share_lifecycle(&mut self) -> Result<()> {
        let name = format!("{}-m", self.share());
        let other = format!("{}-n", self.share());
        let path = |query: &str| format!("{name}?restype=share{query}");
        self.step(
            "Create Share",
            managed(PUT, &path("")),
            Show {
                present: &["etag", "last-modified"],
                ..Show::default()
            },
        )?;
        self.setup(
            managed(PUT, &format!("{other}?restype=share")),
            201,
            "create a second share",
        )?;
        self.step(
            "Create Share again",
            managed(PUT, &path("")),
            Show::default(),
        )?;
        self.step(
            "Set Share Metadata",
            managed(PUT, &path("&comp=metadata")).header("x-ms-meta-purpose", "contract"),
            Show {
                present: &["etag", "last-modified"],
                ..Show::default()
            },
        )?;
        self.step(
            "Get Share Metadata",
            managed(GET, &path("&comp=metadata")),
            Show {
                present: &["etag", "last-modified"],
                exact: &["x-ms-meta-purpose"],
                body: Expect::Empty,
            },
        )?;
        self.step(
            "Set Share Properties",
            managed(PUT, &path("&comp=properties")).header("x-ms-share-quota", "10"),
            Show {
                present: &["etag", "last-modified"],
                ..Show::default()
            },
        )?;
        self.step(
            "Get Share Properties",
            managed(GET, &path("")),
            Show {
                present: &["etag", "last-modified"],
                exact: &["x-ms-share-quota", "x-ms-meta-purpose"],
                body: Expect::Empty,
            },
        )?;
        let prefix = self.share().to_owned();
        let first = self.step(
            "List Shares with a prefix and a page of one",
            managed(GET, &format!("?comp=list&prefix={prefix}&maxresults=1")),
            SHARES,
        )?;
        let marker = element(&first.bytes, "NextMarker").context("no continuation marker")?;
        self.step(
            "List Shares resumes at the marker",
            managed(
                GET,
                &format!("?comp=list&prefix={prefix}&maxresults=1&marker={marker}"),
            ),
            SHARES,
        )?;
        self.step("Delete Share", managed(DELETE, &path("")), Show::default())?;
        self.step(
            "Get Share Properties of the deleted share",
            managed(GET, &path("")),
            Show::default(),
        )?;
        self.setup(
            managed(DELETE, &format!("{other}?restype=share")),
            202,
            "delete the second share",
        )
    }

    /// Row F-24: Copy File and Put Range From URL with a source SAS.
    pub(super) fn copy_with_source_sas(&mut self) -> Result<()> {
        self.sk_file("/src", true)?;
        self.sk_file("/rng", false)?;
        let read = self.file_sas("src", "r", FAR)?;
        let url = self.source_url("/src", &read);
        self.step(
            "Copy File with a read-only source SAS",
            Self::sk(Call::new(PUT, "/dst").header("x-ms-copy-source", &url)),
            Show {
                present: &["etag", "last-modified", "x-ms-copy-id"],
                exact: &["x-ms-copy-status", "content-length"],
                body: Expect::Empty,
            },
        )?;
        self.step(
            "Get File of the copy",
            Self::sk(Call::new(GET, "/dst")),
            READ,
        )?;
        let range = |call: Call, url: &str| {
            Self::sk(call)
                .header("x-ms-write", "update")
                .header("x-ms-range", "bytes=0-7")
                .header("x-ms-copy-source", url)
                .header("x-ms-source-range", "bytes=0-7")
        };
        self.step(
            "Put Range From URL with a read-only source SAS",
            range(Call::new(PUT, "/rng?comp=range"), &url),
            RANGE_WRITTEN,
        )?;
        self.step(
            "Get File after Put Range From URL",
            Self::sk(Call::new(GET, "/rng")),
            READ,
        )?;
        let write_only = self.source_url("/src", &self.file_sas("src", "w", FAR)?);
        self.step(
            "Copy File with a write-only source SAS",
            Self::sk(Call::new(PUT, "/refused").header("x-ms-copy-source", &write_only)),
            Show::default(),
        )?;
        self.step(
            "Get File Properties of the refused copy",
            Self::sk(Call::new(HEAD, "/refused")),
            Show::default(),
        )?;
        let expired = self.source_url("/src", &self.file_sas("src", "r", PAST)?);
        self.step(
            "Put Range From URL with an expired source SAS",
            range(Call::new(PUT, "/rng?comp=range"), &expired),
            Show::default(),
        )?;
        self.step(
            "Get File shows the range unchanged",
            Self::sk(Call::new(GET, "/rng")),
            READ,
        )?;
        Ok(())
    }

    /// Row F-28: the source CRC64 and MD5 headers of Put Range From URL.
    pub(super) fn range_source_checksums(&mut self) -> Result<()> {
        self.sk_file("/src", true)?;
        self.sk_file("/dst", false)?;
        let url = self.source_url("/src", &self.file_sas("src", "r", FAR)?);
        let crc = crc64();
        let range = |header: &'static str, value: &str| {
            Self::sk(Call::new(PUT, "/dst?comp=range"))
                .version("2025-07-05")
                .header("x-ms-write", "update")
                .header("x-ms-range", "bytes=0-7")
                .header("x-ms-copy-source", &url)
                .header("x-ms-source-range", "bytes=0-7")
                .header(header, value)
        };
        self.step(
            "Put Range From URL with a matching source CRC64",
            range("x-ms-source-content-crc64", &crc),
            RANGE_WRITTEN,
        )?;
        self.step(
            "Get File shows the range written",
            Self::sk(Call::new(GET, "/dst")).version("2025-07-05"),
            READ,
        )?;
        self.step(
            "Put Range From URL with a matching source-if-match CRC64",
            range("x-ms-source-if-match-crc64", &crc),
            RANGE_WRITTEN,
        )?;
        self.step(
            "Put Range From URL with a source MD5",
            range("x-ms-source-content-md5", "AAAAAAAAAAAAAAAAAAAAAA=="),
            Show::default(),
        )?;
        Ok(())
    }
}

fn element(bytes: &[u8], name: &str) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let open = format!("<{name}>");
    let start = text.find(&open)? + open.len();
    let end = text[start..].find(&format!("</{name}>"))? + start;
    Some(text[start..end].to_owned())
}
