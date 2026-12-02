//! FileREST journeys behind recording-plan rows F-29 (a second account as the copy source),
//! F-30 (share snapshots as copy sources) and F-34 (trailing-dot headers). The first two are
//! signed with the account key, with SAS where the row names one; F-34 ends on an NFS share.

use super::{
    Case, Expect, Show,
    probe::{Call, Probe, Second, Store},
};
use crate::contracts::{cassette::Source, live};
use anyhow::{Context as _, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit as _, Mac as _};
use reqwest::{Method, Url, blocking::Client};
use sha2::Sha256;
use std::{thread, time::Duration};
use uuid::Uuid;

const PUT: Method = Method::PUT;
const GET: Method = Method::GET;
const HEAD: Method = Method::HEAD;

const BYTES: &[u8] = b"AZUIFER-";
const CHANGED: &[u8] = b"CHANGED!";
const PLAIN: &[u8] = b"PLAIN---";
const DOTTED: &[u8] = b"DOTTED--";
const FAR: &str = "2099-01-01T00:00:00Z";
/// Azure serves a premium NFS share from this version.
const NFS: &str = "2025-07-05";

const COPY_STARTED: Show<'static> = Show {
    present: &["etag", "last-modified", "x-ms-copy-id"],
    exact: &[],
    body: Expect::Empty,
};
const COPIED: Show<'static> = Show {
    present: &["etag", "last-modified", "x-ms-copy-id"],
    exact: &["x-ms-copy-status"],
    body: Expect::Empty,
};
const RANGE_WRITTEN: Show<'static> = Show {
    present: &["etag", "last-modified", "x-ms-content-crc64"],
    exact: &["content-length", "x-ms-request-server-encrypted"],
    body: Expect::Empty,
};
const PROPERTIES: Show<'static> = Show {
    present: &["etag", "last-modified"],
    exact: &["content-length"],
    body: Expect::Empty,
};
const CREATED: Show<'static> = Show {
    present: &["etag", "last-modified", "x-ms-file-id"],
    exact: &["content-length"],
    body: Expect::Empty,
};

const fn read(bytes: &'static [u8]) -> Show<'static> {
    Show {
        present: &["etag", "last-modified"],
        exact: &["content-length", "x-ms-type"],
        body: Expect::Bytes(bytes),
    }
}

fn escape(text: &str) -> String {
    text.replace('+', "%2B")
        .replace('/', "%2F")
        .replace('=', "%3D")
        .replace(':', "%3A")
}

/// A service SAS for one file, signed with `key` as the account named `account`.
fn file_sas_of(
    key: &[u8],
    account: &str,
    (share, path): (&str, &str),
    permission: &str,
) -> Result<String> {
    let version = super::probe::BASELINE;
    let canonical = format!("/file/{account}/{share}/{path}");
    let to_sign = format!("{permission}\n\n{FAR}\n{canonical}\n\n\n\n{version}\n\n\n\n\n");
    let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| anyhow::anyhow!("key"))?;
    mac.update(to_sign.as_bytes());
    let sig = escape(&STANDARD.encode(mac.finalize().into_bytes()));
    Ok(format!(
        "sv={version}&sr=f&sp={permission}&se={}&sig={sig}",
        escape(FAR)
    ))
}

impl Probe<'_> {
    fn second_sas(&self, path: &str, permission: &str) -> Result<String> {
        let second = self.second().context("no second share")?;
        let key = second.key.as_deref().or(self.account_key());
        file_sas_of(
            key.context("no key")?,
            &super::probe::signing_account(&second.endpoint),
            (&second.share, path),
            permission,
        )
    }

    fn second_url(&self, path: &str, query: &str) -> Result<String> {
        let second = self.second().context("no second share")?;
        Ok(format!("{}{}{path}?{query}", second.endpoint, second.share))
    }

    /// Creates a file of eight bytes holding `bytes`, signed with the account key.
    fn put_file(&self, call: Call, bytes: Option<&[u8]>, path: &str) -> Result<()> {
        self.setup(
            Self::sk(
                call.header("x-ms-type", "file")
                    .header("x-ms-content-length", "8"),
            ),
            201,
            "create the test file",
        )?;
        if let Some(bytes) = bytes {
            self.setup(
                Self::sk(
                    Call::new(PUT, &format!("{path}?comp=range"))
                        .header("x-ms-write", "update")
                        .header("x-ms-range", "bytes=0-7")
                        .body(bytes),
                ),
                201,
                "write the test file",
            )?;
        }
        Ok(())
    }

    /// Waits until the copy onto `path` has finished: a copy from another account is asynchronous.
    fn wait_for_copy(&self, path: &str) -> Result<()> {
        for _ in 0..40 {
            let reply = self.fetch(Self::sk(Call::new(HEAD, path)))?;
            ensure!(reply.status == 200, "the copy has no destination");
            match reply.field("x-ms-copy-status") {
                Some("pending") => thread::sleep(Duration::from_secs(1)),
                _ => return Ok(()),
            }
        }
        anyhow::bail!("the copy did not finish")
    }

    /// Snapshots the share of the call and returns the snapshot time.
    fn snapshot(&self, second: bool) -> Result<String> {
        let call = Self::sk(Call::new(PUT, "?restype=share&comp=snapshot"));
        let reply = self.fetch(if second { call.on_second() } else { call })?;
        ensure!(reply.status == 201, "snapshot share: HTTP {}", reply.status);
        reply
            .field("x-ms-snapshot")
            .map(str::to_owned)
            .context("no snapshot time")
    }

    /// Row F-29: a copy source in a second account, which only that account's read SAS opens.
    pub(super) fn cross_account_copy(&mut self) -> Result<()> {
        self.setup(
            Self::sk(Call::new(PUT, "?restype=share").on_second()),
            201,
            "create the second account's share",
        )?;
        self.put_file(Call::new(PUT, "/theirs").on_second(), None, "/theirs")?;
        self.setup(
            Self::sk(
                Call::new(PUT, "/theirs?comp=range")
                    .on_second()
                    .header("x-ms-write", "update")
                    .header("x-ms-range", "bytes=0-7")
                    .body(BYTES),
            ),
            201,
            "write the second account's file",
        )?;
        self.put_file(Call::new(PUT, "/rng"), None, "/rng")?;
        let theirs = self.second_url("/theirs", &self.second_sas("theirs", "r")?)?;
        self.step(
            "Copy File from the second account with a read SAS",
            Self::sk(Call::new(PUT, "/dst").header("x-ms-copy-source", &theirs)),
            COPY_STARTED,
        )?;
        self.wait_for_copy("/dst")?;
        self.step(
            "Get File of the copy",
            Self::sk(Call::new(GET, "/dst")),
            read(BYTES),
        )?;
        let bare = self.second_url("/theirs", "")?;
        self.step(
            "Copy File from the second account without a SAS",
            Self::sk(
                Call::new(PUT, "/bare").header("x-ms-copy-source", bare.trim_end_matches('?')),
            ),
            Show::default(),
        )?;
        let own_key = self.account_key().context("no account key")?.to_vec();
        let second = self.second().context("no second account")?;
        let account = super::probe::signing_account(&second.endpoint);
        let forged = file_sas_of(&own_key, &account, (&second.share, "theirs"), "r")?;
        let forged = self.second_url("/theirs", &forged)?;
        self.step(
            "Copy File from the second account with a SAS signed by the destination account",
            Self::sk(Call::new(PUT, "/forged").header("x-ms-copy-source", &forged)),
            Show::default(),
        )?;
        self.step(
            "Put Range From URL from the second account with a read SAS",
            Self::sk(Call::new(PUT, "/rng?comp=range"))
                .header("x-ms-write", "update")
                .header("x-ms-range", "bytes=0-7")
                .header("x-ms-copy-source", &theirs)
                .header("x-ms-source-range", "bytes=0-7"),
            RANGE_WRITTEN,
        )?;
        let snapshot = self.snapshot(true)?;
        let sas = self.second_sas("theirs", "r")?;
        let from_snapshot =
            self.second_url("/theirs", &format!("sharesnapshot={snapshot}&{sas}"))?;
        self.step(
            "Copy File from a share snapshot of the second account",
            Self::sk(Call::new(PUT, "/snap").header("x-ms-copy-source", &from_snapshot)),
            Show::default(),
        )?;
        Ok(())
    }

    /// Row F-30: a share snapshot as the source of a copy or a range, by credential.
    pub(super) fn snapshot_copies(&mut self) -> Result<()> {
        self.setup(
            Self::sk(Call::new(PUT, "?restype=share").on_second()),
            201,
            "create the other share",
        )?;
        self.put_file(Call::new(PUT, "/src"), Some(BYTES), "/src")?;
        let snapshot = self.snapshot(false)?;
        // Change the live file so only the snapshot still holds the original bytes.
        self.setup(
            Self::sk(
                Call::new(PUT, "/src?comp=range")
                    .header("x-ms-write", "update")
                    .header("x-ms-range", "bytes=0-7")
                    .body(CHANGED),
            ),
            201,
            "change the live file",
        )?;
        for name in ["/r4", "/r6"] {
            self.put_file(Call::new(PUT, name), None, name)?;
        }
        self.put_file(Call::new(PUT, "/r2").on_second(), None, "/r2")?;
        let plain = self.url_of("/src", &format!("sharesnapshot={snapshot}"));
        let read_sas = self.file_sas("src", "r", "2099-01-01T00:00:00Z")?;
        let signed = self.url_of("/src", &format!("sharesnapshot={snapshot}&{read_sas}"));
        let range = |call: Call, source: &str| {
            call.header("x-ms-write", "update")
                .header("x-ms-range", "bytes=0-7")
                .header("x-ms-copy-source", source)
                .header("x-ms-source-range", "bytes=0-7")
        };
        self.step(
            "Copy File from a share snapshot into another share",
            Self::sk(
                Call::new(PUT, "/across")
                    .on_second()
                    .header("x-ms-copy-source", &plain),
            ),
            Show::default(),
        )?;
        self.step(
            "Put Range From URL from a share snapshot into another share",
            range(
                Self::sk(Call::new(PUT, "/r2?comp=range").on_second()),
                &plain,
            ),
            Show::default(),
        )?;
        self.step(
            "Copy File from a snapshot with a source SAS to a Shared Key destination",
            Self::sk(Call::new(PUT, "/d3").header("x-ms-copy-source", &signed)),
            Show::default(),
        )?;
        self.step(
            "Put Range From URL from a snapshot with a source SAS to a Shared Key destination",
            range(Self::sk(Call::new(PUT, "/r4?comp=range")), &signed),
            Show::default(),
        )?;
        let destination = self.file_sas("d5", "cw", FAR)?;
        self.step(
            "Copy File from a snapshot with no source SAS to a SAS destination",
            Call::new(PUT, &format!("/d5?{destination}"))
                .intent(None)
                .anonymous()
                .header("x-ms-copy-source", &plain),
            Show::default(),
        )?;
        let destination = self.file_sas("r6", "w", FAR)?;
        self.step(
            "Put Range From URL from a snapshot with no source SAS to a SAS destination",
            range(
                Call::new(PUT, &format!("/r6?comp=range&{destination}"))
                    .intent(None)
                    .anonymous(),
                &plain,
            ),
            Show::default(),
        )?;
        let destination = self.file_sas("d7", "cw", FAR)?;
        self.step(
            "Copy File from a snapshot with SAS on both sides",
            Call::new(PUT, &format!("/d7?{destination}"))
                .intent(None)
                .anonymous()
                .header("x-ms-copy-source", &signed),
            COPY_STARTED,
        )?;
        self.wait_for_copy("/d7")?;
        self.step(
            "Get File of the copy holds the snapshot bytes",
            Self::sk(Call::new(GET, "/d7")),
            read(BYTES),
        )?;
        Ok(())
    }

    /// A file whose name ends in a dot, written with the destination header.
    fn dotted_file(&self, path: &str, bytes: &[u8]) -> Result<()> {
        let dest = |call: Call| call.header("x-ms-allow-trailing-dot", "true");
        self.put_file(dest(Call::new(PUT, path)), None, path)?;
        self.setup(
            Self::sk(dest(
                Call::new(PUT, &format!("{path}?comp=range"))
                    .header("x-ms-write", "update")
                    .header("x-ms-range", "bytes=0-7")
                    .body(bytes),
            )),
            201,
            "write the dotted file",
        )
    }

    fn rename_call(&self, path: &str, source: &str) -> Call {
        let url = self.url_of(source, "");
        Self::sk(Call::new(PUT, path).header("x-ms-file-rename-source", url.trim_end_matches('?')))
    }

    fn url_of(&self, path: &str, query: &str) -> String {
        format!("{}{}{path}?{query}", self.endpoint(), self.share())
    }

    /// Row F-34: the two trailing-dot headers act separately on copies, ranges and renames.
    pub(super) fn trailing_dot_headers(&mut self) -> Result<()> {
        let dest = |call: Call| call.header("x-ms-allow-trailing-dot", "true");
        let from = |call: Call| call.header("x-ms-source-allow-trailing-dot", "true");
        self.put_file(dest(Call::new(PUT, "/src")), Some(PLAIN), "/src")?;
        self.step(
            "Create File with a trailing dot and the header",
            Self::sk(dest(
                Call::new(PUT, "/src.")
                    .header("x-ms-type", "file")
                    .header("x-ms-content-length", "8"),
            )),
            CREATED,
        )?;
        self.setup(
            Self::sk(dest(
                Call::new(PUT, "/src.?comp=range")
                    .header("x-ms-write", "update")
                    .header("x-ms-range", "bytes=0-7")
                    .body(DOTTED),
            )),
            201,
            "write the dotted file",
        )?;
        let source = self.url_of("/src.", "").trim_end_matches('?').to_owned();
        self.step(
            "Copy File with only the destination header",
            Self::sk(dest(
                Call::new(PUT, "/d1.").header("x-ms-copy-source", &source),
            )),
            COPIED,
        )?;
        self.step(
            "Get File of the destination copy",
            Self::sk(dest(Call::new(GET, "/d1."))),
            read(DOTTED),
        )?;
        self.step(
            "Copy File with only the source header",
            Self::sk(from(
                Call::new(PUT, "/d2.").header("x-ms-copy-source", &source),
            )),
            COPIED,
        )?;
        self.step(
            "Get File of the source copy",
            Self::sk(Call::new(GET, "/d2")),
            read(DOTTED),
        )?;
        let sas = self.file_sas("src.", "r", FAR)?;
        let signed = self.url_of("/src.", &sas);
        self.put_file(dest(Call::new(PUT, "/r1.")), None, "/r1.")?;
        self.put_file(Call::new(PUT, "/r2"), None, "/r2")?;
        let range = |call: Call| {
            call.header("x-ms-write", "update")
                .header("x-ms-range", "bytes=0-7")
                .header("x-ms-copy-source", &signed)
                .header("x-ms-source-range", "bytes=0-7")
        };
        self.step(
            "Put Range From URL with only the destination header",
            range(Self::sk(dest(Call::new(PUT, "/r1.?comp=range")))),
            Show::default(),
        )?;
        self.step(
            "Put Range From URL with only the source header",
            range(Self::sk(from(Call::new(PUT, "/r2?comp=range")))),
            Show::default(),
        )?;
        self.dotted_file("/m1.", BYTES)?;
        self.dotted_file("/m2.", BYTES)?;
        self.step(
            "Rename File with only the destination header",
            dest(self.rename_call("/n1.?comp=rename", "/m1.")),
            Show::default(),
        )?;
        self.step(
            "Rename File with only the source header",
            from(self.rename_call("/n2.?comp=rename", "/m2.")),
            Show::default(),
        )?;
        for path in ["/e1.", "/e2."] {
            self.setup(
                Self::sk(dest(Call::new(PUT, &format!("{path}?restype=directory")))),
                201,
                "create the dotted directory",
            )?;
        }
        self.step(
            "Rename Directory with only the destination header",
            dest(self.rename_call("/f1.?restype=directory&comp=rename", "/e1.")),
            Show::default(),
        )?;
        self.step(
            "Rename Directory with only the source header",
            from(self.rename_call("/f2.?restype=directory&comp=rename", "/e2.")),
            Show::default(),
        )?;
        self.step(
            "Create File with a trailing dot on an NFS share",
            Call::new(PUT, "/nfs.")
                .version(NFS)
                .on_second()
                .header("x-ms-type", "file")
                .header("x-ms-content-length", "8"),
            CREATED,
        )?;
        self.step(
            "Get File Properties of the NFS file by its dotted name",
            Call::new(HEAD, "/nfs.").version(NFS).on_second(),
            PROPERTIES,
        )?;
        Ok(())
    }
}

/// Steps where Azure takes a share snapshot as a copy source and Azuifer refuses it (WD-100, WD-101).
pub(super) const CROSS_GAPS: &[&str] = &["Copy File from a share snapshot of the second account"];
pub(super) const SNAPSHOT_GAPS: &[&str] = &[
    "Copy File from a share snapshot into another share",
    "Put Range From URL from a share snapshot into another share",
    "Copy File from a snapshot with a source SAS to a Shared Key destination",
    "Put Range From URL from a snapshot with a source SAS to a Shared Key destination",
    "Copy File from a snapshot with no source SAS to a SAS destination",
    "Put Range From URL from a snapshot with no source SAS to a SAS destination",
];

/// The second local account of the cross-account journey and its key.
const LOCAL_SECOND: &str = "accountb";

fn local_second_key() -> String {
    STANDARD.encode([0x42u8; 64])
}

/// The accounts a local server needs for `case`, in the `AZURITE_ACCOUNTS` form.
pub(super) fn local_accounts(case: Case) -> Option<String> {
    (case == Case::FilesCrossAccountCopy).then(|| {
        format!(
            "devstoreaccount1:{};{LOCAL_SECOND}:{}",
            super::files_keys::LOCAL_KEY,
            local_second_key()
        )
    })
}

/// Removes what `second_share` made outside the test share.
pub(super) struct Teardown<'a>(Box<dyn FnOnce() -> Result<()> + 'a>);

impl Teardown<'_> {
    pub(super) fn run(self) -> Result<()> {
        (self.0)()
    }
}

fn synthetic_share() -> String {
    format!(
        "azuifer-contract-{}",
        &Uuid::new_v4().simple().to_string()[..20]
    )
}

/// The second share a journey uses: a share of a second account (F-29), another share of this
/// account (F-30), or an NFS share (F-34), which Azure keeps in a premium account.
pub(super) fn second_share<'a>(
    case: Case,
    (client, endpoint, bearer, source): (&'a Client, &'a Url, &'a str, Source),
) -> Result<Option<(Second, Teardown<'a>)>> {
    let share = synthetic_share();
    let nothing = Teardown(Box::new(|| Ok(())));
    Ok(match case {
        Case::FilesCrossAccountCopy if source == Source::Azure => {
            let account = live::SecondAccount::configured()?;
            let second = Second {
                endpoint: account.endpoint.clone(),
                share,
                key: Some(account.key.clone()),
            };
            Some((second, nothing))
        }
        Case::FilesCrossAccountCopy => {
            let second = Second {
                endpoint: endpoint.join(&format!("../{LOCAL_SECOND}/"))?,
                share,
                key: Some(STANDARD.decode(local_second_key())?),
            };
            Some((second, nothing))
        }
        Case::FilesSnapshotCopies => Some((
            Second {
                endpoint: endpoint.clone(),
                share,
                key: None,
            },
            nothing,
        )),
        Case::FilesTrailingDotHeaders if source == Source::Azure => {
            let account = live::SecondAccount::configured()?;
            account.share_rm("create", &share, true)?;
            let second = Second {
                endpoint: account.endpoint.clone(),
                share: share.clone(),
                key: Some(account.key.clone()),
            };
            let teardown = Teardown(Box::new(move || account.share_rm("delete", &share, true)));
            Some((second, teardown))
        }
        Case::FilesTrailingDotHeaders => {
            super::probe::setup_store(
                client,
                endpoint,
                bearer,
                Store::NfsShare,
                Method::PUT,
                &share,
                201,
            )?;
            let second = Second {
                endpoint: endpoint.clone(),
                share: share.clone(),
                key: None,
            };
            let teardown = Teardown(Box::new(move || {
                super::probe::setup_store(
                    client,
                    endpoint,
                    bearer,
                    Store::NfsShare,
                    Method::DELETE,
                    &share,
                    202,
                )
            }));
            Some((second, teardown))
        }
        _ => None,
    })
}
