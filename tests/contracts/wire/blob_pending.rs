//! Blob copies that stay pending (recording-plan rows B-45 and B-60): a copy between accounts
//! that Azure queues, the refusals while it is pending, and aborting it. The source blob is
//! one small block committed thousands of times over on Azure, so the copy takes minutes and
//! the journey finishes while it is pending; the local server holds the copy for a fixed delay.

use super::{
    Expect, Show,
    probe::{Call, Probe, Second},
};
use crate::contracts::{
    cassette::Source,
    live::{VLW_CONTAINER, container_rm, second_blob_endpoint},
};
use anyhow::{Context as _, Result, ensure};
use reqwest::{Method, Url};

const PUT: Method = Method::PUT;
const GET: Method = Method::GET;
const HEAD: Method = Method::HEAD;
const DELETE: Method = Method::DELETE;

const BLOCK_ID: &str = "MDAwMQ%3D%3D";
const BLOCK_ID_TEXT: &str = "MDAwMQ==";
const BLOCK_BYTES: usize = 4 * 1024 * 1024;
/// 25,000 references to one 4 MiB block: a 100 GiB blob that Azure cannot copy in seconds.
const LIVE_REFERENCES: usize = 25_000;
const NO_COPY: &str = "00000000-0000-0000-0000-000000000000";
/// The hold the local server applies to a copy; the journey ends well inside it.
pub(in crate::contracts) const LOCAL_HOLD_SECONDS: &str = "600";

const LISTING: Show<'static> = Show {
    present: &[],
    exact: &["content-type"],
    body: Expect::Leaves,
};
const CONTAINER: Show<'static> = Show {
    present: &["etag", "last-modified"],
    exact: &["x-ms-immutable-storage-with-versioning-enabled"],
    body: Expect::Empty,
};
const PENDING: Show<'static> = Show {
    present: &["etag", "last-modified", "x-ms-copy-id"],
    exact: &["x-ms-copy-status"],
    body: Expect::Empty,
};
const COPY_STATE: Show<'static> = Show {
    present: &[
        "etag",
        "last-modified",
        "x-ms-copy-id",
        "x-ms-copy-progress",
    ],
    exact: &["x-ms-copy-status", "content-length"],
    body: Expect::Empty,
};

/// The source account of the journey: another Azure account, or a second container locally.
pub(super) fn second(case: super::Case, endpoint: &Url, source: Source) -> Result<Option<Second>> {
    if !matches!(
        case,
        super::Case::BlobPendingCopyAbort | super::Case::BlobPendingCopyVersioning
    ) {
        return Ok(None);
    }
    let endpoint = if source == Source::Azure {
        second_blob_endpoint()?
    } else {
        endpoint.clone()
    };
    Ok(Some(Second {
        endpoint,
        share: String::new(),
        key: None,
    }))
}

fn copy_id(reply: &super::Reply) -> Result<String> {
    reply
        .headers
        .get("x-ms-copy-id")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
        .context("the copy returned no copy ID")
}

fn abort(dst: &str, id: &str) -> Call {
    Call::blob(PUT, &format!("{dst}?comp=copy&copyid={id}")).header("x-ms-copy-action", "abort")
}

impl Probe<'_> {
    /// Builds the source container in the second account and returns its big and small URLs.
    fn pending_source(&self) -> Result<(String, String, bool)> {
        let second = self.second().context("no source account")?;
        let live = second.endpoint != *self.endpoint();
        let container = format!("src-{}", self.share());
        let source = |path: &str| {
            Call::blob(PUT, &format!("{container}{path}"))
                .account()
                .on_second()
        };
        // `on_second` addresses the second endpoint with the journey's second name.
        self.setup(
            source("?restype=container").header("x-ms-blob-public-access", "blob"),
            201,
            "create the public source container",
        )?;
        self.setup(
            source(&format!("/big?comp=block&blockid={BLOCK_ID}")).body(&vec![0; BLOCK_BYTES]),
            201,
            "stage the source block",
        )?;
        let references = if live { LIVE_REFERENCES } else { 1 };
        let list = format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?><BlockList>{}</BlockList>",
            format!("<Latest>{BLOCK_ID_TEXT}</Latest>").repeat(references)
        );
        self.setup(
            source("/big?comp=blocklist").body(list.as_bytes()),
            201,
            "commit the large source blob",
        )?;
        self.setup(
            source("/small")
                .header("x-ms-blob-type", "BlockBlob")
                .body(b"AZUIFER-"),
            201,
            "create the small source blob",
        )?;
        let base = format!("{}{container}", second.endpoint);
        Ok((format!("{base}/big"), format!("{base}/small"), live))
    }

    fn drop_pending_source(&self) -> Result<()> {
        let container = format!("src-{}", self.share());
        self.setup(
            Call::blob(DELETE, &format!("{container}?restype=container"))
                .account()
                .on_second(),
            202,
            "delete the source container",
        )
    }

    /// Starts the copy that stays pending and returns its copy ID.
    fn start_pending_copy(&self, source: &str, dst: &str) -> Result<String> {
        let reply = self.fetch(Call::blob(PUT, dst).header("x-ms-copy-source", source))?;
        ensure!(
            reply.status == 202,
            "the copy answered HTTP {} {:?}",
            reply.status,
            reply.headers.get("x-ms-error-code")
        );
        let header = |name: &str| {
            reply
                .headers
                .get(name)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned)
        };
        ensure!(
            header("x-ms-copy-status").as_deref() == Some("pending"),
            "the copy did not stay pending"
        );
        header("x-ms-copy-id").context("the copy returned no copy ID")
    }

    /// Ends the pending copy `old` if it still runs and starts another; returns the new ID.
    fn fresh_pending_copy(&self, source: &str, dst: &str, old: &str) -> Result<String> {
        // Azure may still be ending the old copy when the new one starts.
        let mut last = None;
        for _ in 0..8 {
            self.fetch(abort(dst, old))?;
            match self.start_pending_copy(source, dst) {
                Ok(id) => return Ok(id),
                Err(error) => last = Some(error),
            }
            std::thread::sleep(std::time::Duration::from_secs(2));
        }
        Err(last.context("no attempt was made")?)
    }

    /// Row B-45: aborting a copy that is still pending.
    pub(super) fn pending_copy_abort(&mut self) -> Result<()> {
        let (big, _, _) = self.pending_source()?;
        let id = self.start_pending_copy(&big, "/dst")?;
        self.step(
            "Abort Copy Blob of a pending copy",
            abort("/dst", &id),
            Show::default(),
        )?;
        self.step(
            "Get Blob Properties of the aborted destination",
            Call::blob(HEAD, "/dst"),
            Show {
                present: &[
                    "etag",
                    "last-modified",
                    "x-ms-copy-id",
                    "x-ms-copy-completion-time",
                ],
                exact: &["x-ms-copy-status", "content-length"],
                body: Expect::Empty,
            },
        )?;
        self.drop_pending_source()
    }

    /// Row B-60: the version-level immutability flag, and a copy between accounts while pending.
    pub(super) fn pending_copy_versioning(&mut self) -> Result<()> {
        let (big, small, live) = self.pending_source()?;
        if live {
            container_rm("create")?;
        }
        let outcome = self.pending_copy_versioning_steps(&big, &small);
        if live {
            // An account holding a version-level immutability container cannot be deleted.
            let removed = container_rm("delete");
            outcome.and(removed)
        } else {
            outcome
        }
    }

    fn pending_copy_versioning_steps(&mut self, big: &str, small: &str) -> Result<()> {
        let vlw = Call::blob(HEAD, &format!("{VLW_CONTAINER}?restype=container")).account();
        self.step(
            "Get Container Properties of the container created through Azure Resource Manager",
            vlw,
            CONTAINER,
        )?;
        self.step(
            "Get Container Properties of a plain container",
            Call::blob(HEAD, "?restype=container"),
            CONTAINER,
        )?;
        self.step(
            "List Containers reports the flag for both containers",
            Call::blob(GET, "?comp=list&prefix=azuifer-").account(),
            LISTING,
        )?;
        let extra = format!("{}-x", self.share());
        self.step(
            "Create Container with the version-level immutability request header",
            Call::blob(PUT, &format!("{extra}?restype=container"))
                .account()
                .header("x-ms-immutable-storage-with-versioning-enabled", "true"),
            Show::default(),
        )?;
        self.fetch(Call::blob(DELETE, &format!("{extra}?restype=container")).account())?;
        let reply = self.step(
            "Copy Blob from another account stays pending",
            Call::blob(PUT, "/dst").header("x-ms-copy-source", big),
            PENDING,
        )?;
        let mut id = copy_id(&reply)?;
        self.step(
            "Get Blob Properties during the copy",
            Call::blob(HEAD, "/dst"),
            COPY_STATE,
        )?;
        self.step(
            "List Blobs with include=copy during the copy",
            Call::blob(GET, "?restype=container&comp=list&include=copy"),
            LISTING,
        )?;
        // Azure cancels a pending copy when a write replaces its destination, so each probe
        // starts from a fresh pending copy.
        id = self.fresh_pending_copy(big, "/dst", &id)?;
        self.step(
            "Set Blob Metadata on the pending destination",
            Call::blob(PUT, "/dst?comp=metadata").header("x-ms-meta-purpose", "contract"),
            Show::default(),
        )?;
        id = self.fresh_pending_copy(big, "/dst", &id)?;
        self.step(
            "Snapshot Blob on the pending destination",
            Call::blob(PUT, "/dst?comp=snapshot"),
            Show::default(),
        )?;
        id = self.fresh_pending_copy(big, "/dst", &id)?;
        self.step(
            "Put Blob on the pending destination",
            Call::blob(PUT, "/dst")
                .header("x-ms-blob-type", "BlockBlob")
                .body(b"AZUIFER-"),
            Show::default(),
        )?;
        id = self.fresh_pending_copy(big, "/dst", &id)?;
        self.step(
            "Delete Blob on the pending destination",
            Call::blob(DELETE, "/dst").header("x-ms-delete-snapshots", "include"),
            Show::default(),
        )?;
        id = self.fresh_pending_copy(big, "/dst2", &id)?;
        self.step(
            "Abort Copy Blob with a wrong copy ID",
            abort("/dst2", NO_COPY),
            Show::default(),
        )?;
        self.step(
            "Abort Copy Blob with the right copy ID",
            abort("/dst2", &id),
            Show::default(),
        )?;
        self.step(
            "Get Blob Properties after the abort",
            Call::blob(HEAD, "/dst2"),
            Show {
                present: &[
                    "etag",
                    "last-modified",
                    "x-ms-copy-id",
                    "x-ms-copy-completion-time",
                ],
                exact: &["x-ms-copy-status", "content-length"],
                body: Expect::Empty,
            },
        )?;
        id = self.fresh_pending_copy(big, "/dst2", &id)?;
        self.step(
            "Lease Blob acquire on the pending destination",
            Call::blob(PUT, "/dst2?comp=lease")
                .header("x-ms-lease-action", "acquire")
                .header("x-ms-lease-duration", "15"),
            Show::default(),
        )?;
        drop(id);
        let done = self.fetch(
            Call::blob(PUT, "/done")
                .header("x-ms-copy-source", small)
                .header("x-ms-requires-sync", "true"),
        )?;
        let done_id = done
            .headers
            .get("x-ms-copy-id")
            .and_then(|value| value.to_str().ok())
            .context("the synchronous copy returned no copy ID")?
            .to_owned();
        self.step(
            "Abort Copy Blob on a completed copy",
            Call::blob(PUT, &format!("/done?comp=copy&copyid={done_id}"))
                .header("x-ms-copy-action", "abort"),
            Show::default(),
        )?;
        self.drop_pending_source()
    }
}

/// Runs `case` on a local server that holds block copies pending and seeds the container
/// Azure Resource Manager would have created with version-level immutability.
pub(super) fn local(
    case: super::Case,
    env: &[(&str, &str)],
    observe: impl FnOnce(
        &reqwest::blocking::Client,
        &Url,
        &str,
        Source,
        super::Case,
    ) -> Result<super::Cassette>,
) -> Result<super::Cassette> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("azuifer.toml");
    std::fs::write(
        &path,
        format!(
            "[[accounts]]\nname = \"devstoreaccount1\"\nkeys = [\"{}\"]\n\
             containers = [{{ name = \"{VLW_CONTAINER}\", immutable_storage_with_versioning = true }}]\n",
            super::files_keys::LOCAL_KEY
        ),
    )?;
    let config = path
        .to_str()
        .context("temporary config path must be UTF-8")?;
    let extra = [
        "--async-copy-delay-seconds",
        LOCAL_HOLD_SECONDS,
        "--config",
        config,
        "--versioning-accounts",
        "devstoreaccount1",
    ];
    super::super::replay::local_case_args(case.service(), &extra, env, case, observe)
}
