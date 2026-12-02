//! File content operations: Create File, Put Range, Put Range From URL, List Ranges, and Copy File.

use super::{Context, local_source_raw, resolve_header_target, with_etag, with_node};
use crate::{
    checksum::{Checksum, Checksums as Digests},
    files::{
        auth::{Signed, verify_bearer, verify_sas},
        error::{Error, Result},
        model::{Metadata, NodeInfo, Protocol, TimeSpec},
        name::{EntryPath, ShareName},
        request::{ByteRange, Operation, Query, RawTarget, Target, file_length},
        response::{self, empty, etag_headers, set},
        store::{CopyRequest, CopySource, NewFile, ReadOptions, ReadRange, ShareRef},
        stored_policy, time,
    },
};
use axum::{
    body::Body,
    http::{HeaderMap, Method, StatusCode},
    response::Response,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as STANDARD_MD5};
use futures_util::StreamExt as _;

const MAX_RANGE_BYTES: u64 = 4 * 1024 * 1024;

/// `x-ms-file-last-write-time` of a range write: `now` (default) or `preserve`, in any case.
fn last_write_spec(ctx: &Context<'_>) -> Result<TimeSpec> {
    match ctx.headers.get("x-ms-file-last-write-time")? {
        None => Ok(TimeSpec::Now),
        Some(value) if value.eq_ignore_ascii_case("now") => Ok(TimeSpec::Now),
        Some(value) if value.eq_ignore_ascii_case("preserve") => Ok(TimeSpec::Preserve),
        Some(_) => Err(Error::InvalidHeaderValue),
    }
}

pub(super) async fn put_range(ctx: &Context<'_>, body: Body) -> Result<Response> {
    let (offset, length) = ctx
        .headers
        .range()?
        .ok_or(Error::MissingRequiredHeader)?
        .exact()?;
    let last_write = last_write_spec(ctx)?;
    let request_length = ctx.headers.content_length()?;
    match ctx.headers.required("x-ms-write")? {
        "clear" => {
            if request_length != 0 {
                return Err(Error::InvalidHeaderValue);
            }
            let node = ctx
                .app
                .store
                .clear_range(
                    ctx.live()?,
                    ctx.target.path.clone(),
                    ctx.lease_id()?,
                    offset,
                    length,
                    last_write,
                )
                .await?;
            // Azure's Clear Range response does not report encryption.
            let mut reply = range_response(&node, None)?;
            reply.headers_mut().remove("x-ms-request-server-encrypted");
            Ok(reply)
        }
        "update" => {
            if length > MAX_RANGE_BYTES || request_length != length {
                return Err(Error::InvalidHeaderValue);
            }
            let checksum = match (
                ctx.headers.md5("content-md5")?,
                ctx.headers.crc64("x-ms-content-crc64")?,
            ) {
                (Some(md5), None) => Some(Checksum::Md5(md5)),
                (None, Some(crc)) => Some(Checksum::Crc64(crc)),
                (None, None) => None,
                (Some(_), Some(_)) => return Err(Error::InvalidHeaderValue),
            };
            write_range(ctx, (offset, length), checksum, last_write, None, body).await
        }
        _ => Err(Error::InvalidHeaderValue),
    }
}

/// What Put Range From URL requires of the bytes it read from the source: the
/// `x-ms-source-if-match-crc64` and `x-ms-source-if-none-match-crc64` conditions.
struct SourceConditions {
    if_match: Option<u64>,
    if_none_match: Option<u64>,
}

impl SourceConditions {
    fn parse(ctx: &Context<'_>) -> Result<Self> {
        Ok(Self {
            if_match: ctx.headers.crc64("x-ms-source-if-match-crc64")?,
            if_none_match: ctx.headers.crc64("x-ms-source-if-none-match-crc64")?,
        })
    }

    /// The first CRC64 the bytes read from the source fail, with the value the client named.
    fn refusal(&self, content: Option<Checksum>, digests: &Digests) -> Option<(Error, u64)> {
        let equals = |crc| digests.verify(Some(Checksum::Crc64(crc))).is_ok();
        if let Some(Checksum::Crc64(crc)) = content
            && !equals(crc)
        {
            return Some((Error::Crc64Mismatch, crc));
        }
        if let Some(crc) = self.if_match.filter(|crc| !equals(*crc)) {
            return Some((Error::Crc64ConditionNotMet, crc));
        }
        self.if_none_match
            .filter(|crc| equals(*crc))
            .map(|crc| (Error::Crc64ConditionNotMet, crc))
    }
}

/// Stages `body` and publishes it at `range` (`offset`, `length`), as Put Range
/// and Put Range From URL both do. `source` is present for Put Range From URL, which
/// always answers with the CRC64 of what it wrote and checks the source conditions
/// before the range is published.
async fn write_range(
    ctx: &Context<'_>,
    (offset, length): (u64, u64),
    checksum: Option<Checksum>,
    last_write: TimeSpec,
    source: Option<&SourceConditions>,
    body: Body,
) -> Result<Response> {
    let mut upload = ctx.app.store.begin_upload(length).await?;
    let receive = async {
        let mut data = body.into_data_stream();
        while let Some(chunk) = data.next().await {
            upload
                .append(&chunk.map_err(|_| Error::InvalidInput)?)
                .await?;
        }
        Ok::<_, Error>(())
    };
    tokio::time::timeout(ctx.app.config.upload_timeout, receive)
        .await
        .map_err(|_| Error::OperationTimedOut)??;
    // Put Range From URL reports the CRC64 it calculated when a source check fails.
    let staged = upload
        .finish(if source.is_some() { None } else { checksum })
        .await?;
    let checksums = (
        STANDARD_MD5.encode(staged.checksums.md5),
        staged.checksums.response(Some(Checksum::Crc64(0))).1,
    );
    if let Some((error, user)) = source.and_then(|s| s.refusal(checksum, &staged.checksums)) {
        return Ok(response::crc_error(
            error,
            ctx.request_id,
            ctx.app.clock.now(),
            &checksums.1,
            &STANDARD_MD5.encode(user.to_le_bytes()),
        ));
    }
    let node = ctx
        .app
        .store
        .put_range(
            ctx.live()?,
            ctx.target.path.clone(),
            ctx.lease_id()?,
            offset,
            staged,
            last_write,
        )
        .await?;
    range_response(
        &node,
        Some((
            checksums,
            source.is_some() || matches!(checksum, Some(Checksum::Crc64(_))),
        )),
    )
}

/// A SAS on a same-account source URL must itself allow reading that file, whatever the
/// request is signed with; a source URL without one is read with the request's own
/// credentials, as Learn describes for a source in the same account (ADR-0032).
async fn verify_source_sas(
    ctx: &Context<'_>,
    source: &RawTarget,
    query: &Query,
    keep_trailing_dots: bool,
) -> Result<()> {
    if query.get("sig").is_none() {
        return Ok(());
    }
    // Azure signs the name it resolves, so a trailing dot the request did not keep is not signed.
    let path = if source.has_trailing_dot() && !keep_trailing_dots {
        EntryPath::parse(&source.decoded, false)
            .map(|path| path.components().join("/"))
            .unwrap_or_else(|_| source.decoded.clone())
    } else {
        source.decoded.clone()
    };
    let refused = |_| Error::CopySourceNotAuthorized;
    let keys = ctx
        .app
        .config
        .accounts
        .get(&source.account)
        .filter(|_| {
            ctx.app
                .config
                .serves(crate::config::Service::File, &source.account)
        })
        .ok_or(Error::CopySourceNotAuthorized)?;
    let policy = stored_policy(ctx.app, source, query)
        .await
        .map_err(refused)?;
    let signed = Signed {
        account: &source.account,
        keys,
        delegation: &ctx.app.config.delegation,
        method: &Method::GET,
        raw_path: "",
        query,
        headers: &HeaderMap::new(),
        now: ctx.app.clock.now(),
        https: ctx.app.config.tls.is_some(),
        principal: None,
        share: source.share.as_ref().map(ShareName::as_str),
        path: &path,
        client_ip: ctx.client_ip,
    };
    let grant = verify_sas(&signed, policy.as_ref()).map_err(refused)?;
    // A valid SAS that lacks the read permission is refused for its permission (live, F-24).
    grant
        .authorize(&Operation::GetFile.needs())
        .map_err(|_| Error::CopySourcePermission)
}

/// A Put Range From URL made with a bearer token reads a source without a SAS only with a token
/// of its own in `x-ms-copy-source-authorization`: Azure refuses it with `401
/// CannotVerifyCopySource` otherwise, where Copy File reads a same-account source with the
/// request's token (live, F-10).
async fn verify_source_token(ctx: &Context<'_>, source: &RawTarget) -> Result<()> {
    let bearer_request = ctx
        .headers
        .get("authorization")?
        .is_some_and(|value| value.len() > 7 && value[..7].eq_ignore_ascii_case("bearer "));
    if !bearer_request {
        return Ok(());
    }
    let token = ctx
        .headers
        .get("x-ms-copy-source-authorization")?
        .and_then(|value| {
            let (scheme, token) = value.split_once(' ')?;
            scheme
                .eq_ignore_ascii_case("bearer")
                .then_some(token.trim())
        })
        .filter(|token| !token.is_empty())
        .ok_or(Error::CopySourceTokenRefused)?;
    let signed = Signed {
        account: &source.account,
        keys: ctx
            .app
            .config
            .accounts
            .get(&source.account)
            .ok_or(Error::CopySourceTokenRefused)?,
        delegation: &ctx.app.config.delegation,
        method: &Method::GET,
        raw_path: "",
        query: &Query::default(),
        headers: ctx.headers.0,
        now: ctx.app.clock.now(),
        https: ctx.app.config.tls.is_some(),
        principal: None,
        share: source.share.as_ref().map(ShareName::as_str),
        path: &source.decoded,
        client_ip: ctx.client_ip,
    };
    verify_bearer(&ctx.app.config.oauth, token, &signed)
        .await
        .map(|_| ())
        .map_err(|_| Error::CopySourceTokenRefused)
}

/// Resolves the source of Copy File or Put Range From URL and checks the caller may read
/// it. A source in the destination's account is read with the request's own credentials
/// unless its URL carries a SAS. A source in another account configured on this instance
/// needs a SAS of that account: the request's Shared Key proves nothing there, as Learn's
/// table of Copy File sources says (ADR-0037). A share snapshot source may be in any share or
/// account the rules above allow (live, F-29 and F-30).
async fn authorized_source(
    ctx: &Context<'_>,
    url: &str,
    needs_source_token: bool,
) -> Result<(Target, ShareRef)> {
    let keep = ctx.headers.flag("x-ms-source-allow-trailing-dot")?;
    let (raw, query) = local_source_raw(ctx, url)?;
    let source_has_sas = query.get("sig").is_some();
    let foreign = raw.account != ctx.target.account;
    // Azure answers a source of another account that carries no SAS with 401 (live, F-29).
    if foreign && !source_has_sas {
        return Err(Error::CopySourceTokenRefused);
    }
    verify_source_sas(ctx, &raw, &query, keep).await?;
    if needs_source_token && !source_has_sas {
        verify_source_token(ctx, &raw).await?;
    }
    let snapshot = query.snapshot("sharesnapshot")?;
    // A snapshot source needs its own authorization when the request is a range copy or is
    // itself signed with a SAS (live, F-30); otherwise the request's credentials read it.
    if snapshot.is_some() && !source_has_sas && (needs_source_token || ctx.is_sas) {
        return Err(Error::CopySourceTokenRefused);
    }
    let from = ShareRef {
        account: raw.account.clone(),
        share: raw.share.clone().ok_or(Error::InvalidHeaderValue)?,
        snapshot,
    };
    let source = resolve_header_target(ctx.app, raw, &query, keep).await?;
    Ok((source, from))
}

/// Put Range From URL: writes a range read from a file on this instance. The bytes read
/// must match `x-ms-source-content-crc64` and the source conditions, or nothing is written.
pub(super) async fn put_range_from_url(ctx: &Context<'_>) -> Result<Response> {
    let (offset, length) = ctx
        .headers
        .range()?
        .ok_or(Error::MissingRequiredHeader)?
        .exact()?;
    let source_range = ByteRange::parse(ctx.headers.required("x-ms-source-range")?)?;
    if ctx.headers.required("x-ms-write")? != "update"
        || length > MAX_RANGE_BYTES
        || source_range.exact()?.1 != length
        || ctx.headers.content_length()? != 0
    {
        return Err(Error::InvalidHeaderValue);
    }
    let last_write = last_write_spec(ctx)?;
    let checksum = ctx
        .headers
        .crc64("x-ms-source-content-crc64")?
        .map(Checksum::Crc64);
    let conditions = SourceConditions::parse(ctx)?;
    let (source, from) =
        authorized_source(ctx, ctx.headers.required("x-ms-copy-source")?, true).await?;
    let read = ctx
        .app
        .store
        .read_file(
            from,
            source.path,
            ReadOptions {
                lease_id: None,
                conditions: Default::default(),
                range: Some(ReadRange {
                    start: source_range.start,
                    end: source_range.end,
                }),
                want_md5: false,
                with_body: true,
            },
        )
        .await?;
    if read
        .range
        .is_none_or(|range| range.end - range.start != length)
    {
        return Err(Error::InvalidRange);
    }
    write_range(
        ctx,
        (offset, length),
        checksum,
        last_write,
        Some(&conditions),
        Body::from_stream(read.body.into_stream()),
    )
    .await
}

type Checksums = ((String, String), bool);

fn range_response(node: &NodeInfo, checksums: Option<Checksums>) -> Result<Response> {
    let mut reply = empty(StatusCode::CREATED);
    let headers = reply.headers_mut();
    etag_headers(headers, &node.etag, node.modified)?;
    set(headers, "x-ms-request-server-encrypted", "true")?;
    set(
        headers,
        "x-ms-file-last-write-time",
        &time::iso_ticks(node.last_write),
    )?;
    if let Some(((md5, crc64), wants_crc64)) = checksums {
        set(headers, "content-md5", &md5)?;
        if wants_crc64 {
            set(headers, "x-ms-content-crc64", &crc64)?;
        }
    }
    Ok(reply)
}

pub(super) async fn list_ranges(ctx: &Context<'_>) -> Result<Response> {
    let window = ctx.headers.range()?.map(|range: ByteRange| {
        range.start..range.end.map_or(u64::MAX, |end| end.saturating_add(1))
    });
    let previous = ctx.query.snapshot("prevsharesnapshot")?;
    let listing = ctx
        .app
        .store
        .list_ranges(
            ctx.share()?,
            ctx.target.path.clone(),
            ctx.lease_id()?,
            window,
            previous,
        )
        .await?;
    let mut reply = response::ranges(&listing.ranges, &listing.cleared);
    etag_headers(
        reply.headers_mut(),
        &listing.info.etag,
        listing.info.modified,
    )?;
    set(
        reply.headers_mut(),
        "x-ms-content-length",
        &listing.info.length.to_string(),
    )?;
    Ok(reply)
}

pub(super) async fn copy_file(ctx: &Context<'_>) -> Result<Response> {
    let url = ctx.headers.required("x-ms-copy-source")?;
    let (source, from) = authorized_source(ctx, url, false).await?;
    let copy_mode_override = match ctx.headers.get("x-ms-file-copy-mode")? {
        None | Some("source") => false,
        Some("override") => true,
        Some(_) => return Err(Error::InvalidHeaderValue),
    };
    let metadata: Option<Metadata> = ctx
        .headers
        .has_metadata()
        .then(|| ctx.headers.metadata())
        .transpose()?;
    let ignore_readonly = ctx.headers.flag("x-ms-file-copy-ignore-read-only")?
        || ctx.headers.flag("x-ms-file-copy-ignore-readonly")?;
    let request = CopyRequest {
        dest_lease: ctx.lease_id()?,
        ignore_readonly,
        metadata,
        smb: copy_mode_override
            .then(|| ctx.headers.smb(true, &ctx.version))
            .transpose()?,
        nfs: ctx.headers.nfs_copy()?,
    };
    let clean_url = url.split('?').next().unwrap_or(url).to_owned();
    let (node, copy_id) = ctx
        .app
        .store
        .copy_file(
            CopySource {
                target: from,
                path: source.path,
                url: clean_url,
            },
            ctx.live()?,
            ctx.target.path.clone(),
            request,
        )
        .await?;
    let mut reply = with_etag(StatusCode::ACCEPTED, &node.etag, node.modified)?;
    set(reply.headers_mut(), "x-ms-copy-id", &copy_id)?;
    set(reply.headers_mut(), "x-ms-copy-status", "success")?;
    Ok(reply)
}

pub(super) async fn create_file(ctx: &Context<'_>) -> Result<Response> {
    match ctx.headers.required("x-ms-type")? {
        value if value.eq_ignore_ascii_case("file") => {}
        _ => return Err(Error::InvalidHeaderValue),
    }
    if let Some(kind) = ctx.headers.get("x-ms-file-file-type")?
        && !kind.eq_ignore_ascii_case("Regular")
    {
        return Err(Error::InvalidHeaderValue);
    }
    let length =
        file_length(&ctx.headers, "x-ms-content-length")?.ok_or(Error::MissingRequiredHeader)?;
    let protocol = ctx.app.store.share(ctx.share()?).await?.protocol;
    if protocol == Protocol::Nfs && ctx.headers.get("x-ms-file-permission")?.is_some() {
        return Err(Error::PermissionHeaderOnNfs);
    }
    if protocol == Protocol::Smb && ctx.headers.get("x-ms-mode")?.is_some() {
        return Err(Error::PosixHeaderOnSmb);
    }
    let node = ctx
        .app
        .store
        .create_file(
            ctx.live()?,
            ctx.target.path.clone(),
            NewFile {
                length,
                http: ctx.headers.http_properties()?.unwrap_or_default(),
                smb: ctx.headers.smb(true, &ctx.version)?,
                metadata: ctx.headers.metadata()?,
                posix: ctx.headers.posix()?,
            },
            ctx.lease_id()?,
        )
        .await?;
    with_node(StatusCode::CREATED, &node)
}
