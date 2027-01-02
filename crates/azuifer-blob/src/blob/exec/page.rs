//! Executes page and append blob operations and maps their outcomes to responses.

use super::{Context, Written, copy_write, publish, read_source};
use crate::{
    blob::app::App,
    blob::copy::Resolved,
    blob::page::{MAX_APPEND_BLOCK_BYTES, MAX_WRITE_BYTES, PageOperation},
    domain::{BlobInfo, BlobWrite},
    events::EventType,
    protocol::SourceRequest,
    respond::{entity_headers, entity_response, set, write_response},
    store::{Appended, PageRanges, PageWritten},
};
use axum::{body::Body, http::StatusCode, response::Response};
use azuifer_core::checksum::Hasher;
use azuifer_core::domain::{BlobKey, Error, Result};
use azuifer_core::wire::Xml;

pub(super) async fn execute(
    app: &App,
    operation: PageOperation,
    body: Body,
    ctx: &Context<'_>,
) -> Result<Response> {
    let store = &app.store;
    match operation {
        PageOperation::Create(key, mut options, creation) => {
            options.create_only = !ctx.credentials.allows_overwrite();
            let content_type = options.headers.content_type.clone();
            let kind = creation.kind();
            let length = match &creation {
                crate::blob::page::Creation::Page { length, .. } => *length,
                crate::blob::page::Creation::Append => 0,
            };
            let (entity, encryption) = store.create_paged(key.clone(), options, creation).await?;
            publish(
                app,
                ctx,
                EventType::BlobCreated,
                "PutBlob",
                &key,
                Written {
                    entity: Some(&entity),
                    content_type,
                    length: Some(length),
                    kind,
                },
            );
            encrypted(entity_response(StatusCode::CREATED, entity)?, &encryption)
        }
        PageOperation::PutPage(key, write, Some(options)) => {
            let digests = Hasher::declared(options.checksum);
            let upload = store
                .receive(body, &options, digests, app.config.upload_idle)
                .await?;
            let checksum = upload.checksums.response(options.checksum);
            let written = store.put_page(key, write, Some(upload)).await?;
            page_written(written, Some(checksum))
        }
        PageOperation::PutPage(key, write, None) => {
            page_written(store.put_page(key, write, None).await?, None)
        }
        PageOperation::PutPageFromUrl(key, write, request) => {
            if write.range.end - write.range.start > MAX_WRITE_BYTES {
                return Err(Error::TooLarge);
            }
            let declared = request.checksum;
            let (source, _) =
                read_source(app, ctx, request)
                    .await
                    .map_err(|error| match error {
                        Error::InvalidRange(_) => Error::CopySourceRange,
                        other => other,
                    })?;
            let checksum = source.upload.checksums.source_response(declared);
            let written = store.put_page(key, write, Some(source.upload)).await?;
            page_written(written, Some(checksum))
        }
        PageOperation::PageRanges(key, query) => {
            let paged = query.limit.is_some() || query.marker.is_some();
            page_list(store.page_ranges(key, query).await?, paged)
        }
        PageOperation::AppendBlock(key, write, options) => {
            let digests = Hasher::declared(options.checksum);
            let upload = store
                .receive(body, &options, digests, app.config.upload_idle)
                .await?;
            let checksum = upload.checksums.response(options.checksum);
            appended(store.append_block(key, write, upload).await?, checksum)
        }
        PageOperation::AppendBlockFromUrl(key, write, request) => {
            let declared = request.checksum;
            let (source, _) = read_source(app, ctx, request).await?;
            if source.upload.len() == 0 || source.upload.len() > MAX_APPEND_BLOCK_BYTES {
                return Err(Error::InvalidHeader);
            }
            let checksum = source.upload.checksums.source_response(declared);
            appended(
                store.append_block(key, write, source.upload).await?,
                checksum,
            )
        }
        PageOperation::Seal(key, write) => {
            let entity = store.seal_blob(key, write).await?;
            let mut response = entity_response(StatusCode::OK, entity)?;
            set(response.headers_mut(), "x-ms-blob-sealed", "true")?;
            Ok(response)
        }
    }
}

/// Copy Blob of a page or append blob shares the source's extents. Returns `None`
/// when the source is a block blob, which the caller copies by content.
pub(super) async fn copy_ranges(
    app: &App,
    ctx: &Context<'_>,
    key: &BlobKey,
    options: &BlobWrite,
    source: &Resolved,
    request: &SourceRequest,
) -> Result<Option<Response>> {
    let choices = (request.replace_metadata, request.copy_tags);
    let display = source.display.clone();
    let options = options.clone();
    let copied = app
        .store
        .copy_ranges(
            source.key.clone(),
            source.selector,
            request.guard.clone(),
            key.clone(),
            request.seal,
            move |info: &BlobInfo| copy_write(options, info, choices, display),
        )
        .await?;
    let Some(copied) = copied else {
        return Ok(None);
    };
    publish(
        app,
        ctx,
        EventType::BlobCreated,
        "CopyBlob",
        key,
        Written {
            entity: Some(&copied.entity),
            content_type: copied.content_type,
            length: Some(copied.length),
            kind: copied.kind,
        },
    );
    let mut response = entity_response(StatusCode::ACCEPTED, copied.entity)?;
    set(response.headers_mut(), "x-ms-copy-id", &copied.copy_id)?;
    set(response.headers_mut(), "x-ms-copy-status", "success")?;
    crate::blob::encryption::insert_encryption_identity(response.headers_mut(), &copied.encryption);
    Ok(Some(response))
}

fn encrypted(
    mut response: Response,
    encryption: &crate::blob::encryption::BlobEncryption,
) -> Result<Response> {
    crate::blob::encryption::write_response_headers(response.headers_mut(), encryption);
    Ok(response)
}

fn page_written(
    written: PageWritten,
    checksum: Option<(&'static str, String)>,
) -> Result<Response> {
    let mut response = entity_response(StatusCode::CREATED, written.entity)?;
    set(
        response.headers_mut(),
        "x-ms-blob-sequence-number",
        &written.sequence.to_string(),
    )?;
    match checksum {
        Some(checksum) => write_response(response, checksum, &written.encryption),
        None => encrypted(response, &written.encryption),
    }
}

fn appended(appended: Appended, checksum: (&'static str, String)) -> Result<Response> {
    let Appended {
        entity,
        offset,
        committed,
        encryption,
    } = appended;
    let mut response = entity_response(StatusCode::CREATED, entity)?;
    set(
        response.headers_mut(),
        "x-ms-blob-append-offset",
        &offset.to_string(),
    )?;
    set(
        response.headers_mut(),
        "x-ms-blob-committed-block-count",
        &committed.to_string(),
    )?;
    write_response(response, checksum, &encryption)
}

fn page_list(list: PageRanges, paged: bool) -> Result<Response> {
    let mut xml = Xml::root("PageList", &[]);
    // A diff lists changed and cleared ranges together, in offset order.
    let mut entries: Vec<(&std::ops::Range<u64>, &str)> = list
        .ranges
        .iter()
        .map(|range| (range, "PageRange"))
        .chain(list.cleared.iter().map(|range| (range, "ClearRange")))
        .collect();
    entries.sort_by_key(|(range, _)| range.start);
    for (range, tag) in entries {
        xml.open(tag);
        xml.element("Start", &range.start.to_string());
        xml.element("End", &(range.end - 1).to_string());
        xml.close(tag);
    }
    if paged {
        xml.element(
            "NextMarker",
            &list.next.map(|next| next.to_string()).unwrap_or_default(),
        );
    }
    let mut response = xml.finish("PageList", StatusCode::OK);
    entity_headers(response.headers_mut(), list.entity)?;
    set(
        response.headers_mut(),
        "x-ms-blob-content-length",
        &list.length.to_string(),
    )?;
    Ok(response)
}
