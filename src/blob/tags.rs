//! Blob index tags HTTP handlers (ADR-0019); pure tag types and filter parser
//! live in `azuifer_core::tags`.

use crate::{
    blob, blob::app::App, blob::exec::Context, protocol::Operation, respond::empty,
    store::TaggedBlob,
};
use axum::{body::Body, http::StatusCode, response::Response};
use azuifer_core::{
    domain::{PageRequest, Result},
    wire::Xml,
};

pub(crate) use azuifer_core::tags::{
    TagFilter, Tags, Term, from_header, from_xml, tags_response, validate, write_tag_set,
};

fn find_response(
    endpoint: &str,
    filter: &TagFilter,
    page: &PageRequest,
    items: Vec<(String, TaggedBlob)>,
    next: &str,
) -> Response {
    let mut xml = Xml::root("EnumerationResults", &[("ServiceEndpoint", endpoint)]);
    if let Some(marker) = page.marker() {
        xml.element("Marker", &marker);
    }
    xml.element("Where", &filter.text);
    if page.limit_given {
        xml.element("MaxResults", &page.limit.to_string());
    }
    xml.open("Blobs");
    for (_, blob) in items {
        xml.open("Blob");
        xml.element("Name", &blob.name);
        xml.element("ContainerName", &blob.container);
        xml.open("Tags");
        write_tag_set(&mut xml, &blob.tags);
        xml.close("Tags");
        xml.close("Blob");
    }
    xml.close("Blobs");
    xml.element("NextMarker", next);
    xml.finish("EnumerationResults", StatusCode::OK)
}

/// Runs the tag operations and forwards Submit Batch.
pub(crate) async fn execute(
    app: &App,
    op: Operation,
    body: Body,
    ctx: &Context<'_>,
) -> Result<Response> {
    match op {
        Operation::SetBlobTags(key, version, options, guard) => {
            let (bytes, _) = blob::exec::read_bounded(app, body, &options).await?;
            let tags = from_xml(&bytes)?;
            app.store.set_blob_tags(key, version, tags, guard).await?;
            Ok(empty(StatusCode::NO_CONTENT))
        }
        Operation::GetBlobTags(key, version, guard) => {
            let tags = app.store.blob_tags(key, version, guard).await?;
            Ok(tags_response(&tags))
        }
        Operation::FindBlobs(account, scope, filter, page) => {
            let endpoint = blob::exec::storage_endpoint(app, account.as_str());
            let found = app
                .store
                .find_blobs_by_tags(account, scope, filter.clone(), page.clone())
                .await?;
            Ok(find_response(
                &endpoint,
                &filter,
                &page,
                found.items,
                &found.next,
            ))
        }
        other => blob::batch::execute(app, other, body, ctx).await,
    }
}
