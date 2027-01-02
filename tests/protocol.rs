//! Consolidated protocol and HTTP service integration test binary (ADR-0077).

mod common;

#[path = "protocol/addressing_http.rs"]
mod addressing_http;
#[path = "protocol/azcopy_regressions_http.rs"]
mod azcopy_regressions_http;
#[path = "protocol/blob3_http.rs"]
mod blob3_http;
#[path = "protocol/blob_create_sas_http.rs"]
mod blob_create_sas_http;
#[path = "protocol/blob_encryption_http.rs"]
mod blob_encryption_http;
#[path = "protocol/blob_events_http.rs"]
mod blob_events_http;
#[path = "protocol/blob_http.rs"]
mod blob_http;
#[path = "protocol/blob_page_append_http.rs"]
mod blob_page_append_http;
#[path = "protocol/blob_versions_http.rs"]
mod blob_versions_http;
#[path = "protocol/dfs_cross_http.rs"]
mod dfs_cross_http;
#[path = "protocol/dfs_http.rs"]
mod dfs_http;
#[path = "protocol/files_http.rs"]
mod files_http;
#[path = "protocol/files_nfs_http.rs"]
mod files_nfs_http;
#[path = "protocol/files_ops_edge_http.rs"]
mod files_ops_edge_http;
#[path = "protocol/files_snapshot_xml_http.rs"]
mod files_snapshot_xml_http;
#[path = "protocol/query_batch_coverage_http.rs"]
mod query_batch_coverage_http;
#[path = "protocol/queue_http.rs"]
mod queue_http;
#[path = "protocol/table_http.rs"]
mod table_http;
#[path = "protocol/test_server_http.rs"]
mod test_server_http;
