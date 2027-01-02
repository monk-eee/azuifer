//! Consolidated CLI, runtime, durability, networking, and ops integration test binary (ADR-0077).

mod common;

#[path = "runtime/cli_commands.rs"]
mod cli_commands;
#[path = "runtime/concurrency_durability_http.rs"]
mod concurrency_durability_http;
#[path = "runtime/ipv6_http.rs"]
mod ipv6_http;
#[path = "runtime/ops_http.rs"]
mod ops_http;
#[path = "runtime/private_files_http.rs"]
mod private_files_http;
#[path = "runtime/real_world_clients_http.rs"]
mod real_world_clients_http;
#[path = "runtime/seed_export_http.rs"]
mod seed_export_http;
#[path = "runtime/service_concurrency_auth_http.rs"]
mod service_concurrency_auth_http;
#[path = "runtime/services.rs"]
mod services;
#[path = "runtime/shared_clock_http.rs"]
mod shared_clock_http;
#[path = "runtime/table_seed_restart_http.rs"]
mod table_seed_restart_http;
#[path = "runtime/upgrade_corruption_http.rs"]
mod upgrade_corruption_http;
#[cfg(windows)]
#[path = "runtime/version_resource.rs"]
mod version_resource;
