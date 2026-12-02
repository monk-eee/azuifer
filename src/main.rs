mod account_guard;
mod acl;
mod address;
mod admin;
mod admin_reset;
mod auth;
mod azurite_compat;
mod blob_auth;
mod blob_batch;
mod blob_copy;
mod blob_encryption;
mod blob_exec;
mod blob_expiry;
mod blob_external;
mod blob_hns;
mod blob_immutability;
mod blob_lifecycle;
mod blob_page;
mod blob_query;
mod blob_sas;
mod blob_snapshot;
mod blob_tags;
mod blob_web;
mod checkpoints;
mod checksum;
mod clock;
mod commands;
mod compat;
mod conditions;
mod config;
mod conformance;
mod copy_state;
mod cors;
mod delegation;
mod dfs;
mod domain;
mod extent_readers;
mod faults;
mod files;
#[cfg(test)]
mod hostile;
mod jwt;
mod lease;
mod metrics;
mod oauth;
mod posix;
mod privacy;
#[cfg(test)]
mod prng;
mod protocol;
mod queue;
mod ranges;
mod redact;
mod request_log;
mod respond;
mod runtime_metrics;
mod sas;
mod seed;
mod seed_export;
mod server;
mod service_props;
mod sqlite;
mod stamp;
mod store;
mod table;
mod telemetry;
mod tls;
mod versions;
mod wire;
mod xml_tree;

use anyhow::{Context as _, Result};
use clap::{Parser, Subcommand};
use config::{Config, Options};

#[derive(Parser)]
#[command(
    name = "azuifer",
    version,
    about = "Local Azure Storage data-plane emulator"
)]
struct Cli {
    #[command(flatten)]
    options: Options,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Serve {
        /// Gracefully stop when the supervising process closes standard input.
        #[arg(long)]
        shutdown_on_stdin_eof: bool,
    },
    /// Run in Azurite drop-in compatibility mode (Blob, Queue, and Table; ADR-0061).
    Azurite {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, hide = true)]
        args: Vec<std::ffi::OsString>,
    },
    /// Run Blob only with Azurite-compatible CLI flags (ADR-0061).
    #[command(name = "azurite-blob")]
    AzuriteBlob {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, hide = true)]
        args: Vec<std::ffi::OsString>,
    },
    /// Run Queue only with Azurite-compatible CLI flags (ADR-0061).
    #[command(name = "azurite-queue")]
    AzuriteQueue {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, hide = true)]
        args: Vec<std::ffi::OsString>,
    },
    /// Run Table only with Azurite-compatible CLI flags (ADR-0061).
    #[command(name = "azurite-table")]
    AzuriteTable {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, hide = true)]
        args: Vec<std::ffi::OsString>,
    },
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// Show the status of a running instance.
    Status {
        #[arg(
            long,
            env = "AZUIFER_ADMIN_URL",
            default_value = "http://127.0.0.1:10005"
        )]
        admin_url: String,
        /// Print the raw JSON from the admin `/status` endpoint.
        #[arg(long, conflicts_with = "ready")]
        json: bool,
        /// Exit successfully only when the readiness endpoint reports ready; prints nothing.
        #[arg(long)]
        ready: bool,
    },
    /// Write a commented starter `azuifer.toml` (ADR-0065).
    Init {
        /// Where to write the file; `-` writes it to standard output.
        #[arg(long, value_name = "PATH", default_value_os_t = commands::default_init_out())]
        out: std::path::PathBuf,
        /// Replace the file if it exists.
        #[arg(long)]
        force: bool,
        /// Declare `devstoreaccount1` with a hierarchical namespace (Data Lake).
        #[arg(long)]
        hns: bool,
        /// Declare `devstoreaccount1` with Blob versioning.
        #[arg(long)]
        versioning: bool,
        /// Add one starter container, queue, table and share to `devstoreaccount1`.
        #[arg(long)]
        seed: bool,
    },
    /// Diagnose configuration, ports, and the data directory.
    Doctor,
    /// Delete all emulator state under the storage location.
    Reset {
        /// Confirm the deletion.
        #[arg(long)]
        yes: bool,
    },
    Conformance {
        #[command(subcommand)]
        command: ConformanceCommand,
    },
    /// Move seed data in and out of a data directory (ADR-0073).
    Seed {
        #[command(subcommand)]
        command: SeedCommand,
    },
}

#[derive(Subcommand)]
enum SeedCommand {
    /// Write the data under `--location` as an `azuifer.toml` seed bundle.
    Export {
        /// The bundle directory to create: `azuifer.toml` and `fixtures/`.
        #[arg(long, value_name = "DIR")]
        out: std::path::PathBuf,
        /// Replace `azuifer.toml` and `fixtures/` in a bundle directory that is not empty.
        #[arg(long)]
        force: bool,
        /// Export only this account (repeatable); the default is every configured account.
        #[arg(long = "account", value_name = "NAME")]
        accounts: Vec<String>,
        /// Copy the configured account keys into the bundle instead of a placeholder.
        #[arg(long)]
        include_keys: bool,
    },
}

#[derive(Subcommand)]
enum ConfigCommand {
    Validate,
}

#[derive(Subcommand)]
enum ConformanceCommand {
    Export {
        #[arg(long, value_enum, default_value = "json")]
        format: conformance::Format,
    },
}

async fn serve(options: Options, shutdown_on_stdin_eof: bool) -> Result<()> {
    let config = tokio::task::spawn_blocking(move || Config::load(options))
        .await
        .context("configuration loading did not complete")??;
    server::serve(config, shutdown_on_stdin_eof).await
}

async fn run_azurite(
    mode: azurite_compat::AzuriteMode,
    args: impl IntoIterator<Item = std::ffi::OsString>,
) -> Result<()> {
    let mut sub_args = vec![std::ffi::OsString::from(mode.command_name())];
    sub_args.extend(args);
    let (options, shutdown_on_stdin_eof) =
        azurite_compat::parse_cli(mode, sub_args)?.into_options_for(mode)?;
    serve(options, shutdown_on_stdin_eof).await
}

#[tokio::main]
async fn main() -> Result<()> {
    // Dispatch `azuifer azurite[-blob|-queue|-table] ...` directly so Azurite's
    // `--location` and `--oauth` flags never collide with Azuifer's global options
    // and `--help`/`-v` match Azurite.
    let raw_args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    if let Some(mode) = raw_args
        .get(1)
        .and_then(|arg| azurite_compat::AzuriteMode::from_subcommand(arg))
    {
        return run_azurite(mode, raw_args.into_iter().skip(2)).await;
    }

    let cli = Cli::parse();
    match cli.command {
        Command::Serve {
            shutdown_on_stdin_eof,
        } => serve(cli.options, shutdown_on_stdin_eof).await,
        Command::Azurite { args } => run_azurite(azurite_compat::AzuriteMode::All, args).await,
        Command::AzuriteBlob { args } => run_azurite(azurite_compat::AzuriteMode::Blob, args).await,
        Command::AzuriteQueue { args } => {
            run_azurite(azurite_compat::AzuriteMode::Queue, args).await
        }
        Command::AzuriteTable { args } => {
            run_azurite(azurite_compat::AzuriteMode::Table, args).await
        }
        Command::Status {
            admin_url,
            json,
            ready,
        } => commands::status(&admin_url, json, ready),
        Command::Init {
            out,
            force,
            hns,
            versioning,
            seed,
        } => commands::init(
            &out,
            force,
            commands::InitChoices {
                hns,
                versioning,
                seed,
            },
        ),
        Command::Doctor => commands::doctor(cli.options),
        Command::Reset { yes } => commands::reset(&Config::load(cli.options)?, yes),
        Command::Config {
            command: ConfigCommand::Validate,
        } => {
            Config::load(cli.options)?;
            println!("Configuration is valid.");
            Ok(())
        }
        Command::Seed {
            command:
                SeedCommand::Export {
                    out,
                    force,
                    accounts,
                    include_keys,
                },
        } => {
            seed_export::export(
                cli.options,
                seed_export::Args {
                    out,
                    force,
                    accounts,
                    include_keys,
                },
            )
            .await
        }
        Command::Conformance {
            command: ConformanceCommand::Export { format },
        } => conformance::export(format, &cli.options.compat_policy()?),
    }
}
