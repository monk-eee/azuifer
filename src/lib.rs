//! Embeddable library and CLI wiring for Azuifer (ADR-0076).

mod account_guard;
mod admin;
mod admin_reset;
mod azurite_compat;
mod boot;
mod checkpoints;
mod commands;
mod config;
mod conformance;
mod error;
mod health;
mod host_guard;
mod host_reg;
#[cfg(test)]
mod hostile;
mod log_writer;
mod platform;
mod request_log;
mod seed;
mod seed_export;
mod serve_arty;
mod server;
mod store_guard;
mod telemetry;
mod test_server;

use crate::error::FromAnyhow as _;
use crate::error::Result;
use clap::{Parser, Subcommand};
use ohno::IntoAppError as _;

pub use azuifer_core::service::Service;
pub use config::{Config, Options};
pub use server::serve;
pub use test_server::TestServer;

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
        /// Override the configured admin URL.
        #[arg(long, env = "AZUIFER_ADMIN_URL")]
        admin_url: Option<String>,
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

/// Lets the process open as many files as its hard limit allows. Each upload holds a staging file
/// next to its socket, and some systems start a process with room for 256 (macOS) or 1,024
/// (Linux), which a client such as AzCopy with hundreds of connections would use up.
fn raise_open_file_limit() {
    #[cfg(unix)]
    if let Err(error) = rlimit::increase_nofile_limit(u64::MAX) {
        tracing::warn!(%error, "could not raise the open file limit");
    }
}

async fn run_serve(options: Options, shutdown_on_stdin_eof: bool) -> Result<()> {
    raise_open_file_limit();
    let config = azuifer_core::exec::spawn_blocking(move || Config::load(options))
        .await
        .into_app_err("configuration loading did not complete")??;
    server::serve(config, shutdown_on_stdin_eof).await
}

async fn run_azurite(
    mode: azurite_compat::AzuriteMode,
    args: impl IntoIterator<Item = std::ffi::OsString>,
) -> Result<()> {
    let mut sub_args = vec![std::ffi::OsString::from(mode.command_name())];
    sub_args.extend(args);
    let (options, shutdown_on_stdin_eof) = azurite_compat::parse_cli(mode, sub_args)
        .app()?
        .into_options_for(mode)
        .app()?;
    run_serve(options, shutdown_on_stdin_eof).await
}

/// Runs the `azuifer` command-line interface from the process arguments on Azuifer's runtime
/// (ADR-0082): `arty` workers on every core over a one-thread Tokio I/O reactor.
pub fn run() -> std::process::ExitCode {
    // Whoever started Azuifer may not read this pipe, so nothing here may wait for ever.
    let stderr = log_writer::LogWriter::start(std::io::stderr(), telemetry::LogFormat::Text);
    if let Ok(stderr) = &stderr {
        stderr.catch_panics();
    }
    let monitor = seismograph_monitor(Cli::try_parse().ok().as_ref());
    let outcome = boot::block_on(monitor, run_cli)
        .and_then(|outcome| outcome)
        .map_err(error::to_anyhow);
    let Err(error) = outcome else {
        return std::process::ExitCode::SUCCESS;
    };
    if let Ok(mut output) = stderr {
        let _ = std::io::Write::write_all(&mut output, format!("Error: {error:?}\n").as_bytes());
        output.flush();
    }
    std::process::ExitCode::FAILURE
}

/// Whether `--seismograph-monitor` (or `AZUIFER_SEISMOGRAPH_MONITOR`) asked for the runtime
/// monitor. It must be known before the runtime starts, so arguments that do not parse (which
/// [`run_cli`] then reports) leave it off. The Azurite drop-in commands take Azurite's flags, so
/// they read only the environment variable.
fn seismograph_monitor(cli: Option<&Cli>) -> bool {
    cli.and_then(|cli| cli.options.seismograph_monitor)
        .unwrap_or(false)
}

async fn run_cli() -> Result<()> {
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
        } => run_serve(cli.options, shutdown_on_stdin_eof).await,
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
        } => azuifer_core::exec::spawn_blocking(move || {
            commands::status(cli.options, admin_url, json, ready)
        })
        .await
        .into_app_err("status command did not complete")?,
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

#[cfg(test)]
mod tests {
    use super::*;

    fn monitor(args: &[&str]) -> bool {
        seismograph_monitor(Some(&Cli::try_parse_from(args).unwrap()))
    }

    #[test]
    fn the_seismograph_monitor_is_off_unless_requested() {
        assert!(!monitor(&["azuifer", "serve"]));
        assert!(!seismograph_monitor(None));
        assert!(monitor(&["azuifer", "--seismograph-monitor", "serve"]));
        assert!(monitor(&["azuifer", "serve", "--seismograph-monitor=true"]));
        assert!(!monitor(&[
            "azuifer",
            "serve",
            "--seismograph-monitor=false"
        ]));
        assert!(Cli::try_parse_from(["azuifer", "serve", "--seismograph-monitor=maybe"]).is_err());
    }
}
