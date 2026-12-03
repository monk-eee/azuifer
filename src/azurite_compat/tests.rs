use super::*;
use crate::config::{Config, Service};
use base64::{Engine as _, engine::general_purpose::STANDARD};

fn synthetic_key(byte: u8) -> String {
    STANDARD.encode([byte; 32])
}

fn parse(args: &[&str]) -> AzuriteCli {
    let mut full = vec![OsString::from("azuifer azurite")];
    full.extend(args.iter().map(OsString::from));
    AzuriteCli::try_parse_from(full).unwrap()
}

fn no_env(_: &str) -> Result<Option<String>> {
    Ok(None)
}

#[test]
fn azurite_accounts_parses_single_multiple_and_secondary_keys() {
    let (k1, k2, k3) = (synthetic_key(1), synthetic_key(2), synthetic_key(3));
    assert_eq!(parse_azurite_accounts("").unwrap(), None);
    assert_eq!(parse_azurite_accounts("   ").unwrap(), None);

    let single = parse_azurite_accounts(&format!("acct1:{k1}"))
        .unwrap()
        .unwrap();
    assert_eq!(single, vec![("acct1".into(), vec![k1.clone()])]);

    let multi = parse_azurite_accounts(&format!("acct1:{k1}:{k2};acct2:{k3}; "))
        .unwrap()
        .unwrap();
    assert_eq!(
        multi,
        vec![("acct1".into(), vec![k1, k2]), ("acct2".into(), vec![k3])]
    );
}

#[test]
fn azurite_accounts_rejects_malformed_and_duplicate_entries_without_leaking_keys() {
    let secret = "c2VjcmV0X21hdGVyaWFsX3Nob3VsZF9ub3RfbGVhaw==";
    for bad in [
        ";".to_owned(),
        ";;".to_owned(),
        "acct1".to_owned(),
        format!("acct1:{secret}:k2:k3"),
        format!(":{secret}"),
        "acct1:".to_owned(),
        format!("acct1:{secret}:"),
        format!("acct1::{secret}"),
        format!(";acct1:{secret}"),
        format!("acct1:{secret};;"),
        format!("acct1:{secret};;acct2:{secret}"),
        format!("acct1:{secret};acct1:{secret}"),
    ] {
        let err = format!("{:#}", parse_azurite_accounts(&bad).unwrap_err());
        assert!(
            !err.contains(secret),
            "error for `{bad}` leaked key material: {err}"
        );
    }

    // Through Config::load_with_env, invalid Base64, short keys, and invalid account names
    // must also be rejected cleanly without leaking the secret material.
    let bad_b64 = "not!valid!base64!secret";
    let short_key = STANDARD.encode([7u8; 16]);
    let ok_key = synthetic_key(9);
    for (accounts_env, expected_msg, secret_token) in [
        (format!("acct1:{bad_b64}"), "Base64", bad_b64),
        (
            format!("acct1:{short_key}"),
            "32 through 64",
            short_key.as_str(),
        ),
        (
            format!("Bad-Acct:{ok_key}"),
            "invalid account name",
            ok_key.as_str(),
        ),
    ] {
        let (options, _) = parse(&["--inMemoryPersistence"])
            .into_options_with_env(AzuriteMode::All, no_env)
            .unwrap();
        let err = format!(
            "{:#}",
            Config::load_with_env(options, |name| {
                Ok((name == "AZURITE_ACCOUNTS").then(|| accounts_env.clone()))
            })
            .err()
            .expect("expected config error")
        );
        assert!(err.contains(expected_msg), "{err}");
        assert!(!err.contains(secret_token), "secret leaked: {err}");
    }
}

#[test]
fn azurite_cli_maps_aspire_and_testcontainers_flags_to_config() {
    let cli = parse(&[
        "--blobHost",
        "0.0.0.0",
        "--blobPort",
        "11000",
        "--queueHost",
        "0.0.0.0",
        "--queuePort",
        "11001",
        "--tableHost",
        "localhost",
        "--tablePort",
        "11002",
        "--inMemoryPersistence",
        "--extentMemoryLimit",
        "128",
        "--loose",
        "--skipApiVersionCheck",
        "--silent",
        "--disableProductStyleUrl",
        "--disableTelemetry",
    ]);
    let (options, shutdown) = cli.into_options_with_env(AzuriteMode::All, no_env).unwrap();
    assert!(!shutdown);
    let config = Config::load_without_env_accounts(options).unwrap();
    assert_eq!(config.blob.to_string(), "0.0.0.0:11000");
    assert_eq!(config.queue.to_string(), "0.0.0.0:11001");
    assert_eq!(config.table.to_string(), "127.0.0.1:11002");
    assert_eq!(config.admin.to_string(), "127.0.0.1:10005");
    assert_eq!(config.location, None);
    assert_eq!(config.memory_limit, 128 * 1024 * 1024);
    assert!(config.disable_product_style_url);
    assert!(config.dev_key_on_non_loopback);
    assert_eq!(
        config.services.iter().copied().collect::<Vec<_>>(),
        vec![Service::Blob, Service::Queue, Service::Table]
    );
    assert_eq!(
        config.telemetry.level_filter(),
        tracing_subscriber::filter::LevelFilter::WARN
    );
}

#[test]
fn azurite_cli_enforces_flag_conflicts_tls_pairs_and_security_boundaries() {
    let refused = |args: &[&str]| {
        parse(args)
            .into_options_with_env(AzuriteMode::All, no_env)
            .err()
            .expect("expected refusal")
            .to_string()
    };

    // --inMemoryPersistence + --location rejected.
    let err = refused(&["--inMemoryPersistence", "-l", "/tmp/data"]);
    assert!(err.contains("--location"), "{err}");

    // --extentMemoryLimit without --inMemoryPersistence rejected, plus invalid numeric bounds.
    let err = refused(&["--extentMemoryLimit", "64"]);
    assert!(err.contains("--inMemoryPersistence"), "{err}");
    for bad_mb in ["0", "-1", "NaN", "inf", "1e-10", "16384.5"] {
        let arg = format!("--extentMemoryLimit={bad_mb}");
        let err = refused(&["--inMemoryPersistence", &arg]);
        assert!(err.contains("--extentMemoryLimit"), "{bad_mb}: {err}");
    }
    let (max_ok, _) = parse(&["--inMemoryPersistence", "--extentMemoryLimit", "16384"])
        .into_options_with_env(AzuriteMode::All, no_env)
        .unwrap();
    assert_eq!(max_ok.memory_limit, Some(MAX_MEMORY_LIMIT_BYTES));

    // Invalid host diagnostics name the exact flag.
    for flag in ["--blobHost", "--queueHost", "--tableHost"] {
        let err = refused(&[flag, "not-a-valid-host"]);
        assert!(err.contains(flag) && err.contains("localhost"), "{err}");
    }

    // TLS pair validation: missing --cert, PEM without --key, --key + --pwd conflict.
    assert!(refused(&["--key", "server.key"]).contains("--cert"));
    let secret = "super-secret-pfx-pass";
    let pwd_only = refused(&["--pwd", secret]);
    assert!(pwd_only.contains("--cert") && !pwd_only.contains(secret));
    assert!(refused(&["--cert", "server.pem"]).contains("PEM --cert requires --key"));
    let conflict = refused(&["--cert", "a.pfx", "--key", "a.key", "--pwd", secret]);
    assert!(conflict.contains("--key") && !conflict.contains(secret));

    // PFX/P12 auto-detection (passwordless and password-protected).
    for ext_path in ["server.pfx", "server.P12"] {
        let (opts, _) = parse(&["--cert", ext_path])
            .into_options_with_env(AzuriteMode::All, no_env)
            .unwrap();
        assert_eq!(opts.tls.pfx.as_deref(), Some(Path::new(ext_path)));
        assert_eq!(opts.tls.pfx_password, None);
    }
    let (opts, _) = parse(&["--cert", "bundle.dat", "--pwd", "pass", "--oauth", "basic"])
        .into_options_with_env(AzuriteMode::All, no_env)
        .unwrap();
    assert_eq!(opts.tls.pfx.as_deref(), Some(Path::new("bundle.dat")));
    assert_eq!(opts.tls.pfx_password.as_deref(), Some("pass"));
    assert_eq!(opts.oauth.mode, Some(oauth::Mode::Basic));

    // OAuth validation: missing --cert, unsupported mode, and non-loopback refusal in Config.
    assert!(refused(&["--oauth", "basic"]).contains("--cert"));
    assert!(refused(&["--oauth", "strict"]).contains("unsupported --oauth"));
    let dir = tempfile::tempdir().unwrap();
    let cert_file = dir.path().join("server.pem");
    let key_file = dir.path().join("server.key");
    std::fs::write(&cert_file, b"placeholder").unwrap();
    std::fs::write(&key_file, b"placeholder").unwrap();
    let (non_loopback_oauth, _) = parse(&[
        "--blobHost",
        "0.0.0.0",
        "--cert",
        cert_file.to_str().unwrap(),
        "--key",
        key_file.to_str().unwrap(),
        "--oauth",
        "basic",
        "--inMemoryPersistence",
    ])
    .into_options_with_env(AzuriteMode::All, no_env)
    .unwrap();
    let err = format!(
        "{:#}",
        Config::load_without_env_accounts(non_loopback_oauth)
            .err()
            .expect("non-loopback --oauth basic must fail")
    );
    assert!(err.contains("loopback"), "{err}");

    // Conflicting service host/port combinations fail cleanly in Config::load.
    for args in [
        &["--blobPort", "10001", "--queuePort", "10001"][..],
        &[
            "--blobHost",
            "0.0.0.0",
            "--blobPort",
            "10000",
            "--queueHost",
            "127.0.0.1",
            "--queuePort",
            "10000",
        ][..],
    ] {
        let (opts, _) = parse(args)
            .into_options_with_env(AzuriteMode::All, no_env)
            .unwrap();
        let err = format!(
            "{:#}",
            Config::load_without_env_accounts(opts)
                .err()
                .expect("port conflict must fail")
        );
        assert!(err.contains("ports must differ"), "{err}");
    }

    // AZURITE_DB rejected cleanly; invalid AZUIFER_ADMIN_PORT rejected cleanly.
    let err = parse(&[])
        .into_options_with_env(AzuriteMode::All, |name| {
            Ok((name == "AZURITE_DB").then(|| "mssql://host/db".to_owned()))
        })
        .err()
        .expect("expected refusal")
        .to_string();
    assert!(err.contains("AZURITE_DB"), "{err}");

    let err = parse(&[])
        .into_options_with_env(AzuriteMode::All, |name| {
            Ok((name == "AZUIFER_ADMIN_PORT").then(|| "not-a-port".to_owned()))
        })
        .err()
        .expect("expected refusal")
        .to_string();
    assert!(err.contains("AZUIFER_ADMIN_PORT"), "{err}");

    // Unknown flags rejected by clap.
    assert!(AzuriteCli::try_parse_from(["azuifer azurite", "--bogusFlag"]).is_err());
}

#[test]
fn drop_in_prometheus_env_overrides_toml_and_rejects_invalid_values() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("azuifer.toml");
    std::fs::write(&config, "prometheus = true\n").unwrap();
    let resolve = |value: &str| {
        let (options, _) = parse(&[]).into_options_with_env(AzuriteMode::All, |name| {
            Ok(match name {
                "AZUIFER_CONFIG" => Some(config.to_str().unwrap().to_owned()),
                "AZUIFER_PROMETHEUS" => Some(value.to_owned()),
                _ => None,
            })
        })?;
        Config::load_without_env_accounts(options).map(|config| config.telemetry.prometheus)
    };
    assert!(
        resolve("   ").unwrap(),
        "blank env must preserve the TOML setting"
    );
    assert!(!resolve("false").unwrap());
    assert!(
        resolve("invalid")
            .unwrap_err()
            .to_string()
            .contains("AZUIFER_PROMETHEUS")
    );
}

#[test]
fn azurite_cli_maps_debug_log_ipv6_admin_port_and_short_flags() {
    let dir = tempfile::tempdir().unwrap();
    let log_path = dir.path().join("debug.log");
    let (options, _) = parse(&[
        "-L",
        "-s",
        "-d",
        log_path.to_str().unwrap(),
        "-l",
        dir.path().to_str().unwrap(),
        "--blobPort",
        "0",
        "--queuePort",
        "0",
        "--tablePort",
        "0",
    ])
    .into_options_with_env(AzuriteMode::All, no_env)
    .unwrap();
    let config = Config::load_without_env_accounts(options).unwrap();
    assert_eq!(config.admin.port(), 0);
    assert_eq!(
        config.telemetry.level_filter(),
        tracing_subscriber::filter::LevelFilter::DEBUG
    );
    assert_eq!(config.location.as_deref(), Some(dir.path()));

    // --debug with no path followed by another flag enables stderr DEBUG logging without a file.
    let (no_file_debug, _) = parse(&["--debug", "--loose", "--inMemoryPersistence"])
        .into_options_with_env(AzuriteMode::All, no_env)
        .unwrap();
    assert!(no_file_debug.telemetry.debug);
    assert_eq!(no_file_debug.telemetry.log_file, None);

    // All-IPv6 services bind admin on [::1], and explicit AZUIFER_ADMIN_PORT overrides default.
    let (v6, _) = parse(&[
        "--blobHost",
        "::1",
        "--queueHost",
        "::1",
        "--tableHost",
        "::1",
        "--inMemoryPersistence",
    ])
    .into_options_with_env(AzuriteMode::All, |name| {
        Ok((name == "AZUIFER_ADMIN_PORT").then(|| "19005".to_owned()))
    })
    .unwrap();
    let v6_cfg = Config::load_without_env_accounts(v6).unwrap();
    assert_eq!(v6_cfg.admin.to_string(), "[::1]:19005");
}

#[test]
fn single_service_azurite_modes_scope_services_and_reject_other_service_flags() {
    assert_eq!(
        AzuriteMode::from_subcommand(OsStr::new("azurite")),
        Some(AzuriteMode::All)
    );
    assert_eq!(
        AzuriteMode::from_subcommand(OsStr::new("azurite-blob")),
        Some(AzuriteMode::Blob)
    );
    assert_eq!(
        AzuriteMode::from_subcommand(OsStr::new("azurite-queue")),
        Some(AzuriteMode::Queue)
    );
    assert_eq!(
        AzuriteMode::from_subcommand(OsStr::new("azurite-table")),
        Some(AzuriteMode::Table)
    );
    assert_eq!(AzuriteMode::from_subcommand(OsStr::new("serve")), None);

    let parsed = parse_cli(
        AzuriteMode::Blob,
        [OsString::from("azurite-blob"), OsString::from("--loose")],
    )
    .unwrap();
    assert!(parsed.loose);

    for (mode, expected_service, ok_args, bad_flags) in [
        (
            AzuriteMode::Blob,
            Service::Blob,
            &[
                "--blobHost",
                "0.0.0.0",
                "--blobPort",
                "0",
                "--inMemoryPersistence",
            ][..],
            &[
                ("--queueHost", "0.0.0.0"),
                ("--queuePort", "10001"),
                ("--tableHost", "0.0.0.0"),
                ("--tablePort", "10002"),
            ][..],
        ),
        (
            AzuriteMode::Queue,
            Service::Queue,
            &[
                "--queueHost",
                "0.0.0.0",
                "--queuePort",
                "0",
                "--inMemoryPersistence",
            ][..],
            &[
                ("--blobHost", "0.0.0.0"),
                ("--blobPort", "10000"),
                ("--tableHost", "0.0.0.0"),
                ("--tablePort", "10002"),
            ][..],
        ),
        (
            AzuriteMode::Table,
            Service::Table,
            &[
                "--tableHost",
                "0.0.0.0",
                "--tablePort",
                "0",
                "--inMemoryPersistence",
            ][..],
            &[
                ("--blobHost", "0.0.0.0"),
                ("--blobPort", "10000"),
                ("--queueHost", "0.0.0.0"),
                ("--queuePort", "10001"),
            ][..],
        ),
    ] {
        let (options, _) = parse(ok_args).into_options_with_env(mode, no_env).unwrap();
        let config = Config::load_without_env_accounts(options).unwrap();
        assert_eq!(
            config.services.iter().copied().collect::<Vec<_>>(),
            vec![expected_service]
        );
        assert_eq!(config.admin.port(), 0);
        assert!(config.admin.ip().is_loopback());
        assert!(config.dev_key_on_non_loopback);

        for &(bad_flag, val) in bad_flags {
            let err = parse(&[bad_flag, val])
                .into_options_with_env(mode, no_env)
                .err()
                .expect("mismatched flag must fail")
                .to_string();
            assert!(
                err.contains(bad_flag) && err.contains(mode.command_name()),
                "{err}"
            );
        }
    }
}

#[test]
fn azurite_cli_treats_blank_optional_env_vars_as_unset() {
    let (options, _) = parse(&["--inMemoryPersistence"])
        .into_options_with_env(AzuriteMode::All, |name| {
            Ok(match name {
                "AZUIFER_ADMIN_PORT" | "AZUIFER_SERVICES" | "AZUIFER_CONFIG"
                | "AZUIFER_LOCATION" | "AZURITE_DB" => Some("   ".to_owned()),
                _ => None,
            })
        })
        .expect("blank optional env vars must fall back to defaults");
    let config = Config::load_without_env_accounts(options).unwrap();
    assert_eq!(config.admin.port(), 10005);
    assert!(!config.admin_reset);
    assert_eq!(
        config.services.iter().copied().collect::<Vec<_>>(),
        vec![Service::Blob, Service::Queue, Service::Table]
    );

    let (enabled, _) = parse(&["--inMemoryPersistence"])
        .into_options_with_env(AzuriteMode::All, |name| {
            Ok((name == "AZUIFER_ADMIN_RESET").then(|| "true".to_owned()))
        })
        .unwrap();
    assert!(
        Config::load_without_env_accounts(enabled)
            .unwrap()
            .admin_reset
    );

    let err = parse(&["--inMemoryPersistence"])
        .into_options_with_env(AzuriteMode::All, |name| {
            Ok((name == "AZUIFER_ADMIN_RESET").then(|| "maybe".to_owned()))
        })
        .err()
        .expect("invalid AZUIFER_ADMIN_RESET must fail")
        .to_string();
    assert!(err.contains("AZUIFER_ADMIN_RESET"), "{err}");
}

#[test]
fn with_dfs_and_with_files_add_the_extra_services_and_inherit_the_blob_host() {
    let blob_only = |args: &[&str]| {
        let (options, _) = parse(args)
            .into_options_with_env(AzuriteMode::All, no_env)
            .unwrap();
        Config::load_without_env_accounts(options).unwrap()
    };

    // Bare `azuifer azurite` still runs only Blob, Queue and Table.
    let bare = blob_only(&["--inMemoryPersistence"]);
    assert!(!bare.services.contains(&Service::Dfs));
    assert!(!bare.services.contains(&Service::File));

    let both = blob_only(&["--blobHost", "0.0.0.0", "--with-dfs", "--with-files"]);
    for service in [
        Service::Blob,
        Service::Queue,
        Service::Table,
        Service::Dfs,
        Service::File,
    ] {
        assert!(both.services.contains(&service), "{service:?}");
    }
    assert_eq!(
        both.dfs.to_string(),
        "0.0.0.0:10003",
        "host from --blobHost, default port"
    );
    assert_eq!(both.file.to_string(), "0.0.0.0:10004");

    let moved = blob_only(&[
        "--with-dfs",
        "--dfsHost",
        "localhost",
        "--dfsPort",
        "20003",
        "--with-files",
        "--filesPort",
        "20004",
    ]);
    assert_eq!(moved.dfs.to_string(), "127.0.0.1:20003");
    assert_eq!(moved.file.to_string(), "127.0.0.1:20004");

    // `--blobPort 0` keeps the extension services ephemeral too, like the other services.
    let ephemeral = blob_only(&["--blobPort", "0", "--with-dfs", "--with-files"]);
    assert_eq!((ephemeral.dfs.port(), ephemeral.file.port()), (0, 0));
}

#[test]
fn the_extension_flags_are_refused_where_they_make_no_sense() {
    for mode in [AzuriteMode::Blob, AzuriteMode::Queue, AzuriteMode::Table] {
        for flag in [
            vec!["--with-dfs"],
            vec!["--with-files"],
            vec!["--dfsPort", "1"],
            vec!["--filesHost", "127.0.0.1"],
        ] {
            let err = parse(&flag)
                .into_options_with_env(mode, no_env)
                .err()
                .unwrap_or_else(|| panic!("{flag:?} accepted by {mode:?}"))
                .to_string();
            assert!(
                err.contains(flag[0]) && err.contains("azuifer azurite"),
                "{err}"
            );
        }
    }
    for (flags, wanted) in [
        (
            vec!["--dfsHost", "127.0.0.1"],
            "--dfsHost requires --with-dfs",
        ),
        (vec!["--dfsPort", "1"], "--dfsPort requires --with-dfs"),
        (
            vec!["--filesHost", "127.0.0.1"],
            "--filesHost requires --with-files",
        ),
        (
            vec!["--filesPort", "1"],
            "--filesPort requires --with-files",
        ),
        (
            vec!["--with-dfs", "--dfsHost", "not-a-host"],
            "--dfsHost must be an IP address",
        ),
    ] {
        let err = parse(&flags)
            .into_options_with_env(AzuriteMode::All, no_env)
            .err()
            .unwrap_or_else(|| panic!("{flags:?} accepted"))
            .to_string();
        assert!(err.contains(wanted), "{flags:?}: {err}");
    }
}

#[test]
fn with_extensions_does_not_repeat_a_service_the_environment_already_lists() {
    assert_eq!(
        with_extensions("blob,queue".into(), true, true),
        "blob,queue,dfs,file"
    );
    assert_eq!(
        with_extensions("blob,dfs".into(), true, true),
        "blob,dfs,file"
    );
    assert_eq!(with_extensions("blob".into(), false, false), "blob");
}
