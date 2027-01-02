use super::accounts::build_accounts;
use super::*;
use base64::{Engine as _, engine::general_purpose::STANDARD};

fn key(byte: u8) -> String {
    STANDARD.encode([byte; 32])
}

fn accounts(toml: &str) -> Result<Accounts> {
    let file: FileConfig = toml::from_str(toml).unwrap();
    build_accounts(file.accounts, true, false, &mut no_fixtures())
}

fn no_fixtures() -> crate::seed::FixtureInputs {
    crate::seed::FixtureInputs::new(Path::new("."), &0.into())
}

fn name(text: &str) -> AccountName {
    AccountName::parse(text).unwrap()
}

#[test]
fn an_account_with_only_a_name_and_keys_keeps_every_default() {
    let parsed = accounts(&format!(
        "[[accounts]]\nname = \"plain\"\nkeys = [\"{}\"]\n",
        key(1)
    ))
    .unwrap();
    assert!(parsed.keys.contains_key(&name("plain")));
    assert!(parsed.hns.is_empty() && parsed.versioning.is_empty());
    assert!(parsed.services.is_empty(), "no limit unless one is listed");
}

#[test]
fn each_account_carries_its_own_namespace_versioning_and_services() {
    let parsed = accounts(&format!(
        "[[accounts]]\nname = \"lake\"\nkeys = [\"{0}\"]\nhns = true\nversioning = true\n\
         services = [\"dfs\", \"blob\"]\n\
         [[accounts]]\nname = \"queues\"\nkeys = [\"{0}\", \"{1}\"]\nservices = [\"queue\", \"table\"]\n\
         [[accounts]]\nname = \"off\"\nkeys = [\"{0}\"]\nhns = false\n",
        key(1),
        key(2)
    ))
    .unwrap();
    assert_eq!(parsed.keys.len(), 3);
    assert_eq!(parsed.keys[&name("queues")].len(), 2);
    assert!(parsed.hns == HashSet::from([name("lake")]));
    assert!(parsed.versioning == HashSet::from([name("lake")]));
    assert_eq!(
        parsed.services[&name("lake")],
        BTreeSet::from([Service::Blob, Service::Dfs])
    );
    assert_eq!(
        parsed.services[&name("queues")],
        BTreeSet::from([Service::Queue, Service::Table])
    );
    assert!(!parsed.services.contains_key(&name("off")));
}

#[test]
fn a_bad_services_list_is_refused_with_the_account_it_belongs_to() {
    let refused = |services: &str| {
        let toml = format!(
            "[[accounts]]\nname = \"acct\"\nkeys = [\"{}\"]\nservices = {services}\n",
            key(1)
        );
        format!("{:#}", accounts(&toml).err().expect("refused"))
    };
    assert!(refused("[]").contains("at least one service"));
    assert!(refused("[\"blob\", \"blob\"]").contains("duplicate service `blob`"));
    let unknown = refused("[\"blob\", \"smtp\"]");
    assert!(unknown.contains("unknown service `smtp`"), "{unknown}");
    assert!(unknown.contains("account `acct`"), "{unknown}");
}

#[test]
fn unknown_fields_and_wrong_types_are_refused_not_ignored() {
    let toml = |extra: &str| {
        format!(
            "[[accounts]]\nname = \"acct\"\nkeys = [\"{}\"]\n{extra}\n",
            key(1)
        )
    };
    for bad in [
        "hnss = true",
        "hns = \"yes\"",
        "versioning = 1",
        "services = \"blob\"",
    ] {
        assert!(
            toml::from_str::<FileConfig>(&toml(bad)).is_err(),
            "`{bad}` must not parse"
        );
    }
}

#[test]
fn accounts_are_unique_and_their_keys_valid() {
    let entry =
        |name: &str, keys: &str| format!("[[accounts]]\nname = \"{name}\"\nkeys = {keys}\n");
    let one = format!("[\"{}\"]", key(1));
    let duplicate = format!("{}{}", entry("same", &one), entry("same", &one));
    assert!(format!("{:#}", accounts(&duplicate).err().unwrap()).contains("duplicate account"));
    let three = format!("[\"{0}\", \"{0}\", \"{0}\"]", key(1));
    assert!(accounts(&entry("many", &three)).is_err(), "one or two keys");
    assert!(accounts(&entry("none", "[]")).is_err());
    assert!(
        accounts(&entry(
            "short",
            &format!("[\"{}\"]", STANDARD.encode([1u8; 8]))
        ))
        .is_err()
    );
    assert!(accounts(&entry("bad", "[\"not base64!\"]")).is_err());
    assert!(
        accounts(&entry("Upper_Case", &one)).is_err(),
        "invalid account name"
    );
}

#[test]
fn data_lake_needs_a_namespace() {
    let limits = HashMap::from([(name("lake"), BTreeSet::from([Service::Dfs]))]);
    assert!(check_service_limits(&limits, &HashSet::new()).is_err());
    assert!(check_service_limits(&limits, &HashSet::from([name("lake")])).is_ok());
    let blob_only = HashMap::from([(name("lake"), BTreeSet::from([Service::Blob]))]);
    assert!(check_service_limits(&blob_only, &HashSet::new()).is_ok());
}

#[test]
fn account_precedence_merges_toml_azurite_accounts_and_azuifer_key() {
    let (k1, k2, k3, k4) = (key(1), key(2), key(3), key(4));
    let file: FileConfig = toml::from_str(&format!(
        "[[accounts]]\nname = \"lake\"\nkeys = [\"{k1}\"]\nhns = true\n"
    ))
    .unwrap();
    let azurite = format!("lake:{k2}:{k3};extra:{k4}");
    let loaded = load_accounts(
        file.accounts,
        true,
        false,
        &mut no_fixtures(),
        &mut |var| match var {
            "AZURITE_ACCOUNTS" => Ok(Some(azurite.clone())),
            "AZUIFER_ACCOUNT_NAME" => Ok(Some("extra".into())),
            "AZUIFER_ACCOUNT_KEY" => Ok(Some(k1.clone())),
            _ => Ok(None),
        },
    )
    .unwrap();

    // `lake` kept TOML `hns = true` while updating its keys from AZURITE_ACCOUNTS.
    assert!(loaded.hns.contains(&name("lake")));
    assert_eq!(loaded.keys[&name("lake")].len(), 2);
    assert_eq!(loaded.keys[&name("lake")][0], STANDARD.decode(&k2).unwrap());
    assert_eq!(loaded.keys[&name("lake")][1], STANDARD.decode(&k3).unwrap());
    // `extra` was added by AZURITE_ACCOUNTS, then overridden by AZUIFER_ACCOUNT_KEY.
    assert_eq!(
        loaded.keys[&name("extra")],
        vec![STANDARD.decode(&k1).unwrap()]
    );
    // Default devstoreaccount1 was not added automatically.
    assert!(!loaded.keys.contains_key(&name(DEV_ACCOUNT)));
}

#[test]
fn public_dev_key_on_non_loopback_requires_explicit_opt_in() {
    let mut no_env = |_: &str| Ok(None);
    let refused = load_accounts(Vec::new(), false, false, &mut no_fixtures(), &mut no_env);
    assert!(format!("{:#}", refused.err().expect("refused")).contains("requires loopback"));
    let allowed = load_accounts(Vec::new(), false, true, &mut no_fixtures(), &mut no_env).unwrap();
    assert!(allowed.uses_public_dev_key);
    assert!(allowed.keys.contains_key(&name(DEV_ACCOUNT)));
}

#[test]
fn declarative_seeds_parse_strings_tables_and_defaults_and_survive_env_key_override() {
    let k1 = key(1);
    let k2 = key(2);
    let text = format!(
        r#"
[[accounts]]
name = "seedacct"
keys = ["{k1}"]
hns = true
containers = [
  "uploads",
  "$web",
  {{ name = "public", public_access = "blob", metadata = {{ Env = "dev", team_id = "core" }} }},
]
queues = [
  "jobs",
  {{ name = "events", metadata = {{ Tier = "fast" }} }},
]
tables = ["Users", "Orders"]
shares = [
  "docs",
  {{ name = "posix", protocol = "nfs", quota_gib = 50, metadata = {{ Owner = "ops" }} }},
]

[[accounts]]
name = "dfsacct"
keys = ["{k1}"]
hns = true
services = ["dfs"]
[[accounts.containers]]
name = "lakefs"
public_access = "container"
"#
    );
    let file: FileConfig = toml::from_str(&text).unwrap();
    let loaded = load_accounts(
        file.accounts,
        true,
        false,
        &mut no_fixtures(),
        &mut |var| match var {
            "AZUIFER_ACCOUNT_NAME" => Ok(Some("seedacct".into())),
            "AZUIFER_ACCOUNT_KEY" => Ok(Some(k2.clone())),
            _ => Ok(None),
        },
    )
    .unwrap();

    // Key override kept the account's seeds intact.
    assert_eq!(
        loaded.keys[&name("seedacct")],
        vec![STANDARD.decode(&k2).unwrap()]
    );
    assert_eq!(loaded.seeds.accounts().len(), 2);
    let (acct, seeds) = &loaded.seeds.accounts()[0];
    assert_eq!(acct.as_str(), "seedacct");
    assert_eq!(seeds.containers.len(), 3);
    assert_eq!(seeds.containers[0].name.as_str(), "uploads");
    assert_eq!(
        seeds.containers[0].public_access,
        azuifer_core::domain::PublicAccess::Private
    );
    assert_eq!(seeds.containers[1].name.as_str(), "$web");
    assert_eq!(seeds.containers[2].name.as_str(), "public");
    assert_eq!(
        seeds.containers[2].public_access,
        azuifer_core::domain::PublicAccess::Blob
    );
    assert_eq!(seeds.containers[2].metadata["env"], "dev");
    assert_eq!(seeds.containers[2].metadata["team_id"], "core");
    assert_eq!(seeds.queues.len(), 2);
    assert_eq!(seeds.queues[0].name.as_str(), "jobs");
    assert_eq!(seeds.queues[1].metadata["tier"], "fast");
    assert_eq!(seeds.tables.len(), 2);
    assert_eq!(seeds.tables[0].name.as_str(), "Users");
    assert_eq!(seeds.shares.len(), 2);
    assert_eq!(seeds.shares[0].protocol, azuifer_files::Protocol::Smb);
    assert_eq!(seeds.shares[0].quota_gib, None);
    assert_eq!(seeds.shares[1].protocol, azuifer_files::Protocol::Nfs);
    assert_eq!(seeds.shares[1].quota_gib, Some(50));
    assert_eq!(seeds.shares[1].metadata["owner"], "ops");

    let (dfs_acct, dfs_seeds) = &loaded.seeds.accounts()[1];
    assert_eq!(dfs_acct.as_str(), "dfsacct");
    assert_eq!(dfs_seeds.containers[0].name.as_str(), "lakefs");
    assert_eq!(
        dfs_seeds.containers[0].public_access,
        azuifer_core::domain::PublicAccess::Container
    );
}

#[test]
fn declarative_seeds_reject_invalid_names_duplicates_metadata_unknown_fields_and_service_mismatches()
 {
    let k1 = key(1);
    let account =
        |extra: &str| format!("[[accounts]]\nname = \"acct\"\nkeys = [\"{k1}\"]\n{extra}\n");

    // Unknown nested field must fail TOML parsing (deny_unknown_fields).
    for bad_toml in [
        account(r#"containers = [{ name = "valid", extra_field = true }]"#),
        account(r#"queues = [{ name = "valid", ttl = 10 }]"#),
        account(r#"shares = [{ name = "valid", tier = "Hot" }]"#),
    ] {
        assert!(
            toml::from_str::<FileConfig>(&bad_toml).is_err(),
            "{bad_toml}"
        );
    }

    let cases = [
        (r#"containers = ["Bad_Name"]"#, "invalid container name"),
        (r#"containers = ["dup", "dup"]"#, "duplicate container"),
        (
            r#"containers = [{ name = "pub", public_access = "everyone" }]"#,
            "invalid public_access",
        ),
        (
            r#"containers = [{ name = "badmeta", metadata = { "1bad" = "v" } }]"#,
            "invalid metadata key",
        ),
        (
            r#"containers = [{ name = "dupmeta", metadata = { Env = "a", env = "b" } }]"#,
            "duplicate metadata key",
        ),
        (
            r#"containers = [{ name = "ctlmeta", metadata = { k = "bad\nval" } }]"#,
            "invalid metadata value",
        ),
        (r#"queues = ["NoCaps"]"#, "invalid queue name"),
        (r#"queues = ["q1a", "q1a"]"#, "duplicate queue"),
        (r#"tables = ["1startsdigit"]"#, "invalid table name"),
        (r#"tables = ["Tables"]"#, "invalid table name"),
        (r#"tables = ["Users", "users"]"#, "duplicate table"),
        (r#"shares = ["bad--share"]"#, "invalid share name"),
        (r#"shares = ["sh1", "sh1"]"#, "duplicate share"),
        (
            r#"shares = [{ name = "zeroq", quota_gib = 0 }]"#,
            "invalid quota_gib",
        ),
        (
            r#"shares = [{ name = "hugeq", quota_gib = 102401 }]"#,
            "invalid quota_gib",
        ),
        (
            r#"shares = [{ name = "badproto", protocol = "FTP" }]"#,
            "invalid protocol",
        ),
        (
            r#"services = ["queue"]
containers = ["uploads"]"#,
            "excludes both `blob` and `dfs`",
        ),
        (
            r#"services = ["blob"]
queues = ["jobs"]"#,
            "excludes `queue`",
        ),
        (
            r#"services = ["blob"]
tables = ["Users"]"#,
            "excludes `table`",
        ),
        (
            r#"services = ["blob"]
shares = ["docs"]"#,
            "excludes `file`",
        ),
    ];

    for (extra, expected) in cases {
        let err = accounts(&account(extra)).err().expect(extra);
        let text = format!("{err:#}");
        assert!(
            text.contains(expected) && text.contains("acct"),
            "case `{extra}` expected `{expected}`, got `{text}`"
        );
        assert!(!text.contains(&k1), "error leaked account key: {text}");
    }

    // Oversized metadata (> 8 KiB) must be rejected.
    let big = "a".repeat(8 * 1024 + 1);
    let err = accounts(&account(&format!(
        "queues = [{{ name = \"bigmeta\", metadata = {{ k = \"{big}\" }} }}]"
    )))
    .err()
    .expect("oversized metadata");
    assert!(format!("{err:#}").contains("exceeds 8192 bytes"));
}

fn events(webhooks: &[&str], toml: &str) -> Result<azuifer_blob::events::EventSettings> {
    let file: FileConfig = toml::from_str(toml).unwrap();
    let accounts = HashMap::from([(name("known"), ())]);
    let webhooks = webhooks.iter().map(|&url| url.to_owned()).collect();
    events::resolve(webhooks, None, file.events, &accounts)
}

#[test]
fn events_are_off_unless_a_webhook_is_configured() {
    let settings = events(&[], "").unwrap();
    assert!(settings.subscriptions.is_empty());
    assert_eq!(settings.max_delivery_attempts, 1);
    let settings = events(
        &["http://127.0.0.1:9000/a"],
        "[[events.subscriptions]]\nendpoint = \"http://127.0.0.1:9000/b\"\naccount = \"known\"\n",
    )
    .unwrap();
    assert_eq!(settings.subscriptions.len(), 2, "the flag adds to the file");
}

#[test]
fn an_event_subscription_is_checked_before_the_server_starts() {
    for toml in [
        "[[events.subscriptions]]\nendpoint = \"http://127.0.0.1:9000/\"\nschema = \"Custom\"\n",
        "[[events.subscriptions]]\nendpoint = \"http://127.0.0.1:9000/\"\nincluded_event_types = [\"Microsoft.Storage.BlobRenamed\"]\n",
        "[[events.subscriptions]]\nendpoint = \"http://127.0.0.1:9000/\"\naccount = \"unknown\"\n",
        "[events]\nmax_delivery_attempts = 0\n",
        "[events]\nmax_delivery_attempts = 12\n",
    ] {
        assert!(events(&[], toml).is_err(), "{toml}");
    }
}
