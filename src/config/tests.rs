use super::*;

fn key(byte: u8) -> String {
    STANDARD.encode([byte; 32])
}

fn accounts(toml: &str) -> Result<Accounts> {
    let file: FileConfig = toml::from_str(toml).unwrap();
    build_accounts(file.accounts, true, false)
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
    let loaded = load_accounts(file.accounts, true, false, &mut |var| match var {
        "AZURITE_ACCOUNTS" => Ok(Some(azurite.clone())),
        "AZUIFER_ACCOUNT_NAME" => Ok(Some("extra".into())),
        "AZUIFER_ACCOUNT_KEY" => Ok(Some(k1.clone())),
        _ => Ok(None),
    })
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
    let refused = load_accounts(Vec::new(), false, false, &mut no_env);
    assert!(format!("{:#}", refused.err().expect("refused")).contains("requires loopback"));
    let allowed = load_accounts(Vec::new(), false, true, &mut no_env).unwrap();
    assert!(allowed.uses_public_dev_key);
    assert!(allowed.keys.contains_key(&name(DEV_ACCOUNT)));
}
