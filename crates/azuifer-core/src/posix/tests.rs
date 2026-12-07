//! Tests of permission and ACL parsing, rendering, inheritance and access checks.

use super::*;

fn mode(text: &str) -> Mode {
    Mode::parse(text).unwrap()
}

fn entries(text: &str) -> Vec<Entry> {
    parse_entries(text, Form::Full).unwrap()
}

fn subject(oid: &str) -> Subject<'_> {
    Subject {
        oid: Some(oid),
        groups: &[],
    }
}

#[test]
fn permissions_parse_in_symbolic_and_octal_form_and_render_back() {
    assert_eq!(mode("rwxr-x---").octal(), "0750");
    assert_eq!(mode("0750"), mode("rwxr-x---"));
    assert_eq!(mode("750"), mode("0750"));
    assert_eq!(mode("rwxr-x---+"), mode("0750"));
    assert_eq!(mode("0640").render(), "rw-r-----");
    assert_eq!(mode("1766").render(), "rwxrw-rwT");
    assert_eq!(mode("rwxrw-rwt").octal(), "1767");
    assert_eq!(mode("rwxrw-rwT").octal(), "1766");
    assert_eq!(mode("rwxrw-rwT").render(), "rwxrw-rwT");
    for bad in [
        "",
        "rwx",
        "0888",
        "2750",
        "rwxr-x--q",
        "07500",
        "rwxrwxrwxx",
    ] {
        assert!(Mode::parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn the_umask_removes_rights_from_the_requested_mode() {
    let umask = mode("0057");
    assert_eq!(mode("0777").without(umask).octal(), "0720");
    assert_eq!(
        Mode::creation(PathKind::File).without(default_umask()),
        mode("0640")
    );
    assert_eq!(
        Mode::creation(PathKind::Directory).without(default_umask()),
        mode("0750")
    );
}

#[test]
fn acl_entries_parse_render_and_reject_malformed_text() {
    let parsed = entries(
        "user::rwx,user:abc@contoso.com:r-x,group::r--,mask::rwx,other::---,default:user::rwx",
    );
    assert_eq!(parsed.len(), 6);
    assert_eq!(parsed[5].scope, Scope::Default);
    for bad in [
        "user:rwx",
        "bogus::rwx",
        "user::rwz",
        "mask:x:rwx",
        "user::rwx,",
        "user::rwx::",
    ] {
        assert!(parse_entries(bad, Form::Full).is_err(), "{bad}");
    }
    let removal = parse_entries("user:abc,default:group:def", Form::Removal).unwrap();
    assert_eq!(removal[1].scope, Scope::Default);
    assert!(removal.iter().all(|entry| entry.perms.is_none()));
    let many = (0..33)
        .map(|n| format!("user:u{n}:r--"))
        .collect::<Vec<_>>()
        .join(",");
    assert!(parse_entries(&many, Form::Full).is_err());
}

#[test]
fn a_new_path_starts_with_the_documented_defaults() {
    let file = Attributes::initial(PathKind::File);
    assert_eq!(file.mode().render(), "rw-r-----");
    assert_eq!(file.acl_text(), "user::rw-,group::r--,other::---");
    let directory = Attributes::initial(PathKind::Directory);
    assert_eq!(directory.mode().render(), "rwxr-x---");
    assert_eq!(directory.owner, SUPERUSER);
}

#[test]
fn named_entries_add_a_mask_that_the_group_class_shows() {
    let mut attributes = Attributes::initial(PathKind::File);
    attributes.replace_acl(
        &entries("user::rw-,user:alice:rwx,group::r--,other::---"),
        PathKind::File,
    );
    assert_eq!(
        attributes.acl_text(),
        "user::rw-,user:alice:rwx,group::r--,mask::rwx,other::---"
    );
    assert_eq!(attributes.mode().render(), "rw-rwx---");
    assert!(attributes.permits(&subject("alice"), Perms::READ));
    attributes.replace_acl(
        &entries("user::rw-,user:alice:rwx,group::r--,mask::r--,other::---"),
        PathKind::File,
    );
    assert!(attributes.permits(&subject("alice"), Perms::READ));
    assert!(!attributes.permits(&subject("alice"), Perms::WRITE));
}

#[test]
fn access_checks_follow_owner_named_user_group_then_other() {
    let mut attributes = Attributes::initial(PathKind::File);
    attributes.owner = "owner".into();
    attributes.group = "team".into();
    attributes.replace_acl(
        &entries("user::rw-,user:alice:r--,group::r-x,other::---"),
        PathKind::File,
    );
    assert!(attributes.permits(&subject("owner"), Perms::READ.union(Perms::WRITE)));
    assert!(!attributes.permits(&subject("owner"), Perms::EXECUTE));
    assert!(attributes.permits(&subject("alice"), Perms::READ));
    assert!(!attributes.permits(&subject("alice"), Perms::WRITE));
    // The mask is r-x (group r-x with alice r--), so alice cannot execute.
    assert!(!attributes.permits(&subject("alice"), Perms::EXECUTE));
    assert!(attributes.permits(&subject("team"), Perms::READ));
    assert!(!attributes.permits(&subject("stranger"), Perms::READ));
    let anonymous = Subject {
        oid: None,
        groups: &["team"],
    };
    assert!(attributes.permits(&anonymous, Perms::READ.union(Perms::EXECUTE)));
    assert!(!attributes.permits(&anonymous, Perms::WRITE));
}

#[test]
fn chmod_changes_the_mask_when_named_entries_exist() {
    let mut attributes = Attributes::initial(PathKind::Directory);
    attributes.replace_acl(
        &entries("user::rwx,user:alice:rwx,group::r-x,other::---"),
        PathKind::Directory,
    );
    attributes.set_mode(mode("0710"));
    assert_eq!(attributes.mode().render(), "rwx--x---");
    assert!(attributes.acl_text().contains("group::r-x"));
    assert!(attributes.acl_text().contains("mask::--x"));
    assert!(!attributes.permits(&subject("alice"), Perms::READ));
    let mut plain = Attributes::initial(PathKind::File);
    plain.set_mode(mode("1777"));
    assert_eq!(plain.mode().render(), "rwxrwxrwt");
}

#[test]
fn default_acls_are_inherited_and_limited_by_the_requested_mode_not_the_umask() {
    let mut parent = Attributes::initial(PathKind::Directory);
    parent.replace_acl(
        &entries(
            "user::rwx,group::r-x,other::---,default:user::rwx,default:user:alice:rwx,default:group::r-x,default:other::r-x",
        ),
        PathKind::Directory,
    );
    let file = Attributes::inherit(&parent, PathKind::File, &Creation::default()).unwrap();
    assert_eq!(
        file.acl_text(),
        "user::rw-,user:alice:rwx,group::r-x,mask::rw-,other::r--"
    );
    assert!(!file.has_default());
    let directory =
        Attributes::inherit(&parent, PathKind::Directory, &Creation::default()).unwrap();
    assert!(directory.has_default());
    assert_eq!(directory.mode().render(), "rwxrwxr-x");
    assert!(directory.acl_text().ends_with("default:other::r-x"));
}

#[test]
fn without_a_default_acl_the_umask_applies_and_an_explicit_acl_replaces_everything() {
    let parent = Attributes::initial(PathKind::Directory);
    let create = |creation: Creation, kind| Attributes::inherit(&parent, kind, &creation).unwrap();
    assert_eq!(
        create(Creation::default(), PathKind::File).mode().render(),
        "rw-r-----"
    );
    let open = create(
        Creation {
            permissions: Some(mode("0777")),
            umask: Some(mode("0022")),
            ..Creation::default()
        },
        PathKind::Directory,
    );
    assert_eq!(open.mode().render(), "rwxr-xr-x");
    let explicit = create(
        Creation {
            acl: Some(entries("user::rwx,group::---,other::r--,default:user::rwx")),
            ..Creation::default()
        },
        PathKind::Directory,
    );
    assert_eq!(explicit.mode().render(), "rwx---r--");
    assert!(explicit.has_default());
    let owned = create(
        Creation {
            owner: Some("me".into()),
            group: Some("us".into()),
            ..Creation::default()
        },
        PathKind::File,
    );
    assert_eq!((owned.owner.as_str(), owned.group.as_str()), ("me", "us"));
}

#[test]
fn modify_and_remove_edit_named_entries_and_keep_the_rest() {
    let mut attributes = Attributes::initial(PathKind::Directory);
    attributes.modify_acl(
        &entries("user:alice:r-x,default:user:bob:rw-"),
        PathKind::Directory,
    );
    assert_eq!(
        attributes.acl_text(),
        "user::rwx,user:alice:r-x,group::r-x,mask::r-x,other::---,\
         default:user::rwx,default:user:bob:rw-,default:group::r-x,default:mask::rwx,default:other::---"
    );
    attributes.modify_acl(&entries("user:alice:rwx"), PathKind::Directory);
    assert!(attributes.acl_text().contains("user:alice:rwx,"));
    attributes.remove_acl(&parse_entries("user:alice,default:user:bob", Form::Removal).unwrap());
    assert_eq!(
        attributes.acl_text(),
        "user::rwx,group::r-x,other::---,default:user::rwx,default:group::r-x,default:other::---"
    );
    let mut file = Attributes::initial(PathKind::File);
    file.modify_acl(&entries("default:user:bob:rwx"), PathKind::File);
    assert!(!file.has_default(), "files hold no default ACL");
}

#[test]
fn stored_attributes_round_trip_through_their_columns() {
    let mut attributes = Attributes::initial(PathKind::Directory);
    attributes.owner = "owner".into();
    attributes.replace_acl(
        &entries("user::rwx,user:alice:r-x,group::r-x,other::---,default:group::rwx"),
        PathKind::Directory,
    );
    attributes.set_mode(mode("1750"));
    let sticky = attributes.mode().sticky;
    let back = Attributes::stored(
        PathKind::Directory,
        &attributes.owner,
        "",
        &attributes.acl_text(),
        sticky,
    )
    .unwrap();
    assert_eq!(back.acl_text(), attributes.acl_text());
    assert_eq!(back.mode(), attributes.mode());
    let untouched = Attributes::stored(PathKind::File, "", "", "", false).unwrap();
    assert_eq!(untouched, Attributes::initial(PathKind::File));
}

#[test]
fn hostile_permission_text_is_answered_without_panic() {
    crate::hostile_sweep::sweep(
        &["rwxr-x--T", "0750", "1777", "rwxrwxrwx+"],
        ("r", "w"),
        |text| {
            let _ = Mode::parse(text);
        },
    );
    let seed =
        "user::rwx,group:11111111-2222-3333-4444-555555555555:r-x,default:other::---,mask::rwx";
    crate::hostile_sweep::sweep(&[seed], ("user::rwx,", ""), |text| {
        let _ = parse_entries(text, Form::Full);
        let _ = parse_entries(text, Form::Removal);
    });
    let many = "user:a:rwx,".repeat(200_000) + "user:a:rwx";
    assert!(parse_entries(&many, Form::Full).is_err());
}

#[test]
fn the_umask_clears_the_sticky_bit_only_when_it_sets_it() {
    assert!(mode("1777").without(mode("0000")).sticky);
    assert!(!mode("1777").without(mode("1000")).sticky);
    assert!(!mode("0777").without(mode("0000")).sticky);
}

#[test]
fn an_id_may_be_exactly_the_maximum_length_but_not_longer_or_unsafe() {
    let named = |id: &str| Entry::parse(&format!("user:{id}:r--"), Form::Full);
    assert!(named(&"a".repeat(MAX_ID)).is_ok());
    assert!(named(&"a".repeat(MAX_ID + 1)).is_err());
    assert!(named("a\u{7}b").is_err());
    assert!(named("a,b").is_err());
}

#[test]
fn a_list_may_hold_the_maximum_number_of_entries_in_each_scope() {
    let list = |scope: &str, n: usize| {
        (0..n)
            .map(|i| format!("{scope}user:u{i}:r--"))
            .collect::<Vec<_>>()
            .join(",")
    };
    assert!(parse_entries(&list("", MAX_ENTRIES), Form::Full).is_ok());
    assert!(parse_entries(&list("default:", MAX_ENTRIES), Form::Full).is_ok());
    assert!(parse_entries(&list("default:", MAX_ENTRIES + 1), Form::Full).is_err());
}

fn directory_with(acl: &str) -> Attributes {
    let mut attributes = Attributes::initial(PathKind::Directory);
    attributes.replace_acl(&entries(acl), PathKind::Directory);
    attributes
}

#[test]
fn set_replaces_named_groups_as_well_as_named_users() {
    let mut attributes = directory_with("user::rwx,group:g1:r-x,group::r--,other::---");
    assert!(attributes.acl_text().contains("group:g1:r-x"));
    attributes.replace_acl(
        &entries("user::rwx,group::r--,other::---"),
        PathKind::Directory,
    );
    assert_eq!(attributes.acl_text(), "user::rwx,group::r--,other::---");
}

#[test]
fn modify_keeps_a_mask_the_request_gives_and_adds_none_without_named_entries() {
    let mut attributes = directory_with("user::rwx,user:u1:rwx,group::r--,mask::rwx,other::---");
    attributes.modify_acl(&entries("mask::r--"), PathKind::Directory);
    assert!(attributes.acl_text().contains("mask::r--"));
    let mut plain = Attributes::initial(PathKind::File);
    plain.modify_acl(&entries("other::r--"), PathKind::File);
    assert_eq!(plain.acl_text(), "user::rw-,group::r--,other::r--");
}

#[test]
fn remove_drops_named_groups_and_named_users() {
    let mut attributes =
        directory_with("user::rwx,user:u1:r--,group:g1:r--,group::r--,mask::rwx,other::---");
    attributes.remove_acl(&parse_entries("group:g1", Form::Removal).unwrap());
    assert!(!attributes.acl_text().contains("g1"));
    assert!(attributes.acl_text().contains("user:u1:r--"));
}

#[test]
fn a_member_of_a_named_group_gets_that_groups_rights() {
    let attributes = directory_with("user::rwx,group:g1:r--,group::---,other::---");
    let member = Subject {
        oid: Some("someone"),
        groups: &["g1"],
    };
    assert!(attributes.permits(&member, Perms::READ));
    assert!(!attributes.permits(&member, Perms::WRITE));
    assert!(!attributes.permits(&subject("someone"), Perms::READ));
}

#[test]
fn default_entries_apply_only_to_directories_and_only_when_given() {
    let mut file = Attributes::initial(PathKind::File);
    file.replace_acl(&entries("default:user::rwx"), PathKind::File);
    assert!(!file.has_default());
    let mut directory = Attributes::initial(PathKind::Directory);
    directory.replace_acl(&entries("user::rwx"), PathKind::Directory);
    assert!(!directory.has_default());
    directory.replace_acl(&entries("default:user::rwx"), PathKind::Directory);
    assert!(directory.has_default());
}

#[test]
fn ownership_needs_the_owners_object_id() {
    let attributes = Attributes::stored(PathKind::File, "owner-oid", "", "", false).unwrap();
    assert!(attributes.owned_by(Some("owner-oid")));
    assert!(!attributes.owned_by(Some("other-oid")));
    assert!(!attributes.owned_by(None));
}

#[test]
fn each_rights_triplet_parses_to_the_rights_it_names() {
    for (text, rights) in [
        ("---", Perms::NONE),
        ("r--", Perms::READ),
        ("-w-", Perms::WRITE),
        ("--x", Perms::EXECUTE),
        ("rw-", Perms::READ.union(Perms::WRITE)),
        ("r-x", Perms::READ.union(Perms::EXECUTE)),
        ("-wx", Perms::WRITE.union(Perms::EXECUTE)),
        ("rwx", Perms::ALL),
    ] {
        assert_eq!(Perms::parse(text), Ok(rights), "{text}");
    }
    for bad in ["", "rw", "rwxr", "wrx", "r-w", "RWX", "rw?"] {
        assert!(Perms::parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn the_entry_limit_applies_to_each_scope_separately() {
    let list = |scope: &str, n: usize| -> Vec<String> {
        (0..n).map(|i| format!("{scope}user:u{i}:r--")).collect()
    };
    let join = |access: usize, default: usize| {
        [list("", access), list("default:", default)]
            .concat()
            .join(",")
    };
    assert!(parse_entries(&join(MAX_ENTRIES, MAX_ENTRIES), Form::Full).is_ok());
    assert!(parse_entries(&join(MAX_ENTRIES + 1, 0), Form::Full).is_err());
    assert!(parse_entries(&join(MAX_ENTRIES + 1, MAX_ENTRIES), Form::Full).is_err());
    assert!(parse_entries(&join(0, MAX_ENTRIES + 1), Form::Full).is_err());
}

#[test]
fn only_an_acl_beyond_the_three_base_entries_is_extended() {
    let file_with = |acl: &str| {
        let mut attributes = Attributes::initial(PathKind::File);
        attributes.replace_acl(&entries(acl), PathKind::File);
        attributes
    };
    assert!(!Attributes::initial(PathKind::File).is_extended());
    assert!(!Attributes::initial(PathKind::Directory).is_extended());
    assert!(!file_with("user::rwx,group::r-x,other::---").is_extended());
    for extended in [
        file_with("user::rwx,group::r-x,mask::r--,other::---"),
        file_with("user::rwx,user:u1:r--,group::r-x,other::---"),
        file_with("user::rwx,group:g1:r--,group::r-x,other::---"),
    ] {
        assert!(extended.is_extended(), "{}", extended.acl_text());
        assert!(
            extended.acl_text().contains("mask::"),
            "{}",
            extended.acl_text()
        );
    }
    let defaulted = directory_with("user::rwx,group::r-x,other::---,default:user::rwx");
    assert!(defaulted.is_extended(), "{}", defaulted.acl_text());
    let mut named = file_with("user::rwx,user:u1:r--,group::r-x,other::---");
    named.remove_acl(&parse_entries("user:u1", Form::Removal).unwrap());
    assert!(!named.is_extended(), "{}", named.acl_text());
}
