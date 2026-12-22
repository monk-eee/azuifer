//! Create Path: new files and directories with implicit parents and inherited attributes.

//! DFS path operations on the shared Blob/DFS namespace (ADR-0003, ADR-0020): creating
//! and reading files and directories, their POSIX attributes and properties, and leases.
//!
//! Every function runs as one metadata transaction on the shared connection. Files are
//! ordinary block-blob rows; directories are `directories` rows. Owner, group, ACL and
//! sticky bit are columns on the container (the filesystem root), directory and blob
//! tables, so a rename carries them and a Blob-created path simply has the defaults.

use crate::store::{
    Content, Mode, blob, blob_params, blobs::guard_write, container, db_error, namespace, pages,
    remove_staged, save_blob, snapshots, write_lease,
};
use crate::{blob::lifecycle::Lifecycle, blob::tags::Tags, domain::BlobWrite};
use azuifer_core::conditions::Guard;
use azuifer_core::{
    domain::{BlobKey, ContentLength, Error},
    lease::LeaseAction,
    posix::{Attributes, Creation, PathKind, SUPERUSER},
};
use rusqlite::{Connection, params};
use uuid::Uuid;

use super::{CreatePath, Created, PathError, PathResult, empty_upload, located, save_attributes};

/// Creates the missing ancestors of `key` as directories with inherited attributes and
/// returns the attributes of its immediate parent.
pub(super) fn ensure_parents(
    db: &Connection,
    key: &BlobKey,
    owner: Option<&str>,
    now: i64,
) -> PathResult<Attributes> {
    let path = key.path.as_str();
    let root = located(db, &key.container, "")?.ok_or(Error::ContainerMissing)?;
    let mut parent = root.attributes;
    for (separator, _) in path.match_indices('/') {
        let name = &path[..separator];
        if namespace::file_exists(db, &key.container, name)? {
            return Err(Error::PathConflict.into());
        }
        match located(db, &key.container, name)? {
            Some(directory) => parent = directory.attributes,
            None => {
                let creation = new_path_rights(&Creation::default(), owner, &parent);
                let attributes = Attributes::inherit(&parent, PathKind::Directory, &creation)?;
                namespace::write_directory(db, &key.container, name, now)?;
                save_attributes(db, &key.container, name, PathKind::Directory, &attributes)?;
                parent = attributes;
            }
        }
    }
    Ok(parent)
}

pub(super) fn create_directory(
    tx: &Connection,
    request: CreatePath,
    now: i64,
) -> PathResult<Created> {
    let CreatePath {
        key,
        guard,
        properties,
        creation,
        lease,
        default_owner,
        encryption: requested_encryption,
        ..
    } = request;
    container(tx, &key.container)?;
    let container_enc = crate::store::container_encryption(tx, &key.container)?;
    let encryption =
        crate::blob::encryption::resolve_create(&container_enc, &requested_encryption)?;
    let name = key.path.as_str();
    if blob(tx, &key, now)?.is_some() {
        return Err(Error::PathConflict.into());
    }
    if lease.is_some() {
        return Err(PathError::ResourceTypeMismatch);
    }
    let existing = located(tx, &key.container, name)?;
    if existing.is_some() && guard.lease.is_some() {
        return Err(Error::LeaseNotPresentBlob.into());
    }
    if existing.is_some() && guard.conditions.requires_absence() {
        return Err(Error::BlobAlreadyExists.into());
    }
    guard
        .conditions
        .check(existing.as_ref().map(|found| found.entity), false)?;
    let parent = ensure_parents(tx, &key, default_owner.as_deref(), now)?;
    let attributes = match existing {
        Some(found) => explicit(found.attributes, &creation, PathKind::Directory),
        None => Attributes::inherit(
            &parent,
            PathKind::Directory,
            &new_path_rights(&creation, default_owner.as_deref(), &parent),
        )?,
    };
    let entity = namespace::write_directory(tx, &key.container, name, now)?;
    namespace::save_directory_encryption(tx, &key.container, name, &encryption)?;
    save_attributes(tx, &key.container, name, PathKind::Directory, &attributes)?;
    let metadata = serde_json::to_string(&properties)
        .map_err(|_| crate::store::internal("could not encode metadata"))?;
    tx.execute(
        "UPDATE directories SET metadata=?1 WHERE account=?2 AND container=?3 AND name=?4",
        params![
            metadata,
            key.container.account.as_str(),
            key.container.name.as_str(),
            name
        ],
    )
    .map_err(db_error)?;
    Ok(Created {
        entity,
        lease: None,
        encryption,
    })
}

/// The rights of a new path: what the request names, owned by the caller unless it says otherwise.
/// Below a parent whose group nobody has set, the creator is also the group, as on Azure (live,
/// D-05); elsewhere the group comes from the parent.
fn new_path_rights(
    creation: &Creation,
    default_owner: Option<&str>,
    parent: &Attributes,
) -> Creation {
    let creator_group = (parent.group == SUPERUSER)
        .then(|| default_owner.map(str::to_owned))
        .flatten();
    Creation {
        owner: creation
            .owner
            .clone()
            .or_else(|| default_owner.map(str::to_owned)),
        group: creation.group.clone().or(creator_group),
        ..creation.clone()
    }
}

/// Applies the attributes a request names to the ones a path already has.
fn explicit(mut attributes: Attributes, creation: &Creation, kind: PathKind) -> Attributes {
    if let Some(owner) = &creation.owner {
        attributes.owner.clone_from(owner);
    }
    if let Some(group) = &creation.group {
        attributes.group.clone_from(group);
    }
    if let Some(mode) = creation.permissions {
        attributes.set_mode(mode);
    }
    if let Some(acl) = &creation.acl {
        attributes.replace_acl(acl, kind);
    }
    attributes
}

pub(in crate::store) fn create_file(
    tx: &Connection,
    mode: &Mode,
    request: CreatePath,
    now: i64,
) -> PathResult<(Created, Vec<Uuid>)> {
    let CreatePath {
        key,
        guard,
        headers,
        properties,
        creation,
        lease,
        default_owner,
        expiry,
        encryption: requested_encryption,
        ..
    } = request;
    // A new file has no creation time to measure from, so only `now` matters here.
    let deadline = expiry
        .map(|option| option.deadline(u64::try_from(now / 1000).unwrap_or(0), now))
        .transpose()?
        .flatten();
    container(tx, &key.container)?;
    let container_enc = crate::store::container_encryption(tx, &key.container)?;
    let encryption =
        crate::blob::encryption::resolve_create(&container_enc, &requested_encryption)?;
    let name = key.path.as_str();
    if namespace::directory(tx, &key.container, name)?.is_some() {
        return Err(Error::PathConflict.into());
    }
    let parent = ensure_parents(tx, &key, default_owner.as_deref(), now)?;
    let old = blob(tx, &key, now)?;
    guard_write(&guard, old.as_ref(), true, now)?;
    if let Some(old) = &old {
        crate::store::immutability::check_file_container_policy(
            tx,
            &key.container,
            old.info.created,
            now,
        )?;
    }
    let mut discard = remove_staged(tx, mode, &key)?;
    if let Some(old) = &old {
        discard.extend(pages::retire(tx, mode, &key, old.info.kind)?);
        discard.push(old.info.entity.id);
    }
    let attributes = match located(tx, &key.container, name)? {
        Some(found) => explicit(found.attributes, &creation, PathKind::File),
        None => Attributes::inherit(
            &parent,
            PathKind::File,
            &new_path_rights(&creation, default_owner.as_deref(), &parent),
        )?,
    };
    let options = BlobWrite {
        headers,
        metadata: properties,
        guard: Guard::default(),
        tier: None,
        copy: None,
        md5: None,
        tags: Tags::new(),
        protection: Default::default(),
        create_only: false,
        encryption: requested_encryption,
    };
    let content = Content {
        length: ContentLength(0),
        data: empty_upload(mode)?.data,
        computed_md5: None,
    };
    let version = snapshots::begin_write(
        tx,
        mode,
        &key,
        old.as_ref(),
        snapshots::Change::Content,
        now,
    )?;
    crate::store::check_memory_quota(
        tx,
        mode,
        old.as_ref().map_or(0, |row| pages::block_length(&row.info)),
        0,
    )?;
    let entity = save_blob(tx, mode, &key, &options, &encryption, content, now)?;
    let entity = snapshots::finish_write(
        tx,
        &key,
        entity,
        version,
        Some(snapshots::Created::unprotected(&options.tags)),
    )?;
    save_attributes(tx, &key.container, name, PathKind::File, &attributes)?;
    tx.execute(
        "UPDATE blobs SET dfs_created=1 WHERE account=?1 AND container=?2 AND name=?3",
        blob_params(&key),
    )
    .map_err(db_error)?;
    if deadline.is_some() {
        let lifecycle = Lifecycle {
            expires: deadline,
            ..Lifecycle::default()
        };
        crate::store::expiry::write(tx, &key, &lifecycle)?;
    }
    let mut lease_id = None;
    if let Some((duration, proposed)) = lease {
        let current = old.as_ref().map(|row| row.lease).unwrap_or_default();
        let outcome = current.apply(LeaseAction::Acquire { duration, proposed }, now)?;
        write_lease(tx, "blobs", &blob_params(&key), &outcome.lease)?;
        lease_id = outcome.id;
    }
    Ok((
        Created {
            entity,
            lease: lease_id,
            encryption,
        },
        discard,
    ))
}
