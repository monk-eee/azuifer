//! The last journeys of the recording plan that a REST client can reach: POSIX access control on
//! a hierarchical namespace (rows D-05 and D-15) and the Table data-plane roles (row T-07).
//! Each needs a second identity that holds no data role (or only the reader role), which is why
//! the probe carries a second token. The first identity holds the data owner (or contributor) role
//! and does the setup and the checks; the second is the one the ACLs and roles apply to.

use super::{
    Case, Expect, Show,
    probe::{Call, Probe},
    table_grid::{entity, json, row_path},
};
use crate::{ISSUER_V1, STORAGE, claims, with_roles};
use anyhow::{Context as _, Result};
use reqwest::Method;
use serde_json::json;

const PUT: Method = Method::PUT;
const GET: Method = Method::GET;
const POST: Method = Method::POST;
const HEAD: Method = Method::HEAD;
const PATCH: Method = Method::PATCH;
const OTHER_OID: &str = "99999999-8888-7777-6666-555555555555";
const OTHER_TOKEN: &str = "AZUIFER_LIVE_OTHER_TOKEN";

const ACCESS: Show<'static> = Show {
    present: &[],
    exact: &[],
    body: Expect::Access,
};
const RECURSIVE: Show<'static> = Show {
    present: &["x-ms-continuation"],
    exact: &[],
    body: Expect::Recursive,
};
const READ: Show<'static> = Show {
    present: &["etag"],
    exact: &[],
    body: Expect::Fields,
};

/// The token of the second identity: on Azure a service principal's, from the environment; for
/// Azuifer one that carries a different object ID and, for Table, only the reader role.
pub(super) fn other_token(
    case: Case,
    source: crate::contracts::cassette::Source,
) -> Result<Option<String>> {
    let roles: &[&str] = match case {
        Case::DfsAccessControl | Case::DfsRecursiveAcl => &[],
        Case::TableBearerRoles => &["Storage Table Data Reader"],
        _ => return Ok(None),
    };
    if source == crate::contracts::cassette::Source::Azure {
        let token = std::env::var(OTHER_TOKEN)
            .with_context(|| format!("set {OTHER_TOKEN} to the second identity's token"))?;
        return Ok(Some(token));
    }
    let mut claims = claims(ISSUER_V1, STORAGE, 3600);
    claims["oid"] = json!(OTHER_OID);
    let claims = if roles.is_empty() {
        claims
    } else {
        with_roles(claims, roles)
    };
    Ok(Some(crate::signed(&claims)))
}

fn dfs(call: Call) -> Call {
    call.dfs()
}

impl Probe<'_> {
    fn hns(&self, call: Call, status: u16, phase: &'static str) -> Result<()> {
        self.setup(dfs(call), status, phase)
    }

    /// Creates a path owned by the second identity, or by the first when `owner` says so.
    fn hns_path(&self, kind: &str, path: &str, owner: &str, mode: Option<&str>) -> Result<()> {
        self.hns(
            Call::blob(PUT, &format!("{path}?resource={kind}")),
            201,
            "create a path",
        )?;
        let acl = format!("{path}?action=setAccessControl");
        self.hns(
            Call::blob(PATCH, &acl).header("x-ms-owner", owner),
            200,
            "set the owner",
        )?;
        if let Some(mode) = mode {
            self.hns(
                Call::blob(PATCH, &acl).header("x-ms-permissions", mode),
                200,
                "set the mode",
            )?;
        }
        Ok(())
    }

    /// The filesystem root, which the second identity may search but not otherwise use.
    fn hns_root(&self, other: &str) -> Result<()> {
        self.hns(
            Call::blob(PATCH, "/?action=setAccessControl").header(
                "x-ms-acl",
                &format!("user::rwx,user:{other}:--x,group::---,mask::--x,other::---"),
            ),
            200,
            "let the second identity search the root",
        )
    }

    fn acl_of(path: &str) -> Call {
        dfs(Call::blob(HEAD, &format!("{path}?action=getAccessControl")))
    }

    /// Row D-05: reading and setting owner, group and ACL, inheritance and a denied identity.
    pub(super) fn hns_access_control(&mut self) -> Result<()> {
        let (me, other) = self.identities()?;
        self.hns_root(&other)?;
        self.hns(
            Call::blob(PUT, "/d?resource=directory"),
            201,
            "create the directory",
        )?;
        self.step(
            "Get Access Control of a new directory",
            Self::acl_of("/d"),
            ACCESS,
        )?;
        let acl = format!(
            "user::rwx,user:{other}:r-x,group::r-x,mask::r-x,other::---,\
             default:user::rwx,default:user:{other}:r-x,default:group::r-x,default:mask::r-x,default:other::---"
        );
        self.step(
            "Set Access Control with an owner, a group and a named entry",
            dfs(Call::blob(PATCH, "/d?action=setAccessControl")
                .header("x-ms-owner", &me)
                .header("x-ms-group", &other)
                .header("x-ms-acl", &acl)),
            Show::default(),
        )?;
        self.step(
            "Get Access Control after the change",
            Self::acl_of("/d"),
            ACCESS,
        )?;
        self.step(
            "Create Directory under one with a default ACL",
            dfs(Call::blob(PUT, "/d/child?resource=directory")),
            Show::default(),
        )?;
        self.step(
            "Get Access Control of the new child",
            Self::acl_of("/d/child"),
            ACCESS,
        )?;
        self.step(
            "Create File in a directory the second identity may only read",
            dfs(Call::blob(PUT, "/d/denied.txt?resource=file").by_other()),
            Show::default(),
        )?;
        self.step(
            "Set Access Control with an invalid ACL",
            dfs(Call::blob(PATCH, "/d?action=setAccessControl").header("x-ms-acl", "bogus")),
            Show::default(),
        )?;
        self.step(
            "Get Access Control after the rejection",
            Self::acl_of("/d"),
            ACCESS,
        )?;
        Ok(())
    }

    /// A tree of the second identity's, with a directory it cannot search, one it does not own and
    /// the siblings around them. Its entries sort in the order a recursive call visits them.
    fn acl_tree(&self, root: &str, me: &str, other: &str) -> Result<()> {
        self.hns_path("directory", root, other, None)?;
        self.hns_path("directory", &format!("{root}/a-mid"), other, Some("0600"))?;
        self.hns_path("file", &format!("{root}/a-mid/f1.txt"), other, None)?;
        self.hns_path("directory", &format!("{root}/b-sib"), other, None)?;
        self.hns_path("directory", &format!("{root}/c-foreign"), me, Some("0755"))?;
        self.hns_path(
            "file",
            &format!("{root}/c-foreign/f2.txt"),
            me,
            Some("0644"),
        )?;
        self.hns_path("directory", &format!("{root}/z-late"), other, None)
    }

    fn recursive(path: &str, flag: bool, acl: &str) -> Call {
        let query = format!(
            "{path}?action=setAccessControlRecursive&mode=set&forceFlag={flag}&maxRecords=4"
        );
        dfs(Call::blob(PATCH, &query).header("x-ms-acl", acl).by_other())
    }

    /// Row D-15: Set Access Control Recursive with and without `forceFlag`, and traversal rights.
    pub(super) fn hns_recursive_acl(&mut self) -> Result<()> {
        let (me, other) = self.identities()?;
        self.hns_root(&other)?;
        self.acl_tree("/t1", &me, &other)?;
        self.acl_tree("/t2", &me, &other)?;
        let set = format!("user::rwx,user:{other}:r-x,group::r-x,mask::r-x,other::---");
        self.step(
            "Set Access Control Recursive without forceFlag hits a denial",
            Self::recursive("/t1", false, &set),
            RECURSIVE,
        )?;
        self.step(
            "Get Access Control of the unvisited sibling",
            Self::acl_of("/t1/z-late"),
            ACCESS,
        )?;
        self.step(
            "Set Access Control Recursive with forceFlag goes on",
            Self::recursive("/t2", true, &set),
            RECURSIVE,
        )?;
        self.step(
            "Get Access Control of the blocked child",
            Self::acl_of("/t2/c-foreign/f2.txt"),
            ACCESS,
        )?;
        self.step(
            "Get Access Control of the reachable sibling",
            Self::acl_of("/t2/b-sib"),
            ACCESS,
        )?;
        self.hns_path("directory", "/c", &other, Some("0755"))?;
        self.hns_path("file", "/c/child.txt", &other, None)?;
        let unsearchable = "user::rw-,group::r--,other::---";
        self.step(
            "Set Access Control Recursive that removes the caller execute right",
            Self::recursive("/c", false, unsearchable),
            RECURSIVE,
        )?;
        self.step(
            "Get Access Control of the child it changed",
            Self::acl_of("/c/child.txt"),
            ACCESS,
        )?;
        self.step(
            "Set Access Control Recursive on a directory it cannot search",
            Self::recursive("/c", false, &set),
            RECURSIVE,
        )?;
        self.step(
            "Get Access Control of the child after the repeat",
            Self::acl_of("/c/child.txt"),
            ACCESS,
        )?;
        Ok(())
    }

    /// Row T-07: a Table reader may read, may not write, and a contributor may.
    pub(super) fn table_bearer_roles(&mut self) -> Result<()> {
        let write = |call: Call, value: &str| {
            json(call)
                .header("if-match", "*")
                .body(&entity("r1", value))
        };
        self.setup(
            json(Call::blob(POST, "").header("prefer", "return-no-content"))
                .body(&entity("r1", "seed")),
            204,
            "seed an entity",
        )?;
        let read = || json(Call::blob(GET, &row_path("r1"))).by_other();
        self.step("Query Entities with a reader bearer token", read(), READ)?;
        self.step(
            "Update Entity with a reader bearer token",
            write(Call::blob(PUT, &row_path("r1")), "changed").by_other(),
            Show::default(),
        )?;
        self.step("Query Entities again as the reader", read(), READ)?;
        self.step(
            "Update Entity with a contributor bearer token",
            write(Call::blob(PUT, &row_path("r1")), "changed"),
            Show::empty_body(&["etag"], &[]),
        )?;
        Ok(())
    }
}

/// Azuifer with `--oauth jwks`, so that a token's roles count, for the Table journey.
pub(super) fn local_table_roles(case: Case) -> Result<super::Cassette> {
    use crate::contracts::cassette::Source;
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("jwks.json");
    std::fs::write(&path, crate::jwks("test-key"))?;
    let server = crate::Server::start(
        &[
            "--in-memory",
            "--services",
            "table",
            "--tls-generate",
            "--oauth",
            "jwks",
            "--oauth-jwks",
            path.to_str().context("the JWKS path is not UTF-8")?,
            "--oauth-issuer",
            ISSUER_V1,
        ],
        &[],
    );
    let client = crate::client(Some(&server.generated_certificate()));
    let endpoint = reqwest::Url::parse(&format!("{}/{}/", server.url("table"), crate::ACCOUNT))?;
    let contributor = crate::signed(&with_roles(
        claims(ISSUER_V1, STORAGE, 3600),
        &["Storage Table Data Contributor"],
    ));
    super::observe(&client, &endpoint, &contributor, Source::Synthetic, case)
}
