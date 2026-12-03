//! Four edge cases an external audit raised, each recorded against live Azure: a recursive DFS
//! delete over a leased file, writes to a Files share whose lease is breaking, a Table filter on
//! a property an entity lacks, and a Shared Key request with repeated query parameter names.
//! Every journey signs with the account key, so no second identity or role is involved.

use super::{
    Case, Cassette, Expect, Show, files_keys,
    probe::{self, Call, Probe, Store},
};
use crate::contracts::cassette::Source;
use anyhow::Result;
use reqwest::{Method, Url, blocking::Client};

const PUT: Method = Method::PUT;
const GET: Method = Method::GET;
const HEAD: Method = Method::HEAD;
const POST: Method = Method::POST;
const DELETE: Method = Method::DELETE;
const LEASE: &str = "11111111-1111-4111-8111-111111111111";
const FORMAT: &str = "application/json;odata=nometadata";

const KEYS: Show<'static> = Show {
    present: &[],
    exact: &[],
    body: Expect::Keys,
};
const STATE: Show<'static> = Show::empty_body(
    &["etag", "last-modified"],
    &["x-ms-lease-state", "x-ms-lease-status"],
);

/// The HNS journey: a filesystem on the Blob endpoint, signed with the account key.
pub(super) fn observe_hns(
    client: &Client,
    blob: &Url,
    dfs: &Url,
    bearer: &str,
    source: Source,
    case: Case,
) -> Result<Cassette> {
    probe::with_share(
        client,
        blob,
        bearer,
        source,
        Store::Container,
        |filesystem| {
            let mut probe = Probe::new(client, blob, bearer, filesystem)
                .with_dfs(dfs.clone())
                .with_key(files_keys::key_for(source)?);
            match case {
                Case::DfsRecursiveDeleteLease => probe.audit_recursive_delete_lease()?,
                _ => anyhow::bail!("{case:?} is not an audit HNS case"),
            }
            Ok(Cassette::from_probe(source, case, probe))
        },
    )
}

fn keyed(call: Call) -> Call {
    call.intent(None).shared_key()
}

fn dfs(call: Call) -> Call {
    call.dfs().shared_key()
}

/// Escapes the few characters a filter expression uses.
fn filter(expression: &str) -> String {
    expression
        .replace(' ', "%20")
        .replace('\'', "%27")
        .replace('(', "%28")
        .replace(')', "%29")
}

impl Probe<'_> {
    /// Row F-56: what a Files share accepts without its lease ID while the lease is breaking.
    pub(super) fn audit_share_breaking_lease(&mut self) -> Result<()> {
        let lease = |action: &str| {
            keyed(Call::new(PUT, "?restype=share&comp=lease").header("x-ms-lease-action", action))
        };
        self.step(
            "Lease Share acquire",
            lease("acquire")
                .header("x-ms-lease-duration", "-1")
                .header("x-ms-proposed-lease-id", LEASE),
            Show::default(),
        )?;
        self.step(
            "Delete Share without the lease ID while it is leased",
            keyed(Call::new(DELETE, "?restype=share")),
            Show::default(),
        )?;
        self.step(
            "Lease Share break with a break period",
            lease("break").header("x-ms-lease-break-period", "20"),
            Show::default(),
        )?;
        self.step(
            "Get Share Properties while the lease is breaking",
            keyed(Call::new(HEAD, "?restype=share")),
            STATE,
        )?;
        self.step(
            "Set Share Metadata without the lease ID while breaking",
            keyed(Call::new(PUT, "?restype=share&comp=metadata").header("x-ms-meta-audit", "one")),
            Show::default(),
        )?;
        self.step(
            "Set Share Properties without the lease ID while breaking",
            keyed(Call::new(PUT, "?restype=share&comp=properties").header("x-ms-share-quota", "3")),
            Show::default(),
        )?;
        self.step(
            "Create File without the lease ID while breaking",
            keyed(
                Call::new(PUT, "/audit-file")
                    .header("x-ms-type", "file")
                    .header("x-ms-content-length", "8"),
            ),
            Show::empty_body(&["etag"], &[]),
        )?;
        self.step(
            "Set Share Metadata with the lease ID while breaking",
            keyed(
                Call::new(PUT, "?restype=share&comp=metadata")
                    .header("x-ms-meta-audit", "two")
                    .header("x-ms-lease-id", LEASE),
            ),
            Show::empty_body(&["etag"], &[]),
        )?;
        self.step(
            "Delete Share without the lease ID while breaking",
            keyed(Call::new(DELETE, "?restype=share")),
            Show::default(),
        )?;
        // End the lease now so the share can be deleted at cleanup.
        self.step(
            "Lease Share break with no break period",
            lease("break").header("x-ms-lease-break-period", "0"),
            Show::default(),
        )?;
        Ok(())
    }

    fn audit_entity(&self, partition: &str, extra: &str) -> Result<()> {
        self.setup(
            Call::blob(POST, "")
                .table_key()
                .header("accept", FORMAT)
                .header("dataserviceversion", "3.0")
                .header("prefer", "return-no-content")
                .header("content-type", "application/json")
                .body(
                    format!("{{\"PartitionKey\":\"{partition}\",\"RowKey\":\"r1\"{extra}}}")
                        .as_bytes(),
                ),
            204,
            "insert a test entity",
        )
    }

    /// Row T-23: how a comparison treats an entity that lacks the property. Partitions `a` and
    /// `b` carry `Prop` ('x' and 'y'); partition `c` has none.
    pub(super) fn audit_table_missing_property(&mut self) -> Result<()> {
        self.audit_entity("a", ",\"Prop\":\"x\"")?;
        self.audit_entity("b", ",\"Prop\":\"y\"")?;
        self.audit_entity("c", ",\"Other\":1")?;
        for (step, expression) in [
            ("ne", "Prop ne 'x'"),
            ("not eq", "not (Prop eq 'x')"),
            ("not ne", "not (Prop ne 'x')"),
            ("eq", "Prop eq 'x'"),
            ("lt", "Prop lt 'z'"),
            ("gt", "Prop gt 'a'"),
            ("ne or key", "Prop ne 'x' or PartitionKey eq 'c'"),
            ("ne and key", "Prop ne 'y' and PartitionKey eq 'c'"),
        ] {
            self.step(
                &format!("Query Entities with a filter of {step} on a missing property"),
                Call::blob(GET, &format!("()?%24filter={}", filter(expression)))
                    .table_key()
                    .header("accept", FORMAT)
                    .header("dataserviceversion", "3.0"),
                KEYS,
            )?;
        }
        Ok(())
    }

    /// Row B-71: Shared Key canonicalization of a query name that appears more than once.
    pub(super) fn audit_repeated_query_names(&mut self) -> Result<()> {
        let prefix = self.share().to_owned();
        for (step, query) in [
            ("an unknown name once", "&foo=a"),
            ("an unknown name twice", "&foo=b&foo=a"),
            ("include twice", "&include=metadata&include=deleted"),
        ] {
            self.step(
                &format!("List Containers with {step}"),
                Call::blob(GET, &format!("?comp=list&prefix={prefix}{query}"))
                    .account()
                    .shared_key(),
                Show::XML_LEAVES,
            )?;
        }
        Ok(())
    }

    fn audit_path(&self, name: &str) -> Result<()> {
        self.setup(
            dfs(Call::blob(PUT, &format!("/{name}?resource=file"))),
            201,
            "create a file",
        )
    }

    /// Row D-26: a recursive delete over a tree with a leased file below the directory.
    pub(super) fn audit_recursive_delete_lease(&mut self) -> Result<()> {
        for name in ["d/a/f1", "d/a/f2", "d/b/c/f3", "d/b/f4", "d/z/f5"] {
            self.audit_path(name)?;
        }
        self.step(
            "Lease Blob acquire on a file deep in the tree",
            Call::blob(PUT, "/d/b/c/f3?comp=lease")
                .shared_key()
                .header("x-ms-lease-action", "acquire")
                .header("x-ms-lease-duration", "-1")
                .header("x-ms-proposed-lease-id", LEASE),
            Show::empty_body(&["x-ms-lease-id"], &[]),
        )?;
        self.step(
            "Delete Path of the leased file without the lease ID",
            dfs(Call::blob(DELETE, "/d/b/c/f3")),
            Show::default(),
        )?;
        self.step(
            "Delete Path recursive over the leased file without the lease ID",
            dfs(Call::blob(DELETE, "/d?recursive=true")),
            Show::default(),
        )?;
        for (step, path) in [
            ("an earlier sibling", "d/a/f1"),
            ("the leased file", "d/b/c/f3"),
            ("a later sibling", "d/z/f5"),
        ] {
            self.step(
                &format!("Get Properties of {step} after the delete"),
                dfs(Call::blob(HEAD, &format!("/{path}"))),
                Show::default(),
            )?;
        }
        Ok(())
    }
}
