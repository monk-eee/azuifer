//! The HTTP transport seam for FileREST (ADR-0078, Phase 4c).
//!
//! `routerama` only splits the raw request path into its shape: `/{account}`,
//! `/{account}/{share}` or `/{account}/{share}/{path}`. Its captures stay `&str`, so no byte is
//! percent-decoded, case-folded or collapsed here. Empty segments, trailing slashes and dots, `.`
//! and `..` components and `%2F` inside the entry path all reach the same validation as before,
//! and Shared Key and SAS canonicalization still see the path the client signed. Method dispatch
//! stays in `request::route`.

// The resolver macro expands to `field: field` initializers.
#![allow(clippy::redundant_field_names)]

use routerama::{ResolveError, resolver};
use std::sync::LazyLock;

#[resolver(name = ShapeResolver)]
#[allow(
    clippy::redundant_field_names,
    reason = "emitted by the routerama resolver macro"
)]
enum Shape<'p> {
    #[route(GET, "/{account}")]
    Account { account: &'p str },
    #[route(GET, "/{account}/{share}")]
    Share { account: &'p str, share: &'p str },
    #[route(GET, "/{account}/{share}/{path=**}")]
    Entry {
        account: &'p str,
        share: &'p str,
        path: &'p str,
    },
}

/// The raw, still percent-encoded segments of a FileREST path.
#[derive(Debug, Eq, PartialEq)]
pub(super) struct Parts<'p> {
    pub(super) account: &'p str,
    pub(super) share: Option<&'p str>,
    /// Everything after the share, including empty segments and a trailing slash.
    pub(super) path: &'p str,
}

static SHAPES: LazyLock<ShapeResolver> = LazyLock::new(Shape::resolver);

/// The segments of `path`, or `None` when it addresses no FileREST resource: it does not start
/// with `/`, or the account or the share segment is empty while something follows it.
///
/// `/{account}/` and `/{account}//` are the account root, which the Azure service accepts and
/// `routerama` does not match, so they are recognized here.
pub(super) fn split(path: &str) -> Option<Parts<'_>> {
    if !path.starts_with('/') {
        return None;
    }
    match SHAPES.resolve("GET", path) {
        Ok(Shape::Account { account }) => Some(Parts {
            account,
            share: None,
            path: "",
        }),
        Ok(Shape::Share { account, share }) => Some(Parts {
            account,
            share: Some(share),
            path: "",
        }),
        Ok(Shape::Entry {
            account,
            share,
            path,
        }) => Some(Parts {
            account,
            share: Some(share),
            path,
        }),
        Err(ResolveError::NotFound(_)) => {
            let (account, slashes) = path.strip_prefix('/')?.split_once('/')?;
            (!account.is_empty() && matches!(slashes, "" | "/")).then_some(Parts {
                account,
                share: None,
                path: "",
            })
        }
        Err(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The hand-written split this seam replaced, as an oracle. It returns parts for every path
    /// that starts with `/`; the caller then rejected an empty account, and a share-less path
    /// that was not empty, as an invalid URI.
    fn legacy(path: &str) -> Option<Parts<'_>> {
        let rest = path.strip_prefix('/')?;
        let mut segments = rest.splitn(3, '/');
        let account = segments.next().unwrap_or_default();
        let share = segments.next().filter(|share| !share.is_empty());
        let path = segments.next().unwrap_or_default();
        (!account.is_empty() && (share.is_some() || path.is_empty())).then_some(Parts {
            account,
            share,
            path,
        })
    }

    #[test]
    fn captures_stay_raw() {
        assert_eq!(
            split("/acct/share/Dir%20One//a%2Fb./"),
            Some(Parts {
                account: "acct",
                share: Some("share"),
                path: "Dir%20One//a%2Fb./",
            })
        );
        assert_eq!(
            split("/acct/share/"),
            Some(Parts {
                account: "acct",
                share: Some("share"),
                path: "",
            })
        );
    }

    #[test]
    fn the_account_root_and_paths_that_address_nothing() {
        for root in ["/acct", "/acct/", "/acct//"] {
            let parts = split(root).expect(root);
            assert_eq!((parts.account, parts.share, parts.path), ("acct", None, ""));
        }
        for nothing in [
            "",
            "acct",
            "/",
            "//",
            "//share",
            "/acct///",
            "/acct//file",
            "/acct//a/b",
        ] {
            assert!(split(nothing).is_none(), "{nothing}");
        }
    }

    #[test]
    fn every_short_path_splits_as_the_hand_written_parser_did() {
        const PIECES: [&str; 6] = ["/", "a", "s", ".", "%2F", "x"];
        let mut checked = 0_u32;
        let mut stack: Vec<usize> = Vec::new();
        // Every sequence of up to six pieces, so empty segments and runs of slashes all appear.
        loop {
            let path: String = stack.iter().map(|&piece| PIECES[piece]).collect();
            assert_eq!(split(&path), legacy(&path), "{path:?}");
            checked += 1;
            if stack.len() < 6 {
                stack.push(0);
                continue;
            }
            while stack.last() == Some(&(PIECES.len() - 1)) {
                stack.pop();
            }
            match stack.last_mut() {
                Some(last) => *last += 1,
                None => break,
            }
        }
        assert!(checked > 50_000, "{checked}");
    }
}
