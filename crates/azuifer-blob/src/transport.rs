//! The HTTP transport seam for Blob and Data Lake paths (ADR-0078, Phase 4d).
//!
//! `routerama` splits the account and container off the raw request path. Its captures stay
//! `&str`, so no byte is percent-decoded, case-folded or collapsed here: double slashes, trailing
//! dots and `%2F` reach the same validation as before, and Shared Key canonicalization still sees
//! the path the client signed. A blob name may hold any number of slashes, which a route cannot
//! capture, so the seam resolves the first two segments and hands the rest back untouched.

// The resolver macro expands to `field: field` initializers.
#![allow(clippy::redundant_field_names)]

use routerama::resolver;
use std::sync::LazyLock;

#[resolver(name = ShapeResolver)]
#[allow(
    clippy::redundant_field_names,
    reason = "emitted by the routerama resolver macro"
)]
enum Shape<'p> {
    #[route(GET, "/{account}")]
    Account { account: &'p str },
    #[route(GET, "/{account}/{container}")]
    Container {
        account: &'p str,
        container: &'p str,
    },
}

static SHAPES: LazyLock<ShapeResolver> = LazyLock::new(Shape::resolver);

/// The raw pieces of a Blob or Data Lake path: the segments before the first two slashes, and
/// whatever follows the container's slash, byte for byte.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Segments<'p> {
    pub(crate) account: &'p str,
    pub(crate) container: Option<&'p str>,
    pub(crate) blob: Option<&'p str>,
}

/// Splits `path`, or `None` when it does not start with `/`. An empty segment matches no route,
/// so those paths are split by position and the validators report the empty name.
pub(crate) fn segments(path: &str) -> Option<Segments<'_>> {
    let rest = path.strip_prefix('/')?;
    let (head, blob) = match rest.split_once('/') {
        None => (path, None),
        Some((account, below)) => match below.split_once('/') {
            None => (path, None),
            Some((container, blob)) => {
                let end = 1 + account.len() + 1 + container.len();
                (&path[..end], Some(blob))
            }
        },
    };
    Some(match SHAPES.resolve("GET", head) {
        Ok(Shape::Account { account }) => Segments {
            account,
            container: None,
            blob,
        },
        Ok(Shape::Container { account, container }) => Segments {
            account,
            container: Some(container),
            blob,
        },
        Err(_) => {
            let mut parts = rest.splitn(3, '/');
            Segments {
                account: parts.next().unwrap_or_default(),
                container: parts.next(),
                blob: parts.next(),
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(path: &str) -> Option<(&str, Option<&str>, Option<&str>)> {
        segments(path).map(|s| (s.account, s.container, s.blob))
    }

    #[test]
    fn captures_are_raw_and_the_blob_keeps_every_slash() {
        assert_eq!(
            raw("/a/c/x//y/%2F./z."),
            Some(("a", Some("c"), Some("x//y/%2F./z.")))
        );
        assert_eq!(raw("/a/c%2Fd"), Some(("a", Some("c%2Fd"), None)));
        assert_eq!(raw("/a/c/"), Some(("a", Some("c"), Some(""))));
        assert_eq!(raw("/a"), Some(("a", None, None)));
    }

    #[test]
    fn empty_segments_and_a_missing_root_are_left_to_the_validators() {
        assert_eq!(raw("/a/"), Some(("a", Some(""), None)));
        assert_eq!(raw("/a//b"), Some(("a", Some(""), Some("b"))));
        assert_eq!(raw("//c/b"), Some(("", Some("c"), Some("b"))));
        assert_eq!(raw("/"), Some(("", None, None)));
        assert_eq!(raw("a/c"), None);
        assert_eq!(raw(""), None);
    }
}
