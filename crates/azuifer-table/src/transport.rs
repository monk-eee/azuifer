//! The HTTP transport seam for Table (ADR-0078, Phase 4b).
//!
//! `routerama` checks the shape of the raw request path and returns the account segment as a
//! `&str` slice of it. Nothing is percent-decoded, case-folded or collapsed here, so entity keys
//! such as `Tables('a%2Fb')`, double slashes, trailing dots and the `-secondary` suffix reach the
//! same validation as before, and Shared Key canonicalization still sees the path the client
//! signed. The resource tail is left raw for `parse_target`. Header reads use Oxidizer's
//! `HeaderMapExt` directly (`get_str_value` is `get(..).to_str().ok()`).

// The resolver macro expands to `field: field` initializers.
#![allow(clippy::redundant_field_names)]

use routerama::resolver;
use std::sync::LazyLock;

/// Every path shape a Table request can take: the account, optionally one resource, or the
/// secondary form `/{account}-secondary/{account}/{resource}`.
#[resolver(name = ShapeResolver)]
#[expect(
    dead_code,
    reason = "routerama needs a field per capture; only the account is read"
)]
#[allow(
    clippy::redundant_field_names,
    reason = "emitted by the routerama resolver macro"
)]
enum Shape<'p> {
    #[route(GET, "/{account}")]
    Account { account: &'p str },
    #[route(GET, "/{account}/{one}")]
    One { account: &'p str, one: &'p str },
    #[route(GET, "/{account}/{one}/{two}")]
    Two {
        account: &'p str,
        one: &'p str,
        two: &'p str,
    },
}

static SHAPES: LazyLock<ShapeResolver> = LazyLock::new(Shape::resolver);

/// Splits `path` into the raw account segment and the raw tail after it, or `None` when the
/// path has no Table shape. One trailing slash does not change the shape and stays in the tail.
/// The method is irrelevant to the shape, so every route is registered under `GET`.
pub(super) fn split_account(path: &str) -> Option<(&str, &str)> {
    if !path.starts_with('/') {
        return None;
    }
    let trimmed = path.strip_suffix('/').unwrap_or(path);
    let account = match SHAPES.resolve("GET", trimmed).ok()? {
        Shape::Account { account } | Shape::One { account, .. } | Shape::Two { account, .. } => {
            account
        }
    };
    Some((account, path.get(account.len() + 2..).unwrap_or_default()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_account_and_tail_stay_raw() {
        assert_eq!(split_account("/a"), Some(("a", "")));
        assert_eq!(split_account("/a/"), Some(("a", "")));
        assert_eq!(split_account("/a/Tables"), Some(("a", "Tables")));
        assert_eq!(split_account("/a/Tables/"), Some(("a", "Tables/")));
        assert_eq!(
            split_account("/a-secondary/a/t"),
            Some(("a-secondary", "a/t"))
        );
        assert_eq!(
            split_account("/a/t%2Fx(%27k%27)"),
            Some(("a", "t%2Fx(%27k%27)"))
        );
        for path in ["", "a", "//a", "/a//t", "/a/b/c/d", "/a/b//", "/a//"] {
            assert_eq!(split_account(path), None, "{path}");
        }
    }
}
