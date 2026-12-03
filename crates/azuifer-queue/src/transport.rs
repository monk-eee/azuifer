//! The HTTP transport seam for Queue (ADR-0078, Phase 4b).
//!
//! `routerama` only splits the raw request path into its shape. Its captures stay `&str`, so no
//! byte is percent-decoded, case-folded or collapsed here: wire-significant bytes (double
//! slashes, trailing dots, `%2F`, colons) reach the same validation as before, and Shared Key
//! canonicalization still sees the path the client signed. Method dispatch stays in `route`.

// The resolver macro expands to `field: field` initializers.
#![allow(clippy::redundant_field_names)]

use routerama::resolver;
use std::sync::LazyLock;

#[resolver(name = ShapeResolver)]
#[allow(
    clippy::redundant_field_names,
    reason = "emitted by the routerama resolver macro"
)]
pub(crate) enum Shape<'p> {
    #[route(GET, "/{account}")]
    Service { account: &'p str },
    #[route(GET, "/{account}/{queue}")]
    Queue { account: &'p str, queue: &'p str },
    #[route(GET, "/{account}/{queue}/messages")]
    Messages { account: &'p str, queue: &'p str },
    #[route(GET, "/{account}/{queue}/messages/{id}")]
    Message {
        account: &'p str,
        queue: &'p str,
        id: &'p str,
    },
}

impl Shape<'_> {
    /// The raw account segment every shape starts with.
    pub(crate) fn account(&self) -> &str {
        match self {
            Self::Service { account }
            | Self::Queue { account, .. }
            | Self::Messages { account, .. }
            | Self::Message { account, .. } => account,
        }
    }
}

static SHAPES: LazyLock<ShapeResolver> = LazyLock::new(Shape::resolver);

/// The shape of `path`, or `None` when it addresses no Queue resource. One trailing slash is
/// ignored, except after a message ID. The method is irrelevant to the shape, so every route is
/// registered under `GET`.
pub(crate) fn shape(path: &str) -> Option<Shape<'_>> {
    if !path.starts_with('/') {
        return None;
    }
    let trimmed = path.strip_suffix('/').unwrap_or(path);
    let shape = SHAPES.resolve("GET", trimmed).ok()?;
    if trimmed.len() != path.len() && matches!(shape, Shape::Message { .. }) {
        return None;
    }
    Some(shape)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn captures_are_raw_and_empty_segments_do_not_match() {
        let Some(Shape::Message { account, queue, id }) = shape("/a/q%2Fx/messages/a:b%2F") else {
            panic!("a message path");
        };
        assert_eq!((account, queue, id), ("a", "q%2Fx", "a:b%2F"));
        assert!(matches!(shape("/a/q/"), Some(Shape::Queue { .. })));
        for path in [
            "",
            "a",
            "//a",
            "/a//q",
            "/a/q//messages",
            "/a/q/messages//",
            "/a/q/messages/m/",
            "/a/q/x",
        ] {
            assert!(shape(path).is_none(), "{path}");
        }
    }
}
