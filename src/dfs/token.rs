//! Continuation tokens of the DFS operations that return `x-ms-continuation`.

use azuifer_core::domain::{Error, Result};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

const VERSION: &str = "v1:";
const DELETE_VERSION: &str = "v2:";
const MAX_TOKEN: usize = 5462;

/// The path an interrupted batch stopped at, as an opaque header and query value.
/// Multi-batch recursive soft deletes also carry the parent directory's `deletion_id`
/// so every batch archives descendants under the same parent identifier.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Continuation {
    path: String,
    deletion_id: Option<String>,
}

impl Continuation {
    pub(super) fn after(path: &str) -> Self {
        Self {
            path: path.to_owned(),
            deletion_id: None,
        }
    }

    pub(super) fn delete(path: &str, deletion_id: Option<String>) -> Self {
        Self {
            path: path.to_owned(),
            deletion_id,
        }
    }

    pub(super) fn path(&self) -> &str {
        &self.path
    }

    pub(super) fn deletion_id(&self) -> Option<&str> {
        self.deletion_id.as_deref()
    }

    pub(super) fn into_deletion_id(self) -> Option<String> {
        self.deletion_id
    }

    pub(super) fn parse(value: &str) -> Result<Self> {
        if value.len() > MAX_TOKEN {
            return Err(Error::InvalidQuery);
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(value)
            .map_err(|_| Error::InvalidQuery)?;
        let text = String::from_utf8(bytes).map_err(|_| Error::InvalidQuery)?;
        if let Some(path) = text.strip_prefix(VERSION) {
            return Ok(Self {
                path: path.to_owned(),
                deletion_id: None,
            });
        }
        if let Some(rest) = text.strip_prefix(DELETE_VERSION) {
            let (id, path) = rest.split_once(':').ok_or(Error::InvalidQuery)?;
            if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) || path.is_empty() {
                return Err(Error::InvalidQuery);
            }
            return Ok(Self {
                path: path.to_owned(),
                deletion_id: Some(id.to_owned()),
            });
        }
        Err(Error::InvalidQuery)
    }

    pub(super) fn render(&self) -> String {
        match &self.deletion_id {
            Some(id) => URL_SAFE_NO_PAD.encode(format!("{DELETE_VERSION}{id}:{}", self.path)),
            None => URL_SAFE_NO_PAD.encode(format!("{VERSION}{}", self.path)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_round_trips_any_path_including_the_filesystem_root() {
        for path in ["", "a", "dir/sub dir/é.txt"] {
            let token = Continuation::after(path).render();
            assert!(!token.is_empty());
            let parsed = Continuation::parse(&token).unwrap();
            assert_eq!(parsed.path(), path);
            assert_eq!(parsed.deletion_id(), None);
        }
    }

    #[test]
    fn delete_continuation_round_trips_deletion_id() {
        let token = Continuation::delete("dir/sub", Some("133000000000000000".into())).render();
        let parsed = Continuation::parse(&token).unwrap();
        assert_eq!(parsed.path(), "dir/sub");
        assert_eq!(parsed.deletion_id(), Some("133000000000000000"));
        assert_eq!(
            parsed.into_deletion_id().as_deref(),
            Some("133000000000000000")
        );
    }

    #[test]
    fn tokens_that_were_not_issued_here_are_rejected() {
        for bad in [
            "*",
            "bm90LW1pbmU",
            &"A".repeat(6000),
            &URL_SAFE_NO_PAD.encode("v2:notdigits:dir"),
            &URL_SAFE_NO_PAD.encode("v2:123:"),
            &URL_SAFE_NO_PAD.encode("v2::dir"),
        ] {
            assert!(Continuation::parse(bad).is_err(), "{bad}");
        }
        assert!(Continuation::parse(&URL_SAFE_NO_PAD.encode([0xff, 0xfe])).is_err());
    }
}
