//! Blob container encryption scopes and customer-provided encryption keys (CPK, ADR-0064).
//!
//! Security invariant: raw AES-256 key bytes from `x-ms-encryption-key` are validated at the
//! HTTP edge, hashed with SHA-256, checked against `x-ms-encryption-key-sha256`, and dropped
//! immediately. [`CustomerKey`] stores only the Base64-encoded SHA-256 digest so raw key
//! material is never logged, stored in SQLite, or echoed in responses.

use axum::http::{HeaderMap, HeaderValue};
use azuifer_core::auth::header;
use azuifer_core::domain::{Error, Result};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Azure's built-in account-level default encryption scope name.
pub(crate) const ACCOUNT_ENCRYPTION_KEY: &str = "$account-encryption-key";

/// Container encryption headers accepted on Create Container.
pub(crate) const CONTAINER_HEADERS: &[&str] = &[
    "x-ms-default-encryption-scope",
    "x-ms-deny-encryption-scope-override",
];

/// CPK headers accepted on Blob reads, properties, metadata, and snapshots.
pub(crate) const CPK_HEADERS: &[&str] = &[
    "x-ms-encryption-key",
    "x-ms-encryption-key-sha256",
    "x-ms-encryption-algorithm",
];

/// Blob encryption headers accepted on Blob writes (either scope or CPK, never both).
pub(crate) const BLOB_WRITE_HEADERS: &[&str] = &[
    "x-ms-encryption-scope",
    "x-ms-encryption-key",
    "x-ms-encryption-key-sha256",
    "x-ms-encryption-algorithm",
];

/// Container-level default encryption scope policy stored on a container.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct ContainerEncryption {
    /// `None` represents `$account-encryption-key`.
    pub(crate) default_scope: Option<String>,
    pub(crate) deny_override: bool,
}

impl ContainerEncryption {
    pub(crate) fn parse(headers: &HeaderMap) -> Result<Self> {
        let raw_scope = header(headers, "x-ms-default-encryption-scope")?;
        let raw_deny = header(headers, "x-ms-deny-encryption-scope-override")?;
        if raw_scope.is_none() && raw_deny.is_some() {
            return Err(Error::InvalidHeader);
        }
        let default_scope = match raw_scope {
            None => None,
            Some(value) => parse_scope_name(value)?,
        };
        let deny_override = match raw_deny {
            None => false,
            Some("true") => true,
            Some("false") => false,
            Some(_) => return Err(Error::InvalidHeader),
        };
        Ok(Self {
            default_scope,
            deny_override,
        })
    }

    pub(crate) fn from_stored(default_scope: String, deny_override: i64) -> Self {
        let default_scope = if default_scope.is_empty() || default_scope == ACCOUNT_ENCRYPTION_KEY {
            None
        } else {
            Some(default_scope)
        };
        Self {
            default_scope,
            deny_override: deny_override != 0,
        }
    }

    pub(crate) fn stored_scope(&self) -> &str {
        self.default_scope.as_deref().unwrap_or("")
    }

    /// The scope name emitted on `Get Container Properties` and `List Containers`.
    pub(crate) fn display_scope(&self) -> &str {
        self.default_scope
            .as_deref()
            .unwrap_or(ACCOUNT_ENCRYPTION_KEY)
    }

    pub(crate) fn deny_override_str(&self) -> &'static str {
        if self.deny_override { "true" } else { "false" }
    }
}

/// Validated customer-provided encryption key digest. Never holds raw key material.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CustomerKey {
    sha256: String,
}

impl CustomerKey {
    pub(crate) fn parse(headers: &HeaderMap) -> Result<Option<Self>> {
        let key = header(headers, "x-ms-encryption-key")?;
        let sha256 = header(headers, "x-ms-encryption-key-sha256")?;
        let algorithm = header(headers, "x-ms-encryption-algorithm")?;
        match (key, sha256, algorithm) {
            (None, None, None) => Ok(None),
            (Some(key), Some(sha256), Some(algorithm)) => {
                if algorithm != "AES256" {
                    return Err(Error::InvalidHeader);
                }
                let raw = azuifer_core::privacy::Credential::new(
                    STANDARD.decode(key).map_err(|_| Error::InvalidHeader)?,
                );
                if raw.expose().len() != 32 {
                    return Err(Error::InvalidHeader);
                }
                let provided = STANDARD.decode(sha256).map_err(|_| Error::InvalidHeader)?;
                if provided.len() != 32 {
                    return Err(Error::InvalidHeader);
                }
                let digest = Sha256::digest(raw.expose());
                if !ct_eq(&provided, digest.as_slice()) {
                    return Err(Error::InvalidHeader);
                }
                Ok(Some(Self {
                    sha256: STANDARD.encode(digest),
                }))
            }
            _ => Err(Error::InvalidHeader),
        }
    }

    pub(crate) fn sha256(&self) -> &str {
        &self.sha256
    }

    /// Returns true if `stored` equals this key's SHA-256 digest in constant time.
    pub(crate) fn matches(&self, stored: &str) -> bool {
        ct_eq(self.sha256.as_bytes(), stored.as_bytes())
    }
}

/// Encryption parameters parsed from a Blob write request.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) enum EncryptionRequest {
    #[default]
    None,
    /// Explicit `x-ms-encryption-scope`. `None` means `$account-encryption-key`.
    Scope(Option<String>),
    /// Validated CPK headers (`x-ms-encryption-key*`).
    CustomerKey(CustomerKey),
}

impl EncryptionRequest {
    pub(crate) fn parse(headers: &HeaderMap) -> Result<Self> {
        let scope = header(headers, "x-ms-encryption-scope")?;
        let cpk = CustomerKey::parse(headers)?;
        match (scope, cpk) {
            (Some(_), Some(_)) => Err(Error::InvalidHeader),
            (Some(value), None) => Ok(Self::Scope(parse_scope_name(value)?)),
            (None, Some(key)) => Ok(Self::CustomerKey(key)),
            (None, None) => Ok(Self::None),
        }
    }
}

/// Effective encryption metadata persisted on a blob, history row, or staged block.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct BlobEncryption {
    /// Non-default encryption scope name; `None` means account key (or CPK).
    pub(crate) scope: Option<String>,
    /// Base64-encoded SHA-256 digest when encrypted with a customer-provided key.
    pub(crate) cpk_sha256: Option<String>,
}

impl BlobEncryption {
    pub(crate) fn from_stored(scope: String, cpk_sha256: String) -> Self {
        let scope = if scope.is_empty() || scope == ACCOUNT_ENCRYPTION_KEY {
            None
        } else {
            Some(scope)
        };
        let cpk_sha256 = if cpk_sha256.is_empty() {
            None
        } else {
            Some(cpk_sha256)
        };
        Self { scope, cpk_sha256 }
    }

    pub(crate) fn stored_scope(&self) -> &str {
        self.scope.as_deref().unwrap_or("")
    }

    pub(crate) fn stored_cpk(&self) -> &str {
        self.cpk_sha256.as_deref().unwrap_or("")
    }

    pub(crate) fn is_cpk(&self) -> bool {
        self.cpk_sha256.is_some()
    }
}

/// Validates a scope name: either `$account-encryption-key` (`None`) or 1–63 ASCII
/// alphanumeric characters with optional single interior hyphens.
fn parse_scope_name(value: &str) -> Result<Option<String>> {
    if value == ACCOUNT_ENCRYPTION_KEY {
        return Ok(None);
    }
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return Err(Error::InvalidHeader);
    }
    if bytes.first() == Some(&b'-') || bytes.last() == Some(&b'-') {
        return Err(Error::InvalidHeader);
    }
    let mut prev_hyphen = false;
    for &b in bytes {
        let valid = b.is_ascii_alphanumeric() || b == b'-';
        if !valid || (b == b'-' && prev_hyphen) {
            return Err(Error::InvalidHeader);
        }
        prev_hyphen = b == b'-';
    }
    Ok(Some(value.to_owned()))
}

/// Resolves the effective [`BlobEncryption`] for a blob creation, overwrite, or staged block
/// against the container's encryption policy.
pub(crate) fn resolve_create(
    container: &ContainerEncryption,
    requested: &EncryptionRequest,
) -> Result<BlobEncryption> {
    match requested {
        EncryptionRequest::None => Ok(BlobEncryption {
            scope: container.default_scope.clone(),
            cpk_sha256: None,
        }),
        EncryptionRequest::Scope(scope) => {
            if container.deny_override && scope.as_deref() != container.default_scope.as_deref() {
                return Err(Error::EncryptionPolicyForbidden);
            }
            Ok(BlobEncryption {
                scope: scope.clone(),
                cpk_sha256: None,
            })
        }
        EncryptionRequest::CustomerKey(key) => {
            if container.deny_override {
                return Err(Error::EncryptionPolicyForbidden);
            }
            Ok(BlobEncryption {
                scope: None,
                cpk_sha256: Some(key.sha256().to_owned()),
            })
        }
    }
}

/// Enforces CPK matching when reading, inspecting, or snapshotting an existing blob.
pub(crate) fn check_read(stored: &BlobEncryption, supplied: Option<&CustomerKey>) -> Result<()> {
    match (&stored.cpk_sha256, supplied) {
        (None, None) => Ok(()),
        (Some(expected), Some(key)) if key.matches(expected) => Ok(()),
        (Some(_), Some(_)) => Err(Error::BlobCustomerSpecifiedEncryptionMismatch),
        (Some(_), None) => Err(Error::BlobUsesCustomerSpecifiedEncryption),
        (None, Some(_)) => Err(Error::BlobDoesNotUseCustomerSpecifiedEncryption),
    }
}

/// Enforces CPK and scope rules when mutating an existing blob in place (`Put Page`,
/// `Append Block`, `Set Blob Metadata`, or `Snapshot Blob`).
///
/// If the blob uses CPK, a matching CPK is required and an explicit `x-ms-encryption-scope`
/// is rejected. If the blob does not use CPK, supplying CPK fails with
/// `BlobDoesNotUseCustomerSpecifiedEncryption`, and an explicit scope must still obey the
/// container's `deny_override` policy.
pub(crate) fn check_existing_write(
    container: &ContainerEncryption,
    stored: &BlobEncryption,
    requested: &EncryptionRequest,
) -> Result<BlobEncryption> {
    match (&stored.cpk_sha256, requested) {
        (Some(expected), EncryptionRequest::CustomerKey(key)) if key.matches(expected) => {
            Ok(stored.clone())
        }
        (Some(_), EncryptionRequest::CustomerKey(_)) => {
            Err(Error::BlobCustomerSpecifiedEncryptionMismatch)
        }
        (Some(_), _) => Err(Error::BlobUsesCustomerSpecifiedEncryption),
        (None, EncryptionRequest::CustomerKey(_)) => {
            Err(Error::BlobDoesNotUseCustomerSpecifiedEncryption)
        }
        (None, EncryptionRequest::None) => Ok(stored.clone()),
        (None, EncryptionRequest::Scope(scope)) => {
            if container.deny_override && scope.as_deref() != container.default_scope.as_deref() {
                return Err(Error::EncryptionPolicyForbidden);
            }
            Ok(stored.clone())
        }
    }
}

/// Writes `x-ms-request-server-encrypted: true` plus any CPK hash or non-default scope header
/// onto a write response.
pub(crate) fn write_response_headers(headers: &mut HeaderMap, encryption: &BlobEncryption) {
    headers.insert(
        "x-ms-request-server-encrypted",
        HeaderValue::from_static("true"),
    );
    insert_encryption_identity(headers, encryption);
}

/// Writes `x-ms-server-encrypted: true` plus any CPK hash or non-default scope header onto a
/// read / HEAD / metadata response.
pub(crate) fn read_response_headers(headers: &mut HeaderMap, encryption: &BlobEncryption) {
    headers.insert("x-ms-server-encrypted", HeaderValue::from_static("true"));
    insert_encryption_identity(headers, encryption);
}

pub(crate) fn insert_encryption_identity(headers: &mut HeaderMap, encryption: &BlobEncryption) {
    if let Some(sha) = &encryption.cpk_sha256
        && let Ok(value) = HeaderValue::from_str(sha)
    {
        headers.insert("x-ms-encryption-key-sha256", value);
    }
    if let Some(scope) = &encryption.scope
        && let Ok(value) = HeaderValue::from_str(scope)
    {
        headers.insert("x-ms-encryption-scope", value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut out = HeaderMap::new();
        for (name, value) in pairs {
            out.insert(*name, HeaderValue::from_str(value).unwrap());
        }
        out
    }

    fn valid_cpk_headers(seed: u8) -> (String, String) {
        let key_bytes = [seed; 32];
        let key_b64 = STANDARD.encode(key_bytes);
        let sha_b64 = STANDARD.encode(Sha256::digest(key_bytes));
        (key_b64, sha_b64)
    }

    #[test]
    fn container_encryption_validates_headers_and_defaults() {
        let default = ContainerEncryption::parse(&map(&[])).unwrap();
        assert_eq!(default.display_scope(), ACCOUNT_ENCRYPTION_KEY);
        assert!(!default.deny_override);

        let scoped = ContainerEncryption::parse(&map(&[
            ("x-ms-default-encryption-scope", "tenant-a"),
            ("x-ms-deny-encryption-scope-override", "true"),
        ]))
        .unwrap();
        assert_eq!(scoped.default_scope.as_deref(), Some("tenant-a"));
        assert!(scoped.deny_override);

        let account_key = ContainerEncryption::parse(&map(&[
            ("x-ms-default-encryption-scope", "$account-encryption-key"),
            ("x-ms-deny-encryption-scope-override", "false"),
        ]))
        .unwrap();
        assert_eq!(account_key.default_scope, None);
        assert!(!account_key.deny_override);

        // Deny without default scope is rejected.
        assert_eq!(
            ContainerEncryption::parse(&map(&[("x-ms-deny-encryption-scope-override", "true")])),
            Err(Error::InvalidHeader)
        );
        // Invalid boolean or scope name is rejected.
        assert_eq!(
            ContainerEncryption::parse(&map(&[
                ("x-ms-default-encryption-scope", "tenant-a"),
                ("x-ms-deny-encryption-scope-override", "yes"),
            ])),
            Err(Error::InvalidHeader)
        );
        assert_eq!(
            ContainerEncryption::parse(&map(&[("x-ms-default-encryption-scope", "-bad")])),
            Err(Error::InvalidHeader)
        );
        assert_eq!(
            ContainerEncryption::parse(&map(&[("x-ms-default-encryption-scope", "bad--name")])),
            Err(Error::InvalidHeader)
        );
    }

    #[test]
    fn customer_key_validates_length_sha256_algorithm_and_drops_raw_key() {
        let (key_b64, sha_b64) = valid_cpk_headers(0x42);
        let parsed = CustomerKey::parse(&map(&[
            ("x-ms-encryption-key", &key_b64),
            ("x-ms-encryption-key-sha256", &sha_b64),
            ("x-ms-encryption-algorithm", "AES256"),
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(parsed.sha256(), sha_b64);
        assert!(parsed.matches(&sha_b64));
        // Debug representation never includes raw key material.
        assert!(!format!("{parsed:?}").contains(&key_b64));

        // Missing companion header -> InvalidHeader.
        assert_eq!(
            CustomerKey::parse(&map(&[
                ("x-ms-encryption-key", &key_b64),
                ("x-ms-encryption-algorithm", "AES256"),
            ])),
            Err(Error::InvalidHeader)
        );
        // Wrong algorithm -> InvalidHeader.
        assert_eq!(
            CustomerKey::parse(&map(&[
                ("x-ms-encryption-key", &key_b64),
                ("x-ms-encryption-key-sha256", &sha_b64),
                ("x-ms-encryption-algorithm", "AES128"),
            ])),
            Err(Error::InvalidHeader)
        );
        // Wrong key length (16 bytes instead of 32) -> InvalidHeader.
        let short_key = STANDARD.encode([0x11u8; 16]);
        let short_sha = STANDARD.encode(Sha256::digest([0x11u8; 16]));
        assert_eq!(
            CustomerKey::parse(&map(&[
                ("x-ms-encryption-key", &short_key),
                ("x-ms-encryption-key-sha256", &short_sha),
                ("x-ms-encryption-algorithm", "AES256"),
            ])),
            Err(Error::InvalidHeader)
        );
        // Mismatched SHA-256 -> InvalidHeader.
        let (_, other_sha) = valid_cpk_headers(0x99);
        assert_eq!(
            CustomerKey::parse(&map(&[
                ("x-ms-encryption-key", &key_b64),
                ("x-ms-encryption-key-sha256", &other_sha),
                ("x-ms-encryption-algorithm", "AES256"),
            ])),
            Err(Error::InvalidHeader)
        );
    }

    #[test]
    fn scope_and_cpk_are_mutually_exclusive() {
        let (key_b64, sha_b64) = valid_cpk_headers(0x55);
        assert_eq!(
            EncryptionRequest::parse(&map(&[
                ("x-ms-encryption-scope", "tenant-a"),
                ("x-ms-encryption-key", &key_b64),
                ("x-ms-encryption-key-sha256", &sha_b64),
                ("x-ms-encryption-algorithm", "AES256"),
            ])),
            Err(Error::InvalidHeader)
        );
    }

    #[test]
    fn deny_override_blocks_other_scopes_and_cpk_but_allows_default() {
        let policy = ContainerEncryption {
            default_scope: Some("tenant-a".to_owned()),
            deny_override: true,
        };
        let (key_b64, sha_b64) = valid_cpk_headers(0x77);
        let key = CustomerKey::parse(&map(&[
            ("x-ms-encryption-key", &key_b64),
            ("x-ms-encryption-key-sha256", &sha_b64),
            ("x-ms-encryption-algorithm", "AES256"),
        ]))
        .unwrap()
        .unwrap();

        assert_eq!(
            resolve_create(&policy, &EncryptionRequest::None).unwrap(),
            BlobEncryption {
                scope: Some("tenant-a".to_owned()),
                cpk_sha256: None,
            }
        );
        assert_eq!(
            resolve_create(
                &policy,
                &EncryptionRequest::Scope(Some("tenant-a".to_owned()))
            )
            .unwrap(),
            BlobEncryption {
                scope: Some("tenant-a".to_owned()),
                cpk_sha256: None,
            }
        );
        assert_eq!(
            resolve_create(
                &policy,
                &EncryptionRequest::Scope(Some("tenant-b".to_owned()))
            ),
            Err(Error::EncryptionPolicyForbidden)
        );
        assert_eq!(
            resolve_create(&policy, &EncryptionRequest::Scope(None)),
            Err(Error::EncryptionPolicyForbidden)
        );
        assert_eq!(
            resolve_create(&policy, &EncryptionRequest::CustomerKey(key)),
            Err(Error::EncryptionPolicyForbidden)
        );
    }

    #[test]
    fn check_read_enforces_cpk_match_and_rejects_unexpected_cpk() {
        let (key_a_b64, sha_a) = valid_cpk_headers(0x01);
        let (key_b_b64, sha_b) = valid_cpk_headers(0x02);
        let key_a = CustomerKey::parse(&map(&[
            ("x-ms-encryption-key", &key_a_b64),
            ("x-ms-encryption-key-sha256", &sha_a),
            ("x-ms-encryption-algorithm", "AES256"),
        ]))
        .unwrap()
        .unwrap();
        let key_b = CustomerKey::parse(&map(&[
            ("x-ms-encryption-key", &key_b_b64),
            ("x-ms-encryption-key-sha256", &sha_b),
            ("x-ms-encryption-algorithm", "AES256"),
        ]))
        .unwrap()
        .unwrap();

        let cpk_blob = BlobEncryption {
            scope: None,
            cpk_sha256: Some(sha_a),
        };
        let plain_blob = BlobEncryption::default();

        assert_eq!(check_read(&cpk_blob, Some(&key_a)), Ok(()));
        assert_eq!(
            check_read(&cpk_blob, None),
            Err(Error::BlobUsesCustomerSpecifiedEncryption)
        );
        assert_eq!(
            check_read(&cpk_blob, Some(&key_b)),
            Err(Error::BlobCustomerSpecifiedEncryptionMismatch)
        );
        assert_eq!(check_read(&plain_blob, None), Ok(()));
        assert_eq!(
            check_read(&plain_blob, Some(&key_a)),
            Err(Error::BlobDoesNotUseCustomerSpecifiedEncryption)
        );
    }
}
