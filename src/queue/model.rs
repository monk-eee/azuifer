use super::error::{QueueError, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub(super) type Metadata = BTreeMap<String, String>;

pub(super) const MAX_MESSAGE_BYTES: usize = 64 * 1024;
pub(super) const MAX_VISIBILITY_SECONDS: i64 = 7 * 24 * 3600;
pub(super) const MAX_METADATA_BYTES: usize = 8 * 1024;
pub(super) const MAX_POLICIES: usize = 5;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct QueueName(String);

impl QueueName {
    pub(super) fn parse(value: &str) -> Result<Self> {
        if !(3..=63).contains(&value.len()) {
            return Err(QueueError::OutOfRangeName);
        }
        let bytes = value.as_bytes();
        let valid = bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
            && !value.starts_with('-')
            && !value.ends_with('-')
            && !value.contains("--");
        if !valid {
            return Err(QueueError::InvalidResourceName);
        }
        Ok(Self(value.to_owned()))
    }

    pub(crate) fn parse_checked(value: &str) -> Option<Self> {
        Self::parse(value).ok()
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct MessageId(String);

impl MessageId {
    pub(super) fn parse(value: String) -> Result<Self> {
        if value.is_empty() || value.len() > 128 {
            return Err(QueueError::InvalidUri);
        }
        Ok(Self(value))
    }

    pub(super) fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct PopReceipt(azuifer_core::privacy::Credential<String>);

impl PopReceipt {
    pub(super) fn parse(value: &str) -> Result<Self> {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        if value.is_empty() || STANDARD.decode(value).is_err() {
            return Err(QueueError::InvalidQuery(
                "popreceipt",
                value.to_owned(),
                "Invalid pop receipt format",
            ));
        }
        Ok(Self(azuifer_core::privacy::Credential::new(
            value.to_owned(),
        )))
    }

    pub(super) fn as_str(&self) -> &str {
        self.0.expose()
    }
}

/// A stored message as exposed to the protocol layer; times are Unix milliseconds.
#[derive(Clone, Eq, PartialEq)]
pub(super) struct Message {
    pub(super) id: String,
    pub(super) inserted: i64,
    pub(super) expires: Option<i64>,
    pub(super) next_visible: i64,
    pub(super) dequeue_count: i64,
    pub(super) pop_receipt: String,
    pub(super) text: String,
}

impl std::fmt::Debug for Message {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Message")
            .field("id", &self.id)
            .field("inserted", &self.inserted)
            .field("expires", &self.expires)
            .field("next_visible", &self.next_visible)
            .field("dequeue_count", &self.dequeue_count)
            .field(
                "pop_receipt",
                &azuifer_core::privacy::Credential::new(&self.pop_receipt),
            )
            .field("text", &self.text)
            .finish()
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct AccessPolicy {
    pub(super) id: String,
    pub(super) start: Option<i64>,
    pub(super) expiry: Option<i64>,
    pub(super) permission: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct Retention {
    pub(super) enabled: bool,
    pub(super) days: Option<u32>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct Logging {
    pub(super) version: String,
    pub(super) read: bool,
    pub(super) write: bool,
    pub(super) delete: bool,
    pub(super) retention: Retention,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct Metrics {
    pub(super) version: String,
    pub(super) enabled: bool,
    pub(super) include_apis: Option<bool>,
    pub(super) retention: Retention,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct CorsRule {
    pub(super) allowed_origins: String,
    pub(super) allowed_methods: String,
    pub(super) max_age: u32,
    pub(super) exposed_headers: String,
    pub(super) allowed_headers: String,
}

impl azuifer_core::cors::Rule for CorsRule {
    fn allowed_origins(&self) -> &str {
        &self.allowed_origins
    }
    fn allowed_methods(&self) -> &str {
        &self.allowed_methods
    }
    fn allowed_headers(&self) -> &str {
        &self.allowed_headers
    }
    fn exposed_headers(&self) -> &str {
        &self.exposed_headers
    }
    fn max_age_seconds(&self) -> u32 {
        self.max_age
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct ServiceProperties {
    pub(super) logging: Logging,
    pub(super) hour_metrics: Metrics,
    pub(super) minute_metrics: Metrics,
    pub(super) cors: Vec<CorsRule>,
}

impl Default for ServiceProperties {
    fn default() -> Self {
        let off = Retention {
            enabled: false,
            days: None,
        };
        Self {
            logging: Logging {
                version: "1.0".into(),
                read: false,
                write: false,
                delete: false,
                retention: off.clone(),
            },
            hour_metrics: Metrics {
                version: "1.0".into(),
                enabled: true,
                include_apis: Some(true),
                retention: Retention {
                    enabled: true,
                    days: Some(7),
                },
            },
            minute_metrics: Metrics {
                version: "1.0".into(),
                enabled: false,
                include_apis: None,
                retention: off,
            },
            cors: Vec::new(),
        }
    }
}

/// A partial Set Queue Service Properties body: omitted sections stay unchanged.
#[derive(Debug, Default, Eq, PartialEq)]
pub(super) struct PropertiesPatch {
    pub(super) logging: Option<Logging>,
    pub(super) hour_metrics: Option<Metrics>,
    pub(super) minute_metrics: Option<Metrics>,
    pub(super) cors: Option<Vec<CorsRule>>,
}

impl PropertiesPatch {
    pub(super) fn apply(self, properties: &mut ServiceProperties) {
        if let Some(logging) = self.logging {
            properties.logging = logging;
        }
        if let Some(metrics) = self.hour_metrics {
            properties.hour_metrics = metrics;
        }
        if let Some(metrics) = self.minute_metrics {
            properties.minute_metrics = metrics;
        }
        if let Some(cors) = self.cors {
            properties.cors = cors;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{cors_preflight as preflight, protocol::Preflight};
    use super::*;
    use axum::{
        body::Body,
        http::{HeaderMap, HeaderValue},
        response::Response,
    };
    use azuifer_core::cors;

    fn cors_rule(origins: &str, methods: &str, headers: &str) -> CorsRule {
        CorsRule {
            allowed_origins: origins.into(),
            allowed_methods: methods.into(),
            max_age: 60,
            exposed_headers: "x-ms-*".into(),
            allowed_headers: headers.into(),
        }
    }

    fn cors_request(origin: &str, method: &str, headers: &[&str]) -> Preflight {
        Preflight {
            origin: origin.into(),
            method: method.into(),
            headers: (!headers.is_empty()).then(|| headers.join(",")),
        }
    }

    #[test]
    fn preflight_matches_origin_method_and_header_patterns() {
        let rules = [cors_rule(
            "http://a.example",
            "GET,PUT",
            "x-ms-meta-*,content-type",
        )];
        let ok = preflight(
            &rules,
            &cors_request(
                "http://a.example",
                "put",
                &["X-MS-META-foo", "Content-Type"],
            ),
        )
        .unwrap();
        assert_eq!(ok.status(), 200);
        assert_eq!(
            ok.headers()["access-control-allow-origin"],
            "http://a.example"
        );
        assert_eq!(ok.headers()["access-control-max-age"], "60");
        assert_eq!(ok.headers()["access-control-allow-credentials"], "true");
        for bad in [
            cors_request("http://b.example", "GET", &[]),
            cors_request("HTTP://A.example", "GET", &[]),
            cors_request("http://a.example", "DELETE", &[]),
            cors_request("http://a.example", "GET", &["authorization"]),
        ] {
            assert_eq!(
                preflight(&rules, &bad).err(),
                Some(QueueError::CorsPreflightFailure)
            );
        }
        assert_eq!(
            preflight(&[], &cors_request("http://a.example", "GET", &[])).err(),
            Some(QueueError::CorsPreflightFailure)
        );
    }

    #[test]
    fn wildcard_origin_answers_star_without_credentials() {
        let rules = [cors_rule("*", "GET", "")];
        let mut headers = HeaderMap::new();
        headers.insert("origin", HeaderValue::from_static("http://any.example"));
        let mut response = Response::new(Body::empty());
        response
            .headers_mut()
            .insert("x-ms-request-id", HeaderValue::from_static("id"));
        cors::decorate(&rules, &headers, "GET", response.headers_mut());
        assert_eq!(response.headers()["access-control-allow-origin"], "*");
        assert_eq!(
            response.headers()["access-control-expose-headers"],
            "x-ms-request-id"
        );
        assert!(
            !response
                .headers()
                .contains_key("access-control-allow-credentials")
        );
        let mut untouched = Response::new(Body::empty());
        cors::decorate(&rules, &headers, "DELETE", untouched.headers_mut());
        assert!(untouched.headers().is_empty());
    }

    #[test]
    fn credential_privacy_regression_hides_parsed_and_stored_receipts() {
        use base64::{Engine as _, engine::general_purpose::STANDARD};

        let token = STANDARD.encode(b"synthetic-pop-receipt");
        let parsed = PopReceipt::parse(&token).unwrap();
        let message = Message {
            id: "message-id".into(),
            inserted: 0,
            expires: None,
            next_visible: 0,
            dequeue_count: 1,
            pop_receipt: token.clone(),
            text: "message body".into(),
        };
        assert_eq!(parsed.as_str(), token);
        for shown in [format!("{parsed:?}"), format!("{message:?}")] {
            assert!(!shown.contains(&token), "{shown}");
        }
    }

    #[test]
    fn queue_names_follow_azure_rules() {
        assert!(QueueName::parse("my-queue-1").is_ok());
        assert_eq!(QueueName::parse("ab"), Err(QueueError::OutOfRangeName));
        assert_eq!(
            QueueName::parse(&"a".repeat(64)),
            Err(QueueError::OutOfRangeName)
        );
        for bad in ["-abc", "abc-", "a--b", "Abc", "ab_c", "ab.c"] {
            assert_eq!(
                QueueName::parse(bad),
                Err(QueueError::InvalidResourceName),
                "{bad}"
            );
        }
    }

    #[test]
    fn patch_replaces_only_present_sections() {
        let mut properties = ServiceProperties::default();
        let cors = vec![CorsRule {
            allowed_origins: "*".into(),
            allowed_methods: "GET".into(),
            max_age: 5,
            exposed_headers: String::new(),
            allowed_headers: String::new(),
        }];
        PropertiesPatch {
            cors: Some(cors.clone()),
            ..PropertiesPatch::default()
        }
        .apply(&mut properties);
        assert_eq!(properties.cors, cors);
        assert_eq!(properties.logging, ServiceProperties::default().logging);
    }
}
