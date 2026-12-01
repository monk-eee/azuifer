use super::time;
use crate::{domain, wire::Xml};
use axum::{http::HeaderValue, http::StatusCode, response::Response};

pub(super) type Result<T> = std::result::Result<T, QueueError>;

/// Structured Queue service failures; the wire status, code, message, and
/// extra XML elements are derived in one place.
#[derive(Debug, Eq, PartialEq)]
pub(super) enum QueueError {
    AuthenticationFailed,
    /// A SAS that names a stored access policy the queue does not hold.
    SasIdentifierNotFound,
    /// A delegation SAS whose `sks` names another service than the key's.
    SasKeyTargetService,
    InvalidAuthenticationInfo,
    /// A bearer token that is disabled, malformed, expired, or otherwise not accepted.
    InvalidBearer,
    PermissionMismatch,
    ServiceMismatch,
    ResourceTypeMismatch,
    SourceIpMismatch,
    ProtocolMismatch,
    InsufficientAccountPermissions,
    InvalidUri,
    UnsupportedVerb,
    InvalidResourceName,
    OutOfRangeName,
    MissingHeader(&'static str),
    MissingCorsHeader(&'static str),
    InvalidVersion(String),
    MalformedHeaders,
    InvalidQuery(&'static str, String, &'static str),
    OutOfRangeQuery(&'static str, String, i64, i64),
    MissingQuery(&'static str),
    InvalidXml,
    InvalidInput,
    InvalidMetadata,
    MetadataTooLarge,
    BodyTooLarge(u64),
    QueueNotFound,
    QueueAlreadyExists,
    MessageNotFound,
    CorsPreflightFailure,
    NotImplemented,
    Busy,
    Internal,
}

impl QueueError {
    fn parts(&self) -> (StatusCode, &'static str, &'static str) {
        use StatusCode as S;
        match self {
            Self::AuthenticationFailed => (
                S::FORBIDDEN,
                "AuthenticationFailed",
                "Server failed to authenticate the request. Make sure the value of the Authorization header is formed correctly including the signature.",
            ),
            Self::SasKeyTargetService => (
                S::FORBIDDEN,
                "AuthenticationFailed",
                "Server failed to authenticate the request. Make sure the value of Authorization header is formed correctly including the signature.",
            ),
            Self::SasIdentifierNotFound => (
                S::FORBIDDEN,
                "AuthenticationFailed",
                "Server failed to authenticate the request. Make sure the value of Authorization header is formed correctly including the signature.",
            ),
            Self::InvalidAuthenticationInfo => (
                S::BAD_REQUEST,
                "InvalidAuthenticationInfo",
                "Authentication information is not given in the correct format. Check the value of Authorization header.",
            ),
            Self::InvalidBearer => (
                S::UNAUTHORIZED,
                "InvalidAuthenticationInfo",
                "Server failed to authenticate the request. Please refer to the information in the www-authenticate header.",
            ),
            Self::PermissionMismatch => (
                S::FORBIDDEN,
                "AuthorizationPermissionMismatch",
                "This request is not authorized to perform this operation using this permission.",
            ),
            Self::ServiceMismatch => (
                S::FORBIDDEN,
                "AuthorizationServiceMismatch",
                "This request is not authorized to perform this operation using this service.",
            ),
            Self::ResourceTypeMismatch => (
                S::FORBIDDEN,
                "AuthorizationResourceTypeMismatch",
                "This request is not authorized to perform this operation using this resource type.",
            ),
            Self::SourceIpMismatch => (
                S::FORBIDDEN,
                "AuthorizationSourceIPMismatch",
                "This request is not authorized to perform this operation using this source IP address.",
            ),
            Self::ProtocolMismatch => (
                S::FORBIDDEN,
                "AuthorizationProtocolMismatch",
                "This request is not authorized to perform this operation using this protocol.",
            ),
            Self::InsufficientAccountPermissions => (
                S::FORBIDDEN,
                "InsufficientAccountPermissions",
                "Write operations are not allowed.",
            ),
            Self::InvalidUri => (
                S::BAD_REQUEST,
                "InvalidUri",
                "The requested URI does not represent any resource on the server.",
            ),
            Self::UnsupportedVerb => (
                S::METHOD_NOT_ALLOWED,
                "UnsupportedHttpVerb",
                "The resource doesn't support specified Http Verb.",
            ),
            Self::InvalidResourceName => (
                S::BAD_REQUEST,
                "InvalidResourceName",
                "The specifed resource name contains invalid characters.",
            ),
            Self::OutOfRangeName => (
                S::BAD_REQUEST,
                "OutOfRangeInput",
                "The specified resource name length is not within the permissible limits.",
            ),
            Self::InvalidVersion(_) | Self::MalformedHeaders => (
                S::BAD_REQUEST,
                "InvalidHeaderValue",
                "The value for one of the HTTP headers is not in the correct format.",
            ),
            Self::MissingHeader(_) => (
                S::BAD_REQUEST,
                "MissingRequiredHeader",
                "An HTTP header that's mandatory for this request is not specified.",
            ),
            Self::MissingCorsHeader(_) => (
                S::BAD_REQUEST,
                "InvalidHeaderValue",
                "A required CORS header is not present.",
            ),
            Self::InvalidQuery(..) => (
                S::BAD_REQUEST,
                "InvalidQueryParameterValue",
                "Value for one of the query parameters specified in the request URI is invalid.",
            ),
            Self::OutOfRangeQuery(..) => (
                S::BAD_REQUEST,
                "OutOfRangeQueryParameterValue",
                "One of the query parameters specified in the request URI is outside the permissible range.",
            ),
            Self::MissingQuery(_) => (
                S::BAD_REQUEST,
                "MissingRequiredQueryParameter",
                "A required query parameter was not specified for this request.",
            ),
            Self::InvalidXml => (
                S::BAD_REQUEST,
                "InvalidXmlDocument",
                "XML specified is not syntactically valid.",
            ),
            Self::InvalidInput => (
                S::BAD_REQUEST,
                "InvalidInput",
                "One of the request inputs is not valid.",
            ),
            Self::InvalidMetadata => (
                S::BAD_REQUEST,
                "InvalidMetadata",
                "The metadata specified is invalid. It has characters that are not permitted.",
            ),
            Self::MetadataTooLarge => (
                S::BAD_REQUEST,
                "MetadataTooLarge",
                "The metadata specified exceeds the maximum permissible limit.",
            ),
            Self::BodyTooLarge(_) => (
                S::PAYLOAD_TOO_LARGE,
                "RequestBodyTooLarge",
                "The request body is too large and exceeds the maximum permissible limit.",
            ),
            Self::QueueNotFound => (
                S::NOT_FOUND,
                "QueueNotFound",
                "The specified queue does not exist.",
            ),
            Self::QueueAlreadyExists => (
                S::CONFLICT,
                "QueueAlreadyExists",
                "The specified queue already exists.",
            ),
            Self::MessageNotFound => (
                S::NOT_FOUND,
                "MessageNotFound",
                "The specified message does not exist.",
            ),
            Self::CorsPreflightFailure => (
                S::FORBIDDEN,
                "CorsPreflightFailure",
                "CORS not enabled or no matching rule found for this request.",
            ),
            Self::NotImplemented => (
                S::NOT_IMPLEMENTED,
                "NotImplemented",
                "The requested operation or option is not implemented.",
            ),
            Self::Busy => (S::SERVICE_UNAVAILABLE, "ServerBusy", "The server is busy."),
            Self::Internal => (
                S::INTERNAL_SERVER_ERROR,
                "InternalError",
                "The server encountered an internal error. Please retry the request.",
            ),
        }
    }

    fn details(&self) -> Vec<(&'static str, String)> {
        match self {
            Self::InvalidVersion(value) => vec![
                ("HeaderName", "x-ms-version".into()),
                ("HeaderValue", value.clone()),
            ],
            Self::SasKeyTargetService => vec![(
                "AuthenticationErrorDetail",
                "Signed key is not valid because of the specified key target service.".into(),
            )],
            Self::SasIdentifierNotFound => vec![(
                "AuthenticationErrorDetail",
                "SAS identifier cannot be found for specified signed identifier".into(),
            )],
            Self::MissingHeader(name) => vec![("HeaderName", (*name).into())],
            Self::MissingCorsHeader(name) => vec![(
                "MessageDetails",
                format!("Missing required CORS header {name}"),
            )],
            Self::CorsPreflightFailure => vec![(
                "MessageDetails",
                "No CORS rules matches this request".into(),
            )],
            Self::InvalidQuery(name, value, reason) => vec![
                ("QueryParameterName", (*name).into()),
                ("QueryParameterValue", value.clone()),
                ("Reason", (*reason).into()),
            ],
            Self::OutOfRangeQuery(name, value, min, max) => vec![
                ("QueryParameterName", (*name).into()),
                ("QueryParameterValue", value.clone()),
                ("MinimumAllowed", min.to_string()),
                ("MaximumAllowed", max.to_string()),
            ],
            Self::MissingQuery(name) => vec![("QueryParameterName", (*name).into())],
            Self::BodyTooLarge(max) => vec![("MaxLimit", max.to_string())],
            _ => Vec::new(),
        }
    }

    pub(super) fn code(&self) -> &'static str {
        self.parts().1
    }

    pub(super) fn into_response(self, request_id: &str, now_millis: i64) -> Response {
        let (status, code, message) = self.parts();
        let mut xml = Xml::root("Error", &[]);
        xml.element("Code", code);
        xml.element(
            "Message",
            &format!(
                "{message}\nRequestId:{request_id}\nTime:{}",
                time::iso8601(now_millis)
            ),
        );
        for (name, value) in self.details() {
            xml.element(name, &value);
        }
        let mut response = xml.finish("Error", status);
        response
            .headers_mut()
            .insert("x-ms-error-code", HeaderValue::from_static(code));
        response
    }
}

impl From<domain::Error> for QueueError {
    fn from(error: domain::Error) -> Self {
        match error {
            domain::Error::AuthenticationFailed => Self::AuthenticationFailed,
            domain::Error::ServiceMismatch => Self::ServiceMismatch,
            domain::Error::ProtocolMismatch => Self::ProtocolMismatch,
            domain::Error::SourceIpMismatch => Self::SourceIpMismatch,
            domain::Error::InvalidHeader => Self::MalformedHeaders,
            domain::Error::InvalidVersion => Self::InvalidVersion(String::new()),
            domain::Error::InvalidXml => Self::InvalidXml,
            domain::Error::InvalidInput => Self::InvalidInput,
            domain::Error::Busy => Self::Busy,
            _ => Self::Internal,
        }
    }
}

impl From<rusqlite::Error> for QueueError {
    fn from(error: rusqlite::Error) -> Self {
        tracing::error!(%error, "queue metadata operation failed");
        crate::runtime_metrics::database_failure(crate::runtime_metrics::Store::Queue, &error);
        Self::Internal
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        clock::Clock,
        config::{Config, Options},
        xml_tree,
    };
    use axum::body::to_bytes;
    use std::sync::Arc;

    fn parse_xml_elements(body: &[u8]) -> Vec<(String, String)> {
        let root = xml_tree::parse(body).expect("valid Azure error XML");
        assert_eq!(root.name, "Error");
        root.children
            .into_iter()
            .map(|child| (child.name, child.raw))
            .collect()
    }

    #[tokio::test]
    async fn every_queue_error_variant_emits_valid_status_headers_and_xml() {
        type Case = (
            QueueError,
            u16,
            &'static str,
            Vec<(&'static str, &'static str)>,
        );
        let cases: Vec<Case> = vec![
            (
                QueueError::AuthenticationFailed,
                403,
                "AuthenticationFailed",
                vec![],
            ),
            (
                QueueError::InvalidAuthenticationInfo,
                400,
                "InvalidAuthenticationInfo",
                vec![],
            ),
            (
                QueueError::InvalidBearer,
                401,
                "InvalidAuthenticationInfo",
                vec![],
            ),
            (
                QueueError::PermissionMismatch,
                403,
                "AuthorizationPermissionMismatch",
                vec![],
            ),
            (
                QueueError::ServiceMismatch,
                403,
                "AuthorizationServiceMismatch",
                vec![],
            ),
            (
                QueueError::ResourceTypeMismatch,
                403,
                "AuthorizationResourceTypeMismatch",
                vec![],
            ),
            (
                QueueError::SourceIpMismatch,
                403,
                "AuthorizationSourceIPMismatch",
                vec![],
            ),
            (
                QueueError::ProtocolMismatch,
                403,
                "AuthorizationProtocolMismatch",
                vec![],
            ),
            (
                QueueError::InsufficientAccountPermissions,
                403,
                "InsufficientAccountPermissions",
                vec![],
            ),
            (QueueError::InvalidUri, 400, "InvalidUri", vec![]),
            (
                QueueError::UnsupportedVerb,
                405,
                "UnsupportedHttpVerb",
                vec![],
            ),
            (
                QueueError::InvalidResourceName,
                400,
                "InvalidResourceName",
                vec![],
            ),
            (QueueError::OutOfRangeName, 400, "OutOfRangeInput", vec![]),
            (
                QueueError::MissingHeader("x-ms-version"),
                400,
                "MissingRequiredHeader",
                vec![("HeaderName", "x-ms-version")],
            ),
            (
                QueueError::MissingCorsHeader("Origin"),
                400,
                "InvalidHeaderValue",
                vec![("MessageDetails", "Missing required CORS header Origin")],
            ),
            (
                QueueError::InvalidVersion("2099-01-01<&>".into()),
                400,
                "InvalidHeaderValue",
                vec![
                    ("HeaderName", "x-ms-version"),
                    ("HeaderValue", "2099-01-01<&>"),
                ],
            ),
            (
                QueueError::MalformedHeaders,
                400,
                "InvalidHeaderValue",
                vec![],
            ),
            (
                QueueError::InvalidQuery("comp", "bad<&>".into(), "Unknown component."),
                400,
                "InvalidQueryParameterValue",
                vec![
                    ("QueryParameterName", "comp"),
                    ("QueryParameterValue", "bad<&>"),
                    ("Reason", "Unknown component."),
                ],
            ),
            (
                QueueError::OutOfRangeQuery("numofmessages", "33".into(), 1, 32),
                400,
                "OutOfRangeQueryParameterValue",
                vec![
                    ("QueryParameterName", "numofmessages"),
                    ("QueryParameterValue", "33"),
                    ("MinimumAllowed", "1"),
                    ("MaximumAllowed", "32"),
                ],
            ),
            (
                QueueError::MissingQuery("popreceipt"),
                400,
                "MissingRequiredQueryParameter",
                vec![("QueryParameterName", "popreceipt")],
            ),
            (QueueError::InvalidXml, 400, "InvalidXmlDocument", vec![]),
            (QueueError::InvalidInput, 400, "InvalidInput", vec![]),
            (QueueError::InvalidMetadata, 400, "InvalidMetadata", vec![]),
            (
                QueueError::MetadataTooLarge,
                400,
                "MetadataTooLarge",
                vec![],
            ),
            (
                QueueError::BodyTooLarge(65_536),
                413,
                "RequestBodyTooLarge",
                vec![("MaxLimit", "65536")],
            ),
            (QueueError::QueueNotFound, 404, "QueueNotFound", vec![]),
            (
                QueueError::QueueAlreadyExists,
                409,
                "QueueAlreadyExists",
                vec![],
            ),
            (QueueError::MessageNotFound, 404, "MessageNotFound", vec![]),
            (
                QueueError::CorsPreflightFailure,
                403,
                "CorsPreflightFailure",
                vec![("MessageDetails", "No CORS rules matches this request")],
            ),
            (QueueError::NotImplemented, 501, "NotImplemented", vec![]),
            (QueueError::Busy, 503, "ServerBusy", vec![]),
            (QueueError::Internal, 500, "InternalError", vec![]),
        ];

        for (error, status, code, details) in cases {
            assert_eq!(error.code(), code);
            let response = error.into_response("req-42", 0);
            assert_eq!(response.status().as_u16(), status, "{code}");
            assert_eq!(response.headers()["x-ms-error-code"], code);
            assert_eq!(
                response.headers()["content-type"],
                "application/xml; charset=utf-8"
            );
            let body = to_bytes(response.into_body(), 16 * 1024).await.unwrap();
            let elements = parse_xml_elements(&body);
            assert_eq!(elements[0], ("Code".into(), code.into()), "{code}");
            assert_eq!(elements[1].0, "Message", "{code}");
            assert!(
                elements[1].1.contains("RequestId:req-42")
                    && elements[1].1.contains("Time:1970-01-01T00:00:00.0000000Z"),
                "{code}: {}",
                elements[1].1
            );
            let actual_details: Vec<(&str, &str)> = elements[2..]
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            assert_eq!(actual_details, details, "{code}");
        }
    }

    #[test]
    fn domain_and_sqlite_errors_map_to_expected_queue_errors() {
        assert_eq!(
            QueueError::from(domain::Error::AuthenticationFailed),
            QueueError::AuthenticationFailed
        );
        assert_eq!(
            QueueError::from(domain::Error::SourceIpMismatch),
            QueueError::SourceIpMismatch
        );
        assert_eq!(
            QueueError::from(domain::Error::InvalidHeader),
            QueueError::MalformedHeaders
        );
        assert_eq!(
            QueueError::from(domain::Error::InvalidVersion),
            QueueError::InvalidVersion(String::new())
        );
        assert_eq!(QueueError::from(domain::Error::Busy), QueueError::Busy);
        assert_eq!(
            QueueError::from(domain::Error::BlobMissing),
            QueueError::Internal
        );
        assert_eq!(
            QueueError::from(rusqlite::Error::InvalidQuery),
            QueueError::Internal
        );
    }

    #[tokio::test]
    async fn queue_router_error_responses_carry_standard_azure_headers() {
        let mut options = Options::default();
        options.in_memory = Some(true);
        let config = Arc::new(Config::load_without_env_accounts(options).unwrap());
        let version = config
            .versions
            .baseline(crate::config::Service::Queue)
            .as_str()
            .to_owned();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = super::super::router(config, addr, Clock::new())
            .await
            .unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let response = reqwest::Client::new()
            .get(format!(
                "http://{addr}/devstoreaccount1/myqueue?comp=metadata"
            ))
            .header("x-ms-version", &version)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 403);
        assert_eq!(
            response.headers()["x-ms-error-code"],
            "AuthenticationFailed"
        );
        assert_eq!(
            response.headers()["content-type"],
            "application/xml; charset=utf-8"
        );
        assert!(response.headers().contains_key("x-ms-request-id"));
        assert_eq!(response.headers()["x-ms-version"], version.as_str());
        assert!(response.headers().contains_key("date"));
        server.abort();
    }
}
