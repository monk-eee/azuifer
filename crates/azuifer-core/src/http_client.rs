//! Shared outbound HTTP client backed by Microsoft Oxidizer `fetch` + `fetch_hyper` + `fetch_tls`
//! on Azuifer's `rustls`/`ring` crypto provider and system root certificates (ADR-0078 Phase 3).
//!
//! Keeps TLS crypto unified on `ring` (zero `aws-lc-rs`, zero `webpki-root-certs`) and supports
//! both standard DNS dialing and SSRF-pinned `SocketAddr` dialing without proxies or redirects.

use anyspawn::Spawner;
use axum::http::uri::Scheme;
use bytesbuf::mem::{GlobalPool, OpaqueMemory};
use fetch::custom::{CustomContext, CustomDeps, Isolation, create_builder};
use fetch_hyper::HyperTransportBuilder;
use fetch_tls::{TlsBackend, TlsBackendBuilder};
use hyper_util::rt::TokioIo;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use recoverable::RecoveryInfo;
use std::{
    net::SocketAddr,
    sync::{Arc, OnceLock},
    time::Duration,
};
use templated_uri::BaseUri;

pub use azuniverse_http::{BytesView, HttpClient, HttpError, HttpResponse, Uri, seatbelt_http};
pub use fetch::HttpClientBuilder;

/// Characters left unencoded in `application/x-www-form-urlencoded` query keys and values.
const QUERY_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

#[derive(Clone, Copy, Debug)]
struct DialPolicy {
    pinned: Option<SocketAddr>,
    connect_timeout: Option<Duration>,
}

#[derive(Clone, Debug)]
struct TcpConnector {
    policy: DialPolicy,
}

impl layered::Service<BaseUri> for TcpConnector {
    type Out = http_extensions::Result<TokioIo<tokio::net::TcpStream>>;

    async fn execute(&self, input: BaseUri) -> Self::Out {
        let scheme = input.origin().scheme();
        if scheme != &Scheme::HTTP && scheme != &Scheme::HTTPS {
            return Err(HttpError::other(
                format!("unsupported URI scheme '{scheme}'"),
                RecoveryInfo::never(),
                "scheme_not_allowed",
            ));
        }

        let dial = async {
            if let Some(addr) = self.policy.pinned {
                tokio::net::TcpStream::connect(addr).await
            } else {
                let host = input.host().trim_matches(['[', ']']);
                let port = input
                    .try_effective_port()
                    .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidInput, err))?;
                tokio::net::TcpStream::connect((host, port)).await
            }
        };

        let stream = if let Some(timeout) = self.policy.connect_timeout {
            match tokio::time::timeout(timeout, dial).await {
                Ok(result) => result.map_err(HttpError::from)?,
                Err(_) => return Err(HttpError::timeout(timeout)),
            }
        } else {
            dial.await.map_err(HttpError::from)?
        };

        let _ = stream.set_nodelay(true);
        Ok(TokioIo::new(stream))
    }
}

fn native_root_store() -> Arc<rustls::RootCertStore> {
    static ROOTS: OnceLock<Arc<rustls::RootCertStore>> = OnceLock::new();
    Arc::clone(ROOTS.get_or_init(|| {
        let mut store = rustls::RootCertStore::empty();
        let loaded = rustls_native_certs::load_native_certs();
        for cert in loaded.certs {
            let _ = store.add(cert);
        }
        Arc::new(store)
    }))
}

fn build_tls_backend(cx: &CustomContext) -> TlsBackend {
    let provider = crate::tls::crypto_provider();
    let roots = native_root_store();

    if !roots.is_empty()
        && let Ok(verifier) = rustls::client::WebPkiServerVerifier::builder_with_provider(
            roots.clone(),
            provider.clone(),
        )
        .build()
    {
        let mut builder = TlsBackendBuilder::new();
        if !cx.options.supported_http_versions.is_empty() {
            builder = builder.supported_http_versions(&cx.options.supported_http_versions);
        }
        if let Ok(backend) = builder
            .configure_rustls(provider.clone(), verifier)
            .build_backend(cx.tls.clone())
        {
            return backend;
        }
    }

    // Fallback when no OS root certificates are installed (e.g. an empty-trust sandbox or
    // loopback-only HTTP test): build a valid ring ClientConfig with empty roots so HTTPS
    // handshakes fail cleanly with a certificate error instead of panicking at client build.
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_or_else(
            |_| unreachable!("ring supports TLS 1.2 and TLS 1.3"),
            |builder| {
                builder
                    .with_root_certificates((*roots).clone())
                    .with_no_client_auth()
            },
        );
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    TlsBackend::from(config)
}

fn build_hyper_transport(cx: CustomContext, policy: DialPolicy) -> fetch_hyper::HyperTransport {
    let tls_backend = build_tls_backend(&cx);
    let connector = TcpConnector { policy };
    HyperTransportBuilder::new(
        connector,
        Spawner::new_tokio(None),
        cx.clock,
        cx.body_builder,
        cx.options,
        cx.sink,
    )
    .pool_index(cx.pool_index)
    .build(tls_backend)
}

/// Creates a `fetch::HttpClientBuilder` wired to Azuifer's `ring`-backed Hyper transport.
pub fn builder(clock: &tick::Clock) -> HttpClientBuilder {
    builder_with_policy(
        clock,
        DialPolicy {
            pinned: None,
            connect_timeout: None,
        },
    )
}

fn builder_with_policy(clock: &tick::Clock, policy: DialPolicy) -> HttpClientBuilder {
    let deps = CustomDeps {
        clock: clock.clone(),
        memory: OpaqueMemory::new(GlobalPool::new()),
        sink: observed::Sink::noop(),
        extras: (),
    };
    create_builder(
        "tokio",
        "hyper",
        move |cx| build_hyper_transport(cx, policy),
        Isolation::Shared,
        deps,
    )
    .insecure_allow_http()
}

/// Creates a minimal-pipeline `HttpClient` using the supplied clock (no proxy, no redirects, no retries).
#[must_use]
pub fn client(clock: &tick::Clock) -> HttpClient {
    builder(clock).minimal_pipeline().build()
}

/// Creates a minimal-pipeline `HttpClient` backed by the Tokio runtime clock.
#[must_use]
pub fn client_tokio() -> HttpClient {
    client(&tick::Clock::new_tokio())
}

/// Creates a minimal-pipeline `HttpClient` that dials `addr` directly (no DNS lookup, no proxy,
/// no redirects) while preserving the request URI's `Host` header and TLS SNI verification.
#[must_use]
pub fn pinned_client_tokio(addr: SocketAddr, connect_timeout: Duration) -> HttpClient {
    let clock = tick::Clock::new_tokio();
    builder_with_policy(
        &clock,
        DialPolicy {
            pinned: Some(addr),
            connect_timeout: Some(connect_timeout),
        },
    )
    .minimal_pipeline()
    .build()
}

/// Formats query parameters as an encoded query string without a leading `?`.
#[must_use]
pub fn encode_query(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| {
            format!(
                "{}={}",
                utf8_percent_encode(k, QUERY_ENCODE_SET),
                utf8_percent_encode(v, QUERY_ENCODE_SET),
            )
        })
        .collect::<Vec<_>>()
        .join("&")
}

/// Reads the declared `Content-Length` from an `HttpResponse`, checking both the body metadata
/// and the `Content-Length` response header.
#[must_use]
pub fn content_length(response: &HttpResponse) -> Option<u64> {
    response.body().content_length().or_else(|| {
        response
            .headers()
            .get(axum::http::header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|text| text.trim().parse::<u64>().ok())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, http::HeaderMap, routing::get};
    use recoverable::Recovery as _;

    #[test]
    fn encode_query_percent_encodes_keys_and_values() {
        assert_eq!(encode_query(&[]), "");
        assert_eq!(
            encode_query(&[("comp", "list"), ("prefix", "a b/c&d=e")]),
            "comp=list&prefix=a%20b%2Fc%26d%3De"
        );
    }

    #[tokio::test]
    async fn pinned_client_dials_pinned_socket_and_preserves_host_header() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().route(
            "/probe",
            get(|headers: HeaderMap| async move {
                headers
                    .get(axum::http::header::HOST)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_owned()
            }),
        );
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client = pinned_client_tokio(addr, Duration::from_secs(5));
        let uri = Uri::try_from("http://unresolvable.invalid:8443/probe").unwrap();
        let response = client.get(uri).fetch().await.unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let body = response.into_body().into_bytes().await.unwrap().to_vec();
        assert_eq!(
            String::from_utf8(body).unwrap(),
            "unresolvable.invalid:8443"
        );

        server.abort();
    }

    #[tokio::test]
    async fn non_http_scheme_is_refused_without_retrying() {
        let client = client_tokio();
        let uri = Uri::try_from("ftp://127.0.0.1:21/file").unwrap();
        let error = client.get(uri).fetch().await.unwrap_err();
        assert_eq!(error.recovery(), RecoveryInfo::never());
    }
}
