//! Serves an Axum router with every connection on an `arty` worker (ADR-0082) through
//! `azuniverse_runtime::serve_arty` (ADR-0083).
//!
//! `axum::serve` spawns each connection with `tokio::spawn`, which would run all request handling
//! on the Tokio reactor thread. The shared loop accepts through the same `Listener` (so plain TCP
//! and [`azuifer_core::tls::TlsListener`] keep their accept and handshake behavior), spreads
//! connections across `arty` workers, runs HTTP/2 streams on them through `ArtyExecutor`, and keeps
//! axum's contract: HTTP/1.1 and HTTP/2 with upgrades, the peer address as `ConnectInfo<Peer>` for
//! SAS `sip` checks (ADR-0047; `azuifer_core::sas::Peer` is the runtime's type), and a graceful
//! shutdown that stops accepting, lets in-flight requests finish and waits for every connection
//! to close.

use axum::serve::{Listener, ListenerExt as _};
use std::net::SocketAddr;
use tokio::net::{TcpListener, TcpStream};

pub(crate) use azuniverse_runtime::serve_arty as serve;

/// Every plain HTTP listener is served through this; [`azuifer_core::tls::TlsListener`] does the
/// same before its handshake.
pub(crate) fn at_once(listener: TcpListener) -> impl Listener<Io = TcpStream, Addr = SocketAddr> {
    listener.tap_io(|stream| azuifer_core::wire::send_at_once(stream))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::boot;
    use axum::{Router, extract::ConnectInfo, routing::get};
    use azuifer_core::sas::Peer;
    use azuniverse_runtime::Shutdown;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    async fn get_once(address: SocketAddr) -> String {
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        response
            .split("\r\n\r\n")
            .nth(1)
            .unwrap_or_default()
            .to_owned()
    }

    #[tokio::test]
    async fn accepted_connections_send_at_once() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut listener = at_once(listener);
        let _client = TcpStream::connect(address).await.unwrap();
        let (accepted, _) = listener.accept().await;
        assert!(accepted.nodelay().unwrap());
    }

    #[test]
    fn requests_run_on_arty_workers_with_the_peer_and_shutdown_drains() {
        let bodies = boot::block_on(false, || async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let router = Router::new().route(
                "/",
                get(|ConnectInfo(Peer(ip)): ConnectInfo<Peer>| async move {
                    let thread = std::thread::current();
                    format!("{} {ip}", thread.name().unwrap_or_default())
                }),
            );
            let stop = Shutdown::new();
            let server = azuifer_core::exec::spawn(serve(listener, router, stop.clone()));
            let mut bodies = Vec::new();
            for _ in 0..4 {
                bodies.push(get_once(address).await);
            }
            stop.trigger();
            server.await.unwrap();
            assert!(tokio::net::TcpStream::connect(address).await.is_err());
            bodies
        })
        .unwrap();
        assert_eq!(bodies.len(), 4);
        for body in &bodies {
            let (thread, peer) = body.split_once(' ').unwrap();
            assert!(thread.starts_with("azuifer-async-"), "{body}");
            assert_eq!(peer, "127.0.0.1");
        }
    }
}
