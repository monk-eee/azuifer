//! Serves an Axum router with every connection on an `arty` worker (ADR-0082).
//!
//! `axum::serve` spawns each connection with `tokio::spawn`, which would run all request handling
//! on the Tokio reactor thread. This loop accepts through the same [`Listener`] (so plain TCP and
//! [`azuifer_core::tls::TlsListener`] keep their accept and handshake behavior), spreads connections
//! across `arty` workers, and keeps axum's contract: HTTP/1.1 and HTTP/2 with upgrades, the peer
//! address as `ConnectInfo<Peer>` for SAS `sip` checks (ADR-0047), and a graceful shutdown that
//! stops accepting, lets in-flight requests finish and waits for every connection to close.

use axum::{Router, body::Body, extract::ConnectInfo, serve::Listener};
use azuifer_core::sas::Peer;
use hyper::{body::Incoming, rt::Executor};
use hyper_util::{rt::TokioIo, server::conn::auto::Builder, service::TowerToHyperService};
use std::{future::Future, net::SocketAddr, pin::pin};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt as _;

/// Runs HTTP/2 stream tasks on the connection's `arty` worker.
#[derive(Clone, Copy, Debug)]
struct ArtyExecutor;

impl<F> Executor<F> for ArtyExecutor
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    fn execute(&self, future: F) {
        drop(azuifer_core::exec::spawn(future));
    }
}

/// Serves `router` on `listener` until `stop` is cancelled and every connection has closed.
pub(crate) async fn serve<L>(mut listener: L, router: Router, stop: CancellationToken)
where
    L: Listener<Addr = SocketAddr>,
{
    let (closed, open) = watch::channel(());
    loop {
        let (io, remote) = tokio::select! {
            accepted = listener.accept() => accepted,
            () = stop.cancelled() => break,
        };
        let peer = Peer(remote.ip());
        let service = TowerToHyperService::new(router.clone().map_request(
            move |request: hyper::Request<Incoming>| {
                let mut request = request.map(Body::new);
                request.extensions_mut().insert(ConnectInfo(peer));
                request
            },
        ));
        let (stop, open) = (stop.clone(), open.clone());
        drop(azuifer_core::exec::spawn_balanced(async move {
            let mut builder = Builder::new(ArtyExecutor);
            builder.http2().enable_connect_protocol();
            let mut connection =
                pin!(builder.serve_connection_with_upgrades(TokioIo::new(io), service));
            let mut stopping = pin!(stop.cancelled());
            let mut draining = false;
            loop {
                tokio::select! {
                    _ = connection.as_mut() => break,
                    () = &mut stopping, if !draining => {
                        draining = true;
                        connection.as_mut().graceful_shutdown();
                    }
                }
            }
            drop(open);
        }));
    }
    drop(open);
    drop(listener);
    closed.closed().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::boot;
    use axum::routing::get;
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
            let stop = CancellationToken::new();
            let server = azuifer_core::exec::spawn(serve(listener, router, stop.clone()));
            let mut bodies = Vec::new();
            for _ in 0..4 {
                bodies.push(get_once(address).await);
            }
            stop.cancel();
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
