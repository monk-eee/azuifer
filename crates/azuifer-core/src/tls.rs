//! TLS for every service listener (ADR-0006, ADR-0009).
//!
//! One certificate serves all services. It comes from a PEM certificate chain and
//! key, from a PKCS#12 (PFX) file, or, for development, from `--tls-generate`: a
//! self-signed ECDSA certificate for `localhost`, `127.0.0.1`, `::1`, and the
//! `*.{blob,queue,table,dfs,file}.localhost` host-style names. The stack is
//! rustls with the `ring` provider, so it builds without system OpenSSL.
//!
//! `azuniverse-tls` (ADR-0083) parses and selects the identity, builds the server
//! configuration, and generates the development leaf. Azuifer reads and writes the
//! files itself, so linked certificate mounts and the `tls/azuifer-dev.*` layout keep
//! working, and maps the crate's errors to its own wording.

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use azuniverse_runtime::{
    create_private_temp_dir, keep_private_or_warn, prepare_data_dir, write_private_file,
    write_public_file,
};
use azuniverse_tls::{Identity, SelectionPolicy, SelfSignedLeaf, TlsError};
use clap::Args;
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime},
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Semaphore, mpsc},
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};

const DEV_CERT: &str = "azuifer-dev.crt";
const DEV_KEY: &str = "azuifer-dev.key";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HANDSHAKES: usize = 128;
const DEV_NAMES: [&str; 8] = [
    "localhost",
    "127.0.0.1",
    "::1",
    "*.blob.localhost",
    "*.queue.localhost",
    "*.table.localhost",
    "*.dfs.localhost",
    "*.file.localhost",
];

/// The one rustls crypto provider for inbound and outbound TLS.
///
/// rustls 0.23.47 deprecates `ring::default_provider` because `ring` lacks
/// post-quantum key exchange. Azuifer stays on `ring` so `cargo install` and every
/// CI target build without CMake, NASM, or a C toolchain for `aws-lc-rs`, and so it
/// shares one provider with `azuniverse-tls` and `fetch_tls`.
#[allow(deprecated)]
pub(crate) fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

#[derive(Args, Default)]
pub struct TlsOptions {
    /// PEM certificate chain served by every service (with `--tls-key`).
    #[arg(long = "tls-cert", env = "AZUIFER_TLS_CERT", global = true)]
    pub cert: Option<PathBuf>,
    /// PEM private key for `--tls-cert`.
    #[arg(long = "tls-key", env = "AZUIFER_TLS_KEY", global = true)]
    pub key: Option<PathBuf>,
    /// PKCS#12 (PFX) file holding the certificate chain and key.
    #[arg(long = "tls-pfx", env = "AZUIFER_TLS_PFX", global = true)]
    pub pfx: Option<PathBuf>,
    /// Password of the `--tls-pfx` file; empty when omitted.
    #[arg(
        long = "tls-pfx-password",
        env = "AZUIFER_TLS_PFX_PASSWORD",
        global = true
    )]
    pub pfx_password: Option<String>,
    /// Create (or reuse) a self-signed development certificate under the data directory.
    #[arg(long = "tls-generate", env = "AZUIFER_TLS_GENERATE", global = true, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub generate: Option<bool>,
}

/// The `[tls]` table of the TOML configuration.
pub use azuniverse_tls::TlsOptions as FileSettings;

/// Where the certificate comes from. Absent from the configuration means plain HTTP.
#[derive(Clone)]
pub enum Settings {
    Pem { cert: PathBuf, key: PathBuf },
    Pfx { path: PathBuf, password: String },
    Generate,
}

impl Settings {
    pub fn resolve(options: TlsOptions, file: FileSettings) -> Result<Option<Self>> {
        let cert = options.cert.or(file.cert);
        let key = options.key.or(file.key);
        let pfx = options.pfx.or(file.pfx);
        let password = options.pfx_password.or(file.pfx_password);
        let generate = options.generate.or(file.generate).unwrap_or(false);
        ensure!(
            password.is_none() || pfx.is_some(),
            "--tls-pfx-password requires --tls-pfx"
        );
        let sources = usize::from(cert.is_some() || key.is_some())
            + usize::from(pfx.is_some())
            + usize::from(generate);
        ensure!(
            sources <= 1,
            "choose one of --tls-cert with --tls-key, --tls-pfx, or --tls-generate"
        );
        if generate {
            return Ok(Some(Self::Generate));
        }
        if let Some(path) = pfx {
            ensure!(path.is_file(), "the --tls-pfx file does not exist");
            return Ok(Some(Self::Pfx {
                path,
                password: password.unwrap_or_default(),
            }));
        }
        match (cert, key) {
            (None, None) => Ok(None),
            (Some(cert), Some(key)) => {
                ensure!(cert.is_file(), "the --tls-cert file does not exist");
                ensure!(key.is_file(), "the --tls-key file does not exist");
                Ok(Some(Self::Pem { cert, key }))
            }
            _ => bail!("--tls-cert and --tls-key must be given together"),
        }
    }
}

/// A ready TLS acceptor, plus the certificate file clients should trust when it
/// was generated.
pub struct Tls {
    pub acceptor: TlsAcceptor,
    pub generated: Option<PathBuf>,
    // Keeps an in-memory run's generated files alive until the server stops.
    _scratch: Option<tempfile::TempDir>,
}

/// Loads (or generates) the certificate. `location` is the data directory, or
/// `None` for an in-memory run, which generates into a temporary directory.
pub async fn prepare(settings: &Settings, location: Option<&Path>) -> Result<Tls> {
    let (settings, location) = (settings.clone(), location.map(Path::to_owned));
    crate::exec::spawn_blocking(move || build(&settings, location.as_deref()))
        .await
        .context("TLS initialization did not complete")?
}

fn build(settings: &Settings, location: Option<&Path>) -> Result<Tls> {
    let mut scratch = None;
    let mut generated = None;
    let identity = match settings {
        Settings::Pem { cert, key } => load_pem(cert, key)?,
        Settings::Pfx { path, password } => load_pfx(path, password)?,
        Settings::Generate => {
            let directory = match location {
                Some(location) => location.join("tls"),
                None => {
                    let temporary = create_private_temp_dir("azuifer-tls-")
                        .context("could not create a temporary directory for the certificate")?;
                    let path = temporary.path().to_owned();
                    scratch = Some(temporary);
                    path
                }
            };
            let (cert, key) = (directory.join(DEV_CERT), directory.join(DEV_KEY));
            if !(cert.is_file() && key.is_file()) {
                if !directory.exists() {
                    prepare_data_dir(&directory).context("could not create the TLS directory")?;
                }
                write_development_certificate(&cert, &key)?;
            }
            generated = Some(cert.clone());
            load_pem(&cert, &key)?
        }
    };
    let mut config = identity.server_config().map_err(|_| anyhow!(MISMATCH))?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Tls {
        acceptor: TlsAcceptor::from(Arc::new(config)),
        generated,
        _scratch: scratch,
    })
}

const MISMATCH: &str = "the certificate and private key do not match or are not usable";

/// The certificate chain and the first private key in `key` that matches it.
fn load_pem(cert: &Path, key: &Path) -> Result<Identity> {
    let chain = std::fs::read(cert).context("could not read the certificate file")?;
    let key = std::fs::read(key)
        .context("the private key file is missing or holds no PEM private key")?;
    Identity::from_pem_with_policy(&chain, &key, SelectionPolicy::FirstValid).map_err(|error| {
        anyhow!(match error {
            TlsError::InvalidCertificate =>
                "the certificate file is not valid PEM or holds no certificate",
            TlsError::InvalidPrivateKey => {
                "the private key file is missing or holds no PEM private key"
            }
            _ => MISMATCH,
        })
    })
}

/// The first private-key identity in the PFX whose key matches its certificate.
fn load_pfx(path: &Path, password: &str) -> Result<Identity> {
    let data = std::fs::read(path).context("could not read the PFX file")?;
    Identity::from_pfx_with_policy(&data, password, SelectionPolicy::FirstValid).map_err(|error| {
        anyhow!(match error {
            TlsError::InvalidPfx => {
                "the PFX file is not a valid PKCS#12 store or the password is wrong"
            }
            TlsError::MissingPfxIdentity => "the PFX file holds no private key with a certificate",
            TlsError::InvalidCertificate => "the PFX file holds no certificate",
            TlsError::InvalidPrivateKey => "the PFX private key is not PKCS#8",
            _ => MISMATCH,
        })
    })
}

fn write_development_certificate(cert: &Path, key: &Path) -> Result<()> {
    let leaf = development_leaf()?;
    write_public_file(cert, leaf.certificate_pem().as_bytes())
        .context("could not write the certificate")?;
    write_private_file(key, leaf.identity().private_key_pem().as_bytes())
        .context("could not write the private key")
}

/// Protects the key and certificate that `--tls-generate` once left in `location`. Call it at
/// every start, also without TLS: clients still trust them. Blocks.
///
/// Earlier versions left the permissions to the folder, where others may have been able to read
/// the key and change the certificate.
pub fn protect_generated(location: &Path) {
    let directory = location.join("tls");
    keep_private_or_warn(&directory.join(DEV_KEY));
    // On Unix, only the owner could ever change it.
    #[cfg(windows)]
    {
        let cert = directory.join(DEV_CERT);
        if cert.is_file()
            && let Err(error) =
                std::fs::read(&cert).and_then(|bytes| write_public_file(&cert, &bytes))
        {
            tracing::warn!(%error, "could not protect {}", cert.display());
        }
    }
}

fn development_leaf() -> Result<SelfSignedLeaf> {
    SelfSignedLeaf::generate(&DEV_NAMES, SystemTime::now())
        .context("could not generate the development certificate")
}

/// A self-signed ECDSA P-256 certificate and its PKCS#8 key, both PEM.
pub fn generate() -> Result<(String, String)> {
    let leaf = development_leaf()?;
    let key = leaf.identity().private_key_pem();
    Ok((leaf.certificate_pem().to_owned(), key.as_str().to_owned()))
}

/// Terminates TLS for one service. Handshakes run on their own tasks, so a slow
/// or stalled client never delays other connections.
pub struct TlsListener {
    address: SocketAddr,
    accepted: mpsc::Receiver<(TlsStream<TcpStream>, SocketAddr)>,
}

impl TlsListener {
    pub fn new(listener: TcpListener, acceptor: TlsAcceptor) -> std::io::Result<Self> {
        let address = listener.local_addr()?;
        let (sender, accepted) = mpsc::channel(64);
        crate::exec::spawn(accept_loop(listener, acceptor, sender));
        Ok(Self { address, accepted })
    }
}

impl axum::serve::Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.accepted.recv().await {
            Some(connection) => connection,
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        Ok(self.address)
    }
}

async fn accept_loop(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    sender: mpsc::Sender<(TlsStream<TcpStream>, SocketAddr)>,
) {
    let handshakes = Arc::new(Semaphore::new(MAX_HANDSHAKES));
    loop {
        let permit = tokio::select! {
            () = sender.closed() => return,
            permit = handshakes.clone().acquire_owned() => match permit {
                Ok(permit) => permit,
                Err(_) => return,
            },
        };
        let (stream, peer) = tokio::select! {
            () = sender.closed() => return,
            accepted = listener.accept() => match accepted {
                Ok(connection) => connection,
                Err(error) => {
                    crate::observability::record(crate::observability::TlsAcceptFailedEvent {
                        error: error.to_string(),
                    });
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
        };
        crate::wire::send_at_once(&stream);
        let (acceptor, sender) = (acceptor.clone(), sender.clone());
        crate::exec::spawn_balanced(async move {
            let _permit = permit;
            match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
                Ok(Ok(stream)) => {
                    let _ = sender.send((stream, peer)).await;
                }
                Ok(Err(error)) => {
                    crate::observability::record(crate::observability::TlsHandshakeFailedEvent {
                        peer: peer.to_string(),
                        error: error.to_string(),
                    });
                }
                Err(_) => {
                    crate::observability::record(crate::observability::TlsHandshakeTimeoutEvent {
                        peer: peer.to_string(),
                    });
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject as _};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    fn options() -> TlsOptions {
        TlsOptions::default()
    }

    #[test]
    fn exactly_one_certificate_source_is_allowed() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("x");
        std::fs::write(&file, "x").unwrap();
        let resolve = |build: &dyn Fn(&mut TlsOptions)| {
            let mut options = options();
            build(&mut options);
            Settings::resolve(options, FileSettings::default())
        };
        assert!(resolve(&|_| ()).unwrap().is_none());
        assert!(matches!(
            resolve(&|o| o.generate = Some(true)).unwrap(),
            Some(Settings::Generate)
        ));
        assert!(resolve(&|o| o.generate = Some(false)).unwrap().is_none());
        assert!(resolve(&|o| o.cert = Some(file.clone())).is_err());
        assert!(resolve(&|o| o.key = Some(file.clone())).is_err());
        assert!(
            resolve(&|o| {
                o.cert = Some(file.clone());
                o.key = Some(file.clone());
            })
            .unwrap()
            .is_some()
        );
        assert!(
            resolve(&|o| {
                o.cert = Some(file.clone());
                o.key = Some(file.clone());
                o.generate = Some(true);
            })
            .is_err()
        );
        assert!(resolve(&|o| o.pfx_password = Some("p".into())).is_err());
        assert!(resolve(&|o| o.pfx = Some(directory.path().join("missing"))).is_err());
        assert!(
            resolve(&|o| {
                o.pfx = Some(file.clone());
                o.generate = Some(true);
            })
            .is_err()
        );
    }

    fn client_config(trusted: &Path) -> Arc<rustls::ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        for certificate in CertificateDer::pem_file_iter(trusted).unwrap() {
            roots.add(certificate.unwrap()).unwrap();
        }
        Arc::new(
            rustls::ClientConfig::builder_with_provider(crypto_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    }

    async fn handshake(listener_tls: &Tls, trusted: &Path, name: &'static str) -> bool {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut accepting = TlsListener::new(listener, listener_tls.acceptor.clone()).unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = axum::serve::Listener::accept(&mut accepting).await;
            let mut byte = [0u8; 1];
            stream.read_exact(&mut byte).await.unwrap();
            stream.write_all(&byte).await.unwrap();
            stream.flush().await.unwrap();
        });
        let connector = tokio_rustls::TlsConnector::from(client_config(trusted));
        let tcp = TcpStream::connect(address).await.unwrap();
        let outcome = match connector
            .connect(ServerName::try_from(name).unwrap(), tcp)
            .await
        {
            Ok(mut stream) => {
                stream.write_all(b"x").await.unwrap();
                let mut echo = [0u8; 1];
                stream.read_exact(&mut echo).await.unwrap();
                echo == *b"x"
            }
            Err(_) => false,
        };
        server.abort();
        outcome
    }

    #[tokio::test]
    async fn the_generated_certificate_covers_every_development_name() {
        let location = tempfile::tempdir().unwrap();
        let tls = prepare(&Settings::Generate, Some(location.path()))
            .await
            .unwrap();
        let certificate = tls.generated.clone().unwrap();
        assert_eq!(certificate, location.path().join("tls").join(DEV_CERT));
        for name in [
            "localhost",
            "127.0.0.1",
            "::1",
            "devstoreaccount1.blob.localhost",
            "acct.queue.localhost",
            "acct.table.localhost",
            "acct.dfs.localhost",
            "acct.file.localhost",
        ] {
            assert!(handshake(&tls, &certificate, name).await, "{name}");
        }
        assert!(!handshake(&tls, &certificate, "example.com").await);
    }

    #[tokio::test]
    async fn a_generated_certificate_is_reused_and_in_memory_runs_use_a_temporary_directory() {
        let location = tempfile::tempdir().unwrap();
        let first = prepare(&Settings::Generate, Some(location.path()))
            .await
            .unwrap();
        let path = first.generated.clone().unwrap();
        let before = std::fs::read(&path).unwrap();
        prepare(&Settings::Generate, Some(location.path()))
            .await
            .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), before);

        let memory = prepare(&Settings::Generate, None).await.unwrap();
        let temporary = memory.generated.clone().unwrap();
        assert!(temporary.is_file());
        drop(memory);
        assert!(!temporary.exists(), "the scratch directory is removed");
    }

    #[tokio::test]
    async fn pem_key_bundle_uses_the_first_key_that_matches_the_certificate() {
        let directory = tempfile::tempdir().unwrap();
        let (certificate, first) = generate().unwrap();
        let (_, second) = generate().unwrap();
        let cert = directory.path().join("cert.pem");
        let key = directory.path().join("keys.pem");
        std::fs::write(&cert, certificate).unwrap();
        std::fs::write(&key, second.clone() + &first).unwrap();
        let tls = prepare(
            &Settings::Pem {
                cert: cert.clone(),
                key: key.clone(),
            },
            None,
        )
        .await
        .unwrap();
        assert!(handshake(&tls, &cert, "localhost").await);

        std::fs::write(&key, second).unwrap();
        let mismatch = prepare(&Settings::Pem { cert, key }, None).await;
        assert_eq!(mismatch.err().unwrap().to_string(), MISMATCH);
    }

    #[tokio::test]
    async fn pem_key_bundle_uses_the_first_key_for_the_handshake() {
        let directory = tempfile::tempdir().unwrap();
        let (certificate, first) = generate().unwrap();
        let (_, second) = generate().unwrap();
        let cert = directory.path().join("cert.pem");
        let key = directory.path().join("keys.pem");
        std::fs::write(&cert, certificate).unwrap();
        std::fs::write(&key, first + &second).unwrap();
        let tls = prepare(
            &Settings::Pem {
                cert: cert.clone(),
                key,
            },
            None,
        )
        .await
        .unwrap();
        assert!(handshake(&tls, &cert, "localhost").await);
    }

    #[tokio::test]
    async fn pem_and_pfx_sources_load_the_same_identity() {
        let directory = tempfile::tempdir().unwrap();
        let (cert_pem, key_pem) = generate().unwrap();
        let (cert, key) = (
            directory.path().join("c.pem"),
            directory.path().join("k.pem"),
        );
        std::fs::write(&cert, &cert_pem).unwrap();
        std::fs::write(&key, &key_pem).unwrap();
        let pem = prepare(
            &Settings::Pem {
                cert: cert.clone(),
                key: key.clone(),
            },
            None,
        )
        .await
        .unwrap();
        assert!(handshake(&pem, &cert, "localhost").await);

        let pfx = directory.path().join("id.pfx");
        let exported = load_pem(&cert, &key).unwrap().export_pfx("pw").unwrap();
        std::fs::write(&pfx, exported.as_slice()).unwrap();
        let from_pfx = prepare(
            &Settings::Pfx {
                path: pfx.clone(),
                password: "pw".into(),
            },
            None,
        )
        .await
        .unwrap();
        assert!(handshake(&from_pfx, &cert, "127.0.0.1").await);
        let wrong = prepare(
            &Settings::Pfx {
                path: pfx,
                password: "nope".into(),
            },
            None,
        )
        .await;
        assert!(wrong.is_err());
    }
}
