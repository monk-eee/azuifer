//! An in-process Azuifer for tests (ADR-0077): the real services over real storage on loopback
//! ports, started and stopped inside the test process instead of as a subprocess.

use crate::error::{Result, bail};
use crate::{Cli, Command, Config, server};
use clap::Parser as _;
use ohno::IntoAppError as _;
use std::{collections::HashMap, sync::mpsc, thread::JoinHandle};
use tokio_util::sync::CancellationToken;

pub struct TestServer {
    listeners: Vec<(String, String)>,
    stop: CancellationToken,
    thread: Option<JoinHandle<Result<()>>>,
}

impl TestServer {
    /// Starts the services `azuifer serve` would, on ephemeral ports, and returns once every
    /// listener is bound. `args` use the command-line grammar; `env` supplies the values
    /// `AZUIFER_ACCOUNT_NAME`, `AZUIFER_ACCOUNT_KEY` and `AZURITE_ACCOUNTS` would otherwise
    /// read from the process environment, so servers started side by side never share them.
    pub fn start(args: &[&str], env: &[(&str, &str)]) -> Result<Self> {
        let argv = ["azuifer", "serve", "--port", "0", "--admin-port", "0"]
            .into_iter()
            .chain(args.iter().copied());
        let cli = Cli::try_parse_from(argv)?;
        if !matches!(cli.command, Command::Serve { .. }) {
            bail!("a test server runs `azuifer serve`");
        }
        let monitor = crate::seismograph_monitor(Some(&cli));
        let env: HashMap<String, String> = env
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect();
        let config = Config::load_with_env(cli.options, |name| Ok(env.get(name).cloned()))?;

        let stop = CancellationToken::new();
        let (announced, announcements) = mpsc::channel();
        let thread = std::thread::Builder::new()
            .name("azuifer-test-server".into())
            .spawn({
                let stop = stop.clone();
                move || {
                    crate::boot::block_on(monitor, move || {
                        server::serve_until(
                            config,
                            async move {
                                stop.cancelled().await;
                                Ok(())
                            },
                            move |name, value| {
                                let _ = announced.send((name.to_owned(), value.to_owned()));
                            },
                        )
                    })?
                }
            })
            .into_app_err("could not start the test server thread")?;
        let mut server = Self {
            listeners: Vec::new(),
            stop,
            thread: Some(thread),
        };
        for (name, value) in announcements {
            let admin = name == "admin_url";
            server.listeners.push((name, value));
            if admin {
                return Ok(server);
            }
        }
        // The channel closed before the admin listener was announced: startup failed.
        match server.finish() {
            Err(error) => Err(error),
            Ok(()) => bail!("the test server stopped before it was ready"),
        }
    }

    /// The URL of a listener by service name (`blob`, `queue`, `admin`, ...).
    pub fn url(&self, service: &str) -> Option<&str> {
        self.listeners
            .iter()
            .find(|(name, _)| name.strip_suffix("_url") == Some(service))
            .map(|(_, url)| url.as_str())
    }

    /// Everything the server announced at startup, in order, such as `("blob_url", ...)`.
    pub fn announced(&self) -> &[(String, String)] {
        &self.listeners
    }

    /// Stops gracefully and reports how the server ended.
    pub fn stop(mut self) -> Result<()> {
        self.stop.cancel();
        self.finish()
    }

    fn finish(&mut self) -> Result<()> {
        match self.thread.take().map(JoinHandle::join) {
            Some(Ok(result)) => result,
            Some(Err(_)) => bail!("the test server panicked"),
            None => Ok(()),
        }
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.stop.cancel();
        let _ = self.finish();
    }
}
