use azuniverse_runtime::AdminToken;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::{
    collections::HashMap,
    io::{self, BufRead as _, BufReader},
    path::Path,
    process::{Child, Command, ExitStatus, Stdio},
    sync::{OnceLock, mpsc},
    thread,
    time::{Duration, Instant},
};

pub fn command(extra_env_prefixes: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_azuifer"));
    clear_env(&mut command, extra_env_prefixes);
    command.env("AZUIFER_ADMIN_TOKEN", admin_token().expose());
    command
}

pub fn admin_token() -> &'static AdminToken {
    static TOKEN: OnceLock<AdminToken> = OnceLock::new();
    TOKEN.get_or_init(|| AdminToken::generate().expect("test admin token"))
}

pub fn admin(request: reqwest::blocking::RequestBuilder) -> reqwest::blocking::RequestBuilder {
    request.bearer_auth(admin_token().expose())
}

pub trait AdminRequest {
    fn with_admin_token(self) -> Self;
}

impl AdminRequest for reqwest::blocking::RequestBuilder {
    fn with_admin_token(self) -> Self {
        admin(self)
    }
}

pub fn clear_env(command: &mut Command, extra_env_prefixes: &[&str]) {
    for (name, _) in std::env::vars_os() {
        let upper = name.to_string_lossy().to_ascii_uppercase();
        if upper.starts_with("AZUIFER_")
            || upper == "AZUNIVERSE_ADMIN_URL"
            || upper == "AZUNIVERSE_ADMIN_TOKEN"
            || upper == "AZUNIVERSE_ADMIN_TOKEN_FILE"
            || extra_env_prefixes.iter().any(|p| upper.starts_with(p))
        {
            command.env_remove(name);
        }
    }
}

pub fn account(name: &str, key: &[u8]) -> Command {
    let mut command = command(&[]);
    command
        .env("AZUIFER_ACCOUNT_NAME", name)
        .env("AZUIFER_ACCOUNT_KEY", STANDARD.encode(key));
    command
}

pub fn client(timeout_secs: u64) -> reqwest::blocking::Client {
    reqwest::blocking::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(timeout_secs))
        .build()
        .expect("loopback HTTP client")
}

pub fn serve(mut command: Command, services: Option<&str>, location: Option<&Path>) -> Command {
    command.args(["serve", "--port", "0", "--admin-port", "0"]);
    if let Some(services) = services {
        command.args(["--services", services]);
    }
    if let Some(path) = location {
        command.arg("--location").arg(path);
    } else {
        command.arg("--in-memory");
    }
    command
}

pub struct Listeners {
    // Keep announcement order for CLI tests that check it.
    pub urls: Vec<(String, String)>,
    pub other: HashMap<String, String>,
}

impl Listeners {
    pub fn get(&self, name: &str) -> Option<&str> {
        self.urls
            .iter()
            .find(|(service, _)| service == name)
            .map(|(_, url)| url.as_str())
    }

    pub fn url(&self, name: &str) -> &str {
        self.get(name)
            .unwrap_or_else(|| panic!("missing {name} listener"))
    }
}

pub struct Process(Child);

pub fn spawn(command: &mut Command) -> (Process, Listeners) {
    let child = command
        .arg("--shutdown-on-stdin-eof")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("start Azuifer");
    from_child(child)
}

pub fn from_child(child: Child) -> (Process, Listeners) {
    let mut process = Process(child);
    let stdout = process.0.stdout.take().expect("piped startup addresses");
    let (send, receive) = mpsc::channel();
    thread::spawn(move || {
        let mut lines = BufReader::new(stdout).lines();
        let result = (|| {
            let mut listeners = Listeners {
                urls: Vec::new(),
                other: HashMap::new(),
            };
            for line in lines.by_ref() {
                let line = line?;
                let (name, value) = line
                    .split_once('=')
                    .ok_or_else(|| io::Error::other("expected name=value at startup"))?;
                if let Some(service) = name.strip_suffix("_url") {
                    listeners.urls.push((service.to_owned(), value.to_owned()));
                } else {
                    listeners.other.insert(name.to_owned(), value.to_owned());
                }
                if name == "admin_url" {
                    return Ok(listeners);
                }
            }
            Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "server exited before reporting admin_url",
            ))
        })();
        let _ = send.send(result);
        for line in lines {
            if line.is_err() {
                break;
            }
        }
    });
    let listeners = receive
        .recv_timeout(Duration::from_secs(90))
        .expect("server bound its ports")
        .expect("read startup addresses");
    (process, listeners)
}

impl Process {
    pub fn shutdown(&mut self) -> io::Result<Option<ExitStatus>> {
        drop(self.0.stdin.take());
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = self.0.try_wait()? {
                return Ok(Some(status));
            }
            if Instant::now() >= deadline {
                return Ok(None);
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    pub fn crash(&mut self) {
        self.0.kill().expect("terminate this test's server");
        self.0.wait().expect("reap this test's server");
    }

    pub fn running(&mut self) -> bool {
        self.0.try_wait().expect("check server process").is_none()
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        if !matches!(self.shutdown(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}
