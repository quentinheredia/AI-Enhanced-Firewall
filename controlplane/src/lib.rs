//! What control-api and the signer have in common: logging, options and the database.
#![forbid(unsafe_code)]

pub mod issue;

use std::collections::HashMap;
use std::future::poll_fn;
use std::time::Duration;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_postgres::{AsyncMessage, Client, Config, NoTls};
use tokio_rustls::rustls::crypto::{ring, CryptoProvider};
use tokio_rustls::rustls::pki_types::CertificateDer;
use uuid::Uuid;

pub type Error = Box<dyn std::error::Error + Send + Sync>;
pub type Res<T> = Result<T, Error>;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// One JSON object per line on standard error.
pub fn log(level: &str, event: &str, detail: &str) {
    eprintln!(
        "{}",
        serde_json::json!({ "level": level, "event": event, "detail": detail })
    );
}

/// PostgreSQL errors print only "db error" unless their cause is added.
pub fn describe(e: &(dyn std::error::Error + 'static)) -> String {
    e.source()
        .map_or_else(|| e.to_string(), |cause| format!("{e}: {cause}"))
}

/// Command-line options of the form `--name value`, plus at most one file name.
pub struct Options {
    named: HashMap<String, String>,
    file: Option<String>,
}

impl Options {
    pub fn parse(mut args: impl Iterator<Item = String>, known: &[&str]) -> Res<Self> {
        let mut o = Self {
            named: HashMap::new(),
            file: None,
        };
        while let Some(arg) = args.next() {
            if let Some(name) = arg.strip_prefix("--") {
                if !known.contains(&name) {
                    return Err(format!("unknown option --{name}").into());
                }
                let value = args.next().ok_or_else(|| format!("--{name} needs a value"))?;
                o.named.insert(name.to_owned(), value);
            } else if o.file.replace(arg).is_some() {
                return Err("more than one file name".into());
            }
        }
        Ok(o)
    }
    pub fn get(&self, name: &str) -> Res<&str> {
        let value = self.named.get(name).map(String::as_str);
        value.ok_or_else(|| format!("--{name} is missing").into())
    }
    pub fn find(&self, name: &str) -> Option<&str> {
        self.named.get(name).map(String::as_str)
    }
    pub fn get_or<'a>(&'a self, name: &str, default: &'a str) -> &'a str {
        self.named.get(name).map_or(default, String::as_str)
    }
    pub fn file(&self) -> Res<&str> {
        self.file
            .as_deref()
            .ok_or_else(|| "a file name is missing".into())
    }
}

/// Reads `DATABASE_URL` and, if set, the password file.
pub fn config() -> Res<Config> {
    let url = std::env::var("DATABASE_URL").map_err(|_| "DATABASE_URL is not set")?;
    let mut config: Config = url.parse()?;
    if let Ok(file) = std::env::var("DATABASE_PASSWORD_FILE") {
        let password = std::fs::read_to_string(&file).map_err(|e| format!("{file}: {e}"))?;
        config.password(password.trim_end());
    }
    // A database host that vanished is noticed within a minute or so.
    config
        .connect_timeout(CONNECT_TIMEOUT)
        .keepalives_idle(Duration::from_secs(30));
    config
        .keepalives_interval(Duration::from_secs(10))
        .keepalives_retries(3);
    Ok(config)
}

pub async fn connect(config: &Config) -> Res<Client> {
    let (client, connection) = config.connect(NoTls).await?;
    tokio::spawn(async move {
        if let Err(e) = connection.await {
            log("warn", "database_connection_lost", &describe(&e));
        }
    });
    prepare(&client).await?;
    Ok(client)
}

async fn prepare(client: &Client) -> Res<()> {
    Ok(client
        .batch_execute("SET search_path = ngfw, pg_catalog; SET statement_timeout = '10s'")
        .await?)
}

/// Connects and signals `heard` for each notification on `channel`, and once at the start,
/// because something may have happened while nobody was listening. The task ends with the
/// connection.
pub async fn listen(
    config: &Config,
    channel: &str,
    heard: watch::Sender<()>,
) -> Res<(Client, JoinHandle<Result<(), tokio_postgres::Error>>)> {
    let (client, mut connection) = config.connect(NoTls).await?;
    let signal = heard.clone();
    let driver = tokio::spawn(async move {
        while let Some(message) = poll_fn(|cx| connection.poll_message(cx)).await {
            if let AsyncMessage::Notification(_) = message? {
                signal.send_replace(());
            }
        }
        Ok(())
    });
    prepare(&client).await?;
    client.batch_execute(&format!("LISTEN {channel}")).await?;
    heard.send_replace(());
    Ok((client, driver))
}

/// The sensor ID in a certificate: its only URI name, `spiffe://ngfw/sensor/<uuid>`.
pub fn sensor_id(certificate: &CertificateDer) -> Res<Uuid> {
    let parsed = webpki::EndEntityCert::try_from(certificate)?;
    let mut names = parsed.valid_uri_names();
    let (Some(name), None) = (names.next(), names.next()) else {
        return Err("certificate needs exactly one URI name".into());
    };
    let id = name
        .strip_prefix("spiffe://ngfw/sensor/")
        .and_then(|id| id.parse().ok());
    id.ok_or_else(|| format!("{name:?} is not a sensor name").into())
}

/// A secret file must be readable only by its owner.
pub fn check_private(file: &str) -> Res<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(file)
        .map_err(|e| format!("{file}: {e}"))?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        return Err(format!("{file}: other users can access this key; use mode 0600").into());
    }
    Ok(())
}

/// ring is deprecated in rustls because it has no post-quantum key exchange. Sensors use it
/// too, for its size; see dataplane/README.md.
#[allow(deprecated)]
pub fn crypto_provider() -> CryptoProvider {
    ring::default_provider()
}
