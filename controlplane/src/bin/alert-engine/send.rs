//! Delivers one message to Slack, Teams or a mail server.

use crate::message;
use crate::rules::Channel;
use control_api::{crypto_provider, describe, Res};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper::{header, Request, StatusCode, Uri};
use hyper_util::rt::TokioIo;
use lettre::message::header::{HeaderName, HeaderValue};
use lettre::message::Mailbox;
use lettre::transport::smtp::client::{Certificate, CertificateStore, Tls, TlsParameters};
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_rustls::rustls::pki_types::{pem::PemObject, CertificateDer, ServerName};
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

/// Well below the 60 s after which a claimed message is given to another sender.
const TIMEOUT: Duration = Duration::from_secs(20);

/// The file with addresses and credentials.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Destinations {
    smtp: Option<Smtp>,
    slack: Option<Slack>,
    /// From the names in rules.yaml to a Slack channel ID, a mail address or a webhook URL.
    targets: HashMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Smtp {
    host: String,
    port: u16,
    tls: SmtpTls,
    user: Option<String>,
    password: Option<String>,
    from: String,
}

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum SmtpTls {
    /// From the start, usually port 465.
    Implicit,
    /// Required, not opportunistic; usually port 587.
    Starttls,
    /// For a mail server on this host that wants no password.
    None,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Slack {
    token: String,
    #[serde(default = "slack_url")]
    url: String,
}

fn slack_url() -> String {
    "https://slack.com/api/chat.postMessage".into()
}

impl Destinations {
    pub fn parse(text: &str) -> Res<Self> {
        let d: Self = serde_yaml_ng::from_str(text)?;
        if let Some(s) = &d.smtp {
            if s.user.is_some() != s.password.is_some() {
                return Err("smtp: user and password belong together".into());
            }
            if s.tls == SmtpTls::None && s.password.is_some() {
                return Err("smtp: a password needs tls".into());
            }
            s.from
                .parse::<Mailbox>()
                .map_err(|e| format!("smtp: from: {e}"))?;
        }
        for (name, target) in &d.targets {
            // The value may be secret, so it is not repeated.
            if target.starts_with("http:")
                || (!target.contains("://") && !target.contains('@') && !is_channel(target))
            {
                return Err(
                    format!("target {name}: not a Slack channel ID, mail address or https URL").into(),
                );
            }
            if target.contains('@') && !target.contains("://") {
                target
                    .parse::<Mailbox>()
                    .map_err(|e| format!("target {name}: {e}"))?;
            }
        }
        Ok(d)
    }

    /// Whether messages to this target can be sent on this channel.
    pub fn has(&self, channel: Channel, target: &str) -> bool {
        self.targets.get(target).is_some_and(|t| match channel {
            Channel::Slack => self.slack.is_some() && is_channel(t),
            Channel::Teams => t.starts_with("https://"),
            Channel::Email => self.smtp.is_some() && t.contains('@') && !t.contains("://"),
        })
    }
}

fn is_channel(text: &str) -> bool {
    text.len() >= 2 && text.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

pub enum Outcome {
    /// With the provider's ID of the message, if it has one.
    Sent(Option<String>),
    /// Worth another try, not before the time the provider asked for.
    Later(String, Option<Duration>),
    Never(String),
}

pub struct Sender {
    destinations: Destinations,
    tls: TlsConnector,
    mail: Option<AsyncSmtpTransport<Tokio1Executor>>,
}

impl Sender {
    /// `ca` is a PEM file with the certificate authorities to trust.
    pub fn new(destinations: Destinations, ca: &str) -> Res<Self> {
        let mut roots = RootCertStore::empty();
        let certificates: Vec<_> = CertificateDer::pem_file_iter(ca)
            .and_then(|c| c.collect())
            .map_err(|e| format!("{ca}: {e}"))?;
        roots.add_parsable_certificates(certificates.iter().cloned());
        if roots.is_empty() {
            return Err(format!("{ca}: no usable certificate").into());
        }
        let config = ClientConfig::builder_with_provider(Arc::new(crypto_provider()))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mail = destinations
            .smtp
            .as_ref()
            .map(|s| mail(s, &certificates))
            .transpose()?;
        Ok(Self {
            destinations,
            tls: TlsConnector::from(Arc::new(config)),
            mail,
        })
    }

    pub fn destinations(&self) -> &Destinations {
        &self.destinations
    }

    /// Sends a payload as stored in the outbox.
    pub async fn send(&self, channel: Channel, target: &str, payload: &Value) -> Outcome {
        if !self.destinations.has(channel, target) {
            return Outcome::Never(format!("{target} is not configured for {}", channel.name()));
        }
        let address = &self.destinations.targets[target];
        let work = async {
            match channel {
                Channel::Slack => self.slack(address, payload).await,
                Channel::Teams => match self.post(address, None, &message::teams(payload)).await {
                    Ok((status, wait, _)) => judge(status, wait),
                    Err(e) => Outcome::Later(e, None),
                },
                Channel::Email => self.email(address, payload).await,
            }
        };
        tokio::time::timeout(TIMEOUT, work)
            .await
            .unwrap_or_else(|_| Outcome::Later("timeout".into(), None))
    }

    async fn slack(&self, to: &str, payload: &Value) -> Outcome {
        let Some(slack) = &self.destinations.slack else {
            return Outcome::Never("Slack is not configured".into());
        };
        let (status, wait, body) = match self
            .post(&slack.url, Some(&slack.token), &message::slack(to, payload))
            .await
        {
            Ok(answer) => answer,
            Err(e) => return Outcome::Later(e, None),
        };
        if !status.is_success() {
            return judge(status, wait);
        }
        // Slack reports most errors with status 200.
        let answer: Value = serde_json::from_slice(&body).unwrap_or_default();
        if answer["ok"] == true {
            return Outcome::Sent(answer["ts"].as_str().map(Into::into));
        }
        let error = message::clean(answer["error"].as_str().unwrap_or("unreadable answer"), 100);
        match &*error {
            "ratelimited"
            | "internal_error"
            | "fatal_error"
            | "service_unavailable"
            | "request_timeout"
            | "unreadable answer" => Outcome::Later(error, wait),
            _ => Outcome::Never(error),
        }
    }

    /// Errors never contain the URL, because a webhook URL is a secret.
    async fn post(
        &self,
        url: &str,
        token: Option<&str>,
        body: &Value,
    ) -> Result<(StatusCode, Option<Duration>, Bytes), String> {
        let uri: Uri = url.parse().map_err(|_| "bad URL")?;
        let host = uri.host().ok_or("URL without a host")?;
        let name =
            ServerName::try_from(host.trim_matches(['[', ']']).to_owned()).map_err(|_| "bad host name")?;
        let tcp = TcpStream::connect((host.trim_matches(['[', ']']), uri.port_u16().unwrap_or(443)));
        let tcp = tcp.await.map_err(|e| format!("cannot connect: {e}"))?;
        let stream = self
            .tls
            .connect(name, tcp)
            .await
            .map_err(|e| format!("TLS: {e}"))?;
        let (mut http, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|e| describe(&e))?;
        let _connection = AbortOnDrop(tokio::spawn(connection));

        let mut request = Request::post(uri.path_and_query().map_or("/", |p| p.as_str()))
            .header(header::HOST, uri.authority().map_or(host, |a| a.as_str()))
            .header(header::CONTENT_TYPE, "application/json; charset=utf-8");
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let request = request
            .body(Full::new(Bytes::from(body.to_string())))
            .map_err(|_| "bad URL or token")?;
        let response = http.send_request(request).await.map_err(|e| describe(&e))?;
        let status = response.status();
        let wait = response
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()?.parse().ok());
        let body = Limited::new(response.into_body(), 64 << 10).collect().await;
        // Once the status is known, a body that cannot be read changes nothing.
        let body = body.map(|b| b.to_bytes()).unwrap_or_default();
        Ok((status, wait.map(Duration::from_secs), body))
    }

    async fn email(&self, to: &str, payload: &Value) -> Outcome {
        let (Some(mail), Some(smtp)) = (&self.mail, &self.destinations.smtp) else {
            return Outcome::Never("mail is not configured".into());
        };
        let message = match email(&smtp.from, to, payload) {
            Ok(m) => m,
            Err(e) => return Outcome::Never(e.to_string()),
        };
        match mail.send(message).await {
            Ok(_) => Outcome::Sent(None),
            Err(e) => {
                let why = message::clean(&describe(&e), 300);
                if e.is_permanent() {
                    Outcome::Never(why)
                } else {
                    Outcome::Later(why, None)
                }
            }
        }
    }
}

struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn judge(status: StatusCode, wait: Option<Duration>) -> Outcome {
    let why = format!("answered {status}");
    if status.is_success() {
        Outcome::Sent(None)
    } else if status.is_server_error() || matches!(status.as_u16(), 408 | 429) {
        Outcome::Later(why, wait)
    } else {
        Outcome::Never(why)
    }
}

fn mail(s: &Smtp, roots: &[CertificateDer]) -> Res<AsyncSmtpTransport<Tokio1Executor>> {
    let tls = if s.tls == SmtpTls::None {
        Tls::None
    } else {
        let mut parameters = TlsParameters::builder(s.host.clone()).certificate_store(CertificateStore::None);
        for root in roots {
            parameters = parameters.add_root_certificate(Certificate::from_der(root.to_vec())?);
        }
        match s.tls {
            SmtpTls::Implicit => Tls::Wrapper(parameters.build_rustls()?),
            _ => Tls::Required(parameters.build_rustls()?),
        }
    };
    let mut transport = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&s.host)
        .port(s.port)
        .timeout(Some(TIMEOUT))
        .tls(tls);
    if let (Some(user), Some(password)) = (&s.user, &s.password) {
        transport = transport.credentials((user.clone(), password.clone()).into());
    }
    Ok(transport.build())
}

fn email(from: &str, to: &str, payload: &Value) -> Res<Message> {
    let from: Mailbox = from.parse()?;
    let domain = from.email.domain().to_owned();
    let (subject, body) = message::email(payload);
    // The same ID on a repeated delivery lets many mail systems drop the duplicate.
    let key = payload["idempotency_key"].as_str().unwrap_or_default();
    let mut builder = Message::builder()
        .from(from)
        .to(to.parse()?)
        .subject(subject)
        .message_id(Some(format!("<{key}@{domain}>")));
    if let Some(alert) = payload["alert"]["alert_id"].as_str() {
        // All messages about an alert form one thread.
        builder = builder.references(format!("<{alert}@{domain}>"));
    }
    let mut message = builder
        .header(lettre::message::header::ContentType::TEXT_PLAIN)
        .body(body)?;
    message.headers_mut().insert_raw(HeaderValue::new(
        HeaderName::new_from_ascii_str("Auto-Submitted"),
        "auto-generated".into(),
    ));
    Ok(message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn destinations() {
        let good =
            "slack: { token: t }\ntargets: { a: C0123, b: https://x.example/hook, c: 'SOC <c@x.example>' }";
        let d = Destinations::parse(good).unwrap();
        assert!(d.has(Channel::Slack, "a") && d.has(Channel::Teams, "b"));
        assert!(!d.has(Channel::Email, "c"), "there is no mail server");
        assert!(!d.has(Channel::Teams, "a") && !d.has(Channel::Slack, "missing"));
        for bad in [
            "targets: { a: http://x.example/hook }",
            "targets: { a: soc-channel }",
            "targets: { a: 'x@' }",
            "targets: {}\nsmtp: { host: h, port: 25, tls: none, from: a@b.c, user: u, password: p }",
            "targets: {}\nsmtp: { host: h, port: 25, from: a@b.c }",
        ] {
            assert!(Destinations::parse(bad).is_err(), "{bad}");
        }
    }
}
