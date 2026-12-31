//! summarizer: turns the description of an alert into a short text with Claude.
//!
//! It has an API key and a socket, and nothing else: no database, no tools, no way to act.
//! alert-engine sends it a description without real addresses, checks whatever comes back,
//! and does without it if it is slow, wrong or absent.
//!
//! One request per connection: JSON until the end of input, then one JSON object back.
#![forbid(unsafe_code)]

use anthropic::types::beta::messages::{
    BetaEffortLevel, BetaFallbacksParam, BetaJsonOutputFormat, BetaMessageParam, BetaOutputConfig,
    BetaStopReason, MessageCreateParams,
};
use anthropic::{Client, ClientBuilder};
use serde_json::{json, Value};
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::Semaphore;

const USAGE: &str = "usage:
  summarizer run  --key-file FILE --socket PATH [--model ID]
  summarizer test --key-file FILE [--model ID]

test sends one made-up alert and prints the summary. It costs a few cents at most.
ANTHROPIC_BASE_URL may name another address than the Claude API, such as a proxy.";

const PROMPT: &str = include_str!("../../system_prompt.md");
const SCHEMA: &str = include_str!("../../llm_output.schema.json");
const MODEL: &str = "claude-opus-5-6";
/// Thinking counts too. Together with the engine's daily limit, this bounds the cost.
const MAX_TOKENS: i64 = 4000;
/// Shorter than alert-engine waits.
const TIMEOUT: Duration = Duration::from_secs(25);
const MAX_REQUEST: u64 = 32 << 10;
const AT_ONCE: usize = 8;

type Res<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

struct Summarizer {
    client: Client,
    model: String,
    schema: Value,
}

impl Summarizer {
    fn new(key_file: &str, model: &str) -> Res<Self> {
        let mode = std::fs::metadata(key_file)
            .map_err(|e| format!("{key_file}: {e}"))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            return Err(format!("{key_file}: other users can read this key; use mode 0600").into());
        }
        let key = std::fs::read_to_string(key_file).map_err(|e| format!("{key_file}: {e}"))?;
        let mut client = ClientBuilder::new()
            .api_key(key.trim())
            .timeout(TIMEOUT)
            .max_retries(1);
        if let Ok(url) = std::env::var("ANTHROPIC_BASE_URL") {
            client = client.base_url(url);
        }
        Ok(Self {
            client: client.build()?,
            model: model.to_owned(),
            schema: serde_json::from_str(SCHEMA)?,
        })
    }

    async fn summarize(&self, alert: &str) -> Res<Value> {
        // Text about attacks can be refused by mistake; another model then answers.
        let params = MessageCreateParams::new(&*self.model, [BetaMessageParam::user(alert)], MAX_TOKENS)
            .system(PROMPT)
            .output_config(
                BetaOutputConfig::new()
                    .effort(BetaEffortLevel::Low)
                    .format(BetaJsonOutputFormat::new(self.schema.clone())),
            )
            .add_beta("server-side-fallback-2026-07-01")
            .fallbacks(BetaFallbacksParam::Default);
        let message = tokio::time::timeout(TIMEOUT, self.client.beta().messages().create(params))
            .await
            .map_err(|_| "no answer in time")??;
        // Anything else means that the text is missing, cut off or not as in the schema.
        if message.stop_reason != Some(BetaStopReason::EndTurn) {
            let reason = message.stop_reason.map(|r| format!("{r:?}"));
            return Err(format!("no complete text: {}", reason.unwrap_or_default()).into());
        }
        Ok(json!({
            "text": message.text(),
            "model": message.model.to_string(),
            "input_tokens": message.usage.input_tokens,
            "output_tokens": message.usage.output_tokens,
        }))
    }

    async fn serve(&self, mut stream: UnixStream) -> Res<()> {
        let mut request = String::new();
        let mut limited = (&mut stream).take(MAX_REQUEST + 1);
        let read = limited.read_to_string(&mut request);
        tokio::time::timeout(Duration::from_secs(5), read).await??;
        let answer = if request.len() as u64 > MAX_REQUEST {
            Err("the request is too long".into())
        } else {
            self.summarize(&request).await
        };
        let answer = answer.unwrap_or_else(|e| {
            let why: String = e.to_string().chars().take(300).collect();
            log("warn", "no_summary", &why);
            json!({ "error": why })
        });
        stream.write_all(answer.to_string().as_bytes()).await?;
        Ok(stream.shutdown().await?)
    }
}

fn log(level: &str, event: &str, detail: &str) {
    eprintln!("{}", json!({ "level": level, "event": event, "detail": detail }));
}

async fn run(summarizer: Summarizer, socket: &str) -> Res<()> {
    // Left over from the last run.
    if let Err(e) = std::fs::remove_file(socket) {
        if e.kind() != std::io::ErrorKind::NotFound {
            return Err(format!("{socket}: {e}").into());
        }
    }
    let listener = UnixListener::bind(socket).map_err(|e| format!("{socket}: {e}"))?;
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600))?;
    log("info", "running", &summarizer.model);
    let summarizer = Arc::new(summarizer);
    let free = Arc::new(Semaphore::new(AT_ONCE));
    let (mut terminate, mut interrupt) = (signal(SignalKind::terminate())?, signal(SignalKind::interrupt())?);
    loop {
        let stream = tokio::select! {
            _ = terminate.recv() => break,
            _ = interrupt.recv() => break,
            accepted = listener.accept() => accepted?.0,
        };
        let Ok(permit) = free.clone().try_acquire_owned() else {
            continue; // closes the connection, and the engine uses its own text
        };
        let summarizer = summarizer.clone();
        tokio::spawn(async move {
            if let Err(e) = summarizer.serve(stream).await {
                log("warn", "connection_failed", &e.to_string());
            }
            drop(permit);
        });
    }
    // Without the socket, alert-engine does not wait for summaries.
    Ok(std::fs::remove_file(socket)?)
}

async fn test(summarizer: &Summarizer) -> Res<()> {
    let answer = summarizer.summarize(include_str!("example.json")).await?;
    let summary: Value = serde_json::from_str(answer["text"].as_str().unwrap_or_default())?;
    println!("{summary:#}");
    println!(
        "written by {}: {} tokens in, {} out",
        answer["model"].as_str().unwrap_or_default(),
        answer["input_tokens"],
        answer["output_tokens"]
    );
    Ok(())
}

async fn start() -> Res<()> {
    let mut args = std::env::args().skip(1);
    let command = args.next().unwrap_or_default();
    let (mut key_file, mut socket, mut model) = (None, None, MODEL.to_owned());
    while let Some(name) = args.next() {
        let value = args.next().ok_or(USAGE)?;
        match &*name {
            "--key-file" => key_file = Some(value),
            "--socket" => socket = Some(value),
            "--model" => model = value,
            _ => return Err(USAGE.into()),
        }
    }
    let summarizer = Summarizer::new(&key_file.ok_or(USAGE)?, &model)?;
    match (&*command, socket) {
        ("run", Some(socket)) => run(summarizer, &socket).await,
        ("test", None) => test(&summarizer).await,
        _ => Err(USAGE.into()),
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    if let Err(e) = start().await {
        eprintln!("summarizer: {e}");
        std::process::exit(1);
    }
}
