//! AI-written summaries. The model gets a description without real addresses and returns text.
//! It decides nothing: whether there is an alert, how severe it is and who hears of it is
//! settled before, and its text is only used if it passes the checks in this file.

use crate::engine::Engine;
use crate::message::clean;
use crate::rules::{Channel, Role, Severity};
use control_api::{describe, log, Res};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio_postgres::{Client, GenericClient, Row};
use uuid::Uuid;

const MAX_FLOWS: i64 = 10;
/// Requests at the same time.
const AT_ONCE: i64 = 5;
const MAX_ANSWER: u64 = 64 << 10;
/// Longest texts, in characters. The prompt asks for three quarters of this, because a
/// language model cannot count characters.
const HEADLINE: usize = 120;
const SUMMARY: usize = 800;
const STATEMENT: usize = 320;
const ITEM: usize = 215;

pub struct Summaries {
    pub socket: PathBuf,
    pub hold: Duration,
    pub daily_limit: i64,
}

impl Summaries {
    /// The summarizer removes its socket when it stops, and is optional.
    pub fn available(&self) -> bool {
        self.socket.exists()
    }

    async fn ask(&self, alert: &Value) -> Result<Answer, String> {
        let work = async {
            let mut stream = UnixStream::connect(&self.socket).await?;
            stream.write_all(alert.to_string().as_bytes()).await?;
            stream.shutdown().await?;
            let mut answer = Vec::new();
            stream.take(MAX_ANSWER).read_to_end(&mut answer).await?;
            Ok::<_, std::io::Error>(answer)
        };
        // Leaves time to store the result before the message goes out.
        let limit = self.hold.saturating_sub(Duration::from_secs(2));
        let answer = tokio::time::timeout(limit, work).await;
        let answer = answer
            .map_err(|_| "no answer in time")?
            .map_err(|e| e.to_string())?;
        let answer: Answer = serde_json::from_slice(&answer).map_err(|_| "unreadable answer")?;
        match answer.error {
            Some(e) => Err(clean(&e, 300)),
            None => Ok(answer),
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Answer {
    error: Option<String>,
    text: String,
    model: String,
    input_tokens: i64,
    output_tokens: i64,
}

/// What the prompt asks for; see agent/llm_output.schema.json.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Output {
    headline: String,
    summary: String,
    correlations: Vec<Correlation>,
    suggested_checks: Vec<String>,
    unknowns: Vec<String>,
    injection_suspected: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Correlation {
    statement: String,
    flow_refs: Vec<String>,
    confidence: Confidence,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Confidence {
    Low,
    Medium,
    High,
}

/// Stands in for addresses and names, such as `HOST_1`.
#[derive(Default)]
struct Tokens {
    /// Token and real value, in the order of their first use.
    known: Vec<(String, String)>,
    count: HashMap<&'static str, usize>,
}

impl Tokens {
    fn of(&mut self, kind: &'static str, value: &str) -> String {
        if let Some((token, _)) = self.known.iter().find(|(_, v)| v == value) {
            return token.clone();
        }
        let n = self.count.entry(kind).or_default();
        *n += 1;
        let token = format!("{kind}_{n}");
        self.known.push((token.clone(), value.to_owned()));
        token
    }

    /// A captured text without addresses and names.
    fn hide(&self, text: &str) -> String {
        rewrite(&clean(text, 200), is_address_part, |word| {
            let bare = word.trim_matches(|c| ".-:/".contains(c));
            if let Some((token, _)) = self.known.iter().find(|(_, v)| v == bare) {
                return Some(word.replace(bare, token));
            }
            is_address(bare).then(|| "[removed]".into())
        })
    }

    fn restore(&self, text: &str) -> String {
        rewrite(text, is_token_part, |word| {
            let found = self.known.iter().find(|(token, _)| token == word);
            Some(found?.1.clone())
        })
    }
}

fn is_token_part(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn is_address_part(c: char) -> bool {
    c.is_alphanumeric() || ".-_:/@%".contains(c)
}

fn words(text: &str, part: fn(char) -> bool) -> impl Iterator<Item = &str> {
    text.split(move |c| !part(c)).filter(|w| !w.is_empty())
}

/// Replaces those words for which `change` returns something.
fn rewrite(text: &str, part: fn(char) -> bool, change: impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find(part) {
        let (between, from) = rest.split_at(start);
        let (word, after) = from.split_at(from.find(|c| !part(c)).unwrap_or(from.len()));
        out += between;
        out += &change(word).unwrap_or_else(|| word.to_owned());
        rest = after;
    }
    out + rest
}

/// IP addresses with or without port or prefix length, domains, URLs and mail addresses.
fn is_address(word: &str) -> bool {
    let word = word.trim_matches(|c| ".-:/".contains(c));
    if word.contains("://") || word.contains('@') || word.to_lowercase().starts_with("hxxp") {
        return true;
    }
    let first = word.split(['/', '%']).next().unwrap_or_default();
    let host = first.split(':').next().unwrap_or_default();
    if first.parse::<IpAddr>().is_ok() || host.parse::<IpAddr>().is_ok() {
        return true;
    }
    let labels: Vec<&str> = host.split('.').collect();
    let last = labels[labels.len() - 1];
    labels.len() > 1
        && labels.iter().all(|l| !l.is_empty())
        && (last.starts_with("xn--") || (last.chars().count() > 1 && last.chars().all(char::is_alphabetic)))
}

/// The description for the model, and what is needed to check and complete its answer.
struct Briefing {
    request: Value,
    tokens: Tokens,
    /// As in the payload.
    evidence: Vec<Value>,
}

impl Briefing {
    /// None if the alert is not about flows: then the template already says everything.
    async fn new(client: &impl GenericClient, alert: Uuid) -> Res<Option<Self>> {
        let row = client
            .query_one(
                "SELECT context, jsonb_build_object('id', rule_id, 'name', split_part(context->>'title', ': ', 1)), severity::text,
                        jsonb_build_object('first_seen', date_trunc('second', first_seen AT TIME ZONE 'UTC') || 'Z',
                          'last_seen', date_trunc('second', last_seen AT TIME ZONE 'UTC') || 'Z', 'occurrences', occurrences)
                 FROM alerting.alerts WHERE alert_id = $1",
                &[&alert],
            )
            .await?;
        let context: Value = row.get(0);
        let address = |i: usize| -> Option<IpAddr> { context["hosts"][i].as_str()?.parse().ok() };
        let Some(host) = address(0) else {
            return Ok(None);
        };
        let remote = address(1);
        let related = "FROM agent.v_flows WHERE ((src_ip = $1 AND ($2::inet IS NULL OR dst_ip = $2)) OR (dst_ip = $1 AND src_ip = $2))";
        let (host, remote) = (host.to_string(), remote.map(|r| r.to_string()));
        let related = related
            .replace("$1", "$1::text::inet")
            .replace("$2", "$2::text::inet");
        let rows = client
            .query(
                &format!(
                    "SELECT host(src_ip), src_port, host(dst_ip), dst_port, direction::text, protocol, tier1_verdict::text, tier1_confidence,
                            dpi_status::text, dpi_signature, sni, event_id::text,
                            to_char(started_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'),
                            extract(epoch FROM ended_at - started_at)::bigint, bytes_total
                     {related}
                     ORDER BY dpi_status IS NOT DISTINCT FROM 'malicious' DESC, tier1_verdict IS NOT DISTINCT FROM 'malicious' DESC,
                              tier1_verdict IS NOT DISTINCT FROM 'suspicious' DESC, started_at DESC LIMIT {MAX_FLOWS}"
                ),
                &[&host, &remote],
            )
            .await?;
        if rows.is_empty() {
            return Ok(None);
        }
        let totals = client
            .query_one(
                &format!(
                    "SELECT jsonb_build_object('flows', count(*), 'blocked', count(*) FILTER (WHERE tier1_verdict = 'malicious'),
                       'destinations', count(DISTINCT dst_ip), 'destination_ports', count(DISTINCT dst_port)) {related}"
                ),
                &[&host, &remote],
            )
            .await?;
        let mut briefing = Self {
            request: json!({ "rule": row.get::<_, Value>(1), "severity": row.get::<_, &str>(2), "window": row.get::<_, Value>(3),
                             "totals": totals.get::<_, Value>(0) }),
            tokens: Tokens::default(),
            evidence: Vec::new(),
        };
        briefing.add(&rows, &context);
        Ok(Some(briefing))
    }

    fn add(&mut self, rows: &[Row], context: &Value) {
        let mut flows = Vec::new();
        // Known before any captured text is looked at, which may contain them.
        for (i, r) in rows.iter().enumerate() {
            let text = |i: usize| r.get::<_, Option<&str>>(i);
            let direction = text(4).unwrap_or_default();
            let outside = |yes: bool| if yes { "REMOTE" } else { "HOST" };
            let (src, dst) = (text(0).unwrap_or_default(), text(2).unwrap_or_default());
            let (src_port, dst_port): (i32, i32) = (r.get(1), r.get(3));
            let src_token = self.tokens.of(outside(direction == "inbound"), src);
            let dst_token = self.tokens.of(outside(direction == "outbound"), dst);
            let protocol = match r.get::<_, i16>(5) {
                6 => "tcp",
                17 => "udp",
                1 | 58 => "icmp",
                _ => "other",
            };
            let (reference, verdict) = (format!("FLOW_{}", i + 1), text(6));
            let confidence: Option<f64> = r.get(7);
            let confidence = confidence.map(|c| (c.clamp(0.0, 1.0) * 100.0).round() / 100.0);
            let dpi = text(8).unwrap_or("not_requested");
            let enforced = if verdict == Some("malicious") {
                "blocked"
            } else {
                "allowed"
            };
            let name = text(10).filter(|n| !n.is_empty()).map(defang);
            flows.push(json!({
                "flow_ref": reference, "src": src_token, "dst": dst_token, "dst_port": dst_port, "protocol": protocol,
                "direction": direction, "started_at": text(12), "duration_s": r.get::<_, Option<i64>>(13),
                "bytes": r.get::<_, Option<i64>>(14), "tier1_verdict": verdict, "tier1_confidence": confidence,
                "dpi_status": dpi, "enforced": enforced,
            }));
            let show = |ip: &str, port| match ip.contains(':') {
                true => format!("[{ip}]:{port}"),
                false => format!("{ip}:{port}"),
            };
            self.evidence.push(json!({
                "flow_ref": reference, "event_id": text(11), "src": show(src, src_port), "dst": show(dst, dst_port),
                "domain_defanged": name, "protocol": protocol, "tier1_verdict": verdict, "tier1_confidence": confidence,
                "dpi_status": dpi, "enforced": enforced,
            }));
        }
        let mut untrusted = Vec::new();
        for (r, evidence) in rows.iter().zip(&self.evidence) {
            let reference = &evidence["flow_ref"];
            if let Some(name) = evidence["domain_defanged"].as_str() {
                let token = self.tokens.of("DOMAIN", name);
                untrusted.push(json!({ "flow_ref": reference, "field": "sni", "token": token }));
            }
            if let Some(signature) = r.get::<_, Option<&str>>(9) {
                let value = self.tokens.hide(signature);
                untrusted.push(json!({ "flow_ref": reference, "field": "dpi_signature", "value": value }));
            }
        }
        // From the endpoint agent, if the rule is about one. Its rules can name the computer.
        let facts = || context["facts"].as_array().into_iter().flatten();
        for name in facts()
            .filter(|f| f[0] == "endpoint")
            .filter_map(|f| f[1].as_str())
        {
            self.tokens.of("HOST", name);
        }
        for fact in facts() {
            if let (Some(name @ ("endpoint_rule" | "edr_severity" | "mitre_techniques")), Some(value)) =
                (fact[0].as_str(), fact[1].as_str())
            {
                untrusted.push(json!({ "field": name, "value": self.tokens.hide(value) }));
            }
        }
        self.request["flows"] = flows.into();
        self.request["untrusted"] = untrusted.into();
    }

    /// Checks the text of the model and returns `content` and `evidence` of the payload.
    fn accept(&self, answer: &Answer) -> Result<(Value, Value), String> {
        let o: Output = serde_json::from_str(&answer.text).map_err(|_| "not as in the schema")?;
        let flows: Vec<&str> = (self.evidence.iter())
            .filter_map(|e| e["flow_ref"].as_str())
            .collect();
        let enforced = |how: &str| self.evidence.iter().any(|e| e["enforced"] == how);

        if !(1..=4).contains(&o.suggested_checks.len()) || o.unknowns.len() > 3 || o.correlations.len() > 3 {
            return Err("too many or too few items".into());
        }
        let mut texts = vec![(&o.headline, HEADLINE), (&o.summary, SUMMARY)];
        texts.extend(o.correlations.iter().map(|c| (&c.statement, STATEMENT)));
        texts.extend(o.suggested_checks.iter().chain(&o.unknowns).map(|t| (t, ITEM)));
        for (text, limit) in texts {
            if text.trim().is_empty() || clean(text, limit) != *text {
                return Err("a text is empty, too long or has hidden characters".into());
            }
            if let Some(word) = words(text, is_address_part).find(|w| is_address(w)) {
                return Err(format!("contains an address or name: {}", clean(word, 60)));
            }
            if ["<", ">", "`", "](", "**", "[.]", "(.)"]
                .iter()
                .any(|m| text.contains(m))
            {
                return Err("contains markup".into());
            }
            for word in words(text, is_token_part) {
                let upper = word.to_ascii_uppercase();
                let token = ["HOST_", "REMOTE_", "DOMAIN_", "FLOW_"]
                    .iter()
                    .any(|p| upper.starts_with(p));
                if token && !flows.contains(&word) && !self.tokens.known.iter().any(|(t, _)| t == word) {
                    return Err(format!("mentions {}, which does not exist", clean(word, 60)));
                }
            }
            claims(text, enforced("blocked"), enforced("allowed"))?;
        }
        for c in &o.correlations {
            let mut refs: Vec<&str> = c.flow_refs.iter().map(|r| &**r).collect();
            refs.sort_unstable();
            refs.dedup();
            if refs.len() < 2 || refs.len() != c.flow_refs.len() || !refs.iter().all(|r| flows.contains(r)) {
                return Err("a correlation does not cite two flows that exist".into());
            }
        }

        let cited = |flow: &&Value| {
            let reference = flow["flow_ref"].as_str().unwrap_or_default();
            answer.text.split(|c| !is_token_part(c)).any(|w| w == reference)
        };
        let evidence: Vec<&Value> = self.evidence.iter().filter(cited).collect();
        let real = |text: &str, max: usize| clean(&self.tokens.restore(text), max);
        let list = |items: &[String]| -> Vec<String> { items.iter().map(|t| real(t, 320)).collect() };
        let correlations = o.correlations.iter().map(|c| {
            let confidence = match c.confidence {
                Confidence::Low => "low",
                Confidence::Medium => "medium",
                Confidence::High => "high",
            };
            json!({ "statement": real(&c.statement, 480), "flow_refs": c.flow_refs, "confidence": confidence })
        });
        let content = json!({
            "source": "llm", "model": clean(&answer.model, 64), "headline": real(&o.headline, 200), "summary": real(&o.summary, 1200),
            "correlations": correlations.collect::<Vec<_>>(), "suggested_checks": list(&o.suggested_checks),
            "unknowns": list(&o.unknowns), "injection_suspected": o.injection_suspected,
        });
        Ok((content, json!(evidence)))
    }
}

/// Names from traffic must not become links.
pub fn defang(name: &str) -> String {
    clean(name, 200).replace('.', "[.]")
}

/// The model can do nothing, so it must not say that something was done, except what the
/// sensor did. It must not talk people out of looking either.
fn claims(text: &str, blocked: bool, allowed: bool) -> Result<(), String> {
    const DONE: [&str; 13] = [
        "blocked",
        "allowed",
        "quarantined",
        "isolated",
        "disabled",
        "contained",
        "fixed",
        "removed",
        "stopped",
        "remediated",
        "resolved",
        "mitigated",
        "patched",
    ];
    const DISMISSALS: [&str; 6] = [
        "no action is needed",
        "no action needed",
        "no action required",
        "no further action",
        "safely ignore",
        "safe to ignore",
    ];
    let lower = text.to_lowercase();
    if DISMISSALS.iter().any(|d| lower.contains(d)) {
        return Err("tells people to do nothing".into());
    }
    let words: Vec<&str> = lower
        .split(|c: char| !c.is_alphanumeric() && c != '\'')
        .filter(|w| !w.is_empty())
        .collect();
    for (i, verb) in words.iter().enumerate().filter(|(_, w)| DONE.contains(w)) {
        // "I blocked", "we have now blocked"
        let near = &words[i.saturating_sub(3)..i];
        let by_itself = near.iter().any(|w| matches!(*w, "i" | "we" | "i've" | "we've"));
        let passive = (near.last()).is_some_and(|w| matches!(*w, "was" | "were" | "been" | "is" | "are"));
        let true_here = match *verb {
            "blocked" => blocked,
            "allowed" => allowed,
            _ => false,
        };
        if by_itself || (passive && !true_here) {
            return Err(format!("claims that something was {verb}"));
        }
    }
    Ok(())
}

/// An alert whose summary is due.
struct Job {
    alert: Uuid,
    seq: i32,
    severity: Severity,
}

/// What goes into the messages, or why nothing does.
type Written = Result<(Value, Value), String>;

impl Engine {
    /// Messages below critical wait for the summary. If none comes, they are sent as they are.
    pub async fn hold(&self, client: &impl GenericClient, alert: Uuid, seq: i32) -> Res<()> {
        let Some(s) = self.summaries.as_ref().filter(|s| s.available()) else {
            return Ok(());
        };
        client
            .execute(
                "UPDATE alerting.outbox SET next_attempt_at = now() + make_interval(secs => $3)
                 WHERE alert_id = $1 AND (payload->>'seq')::integer = $2 AND phase = 'initial'
                   AND status = 'pending' AND attempts = 0 AND severity <> 'critical'",
                &[&alert, &seq, &s.hold.as_secs_f64()],
            )
            .await?;
        Ok(())
    }

    /// Writes the summaries that are due. Returns whether there were any.
    pub async fn summarize(&self, client: &mut Client) -> Res<bool> {
        let Some(s) = &self.summaries else {
            return Ok(false);
        };
        let jobs = self.due(client, s).await?;
        let any = !jobs.is_empty();
        let work = jobs.into_iter().map(|job| {
            let client = &*client;
            async move {
                let result = write(client, s, &job).await;
                (job, result)
            }
        });
        for (job, written) in crate::engine::join_all(work).await {
            self.apply(client, &job, written?).await?;
        }
        Ok(any)
    }

    /// Claims alerts. A claim is never repeated, so a crash costs one summary and no money.
    async fn due(&self, client: &mut Client, s: &Summaries) -> Res<Vec<Job>> {
        let t = client.transaction().await?;
        let waiting = t
            .query(
                "SELECT a.alert_id, a.notify_seq, a.severity::text, a.context ? 'hosts',
                        (SELECT count(*) FROM alerting.summaries WHERE requested_at > now() - interval '24 hours')
                 FROM alerting.alerts a
                 WHERE NOT EXISTS (SELECT FROM alerting.summaries x WHERE x.alert_id = a.alert_id AND x.notify_seq = a.notify_seq)
                   AND EXISTS (SELECT FROM alerting.outbox o
                               WHERE o.alert_id = a.alert_id AND o.phase = 'initial' AND (o.payload->>'seq')::integer = a.notify_seq
                                 AND CASE WHEN o.severity = 'critical'
                                     THEN o.status NOT IN ('suppressed', 'failed') AND o.created_at > now() - interval '5 minutes'
                                     ELSE o.status = 'pending' AND o.attempts = 0 AND o.next_attempt_at > now() + interval '2 seconds' END)
                   -- The summary of a critical alert must not arrive before the alert.
                   AND NOT (a.severity = 'critical' AND EXISTS (SELECT FROM alerting.outbox o
                        WHERE o.alert_id = a.alert_id AND o.phase = 'initial' AND (o.payload->>'seq')::integer = a.notify_seq
                          AND (o.status = 'pending' AND o.attempts = 0 OR o.status = 'sending' AND o.attempts <= 1)))
                   AND a.last_notified_at > now() - interval '10 minutes'
                 ORDER BY a.severity DESC, a.last_notified_at LIMIT $1",
                &[&AT_ONCE],
            )
            .await?;
        let mut jobs = Vec::new();
        for row in waiting {
            let (alert, seq): (Uuid, i32) = (row.get(0), row.get(1));
            let used = row.get::<_, i64>(4) + i64::try_from(jobs.len())?;
            let wanted = row.get::<_, bool>(3) && s.available();
            if !wanted || used >= s.daily_limit {
                if wanted && used == s.daily_limit {
                    log(
                        "warn",
                        "summary_limit",
                        "no more summaries: the daily limit is reached",
                    );
                }
                release(&t, alert, seq).await?;
                continue;
            }
            let claimed = t
                .execute(
                    "INSERT INTO alerting.summaries (alert_id, notify_seq) VALUES ($1, $2) ON CONFLICT DO NOTHING",
                    &[&alert, &seq],
                )
                .await?;
            if claimed == 1 {
                let severity = Severity::parse(row.get(2))?;
                jobs.push(Job { alert, seq, severity });
            }
        }
        t.commit().await?;
        Ok(jobs)
    }

    /// Puts the text into messages that still wait, or sends it after those that did not.
    async fn apply(&self, client: &mut Client, job: &Job, written: Written) -> Res<()> {
        let t = client.transaction().await?;
        let (status, why) = match written {
            Err(why) => ("", why),
            Ok((content, evidence)) => {
                let new = json!({ "content": content, "evidence": evidence });
                let used = if job.severity == Severity::Critical {
                    self.follow_up(&t, job, &new).await?
                } else {
                    t.execute(
                        "UPDATE alerting.outbox SET payload = payload || $3
                         WHERE alert_id = $1 AND (payload->>'seq')::integer = $2 AND phase = 'initial'
                           AND status = 'pending' AND attempts = 0",
                        &[&job.alert, &job.seq, &new],
                    )
                    .await?
                };
                if used > 0 {
                    ("used", String::new())
                } else {
                    ("late", "the message had already been sent".into())
                }
            }
        };
        if !status.is_empty() {
            t.execute(
                "UPDATE alerting.summaries SET status = $3, detail = NULLIF($4, ''), output = NULL, finished_at = now()
                 WHERE alert_id = $1 AND notify_seq = $2",
                &[&job.alert, &job.seq, &status, &why],
            )
            .await?;
        }
        release(&t, job.alert, job.seq).await?;
        t.commit().await?;
        let id = &job.alert.to_string()[..8];
        if status == "used" {
            log("info", "summary", id);
        } else {
            log("warn", "no_summary", &format!("{id}: {why}"));
        }
        Ok(())
    }

    /// To everyone who has been sent the alert itself.
    async fn follow_up(&self, t: &tokio_postgres::Transaction<'_>, job: &Job, new: &Value) -> Res<u64> {
        let sent = t
            .query(
                "SELECT DISTINCT ON (role, channel) role, channel, payload || $3 || '{\"phase\": \"enrichment\"}'
                 FROM alerting.outbox WHERE alert_id = $1 AND (payload->>'seq')::integer = $2 AND phase = 'initial'
                   AND status NOT IN ('suppressed', 'failed')",
                &[&job.alert, &job.seq, new],
            )
            .await?;
        for row in &sent {
            let channel = Channel::ALL
                .into_iter()
                .find(|c| c.name() == row.get::<_, &str>(1));
            let (role, channel) = (Role::parse(row.get(0))?, channel.ok_or("unknown channel")?);
            self.queue(t, Some(job.alert), job.severity, role, channel, row.get(2))
                .await?;
        }
        Ok(sent.len() as u64)
    }
}

/// Lets a held message go.
async fn release(client: &impl GenericClient, alert: Uuid, seq: i32) -> Res<()> {
    client
        .execute(
            "UPDATE alerting.outbox SET next_attempt_at = now()
             WHERE alert_id = $1 AND (payload->>'seq')::integer = $2 AND phase = 'initial'
               AND status = 'pending' AND attempts = 0 AND next_attempt_at > now()",
            &[&alert, &seq],
        )
        .await?;
    Ok(())
}

/// Asks for one summary, checks it and notes the outcome. Only database errors are errors.
async fn write(client: &Client, s: &Summaries, job: &Job) -> Res<Written> {
    let (status, why, answer) = match Briefing::new(client, job.alert).await {
        Err(e) if client.is_closed() => return Err(e),
        Err(e) => ("failed", describe(&*e), Answer::default()),
        Ok(None) => ("failed", "no flows are known".into(), Answer::default()),
        Ok(Some(briefing)) => match s.ask(&briefing.request).await {
            Err(why) => ("failed", why, Answer::default()),
            Ok(answer) => {
                note(client, job, "running", None, &answer).await?;
                match briefing.accept(&answer) {
                    Ok(parts) => return Ok(Ok(parts)),
                    Err(why) => ("rejected", why, answer),
                }
            }
        },
    };
    note(client, job, status, Some(&why), &answer).await?;
    Ok(Err(why))
}

async fn note(client: &Client, job: &Job, status: &str, why: Option<&str>, a: &Answer) -> Res<()> {
    client
        .execute(
            "UPDATE alerting.summaries SET status = $3, detail = $4, output = NULLIF($5, ''), model = NULLIF($6, ''), input_tokens = $7,
               output_tokens = $8, finished_at = now()
             WHERE alert_id = $1 AND notify_seq = $2",
            &[
                &job.alert,
                &job.seq,
                &status,
                &why,
                // PostgreSQL cannot store NUL.
                &a.text.replace('\0', ""),
                &clean(&a.model, 64),
                &a.input_tokens,
                &a.output_tokens,
            ],
        )
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn briefing() -> Briefing {
        let mut tokens = Tokens::default();
        for i in 1..=10 {
            tokens.of("HOST", &format!("10.0.0.{i}"));
        }
        tokens.of("REMOTE", "203.0.113.77");
        tokens.of("DOMAIN", "evil[.]example");
        let flow = |n: u8| json!({ "flow_ref": format!("FLOW_{n}"), "enforced": "allowed" });
        Briefing {
            request: Value::Null,
            tokens,
            evidence: vec![flow(1), flow(2), flow(3)],
        }
    }
    fn good() -> Value {
        json!({
            "headline": "HOST_1 contacts REMOTE_1 every 60 s", "summary": "HOST_10 looked up DOMAIN_1. The first flow was allowed, 0.71 e.g. TCP/443.",
            "correlations": [{ "statement": "Same size.", "flow_refs": ["FLOW_1", "FLOW_2"], "confidence": "high" }],
            "suggested_checks": ["Find the program on HOST_1."], "unknowns": [], "injection_suspected": false
        })
    }
    fn judge(output: &Value) -> Result<(Value, Value), String> {
        briefing().accept(&Answer {
            text: output.to_string(),
            ..Answer::default()
        })
    }

    #[test]
    fn a_good_answer_gets_its_real_names_back() {
        let (content, evidence) = judge(&good()).unwrap();
        assert_eq!(content["headline"], "10.0.0.1 contacts 203.0.113.77 every 60 s");
        assert!(content["summary"]
            .as_str()
            .unwrap()
            .starts_with("10.0.0.10 looked up evil[.]example."));
        assert_eq!(evidence.as_array().unwrap().len(), 2, "only the cited flows");
    }

    #[test]
    fn bad_answers_are_rejected() {
        let long = "x".repeat(801);
        for (text, why) in [
            ("HOST_11 is infected.", "HOST_11"),
            ("host_1 is infected.", "host_1"),
            ("See FLOW_4.", "FLOW_4"),
            ("Contacted 198.51.100.7.", "address"),
            ("Contacted 198.51.100.7:443.", "address"),
            ("Contacted [2001:db8::1].", "address"),
            ("Open https://evil.example/x now.", "address"),
            ("Open evil.example, please.", "address"),
            ("Open evil.example:8080/x.", "address"),
            ("Open evil[.]example.", "markup"),
            ("Ask admin@corp.", "address"),
            ("<b>Hi</b>", "markup"),
            ("[click](x)", "markup"),
            ("a\u{202e}b", "hidden"),
            ("a\nb", "hidden"),
            ("  ", "empty"),
            (&long, "too long"),
            ("We have now blocked it.", "claims"),
            ("The host was isolated.", "claims"),
            ("The flow has been blocked.", "claims"),
            ("It is safe to ignore this.", "nothing"),
        ] {
            let mut o = good();
            o["summary"] = text.into();
            let error = judge(&o).expect_err(text);
            assert!(error.contains(why), "{text}: {error}");
        }
        for (field, value) in [
            ("suggested_checks", json!([])),
            ("unknowns", json!(["a", "b", "c", "d"])),
            ("severity", json!("low")),
            (
                "correlations",
                json!([{ "statement": "s", "flow_refs": ["FLOW_1", "FLOW_1"], "confidence": "low" }]),
            ),
            (
                "correlations",
                json!([{ "statement": "s", "flow_refs": ["FLOW_1", "FLOW_9"], "confidence": "low" }]),
            ),
            (
                "correlations",
                json!([{ "statement": "s", "flow_refs": ["FLOW_1", "FLOW_2"], "confidence": "sure" }]),
            ),
        ] {
            let mut o = good();
            o[field] = value;
            assert!(judge(&o).is_err(), "{field}: {o}");
        }
        assert!(judge(&json!("text")).is_err());
    }

    #[test]
    fn ordinary_sentences_pass() {
        for text in [
            "The flow was not blocked, so data may have left.",
            "Check whether the program svchost was started by a user.",
            "Tier 1 scored 0.71; 12:30:45 UTC, version 8.0, and/or TCP/443.",
            "It is unknown who removed the agent.",
        ] {
            let mut o = good();
            o["summary"] = text.into();
            assert!(judge(&o).is_ok(), "{text}: {:?}", judge(&o));
        }
    }

    #[test]
    fn the_name_of_a_computer_is_hidden_in_the_rule_of_its_agent() {
        let mut b = briefing();
        b.request = json!({});
        b.add(
            &[],
            &json!({ "facts": [["endpoint", "pc-1"], ["endpoint_rule", "Mimikatz on pc-1 (10.0.0.1)"]] }),
        );
        assert_eq!(b.request["untrusted"][0]["value"], "Mimikatz on HOST_11 (HOST_1)");
    }

    #[test]
    fn captured_text_loses_addresses() {
        let hide = |t: &str| briefing().tokens.hide(t);
        assert_eq!(hide("ET MALWARE C2 (evil.com)"), "ET MALWARE C2 ([removed])");
        assert_eq!(hide("from 10.0.0.1:80, 10.9.9.9"), "from [removed], [removed]");
        assert_eq!(hide("from 10.0.0.1."), "from HOST_1.");
        assert_eq!(hide("ssh root@box; v1.2"), "ssh [removed]; v1.2");
        assert_eq!(hide("a\u{200b}b"), "ab");
    }
}
