//! Evaluates the rules and fills the outbox. All decisions are made here or in the SQL
//! functions of schema `alerting`; running two engines by accident sends nothing twice.

use crate::message::clean;
use crate::rules::{Channel, Role, Rule, Rules, Severity, BROKEN_RULE};
use crate::send::{Destinations, Outcome, Sender};
use crate::summary::{defang, Summaries};
use control_api::{describe, log, Res};
use serde_json::{json, Value};
use std::time::Duration;
use tokio_postgres::{Client, GenericClient, Transaction};
use uuid::Uuid;

/// A state such as "sensor silent" counts once per this time while it lasts.
const STATE_S: i64 = 300;
/// Per rule and evaluation. The rest follows in the next one.
const MAX_ROWS: i64 = 500;
/// At most this many alerts are listed in a digest.
const DIGEST_ROWS: usize = 50;

pub struct Engine {
    pub rules: Rules,
    pub sender: Sender,
    pub dashboard: Option<String>,
    pub summaries: Option<Summaries>,
}

/// One matching row, ready to be recorded.
struct Finding<'a> {
    rule_id: &'a str,
    rule: Option<&'a Rule>,
    severity: Severity,
    evidence: String,
    dedup: String,
    group: String,
    context: Value,
}

impl Engine {
    fn to(&self) -> &Destinations {
        self.sender.destinations()
    }

    /// Fails if a rule does not fit the database, before anything runs.
    pub async fn check(&self, client: &Client) -> Res<()> {
        for rule in &self.rules.rules {
            let checked = client.prepare(&query(rule)).await;
            checked.map_err(|e| format!("rule {}: {}", rule.id, describe(&e)))?;
        }
        client
            .prepare("SELECT FROM agent.v_flows, alerting.summaries")
            .await
            .map_err(|e| format!("db/summaries.sql has not been applied: {}", describe(&e)))?;
        let d = &self.rules.digest;
        client
            .query_one(
                "SELECT now() AT TIME ZONE $1, $2::text::time",
                &[&d.timezone, &d.at],
            )
            .await
            .map_err(|e| format!("digest: {}", describe(&e)))?;
        Ok(())
    }

    pub async fn evaluate(&self, client: &mut Client) -> Res<()> {
        for rule in &self.rules.rules {
            match self.evaluate_rule(rule, client).await {
                Ok(()) => {}
                Err(e) if client.is_closed() => return Err(e),
                Err(e) => self.report_broken(rule, &describe(&*e), client).await?,
            }
        }
        self.escalate(client).await?;
        for (severity, quiet) in &self.rules.dedup.auto_resolve_after_quiet {
            client
                .execute(
                    "UPDATE alerting.alerts SET status = 'resolved'
                     WHERE status <> 'resolved' AND severity = $1::text::alerting.severity
                       AND last_seen < now() - make_interval(secs => $2)",
                    &[&severity.name(), &quiet.as_secs_f64()],
                )
                .await?;
        }
        // Views show at most 7 days, so older evidence cannot come back.
        client
            .execute(
                "DELETE FROM alerting.seen_evidence WHERE seen_at < now() - interval '14 days'",
                &[],
            )
            .await?;
        self.digest(client).await
    }

    async fn evaluate_rule(&self, rule: &Rule, client: &mut Client) -> Res<()> {
        let rows = {
            // Conditions come from a file; whatever they say, they cannot write.
            let t = client.build_transaction().read_only(true).start().await?;
            t.query(&query(rule), &[&rule.id, &STATE_S, &MAX_ROWS]).await?
        };
        for row in rows {
            let (evidence, values, worse, data): (String, Vec<Option<String>>, bool, Value) =
                (row.get(0), row.get(1), row.get(2), row.get(3));
            let finding = self.finding(rule, evidence, values, worse, &data, client).await?;
            self.record(&finding, client).await?;
        }
        Ok(())
    }

    async fn finding<'a>(
        &self,
        rule: &'a Rule,
        evidence: String,
        values: Vec<Option<String>>,
        worse: bool,
        data: &Value,
        client: &Client,
    ) -> Res<Finding<'a>> {
        // People know sensors by name.
        let sensor = match data["sensor_id"].as_str().and_then(|id| id.parse::<Uuid>().ok()) {
            Some(id) => {
                client
                    .query_opt(
                        "SELECT name, sensor_group FROM agent.v_sensors WHERE sensor_id = $1",
                        &[&id],
                    )
                    .await?
            }
            None => None,
        };
        let sensor_name: Option<String> = sensor.as_ref().map(|r| r.get(0));
        let sensor_group = || sensor.as_ref().map(|r| r.get::<_, String>(1));
        let group: Option<String> = data["sensor_group"].as_str().map(Into::into);
        let group = group.or_else(sensor_group).unwrap_or_else(|| "default".into());

        let values: Vec<String> = values
            .into_iter()
            .map(|v| v.unwrap_or_else(|| "unknown".into()))
            .collect();
        let subject =
            rule.dedup_by
                .iter()
                .zip(&values)
                .map(|(column, value)| match (&**column, &sensor_name) {
                    ("sensor_id", Some(name)) => clean(name, 60),
                    _ => show(column, value),
                });
        let subject = subject.collect::<Vec<_>>().join(" -> ");
        let mut facts: Vec<[String; 2]> = Vec::new();
        facts.extend(sensor_name.map(|n| ["sensor".into(), clean(&n, 200)]));
        for (column, value) in data.as_object().into_iter().flatten() {
            let value = match value {
                Value::Null => continue,
                Value::String(s) => s.clone(),
                Value::Object(o) if o.is_empty() => continue,
                other => other.to_string(),
            };
            if column != "name" {
                facts.push([column.clone(), show(column, &value)]);
            }
        }
        facts.truncate(20);
        let mut context =
            json!({ "title": format!("{}: {subject}", rule.name), "check": rule.check, "facts": facts });
        // What a summary would be about.
        let address = |names: [&str; 2]| names.into_iter().find_map(|n| data[n].as_str());
        if let Some(host) = address(["src_ip", "host_ip"]) {
            context["hosts"] = json!([host, address(["dst_ip", "remote_ip"])]);
        }
        let dedup = format!("{}:{}", rule.id, values.join(":"));
        Ok(Finding {
            rule_id: &rule.id,
            rule: Some(rule),
            severity: match &rule.severity_override {
                Some(o) if worse => o.severity,
                _ => rule.severity,
            },
            evidence,
            dedup: if dedup.len() > 200 {
                format!(
                    "{}:{}",
                    rule.id,
                    fw_bundle::hex(&fw_bundle::sha256(dedup.as_bytes()))
                )
            } else {
                dedup
            },
            group: clean(&group, 64),
            context,
        })
    }

    /// A rule that stops working must not go unnoticed.
    async fn report_broken(&self, rule: &Rule, error: &str, client: &mut Client) -> Res<()> {
        log("error", "rule_failed", &format!("{}: {error}", rule.id));
        let tick: i64 = client
            .query_one(
                "SELECT floor(extract(epoch FROM now()) / $1::bigint)::bigint",
                &[&STATE_S],
            )
            .await?
            .get(0);
        let finding = Finding {
            rule_id: BROKEN_RULE,
            rule: None,
            severity: Severity::High,
            evidence: format!("{}@{tick}", rule.id),
            dedup: format!("{BROKEN_RULE}:{}", rule.id),
            group: "default".into(),
            context: json!({
                "title": format!("Alert rule {} cannot be evaluated", rule.id),
                "check": "Correct the rule or the data it reads. Until then it raises no alerts.",
                "facts": [["rule", rule.name], ["error", clean(error, 300)]],
            }),
        };
        self.record(&finding, client).await
    }

    /// Counts the evidence and queues messages if they are due, both or neither.
    async fn record(&self, f: &Finding<'_>, client: &mut Client) -> Res<()> {
        let t = client.transaction().await?;
        let again = self.rules.dedup.renotify_after[&f.severity].as_secs_f64();
        let row = t
            .query_one(
                "SELECT alert_id, notify, notify_seq
                 FROM alerting.raise_alert($1, $2, $3, $4, $5::text::alerting.severity, $6, make_interval(secs => $7))",
                &[&f.rule_id, &f.evidence, &f.dedup, &f.group, &f.severity.name(), &f.context, &again],
            )
            .await?;
        if row.get(1) {
            let alert = Alert::load(&t, row.get(0)).await?;
            let phase = "initial";
            let summary = alert.summary();
            for (role, channel) in self.rules.messages(f.rule, alert.severity, self.to()) {
                self.enqueue(&t, &alert, phase, role, channel, &summary).await?;
            }
            if !alert.context["hosts"].is_null() {
                self.hold(&t, alert.id, alert.seq).await?;
            }
            log(
                "info",
                "alert",
                &format!("{} {}", alert.severity.name(), alert.title()),
            );
        }
        Ok(t.commit().await?)
    }

    async fn escalate(&self, client: &mut Client) -> Res<()> {
        for e in &self.rules.escalation {
            let t = client.transaction().await?;
            let waiting = t
                .query(
                    "SELECT alert_id FROM alerting.alerts a
                     WHERE status = 'open' AND severity = $1::text::alerting.severity
                       AND last_notified_at < now() - make_interval(secs => $2)
                       AND NOT EXISTS (SELECT FROM alerting.outbox o
                                       WHERE o.alert_id = a.alert_id AND o.phase = 'escalation' AND o.role = $3
                                         AND (o.payload->>'seq')::integer = a.notify_seq)
                     ORDER BY first_seen LIMIT $4",
                    &[&e.severity.name(), &e.unacknowledged_for.as_secs_f64(), &e.to.name(), &MAX_ROWS],
                )
                .await?;
            for row in waiting {
                let alert = Alert::load(&t, row.get(0)).await?;
                let summary = format!(
                    "Nobody has acknowledged this alert for {} minutes. {}",
                    e.unacknowledged_for.as_secs() / 60,
                    alert.summary()
                );
                let mut channels: Vec<Channel> = Vec::new();
                for wanted in &e.via {
                    let usable = self.rules.usable(e.to, *wanted, self.to());
                    channels.extend(usable.filter(|c| !channels.contains(c)));
                }
                for channel in channels {
                    self.enqueue(&t, &alert, "escalation", e.to, channel, &summary)
                        .await?;
                }
                log("info", "escalated", &alert.title());
            }
            t.commit().await?;
        }
        Ok(())
    }

    async fn enqueue(
        &self,
        t: &Transaction<'_>,
        alert: &Alert,
        phase: &str,
        role: Role,
        channel: Channel,
        summary: &str,
    ) -> Res<()> {
        let link = self
            .dashboard
            .as_ref()
            .map(|d| format!("{d}/alerts/{}", alert.id));
        let mut payload = payload(phase, alert.seq, &alert.created_at, &alert.title(), summary);
        payload["alert"] = alert.data.clone();
        payload["facts"] = alert.context["facts"].clone();
        payload["content"]["suggested_checks"] = json!([alert.context["check"]]);
        if let Some(link) = link {
            payload["links"]["dashboard"] = link.into();
        }
        self.queue(t, Some(alert.id), alert.severity, role, channel, payload)
            .await
    }

    pub async fn queue(
        &self,
        t: &Transaction<'_>,
        alert: Option<Uuid>,
        severity: Severity,
        role: Role,
        channel: Channel,
        mut payload: Value,
    ) -> Res<()> {
        let target = self.rules.target(role, channel).ok_or("no target")?;
        payload["route"] = json!({ "role": role.name(), "channel": channel.name(), "target_ref": target });
        let seq = i32::try_from(payload["seq"].as_i64().unwrap_or_default())?;
        let phase = payload["phase"].as_str().unwrap_or_default().to_owned();
        // The digest is one message a day and must not be held back.
        let limit = if alert.is_none() {
            i32::MAX
        } else {
            self.rules.hourly_limit(severity)
        };
        let state: String = t
            .query_one(
                "SELECT alerting.enqueue($1, $2, $3, $4::text::alerting.severity, $5, $6, $7, $8, $9)::text",
                &[
                    &alert,
                    &seq,
                    &phase,
                    &severity.name(),
                    &role.name(),
                    &channel.name(),
                    &target,
                    &payload,
                    &limit,
                ],
            )
            .await?
            .get(0);
        if state == "suppressed" {
            log(
                "warn",
                "message_held_back",
                &format!("over the hourly limit for {} on {}", role.name(), channel.name()),
            );
        }
        Ok(())
    }

    async fn digest(&self, client: &mut Client) -> Res<()> {
        let d = &self.rules.digest;
        for role in Role::ALL {
            let t = client.transaction().await?;
            let due = t
                .query_opt(
                    "SELECT day, COALESCE((SELECT max(created_at) FROM alerting.outbox
                                           WHERE phase = 'digest' AND role = $3), now() - interval '1 day')::text,
                            to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')
                     FROM (SELECT to_char(now() AT TIME ZONE $1, 'YYYYMMDD')::integer AS day) x
                     WHERE (now() AT TIME ZONE $1)::time >= $2::text::time
                       AND NOT EXISTS (SELECT FROM alerting.outbox WHERE phase = 'digest' AND role = $3
                                                                     AND (payload->>'seq')::integer = day)",
                    &[&d.timezone, &d.at, &role.name()],
                )
                .await?;
            let Some(due) = due else { continue };
            let (day, since, now): (i32, String, String) = (due.get(0), due.get(1), due.get(2));
            let alerts = t
                .query(
                    "SELECT severity::text, context->>'title', occurrences, status, acknowledged_by
                     FROM alerting.alerts a WHERE last_seen > $1::text::timestamptz
                     ORDER BY a.severity DESC, last_seen DESC",
                    &[&since],
                )
                .await?;
            let held_back: i64 = t
                .query_one(
                    "SELECT count(*) FROM alerting.outbox
                     WHERE status = 'suppressed' AND role = $1 AND created_at > $2::text::timestamptz",
                    &[&role.name(), &since],
                )
                .await?
                .get(0);
            let line = |r: &tokio_postgres::Row| {
                let by: Option<String> = r.get(4);
                let state = by.map_or_else(
                    || r.get(3),
                    |by| format!("{}, taken by {}", r.get::<_, String>(3), clean(&by, 60)),
                );
                let (severity, title, n): (String, String, i64) = (r.get(0), r.get(1), r.get(2));
                json!([
                    severity.to_uppercase(),
                    clean(&format!("{title} ({n} time(s), {state})"), 400)
                ])
            };
            let facts: Vec<Value> = alerts.iter().take(DIGEST_ROWS).map(line).collect();
            let headline = if alerts.is_empty() {
                "Daily digest: nothing to report".into()
            } else {
                format!("Daily digest: {} alert(s)", alerts.len())
            };
            let mut summary = format!("All alerts since {}.", since.get(..16).unwrap_or(&since));
            if alerts.len() > facts.len() {
                summary += &format!(" The {} most severe are listed.", facts.len());
            }
            if held_back > 0 {
                summary += &format!(" {held_back} message(s) to you were held back by the hourly limit.");
            }
            let (asked, unusable): (i64, i64) = {
                let r = t
                    .query_one(
                        "SELECT count(*), count(*) FILTER (WHERE status IN ('rejected', 'failed')) FROM alerting.summaries
                         WHERE requested_at > $1::text::timestamptz",
                        &[&since],
                    )
                    .await?;
                (r.get(0), r.get(1))
            };
            if unusable > 0 {
                summary += &format!(" {unusable} of {asked} AI summaries could not be used.");
            }
            let mut payload = payload("digest", day, &now, &headline, &summary);
            payload["facts"] = facts.into();
            payload["content"]["suggested_checks"] =
                json!(["Acknowledge or follow up the alerts that are still open."]);
            if let Some(channel) = self.rules.usable(role, d.via[&role], self.to()) {
                self.queue(&t, None, Severity::Low, role, channel, payload)
                    .await?;
            }
            t.commit().await?;
        }
        Ok(())
    }

    /// Sends what is due. Returns whether there was anything.
    pub async fn deliver(&self, client: &mut Client) -> Res<bool> {
        // Claimed for the last time by a sender that then died.
        let lost = client
            .query(
                "UPDATE alerting.outbox SET status = 'failed', last_error = 'the sender stopped during the last attempt'
                 WHERE status = 'sending' AND attempts >= 8 AND next_attempt_at <= now() RETURNING outbox_id",
                &[],
            )
            .await?;
        for row in &lost {
            self.fall_back(client, row.get(0)).await?;
        }
        let claimed = client
            .query(
                "SELECT outbox_id, channel, target_ref, payload, attempts FROM alerting.claim_outbox(10)",
                &[],
            )
            .await?;
        let any = !claimed.is_empty();
        let sends = claimed.iter().map(|row| async move {
            let channel = Channel::ALL
                .into_iter()
                .find(|c| c.name() == row.get::<_, &str>(1));
            let outcome = match channel {
                Some(c) => self.sender.send(c, row.get(2), &row.get(3)).await,
                None => Outcome::Never("unknown channel".into()),
            };
            (row, outcome)
        });
        for (row, outcome) in join_all(sends).await {
            self.settle(client, row, outcome).await?;
        }
        Ok(any)
    }

    async fn settle(&self, client: &mut Client, row: &tokio_postgres::Row, outcome: Outcome) -> Res<()> {
        let (id, target, attempts): (i64, &str, i16) = (row.get(0), row.get(2), row.get(4));
        let (why, wait) = match outcome {
            Outcome::Sent(reference) => {
                client
                    .execute(
                        "UPDATE alerting.outbox SET status = 'sent', sent_at = now(), provider_message_id = $2, last_error = NULL
                         WHERE outbox_id = $1",
                        &[&id, &reference],
                    )
                    .await?;
                log("info", "message_sent", &format!("{id} to {target}"));
                return Ok(());
            }
            Outcome::Later(why, asked) if attempts < self.rules.delivery.max_attempts => {
                let wait = self.rules.delivery.backoff.after(attempts);
                (
                    why,
                    Some(wait.max(asked.unwrap_or_default()).min(Duration::from_secs(3600))),
                )
            }
            Outcome::Later(why, _) | Outcome::Never(why) => (why, None),
        };
        log(
            "warn",
            "message_not_sent",
            &format!("{id} to {target}, attempt {attempts}: {why}"),
        );
        // Random extra time keeps many messages from returning at once.
        client
            .execute(
                "UPDATE alerting.outbox SET last_error = $2,
                   status = (CASE WHEN $3::float8 IS NULL THEN 'failed' ELSE 'pending' END)::alerting.outbox_status,
                   next_attempt_at = now() + make_interval(secs => COALESCE($3::float8, 0) * (1 + random() * 0.2))
                 WHERE outbox_id = $1",
                &[&id, &why, &wait.map(|w| w.as_secs_f64())],
            )
            .await?;
        if wait.is_none() {
            self.fall_back(client, id).await?;
        }
        Ok(())
    }

    /// Queues a failed message for the role's next channel that has not had it yet.
    async fn fall_back(&self, client: &mut Client, id: i64) -> Res<()> {
        let t = client.transaction().await?;
        let row = t
            .query_one(
                "SELECT o.alert_id, o.severity::text, o.role, o.payload,
                        ARRAY(SELECT x.channel FROM alerting.outbox x
                              WHERE x.alert_id IS NOT DISTINCT FROM o.alert_id AND x.phase = o.phase AND x.role = o.role
                                AND x.payload->'seq' = o.payload->'seq')
                 FROM alerting.outbox o WHERE outbox_id = $1",
                &[&id],
            )
            .await?;
        let (role, tried): (Role, Vec<String>) = (Role::parse(row.get(2))?, row.get(4));
        let next = Channel::ALL.into_iter().find(|c| {
            let target = self.rules.target(role, *c);
            !tried.iter().any(|t| t == c.name()) && target.is_some_and(|t| self.to().has(*c, t))
        });
        match next {
            Some(channel) => {
                self.queue(
                    &t,
                    row.get(0),
                    Severity::parse(row.get(1))?,
                    role,
                    channel,
                    row.get(3),
                )
                .await?;
                log(
                    "warn",
                    "message_rerouted",
                    &format!("{id} to {} by {}", role.name(), channel.name()),
                );
            }
            None => log(
                "error",
                "message_lost",
                &format!("{id}: no channel of {} works", role.name()),
            ),
        }
        Ok(t.commit().await?)
    }
}

/// Runs futures at the same time on this task.
pub async fn join_all<F: std::future::Future>(futures: impl Iterator<Item = F>) -> Vec<F::Output> {
    let mut running: Vec<_> = futures.map(|f| (Box::pin(f), None)).collect();
    std::future::poll_fn(|cx| {
        let mut waiting = false;
        for (future, result) in &mut running {
            if result.is_none() {
                match future.as_mut().poll(cx) {
                    std::task::Poll::Ready(r) => *result = Some(r),
                    std::task::Poll::Pending => waiting = true,
                }
            }
        }
        if waiting {
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(())
        }
    })
    .await;
    running.into_iter().filter_map(|(_, r)| r).collect()
}

/// An alert as stored.
struct Alert {
    id: Uuid,
    severity: Severity,
    seq: i32,
    context: Value,
    created_at: String,
    /// As in the payload.
    data: Value,
}

impl Alert {
    async fn load(client: &impl GenericClient, id: Uuid) -> Res<Self> {
        let time =
            |column: &str| format!("to_char({column} AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')");
        let row = client
            .query_one(
                &format!(
                    "SELECT severity::text, notify_seq, context, {}, jsonb_build_object(
                       'alert_id', alert_id, 'rule_id', rule_id, 'severity', severity, 'dedup_key', dedup_key,
                       'first_seen', {}, 'last_seen', {}, 'occurrences', occurrences, 'sensor_group', sensor_group)
                     FROM alerting.alerts WHERE alert_id = $1",
                    time("now()"),
                    time("first_seen"),
                    time("last_seen")
                ),
                &[&id],
            )
            .await?;
        Ok(Self {
            id,
            severity: Severity::parse(row.get(0))?,
            seq: row.get(1),
            context: row.get(2),
            created_at: row.get(3),
            data: row.get(4),
        })
    }

    fn title(&self) -> String {
        clean(self.context["title"].as_str().unwrap_or_default(), 200)
    }

    fn summary(&self) -> String {
        let text = |name: &str| self.data[name].as_str().unwrap_or_default().to_owned();
        let n = &self.data["occurrences"];
        let (first, last) = (text("first_seen"), text("last_seen"));
        if first == last {
            format!("Rule {} matched at {first}.", text("rule_id"))
        } else {
            format!(
                "Rule {} matched {n} time(s) between {first} and {last}.",
                text("rule_id")
            )
        }
    }
}

fn payload(phase: &str, seq: i32, now: &str, headline: &str, summary: &str) -> Value {
    json!({
        "schema_version": 1, "phase": phase, "seq": seq, "created_at": now, "alert": null,
        "content": {
            "source": "template", "model": null, "headline": headline, "summary": summary,
            "correlations": [], "suggested_checks": [], "unknowns": [], "injection_suspected": false
        },
        "facts": [], "evidence": [], "links": {}
    })
}

/// A message to try out a destination.
pub fn test_payload() -> Value {
    let mut p = payload(
        "initial",
        0,
        "",
        "Test message",
        "NGFW alerts can reach you here. There is nothing to do.",
    );
    let nanos = std::time::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_nanos());
    p["idempotency_key"] = fw_bundle::hex(&fw_bundle::sha256(&nanos.to_be_bytes())).into();
    p
}

/// A captured value for display. Names from traffic must not become links.
fn show(column: &str, value: &str) -> String {
    if column == "sni" {
        defang(value)
    } else {
        clean(value, 200)
    }
}

/// Finds rows that match a rule and were not counted yet. Parameters: rule ID, length of a
/// state's time slot, row limit. The names were checked in rules.rs.
fn query(rule: &Rule) -> String {
    let columns: Vec<_> = rule
        .dedup_by
        .iter()
        .map(|c| format!("NULLIF(format('%s', v.{c}), '')"))
        .collect();
    let key = format!("concat_ws(':', {})", columns.join(", "));
    let evidence = match &rule.evidence {
        // PostgreSQL insists that every parameter appears, so $2 adds an empty string.
        Some(column) => format!("v.{column}::text || left($2::bigint::text, 0)"),
        None => format!("{key} || '@' || floor(extract(epoch FROM now()) / $2::bigint)::bigint"),
    };
    let worse = rule.severity_override.as_ref().map_or("false", |o| &o.when);
    format!(
        "SELECT * FROM (
           SELECT {evidence} AS evidence_key, ARRAY[{}], COALESCE(({worse}), false), to_jsonb(v)
           FROM {} v WHERE ({})) found
         WHERE NOT EXISTS (SELECT FROM alerting.seen_evidence s WHERE s.rule_id = $1 AND s.evidence_id = evidence_key)
         LIMIT $3",
        columns.join(", "),
        rule.source,
        rule.when
    )
}
