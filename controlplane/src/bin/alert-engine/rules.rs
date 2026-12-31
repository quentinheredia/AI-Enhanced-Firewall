//! agent/rules.yaml: what raises an alert, how severe it is and who hears of it.

use crate::send::Destinations;
use control_api::Res;
use serde::{Deserialize, Deserializer};
use std::collections::{HashMap, HashSet};
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub const ALL: [Self; 4] = [Self::Low, Self::Medium, Self::High, Self::Critical];

    pub fn name(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
    pub fn parse(name: &str) -> Res<Self> {
        let found = Self::ALL.into_iter().find(|s| s.name() == name);
        found.ok_or_else(|| format!("unknown severity {name:?}").into())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    SecurityEngineer,
    TeamLead,
}

impl Role {
    pub const ALL: [Self; 2] = [Self::SecurityEngineer, Self::TeamLead];

    pub fn name(self) -> &'static str {
        match self {
            Self::SecurityEngineer => "security_engineer",
            Self::TeamLead => "team_lead",
        }
    }
    pub fn parse(name: &str) -> Res<Self> {
        let found = Self::ALL.into_iter().find(|r| r.name() == name);
        found.ok_or_else(|| format!("unknown role {name:?}").into())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Channel {
    Slack,
    Teams,
    Email,
}

impl Channel {
    /// Also the order in which they replace each other.
    pub const ALL: [Self; 3] = [Self::Slack, Self::Teams, Self::Email];

    pub fn name(self) -> &'static str {
        match self {
            Self::Slack => "slack",
            Self::Teams => "teams",
            Self::Email => "email",
        }
    }
}

/// Where a route leads: to a channel now, or only into the daily digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Via {
    Slack,
    Teams,
    Email,
    Digest,
}

impl Via {
    fn channel(self) -> Option<Channel> {
        match self {
            Self::Slack => Some(Channel::Slack),
            Self::Teams => Some(Channel::Teams),
            Self::Email => Some(Channel::Email),
            Self::Digest => None,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub name: String,
    pub source: String,
    pub evidence: Option<String>,
    pub when: String,
    pub severity: Severity,
    pub severity_override: Option<Override>,
    pub dedup_by: Vec<String>,
    pub check: String,
    pub roles: Option<Vec<Role>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Override {
    pub when: String,
    pub severity: Severity,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Escalation {
    pub severity: Severity,
    #[serde(deserialize_with = "duration")]
    pub unacknowledged_for: Duration,
    pub to: Role,
    pub via: Vec<Channel>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dedup {
    #[serde(deserialize_with = "durations")]
    pub renotify_after: HashMap<Severity, Duration>,
    #[serde(deserialize_with = "durations")]
    pub auto_resolve_after_quiet: HashMap<Severity, Duration>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimits {
    critical: i32,
    other: i32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Digest {
    pub at: String,
    pub timezone: String,
    pub via: HashMap<Role, Channel>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Delivery {
    pub max_attempts: i16,
    pub backoff: Backoff,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Backoff {
    #[serde(deserialize_with = "duration")]
    initial: Duration,
    factor: u32,
    #[serde(deserialize_with = "duration")]
    max: Duration,
}

impl Backoff {
    /// The pause after attempt number `attempt`, which counts from 1.
    pub fn after(&self, attempt: i16) -> Duration {
        let factor = self
            .factor
            .saturating_pow((attempt.max(1) - 1).unsigned_abs().into());
        self.initial.saturating_mul(factor).min(self.max)
    }
}

type Routes = HashMap<Severity, HashMap<Role, Vec<Via>>>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rules {
    version: u32,
    #[serde(deserialize_with = "duration")]
    pub evaluation_interval: Duration,
    pub rules: Vec<Rule>,
    routing: Routes,
    role_overrides: HashMap<Role, HashMap<Severity, Vec<Via>>>,
    targets: HashMap<Role, HashMap<Channel, String>>,
    pub escalation: Vec<Escalation>,
    pub dedup: Dedup,
    rate_limits: RateLimits,
    pub digest: Digest,
    pub delivery: Delivery,
    #[serde(default)]
    pub summaries: SummaryRules,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SummaryRules {
    #[serde(deserialize_with = "duration")]
    pub hold: Duration,
    pub daily_limit: i64,
}

impl Default for SummaryRules {
    fn default() -> Self {
        Self {
            hold: Duration::from_secs(30),
            daily_limit: 400,
        }
    }
}

impl Rules {
    pub fn parse(text: &str) -> Res<Self> {
        let rules: Self = serde_yaml_ng::from_str(text)?;
        rules.check()?;
        Ok(rules)
    }

    fn check(&self) -> Res<()> {
        if self.version != 1 {
            return Err("version must be 1".into());
        }
        if self.evaluation_interval < Duration::from_secs(1) {
            return Err("evaluation_interval must be at least 1s".into());
        }
        if !(1..=8).contains(&self.delivery.max_attempts) {
            return Err("max_attempts must be between 1 and 8".into());
        }
        if self.rate_limits.critical < 1 || self.rate_limits.other < 1 {
            return Err("rate limits must be at least 1".into());
        }
        if !(5..=120).contains(&self.summaries.hold.as_secs()) || self.summaries.daily_limit < 0 {
            return Err("summaries: hold must be between 5s and 2m, and daily_limit not negative".into());
        }
        let mut ids = HashSet::new();
        for r in &self.rules {
            let fail = |why: &str| Err(format!("rule {}: {why}", r.id).into());
            let (letters, digits) = r.id.split_once('-').unwrap_or_default();
            if !(2..=4).contains(&letters.len())
                || !letters.bytes().all(|b| b.is_ascii_uppercase())
                || digits.len() != 3
                || !digits.bytes().all(|b| b.is_ascii_digit())
            {
                return fail("the ID must look like SYS-001");
            }
            if r.id == BROKEN_RULE || !ids.insert(&r.id) {
                return fail("the ID is already taken");
            }
            if !r.source.strip_prefix("agent.").is_some_and(is_name) {
                return fail("source must be a view in schema agent");
            }
            if r.dedup_by.is_empty() || !r.dedup_by.iter().chain(&r.evidence).all(|c| is_name(c)) {
                return fail("dedup_by and evidence must be column names");
            }
        }
        for severity in Severity::ALL {
            for map in [&self.dedup.renotify_after, &self.dedup.auto_resolve_after_quiet] {
                if !map.contains_key(&severity) {
                    return Err(format!("dedup: no time for {}", severity.name()).into());
                }
            }
        }
        for role in Role::ALL {
            if !self.digest.via.contains_key(&role) {
                return Err(format!("digest: no channel for {}", role.name()).into());
            }
        }
        // Every rule must reach somebody at every severity it can have.
        for r in &self.rules {
            for severity in Severity::ALL.into_iter().filter(|s| *s >= r.severity) {
                if self.routes(r.roles.as_deref(), severity).is_empty() {
                    return Err(format!("rule {}: {} leads to nobody", r.id, severity.name()).into());
                }
            }
        }
        Ok(())
    }

    /// Who hears of an alert, and how.
    fn routes(&self, roles: Option<&[Role]>, severity: Severity) -> Vec<(Role, Via)> {
        let normal = self.routing.get(&severity);
        let listed = |role: Role| normal.and_then(|r| r.get(&role));
        let vias = |role: Role| match roles {
            None => listed(role),
            Some(named) if named.contains(&role) => {
                let special = self.role_overrides.get(&role).and_then(|o| o.get(&severity));
                special.or_else(|| listed(role))
            }
            Some(_) => None,
        };
        let pairs = |role| vias(role).into_iter().flatten().map(move |v| (role, *v));
        Role::ALL.into_iter().flat_map(pairs).collect()
    }

    /// The messages to send now. Channels that are not configured are replaced.
    pub fn messages(
        &self,
        rule: Option<&Rule>,
        severity: Severity,
        to: &Destinations,
    ) -> Vec<(Role, Channel)> {
        let mut out = Vec::new();
        for (role, via) in self.routes(rule.and_then(|r| r.roles.as_deref()), severity) {
            let channel = via.channel().and_then(|c| self.usable(role, c, to));
            out.extend(channel.map(|c| (role, c)).filter(|m| !out.contains(m)));
        }
        out
    }

    /// `wanted` if it is configured for this role, or else the first one that is.
    pub fn usable(&self, role: Role, wanted: Channel, to: &Destinations) -> Option<Channel> {
        let mut choice = std::iter::once(wanted).chain(Channel::ALL);
        choice.find(|c| self.target(role, *c).is_some_and(|t| to.has(*c, t)))
    }

    pub fn target(&self, role: Role, channel: Channel) -> Option<&str> {
        Some(self.targets.get(&role)?.get(&channel)?)
    }

    pub fn hourly_limit(&self, severity: Severity) -> i32 {
        match severity {
            Severity::Critical => self.rate_limits.critical,
            _ => self.rate_limits.other,
        }
    }
}

/// Raised by the engine itself when a rule cannot be evaluated.
pub const BROKEN_RULE: &str = "SYS-000";

fn is_name(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn seconds(text: &str) -> Option<Duration> {
    let (number, unit) = text.split_at_checked(text.len().checked_sub(1)?)?;
    let unit = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return None,
    };
    Some(Duration::from_secs(
        number.parse::<u64>().ok()?.checked_mul(unit)?,
    ))
}

fn duration<'de, D: Deserializer<'de>>(d: D) -> Result<Duration, D::Error> {
    let text = String::deserialize(d)?;
    seconds(&text).ok_or_else(|| serde::de::Error::custom(format!("{text:?} is not a time such as 15m")))
}

fn durations<'de, D: Deserializer<'de>>(d: D) -> Result<HashMap<Severity, Duration>, D::Error> {
    #[derive(Deserialize)]
    struct Wrapped(#[serde(deserialize_with = "duration")] Duration);
    let map = HashMap::<Severity, Wrapped>::deserialize(d)?;
    Ok(map.into_iter().map(|(k, v)| (k, v.0)).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = include_str!("../../../../agent/rules.yaml");

    #[test]
    fn the_file_in_the_repository_is_valid() {
        let rules = Rules::parse(FILE).unwrap();
        assert_eq!(rules.rules.len(), 11);
        let waits: Vec<u64> = (1..=8)
            .map(|n| rules.delivery.backoff.after(n).as_secs())
            .collect();
        assert_eq!(waits, [5, 15, 45, 135, 405, 900, 900, 900]);
    }

    #[test]
    fn mistakes_are_found() {
        for (from, to, error) in [
            ("source: agent.v_events", "source: ngfw.acls", "schema agent"),
            (
                "source: agent.v_events",
                "source: agent.v_events, ngfw.acls",
                "schema agent",
            ),
            ("id: SYS-002", "id: SYS-001", "taken"),
            ("id: SYS-002", "id: SYS-000", "taken"),
            (
                "severity: medium\n    dedup_by",
                "severity: middling\n    dedup_by",
                "middling",
            ),
            ("high: 4h", "high: 4 hours", "not a time"),
            ("check: Assign", "chek: Assign", "chek"),
            ("hold: 30s", "hold: 1s", "between"),
            (
                "  high:     { security_engineer: [slack] }\n",
                "",
                "leads to nobody",
            ),
        ] {
            assert!(FILE.contains(from), "{from}");
            let e = Rules::parse(&FILE.replacen(from, to, 1))
                .err()
                .expect(to)
                .to_string();
            assert!(e.contains(error), "{to}: {e}");
        }
    }

    #[test]
    fn missing_channels_are_replaced() {
        let rules = Rules::parse(FILE).unwrap();
        let only_mail = Destinations::parse(
            "smtp: { host: m, port: 465, tls: implicit, from: a@b.c }\ntargets: { soc-oncall-mail: x@b.c, sec-lead-mail: y@b.c }",
        )
        .unwrap();
        let (engineer, lead) = (
            (Role::SecurityEngineer, Channel::Email),
            (Role::TeamLead, Channel::Email),
        );
        assert_eq!(
            rules.messages(None, Severity::Critical, &only_mail),
            [engineer, lead]
        );
        assert_eq!(rules.messages(None, Severity::High, &only_mail), [engineer]);
        assert!(rules.messages(None, Severity::Low, &only_mail).is_empty());
        let model_rule = rules.rules.iter().find(|r| r.id == "MOD-001");
        assert_eq!(rules.messages(model_rule, Severity::High, &only_mail), [lead]);
    }
}
