//! Turns a payload (agent/notification.schema.json) into what each channel expects.
//!
//! Some values come from network traffic, so an attacker can choose them. They are cleaned
//! when the payload is made, and escaped here so that they cannot become links or mentions.

use serde_json::{json, Value};

/// Removes control, zero-width and text-direction characters, and limits the length.
pub fn clean(text: &str, max: usize) -> String {
    let hidden = |c: char| {
        c.is_control()
            || matches!(c, '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}')
    };
    let spaced = text.replace(['\n', '\t'], " ");
    let mut visible = spaced.chars().filter(|c| !hidden(*c));
    let mut out: String = visible.by_ref().take(max).collect();
    if visible.next().is_some() {
        out.pop();
        out.push('…');
    }
    out
}

/// The parts that all channels show.
struct Parts<'a> {
    severity: String,
    headline: &'a str,
    summary: &'a str,
    facts: Vec<(&'a str, &'a str)>,
    /// What an AI-written text adds: a caution, relations between flows, and what is unknown.
    notes: Vec<String>,
    checks: String,
    link: Option<&'a str>,
    footer: String,
}

fn parts(p: &Value) -> Parts<'_> {
    let text = |v: &'_ Value| -> String { v.as_str().unwrap_or_default().to_owned() };
    let key = p["idempotency_key"].as_str().unwrap_or_default();
    let footer = if p["alert"].is_null() {
        format!("message {}", key.get(..8).unwrap_or_default())
    } else {
        let a = &p["alert"];
        format!(
            "{} | alert {} | seen {} time(s) | message {}",
            text(&a["rule_id"]),
            a["alert_id"]
                .as_str()
                .and_then(|i| i.get(..8))
                .unwrap_or_default(),
            a["occurrences"],
            key.get(..8).unwrap_or_default()
        )
    };
    let ai = p["content"]["source"] == "llm";
    let footer = footer
        + if ai {
            " | text written by AI, facts by rules"
        } else {
            ""
        };
    let facts = p["facts"].as_array().into_iter().flatten();
    Parts {
        severity: p["alert"]["severity"].as_str().unwrap_or_default().to_uppercase(),
        headline: p["content"]["headline"].as_str().unwrap_or_default(),
        summary: p["content"]["summary"].as_str().unwrap_or_default(),
        facts: facts
            .filter_map(|f| Some((f[0].as_str()?, f[1].as_str()?)))
            .collect(),
        notes: notes(p),
        checks: match &strings(&p["content"]["suggested_checks"])[..] {
            [] => String::new(),
            [one] => format!("Check first: {one}"),
            several => format!("Check first:\n{}", numbered(several)),
        },
        link: p["links"]["dashboard"].as_str(),
        footer,
    }
}

fn strings(list: &Value) -> Vec<&str> {
    let items = list.as_array().into_iter().flatten();
    items.filter_map(Value::as_str).collect()
}

fn numbered(items: &[&str]) -> String {
    let lines: Vec<_> = (1..).zip(items).map(|(n, item)| format!("{n}. {item}")).collect();
    lines.join("\n")
}

fn notes(p: &Value) -> Vec<String> {
    let content = &p["content"];
    let mut notes = Vec::new();
    if content["injection_suspected"] == true {
        notes.push(
            "Caution: a captured value looks like an attempt to influence this text. Rely on the facts."
                .into(),
        );
    }
    let list = |v: &'_ Value| v.as_array().cloned().unwrap_or_default();
    let text = |v: &Value| v.as_str().unwrap_or_default().to_owned();
    let related: Vec<_> = (list(&content["correlations"]).iter())
        .map(|c| {
            let flows = strings(&c["flow_refs"]).join(", ");
            format!(
                "{} ({flows}; confidence: {})",
                text(&c["statement"]),
                text(&c["confidence"])
            )
        })
        .collect();
    if !related.is_empty() {
        notes.push(format!("Related: {}", related.join("\n")));
    }
    let flows: Vec<_> = (list(&p["evidence"]).iter())
        .map(|e| {
            let verdict = e["tier1_verdict"].as_str().unwrap_or("no verdict");
            let name = e["domain_defanged"].as_str().map(|d| format!(" ({d})"));
            format!(
                "{}: {} -> {}{} {}, Tier 1: {verdict}, DPI: {}, {}",
                text(&e["flow_ref"]),
                text(&e["src"]),
                text(&e["dst"]),
                name.unwrap_or_default(),
                text(&e["protocol"]),
                text(&e["dpi_status"]),
                text(&e["enforced"])
            )
        })
        .collect();
    if !flows.is_empty() {
        notes.push(flows.join("\n"));
    }
    let unknown = strings(&content["unknowns"]);
    if !unknown.is_empty() {
        notes.push(format!("Not known: {}", unknown.join("\n")));
    }
    notes
}

impl Parts<'_> {
    fn title(&self) -> String {
        if self.severity.is_empty() {
            self.headline.to_owned()
        } else {
            format!("[{}] {}", self.severity, self.headline)
        }
    }
    fn facts(&self) -> String {
        self.facts
            .iter()
            .map(|(k, v)| format!("{k}: {v}"))
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// Like [`clean`], but keeps line breaks.
fn cut(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    text.chars().take(max - 1).chain(['…']).collect()
}

pub fn slack(channel: &str, payload: &Value) -> Value {
    let p = parts(payload);
    let plain = |text: String| json!({ "type": "plain_text", "text": text, "emoji": false });
    let section = |text: &str| json!({ "type": "section", "text": plain(cut(text, 3000)) });
    let mut blocks = vec![
        json!({ "type": "header", "text": plain(cut(&p.title(), 150)) }),
        section(p.summary),
    ];
    blocks.extend(p.notes.iter().map(|n| section(n)));
    if !p.facts.is_empty() {
        blocks.push(section(&p.facts()));
    }
    if !p.checks.is_empty() {
        blocks.push(section(&p.checks));
    }
    if let Some(link) = p.link {
        blocks.push(json!({ "type": "actions", "elements": [
            { "type": "button", "text": plain("Open alert".into()), "url": link }
        ] }));
    }
    blocks.push(json!({ "type": "context", "elements": [plain(p.footer.clone())] }));
    // `text` is what notifications show. Unlike the blocks, it is parsed for mentions.
    let text = p
        .title()
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    json!({
        "channel": channel,
        "text": text,
        "mrkdwn": false,
        "unfurl_links": false,
        "unfurl_media": false,
        "metadata": { "event_type": "ngfw_alert", "event_payload": { "idempotency_key": payload["idempotency_key"] } },
        "blocks": blocks
    })
}

pub fn teams(payload: &Value) -> Value {
    let p = parts(payload);
    // Text blocks render a subset of Markdown.
    let escape = |text: &str| {
        let mut out = String::with_capacity(text.len());
        for c in text.chars() {
            if "\\[]()*_`#<>".contains(c) {
                out.push('\\');
            }
            out.push(c);
        }
        out
    };
    let color = if matches!(&*p.severity, "CRITICAL" | "HIGH") {
        "Attention"
    } else {
        "Default"
    };
    let mut body = vec![
        json!({ "type": "TextBlock", "size": "Large", "weight": "Bolder", "color": color, "wrap": true, "text": escape(&p.title()) }),
        json!({ "type": "TextBlock", "wrap": true, "text": escape(p.summary) }),
    ];
    // Only an empty line starts a new line here.
    let paragraph =
        |text: &str| json!({ "type": "TextBlock", "wrap": true, "text": escape(text).replace('\n', "\n\n") });
    body.extend(p.notes.iter().map(|n| paragraph(n)));
    if !p.facts.is_empty() {
        let facts = p
            .facts
            .iter()
            .map(|(k, v)| json!({ "title": escape(k), "value": escape(v) }));
        body.push(json!({ "type": "FactSet", "facts": facts.collect::<Vec<_>>() }));
    }
    if !p.checks.is_empty() {
        body.push(paragraph(&p.checks));
    }
    body.push(json!({ "type": "TextBlock", "isSubtle": true, "size": "Small", "wrap": true, "text": escape(&p.footer) }));
    let actions: Vec<_> = p
        .link
        .iter()
        .map(|l| json!({ "type": "Action.OpenUrl", "title": "Open alert", "url": l }))
        .collect();
    json!({
        "type": "message",
        "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "content": {
                "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                "type": "AdaptiveCard",
                "version": "1.4",
                "body": body,
                "actions": actions
            }
        }]
    })
}

/// Subject and body. Plain text only, so there is nothing to escape.
pub fn email(payload: &Value) -> (String, String) {
    let p = parts(payload);
    let mut sections = vec![p.summary.to_owned()];
    sections.extend(p.notes.iter().cloned());
    sections.extend([p.facts(), p.checks.clone()]);
    sections.extend(p.link.map(Into::into));
    sections.push(format!("-- \n{}", p.footer));
    sections.retain(|s| !s.is_empty());
    (clean(&p.title(), 250), sections.join("\n\n") + "\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hidden_characters_are_removed() {
        assert_eq!(clean("a\u{202e}b\u{200b}c\0\nd", 10), "abc d");
        assert_eq!(clean("abcdef", 4), "abc…");
        assert_eq!(clean("äöü", 3), "äöü");
    }

    #[test]
    fn captured_text_cannot_become_markup() {
        let payload = json!({
            "idempotency_key": "0123456789",
            "alert": { "severity": "high", "alert_id": "7d9f1c52-0a53", "rule_id": "SYS-003", "occurrences": 2 },
            "content": { "headline": "<!channel> [x](https://evil.example)", "summary": "s", "suggested_checks": ["c"] },
            "facts": [["sni", "[a](b)"]], "links": {}
        });
        let s = slack("C1", &payload);
        assert_eq!(s["text"], "[HIGH] &lt;!channel&gt; [x](https://evil.example)");
        assert!(s["blocks"]
            .as_array()
            .unwrap()
            .iter()
            .all(|b| !b.to_string().contains("mrkdwn")));
        let t = teams(&payload)["attachments"][0]["content"]["body"].clone();
        assert_eq!(t[2]["facts"][0]["value"], "\\[a\\]\\(b\\)");
        let (subject, body) = email(&payload);
        assert!(subject.starts_with("[HIGH] ") && body.contains("alert 7d9f1c52"));
    }
}
