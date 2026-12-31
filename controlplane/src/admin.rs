//! Commands for operators: make a sensor known, and publish a signed bundle.

use control_api::{config, connect, sensor_id, Options, Res};
use fw_bundle::keys::KeyRing;
use fw_bundle::policy::Policy;
use fw_bundle::release::{self, Kind, Stage};
use fw_bundle::{enroll, hex, sha256, tar, x509};
use std::io::Read;
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};
use tokio_rustls::rustls::pki_types::{pem::PemObject, CertificateDer};
use uuid::Uuid;

/// Adds a sensor, or gives a known one its new certificate.
pub async fn register(o: &Options) -> Res<()> {
    let certificate = CertificateDer::from_pem_file(o.file()?)?;
    let id = sensor_id(&certificate)?;
    let (_, expires) = x509::validity(&certificate).ok_or("cannot read the certificate's validity")?;
    let expires = UNIX_EPOCH + Duration::from_secs(expires);
    let (name, group) = (o.get("name")?, o.get_or("group", "default"));
    let changed = connect(&config()?)
        .await?
        .execute(
            "INSERT INTO sensors (sensor_id, name, sensor_group, arch, backend, cert_sha256, cert_expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7)
             ON CONFLICT (sensor_id) DO UPDATE
             SET (name, sensor_group, arch, backend, cert_sha256, cert_expires_at, next_cert_sha256, next_cert_expires_at)
               = (EXCLUDED.name, EXCLUDED.sensor_group, EXCLUDED.arch, EXCLUDED.backend, EXCLUDED.cert_sha256,
                  EXCLUDED.cert_expires_at, NULL, NULL)
             WHERE sensors.revoked_at IS NULL",
            &[
                &id,
                &name,
                &group,
                &o.get("arch")?,
                &o.get("backend")?,
                &&sha256(&certificate)[..],
                &expires,
            ],
        )
        .await?;
    if changed == 0 {
        return Err(format!("sensor {id} is revoked; issue a certificate with a new ID").into());
    }
    println!("sensor {id} ({name}) is registered in group {group}");
    Ok(())
}

fn secret() -> Res<[u8; 32]> {
    let mut secret = [0; 32];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut secret)?;
    Ok(secret)
}

/// Prints a token with which a Wazuh manager can deliver alerts. An earlier one of the same
/// name stops working.
pub async fn wazuh_token(o: &Options) -> Res<()> {
    let (name, token) = (o.get("name")?, secret()?);
    connect(&config()?)
        .await?
        .execute(
            "INSERT INTO wazuh_tokens (name, token_sha256, created_by) VALUES ($1, $2, $3)
             ON CONFLICT (name) DO UPDATE SET (token_id, token_sha256, created_by, created_at, last_used_at, revoked_at)
               = (gen_random_uuid(), $2, $3, now(), NULL, NULL)",
            &[&name, &&sha256(&token)[..], &o.get("by")?],
        )
        .await?;
    eprintln!("This token lets Wazuh manager {name:?} deliver alerts, until it is replaced or revoked:");
    println!("{}", hex(&token));
    Ok(())
}

/// Prints a token with which one sensor can get its first certificate, or a new one after it
/// lost the old. It works once, for 15 minutes.
pub async fn token(o: &Options) -> Res<()> {
    let text = hex(&secret()?);
    let token = enroll::Token::parse(&text)?;
    let (name, group) = (o.get("name")?, o.get_or("group", "default"));
    let client = connect(&config()?).await?;
    let known = client
        .query_opt(
            "SELECT sensor_id, revoked_at IS NULL FROM sensors WHERE name = $1",
            &[&name],
        )
        .await?;
    if known.as_ref().is_some_and(|r| !r.get::<_, bool>(1)) {
        return Err(format!("sensor {name:?} is revoked; use a new name").into());
    }
    let id: Option<Uuid> = known.map(|r| r.get(0));
    client
        .execute(
            "INSERT INTO enrolment_tokens (token_id, mac_key, sensor_id, name, sensor_group, arch, backend, created_by)
             VALUES ($1, $2, COALESCE($3, gen_random_uuid()), $4, $5, $6, $7, $8)",
            &[&&token.id[..], &&token.mac_key[..], &id, &name, &group, &o.get("arch")?, &o.get("backend")?, &o.get("by")?],
        )
        .await?;
    let effect = if id.is_some() {
        "replaces the certificate of"
    } else {
        "adds"
    };
    eprintln!("This token {effect} sensor {name:?} in group {group}. It works once, within 15 minutes:");
    println!("{text}");
    Ok(())
}

/// Declares that all hosts in a network have an endpoint agent, or no longer.
pub async fn cover(o: &Options, covered: bool) -> Res<()> {
    let network = o.file()?;
    let client = connect(&config()?).await?;
    let changed = if covered {
        let query = "INSERT INTO covered_networks (network, added_by) VALUES ($1::text::cidr, $2)
                     ON CONFLICT DO NOTHING";
        client.execute(query, &[&network, &o.get("by")?]).await?
    } else {
        let query = "DELETE FROM covered_networks WHERE network = $1::text::cidr";
        client.execute(query, &[&network]).await?
    };
    println!(
        "{network}: {}",
        if changed == 1 { "done" } else { "nothing to change" }
    );
    Ok(())
}

/// Lists the blocked flows that were picked for review.
pub async fn review() -> Res<()> {
    let rows = connect(&config()?)
        .await?
        .query(
            "SELECT format('%s  %s  %s  %s:%s -> %s:%s  protocol %s  %s bytes  score %s%s', left(flow_uid::text, 8),
                    to_char(flow_started_at, 'YYYY-MM-DD HH24:MI TZ'), direction, host(src_ip), src_port, host(dst_ip),
                    dst_port, protocol, bytes_total, round(tier1_score / 65536.0, 2), '  ' || others)
             FROM review_queue ORDER BY src_ip, dst_ip, flow_started_at",
            &[],
        )
        .await?;
    for r in &rows {
        println!("{}", r.get::<_, String>(0));
    }
    if rows.is_empty() {
        println!("nothing to review");
    }
    Ok(())
}

/// Stores what a person thinks of flows from [`review`].
pub async fn label(o: &Options) -> Res<()> {
    let malicious = match o.get("as")? {
        "malicious" => Some(true),
        "harmless" => Some(false),
        "unknown" => None,
        _ => return Err("--as must be malicious, harmless or unknown".into()),
    };
    let ids: Vec<&str> = o.file()?.split(',').collect();
    let is_id = |id: &&str| id.len() >= 8 && id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-');
    if !ids.iter().all(is_id) {
        return Err("give at least 8 characters of each flow's ID, separated by commas only".into());
    }
    let n: i32 = connect(&config()?)
        .await?
        .query_one(
            "SELECT review_flows($1, $2, $3)",
            &[&ids, &malicious, &o.get("by")?],
        )
        .await?
        .get(0);
    println!("{n} flows labelled");
    Ok(())
}

/// Asks ml-worker for a new model.
pub async fn train(o: &Options) -> Res<()> {
    let group = o.get_or("group", "default");
    let asked = connect(&config()?)
        .await?
        .execute(
            "INSERT INTO training_runs (sensor_group, requested_by) VALUES ($1, $2) ON CONFLICT DO NOTHING",
            &[&group, &o.get("by")?],
        )
        .await?;
    println!(
        "{}. See `control-api models` for the result",
        if asked == 1 {
            "asked for"
        } else {
            "already waiting"
        }
    );
    Ok(())
}

/// Lists the latest models and how the latest trainings ended.
pub async fn models() -> Res<()> {
    let client = connect(&config()?).await?;
    let models = client
        .query(
            "SELECT model_version_id::text, version, sensor_group, status::text, shadow_status::text, COALESCE(status_reason, ''),
                    golden_metrics, shadow_metrics, shadow_flows, shadow_disagreements, manifest->'thresholds'->'default'
             FROM model_versions ORDER BY created_at DESC LIMIT 20",
            &[],
        )
        .await?;
    for r in &models {
        let text = |i| r.get::<_, String>(i);
        println!(
            "{}  {}  {}: {}, shadow {}. {}",
            text(0),
            text(1),
            text(2),
            text(3),
            text(4),
            text(5)
        );
        let thresholds: Option<serde_json::Value> = r.get(10);
        if let Some(t) = thresholds {
            println!("    suspects from {}, blocks from {}", t["escalate"], t["drop"]);
        }
        let quality = |title: &str, m: &serde_json::Value| {
            if let Some(recall) = m["recall"].as_f64() {
                println!(
                    "    {title}: finds {:.1}% of {} malicious flows; of {} harmless ones blocks {:.4}% (at most {:.4}%), suspects {:.2}%",
                    recall * 100.0,
                    m["malicious"],
                    m["harmless"],
                    m["blocked_harmless"].as_f64().unwrap_or(0.0) * 100.0,
                    m["blocked_harmless_upper"].as_f64().unwrap_or(0.0) * 100.0,
                    m["escalated_harmless"].as_f64().unwrap_or(0.0) * 100.0
                );
            }
        };
        for (i, name) in [(6, "test"), (7, "live")] {
            let Some(m) = r.get::<_, Option<serde_json::Value>>(i) else {
                continue;
            };
            quality(name, &m["candidate"]);
            quality(&format!("{name}, active model"), &m["active"]);
            if i == 7 {
                println!(
                    "    live: {} flows, {} judged differently; {} newly blocked, {} no longer",
                    r.get::<_, i64>(8),
                    r.get::<_, i64>(9),
                    m["new_blocks"],
                    m["lost_blocks"]
                );
                for wait in m["waits_for"].as_array().into_iter().flatten() {
                    println!("    waits: {}", wait.as_str().unwrap_or_default());
                }
            }
        }
    }
    let runs = client
        .query(
            "SELECT to_char(requested_at, 'YYYY-MM-DD HH24:MI TZ'), sensor_group, requested_by, COALESCE(result, 'waiting')
             FROM training_runs ORDER BY requested_at DESC LIMIT 5",
            &[],
        )
        .await?;
    for r in &runs {
        let text = |i| r.get::<_, String>(i);
        println!("training {} for {} by {}: {}", text(0), text(1), text(2), text(3));
    }
    if models.is_empty() && runs.is_empty() {
        println!("no models");
    }
    Ok(())
}

/// Lists the alerts that are not resolved.
pub async fn alerts() -> Res<()> {
    let rows = connect(&config()?)
        .await?
        .query(
            "SELECT left(alert_id::text, 8), severity::text, status, occurrences, to_char(last_seen, 'YYYY-MM-DD HH24:MI TZ'),
                    context->>'title', COALESCE('taken by ' || acknowledged_by, '')
             FROM alerting.alerts a WHERE status <> 'resolved' ORDER BY a.severity DESC, last_seen DESC",
            &[],
        )
        .await?;
    for r in &rows {
        let text = |i| r.get::<_, String>(i);
        println!(
            "{}  {:8}  {:12}  {:>5}x  {}  {}  {}",
            text(0),
            text(1),
            text(2),
            r.get::<_, i64>(3),
            text(4),
            text(5),
            text(6)
        );
    }
    if rows.is_empty() {
        println!("no open alerts");
    }
    Ok(())
}

/// Takes an alert, named by the first characters of its ID: no more reminders or escalation,
/// unless it gets more severe.
pub async fn acknowledge(o: &Options) -> Res<()> {
    let (alert, by) = (o.file()?, o.get("by")?);
    if alert.len() < 8 || !alert.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
        return Err("give at least 8 characters of the alert's ID".into());
    }
    let mut client = connect(&config()?).await?;
    let t = client.transaction().await?;
    let changed = t
        .execute(
            "UPDATE alerting.alerts SET status = 'acknowledged', acknowledged_by = $2, acknowledged_at = now()
             WHERE starts_with(alert_id::text, lower($1)) AND status <> 'resolved'",
            &[&alert, &by],
        )
        .await?;
    match changed {
        1 => t.commit().await?,
        0 => return Err(format!("no open alert {alert}").into()),
        _ => return Err(format!("{alert} fits several alerts; give more characters").into()),
    }
    println!("{alert} acknowledged");
    Ok(())
}

/// Stores a signed bundle for delivery. Until the signer service exists, bundles are signed
/// elsewhere; this checks them, so that a bad file does not reach every sensor.
pub async fn publish(o: &Options) -> Res<()> {
    let bundle = std::fs::read(o.file()?)?;
    let keys = KeyRing::from_dir(Path::new(o.get("keys")?))?;
    let by = o.get("by")?;
    let files = tar::read(
        &bundle,
        &[
            ("manifest.json", 4096),
            ("manifest.sig", 64),
            ("payload.bin", 40 << 20),
        ],
    )?;
    let claimed: release::Manifest = serde_json::from_slice(files[0])?;

    let mut client = connect(&config()?).await?;
    let t = client.transaction().await?;
    // One at a time, or two publishers could store sequences in the wrong order.
    t.execute(
        "SELECT pg_advisory_xact_lock(hashtextextended('ngfw publish ' || $1, 0))",
        &[&claimed.sensor_group],
    )
    .await?;
    let kind = match claimed.kind {
        Kind::Acl => "acl",
        Kind::Model => "model",
    };
    let last: i64 = t
        .query_one(
            "SELECT COALESCE(max(sequence), 0) FROM signed_bundles
             WHERE sensor_group = $1 AND kind = $2::text::bundle_kind",
            &[&claimed.sensor_group, &kind],
        )
        .await?
        .get(0);
    let m = release::verify(&bundle, &keys, &claimed.sensor_group, |_| last as u64)?.manifest;
    if m.stage != Stage::Enforce {
        return Err("shadow bundles are not supported by sensors yet".into());
    }
    let model = match m.kind {
        Kind::Acl => {
            Policy::parse(files[2])?;
            None
        }
        Kind::Model => Some(approved_model(&t, &m.sensor_group, files[2]).await?),
    };
    t.execute(
        "INSERT INTO signed_bundles (kind, sensor_group, sequence, model_version_id, manifest,
                                     payload, payload_sha256, signature, signing_key_id, requested_by)
         VALUES ($1::text::bundle_kind, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        &[
            &kind,
            &m.sensor_group,
            &i64::try_from(m.sequence)?,
            &model,
            &files[0],
            &files[2],
            &&sha256(files[2])[..],
            &files[1],
            &m.key_id,
            &by,
        ],
    )
    .await?;
    t.commit().await?;
    println!(
        "published {kind} bundle {} for group {}",
        m.sequence, m.sensor_group
    );
    Ok(())
}

/// A valid signature is not enough: a named person must have approved exactly this model.
async fn approved_model(t: &tokio_postgres::Transaction<'_>, group: &str, payload: &[u8]) -> Res<Uuid> {
    let files = tar::read(
        payload,
        &[
            ("manifest.json", 65_536),
            ("manifest.sig", 64),
            ("model.fwt", 4 << 20),
            ("selftest.bin", 1 << 20),
        ],
    )?;
    let hash = sha256(files[2]);
    let row = t
        .query_opt(
            "SELECT model_version_id FROM model_versions
             WHERE sensor_group = $1 AND artifact_sha256 = $2 AND status IN ('approved', 'canary', 'active')
             ORDER BY created_at DESC LIMIT 1",
            &[&group, &&hash[..]],
        )
        .await?;
    Ok(row
        .ok_or_else(|| format!("no approved model in group {group} has artifact {}", hex(&hash)))?
        .get(0))
}
