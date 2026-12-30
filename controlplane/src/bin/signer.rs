//! signer: the only holder of the key that sensors trust.
//!
//! It takes no requests. Whenever the database changes, it compares what each sensor group
//! should enforce with what it signed last, and signs the difference. It checks everything
//! itself, the way a sensor would, before it signs.
#![forbid(unsafe_code)]

use control_api::issue::{self, Ca};
use control_api::{check_private, config, describe, listen, log, Options, Res};
use ed25519_dalek::{Signature, Signer, SigningKey};
use fw_bundle::keys::KeyRing;
use fw_bundle::policy::Policy;
use fw_bundle::release::{self, Kind, Manifest, Stage};
use fw_bundle::{hex, model, sha256, tar, unhex};
use fw_model::tree::Limits;
use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};
use tokio::sync::watch;
use tokio_postgres::{Client, IsolationLevel, Row, Transaction};
use uuid::Uuid;

const USAGE: &str = "usage:
  signer keygen --key-id ID DIR
  signer run --key FILE --key-id ID --publishers DIR --models DIR
             [--ca-cert PEM --ca-key PEM]

keygen writes ID.secret, which only this program may read, and ID.pub for the sensors.
With a CA, run also issues sensor certificates.
run signs what DATABASE_URL (role ngfw_signer) holds; DATABASE_PASSWORD_FILE is optional.";

/// Several edits in a row become one bundle.
const SETTLE: Duration = Duration::from_millis(300);
/// Everything is compared again after this, even if nothing was announced.
const RECHECK: Duration = Duration::from_secs(30);
const MAX_ARCHIVE: u64 = 40 << 20;
/// Signed when a model is approved: this exact archive was approved as this version.
const APPROVAL_DOMAIN: &[u8] = b"ngfw-approved-model-v1\0";

struct Keys {
    id: String,
    secret: SigningKey,
    /// Holds only our own public key.
    own: KeyRing,
    publishers: KeyRing,
    models: PathBuf,
    ca: Option<Ca>,
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let mut args = std::env::args().skip(1);
    let result = match args.next().as_deref() {
        Some("keygen") => Options::parse(args, &["key-id"]).and_then(|o| keygen(&o)),
        Some("run") => match Options::parse(
            args,
            &["key", "key-id", "publishers", "models", "ca-cert", "ca-key"],
        ) {
            Ok(o) => run(&o).await,
            Err(e) => Err(e),
        },
        _ => Err(USAGE.into()),
    };
    if let Err(e) = result {
        eprintln!("signer: {}", describe(&*e));
        std::process::exit(1);
    }
}

fn keygen(o: &Options) -> Res<()> {
    let id = o.get("key-id")?;
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err("a key ID has only letters, digits and hyphens".into());
    }
    let mut seed = [0; 32];
    fs::File::open("/dev/urandom")?.read_exact(&mut seed)?;
    let public = SigningKey::from_bytes(&seed).verifying_key();
    for (extension, mode, text) in [
        ("secret", 0o600, hex(&seed)),
        ("pub", 0o644, hex(public.as_bytes())),
    ] {
        let path = Path::new(o.file()?).join(format!("{id}.{extension}"));
        // Never overwrites: the old key may be the only one that sensors trust.
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&path);
        file.and_then(|mut f| writeln!(f, "{text}"))
            .map_err(|e| format!("{}: {e}", path.display()))?;
        println!("{}", path.display());
    }
    Ok(())
}

impl Keys {
    fn load(o: &Options) -> Res<Self> {
        let (file, id) = (o.get("key")?, o.get("key-id")?);
        let fail = |e: std::io::Error| format!("{file}: {e}");
        check_private(file)?;
        let seed = unhex(fs::read_to_string(file).map_err(fail)?.trim());
        let secret = SigningKey::from_bytes(&seed.ok_or_else(|| format!("{file}: want 64 hex digits"))?);
        let mut own = KeyRing::default();
        own.add(id, secret.verifying_key().as_bytes())?;
        Ok(Self {
            id: id.to_owned(),
            secret,
            own,
            publishers: KeyRing::from_dir_or_empty(Path::new(o.get("publishers")?))?,
            models: fs::canonicalize(o.get("models")?).map_err(|e| format!("--models: {e}"))?,
            ca: Ca::load(o)?,
        })
    }

    fn sign(&self, domain: &[u8], message: &[u8]) -> [u8; 64] {
        self.secret.sign(&[domain, message].concat()).to_bytes()
    }
}

async fn run(o: &Options) -> Res<()> {
    let keys = Keys::load(o)?;
    let config = config()?;
    log("info", "signer_started", &format!("key {}", keys.id));
    let mut stop = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let work = async {
        loop {
            if let Err(e) = session(&keys, &config).await {
                log("warn", "database_unavailable", &describe(&*e));
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    };
    tokio::select! {
        _ = stop.recv() => Ok(()),
        never = work => never,
    }
}

/// Works until the database connection is lost.
async fn session(keys: &Keys, config: &tokio_postgres::Config) -> Res<()> {
    let (heard, mut changed) = watch::channel(());
    let (mut client, mut connection) = listen(config, "ngfw_sign", heard).await?;
    loop {
        changed.borrow_and_update();
        sign_all(keys, &mut client).await?;
        let pause = until_next_check(&client).await?;
        tokio::select! {
            ended = &mut connection => return Err(ended?.err().map_or("connection closed".into(), Into::into)),
            _ = tokio::time::timeout(pause, changed.changed()) => {}
        }
        tokio::time::sleep(SETTLE).await;
    }
}

/// Rules can expire, which changes the policy although nobody touched the database.
async fn until_next_check(client: &Client) -> Res<Duration> {
    let seconds: Option<f64> = client
        .query_one(
            "SELECT extract(epoch FROM min(expires_at) - now())::float8 FROM acls WHERE enabled AND expires_at > now()",
            &[],
        )
        .await?
        .get(0);
    Ok(seconds.map_or(RECHECK, |s| {
        Duration::from_secs_f64(s.clamp(0.0, RECHECK.as_secs_f64()))
    }))
}

async fn sign_all(keys: &Keys, client: &mut Client) -> Res<()> {
    // First, because somebody is waiting for the answer.
    answer_requests(keys, client).await?;
    let approved = client
        .query(
            "SELECT model_version_id FROM model_versions WHERE status = 'approved' AND signature IS NULL",
            &[],
        )
        .await?;
    for row in approved {
        let id: Uuid = row.get(0);
        let result = approve(keys, client, id).await;
        settle(client, &format!("approval:{id}"), result).await?;
    }
    let groups = client
        .query(
            "SELECT sensor_group FROM sensors WHERE revoked_at IS NULL UNION SELECT sensor_group FROM acls
             UNION SELECT sensor_group FROM group_settings
             UNION SELECT sensor_group FROM model_versions WHERE status = 'active' ORDER BY 1",
            &[],
        )
        .await?;
    for row in groups {
        let group: &str = row.get(0);
        let result = sign_policy(keys, client, group).await;
        settle(client, &format!("acl:{group}"), result).await?;
        let result = sign_model(keys, client, group).await;
        settle(client, &format!("model:{group}"), result).await?;
    }
    // Errors about things that are no longer wanted would otherwise stay for ever.
    client
        .execute(
            "DELETE FROM signing_errors WHERE subject LIKE 'approval:%' AND NOT EXISTS (
               SELECT FROM model_versions WHERE status = 'approved' AND subject = 'approval:' || model_version_id)",
            &[],
        )
        .await?;
    Ok(())
}

/// Certificate requests that control-api passed on.
async fn answer_requests(keys: &Keys, client: &mut Client) -> Res<()> {
    let waiting = client
        .query(
            "SELECT request_id, body FROM certificate_requests
             WHERE certificate IS NULL AND error IS NULL AND created_at > now() - interval '1 minute'
             ORDER BY created_at",
            &[],
        )
        .await?;
    for row in waiting {
        let id: Uuid = row.get(0);
        let t = client.transaction().await?;
        let result = match issue::answer(keys.ca.as_ref(), &t, row.get(1)).await {
            Ok((sensor, pem)) => {
                t.execute(
                    "UPDATE certificate_requests SET certificate = $2 WHERE request_id = $1",
                    &[&id, &pem],
                )
                .await?;
                t.commit().await.map(|()| sensor).map_err(Into::into)
            }
            Err(e) => {
                drop(t);
                Err(e)
            }
        };
        match result {
            Ok(sensor) => log("info", "certificate_issued", &sensor.to_string()),
            Err(e) if client.is_closed() => return Err(e),
            Err(e) => {
                let error = describe(&*e);
                client
                    .execute(
                        "UPDATE certificate_requests SET error = $2 WHERE request_id = $1",
                        &[&id, &error],
                    )
                    .await?;
                log("warn", "certificate_refused", &error);
            }
        }
    }
    client
        .batch_execute(
            "DELETE FROM certificate_requests WHERE created_at < now() - interval '1 hour';
             DELETE FROM enrolment_tokens WHERE expires_at < now() - interval '1 day'",
        )
        .await?;
    Ok(())
}

/// Logs the outcome and keeps `signing_errors` up to date. One failure does not stop the
/// other groups; only a lost connection ends the round.
async fn settle(client: &Client, subject: &str, result: Res<Option<String>>) -> Res<()> {
    match result {
        Ok(done) => {
            if let Some(what) = done {
                log("info", "signed", &what);
            }
            client
                .execute("DELETE FROM signing_errors WHERE subject = $1", &[&subject])
                .await?;
        }
        Err(e) if client.is_closed() => return Err(e),
        Err(e) => {
            let error = describe(&*e);
            let new = client
                .execute(
                    "INSERT INTO signing_errors (subject, error) VALUES ($1, $2)
                     ON CONFLICT (subject) DO UPDATE SET error = EXCLUDED.error, since = now()
                     WHERE signing_errors.error <> EXCLUDED.error",
                    &[&subject, &error],
                )
                .await?;
            // Once per cause, not at every check.
            if new > 0 {
                log("error", "not_signed", &format!("{subject}: {error}"));
            }
        }
    }
    Ok(())
}

// ------------------------------------------------------------------- bundles

/// The newest bundle of one kind, as far as it matters for the next one.
struct Last {
    sequence: i64,
    created_at: Option<SystemTime>,
    /// Hash of its payload, if we signed it with the current key.
    ours: Option<String>,
}

async fn begin<'a>(client: &'a mut Client, group: &str) -> Res<Transaction<'a>> {
    // One snapshot for all tables that make up a bundle.
    let t = client
        .build_transaction()
        .isolation_level(IsolationLevel::RepeatableRead)
        .start()
        .await?;
    // The same lock as `control-api publish`.
    t.execute(
        "SELECT pg_advisory_xact_lock(hashtextextended('ngfw publish ' || $1, 0))",
        &[&group],
    )
    .await?;
    Ok(t)
}

async fn last(keys: &Keys, t: &Transaction<'_>, group: &str, kind: &str) -> Res<Last> {
    let row = t
        .query_opt(
            "SELECT sequence, created_at, manifest, signature FROM signed_bundles
             WHERE sensor_group = $1 AND kind = $2::text::bundle_kind ORDER BY sequence DESC LIMIT 1",
            &[&group, &kind],
        )
        .await?;
    Ok(row.map_or(
        Last {
            sequence: 0,
            created_at: None,
            ours: None,
        },
        |r| {
            let manifest: &[u8] = r.get(2);
            let genuine = keys.own.verify(release::DOMAIN, manifest, r.get(3)).is_ok();
            let parsed = serde_json::from_slice::<Manifest>(manifest)
                .ok()
                .filter(|m| genuine && m.sensor_group == group);
            Last {
                sequence: r.get(0),
                created_at: r.get(1),
                ours: parsed.map(|m| m.payload_sha256),
            }
        },
    ))
}

/// Signs `payload` and stores it. control-api delivers it as soon as this is committed.
async fn release(
    keys: &Keys,
    t: Transaction<'_>,
    (group, kind, last): (&str, Kind, &Last),
    payload: &[u8],
    model: Option<Uuid>,
    requested_by: &str,
) -> Res<String> {
    let row = t
        .query_one(
            r#"SELECT extract(epoch FROM now())::bigint, to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')"#,
            &[],
        )
        .await?;
    // Sensors only accept rising numbers. Starting from the time keeps them rising even if
    // the database is restored from an old backup.
    let sequence = last
        .sequence
        .checked_add(1)
        .ok_or("no sequence numbers left")?
        .max(row.get(0));
    let manifest = serde_json::to_vec(&Manifest {
        kind,
        stage: Stage::Enforce,
        sensor_group: group.to_owned(),
        sequence: sequence.try_into()?,
        payload_sha256: hex(&sha256(payload)),
        payload_bytes: payload.len(),
        feature_schema: fw_model::abi::FEATURE_SCHEMA,
        min_sensor_abi: release::SENSOR_ABI,
        issued_at: row.get(1),
        key_id: keys.id.clone(),
    })?;
    let signature = keys.sign(release::DOMAIN, &manifest);
    // Read it back like a sensor, which also catches a manifest over the size limit.
    let files = [
        ("manifest.json", &manifest[..]),
        ("manifest.sig", &signature),
        ("payload.bin", payload),
    ];
    release::verify(&tar::write(&files), &keys.own, group, |_| last.sequence as u64)?;

    let kind = match kind {
        Kind::Acl => "acl",
        Kind::Model => "model",
    };
    t.execute(
        "INSERT INTO signed_bundles (kind, sensor_group, sequence, model_version_id, manifest,
                                     payload, payload_sha256, signature, signing_key_id, requested_by)
         VALUES ($1::text::bundle_kind, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        &[
            &kind,
            &group,
            &sequence,
            &model,
            &manifest,
            &payload,
            &&sha256(payload)[..],
            &&signature[..],
            &keys.id,
            &requested_by,
        ],
    )
    .await?;
    t.commit().await?;
    Ok(format!(
        "{kind} bundle {sequence} for group {group}, changed by {requested_by}"
    ))
}

// -------------------------------------------------------------------- policy

async fn sign_policy(keys: &Keys, client: &mut Client, group: &str) -> Res<Option<String>> {
    let t = begin(client, group).await?;
    let settings = t
        .query_opt(
            "SELECT deny_inbound, fail_closed FROM group_settings WHERE sensor_group = $1",
            &[&group],
        )
        .await?;
    let (deny_inbound, fail_closed) = settings.map_or((true, false), |r| (r.get(0), r.get(1)));
    let rows = t
        .query(
            "SELECT acl_id::text, name, action::text, direction::text, protocol, src_net::text, dst_net::text,
                    isempty(src_ports), lower(src_ports), upper(src_ports) - 1,
                    isempty(dst_ports), lower(dst_ports), upper(dst_ports) - 1
             FROM acls WHERE sensor_group = $1 AND enabled AND (expires_at IS NULL OR expires_at > now())
             ORDER BY priority",
            &[&group],
        )
        .await?;
    let mut rules = rows.iter().map(rule).collect::<Res<Vec<Value>>>()?;
    if deny_inbound {
        rules.push(json!({ "id": "default-deny-inbound", "action": "deny", "direction": "inbound" }));
    }
    // Thresholds belong to a model: they were set for its scores and no other's.
    let thresholds = t
        .query_opt(
            "SELECT m.artifact_sha256, p.escalate_q16, p.drop_q16
             FROM decision_policies p JOIN model_versions m USING (model_version_id)
             WHERE p.sensor_group = $1 AND m.sensor_group = $1 AND m.status = 'active'
             ORDER BY p.policy_id DESC LIMIT 1",
            &[&group],
        )
        .await?
        .map(|r| {
            let (escalate, drop): (i32, i32) = (r.get(1), r.get(2));
            json!({ "model_sha256": hex(r.get(0)), "escalate_q16": escalate, "drop_q16": drop })
        });
    let policy =
        json!({ "version": 1, "fail_closed": fail_closed, "thresholds": thresholds, "rules": rules });
    let payload = serde_json::to_vec(&policy)?;
    Policy::parse(&payload)?;

    let last = last(keys, &t, group, "acl").await?;
    if last.ours == Some(hex(&sha256(&payload))) {
        return Ok(None);
    }
    let people: Option<String> = t
        .query_one(
            "SELECT left(string_agg(DISTINCT who, ', '), 200) FROM (
               SELECT actor, changed_at FROM acl_audit WHERE COALESCE(new_row, old_row)->>'sensor_group' = $1
               UNION ALL SELECT created_by, created_at FROM decision_policies WHERE sensor_group = $1
               UNION ALL SELECT updated_by, updated_at FROM group_settings WHERE sensor_group = $1
             ) AS changes(who, at) WHERE at >= COALESCE($2::timestamptz, '-infinity')",
            &[&group, &last.created_at],
        )
        .await?
        .get(0);
    let people = people.unwrap_or_else(|| "signer (new group, expired rule or new key)".into());
    release(keys, t, (group, Kind::Acl, &last), &payload, None, &people)
        .await
        .map(Some)
}

/// One row of `acls` in the sensor's format. A rule that sensors cannot express stops the
/// whole policy: leaving it out could open what it was meant to close.
fn rule(r: &Row) -> Res<Value> {
    let name: &str = r.get(1);
    let direction: Option<&str> = r.get(3);
    if direction == Some("lateral") {
        return Err(format!("rule {name:?}: sensors do not support direction 'lateral'").into());
    }
    let ports = |at: usize| -> Res<Option<(i32, i32)>> {
        match r.get(at) {
            None => Ok(None),
            Some(true) => Err(format!("rule {name:?}: its port range is empty").into()),
            Some(false) => Ok(Some((r.get(at + 1), r.get(at + 2)))),
        }
    };
    Ok(json!({
        "id": r.get::<_, &str>(0),
        "action": r.get::<_, &str>(2),
        "direction": direction,
        "protocol": r.get::<_, Option<i16>>(4),
        "src_net": r.get::<_, Option<&str>>(5),
        "dst_net": r.get::<_, Option<&str>>(6),
        "src_ports": ports(7)?,
        "dst_ports": ports(10)?,
    }))
}

// -------------------------------------------------------------------- models

const MODEL_COLUMNS: &str = "model_version_id, artifact_path, artifact_sha256, manifest, signature,
    signing_key_id, COALESCE(status_reason, 'approved by ' || approved_by)";

/// Records that the archive on disk is what was approved. Without this signature the
/// database does not let a model become active.
async fn approve(keys: &Keys, client: &mut Client, id: Uuid) -> Res<Option<String>> {
    let t = client.transaction().await?;
    let query = format!(
        "SELECT {MODEL_COLUMNS} FROM model_versions
         WHERE model_version_id = $1 AND status = 'approved' AND signature IS NULL AND approved_by IS NOT NULL"
    );
    let Some(row) = t.query_opt(&query, &[&id]).await? else {
        return Ok(None);
    };
    let archive = read_model(keys, &row)?;
    let signature = keys.sign(APPROVAL_DOMAIN, &approval(id, &archive));
    t.execute(
        "UPDATE model_versions SET signature = $2, signing_key_id = $3, signed_at = now() WHERE model_version_id = $1",
        &[&id, &&signature[..], &keys.id],
    )
    .await?;
    t.commit().await?;
    Ok(Some(format!("approval of model {id}")))
}

fn approval(id: Uuid, archive: &[u8]) -> Vec<u8> {
    [&id.as_bytes()[..], &sha256(archive)].concat()
}

/// Releases the active model of a group.
async fn sign_model(keys: &Keys, client: &mut Client, group: &str) -> Res<Option<String>> {
    let t = begin(client, group).await?;
    let query = format!(
        "SELECT {MODEL_COLUMNS} FROM model_versions
         WHERE sensor_group = $1 AND status = 'active' AND approved_by IS NOT NULL"
    );
    let Some(row) = t.query_opt(&query, &[&group]).await? else {
        return Ok(None); // sensors keep the model they have
    };
    let id: Uuid = row.get(0);
    let last = last(keys, &t, group, "model").await?;
    let released: Option<Uuid> = t
        .query_opt(
            "SELECT model_version_id FROM signed_bundles
             WHERE sensor_group = $1 AND kind = 'model' AND sequence = $2",
            &[&group, &last.sequence],
        )
        .await?
        .and_then(|r| r.get(0));
    if last.ours.is_some() && released == Some(id) {
        return Ok(None);
    }
    let archive = read_model(keys, &row)?;
    // An approval signed with an earlier key cannot be checked here; read_model still
    // compares the archive with the approved manifest.
    if row.get::<_, Option<&str>>(5) == Some(&keys.id) {
        let signature = Signature::from_slice(row.get(4))?;
        let signed = [APPROVAL_DOMAIN, &approval(id, &archive)].concat();
        if keys
            .secret
            .verifying_key()
            .verify_strict(&signed, &signature)
            .is_err()
        {
            return Err(format!("model {id} is not the file that was approved").into());
        }
    }
    release(
        keys,
        t,
        (group, Kind::Model, &last),
        &archive,
        Some(id),
        row.get(6),
    )
    .await
    .map(Some)
}

/// Reads a `.fwmodel` and runs the sensor's checks on it. It must carry exactly the manifest
/// and the artifact hash that were in the database when a person approved it.
fn read_model(keys: &Keys, row: &Row) -> Res<Vec<u8>> {
    let name: &str = row.get(1);
    // Resolved first, so that a link in the model directory cannot lead out of it.
    let path = fs::canonicalize(keys.models.join(name)).map_err(|e| format!("model file {name}: {e}"))?;
    if !path.starts_with(&keys.models) || !path.is_file() {
        return Err(format!("model file {name} is not a file in the model directory").into());
    }
    let mut archive = Vec::new();
    fs::File::open(&path)?
        .take(MAX_ARCHIVE + 1)
        .read_to_end(&mut archive)?;
    if archive.len() as u64 > MAX_ARCHIVE {
        return Err(format!("model file {name} is too large").into());
    }
    let files = tar::read(
        &archive,
        &[
            ("manifest.json", 65_536),
            ("manifest.sig", 64),
            ("model.fwt", 4 << 20),
            ("selftest.bin", 1 << 20),
        ],
    )?;
    keys.publishers
        .verify(model::DOMAIN, files[0], files[1])
        .map_err(|e| format!("publisher: {e}"))?;
    let approved: Option<Value> = row.get(3);
    if approved.as_ref() != Some(&serde_json::from_slice(files[0])?) {
        return Err(format!("model file {name} has another manifest than the approved version").into());
    }
    if sha256(files[2])[..] != *row.get::<_, &[u8]>(2) {
        return Err(format!("model file {name} has another artifact than the approved version").into());
    }
    let manifest: model::Manifest = serde_json::from_slice(files[0])?;
    let mut checked = 0;
    for (class, edge) in [
        ("host-x86_64", false),
        ("host-arm64", false),
        ("edge-arm", true),
        ("edge-mips", true),
    ] {
        if manifest.backend.device_classes.iter().any(|c| c == class) {
            let (limits, memory_cap) = if edge {
                (Limits::EDGE, 16 << 20)
            } else {
                (Limits::STANDARD, 256 << 20)
            };
            // Which features a sensor extracts depends on its version, so only it can check that.
            let device = model::Device {
                class,
                limits,
                memory_cap,
                features: u64::MAX,
            };
            model::load(&archive, &keys.publishers, &device)
                .map_err(|e| format!("model file {name}, {class}: {e}"))?;
            checked += 1;
        }
    }
    if checked == 0 {
        return Err(format!("model file {name} is for no known device class").into());
    }
    Ok(archive)
}
