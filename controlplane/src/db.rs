//! Everything that touches PostgreSQL.

use control_api::{connect, describe, listen, log, Res};
use fw_bundle::{sha256, tar};
use hyper::body::Bytes;
use serde_json::Value;
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{watch, Mutex};
use tokio_postgres::types::ToSql;
use tokio_postgres::{Client, Config};
use uuid::Uuid;

/// Bundles kept in memory, so that a whole group can fetch a new one with a single read.
const CACHE_BYTES: usize = 64 << 20;

pub struct Event {
    pub id: Uuid,
    pub kind: String,
    pub detail: Value,
    pub occurred_at: f64,
}

struct Cached {
    id: Uuid,
    hash: [u8; 32],
    bundle: Bytes,
}

pub struct Db {
    config: Config,
    client: Mutex<Option<Arc<Client>>>,
    cache: Mutex<VecDeque<Cached>>,
    /// Changes whenever there may be a new bundle.
    published: watch::Sender<()>,
}

impl Db {
    pub fn new(config: Config) -> Self {
        Self {
            config,
            client: Mutex::default(),
            cache: Mutex::default(),
            published: watch::Sender::new(()),
        }
    }

    pub fn subscribe(&self) -> watch::Receiver<()> {
        self.published.subscribe()
    }

    /// The shared connection, opened again if it was lost.
    async fn client(&self) -> Res<Arc<Client>> {
        let mut slot = self.client.lock().await;
        if let Some(c) = slot.as_ref().filter(|c| !c.is_closed()) {
            return Ok(c.clone());
        }
        let client = Arc::new(connect(&self.config).await?);
        *slot = Some(client.clone());
        Ok(client)
    }

    /// Wakes waiting sensors when the database announces a bundle. Runs for ever.
    pub async fn watch_bundles(&self) {
        loop {
            if let Err(e) = self.listen().await {
                log("warn", "database_listen_failed", &describe(&*e));
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }

    async fn listen(&self) -> Res<()> {
        let (_client, connection) = listen(&self.config, "ngfw_bundles", self.published.clone()).await?;
        connection.await??;
        Err("connection closed".into())
    }

    /// Records that a sensor is alive and what it enforces. Returns its group, or `None` if
    /// this certificate is not registered or the sensor is revoked.
    pub async fn check_in(&self, sensor: Uuid, cert: &[u8; 32], in_force: [i64; 2]) -> Res<Option<String>> {
        let query = "UPDATE sensors SET last_seen_at = now(), acl_sequence = $3, model_sequence = $4
             WHERE sensor_id = $1 AND $2 IN (cert_sha256, next_cert_sha256) AND revoked_at IS NULL
             RETURNING sensor_group, next_cert_sha256 IS NOT DISTINCT FROM $2";
        self.identify(query, &[&sensor, &&cert[..], &in_force[0], &in_force[1]])
            .await
    }

    /// The group of a sensor, under the same conditions as [`Self::check_in`].
    pub async fn group(&self, sensor: Uuid, cert: &[u8; 32]) -> Res<Option<String>> {
        let query = "SELECT sensor_group, next_cert_sha256 IS NOT DISTINCT FROM $2 FROM sensors
             WHERE sensor_id = $1 AND $2 IN (cert_sha256, next_cert_sha256) AND revoked_at IS NULL";
        self.identify(query, &[&sensor, &&cert[..]]).await
    }

    /// Runs a query about one sensor. The first two parameters are its ID and certificate.
    async fn identify(&self, query: &str, parameters: &[&(dyn ToSql + Sync)]) -> Res<Option<String>> {
        let client = self.client().await?;
        let Some(row) = client.query_opt(query, parameters).await? else {
            return Ok(None);
        };
        if row.get(1) {
            // First use of a renewed certificate: the old one ends here.
            client
                .execute("SELECT confirm_certificate($1, $2)", &parameters[..2])
                .await?;
        }
        Ok(Some(row.get(0)))
    }

    /// Hands a certificate request to the signer. `None` if it was not accepted.
    pub async fn request_certificate(
        &self,
        sensor: Option<Uuid>,
        token: Option<[u8; 32]>,
        body: &Value,
    ) -> Res<Option<Uuid>> {
        let token = token.as_ref().map(|t| &t[..]);
        let row = self
            .client()
            .await?
            .query_one("SELECT request_certificate($1, $2, $3)", &[&sensor, &token, body])
            .await?;
        Ok(row.get(0))
    }

    /// The signer's answer: a certificate, or why there is none.
    pub async fn certificate(&self, request: Uuid) -> Res<Option<Result<String, String>>> {
        let row = self
            .client()
            .await?
            .query_one(
                "SELECT certificate, error FROM certificate_requests WHERE request_id = $1",
                &[&request],
            )
            .await?;
        let (certificate, error): (Option<String>, Option<String>) = (row.get(0), row.get(1));
        Ok(certificate.map(Ok).or(error.map(Err)))
    }

    /// The newest bundle above `after` (ACL, model) that the sensor has not refused. Policies
    /// come first. Shadow bundles are left out, because sensors cannot use them yet.
    pub async fn next_bundle(
        &self,
        group: &str,
        after: [i64; 2],
        refused: &[[u8; 32]],
    ) -> Res<Option<Bytes>> {
        let client = self.client().await?;
        for (kind, after) in ["acl", "model"].iter().zip(after) {
            let rows = client
                .query(
                    "SELECT bundle_id FROM signed_bundles
                     WHERE sensor_group = $1 AND kind = $2::text::bundle_kind AND sequence > $3 AND stage = 'enforce'
                     ORDER BY sequence DESC LIMIT $4",
                    &[&group, kind, &after, &(refused.len() as i64 + 1)],
                )
                .await?;
            for row in rows {
                let (hash, bundle) = self.bundle(&client, row.get(0)).await?;
                if !refused.contains(&hash) {
                    return Ok(Some(bundle));
                }
            }
        }
        Ok(None)
    }

    async fn bundle(&self, client: &Client, id: Uuid) -> Res<([u8; 32], Bytes)> {
        // Held while loading: others that want the same bundle then find it here.
        let mut cache = self.cache.lock().await;
        if let Some(c) = cache.iter().find(|c| c.id == id) {
            return Ok((c.hash, c.bundle.clone()));
        }
        let row = client
            .query_one(
                "SELECT manifest, signature, payload FROM signed_bundles WHERE bundle_id = $1",
                &[&id],
            )
            .await?;
        let bundle: Bytes = tar::write(&[
            ("manifest.json", row.get(0)),
            ("manifest.sig", row.get(1)),
            ("payload.bin", row.get(2)),
        ])
        .into();
        let hash = sha256(&bundle);
        cache.push_back(Cached {
            id,
            hash,
            bundle: bundle.clone(),
        });
        while cache.len() > 1 && cache.iter().map(|c| c.bundle.len()).sum::<usize>() > CACHE_BYTES {
            cache.pop_front();
        }
        Ok((hash, bundle))
    }

    pub async fn add_flows(&self, sensor: Uuid, flows: &Value) -> Res<()> {
        let client = self.client().await?;
        client
            .execute("SELECT ingest_flows($1, $2)", &[&sensor, flows])
            .await?;
        Ok(())
    }

    /// Keeps the tables for flows in shape. Runs for ever.
    pub async fn maintain(&self) {
        loop {
            let done = async {
                let client = self.client().await?;
                Res::Ok(client.execute("SELECT maintain_telemetry()", &[]).await?)
            };
            let pause = match done.await {
                Ok(_) => 3600,
                Err(e) => {
                    log("warn", "maintenance_failed", &describe(&*e));
                    60
                }
            };
            tokio::time::sleep(Duration::from_secs(pause)).await;
        }
    }

    /// The ID of a Wazuh token, given its hash.
    pub async fn wazuh_sender(&self, token: &[u8; 32]) -> Res<Option<Uuid>> {
        let client = self.client().await?;
        let row = client
            .query_one("SELECT wazuh_sender($1)", &[&&token[..]])
            .await?;
        Ok(row.get(0))
    }

    /// Whether the alert is new. `None` if the token is not valid any more.
    pub async fn add_alert(&self, token: &[u8; 32], alert: &Value) -> Res<Option<bool>> {
        let client = self.client().await?;
        let row = client
            .query_one("SELECT receive_wazuh_alert($1, $2)", &[&&token[..], alert])
            .await?;
        Ok(row.get(0))
    }

    /// Looks again for the flows of alerts that came first. Runs for ever.
    pub async fn rematch(&self) {
        loop {
            let done = async {
                let client = self.client().await?;
                Res::Ok(client.execute("SELECT rematch_correlations()", &[]).await?)
            };
            let pause = match done.await {
                Ok(_) => 10,
                Err(e) => {
                    log("warn", "rematch_failed", &describe(&*e));
                    60
                }
            };
            tokio::time::sleep(Duration::from_secs(pause)).await;
        }
    }

    /// Stores reports. Those already stored are skipped, so a sensor may send them twice.
    pub async fn add_events(&self, sensor: Uuid, events: Vec<Event>) -> Res<()> {
        let ids: Vec<_> = events.iter().map(|e| e.id).collect();
        let kinds: Vec<_> = events.iter().map(|e| e.kind.as_str()).collect();
        let times: Vec<_> = events.iter().map(|e| e.occurred_at).collect();
        let details: Vec<_> = events.iter().map(|e| &e.detail).collect();
        self.client()
            .await?
            .execute(
                "INSERT INTO sensor_events (sensor_event_id, sensor_id, kind, detail, occurred_at)
                 SELECT e.id, $1, e.kind, e.detail, to_timestamp(e.at)
                 FROM unnest($2::uuid[], $3::text[], $4::jsonb[], $5::float8[]) AS e(id, kind, detail, at)
                 ON CONFLICT DO NOTHING",
                &[&sensor, &ids, &kinds, &details, &times],
            )
            .await?;
        Ok(())
    }
}
