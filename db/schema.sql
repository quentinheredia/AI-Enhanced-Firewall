-- Deliverable 3: AI-Enhanced NGFW core schema. PostgreSQL 16 or later.
-- Runs in one transaction on an empty database. Roles are created without
-- passwords; set them at deployment time.
BEGIN;

CREATE SCHEMA ngfw;
SET LOCAL search_path = ngfw, pg_catalog;

DO $$
DECLARE r text;
BEGIN
  FOREACH r IN ARRAY ARRAY['ngfw_api','ngfw_dpi','ngfw_ml','ngfw_signer','ngfw_alert'] LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
      EXECUTE format('CREATE ROLE %I LOGIN NOINHERIT', r);
    END IF;
  END LOOP;
END $$;

-- ------------------------------------------------------------------- types
CREATE TYPE flow_verdict      AS ENUM ('benign', 'suspicious', 'malicious');
CREATE TYPE flow_direction    AS ENUM ('outbound', 'inbound', 'lateral');
CREATE TYPE acl_action        AS ENUM ('allow', 'deny', 'inspect');
CREATE TYPE dpi_status        AS ENUM ('pending', 'running', 'clean', 'malicious',
                                       'inconclusive', 'shed', 'failed');
CREATE TYPE triage_status     AS ENUM ('open', 'in_review', 'resolved', 'expired');
CREATE TYPE label_source      AS ENUM ('dpi', 'siem', 'edr', 'hitl');
CREATE TYPE alert_disposition AS ENUM ('unconfirmed', 'true_positive', 'false_positive');
CREATE TYPE match_quality     AS ENUM ('none', 'host_remote', 'five_tuple');
CREATE TYPE metric_scope      AS ENUM ('tier1_block', 'tier1_detect', 'system');
CREATE TYPE model_status      AS ENUM ('candidate', 'shadow', 'approved', 'canary',
                                       'active', 'retired', 'rejected', 'rolled_back');
CREATE TYPE shadow_status     AS ENUM ('not_started', 'running', 'passed', 'failed',
                                       'bootstrap');
CREATE TYPE bundle_kind       AS ENUM ('acl', 'model');
CREATE TYPE flow_match        AS (flow_started_at timestamptz, flow_uid uuid, exact boolean);

CREATE FUNCTION touch_updated_at() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  NEW.updated_at := now();
  RETURN NEW;
END $$;

-- ----------------------------------------------------------------- sensors
CREATE TABLE sensors (
  sensor_id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name                text NOT NULL UNIQUE,
  sensor_group        text NOT NULL DEFAULT 'default',
  arch                text NOT NULL,
  backend             text NOT NULL CHECK (backend IN ('ebpf', 'nftables')),
  cert_sha256         bytea NOT NULL UNIQUE CHECK (octet_length(cert_sha256) = 32),
  enrolled_at         timestamptz NOT NULL DEFAULT now(),
  revoked_at          timestamptz,
  last_seen_at        timestamptz,
  acl_sequence        bigint NOT NULL DEFAULT 0,
  model_sequence      bigint NOT NULL DEFAULT 0
);
CREATE INDEX sensors_group_idx ON sensors (sensor_group) WHERE revoked_at IS NULL;

-- ---------------------------------------------------------- model_versions
CREATE TABLE model_versions (
  model_version_id    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  sensor_group        text NOT NULL DEFAULT 'default',
  version             text NOT NULL,
  parent_version_id   uuid REFERENCES model_versions,
  status              model_status NOT NULL DEFAULT 'candidate',

  artifact_path       text NOT NULL CHECK (artifact_path !~ '(^/|\.\.)'),
  artifact_bytes      integer NOT NULL CHECK (artifact_bytes BETWEEN 1 AND 4194304),
  artifact_sha256     bytea NOT NULL CHECK (octet_length(artifact_sha256) = 32),
  signature           bytea CHECK (octet_length(signature) = 64),
  signing_key_id      text,
  signed_at           timestamptz,

  feature_schema      smallint NOT NULL,
  threshold_low       integer NOT NULL,
  threshold_high      integer NOT NULL,
  training_data_from  timestamptz NOT NULL,
  training_data_to    timestamptz NOT NULL,
  training_rows       bigint NOT NULL CHECK (training_rows > 0),
  training_params     jsonb NOT NULL DEFAULT '{}',

  golden_dataset_id   text NOT NULL,
  golden_metrics      jsonb,
  shadow_status       shadow_status NOT NULL DEFAULT 'not_started',
  shadow_started_at   timestamptz,
  shadow_ended_at     timestamptz,
  shadow_flows        bigint NOT NULL DEFAULT 0,
  shadow_disagreements bigint NOT NULL DEFAULT 0,
  shadow_metrics      jsonb,

  approved_by         text,
  approved_at         timestamptz,
  activated_at        timestamptz,
  retired_at          timestamptz,
  status_reason       text,
  created_at          timestamptz NOT NULL DEFAULT now(),
  updated_at          timestamptz NOT NULL DEFAULT now(),

  UNIQUE (sensor_group, version),
  CHECK (threshold_low < threshold_high),
  CHECK (training_data_from < training_data_to),
  CHECK (shadow_disagreements <= shadow_flows),
  CHECK ((signature IS NULL) = (signing_key_id IS NULL)
     AND (signature IS NULL) = (signed_at IS NULL)),
  CHECK ((approved_by IS NULL) = (approved_at IS NULL)),
  -- Only the very first model may skip shadow mode, and it must say so.
  CHECK (shadow_status <> 'bootstrap' OR parent_version_id IS NULL),
  -- Approval requires a passed gate and a named human.
  CONSTRAINT approval_requires_gate CHECK (
    status NOT IN ('approved', 'canary', 'active')
    OR (approved_by IS NOT NULL AND shadow_status IN ('passed', 'bootstrap'))),
  -- Nothing unsigned can be deployed.
  CONSTRAINT deployment_requires_signature CHECK (
    status NOT IN ('canary', 'active') OR signature IS NOT NULL)
);
CREATE UNIQUE INDEX one_active_model_per_group
  ON model_versions (sensor_group) WHERE status = 'active';
CREATE UNIQUE INDEX one_bootstrap_model_per_group
  ON model_versions (sensor_group) WHERE shadow_status = 'bootstrap';
CREATE TRIGGER model_versions_touch BEFORE UPDATE ON model_versions
  FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

-- A model artifact never changes after registration; a new artifact is a new version.
CREATE FUNCTION model_artifact_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF (NEW.artifact_sha256, NEW.artifact_path, NEW.threshold_low, NEW.threshold_high,
      NEW.feature_schema)
     IS DISTINCT FROM
     (OLD.artifact_sha256, OLD.artifact_path, OLD.threshold_low, OLD.threshold_high,
      OLD.feature_schema) THEN
    RAISE EXCEPTION 'model % is immutable; register a new version', OLD.version;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER model_versions_immutable BEFORE UPDATE ON model_versions
  FOR EACH ROW EXECUTE FUNCTION model_artifact_immutable();

-- -------------------------------------------------------------------- acls
CREATE TABLE acls (
  acl_id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  sensor_group        text NOT NULL DEFAULT 'default',
  priority            integer NOT NULL CHECK (priority BETWEEN 1 AND 65535),
  name                text NOT NULL,
  enabled             boolean NOT NULL DEFAULT true,
  action              acl_action NOT NULL,
  direction           flow_direction,                      -- NULL = any
  protocol            smallint CHECK (protocol BETWEEN 0 AND 255),
  src_net             cidr,
  dst_net             cidr,
  src_ports           int4range CHECK (src_ports <@ int4range(0, 65536)),
  dst_ports           int4range CHECK (dst_ports <@ int4range(0, 65536)),
  expires_at          timestamptz,
  comment             text,
  created_by          text NOT NULL,
  updated_by          text NOT NULL,
  created_at          timestamptz NOT NULL DEFAULT now(),
  updated_at          timestamptz NOT NULL DEFAULT now(),
  -- Deferrable so the dashboard can swap priorities in one transaction.
  CONSTRAINT acls_priority_unique UNIQUE (sensor_group, priority)
    DEFERRABLE INITIALLY IMMEDIATE,
  CHECK (src_net IS NULL OR dst_net IS NULL OR family(src_net) = family(dst_net)),
  -- Ports only make sense for TCP, UDP and SCTP. COALESCE: a CHECK that yields
  -- NULL passes, so ports with a NULL protocol would otherwise slip through.
  CHECK ((src_ports IS NULL AND dst_ports IS NULL)
      OR COALESCE(protocol IN (6, 17, 132), false))
);
CREATE INDEX acls_render_idx ON acls (sensor_group, priority) WHERE enabled;
CREATE TRIGGER acls_touch BEFORE UPDATE ON acls
  FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

-- Hit counters live apart from policy, so counting never rewrites or audits a rule.
-- Sensors send cumulative values per boot, which makes retransmits harmless.
CREATE TABLE acl_hit_counters (
  acl_id              uuid NOT NULL REFERENCES acls ON DELETE CASCADE,
  sensor_id           uuid NOT NULL REFERENCES sensors ON DELETE CASCADE,
  boot_id             uuid NOT NULL,
  hit_packets         bigint NOT NULL CHECK (hit_packets >= 0),
  hit_bytes           bigint NOT NULL CHECK (hit_bytes >= 0),
  last_hit_at         timestamptz,
  PRIMARY KEY (acl_id, sensor_id, boot_id)
) WITH (fillfactor = 70);

CREATE VIEW acls_with_hits AS
SELECT a.*, COALESCE(h.hit_packets, 0) AS hit_packets,
       COALESCE(h.hit_bytes, 0) AS hit_bytes, h.last_hit_at
FROM acls a
LEFT JOIN LATERAL (
  SELECT sum(hit_packets)::bigint AS hit_packets, sum(hit_bytes)::bigint AS hit_bytes,
         max(last_hit_at) AS last_hit_at
  FROM acl_hit_counters c WHERE c.acl_id = a.acl_id
) h ON true;

CREATE TABLE acl_audit (
  audit_id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  acl_id              uuid NOT NULL,
  operation           text NOT NULL,
  actor               text NOT NULL,
  db_role             text NOT NULL DEFAULT session_user,
  old_row             jsonb,
  new_row             jsonb,
  changed_at          timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX acl_audit_acl_idx ON acl_audit (acl_id, changed_at DESC);

CREATE FUNCTION audit_acl() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ngfw, pg_catalog AS $$
BEGIN
  INSERT INTO acl_audit (acl_id, operation, actor, old_row, new_row)
  VALUES (
    CASE WHEN TG_OP = 'DELETE' THEN OLD.acl_id ELSE NEW.acl_id END,
    TG_OP,
    CASE WHEN TG_OP = 'DELETE'
         THEN COALESCE(NULLIF(current_setting('ngfw.actor', true), ''), 'unknown')
         ELSE NEW.updated_by END,
    CASE WHEN TG_OP <> 'INSERT' THEN to_jsonb(OLD) END,
    CASE WHEN TG_OP <> 'DELETE' THEN to_jsonb(NEW) END);
  RETURN NULL;
END $$;
CREATE TRIGGER acls_audit AFTER INSERT OR UPDATE OR DELETE ON acls
  FOR EACH ROW EXECUTE FUNCTION audit_acl();

-- ---------------------------------------------------------- signed_bundles
CREATE TABLE signed_bundles (
  bundle_id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  kind                bundle_kind NOT NULL,
  sensor_group        text NOT NULL,
  sequence            bigint NOT NULL CHECK (sequence > 0),
  model_version_id    uuid REFERENCES model_versions,
  manifest            bytea NOT NULL,                      -- exact signed bytes
  payload             bytea NOT NULL,
  payload_sha256      bytea NOT NULL,
  signature           bytea NOT NULL CHECK (octet_length(signature) = 64),
  signing_key_id      text NOT NULL,
  requested_by        text NOT NULL,
  created_at          timestamptz NOT NULL DEFAULT now(),
  UNIQUE (sensor_group, kind, sequence),
  CHECK (payload_sha256 = sha256(payload)),
  CHECK ((kind = 'model') = (model_version_id IS NOT NULL))
);
-- Wakes control-api, which holds the requests of waiting sensors.
CREATE FUNCTION announce_bundle() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_notify('ngfw_bundles', '');
  RETURN NULL;
END $$;
CREATE TRIGGER signed_bundles_announce AFTER INSERT ON signed_bundles
  FOR EACH STATEMENT EXECUTE FUNCTION announce_bundle();

-- ------------------------------------------------------ active_connections
-- Live state only, rebuilt from sensor snapshots within seconds. UNLOGGED avoids
-- WAL traffic; the table is emptied after a database crash, which is acceptable.
CREATE UNLOGGED TABLE active_connections (
  sensor_id           uuid NOT NULL,
  flow_uid            uuid NOT NULL,
  community_id        text NOT NULL,
  direction           flow_direction NOT NULL,
  protocol            smallint NOT NULL,
  src_ip              inet NOT NULL,
  src_port            integer NOT NULL CHECK (src_port BETWEEN 0 AND 65535),
  dst_ip              inet NOT NULL,
  dst_port            integer NOT NULL CHECK (dst_port BETWEEN 0 AND 65535),
  tcp_state           text,
  sni                 text,
  ja4                 text,
  verdict             flow_verdict,                        -- NULL = undecided
  tier1_score         integer,
  acl_id              uuid,
  bytes_out           bigint NOT NULL DEFAULT 0,
  bytes_in            bigint NOT NULL DEFAULT 0,
  packets_out         bigint NOT NULL DEFAULT 0,
  packets_in          bigint NOT NULL DEFAULT 0,
  started_at          timestamptz NOT NULL,
  last_seen_at        timestamptz NOT NULL,
  PRIMARY KEY (sensor_id, flow_uid)
) WITH (fillfactor = 60, autovacuum_vacuum_scale_factor = 0.05);
CREATE INDEX active_connections_started_idx ON active_connections (started_at);

CREATE VIEW persistent_connections AS
SELECT *, now() - started_at AS duration
FROM active_connections
WHERE started_at < now() - interval '10 minutes'
  AND last_seen_at > now() - interval '30 seconds';

-- ---------------------------------------------------------- flow_decisions
-- One row per completed or checkpointed flow, whatever the verdict. Benign rows are
-- required: without them false negatives and true negatives cannot be counted.
CREATE TABLE flow_decisions (
  flow_started_at     timestamptz NOT NULL,
  flow_uid            uuid NOT NULL,                       -- generated by the sensor
  sensor_id           uuid NOT NULL,
  sensor_group        text NOT NULL,
  model_version_id    uuid NOT NULL,
  community_id        text NOT NULL,
  direction           flow_direction NOT NULL,
  protocol            smallint NOT NULL,
  src_ip              inet NOT NULL,
  src_port            integer NOT NULL,
  dst_ip              inet NOT NULL,
  dst_port            integer NOT NULL,
  bytes_total         bigint NOT NULL DEFAULT 0,
  packets_total       bigint NOT NULL DEFAULT 0,
  flow_ended_at       timestamptz,
  tier1_verdict       flow_verdict NOT NULL,
  tier1_score         integer NOT NULL,
  tier1_latency_us    integer NOT NULL,
  final_verdict       flow_verdict NOT NULL,               -- what was enforced in the end
  edr_covered         boolean NOT NULL,                    -- inside host has a live EDR agent
  review_sampled      boolean NOT NULL DEFAULT false,      -- random pick, not analyst choice
  features            bytea,                               -- all non-benign + 5% of benign
  PRIMARY KEY (flow_started_at, flow_uid)
) PARTITION BY RANGE (flow_started_at);
CREATE INDEX flow_decisions_tuple_idx
  ON flow_decisions (src_ip, dst_ip, flow_started_at);

CREATE FUNCTION create_flow_partitions(p_days_ahead integer DEFAULT 3) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ngfw, pg_catalog AS $$
DECLARE d date;
BEGIN
  FOR d IN SELECT generate_series((now() AT TIME ZONE 'UTC')::date - 1,
                                  (now() AT TIME ZONE 'UTC')::date + p_days_ahead,
                                  interval '1 day')::date LOOP
    EXECUTE format(
      'CREATE TABLE IF NOT EXISTS ngfw.%I PARTITION OF ngfw.flow_decisions
         FOR VALUES FROM (%L) TO (%L)',
      'flow_decisions_' || to_char(d, 'YYYYMMDD'),
      d::text || ' 00:00:00+00', (d + 1)::text || ' 00:00:00+00');
  END LOOP;
END $$;

-- Must stay above the 72 h maturation window plus the longest expected EDR delay.
CREATE FUNCTION drop_flow_partitions(p_keep_days integer DEFAULT 7) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ngfw, pg_catalog AS $$
DECLARE t text; n integer := 0;
BEGIN
  IF p_keep_days < 5 THEN
    RAISE EXCEPTION 'keep at least 5 days: metrics mature after 72 hours';
  END IF;
  FOR t IN
    SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
    WHERE i.inhparent = 'ngfw.flow_decisions'::regclass
      AND to_date(right(c.relname, 8), 'YYYYMMDD')
          < (now() AT TIME ZONE 'UTC')::date - p_keep_days
  LOOP
    EXECUTE format('DROP TABLE ngfw.%I', t);
    n := n + 1;
  END LOOP;
  RETURN n;
END $$;

SELECT create_flow_partitions();

-- ------------------------------------------------------- suspicious_events
-- Flow columns are copied, not referenced: triage history outlives flow partitions.
CREATE TABLE suspicious_events (
  event_id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  flow_started_at     timestamptz NOT NULL,
  flow_uid            uuid NOT NULL,
  sensor_id           uuid NOT NULL REFERENCES sensors,
  model_version_id    uuid NOT NULL REFERENCES model_versions,
  community_id        text NOT NULL,
  direction           flow_direction NOT NULL,
  protocol            smallint NOT NULL,
  src_ip              inet NOT NULL,
  src_port            integer NOT NULL CHECK (src_port BETWEEN 0 AND 65535),
  dst_ip              inet NOT NULL,
  dst_port            integer NOT NULL CHECK (dst_port BETWEEN 0 AND 65535),
  sni                 text CHECK (length(sni) <= 255),
  ja4                 text CHECK (length(ja4) <= 64),

  tier1_verdict       flow_verdict NOT NULL,
  tier1_score         integer NOT NULL,
  tier1_confidence    real NOT NULL CHECK (tier1_confidence BETWEEN 0 AND 1),
  top_features        jsonb NOT NULL DEFAULT '[]',

  dpi_status          dpi_status NOT NULL DEFAULT 'pending',
  dpi_findings        jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(dpi_findings) = 'array'),
  dpi_completed_at    timestamptz,

  -- Path relative to the PCAP volume root. Packet bytes never enter the database.
  pcap_path           text CHECK (pcap_path ~ '^[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*\.pcap(\.zst)?$'),
  pcap_sha256         bytea CHECK (octet_length(pcap_sha256) = 32),
  pcap_bytes          bigint CHECK (pcap_bytes BETWEEN 0 AND 1048576),
  pcap_expires_at     timestamptz,
  pcap_deleted_at     timestamptz,

  triage_status       triage_status NOT NULL DEFAULT 'open',
  triage_malicious    boolean,                             -- NULL when resolved = inconclusive
  triaged_by          text,
  triaged_at          timestamptz,
  triage_notes        text,
  created_at          timestamptz NOT NULL DEFAULT now(),
  updated_at          timestamptz NOT NULL DEFAULT now(),

  UNIQUE (flow_started_at, flow_uid),                      -- idempotent sensor retries
  CHECK (pcap_path IS NULL OR (pcap_sha256 IS NOT NULL AND pcap_bytes IS NOT NULL
                               AND pcap_expires_at IS NOT NULL)),
  CHECK (triage_status <> 'resolved' OR (triaged_by IS NOT NULL AND triaged_at IS NOT NULL)),
  CHECK (triage_malicious IS NULL OR triage_status = 'resolved')
);
CREATE INDEX suspicious_events_queue_idx ON suspicious_events (tier1_score DESC, created_at)
  WHERE triage_status = 'open';
CREATE INDEX suspicious_events_created_idx ON suspicious_events (created_at DESC);
CREATE INDEX suspicious_events_src_idx ON suspicious_events (src_ip, created_at DESC);
CREATE INDEX suspicious_events_dst_idx ON suspicious_events (dst_ip, created_at DESC);
CREATE INDEX suspicious_events_pcap_ttl_idx ON suspicious_events (pcap_expires_at)
  WHERE pcap_path IS NOT NULL AND pcap_deleted_at IS NULL;
CREATE TRIGGER suspicious_events_touch BEFORE UPDATE ON suspicious_events
  FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

-- --------------------------------------------------- edr_siem_correlations
CREATE TABLE edr_siem_correlations (
  correlation_id      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  source              text NOT NULL,                       -- 'wazuh', 'crowdstrike', ...
  source_kind         label_source NOT NULL CHECK (source_kind IN ('edr', 'siem')),
  -- Vendor event ID if there is one, otherwise a hash of alert ID + alert version.
  idempotency_key     text NOT NULL CHECK (length(idempotency_key) BETWEEN 8 AND 200),
  external_alert_id   text NOT NULL,
  external_version    integer NOT NULL DEFAULT 1 CHECK (external_version > 0),
  disposition         alert_disposition NOT NULL,
  severity            smallint NOT NULL CHECK (severity BETWEEN 0 AND 100),
  observed_at         timestamptz NOT NULL,
  received_at         timestamptz NOT NULL DEFAULT now(),
  host_ip             inet NOT NULL,
  host_port           integer CHECK (host_port BETWEEN 0 AND 65535),
  remote_ip           inet,
  remote_port         integer CHECK (remote_port BETWEEN 0 AND 65535),
  protocol            smallint,
  mitre_techniques    text[] NOT NULL DEFAULT '{}',
  match_quality       match_quality NOT NULL DEFAULT 'none',
  matched_flows       integer NOT NULL DEFAULT 0,
  raw_payload         jsonb NOT NULL,
  CONSTRAINT edr_siem_idempotency UNIQUE (source, idempotency_key)
);
CREATE INDEX edr_siem_alert_idx
  ON edr_siem_correlations (source, external_alert_id, external_version DESC);
CREATE INDEX edr_siem_host_idx ON edr_siem_correlations (host_ip, observed_at DESC);
CREATE INDEX edr_siem_review_idx ON edr_siem_correlations (received_at)
  WHERE match_quality = 'host_remote';

-- ------------------------------------------------------------- flow_labels
-- Each source holds at most one opinion per reference, so replays overwrite nothing.
CREATE TABLE flow_labels (
  flow_started_at     timestamptz NOT NULL,
  flow_uid            uuid NOT NULL,
  source              label_source NOT NULL,
  source_ref          text NOT NULL,
  source_version      integer NOT NULL DEFAULT 1,
  is_malicious        boolean,                             -- NULL = opinion withdrawn
  created_by          text NOT NULL,
  updated_at          timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (flow_started_at, flow_uid, source, source_ref)
);

-- Human beats EDR beats SIEM beats DPI. Within one source, malicious wins.
CREATE VIEW effective_labels AS
SELECT DISTINCT ON (flow_started_at, flow_uid)
       flow_started_at, flow_uid, is_malicious, source
FROM flow_labels
WHERE is_malicious IS NOT NULL
ORDER BY flow_started_at, flow_uid, source DESC, is_malicious DESC;

-- -------------------------------------------------------------- job_queue
CREATE TABLE job_queue (
  job_id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  topic               text NOT NULL,
  dedup_key           text NOT NULL,
  priority            smallint NOT NULL DEFAULT 0,         -- higher runs first
  payload             jsonb NOT NULL,
  attempts            smallint NOT NULL DEFAULT 0,
  max_attempts        smallint NOT NULL DEFAULT 5,
  available_at        timestamptz NOT NULL DEFAULT now(),  -- also the lease expiry
  created_at          timestamptz NOT NULL DEFAULT now(),
  UNIQUE (topic, dedup_key)
) WITH (fillfactor = 70, autovacuum_vacuum_scale_factor = 0.02);
CREATE INDEX job_queue_ready_idx
  ON job_queue (topic, priority DESC, available_at, created_at);

CREATE FUNCTION lease_jobs(p_topic text, p_max integer, p_lease interval)
RETURNS SETOF job_queue LANGUAGE sql AS $$
  UPDATE ngfw.job_queue q
     SET available_at = now() + p_lease, attempts = q.attempts + 1
   WHERE q.job_id IN (
     SELECT job_id FROM ngfw.job_queue
      WHERE topic = p_topic AND available_at <= now() AND attempts < max_attempts
      ORDER BY priority DESC, available_at, created_at
      LIMIT p_max FOR UPDATE SKIP LOCKED)
  RETURNING q.*;
$$;

-- Bounded queue: remove the oldest jobs of the lowest priority and record the loss.
-- Called by one scheduler every second, not on each insert.
CREATE FUNCTION shed_dpi_jobs(p_max_depth integer DEFAULT 50000) RETURNS integer
LANGUAGE plpgsql AS $$
DECLARE excess integer; n integer := 0;
BEGIN
  SELECT count(*) - p_max_depth INTO excess FROM ngfw.job_queue WHERE topic = 'dpi';
  IF excess <= 0 THEN RETURN 0; END IF;
  WITH victims AS (
    SELECT job_id FROM ngfw.job_queue
     WHERE topic = 'dpi' AND available_at <= now()
     ORDER BY priority, created_at LIMIT excess FOR UPDATE SKIP LOCKED
  ), gone AS (
    DELETE FROM ngfw.job_queue q USING victims v WHERE q.job_id = v.job_id
    RETURNING (q.payload->>'event_id')::uuid AS event_id
  ), marked AS (
    UPDATE ngfw.suspicious_events e SET dpi_status = 'shed'
      FROM gone WHERE e.event_id = gone.event_id AND e.dpi_status = 'pending'
    RETURNING 1
  )
  SELECT count(*) INTO n FROM gone;
  RETURN n;
END $$;

-- -------------------------------------------------- classification_metrics
CREATE TABLE classification_metrics (
  bucket_start        timestamptz NOT NULL,                -- one hour
  sensor_group        text NOT NULL,
  model_version_id    uuid NOT NULL REFERENCES model_versions,
  scope               metric_scope NOT NULL,

  tp                  bigint NOT NULL CHECK (tp >= 0),     -- observed counts
  fp                  bigint NOT NULL CHECK (fp >= 0),
  tn                  bigint NOT NULL CHECK (tn >= 0),     -- includes presumed TN
  fn                  bigint NOT NULL CHECK (fn >= 0),
  tn_presumed         bigint NOT NULL CHECK (tn_presumed BETWEEN 0 AND tn),
  unlabeled_positive  bigint NOT NULL CHECK (unlabeled_positive >= 0),
  excluded_uncovered  bigint NOT NULL CHECK (excluded_uncovered >= 0),

  -- Observed + unlabelled positives split by the precision of the RANDOM sample.
  tp_est              double precision NOT NULL,
  fp_est              double precision NOT NULL,
  sample_size         bigint NOT NULL,                     -- 0 = nothing extrapolated

  precision_score     double precision GENERATED ALWAYS AS
                        (tp_est / NULLIF(tp_est + fp_est, 0)) STORED,
  recall_score        double precision GENERATED ALWAYS AS
                        (tp_est / NULLIF(tp_est + fn, 0)) STORED,
  f1_score            double precision GENERATED ALWAYS AS
                        (2 * tp_est / NULLIF(2 * tp_est + fp_est + fn, 0)) STORED,
  false_positive_rate double precision GENERATED ALWAYS AS
                        (fp_est / NULLIF(fp_est + tn, 0)) STORED,
  computed_at         timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (bucket_start, sensor_group, model_version_id, scope)
);
CREATE INDEX classification_metrics_model_idx
  ON classification_metrics (model_version_id, scope, bucket_start DESC);

-- Recomputes one hour from scratch. Running it twice gives the same result.
CREATE FUNCTION refresh_classification_metrics(p_bucket timestamptz) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ngfw, pg_catalog AS $$
DECLARE b timestamptz := date_trunc('hour', p_bucket, 'UTC'); n integer;
BEGIN
  IF b + interval '1 hour' > now() - interval '72 hours' THEN
    RAISE EXCEPTION 'bucket % has not matured (72 h window)', b;
  END IF;
  -- Never overwrite history with zeros after the raw flows have been dropped.
  IF to_regclass('ngfw.flow_decisions_' || to_char(b AT TIME ZONE 'UTC', 'YYYYMMDD')) IS NULL THEN
    RAISE EXCEPTION 'raw flows for % are gone; metrics are final', b;
  END IF;

  DELETE FROM classification_metrics WHERE bucket_start = b;
  INSERT INTO classification_metrics (
    bucket_start, sensor_group, model_version_id, scope, tp, fp, tn, fn, tn_presumed,
    unlabeled_positive, excluded_uncovered, tp_est, fp_est, sample_size)
  WITH flows AS (
    SELECT f.sensor_group, f.model_version_id, s.scope, f.edr_covered, f.review_sampled,
           l.is_malicious AS truth, l.source AS truth_source,
           CASE s.scope WHEN 'tier1_block'  THEN f.tier1_verdict = 'malicious'
                        WHEN 'tier1_detect' THEN f.tier1_verdict <> 'benign'
                        ELSE f.final_verdict = 'malicious' END AS positive
    FROM flow_decisions f
    CROSS JOIN unnest(enum_range(NULL::metric_scope)) AS s(scope)
    LEFT JOIN effective_labels l USING (flow_started_at, flow_uid)
    WHERE f.flow_started_at >= b AND f.flow_started_at < b + interval '1 hour'
  ), c AS (
    SELECT sensor_group, model_version_id, scope,
      count(*) FILTER (WHERE edr_covered AND positive AND truth)                  AS tp,
      count(*) FILTER (WHERE edr_covered AND positive AND NOT truth)              AS fp,
      count(*) FILTER (WHERE edr_covered AND NOT positive AND truth IS NOT TRUE)  AS tn,
      count(*) FILTER (WHERE edr_covered AND NOT positive AND truth)              AS fn,
      count(*) FILTER (WHERE edr_covered AND NOT positive AND truth IS NULL)      AS tn_presumed,
      count(*) FILTER (WHERE edr_covered AND positive AND truth IS NULL)          AS unlabeled,
      count(*) FILTER (WHERE NOT edr_covered)                                     AS excluded,
      count(*) FILTER (WHERE edr_covered AND positive AND review_sampled
                         AND truth_source = 'hitl')                               AS sampled,
      count(*) FILTER (WHERE edr_covered AND positive AND review_sampled
                         AND truth_source = 'hitl' AND truth)                     AS sampled_tp
    FROM flows GROUP BY 1, 2, 3
  )
  SELECT b, sensor_group, model_version_id, scope, tp, fp, tn, fn, tn_presumed, unlabeled,
         excluded,
         tp + COALESCE(unlabeled * sampled_tp::float8 / NULLIF(sampled, 0), 0),
         fp + COALESCE(unlabeled * (sampled - sampled_tp)::float8 / NULLIF(sampled, 0), 0),
         sampled
  FROM c;
  GET DIAGNOSTICS n = ROW_COUNT;
  RETURN n;
END $$;

-- ------------------------------------------------------- webhook ingestion
-- Returns true for a new event, false for a duplicate. Everything is one transaction.
CREATE FUNCTION ingest_correlation(
  p_source text, p_source_kind label_source, p_idempotency_key text,
  p_alert_id text, p_alert_version integer, p_disposition alert_disposition,
  p_severity smallint, p_observed_at timestamptz,
  p_host_ip inet, p_host_port integer, p_remote_ip inet, p_remote_port integer,
  p_protocol smallint, p_mitre text[], p_raw jsonb
) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = ngfw, pg_catalog AS $$
DECLARE cid uuid; q match_quality := 'none'; hits flow_match[]; latest timestamptz;
BEGIN
  INSERT INTO edr_siem_correlations (
    source, source_kind, idempotency_key, external_alert_id, external_version, disposition,
    severity, observed_at, host_ip, host_port, remote_ip, remote_port, protocol,
    mitre_techniques, raw_payload)
  VALUES (p_source, p_source_kind, p_idempotency_key, p_alert_id, p_alert_version,
    p_disposition, p_severity, p_observed_at, p_host_ip, p_host_port, p_remote_ip,
    p_remote_port, p_protocol, COALESCE(p_mitre, '{}'), p_raw)
  ON CONFLICT ON CONSTRAINT edr_siem_idempotency DO NOTHING
  RETURNING correlation_id INTO cid;
  IF cid IS NULL THEN RETURN false; END IF;

  SELECT array_agg(ROW(f.flow_started_at, f.flow_uid,
         COALESCE((f.protocol = p_protocol
           AND ((f.src_ip = p_host_ip AND f.src_port = p_host_port AND f.dst_port = p_remote_port)
             OR (f.dst_ip = p_host_ip AND f.dst_port = p_host_port AND f.src_port = p_remote_port))),
           false))::flow_match)
  INTO hits
  FROM flow_decisions f
  WHERE f.flow_started_at BETWEEN p_observed_at - interval '24 hours'
                              AND p_observed_at + interval '5 minutes'
    AND ((f.src_ip = p_host_ip AND f.dst_ip = p_remote_ip)
      OR (f.src_ip = p_remote_ip AND f.dst_ip = p_host_ip));

  -- Ports are reused: among 5-tuple matches keep only the latest flow.
  SELECT max(h.flow_started_at) INTO latest FROM unnest(hits) h WHERE h.exact;
  IF latest IS NOT NULL THEN
    q := 'five_tuple';
    SELECT array_agg(h::flow_match) INTO hits
      FROM unnest(hits) h WHERE h.exact AND h.flow_started_at = latest;
    INSERT INTO flow_labels AS l (flow_started_at, flow_uid, source, source_ref,
                                  source_version, is_malicious, created_by)
    SELECT flow_started_at, flow_uid, p_source_kind, p_source || ':' || p_alert_id,
           p_alert_version,
           CASE p_disposition WHEN 'true_positive' THEN true
                              WHEN 'false_positive' THEN false END,
           p_source
    FROM unnest(hits)
    ON CONFLICT (flow_started_at, flow_uid, source, source_ref) DO UPDATE
      SET is_malicious = EXCLUDED.is_malicious, source_version = EXCLUDED.source_version,
          updated_at = now()
      WHERE l.source_version < EXCLUDED.source_version;     -- ignore late, older versions
    -- Late evidence for an already matured hour: ask for a recompute.
    INSERT INTO job_queue (topic, dedup_key, payload)
    SELECT DISTINCT 'metrics.refresh', date_trunc('hour', flow_started_at, 'UTC')::text,
           jsonb_build_object('bucket', date_trunc('hour', flow_started_at, 'UTC'))
    FROM unnest(hits) WHERE flow_started_at < now() - interval '73 hours'
    ON CONFLICT (topic, dedup_key) DO UPDATE SET available_at = now(), attempts = 0;
  ELSIF hits IS NOT NULL THEN
    q := 'host_remote';                                     -- human review, no label
  END IF;

  UPDATE edr_siem_correlations
     SET match_quality = q, matched_flows = COALESCE(cardinality(hits), 0)
   WHERE correlation_id = cid;
  RETURN true;
END $$;

-- --------------------------------------------- model activation, rollback
CREATE FUNCTION start_shadow(p_model uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ngfw, pg_catalog AS $$
BEGIN
  UPDATE model_versions SET status = 'shadow', shadow_status = 'running',
         shadow_started_at = now()
   WHERE model_version_id = p_model AND status = 'candidate';
  IF NOT FOUND THEN RAISE EXCEPTION 'model % is not a candidate', p_model; END IF;
END $$;

CREATE FUNCTION reject_model(p_model uuid, p_reason text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ngfw, pg_catalog AS $$
BEGIN
  UPDATE model_versions SET status = 'rejected', shadow_status = 'failed',
         shadow_ended_at = now(), status_reason = p_reason
   WHERE model_version_id = p_model AND status IN ('candidate', 'shadow');
  IF NOT FOUND THEN RAISE EXCEPTION 'model % cannot be rejected now', p_model; END IF;
END $$;

CREATE FUNCTION activate_model(p_model uuid, p_actor text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ngfw, pg_catalog AS $$
DECLARE m model_versions;
BEGIN
  SELECT * INTO m FROM model_versions WHERE model_version_id = p_model;
  IF NOT FOUND THEN RAISE EXCEPTION 'unknown model %', p_model; END IF;
  PERFORM pg_advisory_xact_lock(hashtext('model:' || m.sensor_group));
  SELECT * INTO m FROM model_versions WHERE model_version_id = p_model FOR UPDATE;
  IF m.status NOT IN ('approved', 'canary') THEN
    RAISE EXCEPTION 'model % is %, expected approved or canary', m.version, m.status;
  END IF;
  UPDATE model_versions SET status = 'retired', retired_at = now()
   WHERE sensor_group = m.sensor_group AND status = 'active';
  UPDATE model_versions SET status = 'active', activated_at = now(),
         status_reason = 'activated by ' || p_actor
   WHERE model_version_id = p_model;
END $$;

-- One-click rollback. The sensors only accept rising sequence numbers, so the old
-- model is re-signed in a NEW bundle; the signer does so when it sees the change.
CREATE FUNCTION rollback_model(p_group text, p_actor text, p_reason text) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ngfw, pg_catalog AS $$
DECLARE cur uuid; prev uuid;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('model:' || p_group));
  SELECT model_version_id INTO cur FROM model_versions
   WHERE sensor_group = p_group AND status = 'active';
  SELECT model_version_id INTO prev FROM model_versions
   WHERE sensor_group = p_group AND status = 'retired'
   ORDER BY activated_at DESC LIMIT 1;
  IF cur IS NULL OR prev IS NULL THEN
    RAISE EXCEPTION 'group % has no previous model to roll back to', p_group;
  END IF;
  UPDATE model_versions SET status = 'rolled_back', retired_at = now(),
         status_reason = p_reason || ' (by ' || p_actor || ')'
   WHERE model_version_id = cur;
  UPDATE model_versions SET status = 'active', activated_at = now(), retired_at = NULL,
         status_reason = 'restored by rollback (by ' || p_actor || ')'
   WHERE model_version_id = prev;
  RETURN prev;
END $$;

-- ---------------------------------------------------------- least privilege
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA ngfw FROM PUBLIC;
GRANT USAGE ON SCHEMA ngfw TO ngfw_api, ngfw_dpi, ngfw_ml, ngfw_signer;
-- ngfw_alert intentionally gets nothing here; see alerting.sql.

GRANT SELECT ON ALL TABLES IN SCHEMA ngfw TO ngfw_api;
GRANT INSERT, UPDATE, DELETE ON acls, active_connections, job_queue TO ngfw_api;
GRANT INSERT, UPDATE ON sensors, acl_hit_counters, flow_decisions, suspicious_events,
  flow_labels TO ngfw_api;
GRANT UPDATE (status, approved_by, approved_at, status_reason) ON model_versions TO ngfw_api;
GRANT EXECUTE ON FUNCTION ingest_correlation, activate_model, rollback_model, reject_model,
  refresh_classification_metrics, create_flow_partitions, drop_flow_partitions,
  lease_jobs, shed_dpi_jobs TO ngfw_api;

GRANT SELECT ON suspicious_events TO ngfw_dpi;
GRANT UPDATE (dpi_status, dpi_findings, dpi_completed_at, pcap_path, pcap_sha256, pcap_bytes,
  pcap_expires_at, pcap_deleted_at) ON suspicious_events TO ngfw_dpi;
GRANT SELECT, UPDATE, DELETE ON job_queue TO ngfw_dpi;
GRANT SELECT, INSERT ON flow_labels TO ngfw_dpi;
GRANT EXECUTE ON FUNCTION lease_jobs, shed_dpi_jobs TO ngfw_dpi;

GRANT SELECT ON flow_decisions, flow_labels, effective_labels, suspicious_events,
  model_versions, classification_metrics TO ngfw_ml;
-- Column-limited INSERT: status, approval and signature are out of the trainer's reach.
GRANT INSERT (sensor_group, version, parent_version_id, artifact_path, artifact_bytes,
  artifact_sha256, feature_schema, threshold_low, threshold_high, training_data_from,
  training_data_to, training_rows, training_params, golden_dataset_id, golden_metrics,
  shadow_status) ON model_versions TO ngfw_ml;
GRANT EXECUTE ON FUNCTION start_shadow, reject_model TO ngfw_ml;
-- The trainer records evidence but can neither approve nor sign its own model.
GRANT UPDATE (shadow_status, shadow_started_at, shadow_ended_at, shadow_flows,
  shadow_disagreements, shadow_metrics, golden_metrics) ON model_versions TO ngfw_ml;

GRANT SELECT ON model_versions, acls, signed_bundles TO ngfw_signer;
GRANT INSERT ON signed_bundles TO ngfw_signer;
GRANT UPDATE (signature, signing_key_id, signed_at) ON model_versions TO ngfw_signer;

COMMIT;
