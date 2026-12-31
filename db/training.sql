-- Feature vectors, training data, and the progress of candidates. Apply after ml.sql.
BEGIN;
SET LOCAL search_path = ngfw, pg_catalog;

-- Without a model, flows are stored too: the first model is trained from them.
ALTER TABLE flow_decisions
  ALTER model_version_id DROP NOT NULL, ALTER tier1_verdict DROP NOT NULL,
  ALTER tier1_score DROP NOT NULL, ALTER tier1_latency_us DROP NOT NULL,
  ALTER final_verdict DROP NOT NULL,
  ADD CHECK ((model_version_id IS NULL) = (tier1_verdict IS NULL)),
  -- Up to 6 vectors of schema 1, each of 32 little-endian 32-bit integers.
  ADD CHECK (octet_length(features) BETWEEN 128 AND 768 AND octet_length(features) % 128 = 0);

-- There is nothing to measure about flows that no model has judged.
CREATE FUNCTION skip_row() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$;
CREATE TRIGGER classification_metrics_need_model BEFORE INSERT ON classification_metrics
  FOR EACH ROW WHEN (NEW.model_version_id IS NULL) EXECUTE FUNCTION skip_row();

-- --------------------------------------------------------------- flow reports
-- One report per flow and call; repeating a report changes nothing. Ages instead of times,
-- because the clock of a router can be wrong. The start is fixed by the first report.
CREATE OR REPLACE FUNCTION ingest_flows(p_sensor uuid, p_flows jsonb) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = ngfw, pg_catalog AS $$
  WITH sent AS MATERIALIZED (
    SELECT DISTINCT ON (r.uid) r.*, s.sensor_group, m.model_version_id,
           COALESCE(a.started_at, now() - make_interval(secs => r.age_s)) AS started_at,
           CASE WHEN r.ended THEN now() - make_interval(secs => r.idle_s) END AS ended_at
    FROM jsonb_to_recordset(p_flows) AS r(
           uid uuid, community_id text, direction flow_direction, protocol smallint,
           src_ip inet, src_port integer, dst_ip inet, dst_port integer,
           verdict flow_verdict, score integer, latency_us integer, model text, ended boolean,
           bytes_out bigint, bytes_in bigint, packets_out bigint, packets_in bigint,
           age_s float8, idle_s float8, vectors text)
    JOIN sensors s ON s.sensor_id = p_sensor
    LEFT JOIN active_connections a ON a.sensor_id = p_sensor AND a.flow_uid = r.uid
    LEFT JOIN LATERAL (
      SELECT v.model_version_id FROM model_versions v
       WHERE v.sensor_group = s.sensor_group AND v.artifact_sha256 = decode(r.model, 'hex')
       ORDER BY v.status = 'active' DESC, v.created_at DESC LIMIT 1) m ON true
  ), live AS (
    INSERT INTO active_connections AS c (sensor_id, flow_uid, community_id, direction, protocol,
      src_ip, src_port, dst_ip, dst_port, verdict, tier1_score, bytes_out, bytes_in,
      packets_out, packets_in, started_at, last_seen_at, ended_at)
    SELECT p_sensor, uid, community_id, direction, protocol, src_ip, src_port, dst_ip, dst_port,
           verdict, score, bytes_out, bytes_in, packets_out, packets_in, started_at, now(), ended_at
    FROM sent
    ON CONFLICT (sensor_id, flow_uid) DO UPDATE SET
      verdict = EXCLUDED.verdict, tier1_score = EXCLUDED.tier1_score,
      bytes_out = EXCLUDED.bytes_out, bytes_in = EXCLUDED.bytes_in,
      packets_out = EXCLUDED.packets_out, packets_in = EXCLUDED.packets_in,
      last_seen_at = now(), ended_at = EXCLUDED.ended_at
  ), decided AS (
    INSERT INTO flow_decisions AS d (flow_started_at, flow_uid, sensor_id, sensor_group,
      model_version_id, community_id, direction, protocol, src_ip, src_port, dst_ip, dst_port,
      bytes_total, packets_total, flow_ended_at, tier1_verdict, tier1_score, tier1_latency_us,
      final_verdict, edr_covered, features)
    SELECT started_at, uid, p_sensor, sensor_group, model_version_id, community_id, direction,
           protocol, src_ip, src_port, dst_ip, dst_port, bytes_out + bytes_in,
           packets_out + packets_in, ended_at, verdict,
           CASE WHEN verdict IS NOT NULL THEN score END,
           CASE WHEN verdict IS NOT NULL THEN latency_us END, verdict, false, decode(vectors, 'hex')
    FROM sent
    -- Without a partition for its first day, a flow that is days old is left out.
    WHERE (verdict IS NULL OR model_version_id IS NOT NULL)
      AND to_regclass('ngfw.flow_decisions_' || to_char(started_at AT TIME ZONE 'UTC', 'YYYYMMDD')) IS NOT NULL
    ON CONFLICT (flow_started_at, flow_uid) DO UPDATE SET
      -- A flow keeps its verdict if the model stops later.
      model_version_id = COALESCE(EXCLUDED.model_version_id, d.model_version_id),
      bytes_total = EXCLUDED.bytes_total,
      packets_total = EXCLUDED.packets_total, flow_ended_at = EXCLUDED.flow_ended_at,
      tier1_verdict = COALESCE(EXCLUDED.tier1_verdict, d.tier1_verdict),
      tier1_score = COALESCE(EXCLUDED.tier1_score, d.tier1_score),
      tier1_latency_us = COALESCE(EXCLUDED.tier1_latency_us, d.tier1_latency_us),
      final_verdict = COALESCE(EXCLUDED.final_verdict, d.final_verdict),
      features = COALESCE(EXCLUDED.features, d.features)
      WHERE d.sensor_id = EXCLUDED.sensor_id
  )
  INSERT INTO suspicious_events AS e (flow_started_at, flow_uid, sensor_id, model_version_id,
    community_id, direction, protocol, src_ip, src_port, dst_ip, dst_port, tier1_verdict,
    tier1_score, tier1_confidence)
  SELECT started_at, uid, p_sensor, model_version_id, community_id, direction, protocol, src_ip,
         src_port, dst_ip, dst_port, verdict, score, score / 65536.0
  FROM sent WHERE verdict = 'suspicious'
  ON CONFLICT (flow_started_at, flow_uid) DO UPDATE SET   -- DPI was first
    model_version_id = EXCLUDED.model_version_id, tier1_verdict = EXCLUDED.tier1_verdict,
    tier1_score = EXCLUDED.tier1_score, tier1_confidence = EXCLUDED.tier1_confidence
    WHERE e.tier1_verdict IS NULL AND e.sensor_id = EXCLUDED.sensor_id;
$$;

-- ------------------------------------------------------------- training data
-- Outlives the flows, and has no addresses. Labels stay in flow_labels, so that late ones
-- and corrections count.
CREATE TABLE training_flows (
  flow_started_at     timestamptz NOT NULL,
  flow_uid            uuid NOT NULL,
  sensor_group        text NOT NULL,
  features            bytea NOT NULL,
  -- For how many flows it stands, if nobody has labelled it.
  weight              real NOT NULL CHECK (weight >= 1),
  -- Passed, on a watched host: harmless if nobody has labelled it. A blocked flow never is.
  silent              boolean NOT NULL,
  PRIMARY KEY (flow_started_at, flow_uid)
);
ALTER TABLE ml_hours ADD harvested_at timestamptz;

-- A label can come at any time, so its flow is kept at once.
CREATE FUNCTION keep_labelled() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ngfw, pg_catalog AS $$
BEGIN
  INSERT INTO training_flows (flow_started_at, flow_uid, sensor_group, features, weight, silent)
  SELECT flow_started_at, flow_uid, sensor_group, features, 1,
         edr_covered AND tier1_verdict IS DISTINCT FROM 'malicious'
  FROM flow_decisions
  WHERE flow_started_at = NEW.flow_started_at AND flow_uid = NEW.flow_uid AND features IS NOT NULL
  ON CONFLICT DO NOTHING;
  RETURN NULL;
END $$;
CREATE TRIGGER flow_labels_keep AFTER INSERT OR UPDATE ON flow_labels
  FOR EACH ROW WHEN (NEW.is_malicious IS NOT NULL) EXECUTE FUNCTION keep_labelled();

CREATE FUNCTION hours_to_harvest() RETURNS SETOF timestamptz
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = ngfw, pg_catalog AS $$
  SELECT b
  FROM generate_series(date_trunc('hour', now() - interval '9 days', 'UTC'), now() - interval '73 hours', interval '1 hour') b
  LEFT JOIN ml_hours h ON h.bucket_start = b
  WHERE h.harvested_at IS NULL
    AND to_regclass('ngfw.flow_decisions_' || to_char(b AT TIME ZONE 'UTC', 'YYYYMMDD')) IS NOT NULL
  ORDER BY b
$$;

-- Keeps the labelled flows of an hour, and of the silent ones a random sample per group. By
-- then labels have had 72 h to arrive.
CREATE FUNCTION harvest_hour(p_bucket timestamptz, p_sample integer DEFAULT 1000) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ngfw, pg_catalog AS $$
DECLARE n integer;
BEGIN
  INSERT INTO training_flows AS t (flow_started_at, flow_uid, sensor_group, features, weight, silent)
  SELECT flow_started_at, flow_uid, sensor_group, features,
         CASE WHEN labelled THEN 1 ELSE greatest(total::real / p_sample, 1) END, quiet
  FROM (
    SELECT f.*, f.edr_covered AND f.tier1_verdict IS DISTINCT FROM 'malicious' AS quiet,
           l.flow_uid IS NOT NULL AS labelled,
           row_number() OVER w AS place, count(*) OVER (PARTITION BY sensor_group, l.flow_uid IS NULL,
             f.edr_covered AND f.tier1_verdict IS DISTINCT FROM 'malicious') AS total
    FROM flow_decisions f LEFT JOIN effective_labels l USING (flow_started_at, flow_uid)
    WHERE f.flow_started_at >= p_bucket AND f.flow_started_at < p_bucket + interval '1 hour'
      AND f.features IS NOT NULL
    WINDOW w AS (PARTITION BY sensor_group, l.flow_uid IS NULL,
             f.edr_covered AND f.tier1_verdict IS DISTINCT FROM 'malicious' ORDER BY random())
  ) x
  WHERE labelled OR quiet AND place <= p_sample
  -- A flow that was labelled while it was open has more vectors now.
  ON CONFLICT (flow_started_at, flow_uid) DO UPDATE SET features = EXCLUDED.features;
  GET DIAGNOSTICS n = ROW_COUNT;
  INSERT INTO ml_hours (bucket_start, harvested_at) VALUES (p_bucket, now())
  ON CONFLICT (bucket_start) DO UPDATE SET harvested_at = now();
  DELETE FROM training_flows WHERE flow_started_at < now() - interval '90 days';
  RETURN n;
END $$;

-- ---------------------------------------------------------- training and shadow
-- Nothing is trained unless a person asks for it.
CREATE TABLE training_runs (
  run_id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  sensor_group        text NOT NULL,
  requested_by        text NOT NULL,
  requested_at        timestamptz NOT NULL DEFAULT now(),
  finished_at         timestamptz,
  result              text,
  model_version_id    uuid REFERENCES model_versions,
  CHECK ((finished_at IS NULL) = (result IS NULL))
);
CREATE UNIQUE INDEX one_waiting_run_per_group ON training_runs (sensor_group) WHERE finished_at IS NULL;

-- Which hours of live flows a candidate has been compared on.
CREATE TABLE shadow_hours (
  model_version_id    uuid REFERENCES model_versions,
  bucket_start        timestamptz,
  PRIMARY KEY (model_version_id, bucket_start)
);

REVOKE ALL ON FUNCTION ingest_flows, skip_row, keep_labelled, hours_to_harvest, harvest_hour FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ingest_flows TO ngfw_gateway;
GRANT EXECUTE ON FUNCTION hours_to_harvest, harvest_hour TO ngfw_ml;
GRANT SELECT ON training_flows, training_runs, shadow_hours, decision_policies TO ngfw_ml;
GRANT UPDATE (finished_at, result, model_version_id) ON training_runs TO ngfw_ml;
GRANT INSERT ON shadow_hours, shadow_comparisons TO ngfw_ml;
GRANT SELECT ON training_runs TO ngfw_api;
GRANT INSERT (sensor_group, requested_by) ON training_runs TO ngfw_api;

COMMIT;
