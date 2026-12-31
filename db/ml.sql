-- What ml-worker needs: which hosts are watched, a random sample of blocks for people to
-- review, and quality metrics for each hour. Apply after wazuh.sql.
BEGIN;
SET LOCAL search_path = ngfw, pg_catalog;

-- ------------------------------------------------------------- watched hosts
-- Hosts with an endpoint agent, as declared by people. Only their flows count in metrics:
-- silence from a host that nobody watches proves nothing.
CREATE TABLE covered_networks (
  network             cidr PRIMARY KEY,
  added_by            text NOT NULL,
  added_at            timestamptz NOT NULL DEFAULT now()
);

-- Decided when the flow is first reported, so later changes do not rewrite history.
CREATE FUNCTION mark_covered() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ngfw, pg_catalog AS $$
BEGIN
  NEW.edr_covered := NEW.edr_covered OR EXISTS (
    SELECT FROM covered_networks
     WHERE network >>= CASE NEW.direction WHEN 'inbound' THEN NEW.dst_ip ELSE NEW.src_ip END);
  RETURN NEW;
END $$;
CREATE TRIGGER flow_decisions_covered BEFORE INSERT ON flow_decisions
  FOR EACH ROW EXECUTE FUNCTION mark_covered();

-- ------------------------------------------------------------------ the hours
CREATE TABLE ml_hours (
  bucket_start        timestamptz PRIMARY KEY,
  sampled_at          timestamptz,
  computed_at         timestamptz
);

-- Hours to sample: over for 15 minutes, so that sensors have reported them. Hours to
-- compute: labels had 72 h to arrive.
CREATE FUNCTION due_hours() RETURNS TABLE (bucket timestamptz, task text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = ngfw, pg_catalog AS $$
  SELECT b, t.task
  FROM generate_series(date_trunc('hour', now() - interval '9 days', 'UTC'), now(), interval '1 hour') b
  LEFT JOIN ml_hours h ON h.bucket_start = b
  CROSS JOIN LATERAL (VALUES
    ('sample',  h.sampled_at IS NULL AND b > now() - interval '72 hours' AND b <= now() - interval '75 minutes'),
    ('compute', h.computed_at IS NULL AND b <= now() - interval '73 hours')) t(task, due)
  WHERE t.due AND to_regclass('ngfw.flow_decisions_' || to_char(b AT TIME ZONE 'UTC', 'YYYYMMDD')) IS NOT NULL
  ORDER BY b
$$;

-- Picks blocked flows at random: up to p_size for each model. Endpoints never see a blocked
-- flow, so only people can say whether the block was right. The pick must not depend on
-- anything else, or the estimate from it would be biased.
CREATE FUNCTION sample_blocks(p_bucket timestamptz, p_size integer) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ngfw, pg_catalog AS $$
DECLARE n integer;
BEGIN
  INSERT INTO ml_hours AS h (bucket_start, sampled_at) VALUES (p_bucket, now())
  ON CONFLICT (bucket_start) DO UPDATE SET sampled_at = now() WHERE h.sampled_at IS NULL;
  IF NOT FOUND THEN RETURN 0; END IF;
  UPDATE flow_decisions f SET review_sampled = true
  FROM (SELECT flow_started_at, flow_uid,
               row_number() OVER (PARTITION BY sensor_group, model_version_id ORDER BY random()) AS place
        FROM flow_decisions
        WHERE flow_started_at >= p_bucket AND flow_started_at < p_bucket + interval '1 hour'
          AND tier1_verdict = 'malicious' AND edr_covered) pick
  WHERE f.flow_started_at = pick.flow_started_at AND f.flow_uid = pick.flow_uid AND pick.place <= p_size
    AND f.flow_started_at >= p_bucket AND f.flow_started_at < p_bucket + interval '1 hour';
  GET DIAGNOSTICS n = ROW_COUNT;
  RETURN n;
END $$;

-- Labels for an hour wait while it is computed, so that none is missed.
CREATE FUNCTION metrics_lock_key(p_bucket timestamptz) RETURNS bigint
LANGUAGE sql IMMUTABLE AS $$ SELECT 7100000000000 + extract(epoch FROM p_bucket)::bigint $$;

CREATE FUNCTION compute_metrics(p_bucket timestamptz) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ngfw, pg_catalog AS $$
DECLARE n integer;
BEGIN
  PERFORM pg_advisory_xact_lock(metrics_lock_key(p_bucket));
  n := refresh_classification_metrics(p_bucket);
  INSERT INTO ml_hours (bucket_start, computed_at) VALUES (p_bucket, now())
  ON CONFLICT (bucket_start) DO UPDATE SET computed_at = now();
  DELETE FROM ml_hours WHERE bucket_start < now() - interval '30 days';
  RETURN n;
END $$;

-- A label for an hour that is already computed, whoever it comes from, asks for a new one.
CREATE FUNCTION queue_metrics() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ngfw, pg_catalog AS $$
DECLARE b timestamptz := date_trunc('hour', NEW.flow_started_at, 'UTC');
BEGIN
  IF b > now() - interval '72 hours' THEN RETURN NULL; END IF;
  PERFORM pg_advisory_xact_lock_shared(metrics_lock_key(b));
  INSERT INTO job_queue (topic, dedup_key, payload)
  SELECT 'metrics.refresh', b::text, jsonb_build_object('bucket', b)
  FROM ml_hours WHERE bucket_start = b AND computed_at IS NOT NULL
  ON CONFLICT (topic, dedup_key) DO UPDATE SET available_at = now(), attempts = 0;
  RETURN NULL;
END $$;
CREATE TRIGGER flow_labels_metrics AFTER INSERT OR UPDATE ON flow_labels
  FOR EACH ROW EXECUTE FUNCTION queue_metrics();

-- Handles one such request: says which, or NULL if there is none. The job stays locked until
-- the end, so a label that comes meanwhile makes a new one.
CREATE FUNCTION recompute_metrics() RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ngfw, pg_catalog AS $$
DECLARE j job_queue; done text := 'recomputed ';
BEGIN
  SELECT * INTO j FROM job_queue WHERE topic = 'metrics.refresh' AND available_at <= now()
   ORDER BY created_at LIMIT 1 FOR UPDATE SKIP LOCKED;
  IF NOT FOUND THEN RETURN NULL; END IF;
  BEGIN
    PERFORM compute_metrics((j.payload->>'bucket')::timestamptz);
  EXCEPTION WHEN raise_exception THEN
    done := 'too late for ';                                -- its flows are deleted
  END;
  DELETE FROM job_queue WHERE job_id = j.job_id;
  RETURN done || j.dedup_key;
END $$;

-- ------------------------------------------------------------- review by people
-- After 4 days a label no longer changes what the alert rules see.
CREATE VIEW review_queue AS
SELECT f.flow_uid, f.flow_started_at, f.sensor_group, m.version AS model_version, f.direction,
       f.protocol, f.src_ip, f.src_port, f.dst_ip, f.dst_port, f.bytes_total, f.tier1_score,
       (SELECT string_agg(DISTINCT l.source || CASE WHEN l.is_malicious THEN ': malicious' ELSE ': harmless' END, ', ')
          FROM flow_labels l
         WHERE l.flow_started_at = f.flow_started_at AND l.flow_uid = f.flow_uid AND l.is_malicious IS NOT NULL) AS others
FROM flow_decisions f JOIN model_versions m USING (model_version_id)
WHERE f.review_sampled AND f.flow_started_at > now() - interval '97 hours'
  AND NOT EXISTS (SELECT FROM flow_labels l
    WHERE l.flow_started_at = f.flow_started_at AND l.flow_uid = f.flow_uid AND l.source = 'hitl');

CREATE INDEX flow_decisions_sampled_idx ON flow_decisions (flow_started_at) WHERE review_sampled;

-- Stores a person's opinion on sampled flows, named by the first characters of their IDs. NULL
-- means that they cannot tell. All or none; a later opinion replaces an earlier one.
CREATE FUNCTION review_flows(p_ids text[], p_malicious boolean, p_by text) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ngfw, pg_catalog AS $$
DECLARE id text; f record; n integer;
BEGIN
  FOREACH id IN ARRAY p_ids LOOP
    SELECT min(flow_started_at) AS started, min(flow_uid::text)::uuid AS uid, count(*) AS n INTO f
    FROM flow_decisions WHERE review_sampled AND starts_with(flow_uid::text, lower(id));
    IF f.n = 0 THEN RAISE EXCEPTION 'no flow % in the sample', id; END IF;
    IF f.n > 1 THEN RAISE EXCEPTION '% fits several flows; give more characters', id; END IF;
    INSERT INTO flow_labels AS l (flow_started_at, flow_uid, source, source_ref, is_malicious, created_by)
    VALUES (f.started, f.uid, 'hitl', 'review', p_malicious, p_by)
    ON CONFLICT (flow_started_at, flow_uid, source, source_ref) DO UPDATE
      SET is_malicious = EXCLUDED.is_malicious, created_by = EXCLUDED.created_by,
          source_version = l.source_version + 1, updated_at = now();
  END LOOP;
  RETURN cardinality(p_ids);
END $$;

-- With the model's name, for alert messages.
CREATE OR REPLACE VIEW agent.v_metrics_24h AS
SELECT c.sensor_group, c.model_version_id, c.scope, sum(tp) AS tp, sum(fp) AS fp, sum(tn) AS tn,
       sum(fn) AS fn, sum(sample_size) AS sample_size,
       sum(tp_est) / NULLIF(sum(tp_est + fp_est), 0) AS precision_score,
       sum(tp_est) / NULLIF(sum(tp_est + fn), 0)     AS recall_score,
       sum(fp_est) / NULLIF(sum(fp_est + tn), 0)     AS false_positive_rate,
       min(m.version) AS model_version
FROM ngfw.classification_metrics c JOIN ngfw.model_versions m USING (model_version_id)
WHERE bucket_start > now() - interval '97 hours'
GROUP BY 1, 2, 3;

REVOKE ALL ON FUNCTION mark_covered, due_hours, sample_blocks, metrics_lock_key, compute_metrics,
  queue_metrics, recompute_metrics, review_flows FROM PUBLIC;
GRANT EXECUTE ON FUNCTION due_hours, sample_blocks, compute_metrics, recompute_metrics TO ngfw_ml;
GRANT EXECUTE ON FUNCTION review_flows TO ngfw_api;
GRANT SELECT ON covered_networks, ml_hours, review_queue TO ngfw_api;
GRANT INSERT, DELETE ON covered_networks TO ngfw_api;

COMMIT;
