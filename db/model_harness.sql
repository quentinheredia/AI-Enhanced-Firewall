-- Pluggable model harness (Pass 3). Apply after schema.sql and alerting.sql.
BEGIN;

ALTER TABLE ngfw.model_versions
  ADD COLUMN backend          text NOT NULL DEFAULT 'tree' CHECK (backend IN ('tree', 'wasm', 'onnx')),
  ADD COLUMN manifest         jsonb,
  ADD COLUMN publisher_key_id text,
  DROP CONSTRAINT model_versions_artifact_bytes_check,
  ADD CONSTRAINT model_versions_artifact_bytes_check CHECK (artifact_bytes BETWEEN 1 AND 33554432);
GRANT INSERT (backend, manifest, publisher_key_id) ON ngfw.model_versions TO ngfw_ml;

-- What a signed model bundle permits. A 'shadow' bundle can be scored but never enforced.
ALTER TABLE ngfw.signed_bundles
  ADD COLUMN stage text NOT NULL DEFAULT 'enforce' CHECK (stage IN ('shadow', 'enforce'));

-- Runtime thresholds in Q16 (65536 = 1.0). Append-only: the newest row per group applies.
-- They are delivered in the signed policy (ACL) bundle; the model is not re-signed.
CREATE TABLE ngfw.decision_policies (
  policy_id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  sensor_group        text NOT NULL,
  model_version_id    uuid NOT NULL REFERENCES ngfw.model_versions,
  escalate_q16        integer NOT NULL CHECK (escalate_q16 BETWEEN 1 AND 65536),
  drop_q16            integer NOT NULL CHECK (drop_q16 BETWEEN 1 AND 65537),  -- 65537 = never
  override_reason     text,
  created_by          text NOT NULL,
  created_at          timestamptz NOT NULL DEFAULT now(),
  CHECK (escalate_q16 <= drop_q16)
);
CREATE INDEX decision_policies_latest_idx ON ngfw.decision_policies (sensor_group, policy_id DESC);

CREATE FUNCTION ngfw.set_thresholds(p_group text, p_escalate integer, p_drop integer,
                                    p_actor text, p_override_reason text DEFAULT NULL)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = ngfw, pg_catalog AS $$
DECLARE m model_versions; id bigint; esc_min integer; drop_min integer;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('model:' || p_group));
  SELECT * INTO m FROM model_versions WHERE sensor_group = p_group AND status = 'active';
  IF NOT FOUND THEN RAISE EXCEPTION 'group % has no active model', p_group; END IF;
  esc_min  := round((m.manifest #>> '{thresholds,bounds,escalate_min}')::numeric * 65536);
  drop_min := round((m.manifest #>> '{thresholds,bounds,drop_min}')::numeric * 65536);
  IF esc_min IS NULL OR drop_min IS NULL THEN
    RAISE EXCEPTION 'model % has no tested threshold bounds', m.version;
  END IF;
  IF (p_escalate < esc_min OR p_drop < drop_min)
     AND COALESCE(length(trim(p_override_reason)), 0) < 10 THEN
    RAISE EXCEPTION 'below the tested range (escalate >= %, drop >= %): give a reason to override',
      esc_min, drop_min;
  END IF;
  INSERT INTO decision_policies (sensor_group, model_version_id, escalate_q16, drop_q16,
                                 override_reason, created_by)
  VALUES (p_group, m.model_version_id, p_escalate, p_drop, p_override_reason, p_actor)
  RETURNING policy_id INTO id;
  RETURN id;
END $$;

-- Active versus candidate on the same live vectors, aggregated by the sensor per minute.
CREATE TABLE ngfw.shadow_comparisons (
  sensor_id           uuid NOT NULL REFERENCES ngfw.sensors,
  window_start        timestamptz NOT NULL,
  active_model_id     uuid NOT NULL REFERENCES ngfw.model_versions,
  candidate_model_id  uuid NOT NULL REFERENCES ngfw.model_versions,
  evaluated           bigint NOT NULL CHECK (evaluated >= 0),
  skipped             bigint NOT NULL DEFAULT 0,           -- shadow queue was full
  -- confusion[a][c]: active verdict a, candidate verdict c (1 allow, 2 escalate, 3 drop)
  confusion           bigint[] NOT NULL,
  active_score_hist   bigint[] NOT NULL,                   -- 20 equal bins over 0..1
  candidate_score_hist bigint[] NOT NULL,
  mean_abs_score_diff real NOT NULL CHECK (mean_abs_score_diff BETWEEN 0 AND 1),
  active_p99_us       integer NOT NULL,
  candidate_p99_us    integer NOT NULL,
  candidate_errors    bigint NOT NULL DEFAULT 0,
  p99_delta_us        integer GENERATED ALWAYS AS (candidate_p99_us - active_p99_us) STORED,
  PRIMARY KEY (sensor_id, window_start, candidate_model_id),   -- retries are harmless
  CHECK (active_model_id <> candidate_model_id),
  CHECK (array_dims(confusion) = '[1:3][1:3]'),
  CHECK (cardinality(active_score_hist) = 20 AND cardinality(candidate_score_hist) = 20)
);
CREATE INDEX shadow_comparisons_candidate_idx
  ON ngfw.shadow_comparisons (candidate_model_id, window_start DESC);

CREATE VIEW ngfw.shadow_summary AS
SELECT candidate_model_id, active_model_id, min(window_start) AS since,
       sum(evaluated) AS evaluated, sum(skipped) AS skipped, sum(candidate_errors) AS errors,
       1 - sum(confusion[1][1] + confusion[2][2] + confusion[3][3])::float8
           / NULLIF(sum(evaluated), 0) AS disagreement_rate,
       sum(confusion[1][3] + confusion[2][3]) AS new_drops,
       sum(confusion[3][1] + confusion[3][2]) AS lost_drops,
       max(candidate_p99_us) AS worst_candidate_p99_us, max(p99_delta_us) AS worst_p99_delta_us
FROM ngfw.shadow_comparisons GROUP BY 1, 2;

REVOKE ALL ON FUNCTION ngfw.set_thresholds FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ngfw.set_thresholds TO ngfw_api;
GRANT SELECT ON ngfw.decision_policies, ngfw.shadow_comparisons, ngfw.shadow_summary TO ngfw_api, ngfw_ml;
GRANT INSERT ON ngfw.shadow_comparisons TO ngfw_api;
GRANT SELECT ON ngfw.decision_policies TO ngfw_signer;

COMMIT;
