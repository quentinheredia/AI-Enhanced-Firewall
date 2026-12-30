-- Alerts from Wazuh, and matching them to flows. Apply after telemetry.sql.
BEGIN;
SET LOCAL search_path = ngfw, pg_catalog;

-- One token for each Wazuh manager. It can only deliver alerts.
CREATE TABLE wazuh_tokens (
  name                text PRIMARY KEY CHECK (length(name) BETWEEN 1 AND 100),
  token_id            uuid NOT NULL DEFAULT gen_random_uuid(),
  token_sha256        bytea NOT NULL UNIQUE CHECK (octet_length(token_sha256) = 32),
  created_by          text NOT NULL,
  created_at          timestamptz NOT NULL DEFAULT now(),
  last_used_at        timestamptz,
  revoked_at          timestamptz
);

-- NULL for a token that is unknown or revoked.
CREATE FUNCTION wazuh_sender(p_token bytea) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ngfw, pg_catalog AS $$
DECLARE id uuid;
BEGIN
  SELECT token_id INTO id FROM wazuh_tokens WHERE token_sha256 = p_token AND revoked_at IS NULL;
  UPDATE wazuh_tokens SET last_used_at = now()
   WHERE token_id = id AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute');
  RETURN id;
END $$;

-- ------------------------------------------------------------------- matching
-- An alert often arrives before its flow: sensors report harmless flows after 10 s or at
-- their end. So matching is a step of its own, which can be repeated.
ALTER TABLE edr_siem_correlations ADD tried_at timestamptz NOT NULL DEFAULT now();
CREATE FUNCTION match_correlation(p_id uuid) RETURNS match_quality
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ngfw, pg_catalog AS $$
DECLARE c edr_siem_correlations; started timestamptz; uid uuid; n integer := 0; q match_quality := 'none';
BEGIN
  SELECT * INTO c FROM edr_siem_correlations WHERE correlation_id = p_id FOR UPDATE;
  IF c.match_quality = 'five_tuple' THEN RETURN c.match_quality; END IF;

  -- Ports are reused: the flow must not have ended before the event, and of several the
  -- latest counts, if possible one that had begun. Clocks may differ by 5 minutes.
  SELECT f.flow_started_at, f.flow_uid INTO started, uid
  FROM flow_decisions f
  WHERE f.flow_started_at BETWEEN c.observed_at - interval '24 hours'
                              AND c.observed_at + interval '5 minutes'
    AND (f.flow_ended_at IS NULL OR f.flow_ended_at >= c.observed_at - interval '5 minutes')
    AND f.protocol = c.protocol
    AND ((f.src_ip = c.host_ip AND f.src_port = c.host_port
          AND f.dst_ip = c.remote_ip AND f.dst_port = c.remote_port)
      OR (f.dst_ip = c.host_ip AND f.dst_port = c.host_port
          AND f.src_ip = c.remote_ip AND f.src_port = c.remote_port))
  ORDER BY f.flow_started_at <= c.observed_at + interval '5 seconds' DESC, f.flow_started_at DESC
  LIMIT 1;

  IF FOUND THEN
    q := 'five_tuple';
    n := 1;
    INSERT INTO flow_labels AS l (flow_started_at, flow_uid, source, source_ref,
                                  source_version, is_malicious, created_by)
    VALUES (started, uid, c.source_kind, c.source || ':' || c.external_alert_id,
            c.external_version,
            CASE c.disposition WHEN 'true_positive' THEN true WHEN 'false_positive' THEN false END,
            c.source)
    ON CONFLICT (flow_started_at, flow_uid, source, source_ref) DO UPDATE
      SET is_malicious = EXCLUDED.is_malicious, source_version = EXCLUDED.source_version,
          updated_at = now()
      WHERE l.source_version < EXCLUDED.source_version;     -- ignore late, older versions
    -- Late evidence for an already matured hour: ask for a recompute.
    IF started < now() - interval '73 hours' THEN
      INSERT INTO job_queue (topic, dedup_key, payload)
      VALUES ('metrics.refresh', date_trunc('hour', started, 'UTC')::text,
              jsonb_build_object('bucket', date_trunc('hour', started, 'UTC')))
      ON CONFLICT (topic, dedup_key) DO UPDATE SET available_at = now(), attempts = 0;
    END IF;
  ELSE
    SELECT count(*) INTO n FROM flow_decisions f
    WHERE f.flow_started_at BETWEEN c.observed_at - interval '24 hours'
                                AND c.observed_at + interval '5 minutes'
      AND ((f.src_ip = c.host_ip AND f.dst_ip = c.remote_ip)
        OR (f.src_ip = c.remote_ip AND f.dst_ip = c.host_ip));
    IF n > 0 THEN q := 'host_remote'; END IF;               -- human review, no label
  END IF;

  UPDATE edr_siem_correlations SET match_quality = q, matched_flows = n, tried_at = now()
   WHERE correlation_id = p_id;
  RETURN q;
END $$;

-- As in schema.sql, except that matching is now a function of its own.
CREATE OR REPLACE FUNCTION ingest_correlation(
  p_source text, p_source_kind label_source, p_idempotency_key text,
  p_alert_id text, p_alert_version integer, p_disposition alert_disposition,
  p_severity smallint, p_observed_at timestamptz,
  p_host_ip inet, p_host_port integer, p_remote_ip inet, p_remote_port integer,
  p_protocol smallint, p_mitre text[], p_raw jsonb
) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = ngfw, pg_catalog AS $$
DECLARE cid uuid;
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
  PERFORM match_correlation(cid);
  RETURN true;
END $$;

-- control-api calls this every 10 s. The older an alert, the rarer the tries; after an hour it
-- stays as it is. The limit keeps one call short even if two hosts share many flows.
CREATE FUNCTION rematch_correlations() RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ngfw, pg_catalog AS $$
BEGIN
  PERFORM match_correlation(correlation_id) FROM (
    SELECT correlation_id FROM edr_siem_correlations
     WHERE match_quality <> 'five_tuple' AND received_at > now() - interval '1 hour'
       AND tried_at < now() - greatest(interval '9 seconds', (now() - received_at) / 4)
       -- Without ports it cannot get better than host_remote.
       AND (match_quality = 'none' OR (host_port + remote_port + protocol) IS NOT NULL)
     ORDER BY tried_at LIMIT 300) due;
END $$;
CREATE INDEX edr_siem_unmatched_idx ON edr_siem_correlations (received_at)
  WHERE match_quality <> 'five_tuple';

-- Returns false for a repeated alert, NULL for a bad token. The token is checked here too,
-- so that a control-api that was taken over cannot invent alerts without one.
CREATE FUNCTION receive_wazuh_alert(p_token bytea, p_alert jsonb) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ngfw, pg_catalog SET timezone = 'UTC' AS $$
DECLARE a record;
BEGIN
  IF wazuh_sender(p_token) IS NULL THEN RETURN NULL; END IF;
  SELECT * INTO a FROM jsonb_to_record(p_alert) AS r(
    kind label_source, key text, id text, disposition alert_disposition, severity smallint,
    observed timestamptz, host_ip inet, host_port integer, remote_ip inet, remote_port integer,
    protocol smallint, mitre text[], raw jsonb);
  RETURN ingest_correlation('wazuh', a.kind, a.key, a.id, 1, a.disposition, a.severity, a.observed,
    a.host_ip, a.host_port, a.remote_ip, a.remote_port, a.protocol, a.mitre, a.raw);
END $$;

-- What to look up in Wazuh, for alert messages.
CREATE OR REPLACE VIEW agent.v_correlations AS
SELECT c.correlation_id, c.source, c.disposition, c.severity AS edr_severity, c.observed_at,
       c.received_at, c.host_ip, c.remote_ip, c.mitre_techniques, c.match_quality,
       f.flow_uid, f.sensor_group, f.tier1_verdict, f.final_verdict,
       c.raw_payload->>'rule' AS endpoint_rule, c.raw_payload->>'agent' AS endpoint,
       c.external_alert_id
FROM ngfw.edr_siem_correlations c
JOIN ngfw.flow_labels l ON l.source = c.source_kind
                       AND l.source_ref = c.source || ':' || c.external_alert_id
                       AND l.source_version = c.external_version
JOIN ngfw.flow_decisions f USING (flow_started_at, flow_uid)
WHERE c.received_at > now() - interval '7 days';

REVOKE ALL ON FUNCTION wazuh_sender, match_correlation, rematch_correlations, receive_wazuh_alert FROM PUBLIC;
GRANT EXECUTE ON FUNCTION wazuh_sender, rematch_correlations, receive_wazuh_alert TO ngfw_gateway;
GRANT INSERT, UPDATE ON wazuh_tokens TO ngfw_api;
GRANT SELECT (name, token_id, created_by, created_at, last_used_at, revoked_at) ON wazuh_tokens TO ngfw_api;

COMMIT;
