-- What alert-engine needs for AI-written summaries. Apply after training.sql.
BEGIN;

-- The flows an alert is about. Without a model, flows have no verdict. DPI can find a flow
-- before the sensor has reported it, so both tables count.
CREATE VIEW agent.v_flows AS
SELECT e.event_id, f.flow_uid, f.flow_started_at AS started_at, f.flow_ended_at AS ended_at,
       f.direction, f.protocol, f.src_ip, f.src_port, f.dst_ip, f.dst_port, f.bytes_total,
       f.tier1_verdict, (f.tier1_score / 65536.0)::float8 AS tier1_confidence,
       e.dpi_status, e.dpi_findings->0->>'signature' AS dpi_signature, e.sni
FROM ngfw.flow_decisions f
LEFT JOIN ngfw.suspicious_events e USING (flow_started_at, flow_uid)
WHERE f.flow_started_at > now() - interval '24 hours'
UNION ALL
SELECT e.event_id, e.flow_uid, e.flow_started_at, NULL,
       e.direction, e.protocol, e.src_ip, e.src_port, e.dst_ip, e.dst_port, NULL,
       e.tier1_verdict, e.tier1_confidence::float8,
       e.dpi_status, e.dpi_findings->0->>'signature', e.sni
FROM ngfw.suspicious_events e
WHERE e.flow_started_at > now() - interval '24 hours'
  AND NOT EXISTS (SELECT FROM ngfw.flow_decisions f
                  WHERE f.flow_started_at = e.flow_started_at AND f.flow_uid = e.flow_uid);

-- One row per request to the summarizer. The key allows one request per notification, and
-- the rows of the last 24 hours count towards the daily limit.
CREATE TABLE alerting.summaries (
  alert_id            uuid NOT NULL REFERENCES alerting.alerts,
  notify_seq          integer NOT NULL,
  status              text NOT NULL DEFAULT 'running'
                        CHECK (status IN ('running', 'used', 'late', 'rejected', 'failed')),
  detail              text,                                -- why it was not used
  output              text,                                -- what was rejected, with tokens for names
  model               text,
  input_tokens        bigint,
  output_tokens       bigint,
  requested_at        timestamptz NOT NULL DEFAULT now(),
  finished_at         timestamptz,
  PRIMARY KEY (alert_id, notify_seq)
);
CREATE INDEX summaries_requested_idx ON alerting.summaries (requested_at);

-- As in alerting.sql, except that summaries that follow a critical alert have a budget of
-- their own. They must never use up the one for alerts.
CREATE OR REPLACE FUNCTION alerting.enqueue(
  p_alert uuid, p_seq integer, p_phase text, p_severity alerting.severity, p_role text,
  p_channel text, p_target text, p_payload jsonb, p_hourly_limit integer
) RETURNS alerting.outbox_status LANGUAGE plpgsql AS $$
DECLARE k text; used integer; st alerting.outbox_status;
BEGIN
  k := encode(sha256(convert_to(concat_ws('|', p_alert, p_seq, p_phase, p_role, p_channel,
                                          p_target), 'UTF8')), 'hex');
  PERFORM pg_advisory_xact_lock(hashtextextended('rate:' || p_role || p_channel, 0));
  SELECT count(*) INTO used FROM alerting.outbox o
   WHERE o.role = p_role AND o.channel = p_channel AND o.status <> 'suppressed'
     AND (o.severity = 'critical') = (p_severity = 'critical')
     AND (o.phase = 'enrichment') = (p_phase = 'enrichment')
     AND o.created_at > now() - interval '1 hour';
  st := CASE WHEN used >= p_hourly_limit THEN 'suppressed' ELSE 'pending' END;
  INSERT INTO alerting.outbox (idempotency_key, alert_id, phase, severity, role, channel,
                               target_ref, payload, status)
  VALUES (k, p_alert, p_phase, p_severity, p_role, p_channel, p_target,
          p_payload || jsonb_build_object('idempotency_key', k), st)
  ON CONFLICT (idempotency_key) DO NOTHING;
  IF NOT FOUND THEN
    SELECT status INTO st FROM alerting.outbox WHERE idempotency_key = k;
  END IF;
  RETURN st;
END $$;

GRANT SELECT ON agent.v_flows TO ngfw_alert;
GRANT SELECT, INSERT, UPDATE ON alerting.summaries TO ngfw_alert;

COMMIT;
