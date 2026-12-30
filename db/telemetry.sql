-- Flow reports from sensors, and what dpi-worker needs. Apply after alert_engine.sql.
BEGIN;
SET LOCAL search_path = ngfw, pg_catalog;

-- Tier 1 may have no opinion: no model is active, or DPI was faster.
ALTER TABLE suspicious_events
  ALTER model_version_id DROP NOT NULL, ALTER tier1_verdict DROP NOT NULL,
  ALTER tier1_score DROP NOT NULL, ALTER tier1_confidence DROP NOT NULL;

-- A connection that ended stays for 10 minutes, so that late DPI results find it.
ALTER TABLE active_connections ADD ended_at timestamptz;
CREATE INDEX active_connections_pair_idx ON active_connections (src_ip, dst_ip);

-- last_seen_at is the last report. Sensors repeat live flows every 5 minutes at the latest.
CREATE OR REPLACE VIEW persistent_connections AS
SELECT sensor_id, flow_uid, community_id, direction, protocol, src_ip, src_port, dst_ip, dst_port,
       tcp_state, sni, ja4, verdict, tier1_score, acl_id, bytes_out, bytes_in, packets_out,
       packets_in, started_at, last_seen_at, now() - started_at AS duration
FROM active_connections
WHERE started_at < now() - interval '10 minutes'
  AND last_seen_at > now() - interval '11 minutes' AND ended_at IS NULL;

-- What the most serious DPI rule said, for alert messages.
CREATE OR REPLACE VIEW agent.v_events AS
SELECT e.event_id, e.created_at, s.sensor_group, e.sensor_id, e.community_id, e.direction,
       e.protocol, e.src_ip, e.src_port, e.dst_ip, e.dst_port, e.sni, e.ja4,
       e.tier1_verdict, e.tier1_confidence, e.top_features, e.dpi_status, e.dpi_findings,
       e.triage_status, e.triage_malicious, e.dpi_findings->0->>'signature' AS dpi_signature
FROM ngfw.suspicious_events e JOIN ngfw.sensors s USING (sensor_id)
WHERE e.created_at > now() - interval '7 days';

-- --------------------------------------------------------------- flow reports
-- One report per flow and call; repeating a report changes nothing. Ages instead of times,
-- because the clock of a router can be wrong. The start is fixed by the first report.
CREATE FUNCTION ingest_flows(p_sensor uuid, p_flows jsonb) RETURNS void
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
           age_s float8, idle_s float8)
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
      final_verdict, edr_covered)
    SELECT started_at, uid, p_sensor, sensor_group, model_version_id, community_id, direction,
           protocol, src_ip, src_port, dst_ip, dst_port, bytes_out + bytes_in,
           packets_out + packets_in, ended_at, verdict, score, latency_us, verdict, false
    FROM sent
    -- Without a partition for its first day, a flow that is days old is left out.
    WHERE verdict IS NOT NULL AND model_version_id IS NOT NULL
      AND to_regclass('ngfw.flow_decisions_' || to_char(started_at AT TIME ZONE 'UTC', 'YYYYMMDD')) IS NOT NULL
    ON CONFLICT (flow_started_at, flow_uid) DO UPDATE SET
      model_version_id = EXCLUDED.model_version_id, bytes_total = EXCLUDED.bytes_total,
      packets_total = EXCLUDED.packets_total, flow_ended_at = EXCLUDED.flow_ended_at,
      tier1_verdict = EXCLUDED.tier1_verdict, tier1_score = EXCLUDED.tier1_score,
      tier1_latency_us = EXCLUDED.tier1_latency_us, final_verdict = EXCLUDED.final_verdict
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

-- control-api calls this every hour.
CREATE FUNCTION maintain_telemetry() RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ngfw, pg_catalog AS $$
BEGIN
  PERFORM create_flow_partitions();
  PERFORM drop_flow_partitions();
  DELETE FROM active_connections
   WHERE ended_at < now() - interval '10 minutes' OR last_seen_at < now() - interval '1 hour';
END $$;

-- ----------------------------------------------------------------- dpi-worker
CREATE TABLE dpi_workers (
  sensor_id           uuid PRIMARY KEY REFERENCES sensors,
  file                text NOT NULL DEFAULT '',            -- everything before this is done
  position            bigint NOT NULL DEFAULT 0,
  level               smallint NOT NULL DEFAULT 0 CHECK (level BETWEEN 0 AND 3),
  level_reported_at   timestamptz
);

-- The flow a packet belongs to. Ports are reused: it must have been alive at p_started, when
-- DPI saw it first, and of several the newest counts.
CREATE FUNCTION find_flow(p_sensor uuid, p_protocol smallint, p_src inet, p_sport integer,
  p_dst inet, p_dport integer, p_started timestamptz, p_at timestamptz)
RETURNS SETOF active_connections LANGUAGE sql STABLE SET search_path = ngfw, pg_catalog AS $$
  SELECT * FROM active_connections
   WHERE sensor_id = p_sensor AND protocol = p_protocol
     AND ((src_ip = p_src AND src_port = p_sport AND dst_ip = p_dst AND dst_port = p_dport)
       OR (src_ip = p_dst AND src_port = p_dport AND dst_ip = p_src AND dst_port = p_sport))
     AND started_at <= p_at + interval '5 seconds'
     AND (ended_at IS NULL OR ended_at >= p_started - interval '5 seconds')
   ORDER BY started_at DESC LIMIT 1
$$;

-- Stores what a DPI rule found. Returns 'recorded'; 'ignored' for a minor finding on a flow
-- that nobody suspects; or 'unknown' if no sensor has reported the flow yet. With
-- p_final, a serious finding is then stored without a flow, because it must not get lost.
CREATE FUNCTION record_dpi_finding(p_sensor uuid, p_protocol smallint, p_src inet, p_sport integer,
  p_dst inet, p_dport integer, p_started timestamptz, p_at timestamptz, p_uid uuid,
  p_community_id text, p_sni text, p_ja4 text, p_finding jsonb, p_malicious boolean, p_final boolean)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = ngfw, pg_catalog AS $$
DECLARE f active_connections; known boolean;
BEGIN
  SELECT * INTO f FROM find_flow(p_sensor, p_protocol, p_src, p_sport, p_dst, p_dport, p_started, p_at);
  known := FOUND;
  IF NOT known THEN
    IF NOT p_final THEN RETURN 'unknown'; END IF;
    f.started_at := p_started; f.flow_uid := p_uid; f.community_id := p_community_id;
    f.protocol := p_protocol; f.src_ip := p_src; f.src_port := p_sport;
    f.dst_ip := p_dst; f.dst_port := p_dport;
    f.direction := CASE WHEN p_src << ANY ('{10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7}'::inet[])
                        THEN 'outbound' ELSE 'inbound' END;
  END IF;

  IF p_malicious THEN
    INSERT INTO suspicious_events (flow_started_at, flow_uid, sensor_id, model_version_id,
      community_id, direction, protocol, src_ip, src_port, dst_ip, dst_port, tier1_verdict,
      tier1_score, tier1_confidence)
    SELECT f.started_at, f.flow_uid, p_sensor,
           (SELECT d.model_version_id FROM flow_decisions d
             WHERE d.flow_started_at = f.started_at AND d.flow_uid = f.flow_uid),
           f.community_id, f.direction, f.protocol, f.src_ip, f.src_port, f.dst_ip, f.dst_port,
           f.verdict, CASE WHEN f.verdict IS NOT NULL THEN f.tier1_score END,
           CASE WHEN f.verdict IS NOT NULL THEN f.tier1_score / 65536.0 END
    ON CONFLICT (flow_started_at, flow_uid) DO NOTHING;
    IF known THEN
      INSERT INTO flow_labels (flow_started_at, flow_uid, source, source_ref, is_malicious, created_by)
      VALUES (f.started_at, f.flow_uid, 'dpi', 'suricata:' || (p_finding->>'sid'), true, 'dpi-worker')
      ON CONFLICT DO NOTHING;
    END IF;
  END IF;

  -- Serious findings go first. Each rule counts once per flow.
  UPDATE suspicious_events SET
    dpi_findings = CASE
      WHEN dpi_findings @> jsonb_build_array(jsonb_build_object('sid', p_finding->'sid', 'gid', p_finding->'gid'))
        OR jsonb_array_length(dpi_findings) >= CASE WHEN p_malicious THEN 40 ELSE 20 END THEN dpi_findings
      WHEN p_malicious THEN p_finding || dpi_findings
      ELSE dpi_findings || p_finding END,
    dpi_status = CASE WHEN p_malicious THEN 'malicious' ELSE dpi_status END,
    dpi_completed_at = CASE WHEN p_malicious THEN COALESCE(dpi_completed_at, now()) ELSE dpi_completed_at END,
    sni = COALESCE(sni, p_sni), ja4 = COALESCE(ja4, p_ja4)
  WHERE flow_started_at = f.started_at AND flow_uid = f.flow_uid AND sensor_id = p_sensor;
  RETURN CASE WHEN FOUND THEN 'recorded' ELSE 'ignored' END;
END $$;

-- DPI has seen the end of these flows. Only events that still wait for a result change.
CREATE FUNCTION finish_dpi(p_sensor uuid, p_flows jsonb) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = ngfw, pg_catalog AS $$
  UPDATE suspicious_events e
     SET dpi_status = CASE WHEN r.clean AND e.dpi_findings = '[]' THEN 'clean' ELSE 'inconclusive' END::dpi_status,
         dpi_completed_at = now()
  FROM jsonb_to_recordset(p_flows) AS r(protocol smallint, src_ip inet, src_port integer,
         dst_ip inet, dst_port integer, started timestamptz, at timestamptz, clean boolean)
  CROSS JOIN LATERAL find_flow(p_sensor, r.protocol, r.src_ip, r.src_port, r.dst_ip, r.dst_port, r.started, r.at) f
  WHERE e.flow_started_at = f.started_at AND e.flow_uid = f.flow_uid AND e.dpi_status = 'pending';
$$;

-- Called regularly. Stores the level when it changes, and every 10 minutes while DPI does
-- not work, and settles events that will get no result any more.
CREATE FUNCTION report_dpi(p_sensor uuid, p_level smallint, p_reason text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ngfw, pg_catalog AS $$
BEGIN
  UPDATE dpi_workers SET level = p_level, level_reported_at = now()
   WHERE sensor_id = p_sensor
     AND (level <> p_level OR p_level = 3 AND level_reported_at < now() - interval '10 minutes');
  IF FOUND THEN
    INSERT INTO sensor_events (sensor_event_id, sensor_id, kind, detail, occurred_at)
    VALUES (gen_random_uuid(), p_sensor, 'dpi_level', jsonb_build_object('level', p_level, 'reason', p_reason), now());
  END IF;
  UPDATE suspicious_events e
     SET dpi_status = CASE WHEN p_level = 3 THEN 'shed' ELSE 'inconclusive' END::dpi_status, dpi_completed_at = now()
   WHERE e.sensor_id = p_sensor AND e.dpi_status = 'pending'
     AND (p_level = 3 OR e.created_at < now() - interval '10 minutes' AND NOT EXISTS (
            SELECT FROM active_connections c
             WHERE c.sensor_id = p_sensor AND c.flow_uid = e.flow_uid
               AND (c.ended_at IS NULL OR c.ended_at > now() - interval '5 minutes')));
END $$;
CREATE INDEX suspicious_events_dpi_idx ON suspicious_events (sensor_id) WHERE dpi_status = 'pending';

REVOKE ALL ON FUNCTION ingest_flows, maintain_telemetry, find_flow, record_dpi_finding, finish_dpi,
  report_dpi FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ingest_flows, maintain_telemetry TO ngfw_gateway;
GRANT EXECUTE ON FUNCTION record_dpi_finding, finish_dpi, report_dpi TO ngfw_dpi;
GRANT SELECT (sensor_id, name) ON sensors TO ngfw_dpi;
GRANT SELECT, INSERT, UPDATE (file, position) ON dpi_workers TO ngfw_dpi;
-- The functions above do all its writing.
REVOKE UPDATE (dpi_status, dpi_findings, dpi_completed_at) ON suspicious_events FROM ngfw_dpi;
REVOKE INSERT ON flow_labels FROM ngfw_dpi;
GRANT SELECT ON dpi_workers TO ngfw_api;

COMMIT;
