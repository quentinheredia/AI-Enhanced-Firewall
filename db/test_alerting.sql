-- Behavioural tests for alerting.sql, run entirely as the agent's own role.
BEGIN;
CREATE FUNCTION pg_temp.must_fail(q text, why text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  BEGIN EXECUTE q; EXCEPTION WHEN insufficient_privilege THEN
    RAISE NOTICE 'ok   refused: %', why; RETURN; END;
  RAISE EXCEPTION 'FAIL not refused: %', why;
END $$;
CREATE FUNCTION pg_temp.ok(c boolean, what text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN IF c IS NOT TRUE THEN RAISE EXCEPTION 'FAIL %', what; END IF; RAISE NOTICE 'ok   %', what; END $$;
SET LOCAL ROLE ngfw_alert;

SELECT pg_temp.must_fail('INSERT INTO ngfw.acls DEFAULT VALUES', 'agent writing an ACL');
SELECT pg_temp.must_fail('UPDATE ngfw.acls SET enabled = false', 'agent disabling an ACL');
SELECT pg_temp.must_fail('SELECT * FROM ngfw.suspicious_events', 'agent reading base tables');
SELECT pg_temp.must_fail($$SELECT ngfw.rollback_model('default','x','y')$$, 'agent rolling back a model');
SELECT pg_temp.must_fail('INSERT INTO ngfw.job_queue (topic,dedup_key,payload) VALUES (''bundle.sign'',''x'',''{}'')', 'agent queueing a bundle');
SELECT pg_temp.must_fail('DELETE FROM agent.v_sensors', 'agent writing through a view');
DO $$ DECLARE v text; BEGIN
  FOR v IN SELECT viewname FROM pg_views WHERE schemaname = 'agent' LOOP
    EXECUTE format('SELECT 1 FROM agent.%I LIMIT 1', v); END LOOP;
  RAISE NOTICE 'ok   agent can read all its views'; END $$;

CREATE TEMP TABLE r AS SELECT * FROM alerting.raise_alert('DET-001','ev1','DET-001:a:b','default','high','{}','4h');
SELECT pg_temp.ok((SELECT notify AND notify_seq=1 FROM r), 'new alert notifies');
SELECT pg_temp.ok((SELECT NOT notify FROM alerting.raise_alert('DET-001','ev1','DET-001:a:b','default','high','{}','4h')), 'same evidence is ignored');
SELECT pg_temp.ok((SELECT NOT notify FROM alerting.raise_alert('DET-001','ev2','DET-001:a:b','default','high','{}','4h')), 'repeat inside window is silent');
SELECT pg_temp.ok((SELECT notify AND notify_seq=2 FROM alerting.raise_alert('DET-001','ev3','DET-001:a:b','default','critical','{}','4h')), 'higher severity notifies again');
SELECT pg_temp.ok((SELECT occurrences=3 AND severity='critical' FROM alerting.alerts), 'three occurrences, one alert');

SELECT pg_temp.ok(alerting.enqueue(alert_id,1,'initial','high','security_engineer','slack','soc','{}',2)='pending','first message queued') FROM r;
SELECT pg_temp.ok(alerting.enqueue(alert_id,1,'initial','high','security_engineer','slack','soc','{}',2)='pending','identical message accepted without error') FROM r;
SELECT pg_temp.ok((SELECT count(*)=1 FROM alerting.outbox), 'but stored once');
SELECT alerting.enqueue(alert_id,2,'initial','high','security_engineer','slack','soc','{}',2) FROM r;
SELECT pg_temp.ok(alerting.enqueue(alert_id,3,'initial','high','security_engineer','slack','soc','{}',2)='suppressed','over the limit goes to digest') FROM r;
SELECT pg_temp.ok(alerting.enqueue(alert_id,4,'initial','critical','security_engineer','slack','soc','{}',2)='pending','critical has its own budget') FROM r;
SELECT pg_temp.ok((SELECT count(*)=3 FROM alerting.claim_outbox(10)), 'suppressed messages are not sent');
SELECT pg_temp.ok((SELECT count(*)=0 FROM alerting.claim_outbox(10)), 'claimed messages are not claimed twice');
ROLLBACK;
