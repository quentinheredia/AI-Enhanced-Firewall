-- Behavioural tests for schema.sql. Run on a scratch database only:
--   psql -v ON_ERROR_STOP=1 -d <scratch> -f db/schema.sql -f db/test_schema.sql
BEGIN;
SET LOCAL search_path = ngfw, public;

CREATE FUNCTION pg_temp.must_fail(q text, why text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  BEGIN EXECUTE q; EXCEPTION WHEN OTHERS THEN
    RAISE NOTICE 'ok   refused: % (%)', why, SQLERRM; RETURN; END;
  RAISE EXCEPTION 'FAIL not refused: %', why;
END $$;
CREATE FUNCTION pg_temp.ok(c boolean, what text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN IF c IS NOT TRUE THEN RAISE EXCEPTION 'FAIL %', what; END IF;
RAISE NOTICE 'ok   %', what; END $$;

INSERT INTO sensors (sensor_id, name, arch, backend, cert_sha256)
VALUES ('00000000-0000-0000-0000-000000000001', 's1', 'x86_64', 'ebpf', sha256('c1'));

INSERT INTO model_versions (model_version_id, version, status, parent_version_id,
  artifact_path, artifact_bytes, artifact_sha256, signature, signing_key_id, signed_at,
  feature_schema, threshold_low, threshold_high, training_data_from, training_data_to,
  training_rows, golden_dataset_id, shadow_status, approved_by, approved_at)
VALUES
 ('00000000-0000-0000-0000-0000000000a1','v1','approved',NULL,'m/v1.bin',10,sha256('1'),
  sha512('x'),'k',now(),1,-10,10,now()-interval '9d',now(),1,'g1','bootstrap','ana',now()),
 ('00000000-0000-0000-0000-0000000000a2','v2','approved',
  '00000000-0000-0000-0000-0000000000a1','m/v2.bin',10,sha256('2'),
  sha512('x'),'k',now(),1,-10,10,now()-interval '9d',now(),1,'g1','passed','ana',now()),
 ('00000000-0000-0000-0000-0000000000a3','v3','candidate',
  '00000000-0000-0000-0000-0000000000a2','m/v3.bin',10,sha256('3'),
  NULL,NULL,NULL,1,-10,10,now()-interval '9d',now(),1,'g1','not_started',NULL,NULL);

-- Lifecycle
SELECT activate_model('00000000-0000-0000-0000-0000000000a1','ana');
SELECT activate_model('00000000-0000-0000-0000-0000000000a2','ana');
SELECT pg_temp.ok((SELECT count(*)=1 FROM model_versions WHERE status='active'), 'one active model');
SELECT pg_temp.must_fail($$UPDATE ngfw.model_versions SET status='active' WHERE version='v3'$$, 'activate without gate, approval, signature');
SELECT pg_temp.must_fail($$UPDATE ngfw.model_versions SET threshold_high=99 WHERE version='v2'$$, 'edit a registered model');
SELECT pg_temp.ok(rollback_model('default','ana','bad') = '00000000-0000-0000-0000-0000000000a1', 'rollback restores v1');
SELECT pg_temp.ok((SELECT status='rolled_back' FROM model_versions WHERE version='v2'), 'v2 rolled back');

-- ACLs
INSERT INTO acls (priority,name,action,protocol,dst_ports,created_by,updated_by)
VALUES (10,'a','deny',6,'[25,26)','ana','ana'), (20,'b','allow',NULL,NULL,'ana','ana');
UPDATE acls SET enabled=false, updated_by='bob' WHERE name='a';
SELECT pg_temp.ok((SELECT count(*)=3 FROM acl_audit), 'ACL changes audited');
SELECT pg_temp.must_fail($$INSERT INTO ngfw.acls (priority,name,action,dst_ports,created_by,updated_by) VALUES (30,'c','deny','[25,26)','x','x')$$, 'ports without a protocol');
SET CONSTRAINTS acls_priority_unique DEFERRED;
UPDATE acls SET priority = 20 WHERE name='a'; UPDATE acls SET priority = 10 WHERE name='b';
SET CONSTRAINTS acls_priority_unique IMMEDIATE;
SELECT pg_temp.ok(true, 'priority swap in one transaction');

-- PCAP path traversal
SELECT pg_temp.must_fail(format($$INSERT INTO ngfw.suspicious_events (flow_started_at,flow_uid,sensor_id,model_version_id,community_id,direction,protocol,src_ip,src_port,dst_ip,dst_port,tier1_verdict,tier1_score,tier1_confidence,pcap_path,pcap_sha256,pcap_bytes,pcap_expires_at) VALUES (now(),gen_random_uuid(),'00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-0000000000a1','c','outbound',6,'10.0.0.1',1,'1.1.1.1',2,'suspicious',1,0.5,%L,sha256('a'),1,now())$$, '../etc/x.pcap'), 'PCAP path traversal');

-- Ground truth. Use a matured hour, four days ago, with its own partition.
DO $$ DECLARE d date := (now() AT TIME ZONE 'UTC')::date - 4; BEGIN
  EXECUTE format('CREATE TABLE ngfw.%I PARTITION OF ngfw.flow_decisions FOR VALUES FROM (%L) TO (%L)',
    'flow_decisions_'||to_char(d,'YYYYMMDD'), d||' 00:00+00', (d+1)||' 00:00+00'); END $$;
CREATE TEMP TABLE t AS SELECT (((now() AT TIME ZONE 'UTC')::date - 4) + time '10:05') AT TIME ZONE 'UTC' AS ts;

-- ports 1-100 benign, 101-110 blocked (first 4 randomly sampled), 111-115 uncovered host
INSERT INTO flow_decisions (flow_started_at,flow_uid,sensor_id,sensor_group,model_version_id,
  community_id,direction,protocol,src_ip,src_port,dst_ip,dst_port,tier1_verdict,tier1_score,
  tier1_latency_us,final_verdict,edr_covered,review_sampled)
SELECT ts, gen_random_uuid(),'00000000-0000-0000-0000-000000000001','default',
  '00000000-0000-0000-0000-0000000000a1','c','outbound',6,'10.0.0.5',i,'203.0.113.9',443,
  v, 0, 300, v, i<=110, i BETWEEN 101 AND 104
FROM t, generate_series(1,115) i,
  LATERAL (SELECT CASE WHEN i BETWEEN 101 AND 110 THEN 'malicious' ELSE 'benign' END::flow_verdict v) x;

INSERT INTO flow_labels (flow_started_at,flow_uid,source,source_ref,is_malicious,created_by)
SELECT flow_started_at, flow_uid,'hitl','ana', src_port<>104,'ana' FROM flow_decisions
WHERE src_port BETWEEN 101 AND 104;

CREATE FUNCTION pg_temp.hook(k text, ver int, d ngfw.alert_disposition, port int) RETURNS boolean LANGUAGE sql AS $$
  SELECT ngfw.ingest_correlation('wazuh','edr',k,'alert-1',ver,d,80::smallint,
    (SELECT ts + interval '1h' FROM t),'10.0.0.5',port,'203.0.113.9',443,6::smallint,'{T1071}','{}') $$;

SELECT pg_temp.ok(pg_temp.hook('evt-00001',1,'true_positive',7), 'first webhook accepted');
SELECT pg_temp.ok(NOT pg_temp.hook('evt-00001',1,'true_positive',7), 'duplicate webhook ignored');
SELECT refresh_classification_metrics((SELECT ts FROM t));
SELECT pg_temp.ok((SELECT (tp,fp,tn,fn,tn_presumed,unlabeled_positive,excluded_uncovered,sample_size)
  = (3,1,99,1,99,6,5,4) FROM classification_metrics WHERE scope='tier1_block'), 'TP=3 FP=1 TN=99 FN=1');
SELECT pg_temp.ok((SELECT abs(precision_score-0.75)<1e-9 AND abs(tp_est-7.5)<1e-9 AND
  abs(recall_score-7.5/8.5)<1e-9 AND abs(false_positive_rate-2.5/101.5)<1e-9
  FROM classification_metrics WHERE scope='tier1_block'), 'precision, recall, FPR arithmetic');
CREATE TEMP TABLE before AS SELECT scope,tp,fp,tn,fn FROM classification_metrics;
SELECT pg_temp.hook('evt-00001',1,'true_positive',7);
SELECT refresh_classification_metrics((SELECT ts FROM t));
SELECT pg_temp.ok(NOT EXISTS (SELECT scope,tp,fp,tn,fn FROM classification_metrics EXCEPT TABLE before), 'replay + recompute changes nothing');
SELECT pg_temp.hook('evt-00003',3,'false_positive',7);
SELECT pg_temp.hook('evt-00002',2,'true_positive',7);
SELECT pg_temp.ok((SELECT NOT is_malicious AND source_version=3 FROM flow_labels WHERE source='edr'), 'late older version does not win');
SELECT pg_temp.ok((SELECT count(*)=1 FROM job_queue WHERE topic='metrics.refresh'), 'late evidence queues one recompute');
SELECT pg_temp.hook('evt-weak1',1,'true_positive',NULL);
SELECT pg_temp.ok((SELECT match_quality='host_remote' AND matched_flows=115 FROM edr_siem_correlations WHERE idempotency_key='evt-weak1'), 'weak match goes to review, no label');
SELECT pg_temp.must_fail('SELECT ngfw.refresh_classification_metrics(now())', 'immature bucket');
SELECT pg_temp.must_fail($$SELECT ngfw.refresh_classification_metrics(now()-interval '30 days')$$, 'recompute after raw data dropped');

-- Queue shedding: oldest of the lowest priority goes first
INSERT INTO job_queue (topic,dedup_key,priority,payload,created_at)
SELECT 'dpi','j'||i,(i>5)::int,jsonb_build_object('event_id',gen_random_uuid()),now()-make_interval(secs=>100-i)
FROM generate_series(1,10) i;
SELECT pg_temp.ok(shed_dpi_jobs(7)=3, 'three jobs shed');
SELECT pg_temp.ok((SELECT array_agg(dedup_key ORDER BY dedup_key)='{j10,j4,j5,j6,j7,j8,j9}' FROM job_queue WHERE topic='dpi'), 'oldest low-priority jobs shed');
SELECT pg_temp.ok((SELECT count(*)=2 FROM lease_jobs('dpi',2,'30s')), 'lease two');
SELECT pg_temp.ok((SELECT count(*)=5 FROM lease_jobs('dpi',99,'30s')), 'leased jobs are hidden');

-- Privileges
SET LOCAL ROLE ngfw_ml;
SELECT pg_temp.must_fail($$UPDATE ngfw.model_versions SET approved_by='ml', approved_at=now()$$, 'trainer approving a model');
SELECT pg_temp.must_fail($$INSERT INTO ngfw.model_versions (version,status) VALUES ('evil','active')$$, 'trainer inserting an active model');
SELECT pg_temp.must_fail('DELETE FROM ngfw.acls', 'trainer touching ACLs');
SELECT ngfw.start_shadow('00000000-0000-0000-0000-0000000000a3');
RESET ROLE;
SET LOCAL ROLE ngfw_dpi;
SELECT pg_temp.must_fail($$UPDATE ngfw.suspicious_events SET triage_status='resolved'$$, 'DPI worker doing triage');
SELECT count(*) FROM ngfw.lease_jobs('dpi',1,'30s');
RESET ROLE;
SET LOCAL ROLE ngfw_api;
UPDATE ngfw.acls SET comment='via api', updated_by='api' WHERE name='a';
SELECT pg_temp.must_fail($$INSERT INTO ngfw.signed_bundles DEFAULT VALUES$$, 'API writing a bundle');
RESET ROLE;
ROLLBACK;
