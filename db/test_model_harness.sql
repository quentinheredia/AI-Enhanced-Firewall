BEGIN;
SET LOCAL search_path = ngfw, public;
CREATE FUNCTION pg_temp.must_fail(q text, why text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  BEGIN EXECUTE q; EXCEPTION WHEN OTHERS THEN RAISE NOTICE 'ok   refused: % (%)', why, SQLERRM; RETURN; END;
  RAISE EXCEPTION 'FAIL not refused: %', why;
END $$;
CREATE FUNCTION pg_temp.ok(c boolean, what text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN IF c IS NOT TRUE THEN RAISE EXCEPTION 'FAIL %', what; END IF; RAISE NOTICE 'ok   %', what; END $$;

INSERT INTO sensors (sensor_id,name,arch,backend,cert_sha256) VALUES ('00000000-0000-0000-0000-000000000001','s','x','ebpf',sha256('c'));
INSERT INTO model_versions (model_version_id,version,status,artifact_path,artifact_bytes,artifact_sha256,signature,signing_key_id,signed_at,feature_schema,threshold_low,threshold_high,training_data_from,training_data_to,training_rows,golden_dataset_id,shadow_status,approved_by,approved_at,backend,manifest)
SELECT ('00000000-0000-0000-0000-0000000000a'||i)::uuid,'v'||i,(CASE i WHEN 1 THEN 'active' ELSE 'candidate' END)::model_status,'m/'||i,20000000,sha256(i::text::bytea),sha512('x'),'k',now(),1,26214,62259,now()-interval '1d',now(),1,'g',(CASE i WHEN 1 THEN 'bootstrap' ELSE 'not_started' END)::shadow_status,'ana',now(),'onnx','{"thresholds":{"bounds":{"escalate_min":0.15,"drop_min":0.92}}}'
FROM generate_series(1,2) i;

SET LOCAL ROLE ngfw_api;
SELECT pg_temp.ok(set_thresholds('default',26214,62259,'ana') IS NOT NULL, 'thresholds changed by the API role');
SELECT pg_temp.must_fail($$SELECT ngfw.set_thresholds('default',26214,50000,'ana')$$, 'drop threshold below the tested bound');
SELECT pg_temp.ok(set_thresholds('default',26214,50000,'ana','active incident 42, accept more false blocks') IS NOT NULL, 'override with a reason');
SELECT pg_temp.must_fail($$SELECT ngfw.set_thresholds('default',60000,50000,'ana','reversed on purpose')$$, 'escalate above drop');
SELECT pg_temp.must_fail($$INSERT INTO ngfw.decision_policies (sensor_group,model_version_id,escalate_q16,drop_q16,created_by) VALUES ('default','00000000-0000-0000-0000-0000000000a1',1,1,'x')$$, 'bypassing the bounds check');
SELECT pg_temp.ok((SELECT count(*)=2 FROM decision_policies), 'each change adds a row');
INSERT INTO shadow_comparisons (sensor_id,window_start,active_model_id,candidate_model_id,evaluated,confusion,active_score_hist,candidate_score_hist,mean_abs_score_diff,active_p99_us,candidate_p99_us)
VALUES ('00000000-0000-0000-0000-000000000001',now(),'00000000-0000-0000-0000-0000000000a1','00000000-0000-0000-0000-0000000000a2',100,'{{90,3,1},{1,3,0},{0,1,1}}',array_fill(5,'{20}'),array_fill(5,'{20}'),0.02,40,55);
SELECT pg_temp.ok((SELECT abs(disagreement_rate-0.06)<1e-9 AND new_drops=1 AND lost_drops=1 AND worst_p99_delta_us=15 FROM shadow_summary), 'shadow summary arithmetic');
ROLLBACK;
