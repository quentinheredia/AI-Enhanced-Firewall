-- What alert-engine and `control-api alerts|ack` need beyond alerting.sql. Apply last.
BEGIN;

CREATE INDEX outbox_alert_idx ON alerting.outbox (alert_id, phase);

-- People acknowledge with the operators' role. alert-engine itself never does.
GRANT USAGE ON SCHEMA alerting TO ngfw_api;
GRANT SELECT, UPDATE (status, acknowledged_by, acknowledged_at) ON alerting.alerts TO ngfw_api;

COMMIT;
