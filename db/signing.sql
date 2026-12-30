-- What the signer and the sensor gateway need. Apply after model_harness.sql.
--
-- The signer takes no orders. It compares what the tables say with what it signed last and
-- signs the difference, so nobody can ask it for anything the tables do not already contain.
BEGIN;
SET LOCAL search_path = ngfw, pg_catalog;

-- Settings of a sensor group that are part of its signed policy. No row means the defaults.
CREATE TABLE group_settings (
  sensor_group        text PRIMARY KEY,
  -- Adds a last rule that denies inbound connections no other rule allowed.
  deny_inbound        boolean NOT NULL DEFAULT true,
  -- Drops flows without a verdict; see "closed zone" in dataplane/README.md.
  fail_closed         boolean NOT NULL DEFAULT false,
  updated_by          text NOT NULL,
  updated_at          timestamptz NOT NULL DEFAULT now()
);
CREATE TRIGGER group_settings_touch BEFORE UPDATE ON group_settings
  FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

-- Changes that are NOT in force because they could not be signed. Empty when all is well.
CREATE TABLE signing_errors (
  subject             text PRIMARY KEY,                    -- 'acl:<group>', 'model:<group>' or 'approval:<version id>'
  error               text NOT NULL,
  since               timestamptz NOT NULL DEFAULT now()
);

CREATE FUNCTION announce_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_notify('ngfw_sign', '');
  RETURN NULL;
END $$;
CREATE TRIGGER acls_announce AFTER INSERT OR UPDATE OR DELETE ON acls
  FOR EACH STATEMENT EXECUTE FUNCTION announce_change();
CREATE TRIGGER group_settings_announce AFTER INSERT OR UPDATE OR DELETE ON group_settings
  FOR EACH STATEMENT EXECUTE FUNCTION announce_change();
CREATE TRIGGER decision_policies_announce AFTER INSERT ON decision_policies
  FOR EACH STATEMENT EXECUTE FUNCTION announce_change();
CREATE TRIGGER model_versions_announce AFTER INSERT OR UPDATE OF status ON model_versions
  FOR EACH STATEMENT EXECUTE FUNCTION announce_change();
CREATE TRIGGER sensors_announce AFTER INSERT OR UPDATE OF sensor_group ON sensors
  FOR EACH STATEMENT EXECUTE FUNCTION announce_change();

REVOKE ALL ON FUNCTION announce_change FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON group_settings TO ngfw_api;
GRANT SELECT ON signing_errors TO ngfw_api;
GRANT SELECT ON group_settings, acl_audit TO ngfw_signer;
GRANT SELECT (sensor_group, revoked_at) ON sensors TO ngfw_signer;
GRANT SELECT, INSERT, UPDATE, DELETE ON signing_errors TO ngfw_signer;

-- For `control-api serve`, which faces the network. It can deliver and record, but not write
-- anything the signer would sign. ngfw_api can, and is for the dashboard API and operators.
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ngfw_gateway') THEN
    CREATE ROLE ngfw_gateway LOGIN NOINHERIT;
  END IF;
END $$;
GRANT USAGE ON SCHEMA ngfw TO ngfw_gateway;
GRANT SELECT ON sensors, signed_bundles TO ngfw_gateway;
GRANT UPDATE (last_seen_at, acl_sequence, model_sequence) ON sensors TO ngfw_gateway;
GRANT INSERT ON sensor_events TO ngfw_gateway;

COMMIT;
