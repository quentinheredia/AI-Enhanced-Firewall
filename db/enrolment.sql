-- Certificates for sensors: one-time enrolment tokens and renewal. Apply after signing.sql.
--
-- control-api only carries requests. The signer checks them and holds the CA key, and each
-- request proves by itself who made it, so taking over control-api yields no certificate.
BEGIN;
SET LOCAL search_path = ngfw, pg_catalog;

-- A renewed certificate is valid next to the current one until the sensor first uses it.
-- An answer lost on the way therefore never locks a sensor out.
ALTER TABLE sensors
  ADD COLUMN cert_expires_at      timestamptz,             -- NULL = not known
  ADD COLUMN next_cert_sha256     bytea CHECK (octet_length(next_cert_sha256) = 32),
  ADD COLUMN next_cert_expires_at timestamptz;

CREATE TABLE enrolment_tokens (
  token_id            bytea PRIMARY KEY CHECK (octet_length(token_id) = 32),
  mac_key             bytea NOT NULL CHECK (octet_length(mac_key) = 32),  -- not the token itself
  sensor_id           uuid NOT NULL,
  name                text NOT NULL,
  sensor_group        text NOT NULL,
  arch                text NOT NULL,
  backend             text NOT NULL CHECK (backend IN ('ebpf', 'nftables')),
  created_by          text NOT NULL,
  created_at          timestamptz NOT NULL DEFAULT now(),
  expires_at          timestamptz NOT NULL DEFAULT now() + interval '15 minutes',
  -- Set at first use. The same key may ask again, in case the answer was lost.
  public_key          bytea,
  CHECK (expires_at <= created_at + interval '15 minutes')
);

-- Kept for an hour, to limit how often one sensor or token can ask.
CREATE TABLE certificate_requests (
  request_id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  origin              text NOT NULL,                       -- 'sensor:<uuid>' or 'token:<id>'
  body                jsonb NOT NULL,
  created_at          timestamptz NOT NULL DEFAULT now(),
  certificate         text,                                -- PEM, own certificate first
  error               text,
  CHECK (certificate IS NULL OR error IS NULL)
);
CREATE INDEX certificate_requests_origin_idx ON certificate_requests (origin);

-- Returns NULL for an unknown or expired token, or after too many requests.
CREATE FUNCTION request_certificate(p_sensor uuid, p_token bytea, p_body jsonb) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ngfw, pg_catalog AS $$
DECLARE source text; allowed integer; id uuid;
BEGIN
  IF p_sensor IS NOT NULL THEN
    source := 'sensor:' || p_sensor;
    allowed := 5;
  ELSIF EXISTS (SELECT FROM enrolment_tokens WHERE token_id = p_token AND expires_at > now()) THEN
    source := 'token:' || encode(p_token, 'hex');
    allowed := 20;
  ELSE
    RETURN NULL;
  END IF;
  IF (SELECT count(*) FROM certificate_requests
       WHERE origin = source AND created_at > now() - interval '1 hour') >= allowed THEN
    RETURN NULL;
  END IF;
  INSERT INTO certificate_requests (origin, body) VALUES (source, p_body) RETURNING request_id INTO id;
  PERFORM pg_notify('ngfw_sign', '');
  RETURN id;
END $$;

-- The sensor used its new certificate, so the old one ends.
CREATE FUNCTION confirm_certificate(p_sensor uuid, p_cert bytea) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = ngfw, pg_catalog AS $$
  UPDATE sensors SET cert_sha256 = next_cert_sha256, cert_expires_at = next_cert_expires_at,
                     next_cert_sha256 = NULL, next_cert_expires_at = NULL
   WHERE sensor_id = p_sensor AND next_cert_sha256 = p_cert;
$$;

CREATE OR REPLACE VIEW agent.v_sensors AS
SELECT sensor_id, name, sensor_group,
       extract(epoch FROM now() - last_seen_at)::bigint AS silent_s,
       floor(extract(epoch FROM cert_expires_at - now()) / 86400)::bigint AS cert_days_left
FROM ngfw.sensors WHERE revoked_at IS NULL;

REVOKE ALL ON FUNCTION request_certificate, confirm_certificate FROM PUBLIC;
GRANT EXECUTE ON FUNCTION request_certificate, confirm_certificate TO ngfw_gateway;
GRANT SELECT ON certificate_requests TO ngfw_gateway;
GRANT INSERT ON enrolment_tokens TO ngfw_api;
GRANT SELECT, DELETE, UPDATE (public_key) ON enrolment_tokens TO ngfw_signer;
GRANT SELECT, DELETE, UPDATE (certificate, error) ON certificate_requests TO ngfw_signer;
GRANT SELECT ON sensors TO ngfw_signer;
GRANT INSERT (sensor_id, name, sensor_group, arch, backend, cert_sha256, cert_expires_at),
      UPDATE (name, sensor_group, arch, backend, cert_sha256, cert_expires_at, next_cert_sha256,
              next_cert_expires_at) ON sensors TO ngfw_signer;

COMMIT;
