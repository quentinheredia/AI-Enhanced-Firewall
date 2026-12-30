//! Issues sensor certificates. Runs inside the signer, next to the CA key.

use crate::{sensor_id, Options, Res};
use fw_bundle::enroll::{self, Proof};
use fw_bundle::{hex, sha256, unhex, x509};
use rcgen::string::Ia5String;
use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, Issuer, KeyPair, KeyUsagePurpose};
use rcgen::{PublicKeyData, SanType, SerialNumber, SignatureAlgorithm, PKCS_ECDSA_P256_SHA256};
use ring::rand::{SecureRandom, SystemRandom};
use ring::{hmac, signature};
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};
use time::OffsetDateTime;
use tokio_postgres::Transaction;
use tokio_rustls::rustls::pki_types::{pem::PemObject, CertificateDer};
use uuid::Uuid;

const LIFETIME_S: u64 = 30 * 86_400;
/// Tolerates a control-api whose clock is a little behind.
const BACKDATE_S: u64 = 300;

pub struct Ca {
    issuer: Issuer<'static, KeyPair>,
    /// Sent along, so that a server which only knows the root can check the certificate.
    chain: String,
    expires: u64,
}

/// A P-256 public key as an uncompressed point.
struct Point([u8; 65]);

impl PublicKeyData for Point {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }
    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ECDSA_P256_SHA256
    }
}

struct Issued {
    pem: String,
    sha256: [u8; 32],
    expires: SystemTime,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl Ca {
    /// `None` if no CA is configured; then certificates stay a manual job.
    pub fn load(o: &Options) -> Res<Option<Self>> {
        let (Some(cert), Some(key)) = (o.find("ca-cert"), o.find("ca-key")) else {
            if o.find("ca-cert").or(o.find("ca-key")).is_some() {
                return Err("--ca-cert and --ca-key belong together".into());
            }
            return Ok(None);
        };
        crate::check_private(key)?;
        let chain = fs::read_to_string(cert).map_err(|e| format!("{cert}: {e}"))?;
        let der = CertificateDer::from_pem_slice(chain.as_bytes()).map_err(|e| format!("{cert}: {e}"))?;
        let pair = KeyPair::from_pem(&fs::read_to_string(key).map_err(|e| format!("{key}: {e}"))?)
            .map_err(|e| format!("{key}: {e}"))?;
        // The public key appears literally in the certificate if the two belong together.
        if !der.windows(pair.der_bytes().len()).any(|w| w == pair.der_bytes()) {
            return Err(format!("{key} is not the key of {cert}").into());
        }
        let expires = x509::validity(&der)
            .ok_or_else(|| format!("{cert}: cannot read its validity"))?
            .1;
        Ok(Some(Self {
            issuer: Issuer::from_ca_cert_der(&der, pair)?,
            chain,
            expires,
        }))
    }

    fn issue(&self, sensor: Uuid, key: &Point) -> Res<Issued> {
        let now = unix_now();
        if self.expires <= now + 86_400 {
            return Err("the CA certificate has expired or expires within a day".into());
        }
        let expires = (now + LIFETIME_S).min(self.expires);
        let mut serial = [0; 16];
        SystemRandom::new()
            .fill(&mut serial)
            .map_err(|_| "no randomness")?;
        serial[0] = serial[0] & 0x7f | 0x40; // positive, and always 16 bytes long

        let mut p = CertificateParams::default();
        p.serial_number = Some(SerialNumber::from_slice(&serial));
        p.not_before = OffsetDateTime::from_unix_timestamp((now - BACKDATE_S).try_into()?)?;
        p.not_after = OffsetDateTime::from_unix_timestamp(expires.try_into()?)?;
        p.distinguished_name = rcgen::DistinguishedName::new();
        p.distinguished_name.push(DnType::CommonName, sensor.to_string());
        let name = Ia5String::try_from(format!("spiffe://ngfw/sensor/{sensor}"))?;
        p.subject_alt_names = vec![SanType::URI(name)];
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        p.use_authority_key_identifier_extension = true;
        let certificate = p.signed_by(key, &self.issuer)?;
        Ok(Issued {
            pem: certificate.pem() + &self.chain,
            sha256: sha256(certificate.der()),
            expires: UNIX_EPOCH + std::time::Duration::from_secs(expires),
        })
    }
}

/// Checks a request and, if it is good, records and returns the new certificate.
pub async fn answer(ca: Option<&Ca>, t: &Transaction<'_>, body: serde_json::Value) -> Res<(Uuid, String)> {
    let ca = ca.ok_or("this control plane issues no certificates")?;
    let request: enroll::Request = serde_json::from_value(body)?;
    let key = Point(unhex(&request.public_key).ok_or("bad public key")?);
    let verify = |authority: &[u8; 32]| {
        let message = enroll::message(&key.0, authority);
        let signature = bytes(&request.signature)?;
        signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, &key.0)
            .verify(&message, &signature)
            .map_err(|_| "the request is not signed by the new key")?;
        Ok::<_, crate::Error>(message)
    };
    match &request.proof {
        Proof::Token { id, mac } => {
            let id = unhex(id).ok_or("bad token ID")?;
            let message = verify(&id)?;
            enroll(ca, t, &key, &id, &message, &bytes(mac)?).await
        }
        Proof::Certificate { der, signature } => {
            let der = CertificateDer::from(bytes(der)?);
            let message = verify(&sha256(&der))?;
            renew(ca, t, &key, &der, &message, &bytes(signature)?).await
        }
    }
}

async fn enroll(
    ca: &Ca,
    t: &Transaction<'_>,
    key: &Point,
    id: &[u8; 32],
    message: &[u8],
    mac: &[u8],
) -> Res<(Uuid, String)> {
    let token = t
        .query_opt(
            "SELECT mac_key, public_key, sensor_id FROM enrolment_tokens
             WHERE token_id = $1 AND expires_at > now() FOR UPDATE",
            &[&&id[..]],
        )
        .await?
        .ok_or("the token is unknown or has expired")?;
    hmac::verify(&hmac::Key::new(hmac::HMAC_SHA256, token.get(0)), message, mac)
        .map_err(|_| "the token does not match the request")?;
    if token
        .get::<_, Option<&[u8]>>(1)
        .is_some_and(|used_by| used_by != key.0)
    {
        return Err("the token was already used".into());
    }
    let sensor: Uuid = token.get(2);
    let issued = ca.issue(sensor, key)?;
    t.execute(
        "UPDATE enrolment_tokens SET public_key = $2 WHERE token_id = $1",
        &[&&id[..], &&key.0[..]],
    )
    .await?;
    let changed = t
        .execute(
            "INSERT INTO sensors (sensor_id, name, sensor_group, arch, backend, cert_sha256, cert_expires_at)
             SELECT sensor_id, name, sensor_group, arch, backend, $2, $3 FROM enrolment_tokens WHERE token_id = $1
             ON CONFLICT (sensor_id) DO UPDATE
             SET (name, sensor_group, arch, backend, cert_sha256, cert_expires_at, next_cert_sha256, next_cert_expires_at)
               = (EXCLUDED.name, EXCLUDED.sensor_group, EXCLUDED.arch, EXCLUDED.backend, EXCLUDED.cert_sha256,
                  EXCLUDED.cert_expires_at, NULL, NULL)
             WHERE sensors.revoked_at IS NULL",
            &[&&id[..], &&issued.sha256[..], &issued.expires],
        )
        .await?;
    if changed == 0 {
        return Err("the sensor is revoked".into());
    }
    Ok((sensor, issued.pem))
}

async fn renew(
    ca: &Ca,
    t: &Transaction<'_>,
    key: &Point,
    old: &CertificateDer<'_>,
    message: &[u8],
    proof: &[u8],
) -> Res<(Uuid, String)> {
    let sensor = sensor_id(old)?;
    let certificate = webpki::EndEntityCert::try_from(old)?;
    // Certificates made by hand may have other kinds of keys than ours.
    let known = [
        webpki::ring::ECDSA_P256_SHA256,
        webpki::ring::ECDSA_P384_SHA384,
        webpki::ring::ED25519,
        webpki::ring::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
    ];
    if !known
        .iter()
        .any(|a| certificate.verify_signature(*a, message, proof).is_ok())
    {
        return Err("the request is not signed by the current key".into());
    }
    let issued = ca.issue(sensor, key)?;
    // The certificate it proved to have stays valid until the new one is used.
    let changed = t
        .execute(
            "UPDATE sensors SET
               cert_expires_at = CASE WHEN cert_sha256 = $2 THEN cert_expires_at ELSE next_cert_expires_at END,
               cert_sha256 = $2, next_cert_sha256 = $3, next_cert_expires_at = $4
             WHERE sensor_id = $1 AND revoked_at IS NULL AND (cert_sha256 = $2 OR next_cert_sha256 = $2)",
            &[&sensor, &&sha256(old)[..], &&issued.sha256[..], &issued.expires],
        )
        .await?;
    if changed == 0 {
        return Err(format!(
            "certificate {} is not registered, or was revoked",
            hex(&sha256(old))
        )
        .into());
    }
    Ok((sensor, issued.pem))
}

fn bytes(text: &str) -> Res<Vec<u8>> {
    let pairs = text
        .as_bytes()
        .chunks(2)
        .map(|p| std::str::from_utf8(p).ok().and_then(unhex::<1>));
    pairs
        .map(|b| Some(b?[0]))
        .collect::<Option<_>>()
        .ok_or_else(|| "bad hexadecimal".into())
}
