//! The sensor's key and certificate on disk, and requests for new ones.
//!
//! A new pair is first kept next to the old one (`*.new`) and takes its place only after the
//! control plane accepted it. A crash at any point leaves at least one complete pair.

use fw_bundle::enroll::{message, Proof, Request, Token};
use fw_bundle::{hex, sha256, x509};
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING as P256};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;
use rustls::SignatureScheme;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

type Res<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// A key with its certificate chain.
pub struct Pair {
    pub key: PrivateKeyDer<'static>,
    pub chain: Vec<CertificateDer<'static>>,
}

impl Pair {
    /// Start and end of validity in Unix time.
    pub fn validity(&self) -> Option<(u64, u64)> {
        x509::validity(self.chain.first()?)
    }

    /// Renewal starts when a third of the lifetime is left: day 20 of 30.
    pub fn is_due(&self, now: u64) -> bool {
        self.validity()
            .is_some_and(|(from, to)| now >= from + to.saturating_sub(from) / 3 * 2)
    }
}

pub struct Identity {
    dir: PathBuf,
}

impl Identity {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    pub fn ca(&self) -> PathBuf {
        self.dir.join("ca.pem")
    }

    pub fn current(&self) -> Res<Pair> {
        read(&self.dir.join("sensor.pem"), &self.dir.join("sensor.key"))
    }

    /// The new pair that is waiting for its first use, if any.
    pub fn staged(&self) -> Option<Pair> {
        let (pem, key) = (
            self.dir.join("sensor.pem.new"),
            self.dir.join("sensor.key.new"),
        );
        if pem.exists() && !key.exists() {
            // Interrupted between the two steps of `commit`.
            let _ = self.commit();
        }
        read(&pem, &key).ok()
    }

    /// The staged pair works: it replaces the current one.
    pub fn commit(&self) -> Res<()> {
        // The key first: `staged` recognises and completes this half-finished state.
        for name in ["sensor.key", "sensor.pem"] {
            match fs::rename(self.dir.join(format!("{name}.new")), self.dir.join(name)) {
                Err(e) if e.kind() != ErrorKind::NotFound => return Err(e.into()),
                _ => {}
            }
        }
        Ok(File::open(&self.dir)?.sync_all()?)
    }

    /// The staged pair does not work.
    pub fn discard(&self) {
        for name in ["sensor.pem.new", "sensor.key.new"] {
            let _ = fs::remove_file(self.dir.join(name));
        }
    }

    /// A request that is allowed by a one-time token.
    pub fn enroll_request(&self, token: &Token) -> Res<Request> {
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &token.mac_key);
        self.request(&token.id, |message| {
            let mac = hex(ring::hmac::sign(&key, message).as_ref());
            Ok(Proof::Token {
                id: hex(&token.id),
                mac,
            })
        })
    }

    /// A request that is allowed by the certificate in use.
    pub fn renew_request(&self, crypto: &CryptoProvider, current: &Pair) -> Res<Request> {
        let der = current.chain.first().ok_or("no certificate")?;
        self.request(&sha256(der), |message| {
            let key = crypto
                .key_provider
                .load_private_key(current.key.clone_key())?;
            let signer = key.choose_scheme(&[
                SignatureScheme::ECDSA_NISTP256_SHA256,
                SignatureScheme::ECDSA_NISTP384_SHA384,
                SignatureScheme::ED25519,
                SignatureScheme::RSA_PSS_SHA256,
            ]);
            let signature = signer
                .ok_or("this kind of key cannot renew")?
                .sign(message)?;
            Ok(Proof::Certificate {
                der: hex(der),
                signature: hex(&signature),
            })
        })
    }

    fn request(&self, authority: &[u8; 32], prove: impl Fn(&[u8]) -> Res<Proof>) -> Res<Request> {
        let random = SystemRandom::new();
        let pair = self.new_key(&random)?;
        let public_key = pair.public_key().as_ref();
        let message = message(public_key, authority);
        let signature = pair.sign(&random, &message).map_err(|_| "cannot sign")?;
        Ok(Request {
            public_key: hex(public_key),
            signature: hex(signature.as_ref()),
            proof: prove(&message)?,
        })
    }

    /// The key for the next certificate. It is kept across attempts, so that a request whose
    /// answer was lost can be repeated.
    fn new_key(&self, random: &SystemRandom) -> Res<EcdsaKeyPair> {
        let file = self.dir.join("sensor.key.new");
        if let Ok(key) = PrivateKeyDer::from_pem_file(&file) {
            if let Ok(pair) = EcdsaKeyPair::from_pkcs8(&P256, key.secret_der(), random) {
                return Ok(pair);
            }
        }
        let der = EcdsaKeyPair::generate_pkcs8(&P256, random).map_err(|_| "cannot make a key")?;
        write(&file, &pem("PRIVATE KEY", der.as_ref()), 0o600)?;
        EcdsaKeyPair::from_pkcs8(&P256, der.as_ref(), random).map_err(|e| e.to_string().into())
    }

    /// Keeps a certificate that was issued for the new key, after checking that it is one.
    pub fn stage(&self, crypto: &CryptoProvider, pem: &[u8]) -> Res<Pair> {
        let chain = CertificateDer::pem_slice_iter(pem).collect::<Result<Vec<_>, _>>()?;
        let key = PrivateKeyDer::from_pem_file(self.dir.join("sensor.key.new"))?;
        CertifiedKey::from_der(chain.clone(), key.clone_key(), crypto)
            .map_err(|e| format!("the certificate received is not usable: {e}"))?;
        x509::validity(chain.first().ok_or("no certificate received")?)
            .ok_or("certificate without validity")?;
        write(&self.dir.join("sensor.pem.new"), pem, 0o644)?;
        Ok(Pair { key, chain })
    }
}

pub fn certificates(file: &Path) -> Res<Vec<CertificateDer<'static>>> {
    let all = CertificateDer::pem_file_iter(file).and_then(|c| c.collect());
    all.map_err(|e| format!("{}: {e}", file.display()).into())
}

fn read(pem: &Path, key: &Path) -> Res<Pair> {
    let chain = certificates(pem)?;
    let fail = |e: &dyn std::fmt::Display| format!("{}: {e}", key.display());
    let mode = fs::metadata(key)
        .map_err(|e| fail(&e))?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        return Err(fail(&"other users can access the private key; use mode 0600").into());
    }
    Ok(Pair {
        key: PrivateKeyDer::from_pem_file(key).map_err(|e| fail(&e))?,
        chain,
    })
}

/// Replaces a file in one step; after a power failure there is the old one or the new one.
fn write(file: &Path, contents: &[u8], mode: u32) -> Res<()> {
    let part = file.with_extension("part");
    let _ = fs::remove_file(&part); // its mode would otherwise be kept
    let result = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&part)?;
        f.write_all(contents)?;
        f.sync_all()?;
        fs::rename(&part, file)?;
        File::open(file.parent().unwrap_or(Path::new(".")))?.sync_all()
    })();
    result.map_err(|e: std::io::Error| format!("{}: {e}", file.display()).into())
}

fn pem(label: &str, der: &[u8]) -> Vec<u8> {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = format!("-----BEGIN {label}-----\n").into_bytes();
    for line in der.chunks(48) {
        for group in line.chunks(3) {
            let n = group.iter().fold(0, |n, b| n << 8 | u32::from(*b)) << (8 * (3 - group.len()));
            for i in 0..4 {
                let digit = DIGITS[(n >> (18 - 6 * i) & 63) as usize];
                out.push(if i <= group.len() { digit } else { b'=' });
            }
        }
        out.push(b'\n');
    }
    out.extend(format!("-----END {label}-----\n").bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn directory(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ngfw-identity-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        dir
    }

    #[test]
    fn pem_round_trip() {
        for n in [1, 2, 3, 47, 48, 49, 138] {
            let der: Vec<u8> = (0..n).collect();
            let key = PrivateKeyDer::from_pem_slice(&pem("PRIVATE KEY", &der)).unwrap();
            assert_eq!(key.secret_der(), der);
        }
    }

    #[test]
    fn a_repeated_request_uses_the_same_private_key_file() {
        let dir = directory("repeat");
        let token = Token::parse(&"ab".repeat(32)).unwrap();
        let id = Identity::new(dir.clone());
        let first = id.enroll_request(&token).unwrap();
        assert_eq!(
            id.enroll_request(&token).unwrap().public_key,
            first.public_key
        );
        assert_eq!(
            fs::metadata(dir.join("sensor.key.new"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        fs::write(dir.join("sensor.key.new"), "damaged").unwrap();
        assert_ne!(
            id.enroll_request(&token).unwrap().public_key,
            first.public_key
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_interrupted_commit_is_completed() {
        let dir = directory("commit");
        let put = |name: &str, text: &str| fs::write(dir.join(name), text).unwrap();
        // The state between the two renames: new key in place, new certificate not yet.
        put("sensor.key", "new key");
        put("sensor.pem", "old certificate");
        put("sensor.pem.new", "new certificate");
        assert!(Identity::new(dir.clone()).staged().is_none());
        assert_eq!(
            fs::read_to_string(dir.join("sensor.pem")).unwrap(),
            "new certificate"
        );
        assert!(!dir.join("sensor.pem.new").exists());
        fs::remove_dir_all(dir).unwrap();
    }
}
