use crate::{unhex, Error};
use ed25519_dalek::{Signature, VerifyingKey};
use std::path::Path;

/// Pinned public keys. A sensor holds no private key for bundles.
#[derive(Default)]
pub struct KeyRing(Vec<(String, VerifyingKey)>);

impl KeyRing {
    pub fn add(&mut self, id: &str, key: &[u8; 32]) -> Result<(), Error> {
        let key = VerifyingKey::from_bytes(key).map_err(|e| format!("key {id}: {e}"))?;
        if key.is_weak() {
            return Err(format!("key {id}: weak public key"));
        }
        self.0.push((id.to_owned(), key));
        Ok(())
    }

    /// Loads `<key_id>.pub` files, each with 64 hexadecimal digits. At least one is needed.
    pub fn from_dir(dir: &Path) -> Result<Self, Error> {
        let ring = Self::from_dir_or_empty(dir)?;
        if ring.0.is_empty() {
            return Err(format!("{}: no *.pub keys", dir.display()));
        }
        Ok(ring)
    }

    /// The same for model authors, of which a new installation has none. An empty ring
    /// verifies nothing, so every model is refused.
    pub fn from_dir_or_empty(dir: &Path) -> Result<Self, Error> {
        let mut ring = Self::default();
        let fail = |e: std::io::Error| format!("{}: {e}", dir.display());
        for entry in std::fs::read_dir(dir).map_err(fail)? {
            let path = entry.map_err(fail)?.path();
            if path.extension().is_none_or(|e| e != "pub") {
                continue;
            }
            let id = path
                .file_stem()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned();
            let text = std::fs::read_to_string(&path).map_err(fail)?;
            let key = unhex(text.trim()).ok_or_else(|| format!("key {id}: want 64 hex digits"))?;
            ring.add(&id, &key)?;
        }
        Ok(ring)
    }

    /// Returns the ID of the key that signed `domain || message`. All keys are tried, so
    /// nothing inside the message is trusted before the signature is known to be good.
    pub fn verify(&self, domain: &[u8], message: &[u8], signature: &[u8]) -> Result<&str, Error> {
        let signature = Signature::from_slice(signature).map_err(|_| "malformed signature")?;
        let signed = [domain, message].concat();
        self.0
            .iter()
            .find(|(_, k)| k.verify_strict(&signed, &signature).is_ok())
            .map(|(id, _)| id.as_str())
            .ok_or_else(|| "signature does not match any pinned key".into())
    }
}
