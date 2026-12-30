//! How a sensor asks for a certificate. Both ends use this module; the cryptography that
//! needs more than SHA-256 is left to them.
//!
//! A request proves that the sender has the new private key (`signature`), and why it may
//! have a certificate: it knows a one-time token, or has the key of its current certificate.
//! The control plane's network service can pass requests on, but cannot change or make one.

use crate::{sha256, unhex, Error};
use serde::{Deserialize, Serialize};

const DOMAIN: &[u8] = b"ngfw-certificate-request-v1\0";

/// All byte strings are lower-case hexadecimal.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// P-256, as an uncompressed point.
    pub public_key: String,
    /// ECDSA with SHA-256 (ASN.1) by the new key over [`message`].
    pub signature: String,
    pub proof: Proof,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "lowercase")]
pub enum Proof {
    /// HMAC-SHA-256 over [`message`]. The token itself is never sent.
    Token { id: String, mac: String },
    /// The current certificate (DER), and a signature by its key over [`message`].
    Certificate { der: String, signature: String },
}

/// What is signed. `authority` is the token ID or the SHA-256 of the current certificate.
pub fn message(public_key: &[u8], authority: &[u8; 32]) -> Vec<u8> {
    [DOMAIN, authority, public_key].concat()
}

/// The two halves of a token. The database stores both, but neither gives the token away.
pub struct Token {
    pub id: [u8; 32],
    pub mac_key: [u8; 32],
}

impl Token {
    pub fn parse(text: &str) -> Result<Self, Error> {
        let secret: [u8; 32] = unhex(text.trim()).ok_or("a token has 64 hexadecimal digits")?;
        let half = |label: &[u8]| sha256(&[label, &secret].concat());
        Ok(Self {
            id: half(b"ngfw-token-id\0"),
            mac_key: half(b"ngfw-token-mac\0"),
        })
    }
}
