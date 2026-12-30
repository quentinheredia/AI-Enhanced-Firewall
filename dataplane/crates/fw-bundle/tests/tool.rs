//! Runs against real bundles from `fw-dev`: cargo test -p fw-bundle --features dev-tools
#![cfg(feature = "dev-tools")]

use fw_bundle::keys::KeyRing;
use fw_bundle::model::{self, Device};
use fw_bundle::{release, tar};
use fw_model::{tree::Limits, Feature};
use std::path::PathBuf;
use std::process::Command;

struct Lab(PathBuf);
impl Lab {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("fw-bundle-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let lab = Self(dir);
        lab.run(&["keygen", lab.path("").as_str()]);
        lab
    }
    fn path(&self, f: &str) -> String {
        self.0.join(f).to_str().unwrap().into()
    }
    fn run(&self, args: &[&str]) {
        assert!(Command::new(env!("CARGO_BIN_EXE_fw-dev"))
            .args(args)
            .output()
            .unwrap()
            .status
            .success());
    }
    fn model(&self, seq: &str) -> Vec<u8> {
        self.run(&[
            "model",
            &self.path(""),
            seq,
            "4444",
            "8443",
            &self.path("m"),
        ]);
        std::fs::read(self.path("m")).unwrap()
    }
    fn keys(&self, role: &str) -> KeyRing {
        KeyRing::from_dir(&self.0.join(role)).unwrap()
    }
}
impl Drop for Lab {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn device(features: u64) -> Device {
    Device {
        class: "host-arm64",
        limits: Limits::EDGE,
        memory_cap: 16 << 20,
        features,
    }
}

#[test]
fn good_bundle_loads() {
    let lab = Lab::new("good");
    let b = lab.model("5");
    let r = release::verify(&b, &lab.keys("release"), "default", |_| 4).unwrap();
    let m = model::load(r.payload, &lab.keys("publisher"), &device(u64::MAX)).unwrap();
    assert_eq!(
        (m.default_escalate, m.default_drop, m.warmup.len()),
        (26_214, 62_259, 64)
    );
}

#[test]
fn every_flipped_byte_that_matters_is_caught() {
    let lab = Lab::new("flip");
    let b = lab.model("5");
    let keys = lab.keys("release");
    let mut accepted = Vec::new();
    for i in 0..b.len() {
        let mut bad = b.clone();
        bad[i] ^= 0x01;
        if release::verify(&bad, &keys, "default", |_| 0).is_ok() {
            accepted.push(i);
        }
    }
    // Only file padding is outside the signature, and it is never read.
    let files = tar::read(
        &b,
        &[
            ("manifest.json", 4096),
            ("manifest.sig", 64),
            ("payload.bin", 1 << 20),
        ],
    )
    .unwrap();
    let base = b.as_ptr() as usize;
    let inside = |i: usize| {
        files.iter().any(|f| {
            (f.as_ptr() as usize - base..f.as_ptr() as usize - base + f.len()).contains(&i)
        })
    };
    assert!(accepted.iter().all(|i| !inside(*i)));
    assert!(accepted.len() < 1500, "{}", accepted.len());
}

#[test]
fn replay_wrong_group_and_wrong_key_are_refused() {
    let lab = Lab::new("replay");
    let b = lab.model("5");
    let keys = lab.keys("release");
    let err = |r: Result<release::Release, String>| r.unwrap_err();
    assert!(err(release::verify(&b, &keys, "default", |_| 5)).contains("replay"));
    assert!(err(release::verify(&b, &keys, "other", |_| 0)).contains("group"));
    // A publisher key must not be able to release anything.
    assert!(err(release::verify(
        &b,
        &lab.keys("publisher"),
        "default",
        |_| 0
    ))
    .contains("signature"));
}

#[test]
fn model_needing_an_unavailable_feature_is_refused() {
    let lab = Lab::new("feature");
    let b = lab.model("5");
    let r = release::verify(&b, &lab.keys("release"), "default", |_| 0).unwrap();
    let e = model::load(
        r.payload,
        &lab.keys("publisher"),
        &device(!Feature::DstPort.bit()),
    )
    .err()
    .unwrap();
    assert_eq!(e, "this sensor does not extract DST_PORT");
}

#[test]
fn archive_shape_is_strict() {
    let want = [("a", 10), ("b", 10)];
    let ok = tar::write(&[("a", b"1"), ("b", b"")]);
    assert_eq!(tar::read(&ok, &want).unwrap(), [&b"1"[..], b""]);
    for bad in [
        tar::write(&[("b", b"1"), ("a", b"2")]),
        tar::write(&[("a", b"1")]),
        tar::write(&[("a", b"1"), ("b", b"2"), ("c", b"3")]),
        tar::write(&[("a", b"12345678901"), ("b", b"2")]),
        tar::write(&[("../a", b"1"), ("b", b"2")]),
        ok[..700].to_vec(),
    ] {
        assert!(tar::read(&bad, &want).is_err());
    }
}
