//! Accepted bundles on disk: `<kind>.current` and `<kind>.previous`.
//! They are verified again on every start, so editing a file gains nothing.

use fw_bundle::release::Kind;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

pub struct Store(PathBuf);

impl Store {
    pub fn open(dir: &Path) -> io::Result<Self> {
        fs::create_dir_all(dir.join("inbox"))?;
        Ok(Self(dir.to_owned()))
    }
    pub fn inbox(&self) -> PathBuf {
        self.0.join("inbox")
    }
    fn path(&self, kind: Kind, which: &str) -> PathBuf {
        self.0.join(format!(
            "{}.{which}",
            if kind == Kind::Acl { "acl" } else { "model" }
        ))
    }

    /// Survives a power cut at any point: there is always a complete current or previous.
    pub fn save(&self, kind: Kind, bundle: &[u8]) -> io::Result<()> {
        let (new, current) = (self.path(kind, "new"), self.path(kind, "current"));
        let mut f = File::create(&new)?;
        f.write_all(bundle)?;
        f.sync_all()?;
        if current.exists() {
            fs::rename(&current, self.path(kind, "previous"))?;
        }
        fs::rename(&new, &current)?;
        File::open(&self.0)?.sync_all()
    }

    /// Candidates for start-up, best first.
    pub fn saved(&self, kind: Kind) -> Vec<Vec<u8>> {
        ["current", "previous"]
            .iter()
            .filter_map(|w| fs::read(self.path(kind, w)).ok())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_the_last_two_per_kind() {
        let dir = std::env::temp_dir().join(format!("ngfw-store-{}", std::process::id()));
        let s = Store::open(&dir).unwrap();
        assert!(s.saved(Kind::Acl).is_empty());
        for b in [b"1", b"2", b"3"] {
            s.save(Kind::Acl, b).unwrap();
        }
        s.save(Kind::Model, b"m").unwrap();
        assert_eq!(s.saved(Kind::Acl), [b"3", b"2"]);
        assert_eq!(s.saved(Kind::Model), [b"m"]);
        fs::remove_dir_all(dir).unwrap();
    }
}
