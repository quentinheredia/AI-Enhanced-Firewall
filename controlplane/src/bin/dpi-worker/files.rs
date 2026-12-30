//! Suricata starts a new file every hour, named by time. They are read in that order, and
//! old ones are deleted, because nothing else does it.

use control_api::{log, Res};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

const CHUNK: u64 = 4 << 20;
/// Files that were read stay this long for people to look at, if there is room.
const KEEP: Duration = Duration::from_secs(24 * 3600);
const KEEP_BYTES: u64 = 2 << 30;

/// A place in the files. Everything before it has been dealt with.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Place {
    pub file: String,
    pub position: u64,
}

/// A line and the place after it.
type Line = (Vec<u8>, Place);

pub struct Files {
    pub dir: PathBuf,
}

impl Files {
    fn list(&self) -> Res<Vec<String>> {
        let entries = std::fs::read_dir(&self.dir).map_err(|e| format!("{}: {e}", self.dir.display()))?;
        let mut names: Vec<String> = entries
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter(|n| n.starts_with("eve-") && n.ends_with(".json"))
            .collect();
        names.sort();
        Ok(names)
    }

    /// The next complete lines, each with the place after it, and where to go on. No lines and
    /// an unchanged place mean that there is nothing new.
    pub fn read(&self, from: &Place) -> Res<(Vec<Line>, Place)> {
        // Listed before reading: if there is a newer file, this one gets no more lines.
        let names = self.list()?;
        let next = names.iter().find(|n| **n > from.file);
        let start_of_next = |default: &Place| {
            next.map_or_else(
                || default.clone(),
                |n| Place {
                    file: n.clone(),
                    position: 0,
                },
            )
        };
        if !names.contains(&from.file) {
            return Ok((Vec::new(), start_of_next(from)));
        }
        let mut file = File::open(self.dir.join(&from.file))?;
        let mut start = from.position;
        if file.metadata()?.len() < start {
            log("warn", "file_became_shorter", &from.file);
            start = 0;
        }
        file.seek(SeekFrom::Start(start))?;
        let mut data = Vec::new();
        file.take(CHUNK).read_to_end(&mut data)?;
        let mut lines = Vec::new();
        let mut end = start;
        for line in data.split_inclusive(|b| *b == b'\n') {
            if !line.ends_with(b"\n") {
                break;
            }
            end += line.len() as u64;
            let place = Place {
                file: from.file.clone(),
                position: end,
            };
            lines.push((line.to_vec(), place));
        }
        if lines.is_empty() && data.len() as u64 == CHUNK {
            log("error", "line_too_long", &format!("{} at {start}", from.file));
            end += CHUNK; // the rest of it will not parse and is skipped, too
        }
        let after = Place {
            file: from.file.clone(),
            position: end,
        };
        // What is left over then was cut off when Suricata died.
        let done = lines.is_empty() && (data.len() as u64) < CHUNK;
        Ok((lines, if done { start_of_next(&after) } else { after }))
    }

    /// Deletes old files, and never one that still has to be read.
    pub fn tidy(&self, unread: &Place) -> Res<()> {
        let mut room = KEEP_BYTES;
        for name in self.list()?.iter().rev().filter(|n| **n < unread.file) {
            let path = self.dir.join(name);
            let about = std::fs::metadata(&path)?;
            let age = SystemTime::now()
                .duration_since(about.modified()?)
                .unwrap_or_default();
            room = room.saturating_sub(about.len());
            if age > KEEP || room == 0 {
                std::fs::remove_file(&path)?;
                log("info", "file_deleted", name);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::write;

    #[test]
    fn follows_files() {
        let dir = std::env::temp_dir().join(format!("eve-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let files = Files { dir: dir.clone() };
        let mut place = Place::default();
        let mut step = || {
            let (lines, next) = files.read(&place).unwrap();
            place = next;
            let lines: Vec<_> = lines
                .into_iter()
                .map(|(l, _)| String::from_utf8(l).unwrap())
                .collect();
            lines.concat()
        };
        assert_eq!(step(), "");
        write(dir.join("eve-1.json"), "a\nb\nhal").unwrap();
        write(dir.join("other.json"), "x\n").unwrap();
        assert_eq!((step(), step(), step()), ("".into(), "a\nb\n".into(), "".into()));
        write(dir.join("eve-1.json"), "a\nb\nhalf\ncut").unwrap();
        write(dir.join("eve-2.json"), "c\n").unwrap();
        assert_eq!(
            (step(), step(), step()),
            ("half\n".into(), "".into(), "c\n".into())
        );
        write(dir.join("eve-2.json"), "").unwrap();
        step();
        write(dir.join("eve-2.json"), "d\n").unwrap();
        assert_eq!(step(), "d\n");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
