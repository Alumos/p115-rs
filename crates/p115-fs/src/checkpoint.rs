//! Remembers an unfinished multipart upload on disk, so a later process can continue it.
//!
//! Only the identity of the transfer is stored. Which parts arrived is always asked from OSS.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};
use std::{fs, io};

use serde::{Deserialize, Serialize};

/// Older transfers are started again: 115 does not promise to keep them.
const MAX_AGE: Duration = Duration::from_hours(7 * 24);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Checkpoint {
    pub bucket: String,
    pub object: String,
    pub pickcode: String,
    pub upload_id: String,
    pub part_size: u64,
}

/// The checkpoint file of one (content, target folder) pair.
#[derive(Debug)]
pub(crate) struct CheckpointFile(PathBuf);

impl CheckpointFile {
    pub(crate) fn new(dir: &Path, sha1: &str, size: u64, target_cid: u64) -> Self {
        Self(dir.join(format!("{sha1}-{size}-{target_cid}.json")))
    }

    pub(crate) fn load(&self) -> Option<Checkpoint> {
        if is_expired(&self.0) {
            self.clear();
            return None;
        }
        let saved: Checkpoint = serde_json::from_slice(&fs::read(&self.0).ok()?).ok()?;
        (saved.part_size > 0).then_some(saved)
    }

    /// Also drops expired checkpoints of other files, which nobody came back for.
    pub(crate) fn save(&self, checkpoint: &Checkpoint) -> io::Result<()> {
        let dir = self.0.parent().unwrap_or(Path::new("."));
        fs::create_dir_all(dir)?;
        for entry in fs::read_dir(dir)?.flatten() {
            let path = entry.path();
            if path.extension().is_some_and(|ext| ext == "json") && is_expired(&path) {
                let _ = fs::remove_file(path);
            }
        }
        let temp = self.0.with_extension("tmp");
        fs::write(&temp, serde_json::to_vec(checkpoint)?)?;
        fs::rename(temp, &self.0)
    }

    pub(crate) fn clear(&self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn is_expired(path: &Path) -> bool {
    fs::metadata(path)
        .and_then(|meta| meta.modified())
        .is_ok_and(|at| SystemTime::now().duration_since(at).unwrap_or_default() > MAX_AGE)
}
