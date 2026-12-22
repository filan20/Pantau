//! Tamper-evident append-only raw log archive using a SHA-256 hash chain.
//!
//! Each archived record links to the previous record's SHA-256 hash so any
//! modification, insertion or deletion breaks verification and pinpoints the
//! corrupted sequence number.

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::StoreError;

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveRecord {
    pub seq: u64,
    pub timestamp: String,
    pub prev_hash: String,
    pub hash: String,
    pub raw: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    pub records_checked: u64,
    pub valid: bool,
    pub head_hash: String,
    pub error: Option<String>,
}

pub struct HashChainArchive {
    path: PathBuf,
    next_seq: u64,
    last_hash: String,
}

impl HashChainArchive {
    /// Opens an existing hash-chain archive or prepares a new one at `path`.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        let mut next_seq = 1u64;
        let mut last_hash = GENESIS_HASH.to_string();

        if path.exists() {
            let file = File::open(path)?;
            for line in BufReader::new(file).lines() {
                let line = line?;
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(rec) = serde_json::from_str::<ArchiveRecord>(trimmed) {
                    next_seq = rec.seq + 1;
                    last_hash = rec.hash;
                }
            }
        }

        Ok(Self {
            path: path.to_path_buf(),
            next_seq,
            last_hash,
        })
    }

    /// Appends one raw log line to the hash chain and flushes it to disk.
    pub fn append(&mut self, ts: DateTime<Utc>, raw: &str) -> Result<ArchiveRecord, StoreError> {
        let timestamp = ts.to_rfc3339();
        let hash = compute_hash(self.next_seq, &timestamp, &self.last_hash, raw);
        let record = ArchiveRecord {
            seq: self.next_seq,
            timestamp,
            prev_hash: self.last_hash.clone(),
            hash: hash.clone(),
            raw: raw.to_string(),
        };

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        let line = serde_json::to_string(&record)?;
        writeln!(file, "{line}")?;

        self.next_seq += 1;
        self.last_hash = hash;
        Ok(record)
    }

    /// Verifies every record in `path` from the genesis hash to the head.
    pub fn verify(path: &Path) -> Result<VerifyReport, StoreError> {
        let file = File::open(path)?;
        let mut expected_seq = 1u64;
        let mut expected_prev = GENESIS_HASH.to_string();
        let mut count = 0u64;

        for (idx, line) in BufReader::new(file).lines().enumerate() {
            let line = line?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let rec: ArchiveRecord = match serde_json::from_str(trimmed) {
                Ok(r) => r,
                Err(err) => {
                    return Ok(VerifyReport {
                        records_checked: count,
                        valid: false,
                        head_hash: expected_prev,
                        error: Some(format!("malformed JSON on line {}: {err}", idx + 1)),
                    });
                }
            };

            if rec.seq != expected_seq {
                return Ok(VerifyReport {
                    records_checked: count,
                    valid: false,
                    head_hash: expected_prev,
                    error: Some(format!(
                        "sequence gap at line {}: expected seq {}, got {}",
                        idx + 1,
                        expected_seq,
                        rec.seq
                    )),
                });
            }

            if rec.prev_hash != expected_prev {
                return Ok(VerifyReport {
                    records_checked: count,
                    valid: false,
                    head_hash: expected_prev,
                    error: Some(format!("broken prev_hash link at seq {}", rec.seq)),
                });
            }

            let recomputed = compute_hash(rec.seq, &rec.timestamp, &rec.prev_hash, &rec.raw);
            if rec.hash != recomputed {
                return Ok(VerifyReport {
                    records_checked: count,
                    valid: false,
                    head_hash: expected_prev,
                    error: Some(format!("hash mismatch (tampered payload) at seq {}", rec.seq)),
                });
            }

            expected_prev = rec.hash;
            expected_seq += 1;
            count += 1;
        }

        Ok(VerifyReport {
            records_checked: count,
            valid: true,
            head_hash: expected_prev,
            error: None,
        })
    }
}

fn compute_hash(seq: u64, timestamp: &str, prev_hash: &str, raw: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(seq.to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(timestamp.as_bytes());
    hasher.update(b"|");
    hasher.update(prev_hash.as_bytes());
    hasher.update(b"|");
    hasher.update(raw.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_intact_chain_and_detects_tampering() {
        let path = std::env::temp_dir().join(format!(
            "pantau-archive-test-{}.jsonl",
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));

        let mut archive = HashChainArchive::open(&path).unwrap();
        archive.append(Utc::now(), "event line 1").unwrap();
        archive.append(Utc::now(), "event line 2").unwrap();
        archive.append(Utc::now(), "event line 3").unwrap();

        let ok = HashChainArchive::verify(&path).unwrap();
        assert!(ok.valid);
        assert_eq!(ok.records_checked, 3);

        // Tamper with payload of line 2.
        let content = fs::read_to_string(&path).unwrap();
        let tampered = content.replace("event line 2", "event line 2 TAMPERED");
        fs::write(&path, tampered).unwrap();

        let bad = HashChainArchive::verify(&path).unwrap();
        assert!(!bad.valid);
        assert!(bad.error.unwrap().contains("seq 2"));

        let _ = fs::remove_file(&path);
    }
}
