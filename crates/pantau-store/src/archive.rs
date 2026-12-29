//! Tamper-evident append-only raw log archive using a SHA-256 hash chain.
//!
//! Each archived record links to the previous record's SHA-256 hash so any
//! modification, insertion or deletion breaks verification and pinpoints the
//! corrupted sequence number.
//!
//! Keeps a persistent buffered file handle for high-throughput writes, seeks from
//! the tail on startup for fast recovery on large archives, and supports optional
//! size-based rotation into independently verifiable archive segments.

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::StoreError;

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const TAIL_SEEK_WINDOW: u64 = 64 * 1024;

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
    writer: BufWriter<File>,
    next_seq: u64,
    last_hash: String,
    current_bytes: u64,
    max_bytes: Option<u64>,
}

impl HashChainArchive {
    /// Opens an existing hash-chain archive or prepares a new one at `path`
    /// without size-based rotation.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        Self::open_with_rotation(path, None)
    }

    /// Opens an existing hash-chain archive or prepares a new one at `path`.
    /// When `max_bytes` is `Some(limit)` and `limit > 0`, the active archive rotates
    /// to a timestamped segment file once its size reaches `limit`.
    pub fn open_with_rotation(path: &Path, max_bytes: Option<u64>) -> Result<Self, StoreError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        let (next_seq, last_hash, current_bytes) = if path.exists() {
            let meta = fs::metadata(path)?;
            let len = meta.len();
            if len == 0 {
                (1u64, GENESIS_HASH.to_string(), 0u64)
            } else if let Some(last) = read_last_record(path, len)? {
                (last.seq + 1, last.hash, len)
            } else {
                (1u64, GENESIS_HASH.to_string(), len)
            }
        } else {
            (1u64, GENESIS_HASH.to_string(), 0u64)
        };

        let file = OpenOptions::new().create(true).append(true).open(path)?;
        let max_bytes = max_bytes.filter(|&b| b > 0);

        Ok(Self {
            path: path.to_path_buf(),
            writer: BufWriter::with_capacity(64 * 1024, file),
            next_seq,
            last_hash,
            current_bytes,
            max_bytes,
        })
    }

    /// Appends one raw log line to the buffered hash chain, rotating first if the
    /// active segment has reached `max_bytes`.
    pub fn append(&mut self, ts: DateTime<Utc>, raw: &str) -> Result<ArchiveRecord, StoreError> {
        if let Some(limit) = self.max_bytes
            && self.current_bytes >= limit
        {
            self.rotate(ts)?;
        }

        let timestamp = ts.to_rfc3339();
        let hash = compute_hash(self.next_seq, &timestamp, &self.last_hash, raw);
        let record = ArchiveRecord {
            seq: self.next_seq,
            timestamp,
            prev_hash: self.last_hash.clone(),
            hash: hash.clone(),
            raw: raw.to_string(),
        };

        let line = serde_json::to_string(&record)?;
        self.writer.write_all(line.as_bytes())?;
        self.writer.write_all(b"\n")?;
        self.current_bytes += (line.len() + 1) as u64;

        self.next_seq += 1;
        self.last_hash = hash;
        Ok(record)
    }

    /// Flushes any buffered records to the OS file descriptor.
    pub fn flush(&mut self) -> Result<(), StoreError> {
        self.writer.flush()?;
        Ok(())
    }

    fn rotate(&mut self, ts: DateTime<Utc>) -> Result<(), StoreError> {
        self.writer.flush()?;

        let rotated_path = next_rotated_path(&self.path, ts);
        // Replace writer with a temporary file handle before renaming on Windows.
        let tmp_open = OpenOptions::new().create(true).append(true).open(&rotated_path);
        drop(tmp_open);
        let _ = fs::remove_file(&rotated_path);

        // Close active handle by swapping in a placeholder file? On Windows, rename fails while
        // the file is still open, so we flush, replace with a new temp file after closing via
        // helper scope below.
        let stem_tmp = self.path.with_extension("jsonl.rotating");
        let placeholder = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&stem_tmp)?;
        let old_writer = std::mem::replace(
            &mut self.writer,
            BufWriter::with_capacity(64 * 1024, placeholder),
        );
        drop(old_writer);

        fs::rename(&self.path, &rotated_path)?;
        let new_file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        let tmp_writer = std::mem::replace(
            &mut self.writer,
            BufWriter::with_capacity(64 * 1024, new_file),
        );
        drop(tmp_writer);
        let _ = fs::remove_file(&stem_tmp);

        self.next_seq = 1;
        self.last_hash = GENESIS_HASH.to_string();
        self.current_bytes = 0;
        Ok(())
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

impl Drop for HashChainArchive {
    fn drop(&mut self) {
        let _ = self.writer.flush();
    }
}

/// Reads the last valid `ArchiveRecord` in O(1) by seeking near the end of `path`,
/// falling back to a full scan if the final line exceeds `TAIL_SEEK_WINDOW`.
fn read_last_record(path: &Path, file_len: u64) -> Result<Option<ArchiveRecord>, StoreError> {
    let mut file = File::open(path)?;
    if file_len > TAIL_SEEK_WINDOW {
        file.seek(SeekFrom::End(-(TAIL_SEEK_WINDOW as i64)))?;
        let mut tail = String::new();
        file.read_to_string(&mut tail)?;
        // Skip potentially partial first line after arbitrary byte seek.
        let slice = match tail.find('\n') {
            Some(pos) => &tail[pos + 1..],
            None => "",
        };
        for line in slice.lines().rev() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(rec) = serde_json::from_str::<ArchiveRecord>(trimmed) {
                return Ok(Some(rec));
            }
        }
    }

    // Fallback for small files or unusually long final line.
    file.seek(SeekFrom::Start(0))?;
    let mut last = None;
    for line in BufReader::new(file).lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(rec) = serde_json::from_str::<ArchiveRecord>(trimmed) {
            last = Some(rec);
        }
    }
    Ok(last)
}

fn next_rotated_path(base: &Path, ts: DateTime<Utc>) -> PathBuf {
    let stamp = ts.format("%Y%m%d-%H%M%S");
    let stem = base
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("archive");
    let ext = base.extension().and_then(|e| e.to_str()).unwrap_or("jsonl");
    let parent = base.parent().unwrap_or_else(|| Path::new(""));

    let mut candidate = parent.join(format!("{stem}-{stamp}.{ext}"));
    let mut counter = 1u32;
    while candidate.exists() {
        candidate = parent.join(format!("{stem}-{stamp}-{counter}.{ext}"));
        counter += 1;
    }
    candidate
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
    fn verifies_intact_chain_across_reopen_and_detects_tampering() {
        let path = std::env::temp_dir().join(format!(
            "pantau-archive-test-{}.jsonl",
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));

        {
            let mut archive = HashChainArchive::open(&path).unwrap();
            archive.append(Utc::now(), "event line 1").unwrap();
            archive.append(Utc::now(), "event line 2").unwrap();
            archive.flush().unwrap();
        }
        {
            let mut archive = HashChainArchive::open(&path).unwrap();
            archive.append(Utc::now(), "event line 3").unwrap();
            archive.flush().unwrap();
        }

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

    #[test]
    fn rotates_archive_when_max_bytes_reached_with_both_segments_valid() {
        let dir = std::env::temp_dir().join(format!(
            "pantau-archive-rot-{}",
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("archive.jsonl");

        let mut archive = HashChainArchive::open_with_rotation(&path, Some(300)).unwrap();
        for i in 0..6 {
            archive
                .append(Utc::now(), &format!("log payload line {i} with extra bytes"))
                .unwrap();
        }
        archive.flush().unwrap();
        drop(archive);

        let files: Vec<PathBuf> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("jsonl"))
            .collect();
        assert!(files.len() >= 2, "expected rotated segment(s), found {:?}", files);

        let mut total_records = 0u64;
        for f in &files {
            let report = HashChainArchive::verify(f).unwrap();
            assert!(report.valid, "segment {:?} failed verify: {:?}", f, report.error);
            total_records += report.records_checked;
        }
        assert_eq!(total_records, 6);

        let _ = fs::remove_dir_all(&dir);
    }
}
