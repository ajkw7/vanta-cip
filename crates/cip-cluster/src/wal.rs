#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! Durable CRC32-framed Write-Ahead Log (WAL) and atomic snapshot storage.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::crc32::crc32;
use crate::error::ClusterError;
use crate::state_machine::ClientRequest;

const WAL_MAGIC: [u8; 4] = *b"CIPW";
const SNAPSHOT_MAGIC: [u8; 4] = *b"CIPS";
const FRAME_HEADER_LEN: usize = 12;
const MAX_FRAME_LEN: usize = 64 * 1024 * 1024;

/// A single replicated entry in the Raft log.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub index: u64,
    pub term: u64,
    pub request: ClientRequest,
}

/// Records appended to the WAL before acknowledging Raft RPCs or client writes.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum WalRecord {
    HardState {
        current_term: u64,
        voted_for: Option<u64>,
    },
    AppendEntry(LogEntry),
    TruncateFrom(u64),
}

/// Serialized state machine snapshot persisted atomically.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotFile {
    pub last_included_index: u64,
    pub last_included_term: u64,
    pub state_bytes: Vec<u8>,
}

/// Recovered persistent Raft state loaded from snapshot + WAL on startup.
#[derive(Debug)]
pub struct RecoveredState {
    pub current_term: u64,
    pub voted_for: Option<u64>,
    pub snapshot: Option<SnapshotFile>,
    pub entries: Vec<LogEntry>,
    pub truncated_tails: u64,
}

/// Append-only WAL backed by `wal.log` and `snapshot.bin` inside `dir`.
#[derive(Debug)]
pub struct Wal {
    dir: PathBuf,
    file: File,
}

impl Wal {
    pub fn wal_path(dir: &Path) -> PathBuf {
        dir.join("wal.log")
    }

    pub fn snapshot_path(dir: &Path) -> PathBuf {
        dir.join("snapshot.bin")
    }

    /// Opens (or creates) the WAL directory, loads any snapshot, replays `wal.log`,
    /// and truncates an incomplete trailing frame if a crash occurred mid-write.
    pub fn open(dir: &Path) -> Result<(Self, RecoveredState), ClusterError> {
        fs::create_dir_all(dir)?;

        let snapshot = Self::load_snapshot(&Self::snapshot_path(dir))?;
        let wal_path = Self::wal_path(dir);

        let mut current_term = 0u64;
        let mut voted_for = None;
        let mut entries: Vec<LogEntry> = Vec::new();
        let mut truncated_tails = 0u64;

        if wal_path.exists() {
            let mut read_file = OpenOptions::new().read(true).write(true).open(&wal_path)?;
            let file_len = read_file.metadata()?.len() as usize;
            let mut bytes = Vec::with_capacity(file_len);
            read_file.read_to_end(&mut bytes)?;

            let mut offset = 0usize;
            let mut last_good_offset = 0usize;

            while offset < bytes.len() {
                let remaining = bytes.len().saturating_sub(offset);
                if remaining < FRAME_HEADER_LEN {
                    // Torn header at tail of WAL.
                    truncated_tails = truncated_tails.saturating_add(1);
                    break;
                }

                let header = bytes
                    .get(offset..offset + FRAME_HEADER_LEN)
                    .ok_or_else(|| ClusterError::Corruption("short header slice".to_string()))?;

                let magic = header
                    .get(0..4)
                    .ok_or_else(|| ClusterError::Corruption("missing magic".to_string()))?;
                if magic != WAL_MAGIC {
                    return Err(ClusterError::Corruption(format!(
                        "invalid WAL magic at offset {offset}"
                    )));
                }

                let len_bytes: [u8; 4] = header
                    .get(4..8)
                    .and_then(|s| s.try_into().ok())
                    .ok_or_else(|| ClusterError::Corruption("missing frame len".to_string()))?;
                let payload_len = u32::from_be_bytes(len_bytes) as usize;

                if payload_len > MAX_FRAME_LEN {
                    return Err(ClusterError::Corruption(format!(
                        "WAL frame length {payload_len} exceeds max at offset {offset}"
                    )));
                }

                let crc_bytes: [u8; 4] = header
                    .get(8..12)
                    .and_then(|s| s.try_into().ok())
                    .ok_or_else(|| ClusterError::Corruption("missing frame crc".to_string()))?;
                let expected_crc = u32::from_be_bytes(crc_bytes);

                let frame_end = offset
                    .saturating_add(FRAME_HEADER_LEN)
                    .saturating_add(payload_len);
                if frame_end > bytes.len() {
                    // Torn payload at tail of WAL.
                    truncated_tails = truncated_tails.saturating_add(1);
                    break;
                }

                let payload = bytes
                    .get(offset + FRAME_HEADER_LEN..frame_end)
                    .ok_or_else(|| ClusterError::Corruption("missing payload slice".to_string()))?;

                let actual_crc = crc32(payload);
                if actual_crc != expected_crc {
                    return Err(ClusterError::Corruption(format!(
                        "WAL CRC mismatch at offset {offset}: expected {expected_crc:#x}, got {actual_crc:#x}"
                    )));
                }

                let record: WalRecord = serde_json::from_slice(payload)?;
                match record {
                    WalRecord::HardState {
                        current_term: t,
                        voted_for: v,
                    } => {
                        current_term = t;
                        voted_for = v;
                    }
                    WalRecord::AppendEntry(entry) => {
                        entries.retain(|e| e.index < entry.index);
                        entries.push(entry);
                    }
                    WalRecord::TruncateFrom(idx) => {
                        entries.retain(|e| e.index < idx);
                    }
                }

                offset = frame_end;
                last_good_offset = frame_end;
            }

            if truncated_tails > 0 {
                read_file.set_len(last_good_offset as u64)?;
                read_file.sync_data()?;
            }
        }

        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .read(true)
            .open(&wal_path)?;

        Ok((
            Self {
                dir: dir.to_path_buf(),
                file,
            },
            RecoveredState {
                current_term,
                voted_for,
                snapshot,
                entries,
                truncated_tails,
            },
        ))
    }

    /// Appends a framed record and fsyncs it to disk.
    pub fn append(&mut self, record: &WalRecord) -> Result<(), ClusterError> {
        let payload = serde_json::to_vec(record)?;
        let frame = encode_frame(WAL_MAGIC, &payload)?;
        self.file.write_all(&frame)?;
        self.file.flush()?;
        self.file.sync_data()?;
        Ok(())
    }

    /// Atomically writes a new snapshot and compacts the WAL to retain only
    /// entries after `snapshot.last_included_index`.
    pub fn save_snapshot_and_compact(
        &mut self,
        snapshot: &SnapshotFile,
        retained_entries: &[LogEntry],
        hard_state: (u64, Option<u64>),
    ) -> Result<(), ClusterError> {
        let snap_payload = serde_json::to_vec(snapshot)?;
        let snap_frame = encode_frame(SNAPSHOT_MAGIC, &snap_payload)?;

        let snap_tmp = self.dir.join("snapshot.tmp");
        let snap_final = Self::snapshot_path(&self.dir);
        {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&snap_tmp)?;
            f.write_all(&snap_frame)?;
            f.flush()?;
            f.sync_data()?;
        }
        fs::rename(&snap_tmp, &snap_final)?;

        let wal_tmp = self.dir.join("wal.tmp");
        let wal_final = Self::wal_path(&self.dir);
        {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&wal_tmp)?;
            let hs = WalRecord::HardState {
                current_term: hard_state.0,
                voted_for: hard_state.1,
            };
            let hs_frame = encode_frame(WAL_MAGIC, &serde_json::to_vec(&hs)?)?;
            f.write_all(&hs_frame)?;
            for entry in retained_entries {
                let rec = WalRecord::AppendEntry(entry.clone());
                let frame = encode_frame(WAL_MAGIC, &serde_json::to_vec(&rec)?)?;
                f.write_all(&frame)?;
            }
            f.flush()?;
            f.sync_data()?;
        }
        fs::rename(&wal_tmp, &wal_final)?;

        let mut reopened = OpenOptions::new()
            .create(true)
            .append(true)
            .read(true)
            .open(&wal_final)?;
        reopened.seek(SeekFrom::End(0))?;
        self.file = reopened;

        Ok(())
    }

    fn load_snapshot(path: &Path) -> Result<Option<SnapshotFile>, ClusterError> {
        if !path.exists() {
            return Ok(None);
        }
        let bytes = fs::read(path)?;
        if bytes.len() < FRAME_HEADER_LEN {
            return Err(ClusterError::Corruption(
                "snapshot file shorter than frame header".to_string(),
            ));
        }
        let magic = bytes
            .get(0..4)
            .ok_or_else(|| ClusterError::Corruption("missing snapshot magic".to_string()))?;
        if magic != SNAPSHOT_MAGIC {
            return Err(ClusterError::Corruption(
                "invalid snapshot magic".to_string(),
            ));
        }
        let len_bytes: [u8; 4] = bytes
            .get(4..8)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| ClusterError::Corruption("missing snapshot length".to_string()))?;
        let payload_len = u32::from_be_bytes(len_bytes) as usize;
        let crc_bytes: [u8; 4] = bytes
            .get(8..12)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| ClusterError::Corruption("missing snapshot crc".to_string()))?;
        let expected_crc = u32::from_be_bytes(crc_bytes);

        let expected_total = FRAME_HEADER_LEN.saturating_add(payload_len);
        if bytes.len() != expected_total {
            return Err(ClusterError::Corruption(
                "snapshot file length mismatch".to_string(),
            ));
        }
        let payload = bytes
            .get(FRAME_HEADER_LEN..expected_total)
            .ok_or_else(|| ClusterError::Corruption("missing snapshot payload".to_string()))?;
        let actual_crc = crc32(payload);
        if actual_crc != expected_crc {
            return Err(ClusterError::Corruption(format!(
                "snapshot CRC mismatch: expected {expected_crc:#x}, got {actual_crc:#x}"
            )));
        }

        let snap: SnapshotFile = serde_json::from_slice(payload)?;
        Ok(Some(snap))
    }
}

fn encode_frame(magic: [u8; 4], payload: &[u8]) -> Result<Vec<u8>, ClusterError> {
    if payload.len() > MAX_FRAME_LEN {
        return Err(ClusterError::Corruption(format!(
            "frame payload {} exceeds max {}",
            payload.len(),
            MAX_FRAME_LEN
        )));
    }
    let len_u32 = u32::try_from(payload.len())
        .map_err(|_| ClusterError::Corruption("payload length overflow".to_string()))?;
    let checksum = crc32(payload);
    let mut out = Vec::with_capacity(FRAME_HEADER_LEN.saturating_add(payload.len()));
    out.extend_from_slice(&magic);
    out.extend_from_slice(&len_u32.to_be_bytes());
    out.extend_from_slice(&checksum.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}
