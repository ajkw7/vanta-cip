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

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde::de::{Deserializer, SeqAccess, Visitor};
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};

use crate::crc32::crc32;
use crate::error::ClusterError;
use crate::feature_level::FeatureLevel;
use crate::state_machine::ClientRequest;

const WAL_MAGIC: [u8; 4] = *b"CIPW";
const SNAPSHOT_MAGIC: [u8; 4] = *b"CIPS";
const FRAME_HEADER_LEN: usize = 12;
/// Smaller in unit tests, so that they can exceed it cheaply.
pub(crate) const MAX_FRAME_LEN: usize = if cfg!(test) { 1 } else { 64 } * 1024 * 1024;

/// Far more than a frame of the WAL may have, as the whole state is in one snapshot.
const MAX_SNAPSHOT_LEN: usize = 1024 * 1024 * 1024;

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
    pub state_bytes: StateBytes,
}

/// The JSON of a state, and the form it is stored and sent in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateBytes {
    Text(Vec<u8>),
    /// An array of numbers, which takes about 3.5 times the space. Nodes from before
    /// feature levels existed may read no other form.
    Numbers(Vec<u8>),
}

impl StateBytes {
    /// Uses the form for nodes at `level`. At level 0 that is an array, so that the first
    /// release can read it, unless it would take over `max` bytes: that release could
    /// not have stored or sent such a state at all. Later levels always use text, which
    /// keeps the first release from going on with a state whose rules it does not know.
    pub fn new(bytes: Vec<u8>, level: FeatureLevel, max: usize) -> Self {
        if level == FeatureLevel::V0 {
            Self::Numbers(bytes).within(max)
        } else {
            Self::Text(bytes)
        }
    }

    /// The same bytes as text if the array would take over `max` bytes.
    pub(crate) fn within(self, max: usize) -> Self {
        // Ample for the other fields beside the state.
        const ENVELOPE_BYTES: usize = 1024;
        match self {
            Self::Numbers(bytes) if array_len(&bytes).saturating_add(ENVELOPE_BYTES) > max => {
                Self::Text(bytes)
            }
            other => other,
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        match self {
            Self::Text(bytes) | Self::Numbers(bytes) => bytes,
        }
    }
}

/// The length of `bytes` as a JSON array.
fn array_len(bytes: &[u8]) -> usize {
    let with_comma = |b: &u8| match b {
        0..=9 => 2usize,
        10..=99 => 3,
        _ => 4,
    };
    bytes.iter().map(with_comma).sum::<usize>() + 1
}

impl Serialize for StateBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Text(bytes) => match std::str::from_utf8(bytes) {
                Ok(text) => serializer.serialize_str(text),
                Err(_) => bytes.serialize(serializer),
            },
            Self::Numbers(bytes) => bytes.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for StateBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct TextOrArray;

        impl<'de> Visitor<'de> for TextOrArray {
            type Value = StateBytes;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string or an array of bytes")
            }

            fn visit_str<E>(self, text: &str) -> Result<StateBytes, E> {
                Ok(StateBytes::Text(text.as_bytes().to_vec()))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<StateBytes, A::Error> {
                let mut bytes = Vec::new();
                while let Some(byte) = seq.next_element()? {
                    bytes.push(byte);
                }
                Ok(StateBytes::Numbers(bytes))
            }
        }

        deserializer.deserialize_any(TextOrArray)
    }
}

/// Recovered persistent Raft state loaded from snapshot + WAL on startup.
#[derive(Debug)]
pub struct RecoveredState {
    pub current_term: u64,
    pub voted_for: Option<u64>,
    pub snapshot: Option<SnapshotFile>,
    pub entries: Vec<LogEntry>,
    pub truncated_tails: u64,
    /// The feature level at the start of the log, if it was decided.
    pub base_level: Option<FeatureLevel>,
}

/// Append-only WAL backed by `wal.log` and `snapshot.bin` inside `dir`. The file
/// `base-level` beside them holds the feature level that the log starts at.
#[derive(Debug)]
pub struct Wal {
    dir: PathBuf,
    file: File,
    /// Length of the durable records. Anything behind it is left from a failed write.
    len: u64,
    /// Set when the file may hold more, or less, than the durable records.
    unusable: bool,
}

impl Wal {
    pub fn wal_path(dir: &Path) -> PathBuf {
        dir.join("wal.log")
    }

    pub fn snapshot_path(dir: &Path) -> PathBuf {
        dir.join("snapshot.bin")
    }

    fn snapshot_tmp_path(dir: &Path) -> PathBuf {
        dir.join("snapshot.tmp")
    }

    fn base_level_path(dir: &Path) -> PathBuf {
        dir.join("base-level")
    }

    /// The level that applies until the log or a snapshot names one, if it was decided.
    /// It has a file of its own because older versions could not read the WAL with it.
    fn load_base_level(dir: &Path) -> Result<Option<FeatureLevel>, ClusterError> {
        match fs::read(Self::base_level_path(dir)) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|e| ClusterError::Corruption(format!("base-level: {e}"))),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err.into()),
        }
    }

    pub(crate) fn save_base_level(&self, level: FeatureLevel) -> Result<(), ClusterError> {
        let tmp = self.dir.join("base-level.tmp");
        let mut file = File::create(&tmp)?;
        file.write_all(&serde_json::to_vec(&level)?)?;
        file.sync_data()?;
        fs::rename(&tmp, Self::base_level_path(&self.dir))?;
        sync_dir(&self.dir)?;
        Ok(())
    }

    /// Opens (or creates) the WAL directory, loads any snapshot, replays `wal.log`,
    /// and truncates an incomplete trailing frame if a crash occurred mid-write.
    pub fn open(dir: &Path) -> Result<(Self, RecoveredState), ClusterError> {
        fs::create_dir_all(dir)?;

        let snapshot = Self::load_snapshot(&Self::snapshot_path(dir))?;
        let base_level = Self::load_base_level(dir)?;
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
                let is_unfinished = || is_unfinished(bytes.get(offset..).unwrap_or_default());
                if magic != WAL_MAGIC {
                    if is_unfinished() {
                        truncated_tails = truncated_tails.saturating_add(1);
                        break;
                    }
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
                    // Torn payload at tail of WAL, unless whole frames follow: then the
                    // length is damaged, and truncating would drop durable records.
                    if holds_frame(bytes.get(offset + 1..).unwrap_or_default()) {
                        return Err(ClusterError::Corruption(format!(
                            "WAL frame at offset {offset} reaches past the end of the file, but more frames follow"
                        )));
                    }
                    truncated_tails = truncated_tails.saturating_add(1);
                    break;
                }

                let payload = bytes
                    .get(offset + FRAME_HEADER_LEN..frame_end)
                    .ok_or_else(|| ClusterError::Corruption("missing payload slice".to_string()))?;

                let actual_crc = crc32(payload);
                if actual_crc != expected_crc || payload.is_empty() {
                    if is_unfinished() {
                        truncated_tails = truncated_tails.saturating_add(1);
                        break;
                    }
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

        // Not opened for appending: Windows could not shorten the file then.
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&wal_path)?;
        // The records read above may not have reached the disk before a crash, but
        // from now on the node relies on them.
        file.sync_all()?;
        sync_dir(dir)?;
        let mut wal = Self {
            dir: dir.to_path_buf(),
            len: file.metadata()?.len(),
            file,
            unusable: false,
        };

        // Saving a snapshot can stop before the WAL is replaced. If the old WAL does not
        // agree with the snapshot, the entries that follow in it must not be used.
        if let Some(snap) = &snapshot {
            let index = snap.last_included_index;
            if entries
                .iter()
                .any(|e| e.index == index && e.term != snap.last_included_term)
            {
                wal.append(&WalRecord::TruncateFrom(index))?;
                entries.retain(|e| e.index < index);
            }
        }

        Ok((
            wal,
            RecoveredState {
                current_term,
                voted_for,
                snapshot,
                entries,
                truncated_tails,
                base_level,
            },
        ))
    }

    /// Appends a framed record and fsyncs it to disk.
    ///
    /// After an error the record is not in the WAL, except after `OutcomeUnknown`: then it
    /// could not be removed, and may be found when the WAL is opened again. Until that,
    /// or a compaction, the WAL takes no more records: they would land behind a partial
    /// frame, or make the failed record count after all.
    pub fn append(&mut self, record: &WalRecord) -> Result<(), ClusterError> {
        if self.unusable {
            return Err(ClusterError::Io(
                "the WAL takes no more records after a failed write".to_string(),
            ));
        }
        let payload = serde_json::to_vec(record)?;
        let frame = encode_frame(WAL_MAGIC, &payload, MAX_FRAME_LEN)?;
        if let Err(err) = self.write_frame(&frame) {
            if let Err(restore_err) = self.restore() {
                self.unusable = true;
                return Err(ClusterError::OutcomeUnknown(format!(
                    "{err}; restoring the WAL failed too: {restore_err}"
                )));
            }
            return Err(err.into());
        }
        self.len = self.len.saturating_add(frame.len() as u64);
        Ok(())
    }

    fn write_frame(&mut self, frame: &[u8]) -> io::Result<()> {
        self.file.seek(SeekFrom::Start(self.len))?;
        #[cfg(test)]
        if let Err(err) = injected_fault(&self.dir, "fail-write") {
            self.file.write_all(&frame[..frame.len() / 2])?;
            return Err(err);
        }
        self.file.write_all(frame)?;
        #[cfg(test)]
        injected_fault(&self.dir, "fail-sync")?;
        self.file.sync_data()
    }

    /// Removes what a failed write left behind the durable records.
    fn restore(&mut self) -> io::Result<()> {
        #[cfg(test)]
        injected_fault(&self.dir, "fail-restore")?;
        self.file.set_len(self.len)?;
        self.file.sync_all()
    }

    /// Atomically writes a new snapshot and compacts the WAL to retain only
    /// entries after `snapshot.last_included_index`.
    ///
    /// After an error the WAL still holds all its records. The new snapshot may be in
    /// place already; `open` handles that combination.
    pub fn save_snapshot_and_compact(
        &mut self,
        snapshot: &SnapshotFile,
        retained_entries: &[LogEntry],
        hard_state: (u64, Option<u64>),
    ) -> Result<(), ClusterError> {
        Self::write_snapshot(&self.dir, snapshot)?;
        self.compact(retained_entries, hard_state)
    }

    /// The slow half of `save_snapshot_and_compact`: makes a snapshot durable beside the
    /// current one, which still counts until `compact`. Appends can go on meanwhile, but
    /// only one snapshot may be written at a time.
    pub(crate) fn write_snapshot(dir: &Path, snapshot: &SnapshotFile) -> Result<(), ClusterError> {
        // Bounded, so that a test of a node that waits for this fails instead of hanging.
        #[cfg(test)]
        for _ in 0..2000 {
            if !dir.join("slow-snapshot").exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let snap_payload = serde_json::to_vec(snapshot)?;
        let snap_frame = encode_frame(SNAPSHOT_MAGIC, &snap_payload, MAX_SNAPSHOT_LEN)?;
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(Self::snapshot_tmp_path(dir))?;
        f.write_all(&snap_frame)?;
        f.flush()?;
        f.sync_data()?;
        Ok(())
    }

    /// Puts the snapshot of `write_snapshot` in place, and reduces the WAL to
    /// `retained_entries`, which must be all those after it, and `hard_state`.
    pub(crate) fn compact(
        &mut self,
        retained_entries: &[LogEntry],
        hard_state: (u64, Option<u64>),
    ) -> Result<(), ClusterError> {
        let snap_tmp = Self::snapshot_tmp_path(&self.dir);
        let snap_final = Self::snapshot_path(&self.dir);
        let wal_tmp = self.dir.join("wal.tmp");
        let wal_final = Self::wal_path(&self.dir);
        let mut wal_len = 0u64;
        let wal_file = {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&wal_tmp)?;
            let hs = WalRecord::HardState {
                current_term: hard_state.0,
                voted_for: hard_state.1,
            };
            let hs_frame = encode_frame(WAL_MAGIC, &serde_json::to_vec(&hs)?, MAX_FRAME_LEN)?;
            f.write_all(&hs_frame)?;
            wal_len = wal_len.saturating_add(hs_frame.len() as u64);
            for entry in retained_entries {
                let rec = WalRecord::AppendEntry(entry.clone());
                let frame = encode_frame(WAL_MAGIC, &serde_json::to_vec(&rec)?, MAX_FRAME_LEN)?;
                f.write_all(&frame)?;
                wal_len = wal_len.saturating_add(frame.len() as u64);
            }
            f.flush()?;
            f.sync_data()?;
            f
        };

        // The snapshot must be durable before the entries it replaces are gone.
        fs::rename(&snap_tmp, &snap_final)?;
        sync_dir(&self.dir)?;
        fs::rename(&wal_tmp, &wal_final)?;
        self.file = wal_file;
        self.len = wal_len;
        // Until the rename is durable, a crash could bring the old file back.
        self.unusable = true;
        sync_dir(&self.dir)?;
        self.unusable = false;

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

fn encode_frame(magic: [u8; 4], payload: &[u8], max: usize) -> Result<Vec<u8>, ClusterError> {
    if payload.len() > max {
        return Err(ClusterError::Corruption(format!(
            "frame payload {} exceeds max {}",
            payload.len(),
            max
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

/// Makes renames and new files in `dir` durable. Windows has no such operation.
fn sync_dir(dir: &Path) -> io::Result<()> {
    if cfg!(unix) {
        File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// Whether a complete WAL frame starts anywhere in `bytes`. The payload of a torn frame
/// cannot look like one: every length up to `MAX_FRAME_LEN` starts with a control
/// character, and JSON contains none of those.
fn holds_frame(bytes: &[u8]) -> bool {
    let word = |at: usize| -> Option<u32> {
        let word = bytes.get(at..at.checked_add(4)?)?;
        Some(u32::from_be_bytes(word.try_into().ok()?))
    };
    bytes
        .windows(WAL_MAGIC.len())
        .enumerate()
        .filter(|(_, window)| *window == WAL_MAGIC)
        .any(|(at, _)| {
            let payload_at = at.saturating_add(FRAME_HEADER_LEN);
            let payload = word(at + 4)
                .and_then(|len| payload_at.checked_add(len as usize))
                .and_then(|end| bytes.get(payload_at..end));
            payload.is_some_and(|payload| word(at + 8) == Some(crc32(payload)))
        })
}

/// Whether `bytes`, from the start of a bad frame to the end of the WAL, are what a power loss leaves of
/// the last write: the file has grown, but some of its blocks were never written and read as
/// zeros. Nothing was acknowledged that depends on such a frame. Any other damage may be to
/// a record that was, so it is not repaired.
fn is_unfinished(bytes: &[u8]) -> bool {
    let (Some(header), Some(rest)) = (bytes.get(..FRAME_HEADER_LEN), bytes.get(FRAME_HEADER_LEN..))
    else {
        return false;
    };
    // JSON has no zero bytes, and the checksum comes last in the header.
    (header.starts_with(&[0]) || header.ends_with(&[0; 4]) || rest.contains(&0))
        && !holds_frame(bytes.get(1..).unwrap_or_default())
}

/// Fails while a file called `name` exists in the WAL directory.
#[cfg(test)]
fn injected_fault(dir: &Path, name: &str) -> io::Result<()> {
    if dir.join(name).exists() {
        return Err(io::Error::other(name.to_string()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state_machine::ClusterCommand;

    fn entry(index: u64, term: u64) -> LogEntry {
        LogEntry {
            index,
            term,
            request: ClientRequest {
                client_id: String::new(),
                request_id: 0,
                command: ClusterCommand::NoOp,
            },
        }
    }

    fn indices(recovered: &RecoveredState) -> Vec<u64> {
        recovered.entries.iter().map(|e| e.index).collect()
    }

    #[test]
    fn a_failed_append_leaves_no_trace() {
        for fault in ["fail-write", "fail-sync"] {
            let dir = tempfile::tempdir().unwrap();
            let marker = dir.path().join(fault);
            let (mut wal, _) = Wal::open(dir.path()).unwrap();
            wal.append(&WalRecord::AppendEntry(entry(1, 1))).unwrap();

            fs::write(&marker, "").unwrap();
            assert!(wal.append(&WalRecord::AppendEntry(entry(2, 1))).is_err());
            let (_, recovered) = Wal::open(dir.path()).unwrap();
            assert_eq!(indices(&recovered), [1], "{fault}");
            assert_eq!(recovered.truncated_tails, 0, "{fault}");

            fs::remove_file(&marker).unwrap();
            wal.append(&WalRecord::AppendEntry(entry(2, 2))).unwrap();
            wal.append(&WalRecord::AppendEntry(entry(3, 2))).unwrap();
            let (_, recovered) = Wal::open(dir.path()).unwrap();
            assert_eq!(indices(&recovered), [1, 2, 3], "{fault}");
            assert_eq!(recovered.entries[1].term, 2, "{fault}");
        }
    }

    #[test]
    fn a_wal_that_cannot_be_restored_refuses_appends() {
        let dir = tempfile::tempdir().unwrap();
        let (mut wal, _) = Wal::open(dir.path()).unwrap();
        wal.append(&WalRecord::AppendEntry(entry(1, 1))).unwrap();
        for fault in ["fail-write", "fail-restore"] {
            fs::write(dir.path().join(fault), "").unwrap();
        }
        // The record may still be found later, so this is no definite failure.
        let err = wal.append(&WalRecord::AppendEntry(entry(2, 1)));
        assert!(matches!(err, Err(ClusterError::OutcomeUnknown(_))));
        for fault in ["fail-write", "fail-restore"] {
            fs::remove_file(dir.path().join(fault)).unwrap();
        }
        let len = fs::metadata(Wal::wal_path(dir.path())).unwrap().len();
        assert!(wal.append(&WalRecord::AppendEntry(entry(2, 1))).is_err());
        assert_eq!(
            fs::metadata(Wal::wal_path(dir.path())).unwrap().len(),
            len,
            "a record landed behind a partial frame"
        );

        // The partial frame is the last one, so opening the WAL again repairs it.
        let (mut wal, recovered) = Wal::open(dir.path()).unwrap();
        assert_eq!(indices(&recovered), [1]);
        assert_eq!(recovered.truncated_tails, 1);
        wal.append(&WalRecord::AppendEntry(entry(2, 1))).unwrap();
        let (_, recovered) = Wal::open(dir.path()).unwrap();
        assert_eq!(indices(&recovered), [1, 2]);

        // So does compaction, because it writes a new file.
        wal.unusable = true;
        let snap = SnapshotFile {
            last_included_index: 1,
            last_included_term: 1,
            state_bytes: StateBytes::Text(b"{}".to_vec()),
        };
        wal.save_snapshot_and_compact(&snap, &[entry(2, 1)], (1, None))
            .unwrap();
        wal.append(&WalRecord::AppendEntry(entry(3, 1))).unwrap();
        let (_, recovered) = Wal::open(dir.path()).unwrap();
        assert_eq!(indices(&recovered), [2, 3]);
    }

    #[test]
    fn a_damaged_length_in_the_middle_is_not_taken_for_a_torn_tail() {
        let dir = tempfile::tempdir().unwrap();
        let (mut wal, _) = Wal::open(dir.path()).unwrap();
        for index in 1..=3 {
            wal.append(&WalRecord::AppendEntry(entry(index, 1)))
                .unwrap();
        }
        // The first frame now seems to reach past the end of the file.
        let path = Wal::wal_path(dir.path());
        let mut bytes = fs::read(&path).unwrap();
        bytes[5] ^= 0x01;
        fs::write(&path, &bytes).unwrap();

        let err = Wal::open(dir.path()).unwrap_err();
        assert!(matches!(err, ClusterError::Corruption(_)), "{err}");
        assert_eq!(fs::read(&path).unwrap(), bytes, "the evidence was changed");
    }

    #[test]
    fn a_last_record_that_a_power_loss_left_unfinished_is_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let path = Wal::wal_path(dir.path());
        let (mut wal, _) = Wal::open(dir.path()).unwrap();
        wal.append(&WalRecord::AppendEntry(entry(1, 1))).unwrap();
        let first = fs::read(&path).unwrap().len();
        wal.append(&WalRecord::AppendEntry(entry(2, 1))).unwrap();
        let whole = fs::read(&path).unwrap();

        // Everything from `lost` on was never written, or only a block in the middle.
        for lost in first..whole.len() {
            let mut tail = whole.clone();
            tail[lost..].fill(0);
            let mut hole = whole.clone();
            hole[first..=lost].fill(0);
            for bytes in [tail, hole] {
                fs::write(&path, &bytes).unwrap();
                let (mut wal, recovered) = Wal::open(dir.path()).unwrap();
                assert_eq!(indices(&recovered), [1], "{lost}");
                assert_eq!(recovered.truncated_tails, 1, "{lost}");
                wal.append(&WalRecord::AppendEntry(entry(2, 2))).unwrap();
                let (_, recovered) = Wal::open(dir.path()).unwrap();
                assert_eq!(indices(&recovered), [1, 2], "{lost}");
            }
        }

        // Records before the last one were durable, whatever happened to them.
        let mut lost_first = whole.clone();
        lost_first[..first].fill(0);
        // So may the last one have been, unless it has a hole.
        let mut flipped = whole.clone();
        flipped[whole.len() - 3] ^= 0x01;
        for bytes in [lost_first, flipped] {
            fs::write(&path, &bytes).unwrap();
            let err = Wal::open(dir.path()).unwrap_err();
            assert!(matches!(err, ClusterError::Corruption(_)), "{err}");
            assert_eq!(fs::read(&path).unwrap(), bytes, "the evidence was changed");
        }
    }

    #[test]
    fn a_snapshot_may_be_larger_than_a_record() {
        let dir = tempfile::tempdir().unwrap();
        let (mut wal, _) = Wal::open(dir.path()).unwrap();
        let state_bytes = vec![b'a'; 3 * MAX_FRAME_LEN];
        let snap = SnapshotFile {
            last_included_index: 7,
            last_included_term: 2,
            state_bytes: StateBytes::Text(state_bytes.clone()),
        };
        wal.save_snapshot_and_compact(&snap, &[], (2, None))
            .unwrap();
        let (_, recovered) = Wal::open(dir.path()).unwrap();
        assert!(recovered.snapshot.unwrap().state_bytes.as_slice() == state_bytes);
    }

    /// Valid JSON that takes over 1 MiB as an array of numbers, but not as text.
    fn large_state() -> Vec<u8> {
        serde_json::to_vec(&vec!["a certificate subject"; 20_000]).unwrap()
    }

    #[test]
    fn a_state_too_large_as_an_array_of_numbers_can_be_saved() {
        let state_bytes = large_state();
        assert!(serde_json::to_vec(&state_bytes).unwrap().len() > MAX_FRAME_LEN);

        let dir = tempfile::tempdir().unwrap();
        let (mut wal, _) = Wal::open(dir.path()).unwrap();
        let snap = SnapshotFile {
            last_included_index: 7,
            last_included_term: 2,
            state_bytes: StateBytes::Text(state_bytes.clone()),
        };
        wal.save_snapshot_and_compact(&snap, &[], (2, None))
            .unwrap();
        let (_, recovered) = Wal::open(dir.path()).unwrap();
        assert!(recovered.snapshot.unwrap().state_bytes.as_slice() == state_bytes);
    }

    #[test]
    fn snapshots_with_an_array_of_numbers_are_still_read() {
        let dir = tempfile::tempdir().unwrap();
        let json =
            br#"{"last_included_index":7,"last_included_term":2,"state_bytes":[123,34,255]}"#;
        let frame = encode_frame(SNAPSHOT_MAGIC, json, MAX_SNAPSHOT_LEN).unwrap();
        fs::write(Wal::snapshot_path(dir.path()), frame).unwrap();
        let (_, recovered) = Wal::open(dir.path()).unwrap();
        let snap = recovered.snapshot.unwrap();
        assert_eq!((snap.last_included_index, snap.last_included_term), (7, 2));
        assert_eq!(snap.state_bytes, StateBytes::Numbers(vec![123, 34, 255]));
    }

    /// Random appends, truncations and compactions, any of which may fail at any
    /// step. What is on disk must always be what the successful calls wrote.
    #[test]
    fn random_failures_never_lose_or_invent_records() {
        let dir = tempfile::tempdir().unwrap();
        let (mut wal, _) = Wal::open(dir.path()).unwrap();
        let mut log: Vec<LogEntry> = Vec::new();
        let mut hard_state = (0u64, None);
        let mut seed = 0x5eed_cafe_1234_5678_u64;
        let mut rand = |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };

        for step in 0..150u64 {
            let fault = ["fail-write", "fail-sync", "snapshot.tmp", "wal.tmp", "", ""]
                [usize::try_from(rand(6)).unwrap()];
            if fault.starts_with("fail") {
                fs::write(dir.path().join(fault), "").unwrap();
            } else if !fault.is_empty() {
                let _ = fs::remove_file(dir.path().join(fault));
                fs::create_dir(dir.path().join(fault)).unwrap();
            }

            // Everything up to the snapshot index is only in the snapshot.
            let last = log.last().map_or(0, |e| e.index);
            match rand(4) {
                0 => {
                    let new = (step, Some(rand(3)));
                    let record = WalRecord::HardState {
                        current_term: new.0,
                        voted_for: new.1,
                    };
                    if wal.append(&record).is_ok() {
                        hard_state = new;
                    }
                }
                1 if last > 1 => {
                    let from = last - rand(2);
                    if wal.append(&WalRecord::TruncateFrom(from)).is_ok() {
                        log.retain(|e| e.index < from);
                    }
                }
                2 => {
                    let snap = SnapshotFile {
                        last_included_index: 0,
                        last_included_term: 0,
                        state_bytes: StateBytes::Text(b"{}".to_vec()),
                    };
                    let _ = wal.save_snapshot_and_compact(&snap, &log, hard_state);
                }
                _ => {
                    let new = entry(last + 1, step);
                    if wal.append(&WalRecord::AppendEntry(new.clone())).is_ok() {
                        log.push(new);
                    }
                }
            }

            let path = dir.path().join(fault);
            if fault.starts_with("fail") {
                fs::remove_file(path).unwrap();
            } else if !fault.is_empty() {
                fs::remove_dir(path).unwrap();
            }
            let (_, recovered) = Wal::open(dir.path()).unwrap();
            let terms = |log: &[LogEntry]| -> Vec<(u64, u64)> {
                log.iter().map(|e| (e.index, e.term)).collect()
            };
            assert_eq!(terms(&recovered.entries), terms(&log), "step {step}");
            assert_eq!(recovered.truncated_tails, 0, "step {step}");
            assert_eq!(
                (recovered.current_term, recovered.voted_for),
                hard_state,
                "step {step}"
            );
        }
    }
}
