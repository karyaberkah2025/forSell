use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::PathBuf,
    sync::{Arc, Mutex, atomic::{AtomicBool, AtomicU64, Ordering}},
    time::{SystemTime, UNIX_EPOCH},
};

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);
pub const MAX_PENDING: usize = 256;
pub const MAX_STORED: usize = 10_000;

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

pub fn valid_id(value: &str) -> bool {
    value.len() == 36 && value.starts_with("job-")
        && value.as_bytes()[4..].iter().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobRecord {
    pub schema: String,
    pub job_id: String,
    pub status: String,
    pub created_at_epoch_seconds: u64,
    pub updated_at_epoch_seconds: u64,
    pub request: Value,
    pub acquire_literature: bool,
    pub cancel_requested: bool,
    pub result: Option<Value>,
    pub error: Option<JobFailure>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct JobFailure {
    pub code: String,
    pub message: String,
}

pub struct JobStore {
    root: PathBuf,
    records: Mutex<HashMap<String, JobRecord>>,
    pub cancel_flags: Mutex<HashMap<String, Arc<AtomicBool>>>,
    pub notify: tokio::sync::Notify,
}

impl JobStore {
    pub fn open(root: PathBuf) -> Result<Self, String> {
        fs::create_dir_all(&root).map_err(|_| "job directory unavailable")?;
        let metadata = fs::symlink_metadata(&root).map_err(|_| "job directory unavailable")?;
        if !metadata.file_type().is_dir() || metadata.mode() & 0o077 != 0 {
            return Err("job directory must be a private directory".into());
        }
        let mut records = HashMap::new();
        for entry in fs::read_dir(&root).map_err(|_| "job directory unreadable")? {
            let path = entry.map_err(|_| "job directory unreadable")?.path();
            if path.extension().and_then(|v| v.to_str()) != Some("json") { continue; }
            let metadata = fs::symlink_metadata(&path).map_err(|_| "job record metadata unavailable")?;
            if !metadata.file_type().is_file() || metadata.mode() & 0o077 != 0 || metadata.len() > 9 * 1024 * 1024 {
                return Err("job record has unsafe type, permissions, or size".into());
            }
            let bytes = fs::read(&path).map_err(|_| "job record unreadable")?;
            let mut record: JobRecord = serde_json::from_slice(&bytes).map_err(|_| "job record malformed")?;
            if !valid_id(&record.job_id) || path.file_stem().and_then(|v| v.to_str()) != Some(&record.job_id)
                || record.schema != "FORESELL-RESEARCH-JOB-1" {
                return Err("job record identity invalid".into());
            }
            if record.status == "running" {
                record.status = "failed".into();
                record.error = Some(JobFailure {
                    code: "INTERRUPTED_BY_RESTART".into(),
                    message: "research process was interrupted by API service restart".into(),
                });
                record.updated_at_epoch_seconds = now();
                Self::persist_at(&root, &record)?;
            }
            if !matches!(record.status.as_str(), "queued" | "completed" | "failed" | "cancelled") {
                return Err("job record has unknown state".into());
            }
            records.insert(record.job_id.clone(), record);
        }
        if records.len() > MAX_STORED { return Err("job history storage limit exceeded".into()); }
        Ok(Self { root, records: Mutex::new(records), cancel_flags: Mutex::new(HashMap::new()), notify: tokio::sync::Notify::new() })
    }

    fn persist_at(root: &PathBuf, record: &JobRecord) -> Result<(), String> {
        let seq = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temporary = root.join(format!(".{}.{}.{}.tmp", record.job_id, std::process::id(), seq));
        let destination = root.join(format!("{}.json", record.job_id));
        let bytes = serde_json::to_vec(record).map_err(|_| "job serialization failed")?;
        let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600)
            .open(&temporary).map_err(|_| "job temporary file unavailable")?;
        if file.write_all(&bytes).and_then(|_| file.sync_all()).is_err() {
            let _ = fs::remove_file(&temporary);
            return Err("job record write failed".into());
        }
        fs::rename(&temporary, &destination).map_err(|_| "job record atomic replace failed")?;
        File::open(root).and_then(|dir| dir.sync_all()).map_err(|_| "job directory sync failed")?;
        Ok(())
    }

    pub fn enqueue(&self, record: JobRecord) -> Result<(), &'static str> {
        let mut records = self.records.lock().map_err(|_| "INTERNAL")?;
        if records.len() >= MAX_STORED { return Err("STORAGE_FULL"); }
        let pending = records.values().filter(|r| r.status == "queued" || r.status == "running").count();
        if pending >= MAX_PENDING { return Err("QUEUE_FULL"); }
        if records.contains_key(&record.job_id) { return Err("COLLISION"); }
        Self::persist_at(&self.root, &record).map_err(|_| "PERSISTENCE")?;
        records.insert(record.job_id.clone(), record);
        drop(records);
        self.notify.notify_one();
        Ok(())
    }

    pub fn claim_next(&self) -> Option<(JobRecord, Arc<AtomicBool>)> {
        let mut records = self.records.lock().ok()?;
        let id = records.values().filter(|r| r.status == "queued")
            .min_by_key(|r| (r.created_at_epoch_seconds, r.job_id.clone()))?.job_id.clone();
        let record = records.get_mut(&id)?;
        record.status = "running".into();
        record.updated_at_epoch_seconds = now();
        if Self::persist_at(&self.root, record).is_err() {
            record.status = "failed".into();
            record.error = Some(JobFailure { code: "PERSISTENCE_FAILED".into(), message: "could not persist running state".into() });
            return None;
        }
        let claimed = record.clone();
        let flag = Arc::new(AtomicBool::new(false));
        self.cancel_flags.lock().ok()?.insert(id, flag.clone());
        Some((claimed, flag))
    }

    pub fn finish(&self, id: &str, result: Result<Value, (String, String)>) {
        let Ok(mut records) = self.records.lock() else { return };
        let Some(record) = records.get_mut(id) else { return };
        if record.cancel_requested {
            record.status = "cancelled".into();
            record.result = None;
            record.error = None;
        } else {
            match result {
                Ok(value) => { record.status = "completed".into(); record.result = Some(value); record.error = None; }
                Err((code, message)) => { record.status = "failed".into(); record.result = None; record.error = Some(JobFailure { code, message }); }
            }
        }
        record.updated_at_epoch_seconds = now();
        let _ = Self::persist_at(&self.root, record);
        if let Ok(mut flags) = self.cancel_flags.lock() { flags.remove(id); }
    }

    pub fn get(&self, id: &str) -> Option<JobRecord> {
        self.records.lock().ok()?.get(id).cloned()
    }

    pub fn cancel(&self, id: &str) -> Result<JobRecord, &'static str> {
        let mut records = self.records.lock().map_err(|_| "INTERNAL")?;
        let record = records.get_mut(id).ok_or("NOT_FOUND")?;
        match record.status.as_str() {
            "queued" => { record.status = "cancelled".into(); record.updated_at_epoch_seconds = now(); }
            "running" => {
                record.cancel_requested = true;
                record.updated_at_epoch_seconds = now();
                if let Some(flag) = self.cancel_flags.lock().map_err(|_| "INTERNAL")?.get(id) {
                    flag.store(true, Ordering::Release);
                }
            }
            _ => return Err("TERMINAL"),
        }
        Self::persist_at(&self.root, record).map_err(|_| "PERSISTENCE")?;
        Ok(record.clone())
    }
}
