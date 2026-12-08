use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);
pub const MAX_PENDING: usize = 256;
pub const MAX_STORED: usize = 10_000;
const TERMINAL_RETENTION_SECONDS: u64 = 30 * 24 * 60 * 60;

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn valid_id(value: &str) -> bool {
    value.len() == 36
        && value.starts_with("job-")
        && value.as_bytes()[4..]
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobRecord {
    pub schema: String,
    pub job_id: String,
    #[serde(default)]
    pub idempotency_key: Option<String>,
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
            let filename = path
                .file_name()
                .and_then(|value| value.to_str())
                .unwrap_or("");
            if filename.starts_with(".")
                && path.extension().and_then(|value| value.to_str()) == Some("tmp")
            {
                let temporary_metadata = fs::symlink_metadata(&path)
                    .map_err(|_| "temporary job record metadata unavailable")?;
                if !temporary_metadata.file_type().is_file()
                    || temporary_metadata.mode() & 0o077 != 0
                {
                    return Err("orphan temporary job record has unsafe type or permissions".into());
                }
                fs::remove_file(&path).map_err(|_| "orphan temporary job record cleanup failed")?;
                continue;
            }
            if path.extension().and_then(|v| v.to_str()) != Some("json") {
                continue;
            }
            let metadata =
                fs::symlink_metadata(&path).map_err(|_| "job record metadata unavailable")?;
            if !metadata.file_type().is_file()
                || metadata.mode() & 0o077 != 0
                || metadata.len() > 9 * 1024 * 1024
            {
                return Err("job record has unsafe type, permissions, or size".into());
            }
            let bytes = fs::read(&path).map_err(|_| "job record unreadable")?;
            let mut record: JobRecord =
                serde_json::from_slice(&bytes).map_err(|_| "job record malformed")?;
            if !valid_id(&record.job_id)
                || path.file_stem().and_then(|v| v.to_str()) != Some(&record.job_id)
                || record.schema != "FORESELL-RESEARCH-JOB-1"
            {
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
            if !matches!(
                record.status.as_str(),
                "queued" | "completed" | "failed" | "cancelled"
            ) {
                return Err("job record has unknown state".into());
            }
            if matches!(record.status.as_str(), "completed" | "failed" | "cancelled")
                && now().saturating_sub(record.updated_at_epoch_seconds)
                    > TERMINAL_RETENTION_SECONDS
            {
                fs::remove_file(&path).map_err(|_| "expired job record cleanup failed")?;
                continue;
            }
            record.request = Value::Null;
            record.result = None;
            records.insert(record.job_id.clone(), record);
        }
        if records.len() > MAX_STORED {
            return Err("job history storage limit exceeded".into());
        }
        Ok(Self {
            root,
            records: Mutex::new(records),
            cancel_flags: Mutex::new(HashMap::new()),
            notify: tokio::sync::Notify::new(),
        })
    }

    fn persist_at(root: &PathBuf, record: &JobRecord) -> Result<(), String> {
        let seq = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temporary = root.join(format!(
            ".{}.{}.{}.tmp",
            record.job_id,
            std::process::id(),
            seq
        ));
        let destination = root.join(format!("{}.json", record.job_id));
        let bytes = serde_json::to_vec(record).map_err(|_| "job serialization failed")?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(|_| "job temporary file unavailable")?;
        if file
            .write_all(&bytes)
            .and_then(|_| file.sync_all())
            .is_err()
        {
            let _ = fs::remove_file(&temporary);
            return Err("job record write failed".into());
        }
        fs::rename(&temporary, &destination).map_err(|_| "job record atomic replace failed")?;
        File::open(root)
            .and_then(|dir| dir.sync_all())
            .map_err(|_| "job directory sync failed")?;
        Ok(())
    }

    pub fn enqueue(&self, record: JobRecord) -> Result<Option<JobRecord>, &'static str> {
        let mut records = self.records.lock().map_err(|_| "INTERNAL")?;
        let current_time = now();
        let expired: Vec<String> = records
            .iter()
            .filter(|(_, record)| {
                matches!(record.status.as_str(), "completed" | "failed" | "cancelled")
                    && current_time.saturating_sub(record.updated_at_epoch_seconds)
                        > TERMINAL_RETENTION_SECONDS
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired {
            if fs::remove_file(self.root.join(format!("{id}.json"))).is_ok() {
                records.remove(&id);
            }
        }
        if let Some(key) = record.idempotency_key.as_deref()
            && let Some(existing_id) = records
                .values()
                .find(|existing| existing.idempotency_key.as_deref() == Some(key))
                .map(|existing| existing.job_id.clone())
        {
            let existing = self.read_at(&existing_id).ok_or("PERSISTENCE")?;
            if existing.request == record.request
                && existing.acquire_literature == record.acquire_literature
            {
                return Ok(Some(existing));
            }
            return Err("IDEMPOTENCY_CONFLICT");
        }
        if records.len() >= MAX_STORED {
            return Err("STORAGE_FULL");
        }
        let pending = records
            .values()
            .filter(|r| r.status == "queued" || r.status == "running")
            .count();
        if pending >= MAX_PENDING {
            return Err("QUEUE_FULL");
        }
        if records.contains_key(&record.job_id) {
            return Err("COLLISION");
        }
        Self::persist_at(&self.root, &record).map_err(|_| "PERSISTENCE")?;
        let mut metadata = record.clone();
        metadata.request = Value::Null;
        metadata.result = None;
        records.insert(record.job_id.clone(), metadata);
        drop(records);
        self.notify.notify_one();
        Ok(None)
    }

    pub fn claim_next(&self) -> Option<(JobRecord, Arc<AtomicBool>)> {
        let mut records = self.records.lock().ok()?;
        let id = records
            .values()
            .filter(|record| record.status == "queued")
            .min_by_key(|record| (record.created_at_epoch_seconds, record.job_id.clone()))?
            .job_id
            .clone();
        let mut candidate = self.read_at(&id)?;
        candidate.status = "running".into();
        candidate.updated_at_epoch_seconds = now();
        Self::persist_at(&self.root, &candidate).ok()?;
        let claimed = candidate.clone();
        candidate.request = Value::Null;
        candidate.result = None;
        records.insert(id.clone(), candidate);
        let flag = Arc::new(AtomicBool::new(false));
        self.cancel_flags.lock().ok()?.insert(id, flag.clone());
        Some((claimed, flag))
    }

    pub fn finish(&self, id: &str, result: Result<Value, (String, String)>) {
        let Ok(mut records) = self.records.lock() else {
            return;
        };
        let Some(current) = records.get(id) else {
            return;
        };
        let Some(mut candidate) = self.read_at(id) else {
            return;
        };
        candidate.cancel_requested |= current.cancel_requested;
        if candidate.cancel_requested {
            candidate.status = "cancelled".into();
            candidate.result = None;
            candidate.error = None;
        } else {
            match result {
                Ok(value) => {
                    candidate.status = "completed".into();
                    candidate.result = Some(value);
                    candidate.error = None;
                }
                Err((code, message)) => {
                    candidate.status = "failed".into();
                    candidate.result = None;
                    candidate.error = Some(JobFailure { code, message });
                }
            }
        }
        candidate.updated_at_epoch_seconds = now();
        if Self::persist_at(&self.root, &candidate).is_ok() {
            candidate.request = Value::Null;
            candidate.result = None;
            records.insert(id.to_string(), candidate);
        }
        if let Ok(mut flags) = self.cancel_flags.lock() {
            flags.remove(id);
        }
    }

    fn read_at(&self, id: &str) -> Option<JobRecord> {
        let path = self.root.join(format!("{id}.json"));
        let metadata = fs::symlink_metadata(&path).ok()?;
        if !metadata.file_type().is_file()
            || metadata.mode() & 0o077 != 0
            || metadata.len() > 9 * 1024 * 1024
        {
            return None;
        }
        let bytes = fs::read(path).ok()?;
        let record: JobRecord = serde_json::from_slice(&bytes).ok()?;
        if record.job_id != id || record.schema != "FORESELL-RESEARCH-JOB-1" {
            return None;
        }
        Some(record)
    }

    pub fn get(&self, id: &str) -> Option<JobRecord> {
        if !self.records.lock().ok()?.contains_key(id) {
            return None;
        }
        self.read_at(id)
    }

    pub fn cancel(&self, id: &str) -> Result<JobRecord, &'static str> {
        let mut records = self.records.lock().map_err(|_| "INTERNAL")?;
        if !records.contains_key(id) {
            return Err("NOT_FOUND");
        }
        let Some(mut candidate) = self.read_at(id) else {
            return Err("PERSISTENCE");
        };
        match candidate.status.as_str() {
            "queued" => {
                candidate.status = "cancelled".into();
                candidate.updated_at_epoch_seconds = now();
            }
            "running" => {
                candidate.cancel_requested = true;
                candidate.updated_at_epoch_seconds = now();
            }
            _ => return Err("TERMINAL"),
        }
        Self::persist_at(&self.root, &candidate).map_err(|_| "PERSISTENCE")?;
        if candidate.status == "running"
            && let Some(flag) = self.cancel_flags.lock().map_err(|_| "INTERNAL")?.get(id)
        {
            flag.store(true, Ordering::Release);
        }
        let mut metadata = candidate.clone();
        metadata.request = Value::Null;
        metadata.result = None;
        records.insert(id.to_string(), metadata);
        Ok(candidate)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;

    fn temporary_store() -> (PathBuf, JobStore) {
        let path = std::env::temp_dir().join(format!(
            "forsell-job-store-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        let store = JobStore::open(path.clone()).unwrap();
        (path, store)
    }

    fn record(id: &str) -> JobRecord {
        JobRecord {
            schema: "FORESELL-RESEARCH-JOB-1".into(),
            job_id: id.into(),
            idempotency_key: None,
            status: "queued".into(),
            created_at_epoch_seconds: now(),
            updated_at_epoch_seconds: now(),
            request: json!({"question":"bounded test"}),
            acquire_literature: false,
            cancel_requested: false,
            result: None,
            error: None,
        }
    }

    #[test]
    fn completed_job_survives_store_reopen() {
        let (path, store) = temporary_store();
        let id = "job-0123456789abcdef0123456789abcdef";
        store.enqueue(record(id)).unwrap();
        let (claimed, _) = store.claim_next().unwrap();
        assert_eq!(claimed.status, "running");
        assert_eq!(claimed.request, json!({"question":"bounded test"}));
        assert_eq!(store.records.lock().unwrap()[id].request, Value::Null);
        store.finish(id, Ok(json!({"answer":42})));
        assert_eq!(store.records.lock().unwrap()[id].result, None);
        drop(store);

        let reopened = JobStore::open(path.clone()).unwrap();
        let restored = reopened.get(id).unwrap();
        assert_eq!(restored.status, "completed");
        assert_eq!(restored.result, Some(json!({"answer":42})));
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn idempotency_key_returns_the_original_job_after_restart() {
        let (path, store) = temporary_store();
        let id = "job-5123456789abcdef0123456789abcdef";
        let mut original = record(id);
        original.idempotency_key = Some("request-123".into());
        assert!(store.enqueue(original.clone()).unwrap().is_none());
        drop(store);

        let reopened = JobStore::open(path.clone()).unwrap();
        let mut retry = record("job-6123456789abcdef0123456789abcdef");
        retry.idempotency_key = Some("request-123".into());
        let existing = reopened.enqueue(retry).unwrap().unwrap();
        assert_eq!(existing.job_id, id);
        assert_eq!(existing.request, original.request);
        assert_eq!(
            fs::read_dir(&path).unwrap().filter_map(Result::ok).count(),
            1
        );
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn concurrent_retries_with_one_key_create_exactly_one_job() {
        let (path, store) = temporary_store();
        let store = Arc::new(store);
        let handles: Vec<_> = (0..8)
            .map(|index| {
                let store = store.clone();
                std::thread::spawn(move || {
                    let id = format!("job-{index:032x}");
                    let mut candidate = record(&id);
                    candidate.idempotency_key = Some("concurrent-request".into());
                    store.enqueue(candidate).unwrap()
                })
            })
            .collect();
        let outcomes: Vec<_> = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect();
        assert_eq!(outcomes.iter().filter(|result| result.is_none()).count(), 1);

        let files: Vec<_> = fs::read_dir(&path)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| {
                entry.path().extension().and_then(|value| value.to_str()) == Some("json")
            })
            .collect();
        assert_eq!(files.len(), 1);
        let only_job_id = files[0]
            .path()
            .file_stem()
            .and_then(|value| value.to_str())
            .unwrap()
            .to_string();
        for existing in outcomes.into_iter().flatten() {
            assert_eq!(existing.job_id, only_job_id);
        }
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn idempotency_key_rejects_a_different_request_payload() {
        let (path, store) = temporary_store();
        let mut original = record("job-7123456789abcdef0123456789abcdef");
        original.idempotency_key = Some("request-456".into());
        store.enqueue(original).unwrap();

        let mut conflicting = record("job-8123456789abcdef0123456789abcdef");
        conflicting.idempotency_key = Some("request-456".into());
        conflicting.request = json!({"question":"different payload"});
        assert!(matches!(
            store.enqueue(conflicting),
            Err("IDEMPOTENCY_CONFLICT")
        ));
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn running_job_is_failed_closed_after_service_restart() {
        let (path, store) = temporary_store();
        let id = "job-1123456789abcdef0123456789abcdef";
        store.enqueue(record(id)).unwrap();
        store.claim_next().unwrap();
        drop(store);

        let reopened = JobStore::open(path.clone()).unwrap();
        let restored = reopened.get(id).unwrap();
        assert_eq!(restored.status, "failed");
        assert_eq!(restored.error.unwrap().code, "INTERRUPTED_BY_RESTART");
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn orphaned_atomic_write_temporary_files_are_cleaned_on_open() {
        let path = std::env::temp_dir().join(format!(
            "forsell-job-store-orphan-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        let orphan = path.join(".job-orphan.123.1.tmp");
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&orphan)
            .unwrap();
        let store = JobStore::open(path.clone()).unwrap();
        assert!(!orphan.exists());
        drop(store);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn expired_terminal_jobs_are_pruned_on_store_reopen() {
        let (path, store) = temporary_store();
        let id = "job-4123456789abcdef0123456789abcdef";
        let mut expired = record(id);
        expired.status = "completed".into();
        expired.updated_at_epoch_seconds = now().saturating_sub(TERMINAL_RETENTION_SECONDS + 1);
        store.enqueue(expired).unwrap();
        drop(store);

        let reopened = JobStore::open(path.clone()).unwrap();
        assert!(reopened.get(id).is_none());
        assert!(!path.join(format!("{id}.json")).exists());
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn queued_and_running_jobs_support_cancellation() {
        let (path, store) = temporary_store();
        let queued_id = "job-2123456789abcdef0123456789abcdef";
        store.enqueue(record(queued_id)).unwrap();
        assert_eq!(store.cancel(queued_id).unwrap().status, "cancelled");

        let running_id = "job-3123456789abcdef0123456789abcdef";
        store.enqueue(record(running_id)).unwrap();
        store.claim_next().unwrap();
        let cancelled = store.cancel(running_id).unwrap();
        assert!(cancelled.cancel_requested);
        assert!(store.cancel_flags.lock().unwrap()[running_id].load(Ordering::Acquire));
        fs::remove_dir_all(path).unwrap();
    }
}
