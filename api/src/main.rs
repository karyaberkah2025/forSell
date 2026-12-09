mod research_jobs;
use research_jobs::{JobRecord, JobStore, now as job_now, valid_id as valid_job_id};

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode, header::AUTHORIZATION},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
#[cfg(test)]
use std::process::{Command, Stdio};
use std::{
    env, fs,
    io::{BufRead, BufReader, Read, Write},
    net::{Shutdown, SocketAddr},
    os::unix::{fs::MetadataExt, net::UnixStream},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tokio::task::{JoinSet, spawn_blocking};

const MAX_CONTROL_REPLY: usize = 8192;
const MAX_TOKEN_BYTES: usize = 4096;
const MAX_RESEARCH_REQUEST: usize = 64 * 1024;
const MAX_POLYNOMIAL_RESEARCH_REQUEST: usize = 32 * 1024;
const MAX_RESEARCH_REPLY: usize = 8 * 1024 * 1024;
const RESEARCH_TIMEOUT: Duration = Duration::from_secs(900);

#[derive(Clone)]
struct AppState {
    token: Arc<Vec<u8>>,
    control_socket: PathBuf,
    research_jobs: Arc<JobStore>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateRunRequest {
    #[serde(default = "default_capabilities")]
    capabilities: Vec<String>,
}

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct CreateResearchRequest {
    question: String,
    scope: String,
    #[serde(default)]
    author: Option<String>,
    #[serde(default)]
    created_at: Option<String>,
    #[serde(default)]
    max_iterations: Option<u8>,
    #[serde(default = "default_acquire_literature")]
    acquire_literature: bool,
    #[serde(default)]
    polynomial_conjecture: Option<Value>,
}

fn default_capabilities() -> Vec<String> {
    vec!["ping".to_string()]
}

fn default_acquire_literature() -> bool {
    true
}

struct ApiError {
    status: StatusCode,
    code: String,
    message: String,
}

impl ApiError {
    fn new(
        status: StatusCode,
        code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            status,
            code: code.into(),
            message: message.into(),
        }
    }

    fn bad_request() -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "INVALID_REQUEST",
            "request is invalid",
        )
    }

    fn unauthorized() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "UNAUTHORIZED",
            "valid bearer token required",
        )
    }

    fn unavailable() -> Self {
        Self::new(
            StatusCode::BAD_GATEWAY,
            "CONTROL_UNAVAILABLE",
            "control service unavailable",
        )
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(json!({
                "error": { "code": self.code, "message": self.message }
            })),
        )
            .into_response()
    }
}

fn load_token(path: &str) -> Result<Vec<u8>, String> {
    let meta = fs::symlink_metadata(path).map_err(|_| "token file unavailable".to_string())?;
    if !meta.file_type().is_file()
        || meta.uid() != 0
        || (meta.mode() & 0o027) != 0
        || meta.len() == 0
        || meta.len() > MAX_TOKEN_BYTES as u64
    {
        return Err("token file must be root-owned and not writable by group/other".into());
    }
    let mut bytes = fs::read(path).map_err(|_| "token file unreadable".to_string())?;
    while matches!(bytes.last(), Some(b'\n' | b'\r')) {
        bytes.pop();
    }
    if bytes.len() < 32
        || bytes
            .iter()
            .any(|b| b.is_ascii_whitespace() || !b.is_ascii())
    {
        return Err("token must contain at least 32 non-whitespace ASCII bytes".into());
    }
    Ok(bytes)
}

fn authorized(headers: &HeaderMap, token: &[u8]) -> bool {
    let Some(value) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Some(candidate) = value.strip_prefix("Bearer ") else {
        return false;
    };
    let bytes = candidate.as_bytes();
    bytes.len() == token.len() && bool::from(bytes.ct_eq(token))
}

fn valid_run_id(value: &str) -> bool {
    value.len() == 28
        && value.starts_with("run-")
        && value.as_bytes()[4..]
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}

fn validate_capabilities(caps: &[String]) -> bool {
    caps.len() == 1 && caps[0] == "ping"
}

fn valid_idempotency_key(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .as_bytes()
            .iter()
            .all(|byte| (0x21..=0x7e).contains(byte))
}

fn validate_research_request(request: &CreateResearchRequest) -> bool {
    let valid_text = |value: &str| !value.trim().is_empty() && value.len() <= 16_384;
    valid_text(&request.question)
        && valid_text(&request.scope)
        && request
            .author
            .as_ref()
            .is_none_or(|value| valid_text(value))
        && request
            .created_at
            .as_ref()
            .is_none_or(|value| value.len() <= 64)
        && request
            .max_iterations
            .is_none_or(|value| (1..=8).contains(&value))
        && request.polynomial_conjecture.as_ref().is_none_or(|value| {
            value.is_object()
                && serde_json::to_vec(value)
                    .is_ok_and(|encoded| encoded.len() <= MAX_POLYNOMIAL_RESEARCH_REQUEST)
        })
}

fn control_rpc(socket_path: &PathBuf, request: Value) -> Result<Value, ApiError> {
    let mut stream = UnixStream::connect(socket_path).map_err(|_| ApiError::unavailable())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(90)))
        .map_err(|_| ApiError::unavailable())?;
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|_| ApiError::unavailable())?;
    let mut bytes = serde_json::to_vec(&request).map_err(|_| ApiError::unavailable())?;
    bytes.push(b'\n');
    if bytes.len() > 4096 {
        return Err(ApiError::bad_request());
    }
    stream
        .write_all(&bytes)
        .map_err(|_| ApiError::unavailable())?;
    let reader = BufReader::new(stream);
    let mut limited = reader.take((MAX_CONTROL_REPLY + 1) as u64);
    let mut reply = Vec::new();
    limited
        .read_until(b'\n', &mut reply)
        .map_err(|_| ApiError::unavailable())?;
    if reply.is_empty() || reply.len() > MAX_CONTROL_REPLY || !reply.ends_with(b"\n") {
        return Err(ApiError::unavailable());
    }
    let value: Value = serde_json::from_slice(&reply).map_err(|_| ApiError::unavailable())?;
    if value.get("ok").and_then(Value::as_bool) != Some(true) {
        let code = value
            .pointer("/error/code")
            .and_then(Value::as_str)
            .unwrap_or("");
        return Err(match code {
            "NOT_FOUND" => {
                ApiError::new(StatusCode::NOT_FOUND, "RUN_NOT_FOUND", "run does not exist")
            }
            "INVALID_RUN_ID" | "INVALID_CAPABILITIES" | "MALFORMED" => ApiError::bad_request(),
            "START_FAILED" | "FINALIZATION_FAILED" => ApiError::new(
                StatusCode::CONFLICT,
                "RUN_FAILED",
                "run operation failed closed",
            ),
            _ => ApiError::unavailable(),
        });
    }
    Ok(value.get("result").cloned().unwrap_or(Value::Null))
}

async fn health() -> Json<Value> {
    Json(json!({"status": "ok", "service": "forSell-api", "api_version": "v1"}))
}

async fn create_run(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<CreateRunRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    if !authorized(&headers, &state.token) {
        return Err(ApiError::unauthorized());
    }
    if !validate_capabilities(&request.capabilities) {
        return Err(ApiError::bad_request());
    }
    let socket = state.control_socket.clone();
    let payload = json!({"op": "start", "capabilities": request.capabilities});
    let result = tokio::task::spawn_blocking(move || control_rpc(&socket, payload))
        .await
        .map_err(|_| ApiError::unavailable())??;
    Ok((StatusCode::CREATED, Json(result)))
}

fn read_bounded_output<R: Read>(reader: R, limit: usize) -> std::io::Result<Vec<u8>> {
    let mut output = Vec::with_capacity(limit.min(64 * 1024));
    reader
        .take((limit as u64).saturating_add(1))
        .read_to_end(&mut output)?;
    Ok(output)
}

#[cfg(test)]
fn supervise_child_output(
    child: &mut std::process::Child,
    output_reader: thread::JoinHandle<std::io::Result<Vec<u8>>>,
    output_exceeded: Arc<AtomicBool>,
    cancelled: &AtomicBool,
    timeout: Duration,
    output_limit: usize,
) -> Result<(std::process::ExitStatus, Vec<u8>), ApiError> {
    let started = Instant::now();
    let status = loop {
        if cancelled.load(Ordering::Acquire) {
            let _ = child.kill();
            let _ = child.wait();
            let _ = output_reader.join();
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "RESEARCH_CANCELLED",
                "research job was cancelled",
            ));
        }
        if output_exceeded.load(Ordering::Acquire) {
            let _ = child.kill();
            let _ = child.wait();
            let _ = output_reader.join();
            return Err(ApiError::new(
                StatusCode::BAD_GATEWAY,
                "INVALID_RESEARCH_RESULT",
                "research runtime exceeded the output limit",
            ));
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if started.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = output_reader.join();
                    return Err(ApiError::new(
                        StatusCode::GATEWAY_TIMEOUT,
                        "RESEARCH_TIMEOUT",
                        "research execution exceeded its time limit",
                    ));
                }
                thread::sleep(Duration::from_millis(100));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = output_reader.join();
                return Err(ApiError::unavailable());
            }
        }
    };

    let output = output_reader
        .join()
        .map_err(|_| ApiError::unavailable())?
        .map_err(|_| ApiError::unavailable())?;
    if output.len() > output_limit {
        return Err(ApiError::new(
            StatusCode::BAD_GATEWAY,
            "INVALID_RESEARCH_RESULT",
            "research runtime exceeded the output limit",
        ));
    }
    Ok((status, output))
}

fn run_research(
    input: Vec<u8>,
    job_id: String,
    backend_socket: PathBuf,
    acquire_literature: bool,
    cancelled: Arc<AtomicBool>,
) -> Result<Value, ApiError> {
    let input_value: Value = serde_json::from_slice(&input).map_err(|_| ApiError::bad_request())?;
    if !input_value.is_object() {
        return Err(ApiError::bad_request());
    }
    let request = json!({
        "schema": "FORESELL-RESEARCH-BACKEND-REQUEST-1",
        "job_id": job_id,
        "input": input_value,
        "acquire_literature": acquire_literature,
    });
    let mut request_bytes = serde_json::to_vec(&request).map_err(|_| ApiError::bad_request())?;
    request_bytes.push(b'\n');
    if request_bytes.len() > MAX_RESEARCH_REQUEST {
        return Err(ApiError::bad_request());
    }

    let mut stream = UnixStream::connect(backend_socket).map_err(|_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "RESEARCH_UNAVAILABLE",
            "dedicated research backend is unavailable",
        )
    })?;
    stream
        .write_all(&request_bytes)
        .map_err(|_| ApiError::unavailable())?;
    let reader_stream = stream.try_clone().map_err(|_| ApiError::unavailable())?;
    let output_reader =
        thread::spawn(move || read_bounded_output(reader_stream, MAX_RESEARCH_REPLY));
    let started = Instant::now();
    while !output_reader.is_finished() {
        if cancelled.load(Ordering::Acquire) {
            let _ = stream.shutdown(Shutdown::Both);
            let _ = output_reader.join();
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "RESEARCH_CANCELLED",
                "research job was cancelled",
            ));
        }
        if started.elapsed() >= RESEARCH_TIMEOUT {
            let _ = stream.shutdown(Shutdown::Both);
            let _ = output_reader.join();
            return Err(ApiError::new(
                StatusCode::GATEWAY_TIMEOUT,
                "RESEARCH_TIMEOUT",
                "research execution exceeded its time limit",
            ));
        }
        thread::sleep(Duration::from_millis(50));
    }
    let output = output_reader
        .join()
        .map_err(|_| ApiError::unavailable())?
        .map_err(|_| ApiError::unavailable())?;
    if output.is_empty() || output.len() > MAX_RESEARCH_REPLY {
        return Err(ApiError::new(
            StatusCode::BAD_GATEWAY,
            "INVALID_RESEARCH_RESULT",
            "research backend returned an empty or oversized result",
        ));
    }
    let result: Value = serde_json::from_slice(&output).map_err(|_| {
        ApiError::new(
            StatusCode::BAD_GATEWAY,
            "INVALID_RESEARCH_RESULT",
            "research backend returned invalid JSON",
        )
    })?;
    if result.get("schema").and_then(Value::as_str) == Some("FORESELL-RESEARCH-BACKEND-ERROR-1") {
        let code = result
            .get("code")
            .and_then(Value::as_str)
            .unwrap_or("RESEARCH_FAILED");
        let message = result
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("research backend rejected the job");
        let status = if code == "RESEARCH_TIMEOUT" {
            StatusCode::GATEWAY_TIMEOUT
        } else if code == "BACKEND_BUSY" || code == "BACKEND_NOT_CONFIGURED" {
            StatusCode::SERVICE_UNAVAILABLE
        } else {
            StatusCode::BAD_GATEWAY
        };
        return Err(ApiError::new(status, code.to_owned(), message.to_owned()));
    }
    if !result.is_object() {
        return Err(ApiError::new(
            StatusCode::BAD_GATEWAY,
            "INVALID_RESEARCH_RESULT",
            "research backend result must be a JSON object",
        ));
    }
    Ok(result)
}

async fn create_research(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<CreateResearchRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    if !authorized(&headers, &state.token) {
        return Err(ApiError::unauthorized());
    }
    let idempotency_key = headers
        .get("idempotency-key")
        .map(|value| value.to_str().map(str::to_owned))
        .transpose()
        .map_err(|_| ApiError::bad_request())?;
    if idempotency_key
        .as_deref()
        .is_some_and(|key| !valid_idempotency_key(key))
    {
        return Err(ApiError::bad_request());
    }
    if !validate_research_request(&request) {
        return Err(ApiError::bad_request());
    }
    let mut payload = json!({
        "schema": "FORESELL-HYPOTHESIS-REQUEST-1",
        "question": request.question,
        "scope": request.scope,
        "author": request.author.unwrap_or_else(|| "forSell Research API".to_string()),
        "max_iterations": request.max_iterations.unwrap_or(3),
    });
    if let Some(created_at) = request.created_at {
        payload["created_at"] = Value::String(created_at);
    }
    if let Some(polynomial_conjecture) = request.polynomial_conjecture {
        payload["polynomial_conjecture"] = polynomial_conjecture;
    }
    if serde_json::to_vec(&payload)
        .map_err(|_| ApiError::bad_request())?
        .len()
        > MAX_RESEARCH_REQUEST
    {
        return Err(ApiError::bad_request());
    }
    let mut random = [0u8; 16];
    fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut random))
        .map_err(|_| ApiError::unavailable())?;
    let job_id = format!(
        "job-{}",
        random
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
    let timestamp = job_now();
    let record = JobRecord {
        schema: "FORESELL-RESEARCH-JOB-1".into(),
        job_id: job_id.clone(),
        idempotency_key,
        status: "queued".into(),
        created_at_epoch_seconds: timestamp,
        updated_at_epoch_seconds: timestamp,
        request: payload,
        acquire_literature: request.acquire_literature,
        cancel_requested: false,
        result: None,
        error: None,
    };
    let existing = state
        .research_jobs
        .enqueue(record)
        .map_err(|code| match code {
            "QUEUE_FULL" => ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "RESEARCH_QUEUE_FULL",
                "research queue is full",
            ),
            "STORAGE_FULL" => ApiError::new(
                StatusCode::INSUFFICIENT_STORAGE,
                "RESEARCH_HISTORY_FULL",
                "research job history reached its storage limit",
            ),
            "COLLISION" => ApiError::new(
                StatusCode::CONFLICT,
                "RESEARCH_JOB_CONFLICT",
                "research job identifier collision",
            ),
            "IDEMPOTENCY_CONFLICT" => ApiError::new(
                StatusCode::CONFLICT,
                "IDEMPOTENCY_KEY_REUSED",
                "idempotency key was already used for a different request",
            ),
            _ => ApiError::unavailable(),
        })?;
    let (job_id, status) = existing
        .map(|record| (record.job_id, record.status))
        .unwrap_or((job_id, "queued".to_string()));
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({
            "job_id": job_id,
            "status": status,
            "status_url": format!("/v1/research/{job_id}"),
            "result_available": status == "completed"
        })),
    ))
}

async fn get_research_job(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(job_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    if !authorized(&headers, &state.token) {
        return Err(ApiError::unauthorized());
    }
    if !valid_job_id(&job_id) {
        return Err(ApiError::bad_request());
    }
    let record = state.research_jobs.get(&job_id).ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_FOUND,
            "RESEARCH_JOB_NOT_FOUND",
            "research job does not exist",
        )
    })?;
    Ok(Json(
        serde_json::to_value(record).map_err(|_| ApiError::unavailable())?,
    ))
}

async fn cancel_research_job(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(job_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    if !authorized(&headers, &state.token) {
        return Err(ApiError::unauthorized());
    }
    if !valid_job_id(&job_id) {
        return Err(ApiError::bad_request());
    }
    let record = state
        .research_jobs
        .cancel(&job_id)
        .map_err(|code| match code {
            "NOT_FOUND" => ApiError::new(
                StatusCode::NOT_FOUND,
                "RESEARCH_JOB_NOT_FOUND",
                "research job does not exist",
            ),
            "TERMINAL" => ApiError::new(
                StatusCode::CONFLICT,
                "RESEARCH_JOB_TERMINAL",
                "research job is already terminal",
            ),
            _ => ApiError::unavailable(),
        })?;
    Ok(Json(
        serde_json::to_value(record).map_err(|_| ApiError::unavailable())?,
    ))
}

struct ResearchWorkerCompletion {
    store: Arc<JobStore>,
    job_id: String,
    completed: bool,
}

impl ResearchWorkerCompletion {
    fn new(store: Arc<JobStore>, job_id: String) -> Self {
        Self {
            store,
            job_id,
            completed: false,
        }
    }

    fn complete(&mut self, result: Result<Value, (String, String)>) {
        self.store.finish(&self.job_id, result);
        self.completed = true;
    }
}

impl Drop for ResearchWorkerCompletion {
    fn drop(&mut self) {
        if !self.completed {
            self.store.finish(
                &self.job_id,
                Err((
                    "WORKER_ABORTED".into(),
                    "research worker task exited before recording a result".into(),
                )),
            );
        }
    }
}

async fn research_worker(store: Arc<JobStore>) {
    let mut tasks = JoinSet::new();
    loop {
        while tasks.len() < 2 {
            let Some((record, cancelled)) = store.claim_next() else {
                break;
            };
            let worker_store = store.clone();
            tasks.spawn(async move {
                let job_id = record.job_id.clone();
                let mut completion =
                    ResearchWorkerCompletion::new(worker_store.clone(), job_id.clone());
                let input = serde_json::to_vec(&record.request);
                let backend_socket = PathBuf::from(
                    env::var("FORSELL_RESEARCH_BACKEND_SOCKET")
                        .unwrap_or_else(|_| "/run/forsell-research/control.sock".to_string()),
                );
                let result = match input {
                    Ok(input) => spawn_blocking(move || {
                        run_research(
                            input,
                            job_id.clone(),
                            backend_socket,
                            record.acquire_literature,
                            cancelled,
                        )
                    })
                    .await
                    .unwrap_or_else(|_| Err(ApiError::unavailable())),
                    Err(_) => Err(ApiError::bad_request()),
                };
                let persisted_result =
                    result.map_err(|error| (error.code.to_string(), error.message.to_string()));
                completion.complete(persisted_result);
            });
        }
        if tasks.is_empty() {
            store.notify.notified().await;
        } else {
            tokio::select! {
                _ = store.notify.notified() => {},
                _ = tasks.join_next() => {},
            }
        }
    }
}

async fn get_run(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(run_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    if !authorized(&headers, &state.token) {
        return Err(ApiError::unauthorized());
    }
    if !valid_run_id(&run_id) {
        return Err(ApiError::bad_request());
    }
    let socket = state.control_socket.clone();
    let payload = json!({"op": "status", "run_id": run_id});
    let result = tokio::task::spawn_blocking(move || control_rpc(&socket, payload))
        .await
        .map_err(|_| ApiError::unavailable())??;
    Ok(Json(result))
}

async fn stop_run(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(run_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    if !authorized(&headers, &state.token) {
        return Err(ApiError::unauthorized());
    }
    if !valid_run_id(&run_id) {
        return Err(ApiError::bad_request());
    }
    let socket = state.control_socket.clone();
    let payload = json!({"op": "stop", "run_id": run_id});
    let result = tokio::task::spawn_blocking(move || control_rpc(&socket, payload))
        .await
        .map_err(|_| ApiError::unavailable())??;
    Ok(Json(result))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let token_path =
        env::var("FORSELL_API_TOKEN_FILE").unwrap_or_else(|_| "/etc/forsell/api.token".to_string());
    let socket_path = env::var("FORSELL_CONTROL_SOCKET")
        .unwrap_or_else(|_| "/run/bedrock-control/control.sock".to_string());
    let bind: SocketAddr = env::var("FORSELL_API_BIND")
        .unwrap_or_else(|_| "127.0.0.1:8080".to_string())
        .parse()?;
    if !bind.ip().is_loopback() {
        return Err(
            "API bind address must be loopback; use a trusted TLS/auth proxy for remote access"
                .into(),
        );
    }
    let jobs_root = env::var("FORSELL_RESEARCH_JOBS_DIR")
        .unwrap_or_else(|_| "/var/lib/forsell/jobs".to_string());
    let research_jobs = Arc::new(
        JobStore::open(PathBuf::from(jobs_root))
            .map_err(|error| format!("research job store initialization failed: {error}"))?,
    );
    let state = AppState {
        token: Arc::new(load_token(&token_path)?),
        control_socket: PathBuf::from(socket_path),
        research_jobs: research_jobs.clone(),
    };
    tokio::spawn(research_worker(research_jobs));
    let app = Router::new()
        .route("/healthz", get(health))
        .route("/v1/runs", post(create_run))
        .route("/v1/runs/{run_id}", get(get_run).delete(stop_run))
        .route("/v1/research", post(create_research))
        .route(
            "/v1/research/{job_id}",
            get(get_research_job).delete(cancel_research_job),
        )
        .layer(DefaultBodyLimit::max(MAX_RESEARCH_REQUEST))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind(bind).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn research_jobs_use_the_dedicated_backend_socket_protocol() {
        let socket_path = std::env::temp_dir().join(format!(
            "forsell-research-backend-{}.sock",
            std::process::id()
        ));
        let _ = fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path).unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(stream.try_clone().unwrap())
                .read_line(&mut line)
                .unwrap();
            let request: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(request["schema"], "FORESELL-RESEARCH-BACKEND-REQUEST-1");
            assert_eq!(request["job_id"], "job-0123456789abcdef0123456789abcdef");
            assert_eq!(request["input"]["question"], "a bounded test question");
            assert_eq!(request["acquire_literature"], false);
            stream
                .write_all(
                    b"{\"schema\":\"FORESELL-HYPOTHESIS-RESEARCH-RESULT-1\",\"status\":\"completed\"}\n",
                )
                .unwrap();
        });
        let result = run_research(
            br#"{\\"schema\\":\\"FORESELL-HYPOTHESIS-REQUEST-1\\",\\"question\\":\\"a bounded test question\\"}"#.to_vec(),
            "job-0123456789abcdef0123456789abcdef".to_string(),
            socket_path.clone(),
            false,
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        server.join().unwrap();
        let _ = fs::remove_file(socket_path);
        assert_eq!(result["status"], "completed");
    }

    #[test]
    fn oversized_child_output_terminates_the_child_process() {
        let mut child = Command::new("/usr/bin/python3")
            .args([
                "-c",
                "import sys,time\ntry:\n sys.stdout.write('x' * 1048576)\nexcept BrokenPipeError:\n time.sleep(30)",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let output_exceeded = Arc::new(AtomicBool::new(false));
        let reader_exceeded = output_exceeded.clone();
        let reader = thread::spawn(move || {
            let output = read_bounded_output(stdout, 16);
            if !matches!(&output, Ok(bytes) if bytes.len() <= 16) {
                reader_exceeded.store(true, Ordering::Release);
            }
            output
        });

        let error = supervise_child_output(
            &mut child,
            reader,
            output_exceeded,
            &AtomicBool::new(false),
            Duration::from_secs(5),
            16,
        )
        .unwrap_err();
        assert_eq!(error.code, "INVALID_RESEARCH_RESULT");
        assert!(child.try_wait().unwrap().is_some());
    }

    #[test]
    fn research_worker_guard_fails_job_when_task_exits_unexpectedly() {
        use std::os::unix::fs::PermissionsExt;

        let path =
            std::env::temp_dir().join(format!("forsell-worker-guard-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        let store = Arc::new(JobStore::open(path.clone()).unwrap());
        let job_id = "job-9123456789abcdef0123456789abcdef";
        store
            .enqueue(JobRecord {
                schema: "FORESELL-RESEARCH-JOB-1".into(),
                job_id: job_id.into(),
                idempotency_key: None,
                status: "queued".into(),
                created_at_epoch_seconds: job_now(),
                updated_at_epoch_seconds: job_now(),
                request: json!({"question":"worker guard"}),
                acquire_literature: false,
                cancel_requested: false,
                result: None,
                error: None,
            })
            .unwrap();
        store.claim_next().unwrap();

        drop(ResearchWorkerCompletion::new(store.clone(), job_id.into()));

        let failed = store.get(job_id).unwrap();
        assert_eq!(failed.status, "failed");
        assert_eq!(failed.error.unwrap().code, "WORKER_ABORTED");
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn bounded_output_reader_never_reads_more_than_limit_plus_one() {
        let bytes = vec![b'x'; 128];
        let output = read_bounded_output(std::io::Cursor::new(bytes), 16).unwrap();
        assert_eq!(output.len(), 17);
    }

    #[test]
    fn bounded_output_reader_preserves_output_at_exact_limit() {
        let bytes = vec![b'x'; 16];
        let output = read_bounded_output(std::io::Cursor::new(bytes), 16).unwrap();
        assert_eq!(output.len(), 16);
    }

    #[test]
    fn idempotency_key_validation_is_bounded_and_header_safe() {
        assert!(valid_idempotency_key("request-123"));
        assert!(!valid_idempotency_key(""));
        assert!(!valid_idempotency_key(&"x".repeat(129)));
        assert!(!valid_idempotency_key("request key"));
        assert!(!valid_idempotency_key("request\nkey"));
    }

    #[test]
    fn research_job_id_validation_is_strict() {
        assert!(valid_job_id("job-0123456789abcdef0123456789abcdef"));
        assert!(!valid_job_id("job-0123456789ABCDEF0123456789ABCDEF"));
        assert!(!valid_job_id("../etc/passwd"));
    }

    #[test]
    fn run_id_validation_is_strict() {
        assert!(valid_run_id("run-0123456789abcdef01234567"));
        for bad in [
            "run-ABCDEF0123456789ABCDEF01",
            "run-0123",
            "../etc/passwd",
            "run-0123456789abcdef0123456g",
        ] {
            assert!(!valid_run_id(bad));
        }
    }

    #[test]
    fn only_explicit_ping_capability_is_exposed() {
        assert!(validate_capabilities(&["ping".to_string()]));
        assert!(!validate_capabilities(&[]));
        assert!(!validate_capabilities(&["read_file".to_string()]));
        assert!(!validate_capabilities(&[
            "ping".to_string(),
            "ping".to_string()
        ]));
    }

    #[test]
    fn polynomial_research_request_is_object_and_bounded() {
        let base = CreateResearchRequest {
            question: "Investigate an exact polynomial identity".into(),
            scope: "Use supplied integer observations and an explicit rational specification"
                .into(),
            author: None,
            created_at: None,
            max_iterations: Some(2),
            acquire_literature: false,
            polynomial_conjecture: Some(json!({
                "schema": "FORESELL-POLYNOMIAL-CONJECTURE-REQUEST-1"
            })),
        };
        assert!(validate_research_request(&base));

        let non_object = CreateResearchRequest {
            polynomial_conjecture: Some(json!(["not", "an", "object"])),
            ..base.clone()
        };
        assert!(!validate_research_request(&non_object));

        let oversized = CreateResearchRequest {
            polynomial_conjecture: Some(json!({
                "schema": "FORESELL-POLYNOMIAL-CONJECTURE-REQUEST-1",
                "padding": "x".repeat(MAX_POLYNOMIAL_RESEARCH_REQUEST)
            })),
            ..base
        };
        assert!(!validate_research_request(&oversized));
    }

    #[test]
    fn research_request_requires_bounded_question_scope_and_iterations() {
        let valid = CreateResearchRequest {
            question: "Does this bounded model fit the observations?".into(),
            scope: "Only the supplied observations".into(),
            author: None,
            created_at: None,
            max_iterations: Some(3),
            acquire_literature: true,
            polynomial_conjecture: None,
        };
        assert!(validate_research_request(&valid));

        let invalid_iterations = CreateResearchRequest {
            max_iterations: Some(9),
            ..valid
        };
        assert!(!validate_research_request(&invalid_iterations));
    }
}
