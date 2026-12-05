use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode, header::AUTHORIZATION},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    env, fs,
    io::{BufRead, BufReader, Read, Write},
    net::SocketAddr,
    os::unix::{fs::MetadataExt, net::UnixStream},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use subtle::ConstantTimeEq;

const MAX_CONTROL_REPLY: usize = 8192;
const MAX_TOKEN_BYTES: usize = 4096;

#[derive(Clone)]
struct AppState {
    token: Arc<Vec<u8>>,
    control_socket: PathBuf,
}

#[derive(Deserialize)]
struct CreateRunRequest {
    #[serde(default = "default_capabilities")]
    capabilities: Vec<String>,
}

fn default_capabilities() -> Vec<String> {
    vec!["ping".to_string()]
}

struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: &'static str,
}

impl ApiError {
    fn new(status: StatusCode, code: &'static str, message: &'static str) -> Self {
        Self {
            status,
            code,
            message,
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
    if reply.is_empty() || reply.len() > MAX_CONTROL_REPLY || !reply.ends_with(b'\n') {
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
            "INVALID_RUN_ID" | "INVALID_CAPABILITIES" | "MALFORMED" => {
                ApiError::bad_request()
            }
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
    let state = AppState {
        token: Arc::new(load_token(&token_path)?),
        control_socket: PathBuf::from(socket_path),
    };
    let app = Router::new()
        .route("/healthz", get(health))
        .route("/v1/runs", post(create_run))
        .route("/v1/runs/{run_id}", get(get_run).delete(stop_run))
        .layer(DefaultBodyLimit::max(4096))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind(bind).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
