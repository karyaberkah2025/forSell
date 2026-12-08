# forSell Rust API v1

The public API is Rust. It does not invoke QEMU, systemctl, sudo, or shell commands directly. It sends bounded JSON requests over a Unix-domain socket to the dedicated BedRock control daemon. Provider-backed research is run by a separate, bounded Python Research Core process.

## Endpoints

| Method | Path | Purpose |
|---|---|---|
| GET | /healthz | Liveness/version |
| POST | /v1/runs | Start a configured guest |
| GET | /v1/runs/{run_id} | Read lifecycle state |
| DELETE | /v1/runs/{run_id} | Stop and finalize a run |
| POST | /v1/research | Run a synchronous provider-backed research job |

All endpoints except /healthz require `Authorization: Bearer <token>`. The server binds only to `127.0.0.1:8080`; non-loopback binds are rejected. Put a trusted TLS/authentication proxy in front if remote access is later required.

## Guest lifecycle API

### Start a run

```http
POST /v1/runs HTTP/1.1
Host: 127.0.0.1:8080
Authorization: Bearer <operator-token>
Content-Type: application/json

{"capabilities":["ping"]}
```

The response returns a generated `run_id`. The only enabled guest capability in v1 is `ping`; unknown capabilities fail closed. The kernel/initramfs are fixed operator-provisioned files, never API inputs.

## Provider-backed research API

### Submit a research job

```http
POST /v1/research HTTP/1.1
Host: 127.0.0.1:8080
Authorization: Bearer <operator-token>
Content-Type: application/json

{
  "question": "Does the arithmetic mean of [1, 2, 3] equal 2?",
  "scope": "Evaluate only the supplied finite vector using a deterministic descriptive-statistics experiment.",
  "max_iterations": 1,
  "acquire_literature": false
}
```

Request fields:

| Field | Required | Contract |
|---|---|---|
| `question` | Yes | Non-empty string, at most 16,384 UTF-8 bytes |
| `scope` | Yes | Non-empty string, at most 16,384 UTF-8 bytes |
| `author` | No | Non-empty string, at most 16,384 bytes; defaults to `forSell Research API` |
| `created_at` | No | Timestamp string, at most 64 bytes |
| `max_iterations` | No | Integer from 1 through 8; defaults to 3 |
| `acquire_literature` | No | Boolean; defaults to true |

The complete HTTP request body is limited to 64 KiB. API keys and provider credentials are never accepted in the request body. Configure the provider through the root-owned `/etc/forsell/research.env` file, which is loaded by the API systemd unit. The research CLI supports OpenAI, Anthropic, DeepSeek, Gemini, Qwen, Grok, and local Ollama providers through their provider-specific environment settings.

The API executes the job synchronously and returns a `FORESELL-HYPOTHESIS-RESEARCH-RESULT-1` JSON report. The report includes hypothesis IDs, iteration and observation counts, computational assessments, critiques, termination reason, artifact ID, and Graph Memory integrity results. The result is persisted in the configured research workspace.

Execution limits are enforced by the API:

- At most two concurrent research jobs; additional submissions receive HTTP 429.
- A 900 seconds execution deadline; expired jobs receive HTTP 504.
- Research output is limited to 8 MiB.
- Literature acquisition is enabled by default and uses Europe PMC and arXiv; set `acquire_literature: false` to disable it.

Common failure responses:

| HTTP | Error code | Meaning |
|---|---|---|
| 400 | `INVALID_REQUEST` | Invalid fields or request bounds |
| 401 | `UNAUTHORIZED` | Missing or invalid bearer token |
| 429 | `RESEARCH_BUSY` | Both research execution slots are occupied |
| 502 | `RESEARCH_FAILED` / `INVALID_RESEARCH_RESULT` | Provider/execution failure or invalid result |
| 503 | `RESEARCH_UNAVAILABLE` | Research runtime could not be started |
| 504 | `RESEARCH_TIMEOUT` | Research exceeded its 900 seconds deadline |

The endpoint is synchronous: there is no durable asynchronous job queue, status polling, or cancellation endpoint for research jobs. Guest lifecycle runs continue to use the separate `/v1/runs` endpoints.

## Trust boundary

1. Rust validates HTTP authentication, body size, request fields, and guest capability allowlists.
2. Guest lifecycle requests cross a bounded newline-delimited JSON protocol over `/run/bedrock-control/control.sock`.
3. The Python control daemon checks Linux `SO_PEERCRED` and accepts only the `bedrock-api` UID.
4. BedRock Monitor issues the run certificate, admits the run, starts `SystemdQemuVM`, and owns destroy/recovery.
5. `SystemdQemuVM` calls only the fixed `/usr/local/sbin/bedrock-launch` argv interface, authorized by the narrow `bedrock-ctl` sudoers group.
6. Guest requests are mediated by a default-deny capability broker. The v1 guest handler is intentionally limited to `ping`.
7. Research requests are passed to `engine.hypothesis_cli` as bounded JSON on stdin. The child process uses the configured provider and persists artifacts/Graph Memory in the private research workspace; it does not accept arbitrary source code from the HTTP request.

The API account is not a member of `bedrock-ctl` and cannot invoke the privileged launcher. The BedRock daemon is a dedicated non-root identity and has only the sudoers permissions required for the fixed launcher.

## Provisioning

Build and install the Rust binary from the repository root:

```bash
cargo build --release --manifest-path api/Cargo.toml
sudo install -o root -g root -m 0755 api/target/release/forsell-api /usr/local/bin/forsell-api
```

Install BedRock accounts, launcher and systemd units:

```bash
sudo sh integrations/forsell/deploy/install.sh
```

Provision the guest kernel/initramfs under `/var/lib/bedrock/img/` as root-owned, non-group/world-writable regular files. The guest image must implement the BedRock Unix-socket broker protocol.

Provision the BedRock master key out of band. Do not commit it:

```bash
sudo install -d -o root -g root -m 0755 /etc/bedrock
sudo sh -c 'umask 077; openssl rand 32 > /etc/bedrock/master.key'
sudo chown bedrock-mon:bedrock-api /etc/bedrock/master.key
sudo chmod 0400 /etc/bedrock/master.key
```

Create the fixed policy digest and control environment file:

```bash
sudo sh -c 'cat > /etc/bedrock/control.env <<EOF
BEDROCK_POLICY_DIGEST=<64-lowercase-hex-policy-digest>
BEDROCK_KERNEL=/var/lib/bedrock/img/vmlinuz
BEDROCK_INITRD=/var/lib/bedrock/img/initramfs.gz
BEDROCK_RUN_TIMEOUT=840
EOF'
sudo chown root:root /etc/bedrock/control.env
sudo chmod 0644 /etc/bedrock/control.env
```

Provision a separate API bearer token:

```bash
sudo sh -c 'umask 027; openssl rand -hex 32 > /etc/forsell/api.token'
sudo chown root:bedrock-api /etc/forsell/api.token
sudo chmod 0640 /etc/forsell/api.token
```

The installer creates the protected research workspace at `/var/lib/forsell/research` and an empty `/etc/forsell/research.env` if they do not already exist. Configure provider credentials in that environment file; the installer does not overwrite existing credentials.

Then enable the two services:

```bash
sudo systemctl enable --now bedrock-control.service
sudo systemctl enable --now forsell-api.service
```

The control daemon fails closed if the master key, policy digest, state directory, VM image, peer account, or socket permissions are invalid. The Rust API fails startup if the token file is absent, symlinked, not root-owned, or too permissive.

## Current limitations

- The guest execution API still permits only `ping`; arbitrary guest payload execution and agent capabilities are not exposed.
- Research execution is synchronous and bounded; it has no durable async queue, status polling, or cancellation API.
- Computational assessments are not empirical validation. A model/provider can propose hypotheses and critique results, but its generated reasoning is not itself scientific evidence.
- BedRock's current HMAC certificate and local HMAC anchor are not a public-key remote-attestation system or an independent TPM/remote anti-rollback authority.
- The daemon and API service still require target-host acceptance with operator-provisioned images, keys, and tokens. CI coverage is not a claim that the user's production host has been deployed or accepted.
