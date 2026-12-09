# forSell Rust API v1

The public API is Rust. It does not invoke QEMU, systemctl, sudo, or shell commands directly. Guest lifecycle requests go to the BedRock control daemon over its Unix socket. Research jobs are persisted by the Rust API, then forwarded over a separate authenticated Unix socket to `forsell-research-backend.service`, which runs as the dedicated `frontier-backend` OS identity. That backend launches the Python Research Core and owns the aSelf TCB connection; the public API remains under the `bedrock-api` identity.

**Execution boundary:** research orchestration runs on the BedRock host, not inside the QEMU guest. Registered built-in computations run in `engine.isolated_worker` Linux subprocesses with resource limits, Landlock write confinement, `no_new_privs` and seccomp. Lean/Mathlib remains a managed host child process and is not itself executed inside the guest or aSelf TCB. In production mode, the polynomial CEGIS exact-normalization stage is routed through `engine.lane_p.LanePExecutor` and the external aSelf TCB; the host Lean process is corroboration, not a substitute for the TCB acceptance. The QEMU guest API remains `ping` only. The real TCB worker path is fail-closed and must pass the deployed-host acceptance command below before being described as runtime-verified.

## Endpoints

| Method | Path | Purpose |
|---|---|---|
| GET | /healthz | Liveness/version |
| POST | /v1/runs | Start a configured guest |
| GET | /v1/runs/{run_id} | Read guest lifecycle state |
| DELETE | /v1/runs/{run_id} | Stop and finalize a guest run |
| POST | /v1/research | Submit a provider-backed research job |
| GET | /v1/research/{job_id} | Read durable job state and completed result |
| DELETE | /v1/research/{job_id} | Cancel a queued or running research job |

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

## Asynchronous research API

### Submit a research job

```http
POST /v1/research HTTP/1.1
Host: 127.0.0.1:8080
Authorization: Bearer <operator-token>
Idempotency-Key: research-2026-0001
Content-Type: application/json

{
  "question": "Does the arithmetic mean of [1, 2, 3] equal 2?",
  "scope": "Evaluate only the supplied finite vector using a deterministic descriptive-statistics experiment.",
  "max_iterations": 1,
  "acquire_literature": false,
  "polynomial_conjecture": {
    "schema": "FORESELL-POLYNOMIAL-CONJECTURE-REQUEST-1",
    "name": "square function from sparse observations",
    "training_examples": [
      {"input": {"x": 1}, "output": 1}
    ],
    "validation_examples": [
      {"input": {"x": 0}, "output": 0}
    ],
    "specification": {
      "op": "mul",
      "args": [
        {"op": "field", "value": ["x"]},
        {"op": "field", "value": ["x"]}
      ]
    },
    "config": {
      "max_cost": 4,
      "max_candidates": 30000,
      "max_per_training_signature": 64
    },
    "max_iterations": 4,
    "max_counterexample_evaluations": 25
  }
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

An optional `Idempotency-Key` header makes client retries safe. Keys must contain 1–128 visible ASCII characters. Repeating a key with the same research request and literature setting returns the original job ID and current status, including after an API restart. Reusing a key for a different request returns HTTP 409 with `IDEMPOTENCY_KEY_REUSED`. The key is stored with the durable job record and expires when that record is pruned after the 30-day terminal retention period.

The optional `polynomial_conjecture` block starts a bounded counterexample-guided polynomial investigation after the provider-backed hypothesis run. Its request schema is `FORESELL-POLYNOMIAL-CONJECTURE-REQUEST-1`: training/validation rows must contain exact integer inputs and outputs, and the explicit specification accepts only field, integer constant, addition, subtraction, multiplication and negation nodes. The mathematical block is limited to 32 KiB; the overall request remains limited to 64 KiB.

The CEGIS stage synthesizes a candidate from training rows, checks held-out rows, derives exact rational polynomial forms, searches a bounded integer domain for counterexamples, and repeats synthesis when a counterexample is found. The theorem scope remains equivalence to the supplied symbolic specification over Q; it does not prove that the specification models a real-world phenomenon or that finite observations establish a universal law.
Production `forsell-research-backend.service` runs as `frontier-backend` and sets `FORESELL_REQUIRE_TCB_MATH=1`. The separate `forsell-api.service` remains `bedrock-api` and submits jobs only through the authenticated research socket. In TCB mode, each polynomial candidate must be independently normalized by `engine/polynomial_tcb_worker.py` through `LanePExecutor`; the host certificate must match the TCB worker certificate, and the backend must return `isolation_status=VERIFIED`, a TCB attestation artifact, verified termination, and cgroup cleanup. The host exact normalizer and host Lean process are not accepted as substitutes for production theorem acceptance.
If the external aSelf TCB cannot execute or attest the worker, the result is `TCB_UNAVAILABLE`; if the two normalizers disagree, it is `TCB_VERIFIER_DISAGREEMENT`. Neither status carries a theorem statement.
In production TCB math mode, the standalone host-only methods `math.proof.polynomial_identity.v1`, `math.proof.verify_certificate.v1`, and `math.proof.lean4_mathlib.v1` are removed from the hypothesis engine's advertised method set and rejected if called directly. They cannot bypass the Lane P acceptance path.

To provision the dedicated backend identity, first configure the aSelf TCB daemon's `backend_uid`/`backend_gid` to match the `frontier-backend` account and include that UID in `allowed_client_uids`. Start `frontier-tcb.service`, then provision the root-owned trust file and private workspace with `sudo python integrations/forsell/deploy/provision_tcb_backend_config.py`. Install/enable `forsell-research-backend.service` and `forsell-api.service`; keep `/etc/forsell/research.env` root-owned and readable by the `frontier-backend` group only. The API service does not receive provider credentials or the TCB trust file.\n\nTo verify the deployed mathematical execution path without using a mock, run this on the configured forSell host as the TCB backend identity after the external aSelf TCB service is active:

```bash
sudo -u frontier-backend -g frontier-backend -G frontier-tcb env PYTHONPATH=/opt/forsell/current FORESELL_REQUIRE_TCB_MATH=1 /usr/bin/python3 /opt/forsell/current/ci/verify_aself_tcb_math.py
```

Accept only exit code 0 and JSON `status=VERIFIED`. The command submits a sealed polynomial identity worker through `LanePExecutor`, requires a signed TCB attestation plus verified isolation/termination/cgroup cleanup, and independently checks the returned exact certificate. It proves only the stated polynomial identity over Q; it does not validate a scientific or empirical claim.
**Current TCB acceptance state:** the original aSelf `ci/tcb_runtime_deployment_probe.py` remains byte-pinned and unchanged; it validates TCB enrollment and lifecycle but does not itself invoke the forSell polynomial worker. A separate forSell probe, `ci/forsell_tcb_math_runtime_probe.py`, now provisions a disposable aSelf TCB runtime, calls the production `LanePExecutor` with `engine/polynomial_tcb_worker.py`, independently verifies the exact certificate, and requires an attestation artifact, verified isolation/termination and cgroup cleanup. Its first runtime attempt (Lane P run `48100021415`) passed the preceding 467 TCB contract tests and runtime provisioning, but failed while formatting the generated backend script before the mathematical worker was invoked. The template escaping was corrected and Lane P CI was made explicitly dispatchable/path-triggered; a post-fix PASS is still required before the worker is called runtime-verified. Use `FORESELL_REQUIRE_TCB_MATH=1 python ci/verify_aself_tcb_math.py` on the deployed host for the separate production-host acceptance. The BedRock API acceptance workflow explicitly sets `FORESELL_REQUIRE_TCB_MATH=0` and uses a local DeepSeek-compatible test endpoint; it tests queue/protocol wiring, not live cloud provider execution or aSelf TCB theorem acceptance. Lane P contract tests alone are not proof of a successful TCB worker launch.

The complete HTTP request body is limited to 64 KiB. API keys and provider credentials are never accepted in the request body. Configure providers through the root-owned `/etc/forsell/research.env` file, readable by the dedicated `frontier-backend` group and loaded only by `forsell-research-backend.service`. The six cloud BYOK providers are OpenAI/GPT, Anthropic/Claude, Gemini, DeepSeek, Qwen and Grok. A local Ollama adapter is also supported through its OpenAI-compatible Chat Completions endpoint: set `FORESELL_OLLAMA_MODEL`; `FORESELL_OLLAMA_BASE_URL` defaults to `http://127.0.0.1:11434/v1`, and `FORESELL_OLLAMA_API_KEY` is optional. Plain HTTP base URLs are accepted only for loopback hosts. The default ensemble remains the six cloud providers; to opt in to a seventh Ollama member set `FORESELL_ENSEMBLE_PROVIDERS=openai,anthropic,gemini,deepseek,qwen,grok,ollama`. Every configured member must return a schema-valid response or the ensemble fails closed.

Submission returns HTTP 202 with a generated `job_id`; it does not hold the HTTP connection open for the research run:

```json
{
  "job_id": "job-<32 lowercase hex characters>",
  "status": "queued",
  "status_url": "/v1/research/<job_id>",
  "result_available": false
}
```

Poll the status endpoint:

```http
GET /v1/research/<job_id> HTTP/1.1
Host: 127.0.0.1:8080
Authorization: Bearer <operator-token>
```

The job record reports `queued`, `running`, `completed`, `failed`, or `cancelled`. On completion, `result` contains the `FORESELL-HYPOTHESIS-RESEARCH-RESULT-1` report, including hypothesis IDs, iteration and observation counts, computational assessments, critiques, termination reason, artifact ID, and Graph Memory integrity results. On failure, `error` contains a stable error code and message.

Every successful hypothesis research run also publishes a Markdown note under `<artifact-dir>/obsidian-vault/hypotheses/` and returns its vault-relative path in `published_note_path`. The CLI creates this vault automatically and attaches it to the same Graph Memory instance used by the Research Core; the hypothesis, observation, source and artifact relationships therefore remain in one graph. Set `FORESELL_OBSIDIAN_VAULT_DIR` or pass `--obsidian-vault` to use an existing operator-managed vault. The vault is not a separate graph database. Publication failure fails the research run rather than silently reporting an unpublished result.

Cancel a queued or running job:

```http
DELETE /v1/research/<job_id> HTTP/1.1
Host: 127.0.0.1:8080
Authorization: Bearer <operator-token>
```

Queued jobs transition directly to `cancelled`. Running jobs set a cancellation flag; the API terminates the active Research Core child process and persists the terminal state. A cancellation request for a completed, failed, or already-cancelled job returns HTTP 409.

### Queue durability and execution limits

- Job records are atomically written and fsynced under `/var/lib/forsell/jobs`, a private `bedrock-api`-owned directory with mode 0700; individual records use mode 0600.
- Optional idempotency keys are persisted with job records; identical retries resolve to the original job instead of enqueueing duplicate research work.
- The queue accepts at most 256 queued/running jobs and retains at most 10,000 records.
- At most two research jobs execute concurrently in one API process.
- If a worker task exits unexpectedly before persisting its result, a completion guard records the job as failed with `WORKER_ABORTED` instead of leaving it indefinitely in `running`.
- Completed, failed, and cancelled records older than 30 days are pruned when the store opens or a new job is submitted.
- Queued jobs survive an API restart and resume after startup. Jobs persisted as running when the service restarts are marked failed with `INTERRUPTED_BY_RESTART`; they are not silently replayed because their external side effects may already have occurred.
- The Rust API enforces a 900-second overall deadline and an 8 MiB transport guard. The dedicated Research Core backend enforces the stricter 840-second child-process deadline, a 4 MiB stdout cap and a 64 KiB stderr cap, leaving time to return and persist a bounded result; exceeding a backend limit terminates the child process group.
- Literature acquisition is enabled by default and uses Europe PMC and arXiv; set `acquire_literature: false` to disable it.

Common failure responses:

| HTTP | Error code | Meaning |
|---|---|---|
| 400 | `INVALID_REQUEST` | Invalid fields or request bounds |
| 401 | `UNAUTHORIZED` | Missing or invalid bearer token |
| 404 | `RESEARCH_JOB_NOT_FOUND` | Unknown job ID |
| 409 | `RESEARCH_JOB_TERMINAL` | Job cannot be cancelled because it is terminal |
| 409 | `IDEMPOTENCY_KEY_REUSED` | Idempotency key already belongs to a different request |
| 429 | `RESEARCH_QUEUE_FULL` | Queue has reached its 256 pending-job limit |
| 507 | `RESEARCH_HISTORY_FULL` | Job history has reached its 10,000-record limit |
| 502 | `RESEARCH_FAILED` / `INVALID_RESEARCH_RESULT` | Provider/execution failure or invalid result |
| 503 | `RESEARCH_UNAVAILABLE` | Research runtime could not be started |
| 504 | `RESEARCH_TIMEOUT` | Research exceeded the 900-second API deadline or the 840-second backend execution budget |

The queue is local to one API instance and is not a distributed scheduler. Run one API instance per job-store directory; do not share the directory between hosts or processes. Research result artifacts and Graph Memory are persisted separately in `/var/lib/forsell/research`.

## Trust boundary

1. Rust validates HTTP authentication, body size, request fields, and guest capability allowlists.
2. Guest lifecycle requests cross a bounded newline-delimited JSON protocol over `/run/bedrock-control/control.sock`.
3. The Python control daemon checks Linux `SO_PEERCRED` and accepts only the `bedrock-api` UID.
4. BedRock Monitor issues the run certificate, admits the run, starts `SystemdQemuVM`, and owns destroy/recovery.
5. `SystemdQemuVM` calls only the fixed `/usr/local/sbin/bedrock-launch` argv interface, authorized by the narrow `bedrock-ctl` sudoers group.
6. Guest requests are mediated by a default-deny capability broker. The v1 guest handler is intentionally limited to `ping`.
7. Research submissions are durably recorded before HTTP 202 is returned. The in-process worker passes bounded JSON to `engine.hypothesis_cli` on stdin. The child uses the configured provider and persists artifacts/Graph Memory in the private research workspace; it does not accept arbitrary source code from the HTTP request.

The API account is not a member of `bedrock-ctl` and cannot invoke the privileged launcher. The BedRock daemon is a dedicated non-root identity and has only the sudoers permissions required for the fixed launcher.

## Provisioning

Build and install the Rust binary from the repository root:

```bash
cargo build --release --manifest-path api/Cargo.toml
sudo install -o root -g root -m 0755 api/target/release/forsell-api /usr/local/bin/forsell-api
```

Install BedRock accounts, launcher, protected research stores, and systemd units:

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

The installer creates the private research workspace at `/var/lib/forsell/research`, the durable job store at `/var/lib/forsell/jobs`, and an empty `/etc/forsell/research.env` if they do not already exist. Configure provider credentials in that environment file; the installer does not overwrite existing credentials.

Then enable the two services:

```bash
sudo systemctl enable --now bedrock-control.service
sudo systemctl enable --now forsell-api.service
```

The control daemon fails closed if the master key, policy digest, state directory, VM image, peer account, or socket permissions are invalid. The Rust API fails startup if the token file is absent, symlinked, not root-owned, or too permissive, or if the research job directory is not private.

## Current limitations

- The guest execution API still permits only `ping`; arbitrary guest payload execution and agent capabilities are not exposed.
- The research queue is single-instance and local-filesystem-backed; it does not provide distributed scheduling or multi-host failover.
- A running research job is marked interrupted on API restart rather than replayed; queued jobs resume.
- Computational assessments are not empirical validation. A model/provider can propose hypotheses and critique results, but its generated reasoning is not itself scientific evidence.
- BedRock's current HMAC certificate and local HMAC anchor are not a public-key remote-attestation system or an independent TPM/remote anti-rollback authority.
- The daemon and API service still require target-host acceptance with operator-provisioned images, keys, and tokens. CI coverage is not a claim that the user's production host has been deployed or accepted.
