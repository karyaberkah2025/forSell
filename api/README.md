# forSell Rust API v1

The public API is Rust. It does not invoke QEMU, systemctl, sudo, or shell commands directly. It sends a bounded JSON request over a Unix-domain socket to the dedicated BedRock control daemon.

## Endpoints

| Method | Path | Purpose |
|---|---|---|
| GET | /healthz | Liveness/version |
| POST | /v1/runs | Start a configured guest |
| GET | /v1/runs/{run_id} | Read lifecycle state |
| DELETE | /v1/runs/{run_id} | Stop and finalize a run |

All endpoints except /healthz require Authorization: Bearer <token>. The server binds only to 127.0.0.1:8080; non-loopback binds are rejected. Put a trusted TLS/authentication proxy in front if remote access is later required.

### Start a run

```http
POST /v1/runs HTTP/1.1
Host: 127.0.0.1:8080
Authorization: Bearer <operator-token>
Content-Type: application/json

{"capabilities":["ping"]}
```

The response returns a generated run_id. The only enabled capability in v1 is ping; unknown capabilities fail closed. The kernel/initramfs are fixed operator-provisioned files, never API inputs.

## Trust boundary

1. Rust validates HTTP authentication, body size, capability allowlist, and run ID shape.
2. Rust connects to /run/bedrock-control/control.sock using a bounded newline-delimited JSON protocol.
3. The Python control daemon checks Linux SO_PEERCRED and accepts only the bedrock-api UID.
4. BedRock Monitor issues the run certificate, admits the run, starts SystemdQemuVM, and owns destroy/recovery.
5. SystemdQemuVM calls only the fixed /usr/local/sbin/bedrock-launch argv interface, authorized by the narrow bedrock-ctl sudoers group.
6. Guest requests are mediated by a default-deny capability broker. The v1 handler is intentionally limited to ping.

The API account is not a member of bedrock-ctl and cannot invoke the privileged launcher. The BedRock daemon is a dedicated non-root identity and has only the sudoers permissions required for the fixed launcher.

## Provisioning

Build and install the Rust binary from the repository root:

```bash
cargo build --release --manifest-path api/Cargo.toml
sudo install -o root -g root -m 0755 target/release/forsell-api /usr/local/bin/forsell-api
```

Install BedRock accounts, launcher and systemd units:

```bash
sudo sh integrations/forsell/deploy/install.sh
```

Provision the guest kernel/initramfs under /var/lib/bedrock/img/ as root-owned, non-group/world-writable regular files. The guest image must implement the BedRock Unix-socket broker protocol.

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

Then enable the two services:

```bash
sudo systemctl enable --now bedrock-control.service
sudo systemctl enable --now forsell-api.service
```

The control daemon fails closed if the master key, policy digest, state directory, VM image, peer account, or socket permissions are invalid. The Rust API fails startup if the token file is absent, symlinked, not root-owned, or too permissive.

## Current limitations

- v1 starts a fixed guest and permits only ping; arbitrary payload execution, research jobs, and agent capabilities are not exposed.
- BedRock's current HMAC certificate and local HMAC anchor are not a public-key remote-attestation system or an independent TPM/remote anti-rollback authority.
- The daemon and API service have not yet been validated on the target host with operator-provisioned images, key, and token. CI validates the code and QEMU runtime separately.
- The Rust API currently has unit tests for strict run-ID and capability validation; full HTTP↔Unix-daemon end-to-end test is pending.
