#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
DONOR="$ROOT/deploy"
INTEGRATION="$ROOT/integrations/forsell/deploy"
APP_ROOT=/opt/forsell
RELEASES="$APP_ROOT/releases"
BUILD="$ROOT/api/target/release/forsell-api"

fail() {
  printf 'forSell install: ERROR: %s\n' "$*" >&2
  exit 1
}

[ "$(id -u)" -eq 0 ] || fail "run with sudo/root"
for command_name in python3 visudo openssl sha256sum systemctl sudo getent bwrap apt-cache apt-get dpkg-deb; do
  command -v "$command_name" >/dev/null 2>&1 || fail "$command_name is required"
done

cd "$ROOT"
python3 scripts/verify_source_pins.py

# Build before changing host accounts, services, or installed runtime files.
if command -v cargo >/dev/null 2>&1; then
  cargo build --locked --release --manifest-path "$ROOT/api/Cargo.toml"
elif [ -n "${SUDO_USER:-}" ]; then
  operator_home=$(getent passwd "$SUDO_USER" | cut -d: -f6)
  operator_cargo="$operator_home/.cargo/bin/cargo"
  [ -x "$operator_cargo" ] || fail "cargo not found; install Rust stable for root or $SUDO_USER"
  sudo -u "$SUDO_USER" env \
    HOME="$operator_home" \
    PATH="$operator_home/.cargo/bin:/usr/local/bin:/usr/bin:/bin" \
    "$operator_cargo" build --locked --release --manifest-path "$ROOT/api/Cargo.toml"
else
  fail "cargo is required to build api/Cargo.toml"
fi
[ -f "$BUILD" ] && [ ! -L "$BUILD" ] || fail "Rust build did not produce api/target/release/forsell-api"

# Validate both exact launcher policies before changing host state.
visudo -cf "$DONOR/sudoers-bedrock"
visudo -cf "$INTEGRATION/bedrock-monitor-sudoers"

# Stop services before switching the runtime release.
systemctl stop forsell-api.service forsell-research-backend.service bedrock-control.service 2>/dev/null || true

getent group bedrock >/dev/null 2>&1 || groupadd -r bedrock
getent group bedrock-ctl >/dev/null 2>&1 || groupadd -r bedrock-ctl
getent group bedrock-api >/dev/null 2>&1 || groupadd -r bedrock-api

id bedrock-api >/dev/null 2>&1 || useradd -r -M -s /usr/sbin/nologin -g bedrock-api bedrock-api

# The aSelf TCB owns the separate research-backend identity. Do not synthesize
# a new UID here: it must already match the TCB daemon's backend_uid/backend_gid.
getent group frontier-backend >/dev/null 2>&1 || fail "install/configure the aSelf frontier-backend group first"
getent group frontier-tcb >/dev/null 2>&1 || fail "install/configure the aSelf frontier-tcb group first"
id frontier-backend >/dev/null 2>&1 || fail "install/configure the aSelf frontier-backend user first"
id frontier-tcb >/dev/null 2>&1 || fail "install/configure the aSelf frontier-tcb user first"
[ -d /opt/frontier ] || fail "install the aSelf runtime at /opt/frontier first (frontier-tcb.service and frontier-run@.service use it as WorkingDirectory)"
systemctl cat frontier-tcb.service >/dev/null 2>&1 || fail "frontier-tcb.service must be installed by aSelf first"
id bedrock-mon >/dev/null 2>&1 || useradd -r -M -s /usr/sbin/nologin -g bedrock-api -G bedrock,bedrock-ctl bedrock-mon
usermod -aG bedrock,bedrock-ctl bedrock-mon
id bedrock-vm >/dev/null 2>&1 || useradd -r -M -s /usr/sbin/nologin -g bedrock bedrock-vm

# BedRock allocates one host UID and primary group per live VM (128 total).
i=0
while [ "$i" -lt 128 ]; do
  uid=$((61000 + i))
  getent group "bedrock-vm$i" >/dev/null 2>&1 || groupadd -r -g "$uid" "bedrock-vm$i"
  id "bedrock-vm$i" >/dev/null 2>&1 || useradd -r -M -N -u "$uid" -g "$uid" -s /usr/sbin/nologin "bedrock-vm$i"
  i=$((i + 1))
done

# The monitor needs search permission for per-run socket directories. Keep
# the group list generated from the same fixed 128-UID pool as the driver.
set -- bedrock bedrock-ctl
i=0
while [ "$i" -lt 128 ]; do
  set -- "$@" "bedrock-vm$i"
  i=$((i + 1))
done
usermod -aG "$(printf '%s,' "$@" | sed 's/,$//')" bedrock-mon

install -d -o root -g bedrock -m 0751 /var/lib/bedrock
install -d -o root -g bedrock -m 0750 /var/lib/bedrock/run
install -d -o root -g root -m 0755 /var/lib/bedrock/img
install -o root -g root -m 0755 "$DONOR/bedrock-launch" /usr/local/sbin/bedrock-launch
install -o root -g root -m 0440 "$DONOR/sudoers-bedrock" /etc/sudoers.d/bedrock
install -o root -g root -m 0440 "$INTEGRATION/bedrock-monitor-sudoers" /etc/sudoers.d/bedrock-monitor

# Resolve the exact sudo rule under the monitor identity before enabling it.
set +e
sudo -u bedrock-mon sudo -n -u root -g bedrock \
  /usr/local/sbin/bedrock-launch prep invalid! >/dev/null 2>&1
sudo_probe_status=$?
set -e
[ "$sudo_probe_status" -eq 2 ] || fail "bedrock-mon cannot invoke the fixed launcher as root:bedrock (status=$sudo_probe_status)"

# Prepare an immutable versioned Python runtime and switch one symlink only
# after compilation and import checks succeed. Existing releases are retained.
[ ! -L "$APP_ROOT" ] || fail "$APP_ROOT must not be a symlink"
install -d -o root -g root -m 0755 "$APP_ROOT" "$RELEASES"
if git rev-parse --verify HEAD >/dev/null 2>&1; then
  release_id=$(git rev-parse --short=16 HEAD)
else
  release_id=$(sha256sum engine/core.py bedrock/monitor.py forsell_control/control_daemon.py | sha256sum | cut -d ' ' -f 1 | cut -c 1-16)
fi
release="$RELEASES/$release_id"
stage=$(mktemp -d "$RELEASES/.stage.XXXXXX")
next_link="$APP_ROOT/.current.$release_id.$$"
bwrap_env_tmp=
cleanup() {
  [ ! -d "$stage" ] || rm -rf "$stage"
  [ ! -L "$next_link" ] || rm -f "$next_link"
  [ -z "$bwrap_env_tmp" ] || [ ! -e "$bwrap_env_tmp" ] || rm -f "$bwrap_env_tmp"
}
trap cleanup EXIT HUP INT TERM

cp -a "$ROOT/bedrock" "$ROOT/engine" "$ROOT/forsell_control" "$ROOT/sandbox" "$stage/"
mkdir -p "$stage/ci"
install -o root -g root -m 0644 "$ROOT/ci/verify_aself_tcb_math.py" "$stage/ci/verify_aself_tcb_math.py"
chown -R root:root "$stage"
find "$stage" -type d -exec chmod 0755 {} +
find "$stage" -type f -exec chmod 0644 {} +

PYTHONPATH="$stage" python3 -m compileall -q \
  "$stage/bedrock" "$stage/engine" "$stage/forsell_control" "$stage/sandbox" "$stage/ci"
PYTHONPATH="$stage" python3 -c \
  'from forsell_control.control_daemon import BedRockControl, main; from forsell_control.research_backend_daemon import ResearchBackendError; from engine.lane_p import LanePExecutor; from bedrock.service import build_monitor; from sandbox.seccomp_policy import REQUIRED_WORKER_ALLOW_SYSCALLS, install_worker_lockdown; assert REQUIRED_WORKER_ALLOW_SYSCALLS; assert ResearchBackendError; assert callable(LanePExecutor.from_host); assert callable(install_worker_lockdown); print("FORSELL_PYTHON_IMPORT=PASS")'

if [ -e "$release" ]; then
  rm -rf "$stage"
else
  mv "$stage" "$release"
fi
stage=
ln -s "releases/$release_id" "$next_link"
mv -Tf "$next_link" "$APP_ROOT/current"
trap - EXIT HUP INT TERM

install -o root -g root -m 0755 "$BUILD" /usr/local/bin/forsell-api

install -d -o bedrock-mon -g bedrock-api -m 0700 /var/lib/bedrock/state
install -d -o root -g root -m 0755 /etc/bedrock /etc/forsell
install -d -o bedrock-api -g bedrock-api -m 0700 /var/lib/forsell/jobs
[ ! -L /var/lib/forsell/jobs ] || fail "research job store must not be a symlink"
[ -d /var/lib/forsell/jobs ] || fail "research job store must be a directory"
[ "$(stat -c '%u' /var/lib/forsell/jobs)" = "$(id -u bedrock-api)" ] || fail "research job store owner must be bedrock-api"
[ "$(stat -c '%a' /var/lib/forsell/jobs)" = "700" ] || fail "research job store permissions must be 0700"

# Research artifacts and Graph Memory belong to the dedicated TCB backend,
# never to the BedRock API identity.
install -d -o frontier-backend -g frontier-backend -m 0700 /var/lib/forsell-research
[ ! -L /var/lib/forsell-research ] || fail "research workspace must not be a symlink"
[ -d /var/lib/forsell-research ] || fail "research workspace must be a directory"
[ "$(stat -c '%u' /var/lib/forsell-research)" = "$(id -u frontier-backend)" ] || fail "research workspace owner must be frontier-backend"
[ "$(stat -c '%g' /var/lib/forsell-research)" = "$(id -g frontier-backend)" ] || fail "research workspace group must be frontier-backend"
[ "$(stat -c '%a' /var/lib/forsell-research)" = "700" ] || fail "research workspace permissions must be 0700"

# The host backend must pin the exact Bubblewrap binary before it can run
# any mathematical worker. Derive the pin from the authenticated APT package,
# write a root-owned systemd EnvironmentFile atomically, and fail closed if the
# installed binary cannot be tied back to its package.
install -d -o root -g root -m 0755 /etc/frontier-tcb
[ ! -L /etc/frontier-tcb/bubblewrap.env ] || fail "Bubblewrap identity environment must not be a symlink"
if [ -e /etc/frontier-tcb/bubblewrap.env ]; then
  [ -f /etc/frontier-tcb/bubblewrap.env ] || fail "Bubblewrap identity environment must be a regular file"
  [ "$(stat -c '%u' /etc/frontier-tcb/bubblewrap.env)" = "0" ] || fail "Bubblewrap identity environment must be root-owned"
fi
apt-get update -qq
bwrap_env_tmp=$(mktemp /etc/frontier-tcb/.bubblewrap.env.XXXXXX)
GITHUB_ENV="$bwrap_env_tmp" python3 "$ROOT/ci/capture_bubblewrap_identity.py"
[ -s "$bwrap_env_tmp" ] || fail "authenticated Bubblewrap identity capture produced no environment values"
chown root:root "$bwrap_env_tmp"
chmod 0644 "$bwrap_env_tmp"
mv -Tf "$bwrap_env_tmp" /etc/frontier-tcb/bubblewrap.env
bwrap_env_tmp=

# Provider credentials are operator-managed; only the TCB-bound backend may read them.
if [ ! -e /etc/forsell/research.env ]; then
  : > /etc/forsell/research.env
fi
[ ! -L /etc/forsell/research.env ] || fail "research environment must not be a symlink"
[ -f /etc/forsell/research.env ] || fail "research environment must be a regular file"
[ "$(stat -c '%u' /etc/forsell/research.env)" = "0" ] || fail "research environment must be root-owned"
chown root:frontier-backend /etc/forsell/research.env
chmod 0640 /etc/forsell/research.env
research_group_gid=$(getent group frontier-backend | cut -d: -f3)
[ "$(stat -c '%g' /etc/forsell/research.env)" = "$research_group_gid" ] || fail "research environment group must be frontier-backend"

# Provision secrets only once; never silently replace an existing credential.
if [ ! -e /etc/bedrock/master.key ]; then
  (umask 077; openssl rand 32 > /etc/bedrock/master.key)
  chown bedrock-mon:bedrock-api /etc/bedrock/master.key
  chmod 0400 /etc/bedrock/master.key
fi
[ ! -L /etc/bedrock/master.key ] || fail "master key must not be a symlink"
[ -f /etc/bedrock/master.key ] || fail "master key must be a regular file"
[ "$(stat -c '%u' /etc/bedrock/master.key)" = "$(id -u bedrock-mon)" ] || fail "master key owner is not bedrock-mon"
[ "$(stat -c '%a' /etc/bedrock/master.key)" = "400" ] || fail "master key permissions must be 0400"

if [ ! -e /etc/forsell/api.token ]; then
  (umask 027; openssl rand -hex 32 > /etc/forsell/api.token)
  chown root:bedrock-api /etc/forsell/api.token
  chmod 0640 /etc/forsell/api.token
fi
[ ! -L /etc/forsell/api.token ] || fail "API token must not be a symlink"
[ -f /etc/forsell/api.token ] || fail "API token must be a regular file"
[ "$(stat -c '%u' /etc/forsell/api.token)" = "0" ] || fail "API token must be root-owned"
[ "$(stat -c '%a' /etc/forsell/api.token)" = "640" ] || fail "API token permissions must be 0640"

if [ ! -e /etc/bedrock/control.env ]; then
  digest=$(sha256sum "$DONOR/sudoers-bedrock" | cut -d ' ' -f 1)
  printf 'BEDROCK_POLICY_DIGEST=%s\nBEDROCK_KERNEL=/var/lib/bedrock/img/vmlinuz\nBEDROCK_INITRD=/var/lib/bedrock/img/initramfs.gz\nBEDROCK_RUN_TIMEOUT=840\n' "$digest" > /etc/bedrock/control.env
  chown root:root /etc/bedrock/control.env
  chmod 0644 /etc/bedrock/control.env
fi

install -o root -g root -m 0644 "$INTEGRATION/bedrock-control.service" /etc/systemd/system/bedrock-control.service
install -o root -g root -m 0644 "$INTEGRATION/forsell-research-backend.service" /etc/systemd/system/forsell-research-backend.service
install -o root -g root -m 0644 "$INTEGRATION/forsell-api.service" /etc/systemd/system/forsell-api.service
systemctl daemon-reload

# The TCB daemon must be active before the backend trust file can be bound to
# its live socket and public-key fingerprint.
systemctl enable --now frontier-tcb.service
python3 "$INTEGRATION/provision_tcb_backend_config.py"
systemctl enable --now forsell-research-backend.service
systemctl enable --now bedrock-control.service
systemctl enable --now forsell-api.service

printf '%s\n' "forSell BedRock host integration installed."
printf '%s\n' "Rust API built and installed at /usr/local/bin/forsell-api."
printf '%s\n' "Python runtime installed at $APP_ROOT/current (release $release_id)."
printf '%s\n' "Provision VM images at /var/lib/bedrock/img/vmlinuz and initramfs.gz."
printf '%s\n' "Research workspace: /var/lib/forsell-research (private to frontier-backend)."
printf '%s\n' "Provider credentials: root-owned /etc/forsell/research.env, readable only by frontier-backend group."
printf '%s\n' "Research jobs flow: bedrock-api -> authenticated research socket -> frontier-backend -> aSelf TCB Lane P."
printf '%s\n' "Start services: frontier-tcb.service, forsell-research-backend.service, bedrock-control.service, forsell-api.service."
