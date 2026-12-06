#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
DONOR="$ROOT/deploy"
INTEGRATION="$ROOT/integrations/forsell/deploy"
APP_ROOT=/opt/forsell
BUILD="$ROOT/api/target/release/forsell-api"

fail() {
  printf 'forSell install: ERROR: %s\n' "$*" >&2
  exit 1
}

# This installer is deliberately run as root, but Rust is built as the
# invoking operator when cargo is installed in that user's rustup directory.
[ "$(id -u)" -eq 0 ] || fail "run with sudo/root"
command -v python3 >/dev/null 2>&1 || fail "python3 is required"
command -v visudo >/dev/null 2>&1 || fail "visudo is required"
command -v openssl >/dev/null 2>&1 || fail "openssl is required"
command -v sha256sum >/dev/null 2>&1 || fail "sha256sum is required"
command -v systemctl >/dev/null 2>&1 || fail "systemd/systemctl is required"

cd "$ROOT"
python3 scripts/verify_source_pins.py

# Compile before changing host accounts, services, or installed files.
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

# Validate the donor launcher policy and the integration's narrower run-as
# group rule. The latter gives the root launcher only the bedrock primary GID
# needed to unlink per-run sockets, without CAP_DAC_OVERRIDE.
visudo -cf "$DONOR/sudoers-bedrock"
visudo -cf "$INTEGRATION/bedrock-monitor-sudoers"

# Do not replace code underneath a running service.
systemctl stop forsell-api.service bedrock-control.service 2>/dev/null || true

getent group bedrock >/dev/null 2>&1 || groupadd -r bedrock
getent group bedrock-ctl >/dev/null 2>&1 || groupadd -r bedrock-ctl
getent group bedrock-api >/dev/null 2>&1 || groupadd -r bedrock-api

id bedrock-api >/dev/null 2>&1 || useradd -r -M -s /usr/sbin/nologin -g bedrock-api bedrock-api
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

# Monitor needs search permission for the per-run socket directories.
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

# Exercise sudo policy resolution before starting any service. The launcher
# must execute as root with the bedrock primary GID; an invalid run ID exits
# from the launcher with status 2 and cannot create or destroy a VM.
set +e
sudo -u bedrock-mon sudo -n -u root -g bedrock \
  /usr/local/sbin/bedrock-launch prep invalid! >/dev/null 2>&1
sudo_probe_status=$?
set -e
[ "$sudo_probe_status" -eq 2 ] || fail "bedrock-mon cannot invoke the fixed launcher as root:bedrock (status=$sudo_probe_status)"

# Install the exact runtime packages used by the systemd control daemon.
[ ! -L "$APP_ROOT" ] || fail "$APP_ROOT must not be a symlink"
install -d -o root -g root -m 0755 "$APP_ROOT"
stage=$(mktemp -d /opt/.forsell-stage.XXXXXX)
trap 'rm -rf "$stage"' EXIT HUP INT TERM
cp -a "$ROOT/bedrock" "$ROOT/engine" "$ROOT/forsell_control" "$stage/"
chown -R root:root "$stage"
find "$stage" -type d -exec chmod 0755 {} +
find "$stage" -type f -exec chmod 0644 {} +
for package in bedrock engine forsell_control; do
  rm -rf "$APP_ROOT/$package"
  mv "$stage/$package" "$APP_ROOT/$package"
done
rmdir "$stage"
trap - EXIT HUP INT TERM
install -o root -g root -m 0755 "$BUILD" /usr/local/bin/forsell-api

# Fail installation if the deployed Python module graph cannot be imported.
PYTHONPATH="$APP_ROOT" python3 -m compileall -q \
  "$APP_ROOT/bedrock" "$APP_ROOT/engine" "$APP_ROOT/forsell_control"
PYTHONPATH="$APP_ROOT" python3 -c \
  'from forsell_control.control_daemon import BedRockControl, main; from bedrock.service import build_monitor; print("FORSELL_PYTHON_IMPORT=PASS")'

install -d -o bedrock-mon -g bedrock-api -m 0700 /var/lib/bedrock/state
install -d -o root -g root -m 0755 /etc/bedrock /etc/forsell

# Provision secrets only once. Existing credentials are never silently replaced.
if [ ! -e /etc/bedrock/master.key ]; then
  (umask 077; openssl rand 32 > /etc/bedrock/master.key)
  chown bedrock-mon:bedrock-api /etc/bedrock/master.key
  chmod 0400 /etc/bedrock/master.key
fi

if [ ! -e /etc/forsell/api.token ]; then
  (umask 027; openssl rand -hex 32 > /etc/forsell/api.token)
  chown root:bedrock-api /etc/forsell/api.token
  chmod 0640 /etc/forsell/api.token
fi

if [ ! -e /etc/bedrock/control.env ]; then
  digest=$(sha256sum "$DONOR/sudoers-bedrock" | cut -d ' ' -f 1)
  printf 'BEDROCK_POLICY_DIGEST=%s\nBEDROCK_KERNEL=/var/lib/bedrock/img/vmlinuz\nBEDROCK_INITRD=/var/lib/bedrock/img/initramfs.gz\nBEDROCK_RUN_TIMEOUT=840\n' "$digest" > /etc/bedrock/control.env
  chown root:root /etc/bedrock/control.env
  chmod 0644 /etc/bedrock/control.env
fi

install -o root -g root -m 0644 "$INTEGRATION/bedrock-control.service" /etc/systemd/system/bedrock-control.service
install -o root -g root -m 0644 "$INTEGRATION/forsell-api.service" /etc/systemd/system/forsell-api.service
systemctl daemon-reload

printf '%s\n' "forSell BedRock host integration installed."
printf '%s\n' "Rust API built and installed at /usr/local/bin/forsell-api."
printf '%s\n' "Python runtime installed at /opt/forsell (import smoke test passed)."
printf '%s\n' "Provision VM images at /var/lib/bedrock/img/vmlinuz and initramfs.gz."
printf '%s\n' "Start with: systemctl enable --now bedrock-control.service forsell-api.service"
