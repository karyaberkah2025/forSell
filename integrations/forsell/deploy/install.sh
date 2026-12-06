#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
DONOR="$ROOT/deploy"
INTEGRATION="$ROOT/integrations/forsell/deploy"

# Validate the exact pinned BedRock sudoers contract before installing it.
visudo -cf "$DONOR/sudoers-bedrock"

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

install -d -o root -g bedrock -m 0751 /var/lib/bedrock
install -d -o root -g bedrock -m 0750 /var/lib/bedrock/run
install -d -o root -g root -m 0755 /var/lib/bedrock/img
install -o root -g root -m 0755 "$DONOR/bedrock-launch" /usr/local/sbin/bedrock-launch
install -o root -g root -m 0440 "$DONOR/sudoers-bedrock" /etc/sudoers.d/bedrock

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
printf '%s\n' "Install VM images at /var/lib/bedrock/img/vmlinuz and initramfs.gz."
printf '%s\n' "Build api/Cargo.toml and install api/target/release/forsell-api before starting forsell-api.service."
