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

# The trusted monitor must traverse each per-run socket created under the
# run's dedicated primary group. This is group-scoped access, not DAC bypass.
usermod -aG bedrock,bedrock-ctl,bedrock-vm0,bedrock-vm1,bedrock-vm2,bedrock-vm3,bedrock-vm4,bedrock-vm5,bedrock-vm6,bedrock-vm7,bedrock-vm8,bedrock-vm9,bedrock-vm10,bedrock-vm11,bedrock-vm12,bedrock-vm13,bedrock-vm14,bedrock-vm15,bedrock-vm16,bedrock-vm17,bedrock-vm18,bedrock-vm19,bedrock-vm20,bedrock-vm21,bedrock-vm22,bedrock-vm23,bedrock-vm24,bedrock-vm25,bedrock-vm26,bedrock-vm27,bedrock-vm28,bedrock-vm29,bedrock-vm30,bedrock-vm31,bedrock-vm32,bedrock-vm33,bedrock-vm34,bedrock-vm35,bedrock-vm36,bedrock-vm37,bedrock-vm38,bedrock-vm39,bedrock-vm40,bedrock-vm41,bedrock-vm42,bedrock-vm43,bedrock-vm44,bedrock-vm45,bedrock-vm46,bedrock-vm47,bedrock-vm48,bedrock-vm49,bedrock-vm50,bedrock-vm51,bedrock-vm52,bedrock-vm53,bedrock-vm54,bedrock-vm55,bedrock-vm56,bedrock-vm57,bedrock-vm58,bedrock-vm59,bedrock-vm60,bedrock-vm61,bedrock-vm62,bedrock-vm63,bedrock-vm64,bedrock-vm65,bedrock-vm66,bedrock-vm67,bedrock-vm68,bedrock-vm69,bedrock-vm70,bedrock-vm71,bedrock-vm72,bedrock-vm73,bedrock-vm74,bedrock-vm75,bedrock-vm76,bedrock-vm77,bedrock-vm78,bedrock-vm79,bedrock-vm80,bedrock-vm81,bedrock-vm82,bedrock-vm83,bedrock-vm84,bedrock-vm85,bedrock-vm86,bedrock-vm87,bedrock-vm88,bedrock-vm89,bedrock-vm90,bedrock-vm91,bedrock-vm92,bedrock-vm93,bedrock-vm94,bedrock-vm95,bedrock-vm96,bedrock-vm97,bedrock-vm98,bedrock-vm99,bedrock-vm100,bedrock-vm101,bedrock-vm102,bedrock-vm103,bedrock-vm104,bedrock-vm105,bedrock-vm106,bedrock-vm107,bedrock-vm108,bedrock-vm109,bedrock-vm110,bedrock-vm111,bedrock-vm112,bedrock-vm113,bedrock-vm114,bedrock-vm115,bedrock-vm116,bedrock-vm117,bedrock-vm118,bedrock-vm119,bedrock-vm120,bedrock-vm121,bedrock-vm122,bedrock-vm123,bedrock-vm124,bedrock-vm125,bedrock-vm126,bedrock-vm127 bedrock-mon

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
