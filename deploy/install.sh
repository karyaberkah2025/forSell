#!/bin/sh
set -eu
here=$(dirname "$0")
visudo -cf "$here/sudoers-bedrock"
getent group bedrock >/dev/null || groupadd -r bedrock
getent group bedrock-ctl >/dev/null || groupadd -r bedrock-ctl
getent group bedrock-api >/dev/null || groupadd -r bedrock-api
id bedrock-api >/dev/null 2>&1 || useradd -r -M -s /usr/sbin/nologin -g bedrock-api bedrock-api
id bedrock-mon >/dev/null 2>&1 || useradd -r -M -s /usr/sbin/nologin -g bedrock-api -G bedrock,bedrock-ctl bedrock-mon
id bedrock-vm >/dev/null 2>&1 || useradd -r -M -s /usr/sbin/nologin -g bedrock bedrock-vm
i=0
while [ "$i" -lt 128 ]; do
  uid=$((61000 + i))
  getent group "bedrock-vm$i" >/dev/null || groupadd -r -g "$uid" "bedrock-vm$i"
  id "bedrock-vm$i" >/dev/null 2>&1 || useradd -r -M -N -u "$uid" -g "$uid" -s /usr/sbin/nologin "bedrock-vm$i"
  i=$((i + 1))
done
install -d -o root -g bedrock -m 0751 /var/lib/bedrock
install -d -o root -g bedrock -m 0750 /var/lib/bedrock/run
install -d -o root -g root -m 0755 /var/lib/bedrock/img
install -o root -g root -m 0755 "$here/bedrock-launch" /usr/local/sbin/bedrock-launch
install -o root -g root -m 0440 "$here/sudoers-bedrock" /etc/sudoers.d/bedrock

install -d -o bedrock-mon -g bedrock-api -m 0700 /var/lib/bedrock/state
install -d -o root -g root -m 0755 /etc/bedrock /etc/forsell
install -o root -g root -m 0644 "$here/bedrock-control.service" /etc/systemd/system/bedrock-control.service
install -o root -g root -m 0644 "$here/forsell-api.service" /etc/systemd/system/forsell-api.service
systemctl daemon-reload
