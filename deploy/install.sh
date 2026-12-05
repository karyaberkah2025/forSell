#!/bin/sh
set -eu
here=$(dirname "$0")
visudo -cf "$here/sudoers-bedrock"
getent group bedrock >/dev/null || groupadd -r bedrock
getent group bedrock-ctl >/dev/null || groupadd -r bedrock-ctl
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
