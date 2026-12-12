import os
import subprocess

import pytest

LAUNCHER = "/usr/local/sbin/bedrock-launch"
REQUIRE = os.environ.get("BEDROCK_REQUIRE_VM") == "1"
# Principal yang menjalankan Monitor: bedrock-mon pada host terpadu forSell; job BedRock-only
# menyediakan principal uji sendiri dengan keanggotaan grup yang sama (bedrock, bedrock-ctl).
PRINCIPAL = os.environ.get("BEDROCK_CTL_PRINCIPAL", "bedrock-mon")
pytestmark = pytest.mark.skipif(
    not os.path.exists(LAUNCHER) and not REQUIRE,
    reason="butuh peluncur dan sudoers terpasang")


def as_user(user, groups, *cmd):
    base = ["sudo", "-n", "setpriv", f"--reuid={user}", "--regid=bedrock", f"--groups={groups}"]
    return subprocess.run(base + list(cmd), capture_output=True, text=True)


def sudo_refused(r):
    # sudo (klasik maupun sudo-rs) menolak dengan kode 1, tanpa stdout, pesan berawalan "sudo".
    # Peluncur tidak pernah keluar dengan 1 untuk "destroy" atau perintah yang tak terdaftar.
    return r.returncode == 1 and r.stdout == "" and "sudo" in r.stderr


def test_vm_user_cannot_use_launcher_via_sudo():
    ctl = as_user("bedrock-vm", "bedrock", "/usr/bin/id", "-u")   # kontrol: setpriv ke uid ini berfungsi
    assert ctl.returncode == 0 and ctl.stdout.strip().isdigit(), ctl.stderr
    r = as_user("bedrock-vm", "bedrock", "sudo", "-n", LAUNCHER, "destroy", "zz1")
    assert sudo_refused(r), (r.returncode, r.stdout, r.stderr)


def test_monitor_user_can_use_only_the_launcher():
    ctl = as_user(PRINCIPAL, "bedrock,bedrock-ctl", "/usr/bin/id", "-u")   # kontrol: principal ada
    assert ctl.returncode == 0 and ctl.stdout.strip().isdigit(), (PRINCIPAL, ctl.stderr)
    ok = as_user(PRINCIPAL, "bedrock,bedrock-ctl", "sudo", "-n", LAUNCHER, "destroy", "zz2")
    assert ok.returncode == 0, ok.stderr
    for cmd in (["/usr/bin/id"], [LAUNCHER, "bogus"]):
        r = as_user(PRINCIPAL, "bedrock,bedrock-ctl", "sudo", "-n", *cmd)
        assert sudo_refused(r), (cmd, r.returncode, r.stdout, r.stderr)
