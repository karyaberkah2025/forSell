from bedrock.drivers import QemuVM


def make(tmp_path, **kw):
    return QemuVM("/k", "/i", workdir=str(tmp_path), **kw)


def test_command_is_wrapped_with_hardening(tmp_path):
    cmd = make(tmp_path, file_limit=12345)._command("a")
    wrapper = cmd[:cmd.index("qemu-system-x86_64")]
    assert wrapper[0] == "prlimit"
    assert "--fsize=12345" in wrapper
    assert "--core=0" in wrapper
    assert "--nofile=512" in wrapper
    assert "setpriv" in wrapper and "--no-new-privs" in wrapper


def test_command_keeps_network_disabled_and_kvm(tmp_path):
    cmd = make(tmp_path)._command("a")
    assert cmd[cmd.index("-nic") + 1] == "none"
    assert "-enable-kvm" in cmd
    assert cmd[cmd.index("-name") + 1] == "bedrock-a"


def test_default_hard_file_limit_leaves_room_for_guest_ram(tmp_path):
    cmd = make(tmp_path)._command("a")
    assert "--fsize=1073741824" in cmd
    assert 1073741824 >= 4 * 128 * 1024 * 1024   # jauh di atas RAM tamu (-m 128)


def test_log_exceeded_reports_soft_limit(tmp_path):
    vm = make(tmp_path, log_limit=10)
    assert vm.log_exceeded("a") is False   # belum ada log
    with open(vm.log_path("a"), "wb") as f:
        f.write(b"x" * 10)
    assert vm.log_exceeded("a") is False   # tepat di batas
    with open(vm.log_path("a"), "ab") as f:
        f.write(b"x")
    assert vm.log_exceeded("a") is True


def test_command_enables_seccomp_sandbox(tmp_path):
    cmd = make(tmp_path)._command("a")
    opts = cmd[cmd.index("-sandbox") + 1].split(",")
    assert opts[0] == "on"
    for part in ("obsolete=deny", "elevateprivileges=deny",
                 "spawn=deny", "resourcecontrol=deny"):
        assert part in opts


def test_command_has_no_default_devices_or_user_config(tmp_path):
    cmd = make(tmp_path)._command("a")
    assert "-nodefaults" in cmd
    assert "-no-user-config" in cmd
