from unittest.mock import patch

from forsell_control.driver import SystemdQemuVM


def test_privileged_launcher_preserves_monitor_supplementary_groups():
    driver = SystemdQemuVM("/kernel", "/initrd")
    with patch("forsell_control.driver.subprocess.run") as run:
        driver._run("destroy", "run-0123456789abcdef01234567")
    argv = run.call_args.args[0]
    assert argv[:3] == ["sudo", "-n", "-P"]
    assert argv[3] == driver.launcher
    assert argv[4:] == ["destroy", "run-0123456789abcdef01234567"]
    assert run.call_args.kwargs == {
        "capture_output": True,
        "text": True,
        "timeout": 60,
    }
