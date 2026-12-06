from unittest.mock import patch

from forsell_control.driver import SystemdQemuVM


def test_privileged_launcher_uses_only_the_bedrock_primary_group():
    driver = SystemdQemuVM("/kernel", "/initrd")
    with patch("forsell_control.driver.subprocess.run") as run:
        driver._run("destroy", "run-0123456789abcdef01234567")
    argv = run.call_args.args[0]
    assert argv[:4] == ["sudo", "-n", "-g", "bedrock"]
    assert argv[4] == driver.launcher
    assert argv[5:] == ["destroy", "run-0123456789abcdef01234567"]
    assert run.call_args.kwargs == {
        "capture_output": True,
        "text": True,
        "timeout": 60,
    }
