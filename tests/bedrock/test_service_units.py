from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def test_control_daemon_can_use_only_the_capability_subset_needed_by_launcher():
    unit = (ROOT / "integrations" / "forsell" / "deploy" / "bedrock-control.service").read_text()
    assert "User=bedrock-mon" in unit
    assert "Group=bedrock-api" in unit
    groups = next(line.split("=", 1)[1].split() for line in unit.splitlines() if line.startswith("SupplementaryGroups="))
    assert {"bedrock-ctl", "bedrock"} <= set(groups)
    assert {f"bedrock-vm{i}" for i in range(128)} <= set(groups)
    assert "CAP_DAC_OVERRIDE" not in unit
    assert "CAP_DAC_READ_SEARCH" not in unit
    assert "CAP_CHOWN" in unit
    assert "CAP_SETUID" in unit
    assert "CAP_SETGID" in unit
    # The controller must invoke a narrowly sudoers-authorized setuid launcher.
    assert "NoNewPrivileges=yes" not in unit
    assert "RestrictSUIDSGID=yes" not in unit
    # Never grant DAC bypass to the monitor; per-run access is through named groups.


def test_public_api_identity_cannot_invoke_privileged_launcher():
    unit = (ROOT / "integrations" / "forsell" / "deploy" / "forsell-api.service").read_text()
    assert "User=bedrock-api" in unit
    assert "NoNewPrivileges=yes" in unit
    assert "CapabilityBoundingSet=" in unit
    assert "RestrictSUIDSGID=yes" in unit
    assert "RestrictAddressFamilies=AF_UNIX AF_INET" in unit



def test_monitor_sudo_preserves_its_explicit_per_run_group_vector():
    policy = (ROOT / "integrations" / "forsell" / "deploy" / "bedrock-monitor-sudoers").read_text()
    assert "Defaults:bedrock-mon preserve_groups" in policy
