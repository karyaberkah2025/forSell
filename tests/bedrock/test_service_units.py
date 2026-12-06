from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def test_control_daemon_can_use_only_the_capability_subset_needed_by_launcher():
    unit = (ROOT / "integrations" / "forsell" / "deploy" / "bedrock-control.service").read_text()
    assert "User=bedrock-mon" in unit
    assert "Group=bedrock-api" in unit
    assert "SupplementaryGroups=bedrock-ctl bedrock" in unit
    assert "CAP_CHOWN" in unit
    assert "CAP_SETUID" in unit
    assert "CAP_SETGID" in unit
    # The controller must invoke a narrowly sudoers-authorized setuid launcher.
    assert "NoNewPrivileges=yes" not in unit
    assert "RestrictSUIDSGID=yes" not in unit


def test_public_api_identity_cannot_invoke_privileged_launcher():
    unit = (ROOT / "integrations" / "forsell" / "deploy" / "forsell-api.service").read_text()
    assert "User=bedrock-api" in unit
    assert "NoNewPrivileges=yes" in unit
    assert "CapabilityBoundingSet=" in unit
    assert "RestrictSUIDSGID=yes" in unit
    assert "RestrictAddressFamilies=AF_UNIX AF_INET" in unit
