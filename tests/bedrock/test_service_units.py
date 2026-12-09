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
    assert "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6" in unit
    assert "forsell-research-backend.service" in unit
    assert "FORESELL_REQUIRE_TCB_MATH" not in unit
    assert "frontier-tcb.service" not in unit
    assert "EnvironmentFile=/etc/forsell/research.env" not in unit


def test_research_backend_uses_dedicated_tcb_identity_and_secret_boundary():
    unit = (ROOT / "integrations" / "forsell" / "deploy" / "forsell-research-backend.service").read_text()
    assert "User=frontier-backend" in unit
    assert "Group=frontier-backend" in unit
    assert "Requires=frontier-tcb.service" in unit
    assert "SupplementaryGroups=" not in unit
    assert "RuntimeDirectoryGroup=bedrock-api" in unit
    assert "RuntimeDirectoryMode=2710" in unit
    assert "FORESELL_REQUIRE_TCB_MATH=1" in unit
    assert "EnvironmentFile=/etc/forsell/research.env" in unit
    assert "MemoryMax=2G" in unit
    assert "CapabilityBoundingSet=" in unit
    assert "NoNewPrivileges=yes" in unit



def test_monitor_has_narrow_run_as_group_rule_for_launcher_cleanup():
    policy = (ROOT / "integrations" / "forsell" / "deploy" / "bedrock-monitor-sudoers").read_text()
    assert "bedrock-mon ALL=(root:bedrock)" in policy
    assert "/usr/local/sbin/bedrock-launch prep *" in policy
    assert "/usr/local/sbin/bedrock-launch start *" in policy
    assert "/usr/local/sbin/bedrock-launch destroy *" in policy



def test_control_daemon_uses_atomic_release_and_requires_real_guest_images():
    unit = (ROOT / "integrations" / "forsell" / "deploy" / "bedrock-control.service").read_text()
    assert "WorkingDirectory=/opt/forsell/current" in unit
    assert "Environment=PYTHONPATH=/opt/forsell/current" in unit
    assert "ExecStartPre=/usr/bin/test -r /var/lib/bedrock/img/vmlinuz" in unit
    assert "ExecStartPre=/usr/bin/test -r /var/lib/bedrock/img/initramfs.gz" in unit


def test_host_installer_builds_locked_api_and_switches_validated_release_atomically():
    installer = (ROOT / "integrations" / "forsell" / "deploy" / "install.sh").read_text()
    assert "python3 scripts/verify_source_pins.py" in installer
    assert "cargo build --locked --release --manifest-path" in installer
    assert 'PYTHONPATH="$stage" python3 -m compileall -q' in installer
    assert 'PYTHONPATH="$stage" python3 -c' in installer
    assert 'mv -Tf "$next_link" "$APP_ROOT/current"' in installer
    assert "bedrock-monitor-sudoers" in installer
    assert "forsell-research-backend.service" in installer
    assert "provision_tcb_backend_config.py" in installer
    assert "systemctl enable --now frontier-tcb.service" in installer
    assert "FORESELL_REQUIRE_TCB_MATH=1" not in installer


def test_host_installer_packages_and_preflights_the_isolated_worker_policy():
    installer = (ROOT / "integrations" / "forsell" / "deploy" / "install.sh").read_text()
    assert '"$ROOT/sandbox" "$stage/"' in installer
    assert '"$stage/sandbox"' in installer
    assert "from sandbox.seccomp_policy import REQUIRED_WORKER_ALLOW_SYSCALLS" in installer

def test_installer_separates_api_jobs_from_tcb_research_workspace():
    installer = (ROOT / "integrations" / "forsell" / "deploy" / "install.sh").read_text()
    assert "/var/lib/forsell/jobs" in installer
    assert "bedrock-api" in installer
    assert "/var/lib/forsell-research" in installer
    assert "frontier-backend" in installer
    assert "chown root:frontier-backend /etc/forsell/research.env" in installer
