# BedRock subsystem — exact donor import

**Upstream:** `karyaberkah2025/BedRock`  
**Pinned commit:** `07fa16c8a9d4924b846383b4cab90ad1e5e42682`

The root `bedrock/`, `deploy/`, and `spec/` directories are kept byte-identical to that donor commit. The source pin is checked by `scripts/verify_source_pins.py` using Git blob SHA-1 values computed from the actual file bytes. The forSell control adapter and systemd service units live under `forsell_control/` and `integrations/forsell/deploy/`; they are not mixed into the donor subtree.

BedRock Monitor remains the sole owner of its VM lifecycle. Production runs use `SystemdQemuVM` and the fixed `deploy/bedrock-launch` command with the donor's narrow sudoers rule. `QemuVM` is development/test only.

The donor uses per-run UIDs and the broker channel verifies both socket ownership and peer UID. The forSell adapter supplies the expected per-run UID to `bedrock.channel.serve(..., expect_uid=...)`, preserving these checks at the API boundary.

The donor CI proves the assertions executed by its QEMU/KVM test job. It does not prove that the separate aSelf Lane P host TCB has passed runtime acceptance; that status is tracked independently.
