from __future__ import annotations

from dataclasses import replace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sandbox.run_envelope import RunEnvelopeIdentity, RunEnvelopeObservation, build_enrollment_record_digest, evaluate_run_envelope, finalize_run_envelope, RunEnvelopeAttestationBundle
from verification.tcb_ed25519_verifier import verify_tcb_attestation
from sandbox.tcb_ed25519 import (
    create_enrollment_signature,
    create_observation_signature,
    export_ed25519_public_key,
    load_ed25519_public_key,
    public_key_fingerprint,
    verify_enrollment_signature,
    verify_observation_signature,
)


def identity():
    base = RunEnvelopeIdentity(
        run_id="run-" + "a" * 24,
        unit_name="frontier-run@run-" + "a" * 24 + ".service",
        invocation_id="b" * 32,
        control_group="/system.slice/frontier-run@run-" + "a" * 24 + ".service",
        cgroup_dev=1,
        cgroup_ino=2,
        delegated_parent="/system.slice",
        parent_dev=1,
        parent_ino=3,
        cgroup_type="domain",
        policy_digest="c" * 64,
        payload_digest="d" * 64,
        backend_pid=12345,
        backend_uid=1001,
        backend_gid=1001,
        backend_start_time="123",
        backend_boot_id="11111111-2222-3333-4444-555555555555",
        enrollment_record_digest="0" * 64,
    )
    return replace(base, enrollment_record_digest=build_enrollment_record_digest(base))


def observation(identity):
    return RunEnvelopeObservation(
        unit_name=identity.unit_name,
        invocation_id=identity.invocation_id,
        control_group=identity.control_group,
        cgroup_dev=identity.cgroup_dev,
        cgroup_ino=identity.cgroup_ino,
        cgroup_type=identity.cgroup_type,
        delegated_parent=identity.delegated_parent,
        parent_dev=identity.parent_dev,
        parent_ino=identity.parent_ino,
        policy_digest=identity.policy_digest,
        enrollment_record_digest=identity.enrollment_record_digest,
        cgroup_dirfd_pinned=True,
        enrollment_record_verified=True,
        tcb_authority_present=True,
        active_state="inactive",
        sub_state="dead",
        populated=False,
        process_enumeration_complete=True,
        process_set_empty=True,
        resource_policy_verified=True,
        confinement_policy_preserved=True,
        observer_authoritative=True,
        subtree_kill_requested=True,
        cgroup_root_removed=True,
        cgroup_root_identity_verified=True,
        subtree_removal_evidence_verified=True,
        dac_containment_verified=True,
        invocation_id_current=identity.invocation_id,
        restart_policy="no",
        n_restarts=0,
        unit_result="success",
        oom_kill_count=0,
        finalizer_kill_attributed=False,
        control_group_current=identity.control_group,
        stop_wal_verified=True,
        stop_job_done=True,
        post_stop_properties_verified=True,
        cgroup_snapshot_verified=True,
        termination_mode="DIRECT",
    )


def test_enrollment_signature_is_verifiable_with_public_key_only():
    private = Ed25519PrivateKey.generate()
    public = load_ed25519_public_key(export_ed25519_public_key(private))
    enrolled = identity()
    signature = create_enrollment_signature(enrolled, private_key=private, key_id="tcb-key-2026")
    assert verify_enrollment_signature(
        enrolled, signature, public_key=public, expected_key_id="tcb-key-2026"
    )
    assert not verify_enrollment_signature(
        enrolled, signature, public_key=public, expected_key_id="rotated-key"
    )


def test_observation_signature_binds_entire_observation():
    private = Ed25519PrivateKey.generate()
    public = private.public_key()
    enrolled = identity()
    observed = observation(enrolled)
    signature = create_observation_signature(
        enrolled, observed, private_key=private, key_id="tcb-key-2026"
    )
    assert verify_observation_signature(
        enrolled, observed, signature, public_key=public, expected_key_id="tcb-key-2026"
    )
    tampered = replace(observed, process_set_empty=False)
    assert not verify_observation_signature(
        enrolled, tampered, signature, public_key=public, expected_key_id="tcb-key-2026"
    )


def test_enrollment_signature_binds_policy_and_invocation_identity():
    private = Ed25519PrivateKey.generate()
    public = private.public_key()
    enrolled = identity()
    signature = create_enrollment_signature(enrolled, private_key=private, key_id="tcb-key-2026")
    tampered = replace(enrolled, invocation_id="d" * 32)
    assert not verify_enrollment_signature(
        tampered, signature, public_key=public, expected_key_id="tcb-key-2026"
    )
    payload_tampered = replace(enrolled, payload_digest="e" * 64)
    assert not verify_enrollment_signature(
        payload_tampered, signature, public_key=public, expected_key_id="tcb-key-2026"
    )


def test_public_key_fingerprint_is_domain_separated_and_stable():
    private = Ed25519PrivateKey.generate()
    public = private.public_key()
    assert public_key_fingerprint(public) == public_key_fingerprint(public)
    assert len(public_key_fingerprint(public)) == 64

def test_separate_public_key_only_verifier_accepts_and_rejects_tampering():
    private = Ed25519PrivateKey.generate()
    public_raw = export_ed25519_public_key(private)
    enrolled = identity()
    observed = observation(enrolled)
    enrollment = create_enrollment_signature(
        enrolled, private_key=private, key_id="tcb-key-2026"
    )
    observation_signature = create_observation_signature(
        enrolled, observed, private_key=private, key_id="tcb-key-2026"
    )
    assert verify_tcb_attestation(
        purpose="enrollment",
        identity=enrolled,
        attestation=enrollment,
        public_key_raw=public_raw,
        expected_key_id="tcb-key-2026",
    )
    assert verify_tcb_attestation(
        purpose="observation",
        identity=enrolled,
        observation=observed,
        attestation=observation_signature,
        public_key_raw=public_raw,
        expected_key_id="tcb-key-2026",
    )
    assert not verify_tcb_attestation(
        purpose="observation",
        identity=enrolled,
        observation=replace(observed, observer_authoritative=False),
        attestation=observation_signature,
        public_key_raw=public_raw,
        expected_key_id="tcb-key-2026",
    )
    assert not verify_tcb_attestation(
        purpose="observation",
        identity=enrolled,
        observation=observed,
        attestation=observation_signature,
        public_key_raw=public_raw,
        expected_key_id="wrong-key-id",
    )

def test_run_envelope_evaluator_accepts_publicly_verifiable_ed25519_bundle():
    private = Ed25519PrivateKey.generate()
    enrolled = identity()
    observed = observation(enrolled)
    enrollment = create_enrollment_signature(
        enrolled, private_key=private, key_id="tcb-key-2026"
    )
    observed_signature = create_observation_signature(
        enrolled, observed, private_key=private, key_id="tcb-key-2026"
    )
    verdict = evaluate_run_envelope(
        enrolled,
        observed,
        enrollment_signature=enrollment,
        observation_signature=observed_signature,
        attestation_public_key=export_ed25519_public_key(private),
        expected_key_id="tcb-key-2026",
        expected_public_key_fingerprint=public_key_fingerprint(private.public_key()),
    )
    assert verdict.status == "VERIFIED"
    assert verdict.code == "RUN_ENVELOPE_CLOSED"

    rejected = evaluate_run_envelope(
        enrolled,
        replace(observed, process_set_empty=False),
        enrollment_signature=enrollment,
        observation_signature=observed_signature,
        attestation_public_key=export_ed25519_public_key(private),
        expected_key_id="tcb-key-2026",
    )
    assert rejected.status == "INCOMPLETE"
    assert rejected.code == "ERR_RUN_ENVELOPE_NOT_CLOSED"

def test_finalize_run_envelope_consumes_external_tcb_ed25519_bundle():
    private = Ed25519PrivateKey.generate()
    enrolled = identity()
    observed = observation(enrolled)
    enrollment = create_enrollment_signature(
        enrolled, private_key=private, key_id="tcb-key-2026"
    )
    observed_signature = create_observation_signature(
        enrolled, observed, private_key=private, key_id="tcb-key-2026"
    )

    class Controller:
        @property
        def tcb_authority_present(self):
            return True

        def stop_exact_invocation(self, identity, timeout_seconds):
            assert identity == enrolled
            assert timeout_seconds == 5.0

        def observe_after_stop(self, identity):
            return observed

        def attest_after_stop(self, identity, observation):
            return RunEnvelopeAttestationBundle(
                enrollment_signature=enrollment,
                observation_signature=observed_signature,
                public_key=export_ed25519_public_key(private),
                key_id="tcb-key-2026",
            )

    verdict = finalize_run_envelope(
        Controller(), enrolled,
        expected_public_key_fingerprint=public_key_fingerprint(private.public_key()),
    )
    assert verdict.status == "VERIFIED"
    assert verdict.code == "RUN_ENVELOPE_CLOSED"


def test_finalize_run_envelope_fails_closed_without_tcb_signature_provider():
    enrolled = identity()
    observed = observation(enrolled)

    class Controller:
        @property
        def tcb_authority_present(self):
            return True

        def stop_exact_invocation(self, identity, timeout_seconds):
            pass

        def observe_after_stop(self, identity):
            return observed

    verdict = finalize_run_envelope(Controller(), enrolled)
    assert verdict.status == "INCOMPLETE"
    assert verdict.code == "ERR_TCB_ATTESTOR_NOT_INTEGRATED"

def test_evaluator_rejects_self_supplied_public_key_without_out_of_band_pin():
    private = Ed25519PrivateKey.generate()
    enrolled = identity()
    observed = observation(enrolled)
    enrollment = create_enrollment_signature(
        enrolled, private_key=private, key_id="attacker-controlled-key"
    )
    observed_signature = create_observation_signature(
        enrolled, observed, private_key=private, key_id="attacker-controlled-key"
    )
    verdict = evaluate_run_envelope(
        enrolled,
        observed,
        enrollment_signature=enrollment,
        observation_signature=observed_signature,
        attestation_public_key=export_ed25519_public_key(private),
        expected_key_id="attacker-controlled-key",
    )
    assert verdict.status == "INCOMPLETE"
    assert verdict.code == "ERR_TCB_ATTESTATION_INVALID"

def test_observation_signature_from_another_run_cannot_be_spliced():
    private = Ed25519PrivateKey.generate()
    enrolled_a = identity()
    observed_a = observation(enrolled_a)
    signature_a = create_observation_signature(
        enrolled_a, observed_a, private_key=private, key_id="tcb-key-2026"
    )
    enrolled_b = replace(enrolled_a, run_id="run-" + "d" * 24,
                         unit_name="frontier-run@run-" + "d" * 24 + ".service",
                         control_group="/system.slice/frontier-run@run-" + "d" * 24 + ".service")
    enrolled_b = replace(
        enrolled_b,
        enrollment_record_digest=build_enrollment_record_digest(
            replace(enrolled_b, enrollment_record_digest="0" * 64)
        ),
    )
    observed_b = observation(enrolled_b)
    assert not verify_observation_signature(
        enrolled_b,
        observed_b,
        signature_a,
        public_key=private.public_key(),
        expected_key_id="tcb-key-2026",
    )


def test_evaluator_rejects_wrong_out_of_band_public_key_fingerprint():
    private = Ed25519PrivateKey.generate()
    other = Ed25519PrivateKey.generate()
    enrolled = identity()
    observed = observation(enrolled)
    enrollment = create_enrollment_signature(
        enrolled, private_key=private, key_id="tcb-key-2026"
    )
    observed_signature = create_observation_signature(
        enrolled, observed, private_key=private, key_id="tcb-key-2026"
    )
    verdict = evaluate_run_envelope(
        enrolled,
        observed,
        enrollment_signature=enrollment,
        observation_signature=observed_signature,
        attestation_public_key=export_ed25519_public_key(private),
        expected_key_id="tcb-key-2026",
        expected_public_key_fingerprint=public_key_fingerprint(other.public_key()),
    )
    assert verdict.status == "INCOMPLETE"
    assert verdict.code == "ERR_TCB_ATTESTATION_INVALID"
