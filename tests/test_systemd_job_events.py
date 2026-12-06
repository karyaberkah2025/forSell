from collections import deque

import pytest

from sandbox.systemd_job_events import (
    JobRemovedBufferOverflow,
    JobRemovedSignalError,
    StrictSignalDeque,
    validate_job_removed,
)

SENDER = ":1.42"
UNIT = "frontier-run@run-" + "a" * 24 + ".service"
JOB = "/org/freedesktop/systemd1/job/77"


def _validate(body, *, sender=SENDER, job_path=JOB):
    return validate_job_removed(
        sender=sender,
        body=body,
        expected_sender=SENDER,
        expected_unit=UNIT,
        expected_job_path=job_path,
    )


def test_exact_job_removed_done_is_accepted():
    event = _validate((77, JOB, UNIT, "done"))
    assert (event.job_id, event.job_path, event.unit_name, event.result) == (77, JOB, UNIT, "done")


@pytest.mark.parametrize("result", ["canceled", "timeout", "failed", "dependency", "skipped"])
def test_non_done_expected_job_result_is_rejected(result):
    with pytest.raises(JobRemovedSignalError, match="non-success"):
        _validate((77, JOB, UNIT, result))


def test_other_job_for_same_unit_is_ignored():
    assert _validate((76, "/org/freedesktop/systemd1/job/76", UNIT, "done")) is None


def test_other_job_non_done_result_is_not_misattributed_to_expected_job():
    assert _validate((76, "/org/freedesktop/systemd1/job/76", UNIT, "canceled")) is None


@pytest.mark.parametrize(
    "sender,body",
    [
        (":1.99", (77, JOB, UNIT, "done")),
        (SENDER, (True, JOB, UNIT, "done")),
        (SENDER, (78, JOB, UNIT, "done")),
        (SENDER, (77, JOB, "foreign.service", "done")),
        (SENDER, (77, JOB, UNIT, "success")),
        (SENDER, (77, "/org/freedesktop/systemd1/job/not-a-number", UNIT, "done")),
        (SENDER, (77, JOB, UNIT)),
    ],
)
def test_malformed_or_misattributed_job_removed_is_rejected(sender, body):
    with pytest.raises(JobRemovedSignalError):
        _validate(body, sender=sender)


def test_expected_job_path_must_be_canonical():
    with pytest.raises(ValueError, match="canonical"):
        validate_job_removed(
            sender=SENDER, body=(77, JOB, UNIT, "done"), expected_sender=SENDER,
            expected_unit=UNIT, expected_job_path="/org/freedesktop/systemd1/job/0",
        )


def test_strict_signal_deque_never_evicts_on_overflow():
    signals = StrictSignalDeque(capacity=2)
    signals.append("first")
    signals.append("second")
    with pytest.raises(JobRemovedBufferOverflow):
        signals.append("third")
    assert list(signals) == ["first", "second"]
    assert signals.maxlen is None


def test_default_unbounded_deque_would_not_provide_the_same_overflow_guard():
    ordinary = deque(maxlen=1)
    ordinary.append("first")
    ordinary.append("second")
    assert list(ordinary) == ["second"]
