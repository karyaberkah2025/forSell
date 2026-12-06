from __future__ import annotations

import os
import sys
from unittest.mock import patch

import pytest

from engine.artifact_store import (
    MAX_ARTIFACT_SIZE_BYTES,
    ContentAddressedArtifactStore,
    canonicalize_to_bytes,
    compute_artifact_id,
    parse_json_strict,
)


def test_frontier_canon_1_golden_vector_is_unchanged():
    payload = {"a": 1, "b": True, "c": "x\n"}
    canonical = canonicalize_to_bytes(payload)
    assert canonical == b'{"a":1,"b":true,"c":"x\\u000a"}'
    assert compute_artifact_id("research.bundle", canonical) == (
        "d877182002b43f1983ffab40d6ef5f1bc112612c4001cd7a22bd3b7a8dc62601"
    )


def test_integer_parse_and_emit_ignore_python_digit_guard(tmp_path):
    if not hasattr(sys, "set_int_max_str_digits"):
        pytest.skip("Python runtime has no configurable integer digit guard")
    previous_limit = sys.get_int_max_str_digits()
    try:
        sys.set_int_max_str_digits(640)
        token = "9" * 1200
        parsed = parse_json_strict('{"n":' + token + "}")
        with ContentAddressedArtifactStore(tmp_path) as store:
            artifact_id = store.put("integer.probe", '{"n":' + token + "}")
            assert store.get("integer.probe", artifact_id)["n"] == parsed["n"]
    finally:
        sys.set_int_max_str_digits(previous_limit)


def test_integer_serializer_has_the_same_fixed_digit_limit():
    with pytest.raises(ValueError, match="digit limit"):
        canonicalize_to_bytes({"n": 10 ** 4096})


def test_integer_digit_limit_is_fixed():
    with pytest.raises(ValueError, match="digit limit"):
        parse_json_strict('{"n":' + ("1" * 4097) + "}")


def test_fifo_artifact_path_fails_without_blocking(tmp_path):
    with ContentAddressedArtifactStore(tmp_path) as store:
        canonical = b'{"x":1}'
        artifact_id = compute_artifact_id("fifo.probe", canonical)
        fifo = tmp_path / f"art_{artifact_id}.json"
        os.mkfifo(fifo)
        with pytest.raises(RuntimeError, match="regular file"):
            store.get_bytes("fifo.probe", artifact_id)


def test_store_requires_owner_only_directory_permissions(tmp_path):
    loose = tmp_path / "loose"
    loose.mkdir(mode=0o755)
    os.chmod(loose, 0o755)
    with pytest.raises(PermissionError, match="owner-only"):
        ContentAddressedArtifactStore(loose)


def test_store_size_limit_has_a_fixed_upper_bound(tmp_path):
    with pytest.raises(ValueError, match="max_artifact_size"):
        ContentAddressedArtifactStore(tmp_path / "large", MAX_ARTIFACT_SIZE_BYTES + 1)


def test_oversized_string_is_rejected_before_json_parse(tmp_path):
    with ContentAddressedArtifactStore(tmp_path) as store:
        oversized = " " * (MAX_ARTIFACT_SIZE_BYTES + 1)
        with patch("engine.artifact_store.parse_json_strict", side_effect=AssertionError("parser called")):
            with pytest.raises(ValueError, match="input payload"):
                store.put("bounded.probe", oversized)
