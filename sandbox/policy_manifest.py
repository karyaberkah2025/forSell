"""Canonical, complete FRONTIER sandbox policy manifest hashing.

The digest binds intended/effective policy inputs, including launch argv,
mount layout, namespace settings, cgroup controllers, RLIMITs and confinement
identifiers. Unknown enforcement inputs must be represented explicitly as
UNVERIFIED; a digest does not turn an unverified setting into proof.
"""
from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Mapping
from typing import Any


_REQUIRED_FIELDS = frozenset(
    {
        "schema_version",
        "bwrap_binary_sha256",
        "bwrap_argv",
        "helper_argv",
        "worker_interpreter_argv",
        "mount_layout",
        "namespace_flags",
        "uid",
        "gid",
        "seccomp_bwrap_sha256",
        "seccomp_worker_sha256",
        "seccomp_filter_mode",
        "seccomp_layers",
        "no_new_privs",
        "cgroup_controllers",
        "rlimits",
        "rlimits_inherited",
        "runtime_limits",
        "enforcement_status",
        "apparmor_profile",
        "cgroup_bpf_policy_sha256",
        "helper_sha256",
        "worker_bootstrap_sha256",
        "interpreter_sha256",
    }
)


class PolicyManifestError(ValueError):
    """Raised when a policy manifest is incomplete or non-canonicalizable."""


def _normalize_json_value(value: Any, path: str = "$") -> Any:
    if value is None or type(value) in (str, int, bool):
        return value
    if type(value) is float:
        if not math.isfinite(value):
            raise PolicyManifestError(f"{path}: non-finite float is not allowed")
        return value
    if isinstance(value, Mapping):
        normalized: dict[str, Any] = {}
        for key, item in value.items():
            if type(key) is not str:
                raise PolicyManifestError(f"{path}: object key must be an exact string")
            normalized[key] = _normalize_json_value(item, f"{path}.{key}")
        return {key: normalized[key] for key in sorted(normalized)}
    if isinstance(value, (list, tuple)):
        return [
            _normalize_json_value(item, f"{path}[{index}]")
            for index, item in enumerate(value)
        ]
    raise PolicyManifestError(
        f"{path}: unsupported policy manifest value type {type(value).__name__}"
    )


def canonical_policy_manifest_bytes(manifest: Mapping[str, Any]) -> bytes:
    if not isinstance(manifest, Mapping):
        raise PolicyManifestError("policy manifest must be a mapping")
    missing = sorted(_REQUIRED_FIELDS - set(manifest))
    if missing:
        raise PolicyManifestError(f"policy manifest missing required fields: {missing}")
    if type(manifest.get("schema_version")) is not int or manifest["schema_version"] != 1:
        raise PolicyManifestError("unsupported policy manifest schema_version")
    normalized = _normalize_json_value(manifest)
    try:
        return json.dumps(
            normalized,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8", "strict")
    except (TypeError, ValueError, UnicodeError) as exc:
        raise PolicyManifestError(f"policy manifest is not canonical JSON: {exc}") from exc


def build_policy_digest(manifest: Mapping[str, Any]) -> str:
    """Return SHA-256 over the canonical serialization of every policy field."""
    return hashlib.sha256(canonical_policy_manifest_bytes(manifest)).hexdigest()
