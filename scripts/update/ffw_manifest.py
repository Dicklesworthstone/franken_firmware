"""Bounded FFWM v1 wire format and explicit U02 release declarations.

Parsing establishes structure only. Callers must verify the signature before
trusting any returned field. Device admission remains franken-update's job.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from ffw_errors import PackageError

DOMAIN = b"ffw-u02-manifest-v1\0"
MAX_MANIFEST = 512
CONFIG_SCHEMA = "ffw.u02.package-config.v1"
ZERO32 = bytes(32)
FEATURES = (
    "airplay2", "alexa_bridge", "protected_render", "spotify_connect",
    "synchronized_groups", "tailnet_native",
)
ISAS = {"ppc32-be": 1, "mips32r2-be": 2}
_ROOT_FIELDS = {
    "schema", "profile_id", "hw_rev", "kernel_profile", "isa", "version",
    "security_version", "settings_schema", "settings_read_min",
    "calibration_schema", "wire_schema", "wire_read_min", "wire_read_max",
    "features", "evidence_digest", "ssh",
}
_SSH_FIELDS = {
    "source_digest", "build_digest", "libc", "major", "minor", "portable",
    "fix", "fix_evidence", "auth", "qualification",
}
_SCHEMAS = (
    "settings_schema", "settings_read_min", "calibration_schema",
    "wire_schema", "wire_read_min", "wire_read_max",
)


def strict_json(raw: bytes) -> Any:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise PackageError("duplicate_json_key")
            result[key] = value
        return result

    def constant(_: str) -> None:
        raise PackageError("invalid_json")

    try:
        return json.loads(
            raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant,
        )
    except (ValueError, UnicodeError, RecursionError):
        raise PackageError("invalid_json") from None


def _fields(value: Any, expected: set[str]) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != expected:
        raise PackageError("config_fields")
    return value


def _integer(value: Any, width: int, *, nonzero: bool = False) -> int:
    if type(value) is not int or not int(nonzero) <= value < 1 << width:
        raise PackageError("bad_field")
    return value


def _label(value: Any, maximum: int, *, upper: bool = False) -> bytes:
    pattern = r"[a-zA-Z0-9][a-zA-Z0-9._-]*" if upper else r"[a-z0-9][a-z0-9._-]*"
    if (
        not isinstance(value, str) or not 1 <= len(value) <= maximum
        or re.fullmatch(pattern, value, flags=re.ASCII) is None
    ):
        raise PackageError("bad_field")
    return value.encode("ascii")


def _digest(value: Any, *, nullable: bool = False) -> bytes:
    if value is None and nullable:
        return ZERO32
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None:
        raise PackageError("bad_field")
    return bytes.fromhex(value)


def _schemas(fields: dict[str, Any]) -> None:
    for name in _SCHEMAS:
        _integer(fields[name], 16, nonzero=True)
    if (
        fields["settings_read_min"] > fields["settings_schema"]
        or not fields["wire_read_min"] <= fields["wire_schema"] <= fields["wire_read_max"]
    ):
        raise PackageError("bad_field")


def release_claims(fields: dict[str, Any]) -> None:
    """Our userspace payload only; never assert vendor trust or A/B capacity.

    SSH declarations must satisfy U02's production SSH policy. They are signed
    release statements, not a scan or an independent qualification of a daemon.
    Board evidence, rollback floors and feature admission are not checked here.
    """
    if fields["stage"] != 1:
        raise PackageError("stage_forbidden")
    for bit, code in (
        (1, "vendor_claim_forbidden"), (2, "bypass_claim_forbidden"),
        (4, "ab_claim_forbidden"),
    ):
        if fields["flags"] & bit:
            raise PackageError(code)
    ssh = fields["ssh"]
    if ssh is None:
        return
    if ssh["fix"] == 0 or (
        ssh["fix"] == 1
        and (ssh["major"], ssh["minor"], ssh["portable"]) < (10, 6, 2)
    ):
        raise PackageError("ssh_fix_missing")
    if ZERO32 in (ssh["source_digest"], ssh["build_digest"]):
        raise PackageError("ssh_unbound")
    if ssh["auth"] & 1:
        raise PackageError("ssh_password_forbidden")
    if ssh["auth"] != 6:
        raise PackageError("ssh_auth_unresolved")
    if ssh["qualification"] == ZERO32:
        raise PackageError("ssh_unqualified")


def validate_config(value: Any) -> dict[str, Any]:
    """Validate all fields before opening or creating an output directory."""
    config = _fields(value, _ROOT_FIELDS)
    if config["schema"] != CONFIG_SCHEMA:
        raise PackageError("unsupported_config")
    result: dict[str, Any] = {"stage": 1, "flags": 0}
    for name, maximum, upper in (
        ("profile_id", 48, False), ("hw_rev", 24, True),
        ("kernel_profile", 40, False),
    ):
        result[name] = _label(
            config[name], maximum, upper=upper,
        ).decode("ascii")
    if not isinstance(config["isa"], str) or config["isa"] not in ISAS:
        raise PackageError("bad_field")
    result["isa"] = ISAS[config["isa"]]
    for name in ("version", "security_version"):
        result[name] = _integer(config[name], 32)
    for name in _SCHEMAS:
        result[name] = _integer(config[name], 16, nonzero=True)
    _schemas(result)
    features = config["features"]
    if (
        not isinstance(features, list) or len(features) > len(FEATURES)
        or any(not isinstance(item, str) or item not in FEATURES for item in features)
        or len(set(features)) != len(features)
    ):
        raise PackageError("bad_field")
    result["features"] = sum(1 << FEATURES.index(name) for name in features)
    result["evidence_digest"] = _digest(
        config["evidence_digest"], nullable=True,
    )
    result["ssh"] = None
    if config["ssh"] is not None:
        raw = _fields(config["ssh"], _SSH_FIELDS)
        ssh: dict[str, Any] = {}
        for name in ("source_digest", "build_digest", "fix_evidence", "qualification"):
            ssh[name] = _digest(raw[name], nullable=name == "fix_evidence")
        ssh["libc"] = _label(raw["libc"], 16).decode("ascii")
        for name in ("major", "minor", "portable"):
            ssh[name] = _integer(raw[name], 8)
        if (
            not isinstance(raw["fix"], str)
            or raw["fix"] not in ("none", "upstream", "reviewed")
        ):
            raise PackageError("bad_field")
        ssh["fix"] = ("none", "upstream", "reviewed").index(raw["fix"])
        if (ssh["fix"] == 2) != (ssh["fix_evidence"] != ZERO32):
            raise PackageError("bad_field")
        if raw["auth"] != ["public_key_only", "include_match_resolved"]:
            raise PackageError("ssh_auth_unresolved")
        ssh["auth"] = 6
        result["ssh"] = ssh
    release_claims(result)
    return result


def encode_body(
    fields: dict[str, Any], public: bytes, size: int, digest: bytes,
) -> bytes:
    _integer(size, 32, nonzero=True)
    if len(public) != 32 or len(digest) != 32:
        raise PackageError("bad_field")
    out = bytearray(b"FFWM\x01\x01\x00\x00")
    out.extend(hashlib.sha256(public).digest()[:8])
    for name in ("profile_id", "hw_rev", "kernel_profile"):
        value = fields[name].encode("ascii")
        out.extend(bytes([len(value)]) + value)
    out.append(fields["isa"])
    for name in ("version", "security_version"):
        out.extend(fields[name].to_bytes(4, "big"))
    for name in (*_SCHEMAS, "features"):
        out.extend(fields[name].to_bytes(2, "big"))
    out.extend(size.to_bytes(4, "big") + digest + fields["evidence_digest"])
    ssh = fields["ssh"]
    out.append(int(ssh is not None))
    if ssh is not None:
        libc = ssh["libc"].encode("ascii")
        out.extend(
            ssh["source_digest"] + ssh["build_digest"]
            + bytes([len(libc)]) + libc,
        )
        out.extend(bytes(ssh[name] for name in ("major", "minor", "portable", "fix")))
        out.extend(
            ssh["fix_evidence"] + bytes([ssh["auth"]]) + ssh["qualification"],
        )
    if len(out) + 64 > MAX_MANIFEST:
        raise PackageError("manifest_too_long")
    # Validate the representation independently of the caller's dictionary.
    parse_manifest(bytes(out) + bytes(64))
    return bytes(out)


class _Reader:
    def __init__(self, raw: bytes) -> None:
        self.raw, self.at = raw, 0

    def take(self, count: int) -> bytes:
        if count > len(self.raw) - self.at:
            raise PackageError("manifest_too_short")
        result = self.raw[self.at:self.at + count]
        self.at += count
        return result

    def integer(self, count: int) -> int:
        return int.from_bytes(self.take(count), "big")

    def label(self, maximum: int, *, upper: bool = False) -> str:
        length = self.integer(1)
        if not 1 <= length <= maximum:
            raise PackageError("bad_field")
        try:
            result = self.take(length).decode("ascii")
        except UnicodeError:
            raise PackageError("bad_field") from None
        _label(result, maximum, upper=upper)
        return result


def parse_manifest(raw: bytes) -> dict[str, Any]:
    if len(raw) > MAX_MANIFEST:
        raise PackageError("manifest_too_long")
    if len(raw) < 80:
        raise PackageError("manifest_too_short")
    reader = _Reader(raw)
    if reader.take(4) != b"FFWM":
        raise PackageError("bad_magic")
    if reader.integer(1) != 1:
        raise PackageError("unsupported_format")
    result: dict[str, Any] = {
        "stage": reader.integer(1), "flags": reader.integer(2),
        "key_id": reader.take(8),
    }
    if result["stage"] not in (1, 2, 3, 4) or result["flags"] & ~7:
        raise PackageError("bad_field")
    result["profile_id"] = reader.label(48)
    result["hw_rev"] = reader.label(24, upper=True)
    result["kernel_profile"] = reader.label(40)
    result["isa"] = reader.integer(1)
    if result["isa"] not in ISAS.values():
        raise PackageError("bad_field")
    for name in ("version", "security_version"):
        result[name] = reader.integer(4)
    for name in (*_SCHEMAS, "features"):
        result[name] = reader.integer(2)
    _schemas(result)
    if result["features"] & ~((1 << len(FEATURES)) - 1):
        raise PackageError("bad_field")
    result["artifact_size"] = reader.integer(4)
    if result["artifact_size"] == 0:
        raise PackageError("bad_field")
    result["artifact_sha256"] = reader.take(32)
    result["evidence_digest"] = reader.take(32)
    present = reader.integer(1)
    if present not in (0, 1):
        raise PackageError("bad_field")
    result["ssh"] = None
    if present:
        ssh: dict[str, Any] = {
            "source_digest": reader.take(32), "build_digest": reader.take(32),
            "libc": reader.label(16),
        }
        for name in ("major", "minor", "portable", "fix"):
            ssh[name] = reader.integer(1)
        ssh["fix_evidence"] = reader.take(32)
        ssh["auth"] = reader.integer(1)
        ssh["qualification"] = reader.take(32)
        if (
            ssh["fix"] not in (0, 1, 2) or ssh["auth"] & ~7
            or (ssh["fix"] == 2) != (ssh["fix_evidence"] != ZERO32)
        ):
            raise PackageError("bad_field")
        result["ssh"] = ssh
    result["body"] = raw[:reader.at]
    result["signature"] = reader.take(64)
    if reader.at != len(raw):
        raise PackageError("trailing_bytes")
    result["sha256"] = hashlib.sha256(raw).digest()
    return result
