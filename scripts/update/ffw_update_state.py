"""Bind an offline settings restore to existing native U02 journal records.

This consumer reads the committed Installed and failed-candidate encodings. It
does not stage, install, reserve trials, infer settings contents, or advance any
native update state. Its caller supplies already authenticated package claims.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
import struct

from ffw_errors import PackageError
from ffw_manifest import FEATURES


_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_SCHEMAS = ("settings_schema", "settings_read_min", "calibration_schema",
            "wire_schema", "wire_read_min", "wire_read_max")
_INSTALLED_BYTES = 55
_FAILED_BYTES = 33
_MAX_REMAINING = 4


def _digest(value):
    if type(value) is not str or _DIGEST.fullmatch(value) is None:
        raise PackageError("invalid_journal_update_policy")
    return bytes.fromhex(value)


@dataclass(frozen=True, slots=True)
class UpdateStatePolicy:
    installed: bytes
    security_floor: int
    remaining: tuple[bytes, ...]

    def __post_init__(self):
        if (type(self.installed) is not bytes or len(self.installed) != _INSTALLED_BYTES
                or self.installed[0] != 1 or type(self.security_floor) is not int
                or not 0 <= self.security_floor < 1 << 64
                or type(self.remaining) is not tuple or not 1 <= len(self.remaining) <= _MAX_REMAINING
                or any(type(value) is not bytes or len(value) != 32 for value in self.remaining)):
            raise PackageError("invalid_journal_update_policy")

    @classmethod
    def from_verified(cls, current, security_floor, remaining):
        """Freeze only claims already checked by the route's package verifier."""
        if type(current) is not dict or type(remaining) not in (list, tuple) or not 1 <= len(remaining) <= _MAX_REMAINING:
            raise PackageError("invalid_journal_update_policy")
        values = []
        for name, width in (("version", 32), ("security_version", 32), *((name, 16) for name in _SCHEMAS)):
            value = current.get(name)
            if type(value) is not int or not 0 <= value < 1 << width:
                raise PackageError("invalid_journal_update_policy")
            values.append(value)
        features = current.get("features")
        if (type(features) is not list or len(features) > len(FEATURES)
                or any(type(name) is not str or name not in FEATURES for name in features)
                or len(set(features)) != len(features)):
            raise PackageError("invalid_journal_update_policy")
        bits = sum(1 << index for index, name in enumerate(FEATURES) if name in features)
        # Native Installed::pack: version byte, two u32s, seven u16s, SHA-256.
        installed = struct.pack(">BII7H", 1, *values, bits) + _digest(current.get("manifest_sha256"))
        return cls(installed, security_floor, tuple(_digest(value) for value in remaining))

    def check(self, state):
        """Inspect the exact state held by the settings consumer's journal lock."""
        if type(state) is not dict or type(state.get(4)) is not dict or type(state.get(5)) is not dict:
            raise PackageError("invalid_journal_update_state")
        records, marks = state[4], state[5]
        # Any pending/corrupt native update belongs to its existing owner. Do
        # not emulate reopen, rollback, stage repair or trial-ticket handling.
        if b"u02.upd" in records:
            raise PackageError("journal_update_owner_required")
        if b"u02.inst" not in records:
            raise PackageError("journal_update_state_missing")
        installed = records[b"u02.inst"]
        if type(installed) is not bytes or len(installed) != _INSTALLED_BYTES or installed[0] != 1:
            raise PackageError("invalid_journal_update_state")
        if installed != self.installed:
            raise PackageError("journal_installed_state_mismatch")
        floor = marks.get(b"u02.floor", 0)
        if type(floor) is not int or not 0 <= floor < 1 << 64:
            raise PackageError("invalid_journal_update_state")
        if floor != self.security_floor:
            raise PackageError("journal_security_floor_mismatch")
        failed = None
        if b"u02.fail" in records:
            value = records[b"u02.fail"]
            if type(value) is not bytes or len(value) != _FAILED_BYTES or value[0] != 1:
                raise PackageError("invalid_journal_update_state")
            failed = value[1:]
            if failed in self.remaining:
                raise PackageError("candidate_previously_failed")
        return {"installed_manifest_sha256": installed[23:].hex(), "security_floor": floor,
                "failed_manifest_sha256": None if failed is None else failed.hex()}
