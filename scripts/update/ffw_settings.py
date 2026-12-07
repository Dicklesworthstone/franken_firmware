"""Offline settings custody for the existing named U01 file-journal profiles.

Only clean, quiescent FFWJFILE images are read. Export retains namespace one;
restore creates a separate native-format file and preserves the current other
namespaces. This is neither a live journal backend nor a device installer.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
import fcntl
import hashlib
import os
from pathlib import Path
import re
import struct
import zlib

from ffw_errors import PackageError
from ffw_manifest import strict_json
from ffw_package import _check_stable, _directory, _json_bytes, _read_exact, _regular
from ffw_update_state import UpdateStatePolicy


SETTINGS_BACKUP_SCHEMA = "ffw.u01.settings-backup.v1"
SETTINGS_RESULT_SCHEMA = "ffw.u01.settings-result.v1"
MAX_SETTINGS_BACKUP_BYTES = 4096
SEGMENT_BYTES = 8192
FILE_HEADER_BYTES = 32
JOURNAL_BYTES = FILE_HEADER_BYTES + 2 * SEGMENT_BYTES
MAX_GENERATION = 200_000
MAX_SEQUENCE = (1 << 32) - 1
MAX_SNAPSHOT_BYTES = 6154
MAX_TRANSACTION_BYTES = 1024
# Settings have the same limits in both committed native profiles. Backups
# carry settings only and remain independent of the current journal geometry.
_LIMITS = {1: (16, 32, 16), 2: (32, 128, 16), 3: (32, 256, 4),
           4: (32, 256, 4), 5: (16, 8, 8)}
JOURNAL_PROFILES = ("standard", "fleet")


@dataclass(frozen=True, slots=True)
class _JournalProfile:
    segment_bytes: int
    snapshot_bytes: int
    limits: tuple[tuple[int, int, int], ...]

    @property
    def journal_bytes(self):
        return FILE_HEADER_BYTES + 2 * self.segment_bytes


# Exact Limits::standard and Limits::fleet_control_development. The latter
# is an explicit native host-development profile, never a device admission or
# an implicit migration of existing media. No arbitrary limits are accepted.
_PROFILES = {
    "standard": _JournalProfile(8192, 6154, ((0, 0, 0), (16, 32, 16), (32, 128, 16),
                                             (32, 256, 4), (32, 256, 4), (16, 8, 8))),
    "fleet": _JournalProfile(16384, 9910, ((0, 0, 0), (16, 32, 16), (32, 128, 33),
                                          (32, 256, 4), (32, 464, 4), (16, 8, 8))),
}
_MAX_JOURNAL_BYTES = max(profile.journal_bytes for profile in _PROFILES.values())
_HEX = re.compile(r"[0-9a-f]*\Z")
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")


def _profile(name) -> _JournalProfile:
    if type(name) is not str or name not in _PROFILES:
        raise PackageError("invalid_journal_profile")
    return _PROFILES[name]


def _digest(value) -> bool:
    return type(value) is str and _DIGEST.fullmatch(value) is not None


def _schema(value) -> None:
    if type(value) is not int or not 1 <= value <= 65535:
        raise PackageError("invalid_settings_schema")


def _backup_settings(settings) -> tuple[tuple[bytes, bytes], ...]:
    if type(settings) is not tuple or len(settings) > _LIMITS[1][2]:
        raise PackageError("invalid_settings_backup")
    keys = set()
    for row in settings:
        if (type(row) is not tuple or len(row) != 2
                or type(row[0]) is not bytes or not 1 <= len(row[0]) <= _LIMITS[1][0]
                or type(row[1]) is not bytes or len(row[1]) > _LIMITS[1][1]
                or row[0] in keys):
            raise PackageError("invalid_settings_backup")
        keys.add(row[0])
    return tuple(sorted(settings))


@dataclass(frozen=True, slots=True)
class SettingsBackup:
    settings_schema: int
    source_journal_sha256: str
    settings: tuple[tuple[bytes, bytes], ...] = field(repr=False)

    def to_bytes(self) -> bytes:
        _schema(self.settings_schema)
        if not _digest(self.source_journal_sha256):
            raise PackageError("invalid_settings_backup")
        rows = _backup_settings(self.settings)
        data = _json_bytes({
            "schema": SETTINGS_BACKUP_SCHEMA,
            "settings_schema": self.settings_schema,
            "source_journal_sha256": self.source_journal_sha256,
            "settings": [{"key_hex": key.hex(), "value_hex": value.hex()} for key, value in rows],
        })
        if len(data) > MAX_SETTINGS_BACKUP_BYTES:
            raise PackageError("settings_backup_limit")
        return data

    @classmethod
    def from_bytes(cls, raw: bytes) -> SettingsBackup:
        if type(raw) is not bytes or not 0 < len(raw) <= MAX_SETTINGS_BACKUP_BYTES:
            raise PackageError("invalid_settings_backup")
        try:
            value = strict_json(raw)
        except PackageError:
            raise PackageError("invalid_settings_backup") from None
        if (type(value) is not dict
                or set(value) != {"schema", "settings_schema", "source_journal_sha256", "settings"}
                or value["schema"] != SETTINGS_BACKUP_SCHEMA or type(value["settings"]) is not list
                or len(value["settings"]) > _LIMITS[1][2]):
            raise PackageError("invalid_settings_backup")
        rows = []
        for row in value["settings"]:
            if type(row) is not dict or set(row) != {"key_hex", "value_hex"}:
                raise PackageError("invalid_settings_backup")
            key, data = row["key_hex"], row["value_hex"]
            if (type(key) is not str or not 2 <= len(key) <= 2 * _LIMITS[1][0]
                    or type(data) is not str or len(data) > 2 * _LIMITS[1][1]
                    or len(key) % 2 or len(data) % 2 or not _HEX.fullmatch(key) or not _HEX.fullmatch(data)):
                raise PackageError("invalid_settings_backup")
            rows.append((bytes.fromhex(key), bytes.fromhex(data)))
        backup = cls(value["settings_schema"], value["source_journal_sha256"], tuple(rows))
        if backup.to_bytes() != raw:
            raise PackageError("invalid_settings_backup")
        return backup


class _Reader:
    def __init__(self, raw, profile):
        self.raw, self.position = raw, 0
        self.limits = profile.limits

    def take(self, count):
        end = self.position + count
        if end > len(self.raw):
            raise PackageError("journal_requires_recovery")
        result = self.raw[self.position:end]
        self.position = end
        return result

    def number(self, count):
        return int.from_bytes(self.take(count), "big")

    def key(self, namespace):
        size = self.number(1)
        if not 1 <= size <= self.limits[namespace][0]:
            raise PackageError("journal_requires_recovery")
        return self.take(size)

    def value(self, namespace):
        size = self.number(2)
        if size > self.limits[namespace][1]:
            raise PackageError("journal_requires_recovery")
        return self.take(size)


def _put(state, namespace, key, value, profile):
    target = state[namespace]
    if key not in target and len(target) >= profile.limits[namespace][2]:
        raise PackageError("journal_requires_recovery")
    target[key] = value


def _payload(raw, state, *, snapshot, profile):
    """Validate every namespace while replaying a bounded native frame."""
    reader = _Reader(raw, profile)
    count = reader.number(2)
    if count > len(raw) - 2:
        raise PackageError("journal_requires_recovery")
    trial = {namespace: dict(values) for namespace, values in state.items()}
    for _ in range(count):
        tag = reader.number(1)
        if tag in (1, 2, 3):
            namespace = reader.number(1)
            if namespace not in (1, 3, 4):
                raise PackageError("journal_requires_recovery")
            if tag == 3:
                trial[namespace].clear()
            else:
                key = reader.key(namespace)
                if tag == 1:
                    _put(trial, namespace, key, reader.value(namespace), profile)
                elif key in trial[namespace]:
                    del trial[namespace][key]
                else:
                    raise PackageError("journal_requires_recovery")
        elif tag == 4:
            key, version = reader.key(2), reader.number(8)
            secret = reader.value(2)
            if version == 0 or key in trial[2] and version <= trial[2][key][0]:
                raise PackageError("journal_requires_recovery")
            _put(trial, 2, key, (version, secret), profile)
        elif tag == 5:
            key = reader.key(2)
            if key not in trial[2] or trial[2][key][1] is None:
                raise PackageError("journal_requires_recovery")
            trial[2][key] = (trial[2][key][0], None)
        elif tag == 6:
            trial[2] = {key: (version, None) for key, (version, _) in trial[2].items()}
        elif tag == 7:
            key, value = reader.key(5), reader.number(8)
            if key in trial[5] and value < trial[5][key]:
                raise PackageError("journal_requires_recovery")
            _put(trial, 5, key, value, profile)
        elif tag == 8 and snapshot:
            key, version = reader.key(2), reader.number(8)
            if version == 0 or key in trial[2]:
                raise PackageError("journal_requires_recovery")
            _put(trial, 2, key, (version, None), profile)
        else:
            raise PackageError("journal_requires_recovery")
    if reader.position != len(raw):
        raise PackageError("journal_requires_recovery")
    if snapshot and _encode_state(trial) != raw:
        # Native compaction writes one complete canonical state. A noncanonical
        # snapshot needs review by the native owner, not normalization here.
        raise PackageError("journal_requires_recovery")
    return trial


def _encode_state(state):
    rows = []
    for namespace in range(1, 6):
        for key, value in sorted(state[namespace].items()):
            encoded_key = bytes((len(key),)) + key
            if namespace in (1, 3, 4):
                rows.append(bytes((1, namespace)) + encoded_key + len(value).to_bytes(2, "big") + value)
            elif namespace == 2:
                version, secret = value
                row = bytes((8 if secret is None else 4,)) + encoded_key + version.to_bytes(8, "big")
                rows.append(row if secret is None else row + len(secret).to_bytes(2, "big") + secret)
            else:
                rows.append(b"\x07" + encoded_key + value.to_bytes(8, "big"))
    return len(rows).to_bytes(2, "big") + b"".join(rows)


@dataclass(frozen=True, slots=True)
class _Journal:
    active: int
    generation: int
    next_sequence: int
    state: dict = field(repr=False)


def _segment_header(segment):
    head = segment[:16]
    if (head[:2] != b"FJ" or head[3] != 0
            or zlib.crc32(head[:12]) != int.from_bytes(head[12:16], "big")):
        raise PackageError("journal_requires_recovery")
    if head[2] != 1:
        raise PackageError("unsupported_journal_format")
    generation, sequence = struct.unpack_from(">II", head, 4)
    if not 1 <= generation <= MAX_GENERATION or not 1 <= sequence < MAX_SEQUENCE:
        raise PackageError("journal_requires_recovery")
    return generation, sequence


def _journal(raw: bytes, *, journal_profile="standard") -> _Journal:
    profile = _profile(journal_profile)
    segment_bytes = profile.segment_bytes
    if type(raw) is not bytes or len(raw) != profile.journal_bytes:
        raise PackageError("journal_geometry_mismatch")
    head = raw[:FILE_HEADER_BYTES]
    if (head[:8] != b"FFWJFILE" or head[8] != 1 or head[9:12] != bytes(3)
            or head[24:28] != bytes(4) or zlib.crc32(head[:28]) != int.from_bytes(head[28:32], "big")):
        raise PackageError("unsupported_journal_format")
    if (int.from_bytes(head[12:16], "big") != segment_bytes
            or int.from_bytes(head[16:24], "big") != 2 * segment_bytes):
        raise PackageError("journal_geometry_mismatch")
    candidates = []
    for index in range(2):
        start = FILE_HEADER_BYTES + index * segment_bytes
        segment = raw[start:start + segment_bytes]
        if segment == b"\xff" * segment_bytes or segment[:2] == b"\x00\x00":
            # Native migration/dirty-tail repair can retire an older format or
            # a dirty payload. It is no longer authority and is never replayed.
            continue
        generation, sequence = _segment_header(segment)
        state, offset, frames = {namespace: {} for namespace in range(1, 6)}, 16, 0
        while offset < segment_bytes:
            if segment[offset:] == b"\xff" * (segment_bytes - offset):
                break
            if offset + 12 > segment_bytes:
                raise PackageError("journal_requires_recovery")
            magic, kind, size, current, checksum = struct.unpack_from(">BBHII", segment, offset)
            end = offset + 12 + size
            cap = profile.snapshot_bytes if frames == 0 else MAX_TRANSACTION_BYTES
            if (magic != 0xa5 or kind != (2 if frames == 0 else 1) or size > cap
                    or end > segment_bytes or current != sequence or sequence >= MAX_SEQUENCE):
                raise PackageError("journal_requires_recovery")
            payload = segment[offset + 12:end]
            if zlib.crc32(segment[offset:offset + 8] + payload) != checksum:
                raise PackageError("journal_requires_recovery")
            state = _payload(payload, state, snapshot=frames == 0, profile=profile)
            offset, sequence, frames = end, sequence + 1, frames + 1
        if frames == 0:
            raise PackageError("journal_requires_recovery")
        candidates.append(_Journal(index, generation, sequence, state))
    if len(candidates) != 1:
        # Two active generations require native retirement; no complete state
        # or a torn tail requires native recovery. This tool performs neither.
        raise PackageError("journal_requires_recovery")
    return candidates[0]


def snapshot_settings(journal_bytes: bytes, settings_schema: int, *,
                      journal_profile="standard") -> SettingsBackup:
    _schema(settings_schema)
    current = _journal(journal_bytes, journal_profile=journal_profile)
    return SettingsBackup(settings_schema, hashlib.sha256(journal_bytes).hexdigest(),
                          tuple(sorted(current.state[1].items())))


def restore_journal(current_bytes: bytes, backup: SettingsBackup, *, journal_profile="standard") -> bytes:
    profile = _profile(journal_profile)
    segment_bytes = profile.segment_bytes
    if type(backup) is not SettingsBackup:
        raise PackageError("invalid_settings_backup")
    backup = SettingsBackup.from_bytes(backup.to_bytes())
    current = _journal(current_bytes, journal_profile=journal_profile)
    settings = dict(backup.settings)
    if current.state[1] == settings:
        return current_bytes
    if current.generation >= MAX_GENERATION:
        raise PackageError("journal_generation_exhausted")
    if current.next_sequence >= MAX_SEQUENCE:
        raise PackageError("journal_sequence_exhausted")
    state = {**current.state, 1: settings}
    payload = _encode_state(state)
    head = b"FJ\x01\x00" + struct.pack(">II", current.generation + 1, current.next_sequence)
    head += struct.pack(">I", zlib.crc32(head))
    frame_head = struct.pack(">BBHI", 0xa5, 2, len(payload), current.next_sequence)
    frame = frame_head + struct.pack(">I", zlib.crc32(frame_head + payload)) + payload
    segment = head + frame
    if len(payload) > profile.snapshot_bytes or len(segment) > segment_bytes:
        raise PackageError("settings_restore_integrity")
    result = bytearray(current_bytes)
    target = FILE_HEADER_BYTES + (1 - current.active) * segment_bytes
    result[target:target + segment_bytes] = segment + b"\xff" * (segment_bytes - len(segment))
    previous = FILE_HEADER_BYTES + current.active * segment_bytes
    result[previous:previous + 2] = b"\x00\x00"
    encoded = bytes(result)
    checked = _journal(encoded, journal_profile=journal_profile)
    if checked.state != state or any(checked.state[ns] != current.state[ns] for ns in range(2, 6)):
        raise PackageError("settings_restore_integrity")
    return encoded


def _pin(expected) -> None:
    if not _digest(expected):
        raise PackageError("invalid_settings_policy")


@contextmanager
def _locked_journal(path, expected, *, journal_profile="standard"):
    profile = _profile(journal_profile)
    _pin(expected)
    with _regular(path, _MAX_JOURNAL_BYTES, private=True) as (fd, info):
        if info.st_size != profile.journal_bytes:
            raise PackageError("journal_geometry_mismatch")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise PackageError("journal_locked") from None
        # _regular retains the lock until its final stability check closes fd.
        raw = _read_exact(fd, info.st_size)
        if hashlib.sha256(raw).hexdigest() != expected:
            raise PackageError("journal_digest_mismatch")
        _journal(raw, journal_profile=journal_profile)
        yield raw


def _publish(output, raw, *, _output_directory: int | None = None):
    destination = Path(output).absolute()
    if _output_directory is not None and (type(_output_directory) is not int or _output_directory < 0):
        raise PackageError("invalid_settings_policy")
    with _directory(destination.parent) as named_directory:
        # A route owner can retain its already admitted output parent. Never
        # redirect creation through a replacement pathname after that check.
        directory = named_directory if _output_directory is None else _output_directory
        actual, named = os.fstat(directory), os.fstat(named_directory)
        if (actual.st_dev, actual.st_ino) != (named.st_dev, named.st_ino):
            raise PackageError("input_changed")
        try:
            fd = os.open(destination.name, os.O_RDWR | os.O_CREAT | os.O_EXCL
                         | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=directory)
        except FileExistsError:
            raise PackageError("output_exists") from None
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            pending = memoryview(raw)
            while pending:
                written = os.write(fd, pending)
                if not written:
                    raise PackageError("settings_output_failed")
                pending = pending[written:]
            os.fchmod(fd, 0o600)
            os.fsync(fd)
            info = os.fstat(fd)
            os.lseek(fd, 0, os.SEEK_SET)
            if _read_exact(fd, len(raw)) != raw:
                raise PackageError("settings_restore_integrity")
            _check_stable(fd, info, destination.name, directory)
            os.fsync(directory)
            _check_stable(fd, info, destination.name, directory)
        finally:
            os.close(fd)


def load_settings_backup(path, *, expected_backup_sha256: str) -> SettingsBackup:
    _pin(expected_backup_sha256)
    try:
        with _regular(path, MAX_SETTINGS_BACKUP_BYTES, private=True) as (fd, info):
            raw = _read_exact(fd, info.st_size)
            if hashlib.sha256(raw).hexdigest() != expected_backup_sha256:
                raise PackageError("settings_backup_digest_mismatch")
            return SettingsBackup.from_bytes(raw)
    except (OSError, ValueError, TypeError, OverflowError):
        raise PackageError("settings_io_failed") from None


def export_settings_backup(journal, output, *, settings_schema: int,
                           expected_journal_sha256: str, journal_profile="standard") -> dict:
    _profile(journal_profile)
    _schema(settings_schema)
    _pin(expected_journal_sha256)
    try:
        with _locked_journal(journal, expected_journal_sha256, journal_profile=journal_profile) as raw:
            backup = snapshot_settings(raw, settings_schema, journal_profile=journal_profile)
            encoded = backup.to_bytes()
            _publish(output, encoded)
            return {"schema": SETTINGS_RESULT_SCHEMA, "status": "exported",
                    "journal_sha256": expected_journal_sha256,
                    "backup_sha256": hashlib.sha256(encoded).hexdigest(), "backup_size": len(encoded),
                    "settings_schema": settings_schema, "settings_count": len(backup.settings),
                    "device_admission": "not_evaluated"}
    except (OSError, ValueError, TypeError, OverflowError):
        raise PackageError("settings_io_failed") from None


def restore_settings_copy(current, output, backup: SettingsBackup, *,
                          expected_journal_sha256: str, journal_profile="standard",
                          _output_directory: int | None = None,
                          _update_state_policy: UpdateStatePolicy | None = None) -> dict:
    _profile(journal_profile)
    _pin(expected_journal_sha256)
    if type(backup) is not SettingsBackup:
        raise PackageError("invalid_settings_backup")
    if _update_state_policy is not None and type(_update_state_policy) is not UpdateStatePolicy:
        raise PackageError("invalid_journal_update_policy")
    encoded = backup.to_bytes()
    try:
        with _locked_journal(current, expected_journal_sha256, journal_profile=journal_profile) as raw:
            binding = (None if _update_state_policy is None else
                       _update_state_policy.check(_journal(raw, journal_profile=journal_profile).state))
            restored = restore_journal(raw, backup, journal_profile=journal_profile)
            state = _journal(restored, journal_profile=journal_profile)
            if _output_directory is None:
                _publish(output, restored)
            else:
                _publish(output, restored, _output_directory=_output_directory)
            result = {"schema": SETTINGS_RESULT_SCHEMA, "status": "restored",
                    "current_journal_sha256": expected_journal_sha256,
                    "backup_sha256": hashlib.sha256(encoded).hexdigest(),
                    "restored_journal_sha256": hashlib.sha256(restored).hexdigest(),
                    "journal_size": len(restored), "settings_schema": backup.settings_schema,
                    "settings_count": len(backup.settings), "generation": state.generation,
                    "sequence": state.next_sequence - 1, "changed": restored != raw,
                    "device_admission": "not_evaluated"}
            if binding is not None:
                result["journal_update_state"] = binding
            return result
    except (OSError, ValueError, TypeError, OverflowError):
        raise PackageError("settings_io_failed") from None


def restore_settings_backup(current, backup, output, *, expected_journal_sha256: str,
                            expected_backup_sha256: str, journal_profile="standard") -> dict:
    _profile(journal_profile)
    _pin(expected_journal_sha256)
    _pin(expected_backup_sha256)
    try:
        with _regular(backup, MAX_SETTINGS_BACKUP_BYTES, private=True) as (fd, info):
            raw = _read_exact(fd, info.st_size)
            if hashlib.sha256(raw).hexdigest() != expected_backup_sha256:
                raise PackageError("settings_backup_digest_mismatch")
            return restore_settings_copy(current, output, SettingsBackup.from_bytes(raw),
                                         expected_journal_sha256=expected_journal_sha256,
                                         journal_profile=journal_profile)
    except (OSError, ValueError, TypeError, OverflowError):
        raise PackageError("settings_io_failed") from None
