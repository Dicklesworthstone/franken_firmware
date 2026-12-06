"""Portable, two-package host custody for a forward update and its previous image."""

from __future__ import annotations

import contextlib
import hashlib
import os
from pathlib import Path
import re
from typing import Any

from ffw_crypto import Crypto
from ffw_errors import PackageError
from ffw_manifest import strict_json
from ffw_package import (
    MAX_DESCRIPTOR, MAX_MANIFEST, _directory, _entries, _external_trust_store,
    _identity, _json_bytes, _read_exact, _regular, _snapshot, _write_new,
    verify_bundle,
)
from ffw_rollout import upgrade_order

KIT_SCHEMA = "ffw.u02.recovery-kit.v1"
ROLES = ("previous", "candidate")


def _binding(receipt: dict[str, Any]) -> dict[str, Any]:
    return {key: receipt[key] for key in ("manifest_sha256", "version", "security_version")}


def _copy_package(
    source: int, target: int, receipt: dict[str, Any], custody: contextlib.ExitStack,
) -> None:
    """Hold each published file until the kit completion record is durable."""
    _entries(source)
    with _regular("artifact.bin", receipt["artifact_size"], directory=source) as (fd, info):
        if info.st_size != receipt["artifact_size"]:
            raise PackageError("artifact_size_mismatch")
        digest, _ = custody.enter_context(_snapshot(fd, info.st_size, target))
        if digest.hex() != receipt["artifact_sha256"]:
            raise PackageError("artifact_digest_mismatch")
    for filename, limit in (("manifest.ffwm", MAX_MANIFEST), ("bundle.json", MAX_DESCRIPTOR)):
        with _regular(filename, limit, directory=source) as (fd, info):
            data = _read_exact(fd, info.st_size)
        _write_new(target, filename, data)
        custody.enter_context(_regular(filename, limit, directory=target))
    os.fsync(target)


def prepare_kit(previous: str, candidate: str, output: str, trust_store: str) -> dict[str, Any]:
    """Copy authenticated package bytes. The output directory must be new."""
    try:
        with _external_trust_store(trust_store, Crypto()) as trust, contextlib.ExitStack() as custody:
            receipts = [verify_bundle(path, trust_store_path=trust_store) for path in (previous, candidate)]
            if any(r["trust_store_sha256"] != trust[1] for r in receipts):
                raise PackageError("input_changed")
            if not upgrade_order([(receipts[0], receipts[1])]):
                raise PackageError("already_installed")
            destination = Path(os.path.abspath(output))
            parent = custody.enter_context(_directory(destination.parent))
            sources = [custody.enter_context(_directory(path)) for path in (previous, candidate)]
            if any(_identity(os.fstat(s)) == _identity(os.fstat(parent)) for s in sources):
                raise PackageError("output_inside_bundle")
            try:
                os.mkdir(destination.name, 0o700, dir_fd=parent)
            except FileExistsError:
                raise PackageError("output_exists") from None
            directory = custody.enter_context(_directory(destination.name, parent))
            record = {"schema": KIT_SCHEMA, "prepared_with_trust_sha256": trust[1]}
            for role, source, receipt in zip(ROLES, sources, receipts):
                os.mkdir(role, 0o700, dir_fd=directory)
                target = custody.enter_context(_directory(role, directory))
                _copy_package(source, target, receipt, custody)
                checked = verify_bundle(destination / role, trust_store_path=trust_store)
                if checked != receipt:
                    raise PackageError("input_changed")
                record[role] = _binding(checked)
            os.fsync(directory)
            data = _json_bytes(record)
            _write_new(directory, "kit.json", data)
            custody.enter_context(_regular("kit.json", MAX_DESCRIPTOR, directory=directory))
            os.fsync(directory)
            os.fsync(parent)
            return {**record, "status": "prepared", "kit_sha256": hashlib.sha256(data).hexdigest(),
                    "device_admission": "not_evaluated"}
    except (OSError, ValueError, OverflowError):
        raise PackageError("file_io") from None


def _digest(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _check_record(data: bytes, expected: str) -> dict[str, Any]:
    if hashlib.sha256(data).hexdigest() != expected:
        raise PackageError("kit_digest_mismatch")
    record = strict_json(data)
    if (not isinstance(record, dict) or set(record) != {"schema", "prepared_with_trust_sha256", *ROLES}
            or record["schema"] != KIT_SCHEMA or not _digest(record["prepared_with_trust_sha256"])):
        raise PackageError("invalid_kit")
    for role in ROLES:
        binding = record[role]
        if (not isinstance(binding, dict) or set(binding) != {"version", "security_version", "manifest_sha256"}
                or not _digest(binding["manifest_sha256"])
                or any(type(binding[k]) is not int or not 0 <= binding[k] < 1 << 32
                       for k in ("version", "security_version"))):
            raise PackageError("invalid_kit")
    prev, candidate = record["previous"], record["candidate"]
    if (candidate["manifest_sha256"] == prev["manifest_sha256"] or candidate["version"] <= prev["version"]
            or candidate["security_version"] < prev["security_version"]):
        raise PackageError("invalid_kit")
    return record


def open_kit(
    directory: str, trust_store: str, expected: str, role: str, installed_manifest: str,
    floor: int, settings: int, allow_downgrade: bool = False,
) -> dict[str, Any]:
    """Revalidate one saved package against an external pin, trust and observed state."""
    if (role not in ROLES or not _digest(expected) or not _digest(installed_manifest)
            or type(floor) is not int or not 0 <= floor < 1 << 64
            or type(settings) is not int or not 1 <= settings < 1 << 16
            or type(allow_downgrade) is not bool):
        raise PackageError("invalid_kit_policy")
    try:
        with (
            _directory(directory) as kit_dir,
            _regular("kit.json", MAX_DESCRIPTOR, directory=kit_dir) as (fd, info),
        ):
            record = _check_record(_read_exact(fd, info.st_size), expected)
            installed = next((record[r] for r in ROLES
                              if record[r]["manifest_sha256"] == installed_manifest), None)
            if installed is None:
                raise PackageError("installed_manifest_mismatch")
            verified = verify_bundle(Path(directory) / role, trust_store_path=trust_store)
            if _binding(verified) != record[role]:
                raise PackageError("kit_bundle_mismatch")
            if verified["security_version"] < max(floor, installed["security_version"]):
                raise PackageError("below_security_floor")
            if verified["version"] < installed["version"] and not allow_downgrade:
                raise PackageError("downgrade_not_permitted")
            if not verified["settings_read_min"] <= settings <= verified["settings_schema"]:
                raise PackageError("settings_incompatible")
            return {
                **verified, "schema": "ffw.u02.recovery-selection.v1", "status": "selected",
                "bundle": role, "kit_sha256": expected, "installed_manifest_sha256": installed_manifest,
                "security_floor": floor, "stored_settings_schema": settings,
            }
    except (OSError, ValueError, OverflowError):
        raise PackageError("file_io") from None
