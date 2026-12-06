"""Portable, two-package host custody for a forward update and its previous image."""

from __future__ import annotations

import contextlib
import hashlib
import os
from pathlib import Path
from typing import Any

from ffw_crypto import Crypto
from ffw_errors import PackageError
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
