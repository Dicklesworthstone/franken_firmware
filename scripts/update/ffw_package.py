"""Offline signed userspace packages consumed by the U02 update engine.

Only ordinary caller-selected files are opened. A package is not an admitted
staging store: this module never creates journal records, selects boot slots,
contacts a device, or executes the packaged payload. All file diagnostics are
stable codes without paths or input values.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import hmac
import json
import os
import select
import stat
import sys
import time
from collections.abc import Iterator, Sequence
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from ffw_initramfs import InitramfsPolicy

from ffw_crypto import Crypto
from ffw_elf import validate_elf_artifact
from ffw_errors import PackageError
from ffw_manifest import (
    DOMAIN, FEATURES, ISAS, MAX_MANIFEST, encode_body, parse_manifest,
    release_claims, strict_json, validate_config,
)

from ffw_rollout import (
    MAX_MEMBERS, MAX_ROUTE_IMAGES, RolloutError, migration_order, recovery_migration_order,
    recovery_order, upgrade_order, validate_recovery_policy, validate_routes,
    validate_step_settings_backups,
)
from ffw_trust import MAX_TRUST_STORE, TrustStore, parse_trust_store

CHUNK_BYTES = 64 * 1024
MAX_CONFIG = 16 * 1024
MAX_KEY = 16 * 1024
MAX_DESCRIPTOR = 4096
MAX_ARTIFACT = (1 << 32) - 1
MAX_PASSPHRASE = 4096
BUNDLE_SCHEMA = "ffw.u02.bundle.v1"
RESULT_SCHEMA = "ffw.u02.package-result.v1"
BUNDLE_FILES = frozenset(("artifact.bin", "manifest.ffwm", "bundle.json"))


def _require_posix() -> None:
    if os.name != "posix" or not all(
        hasattr(os, name)
        for name in ("O_NOFOLLOW", "O_NONBLOCK", "O_CLOEXEC", "O_DIRECTORY")
    ):
        raise PackageError("unsupported_platform")


def _identity(info: os.stat_result) -> tuple[int, int]:
    return info.st_dev, info.st_ino


def _fingerprint(info: os.stat_result) -> tuple[int, ...]:
    return (
        info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
        info.st_ctime_ns, info.st_mode, info.st_nlink,
    )


def _check_stable(
    fd: int, before: os.stat_result, path: str | os.PathLike[str],
    directory: int | None = None,
) -> None:
    current = os.fstat(fd)
    named = os.stat(path, dir_fd=directory, follow_symlinks=False)
    if (
        _fingerprint(before) != _fingerprint(current)
        or _fingerprint(current) != _fingerprint(named)
    ):
        raise PackageError("input_changed")


@contextlib.contextmanager
def _regular(
    path: str | os.PathLike[str], maximum: int, *,
    directory: int | None = None, private: bool = False,
) -> Iterator[tuple[int, os.stat_result]]:
    before = os.stat(path, dir_fd=directory, follow_symlinks=False)
    if not stat.S_ISREG(before.st_mode):
        raise PackageError("input_not_regular")
    if before.st_nlink != 1:
        raise PackageError("input_alias")
    if before.st_size < 0 or before.st_size > maximum:
        raise PackageError("input_too_large")
    if private and stat.S_IMODE(before.st_mode) & 0o077:
        raise PackageError("private_key_permissions")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    fd = os.open(path, flags, dir_fd=directory)
    try:
        _check_stable(fd, before, path, directory)
        yield fd, before
        _check_stable(fd, before, path, directory)
    finally:
        os.close(fd)


@contextlib.contextmanager
def _directory(
    path: str | os.PathLike[str], parent: int | None = None,
) -> Iterator[int]:
    before = os.stat(path, dir_fd=parent, follow_symlinks=False)
    if not stat.S_ISDIR(before.st_mode):
        raise PackageError("input_not_directory")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(path, flags, dir_fd=parent)
    try:
        if _identity(os.fstat(fd)) != _identity(before):
            raise PackageError("input_changed")
        yield fd
        current = os.stat(path, dir_fd=parent, follow_symlinks=False)
        if not stat.S_ISDIR(current.st_mode) or _identity(current) != _identity(before):
            raise PackageError("input_changed")
    finally:
        os.close(fd)


def _read_exact(fd: int, size: int) -> bytes:
    # Callers bound size before reading. Opaque payloads use streaming hashing.
    result = bytearray()
    while len(result) < size:
        chunk = os.read(fd, min(CHUNK_BYTES, size - len(result)))
        if not chunk:
            raise PackageError("input_changed")
        result.extend(chunk)
    if os.read(fd, 1):
        raise PackageError("input_changed")
    return bytes(result)


def _read_file(
    path: str | os.PathLike[str], maximum: int, *,
    directory: int | None = None, private: bool = False,
) -> tuple[bytes, os.stat_result]:
    with _regular(path, maximum, directory=directory, private=private) as (fd, info):
        raw = _read_exact(fd, info.st_size)
    return raw, info


@contextlib.contextmanager
def _external_trust_store(
    path: str | os.PathLike[str] | None, crypto: Crypto,
) -> Iterator[tuple[TrustStore, str, int, os.stat_result] | None]:
    """Retain the independently selected trust snapshot until work completes."""
    if path is None:
        yield None
        return
    with _regular(path, MAX_TRUST_STORE) as (fd, info):
        raw = _read_exact(fd, info.st_size)
        yield parse_trust_store(raw, crypto), hashlib.sha256(raw).hexdigest(), fd, info


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise PackageError("output_write_failed")
        view = view[written:]


def _new_file(directory: int, name: str) -> int:
    return os.open(
        name,
        os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
        0o600,
        dir_fd=directory,
    )


def _write_new(directory: int, name: str, content: bytes) -> None:
    fd = _new_file(directory, name)
    try:
        _write_all(fd, content)
        os.fchmod(fd, 0o400)
        os.fsync(fd)
        os.lseek(fd, 0, os.SEEK_SET)
        if not hmac.compare_digest(_read_exact(fd, len(content)), content):
            raise PackageError("output_integrity")
    finally:
        os.close(fd)


def _hash_exact(fd: int, size: int) -> bytes:
    os.lseek(fd, 0, os.SEEK_SET)
    digest = hashlib.sha256()
    remaining = size
    while remaining:
        chunk = os.read(fd, min(CHUNK_BYTES, remaining))
        if not chunk:
            raise PackageError("artifact_size_mismatch")
        digest.update(chunk)
        remaining -= len(chunk)
    if os.read(fd, 1):
        raise PackageError("artifact_size_mismatch")
    return digest.digest()


@contextlib.contextmanager
def _snapshot(
    source: int, size: int, directory: int, *, elf_isa: str | None = None,
) -> Iterator[tuple[bytes, dict[str, Any] | None]]:
    """Keep custody of the copied payload through completion publication."""
    target = _new_file(directory, "artifact.bin")
    try:
        digest = hashlib.sha256()
        remaining = size
        while remaining:
            chunk = os.read(source, min(CHUNK_BYTES, remaining))
            if not chunk:
                raise PackageError("input_changed")
            _write_all(target, chunk)
            digest.update(chunk)
            remaining -= len(chunk)
        if os.read(source, 1):
            raise PackageError("input_changed")
        os.fchmod(target, 0o400)
        os.fsync(target)
        before = os.fstat(target)
        copied = digest.digest()
        # Hash the actual destination again before a manifest/descriptor can
        # attest a completed copy. This is not a target-flash durability claim.
        if not hmac.compare_digest(_hash_exact(target, size), copied):
            raise PackageError("output_integrity")
        executable = (
            validate_elf_artifact(target, size, elf_isa)
            if elf_isa is not None else None
        )
        _check_stable(target, before, "artifact.bin", directory)
        yield copied, executable
        _check_stable(target, before, "artifact.bin", directory)
    finally:
        os.close(target)


def _entries(directory: int) -> None:
    seen: set[str] = set()
    with os.scandir(directory) as entries:
        for entry in entries:
            if entry.name not in BUNDLE_FILES or entry.name in seen:
                raise PackageError("unexpected_bundle_entry")
            seen.add(entry.name)
    if seen != BUNDLE_FILES:
        raise PackageError("bundle_incomplete")


def _descriptor(manifest: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema": BUNDLE_SCHEMA,
        "manifest_sha256": manifest["sha256"].hex(),
        "artifact_sha256": manifest["artifact_sha256"].hex(),
        "artifact_size": manifest["artifact_size"],
        "key_id": manifest["key_id"].hex(),
    }


def _json_bytes(value: dict[str, Any]) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def _summary(
    manifest: dict[str, Any], status: str,
    executable: dict[str, Any] | None = None,
    trust_digest: str | None = None,
) -> dict[str, Any]:
    result = {
        **_descriptor(manifest),
        "schema": RESULT_SCHEMA,
        "status": status,
        "signature": "verified",
        "payload": "verified",
        "profile_id": manifest["profile_id"],
        "hw_rev": manifest["hw_rev"],
        "kernel_profile": manifest["kernel_profile"],
        "isa": next(name for name, code in ISAS.items() if code == manifest["isa"]),
        "version": manifest["version"],
        "security_version": manifest["security_version"],
        **{field: manifest[field] for field in (
            "settings_schema", "settings_read_min", "calibration_schema",
            "wire_schema", "wire_read_min", "wire_read_max",
        )},
        "features": [
            name for bit, name in enumerate(FEATURES)
            if manifest["features"] & (1 << bit)
        ],
        "device_admission": "not_evaluated",
        "vendor_acceptance": "not_claimed",
    }
    if executable is not None:
        result["executable"] = executable
    if trust_digest is not None:
        result["trust_store_sha256"] = trust_digest
    return result


def create_bundle(
    config_path: str | os.PathLike[str],
    artifact_path: str | os.PathLike[str],
    private_key_path: str | os.PathLike[str],
    output_dir: str | os.PathLike[str],
    password: bytes | None = None,
    *, require_static_elf: bool = False,
    trust_store_path: str | os.PathLike[str] | None = None,
    initramfs: InitramfsPolicy | None = None,
) -> dict[str, Any]:
    """Create a new signed package; retain partial output on every failure.

    The containing directory and source files belong to the cooperating owner.
    Metadata/open checks defend against accidental aliases and replacements;
    they do not make an attacker-controlled directory into a sandbox.
    """
    try:
        return _create_bundle(
            config_path, artifact_path, private_key_path, output_dir, password,
            require_static_elf, trust_store_path, initramfs,
        )
    except (OSError, ValueError, OverflowError):
        raise PackageError("file_io") from None


def _create_bundle(
    config_path: str | os.PathLike[str],
    artifact_path: str | os.PathLike[str],
    private_key_path: str | os.PathLike[str],
    output_dir: str | os.PathLike[str],
    password: bytes | None,
    require_static_elf: bool,
    trust_store_path: str | os.PathLike[str] | None,
    initramfs: InitramfsPolicy | None,
) -> dict[str, Any]:
    _require_posix()
    if type(require_static_elf) is not bool:
        raise PackageError("invalid_arguments")
    if require_static_elf and initramfs is not None:
        raise PackageError("invalid_artifact_policy")
    if password is not None and (
        not isinstance(password, bytes) or not 1 <= len(password) <= MAX_PASSPHRASE
    ):
        raise PackageError("invalid_passphrase")
    crypto = Crypto()
    raw_config, config_info = _read_file(config_path, MAX_CONFIG)
    fields = validate_config(strict_json(raw_config))
    pem, key_info = _read_file(private_key_path, MAX_KEY, private=True)
    key = crypto.load_private_key(pem, password)
    public = crypto.public_bytes(key.public_key())

    with (
        _external_trust_store(trust_store_path, crypto) as trust,
        _regular(
            artifact_path, initramfs.max_size if initramfs is not None else MAX_ARTIFACT,
        ) as (source, artifact_info),
    ):
        if trust is not None:
            trust[0].require_signer(public)
        if artifact_info.st_size == 0:
            raise PackageError("artifact_size_out_of_range")
        inputs = [_identity(key_info), _identity(config_info)]
        if trust is not None:
            inputs.append(_identity(trust[3]))
        if _identity(artifact_info) in inputs:
            raise PackageError("artifact_is_private_input")
        output = os.path.abspath(os.fspath(output_dir))
        parent_path, name = os.path.split(output)
        if not name:
            raise PackageError("invalid_output_dir")
        with _directory(parent_path) as parent:
            try:
                os.mkdir(name, 0o700, dir_fd=parent)
            except FileExistsError:
                raise PackageError("output_exists") from None
            with _directory(name, parent) as directory:
                isa = next(name for name, code in ISAS.items() if code == fields["isa"])
                with _snapshot(
                    source, artifact_info.st_size, directory,
                    elf_isa=isa if require_static_elf else None,
                ) as (digest, executable):
                    image = {}
                    if initramfs is not None:
                        with _regular(
                            "artifact.bin", initramfs.max_size, directory=directory,
                        ) as (fd, info):
                            image = _inspect_initramfs(
                                initramfs, fd, info.st_size, digest, fields["isa"],
                            )
                    _check_stable(source, artifact_info, artifact_path)
                    if trust is not None:
                        _check_stable(trust[2], trust[3], trust_store_path)
                    body = encode_body(fields, public, artifact_info.st_size, digest)
                    raw_manifest = body + crypto.sign(key, DOMAIN + body)
                    manifest = parse_manifest(raw_manifest)
                    _write_new(directory, "manifest.ffwm", raw_manifest)
                    # Publish the descriptor only after both data files are
                    # synchronized and independently reread.
                    os.fsync(directory)
                    descriptor = _json_bytes(_descriptor(manifest))
                    if len(descriptor) > MAX_DESCRIPTOR:
                        raise PackageError("bundle_descriptor_too_large")
                    _write_new(directory, "bundle.json", descriptor)
                    os.fsync(directory)
                    os.fsync(parent)
                    _entries(directory)
                    return {**_summary(
                        manifest, "created", executable,
                        trust[1] if trust is not None else None,
                    ), **image}


def _inspect_initramfs(
    policy: InitramfsPolicy, fd: int, size: int, expected_digest: bytes, isa: int,
) -> dict[str, Any]:
    # Parse exactly the bytes covered by the manifest, before signing on
    # creation and after verifying the signature on the consumer side.
    os.lseek(fd, 0, os.SEEK_SET)
    data = _read_exact(fd, size)
    if not hmac.compare_digest(hashlib.sha256(data).digest(), expected_digest):
        raise PackageError("artifact_digest_mismatch")
    return {"initramfs": policy.inspect(data, isa)}


def verify_bundle(
    bundle_dir: str | os.PathLike[str],
    trusted_key_path: str | os.PathLike[str] | None = None,
    *, require_static_elf: bool = False,
    trust_store_path: str | os.PathLike[str] | None = None,
    initramfs: InitramfsPolicy | None = None,
) -> dict[str, Any]:
    """Verify with exactly one independently provisioned PEM key or trust store.

    Signature, package structure, release declarations and exact payload bytes
    are checked before optional ELF inspection. This does not replace current
    device admission policy. The descriptor supplies neither paths nor trust.
    """
    try:
        return _verify_bundle(
            bundle_dir, trusted_key_path, require_static_elf, trust_store_path, initramfs,
        )
    except (OSError, ValueError, OverflowError):
        raise PackageError("file_io") from None


def _verify_bundle(
    bundle_dir: str | os.PathLike[str],
    trusted_key_path: str | os.PathLike[str] | None,
    require_static_elf: bool,
    trust_store_path: str | os.PathLike[str] | None,
    initramfs: InitramfsPolicy | None,
) -> dict[str, Any]:
    _require_posix()
    if type(require_static_elf) is not bool:
        raise PackageError("invalid_arguments")
    if require_static_elf and initramfs is not None:
        raise PackageError("invalid_artifact_policy")
    if (trusted_key_path is None) == (trust_store_path is None):
        raise PackageError("invalid_trust_source")
    crypto = Crypto()
    with (
        _external_trust_store(trust_store_path, crypto) as trust,
        _directory(bundle_dir) as directory,
        contextlib.ExitStack() as metadata,
    ):
        if trusted_key_path is not None:
            key_fd, key_info = metadata.enter_context(_regular(trusted_key_path, MAX_KEY))
            public = crypto.load_public_key(_read_exact(key_fd, key_info.st_size))
        _entries(directory)
        descriptor_fd, descriptor_info = metadata.enter_context(_regular(
            "bundle.json", MAX_DESCRIPTOR, directory=directory,
        ))
        manifest_fd, manifest_info = metadata.enter_context(_regular(
            "manifest.ffwm", MAX_MANIFEST, directory=directory,
        ))
        # Trust and metadata handles stay open through hashing and policy
        # checks. Their context exits detect mutation/replacement before success.
        descriptor = strict_json(_read_exact(descriptor_fd, descriptor_info.st_size))
        manifest = parse_manifest(_read_exact(manifest_fd, manifest_info.st_size))
        if trust is not None:
            public = trust[0].find(manifest["key_id"])
        if not hmac.compare_digest(
            manifest["key_id"], hashlib.sha256(public).digest()[:8],
        ):
            raise PackageError("unknown_signing_key")
        if not crypto.verify(
            public, DOMAIN + manifest["body"], manifest["signature"],
        ):
            raise PackageError("bad_signature")
        release_claims(manifest)
        if (
            not isinstance(descriptor, dict)
            or type(descriptor.get("artifact_size")) is not int
            or descriptor != _descriptor(manifest)
        ):
            raise PackageError("bundle_descriptor_mismatch")
        image = {}
        with _regular(
            "artifact.bin", initramfs.max_size if initramfs is not None else MAX_ARTIFACT,
            directory=directory,
        ) as (fd, info):
            if info.st_size != manifest["artifact_size"]:
                raise PackageError("artifact_size_mismatch")
            if initramfs is not None:
                image = _inspect_initramfs(
                    initramfs, fd, info.st_size, manifest["artifact_sha256"], manifest["isa"],
                )
            elif not hmac.compare_digest(_hash_exact(fd, info.st_size), manifest["artifact_sha256"]):
                raise PackageError("artifact_digest_mismatch")
            isa = next(name for name, code in ISAS.items() if code == manifest["isa"])
            executable = (
                validate_elf_artifact(fd, info.st_size, isa)
                if require_static_elf else None
            )
        _entries(directory)
        return {**_summary(
            manifest, "verified", executable,
            trust[1] if trust is not None else None,
        ), **image}


def _verify_route_bundle(
    path: str | os.PathLike[str], trust_store: str,
    policies: dict[str, InitramfsPolicy] | None, encoded: dict[str, bytes],
) -> dict[str, Any]:
    """Select a caller's image policy by exact manifest bytes, then authenticate.

    This preliminary bounded read conveys no trust. It selects independent
    pins before the normal verifier hashes/inspects the artifact, and retains
    the manifest handle so replacement cannot change which policy is used.
    """
    if policies is None:
        return verify_bundle(path, trust_store_path=trust_store)
    with _directory(path) as directory, _regular(
        "manifest.ffwm", MAX_MANIFEST, directory=directory,
    ) as (fd, info):
        manifest = hashlib.sha256(_read_exact(fd, info.st_size)).hexdigest()
        if manifest not in policies:
            raise PackageError("initramfs_policy_coverage")
        policy, raw = policies[manifest], encoded[manifest]
        receipt = verify_bundle(path, trust_store_path=trust_store, initramfs=policy)
        if receipt["manifest_sha256"] != manifest or policy.to_bytes() != raw:
            raise PackageError("input_changed")
        return {**receipt, "initramfs_policy": {
            "policy_sha256": hashlib.sha256(raw).hexdigest(), "policy_size": len(raw),
        }}


def _initramfs_bindings(verified: Sequence[Sequence[dict[str, Any]]]) -> dict[str, Any]:
    """Expose bounded image-policy identity only when images were inspected."""
    bindings = {}
    for route in verified:
        for receipt in route:
            if "initramfs_policy" in receipt:
                manifest = receipt["manifest_sha256"]
                bindings[manifest] = {"manifest_sha256": manifest, **receipt["initramfs_policy"]}
    return ({"initramfs_policies": [bindings[manifest] for manifest in sorted(bindings)]}
            if bindings else {})


def _verified_routes(
    members: Sequence[Sequence[str]], trust_store: str, *,
    initramfs_policies: dict[str, InitramfsPolicy] | None = None,
) -> tuple[str, list[list[dict[str, Any]]]]:
    """Verify every package against one independently pinned trust snapshot."""
    if not 1 <= len(members) <= MAX_MEMBERS:
        raise RolloutError("invalid_member_count")
    from ffw_initramfs import freeze_policies

    policies, encoded = freeze_policies(initramfs_policies)
    verified: dict[str, dict[str, Any]] = {}
    try:
        with _regular(trust_store, MAX_TRUST_STORE) as (fd, info):
            digest = hashlib.sha256(_read_exact(fd, info.st_size)).hexdigest()
            routes = []
            for member, paths in enumerate(members, 1):
                for path in paths:
                    if path not in verified:
                        try:
                            receipt = _verify_route_bundle(path, trust_store, policies, encoded)
                        except PackageError as error:
                            raise RolloutError(error.code, member) from None
                        if receipt["trust_store_sha256"] != digest:
                            raise PackageError("input_changed")
                        verified[path] = receipt
                routes.append([verified[path] for path in paths])
            if policies is not None and set(policies) != {r["manifest_sha256"] for r in verified.values()}:
                raise PackageError("initramfs_policy_coverage")
    except OSError:
        raise PackageError("file_io") from None
    return digest, routes


def _verified_pairs(
    members: list[tuple[str, str]], trust_store: str, *,
    initramfs_policies: dict[str, InitramfsPolicy] | None = None,
) -> tuple[str, list[tuple[dict[str, Any], dict[str, Any]]]]:
    digest, routes = _verified_routes(members, trust_store, initramfs_policies=initramfs_policies)
    return digest, [(before, after) for before, after in routes]


def plan_migration(
    routes: list[list[str]], trust_store: str, *,
    initramfs_policies: dict[str, InitramfsPolicy] | None = None,
) -> dict[str, Any]:
    """Bind every supplied release to one trust snapshot and one group schedule."""
    validate_routes(routes)
    digest, verified = _verified_routes(routes, trust_store, initramfs_policies=initramfs_policies)
    order = migration_order(verified)
    return {
        "schema": "ffw.u02.migration.v1", "status": "planned",
        "trust_store_sha256": digest, "upgrade_order": order,
        "members": [
            {"member": member, "route_manifest_sha256": [r["manifest_sha256"] for r in route]}
            for member, route in enumerate(verified, 1)
        ],
        "device_admission": "not_evaluated", **_initramfs_bindings(verified),
    }


def plan_rollout(
    members: list[tuple[str, str]], trust_store: str, *,
    initramfs_policies: dict[str, InitramfsPolicy] | None = None,
) -> dict[str, Any]:
    """Plan against verified bytes under a single independently pinned trust snapshot."""
    digest, pairs = _verified_pairs(members, trust_store, initramfs_policies=initramfs_policies)
    order = upgrade_order(pairs)
    return {
        "schema": "ffw.u02.rollout.v1", "status": "planned",
        "trust_store_sha256": digest, "upgrade_order": order,
        "members": [
            {"member": i, "current_manifest_sha256": old["manifest_sha256"],
             "candidate_manifest_sha256": new["manifest_sha256"]}
            for i, (old, new) in enumerate(pairs, 1)
        ],
        "device_admission": "not_evaluated", **_initramfs_bindings(pairs),
    }


def plan_recovery(
    members: list[tuple[str, str]], trust_store: str, *,
    allow_downgrade: bool = False, settings_backups: dict[int, int] | None = None,
    initramfs_policies: dict[str, InitramfsPolicy] | None = None,
) -> dict[str, Any]:
    """Plan a serial recovery without lowering security or inventing a backup."""
    backups = {} if settings_backups is None else settings_backups
    validate_recovery_policy(len(members), allow_downgrade, backups)
    digest, pairs = _verified_pairs(members, trust_store, initramfs_policies=initramfs_policies)
    order, restores = recovery_order(
        pairs, allow_downgrade=allow_downgrade, settings_backups=backups,
    )
    return {
        "schema": "ffw.u02.recovery.v1", "status": "planned",
        "trust_store_sha256": digest, "recovery_order": order,
        "downgrade_members": [
            member for member in order
            if pairs[member - 1][1]["version"] < pairs[member - 1][0]["version"]
        ],
        "settings_restores": [
            {"member": member, "schema": restores[member]}
            for member in order if member in restores
        ],
        "members": [
            {"member": i, "current_manifest_sha256": current["manifest_sha256"],
             "target_manifest_sha256": target["manifest_sha256"]}
            for i, (current, target) in enumerate(pairs, 1)
        ],
        "device_admission": "not_evaluated", **_initramfs_bindings(pairs),
    }


def plan_recovery_migration(
    routes: list[list[str]], trust_store: str, *,
    allow_downgrade: bool = False, settings_backups: dict[int, int] | None = None,
    step_settings_backups: dict[tuple[int, int], int] | None = None,
    initramfs_policies: dict[str, InitramfsPolicy] | None = None,
) -> dict[str, Any]:
    """Verify and schedule complete recovery routes, with explicit step policies."""
    validate_routes(routes)
    backups = {} if settings_backups is None else settings_backups
    step_backups = {} if step_settings_backups is None else step_settings_backups
    validate_recovery_policy(len(routes), allow_downgrade, backups)
    validate_step_settings_backups(
        len(routes), backups, step_backups, route_lengths=[len(route) for route in routes],
    )
    digest, verified = _verified_routes(routes, trust_store, initramfs_policies=initramfs_policies)
    plan = _recovery_migration_plan(
        verified, digest, allow_downgrade=allow_downgrade, settings_backups=backups,
        step_settings_backups=step_backups,
    )
    return {**plan, **_initramfs_bindings(verified)}


def _recovery_migration_plan(
    verified: list[list[dict[str, Any]]], digest: str, *,
    allow_downgrade: bool, settings_backups: dict[int, int],
    step_settings_backups: dict[tuple[int, int], int] | None = None,
) -> dict[str, Any]:
    """Format one admitted schedule for package planning and saved kit replay."""
    order, restores = recovery_migration_order(
        verified, allow_downgrade=allow_downgrade, settings_backups=settings_backups,
        step_settings_backups=step_settings_backups,
    )
    positions = [0] * len(verified)
    steps = []
    for member in order:
        position = positions[member - 1]
        current, target = verified[member - 1][position:position + 2]
        steps.append({
            "member": member, "route_step": position + 1,
            "current_manifest_sha256": current["manifest_sha256"],
            "target_manifest_sha256": target["manifest_sha256"],
            "downgrade": target["version"] < current["version"],
            "settings_restore_schema": restores.get((member, position + 1)),
        })
        positions[member - 1] += 1
    return {
        "schema": "ffw.u02.recovery-migration.v1", "status": "planned",
        "trust_store_sha256": digest, "recovery_order": order, "steps": steps,
        "members": [
            {"member": member, "route_manifest_sha256": [r["manifest_sha256"] for r in route]}
            for member, route in enumerate(verified, 1)
        ],
        "device_admission": "not_evaluated",
    }


def read_passphrase_fd(fd: int, timeout: float = 5.0) -> bytes:
    """Read a bounded passphrase from a regular file or EOF-terminated pipe.

    An optional terminal LF or CRLF is stripped. The caller owns the descriptor;
    this does not close it. FIFO reads temporarily use nonblocking mode, with
    the original mode restored even on failure. A competing reader cannot make
    the absolute timeout block in read(), though callers must still own the
    passphrase stream exclusively to avoid losing bytes to another consumer.
    """
    if type(fd) is not int or not 0 <= fd < 1 << 31:
        raise PackageError("invalid_passphrase_fd")
    deadline = time.monotonic() + timeout
    data = bytearray()
    was_blocking: bool | None = None
    try:
        info = os.fstat(fd)
        if not (stat.S_ISREG(info.st_mode) or stat.S_ISFIFO(info.st_mode)):
            raise PackageError("invalid_passphrase_fd")
        if stat.S_ISFIFO(info.st_mode):
            was_blocking = os.get_blocking(fd)
            os.set_blocking(fd, False)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
                raise PackageError("passphrase_timeout")
            try:
                chunk = os.read(fd, min(512, MAX_PASSPHRASE + 3 - len(data)))
            except BlockingIOError:
                continue
            if not chunk:
                break
            data.extend(chunk)
            if len(data) > MAX_PASSPHRASE + 2:
                raise PackageError("passphrase_too_long")
    except (OSError, ValueError, OverflowError):
        raise PackageError("invalid_passphrase_fd") from None
    finally:
        if was_blocking is not None:
            try:
                os.set_blocking(fd, was_blocking)
            except (OSError, ValueError):
                raise PackageError("invalid_passphrase_fd") from None
    value = bytes(data)
    if value.endswith(b"\r\n"):
        value = value[:-2]
    elif value.endswith(b"\n"):
        value = value[:-1]
    if not value or b"\r" in value or b"\n" in value:
        raise PackageError("invalid_passphrase")
    if len(value) > MAX_PASSPHRASE:
        raise PackageError("passphrase_too_long")
    return value


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        # argparse's default includes rejected user values, possibly a secret.
        raise PackageError("invalid_arguments")


def _settings_backup_options(options):
    if len(options) > MAX_MEMBERS:
        raise RolloutError("invalid_settings_backup_member")
    backups = {}
    for member, schema in options:
        if member in backups:
            raise RolloutError("duplicate_settings_backup")
        backups[member] = schema
    return backups


def _settings_copy_options(options: list[list[str]] | None):
    """Validate a bounded complete declaration list before reading any copy."""
    if options is None:
        return None
    if not 1 <= len(options) <= MAX_MEMBERS * (MAX_ROUTE_IMAGES - 1):
        raise PackageError("invalid_settings_copies")
    selected = {}
    for member, step, path, expected in options:
        try:
            identity = int(member), int(step)
        except ValueError:
            raise PackageError("invalid_settings_copies") from None
        if (not 1 <= identity[0] <= MAX_MEMBERS or not 1 <= identity[1] < MAX_ROUTE_IMAGES
                or len(expected) != 64 or any(character not in "0123456789abcdef" for character in expected)):
            raise PackageError("invalid_settings_copies")
        if identity in selected:
            raise PackageError("duplicate_settings_copy")
        selected[identity] = path, expected
    from ffw_settings import load_settings_backup

    return {identity: load_settings_backup(path, expected_backup_sha256=expected)
            for identity, (path, expected) in selected.items()}


def _bridge_options(options: list[list[str]] | None, member_count: int):
    """Bound all member declarations before any package or policy is opened."""
    from ffw_migration_search import MAX_BRIDGES_PER_MEMBER

    if not 1 <= member_count <= MAX_MEMBERS:
        raise RolloutError("invalid_member_count")
    if options is None:
        return {}
    if len(options) > member_count * MAX_BRIDGES_PER_MEMBER:
        raise RolloutError("invalid_bridge_count")
    selected = {}
    for member, path in options:
        try:
            index = int(member)
        except ValueError:
            raise RolloutError("invalid_bridge_member") from None
        if not 1 <= index <= member_count:
            raise RolloutError("invalid_bridge_member")
        pool = selected.setdefault(index, [])
        if len(pool) == MAX_BRIDGES_PER_MEMBER:
            raise RolloutError("invalid_bridge_count", index)
        pool.append(path)
    return selected


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(
        description="Create, verify or plan offline U02 packages and prepare settings recovery.",
        allow_abbrev=False,
    )
    commands = parser.add_subparsers(dest="command", required=True, parser_class=_Parser)
    create = commands.add_parser("create", allow_abbrev=False)
    for name in ("config", "artifact", "private-key", "output-dir"):
        create.add_argument("--" + name, required=True)
    create.add_argument("--passphrase-fd", type=int)
    create.add_argument(
        "--trust-store",
        help="Require the signing key to be active in this external trust store.",
    )
    create.add_argument(
        "--require-static-elf", action="store_true",
        help="Require a bounded static ELF executable matching the release ISA.",
    )
    verify = commands.add_parser("verify", allow_abbrev=False)
    verify.add_argument("--bundle", required=True)
    trust_source = verify.add_mutually_exclusive_group(required=True)
    trust_source.add_argument("--trusted-key")
    trust_source.add_argument("--trust-store")
    verify.add_argument(
        "--require-static-elf", action="store_true",
        help="Require a bounded static ELF executable matching the signed ISA.",
    )
    prepare = commands.add_parser("prepare-kit", allow_abbrev=False)
    for name in ("previous", "candidate", "output-dir", "trust-store"):
        prepare.add_argument("--" + name, required=True)
    reopen = commands.add_parser("open-kit", allow_abbrev=False)
    for name in ("kit", "kit-sha256", "trust-store", "installed-manifest"):
        reopen.add_argument("--" + name, required=True)
    reopen.add_argument("--select", choices=("previous", "candidate"), required=True)
    reopen.add_argument("--security-floor", type=int, required=True)
    reopen.add_argument("--settings-schema", type=int, required=True)
    reopen.add_argument("--allow-downgrade", action="store_true")
    route_prepare = commands.add_parser("prepare-route-kit", allow_abbrev=False)
    for name in ("output-dir", "trust-store"):
        route_prepare.add_argument("--" + name, required=True)
    route_prepare.add_argument("--route", required=True, action="append", nargs="+", metavar="PACKAGE")
    route_prepare.add_argument(
        "--settings-copy", action="append", nargs=4,
        metavar=("MEMBER", "ROUTE_STEP", "FILE", "SHA256"),
        help="Retain an independently pinned settings backup for one original route transition.",
    )
    route_open = commands.add_parser("open-route-kit", allow_abbrev=False)
    route_restore = commands.add_parser("restore-route-settings", allow_abbrev=False)
    for command in (route_open, route_restore):
        for name in ("kit", "kit-sha256", "trust-store"):
            command.add_argument("--" + name, required=True)
        command.add_argument(
            "--member-state", required=True, action="append", nargs=4,
            metavar=("POSITION", "INSTALLED_MANIFEST", "SECURITY_FLOOR", "SETTINGS_SCHEMA"),
            help="Observed state in member order; position is the number of completed route transitions.",
        )
    route_restore.add_argument("--member", required=True, type=int,
                              help="The owner of the current journal; must be the next selected member.")
    route_restore.add_argument("--require-journal-update-state", action="store_true",
                               help="Bind the selected member's native installed image, security floor and failed-candidate state to the admitted route.")
    settings_export = commands.add_parser("export-settings-backup", allow_abbrev=False)
    settings_export.add_argument("--settings-schema", required=True, type=int,
                                 help="Independently known application schema of the journal's settings.")
    settings_restore = commands.add_parser("restore-settings-backup", allow_abbrev=False)
    settings_restore.add_argument("--backup", required=True)
    settings_restore.add_argument("--backup-sha256", required=True)
    for command in (settings_export, settings_restore, route_restore):
        command.add_argument("--journal", required=True, help="Quiescent U01 journal file in the selected native profile.")
        command.add_argument("--journal-profile", choices=("standard", "fleet"), default="standard",
                             help="Existing native journal profile; fleet is the explicit host-development control profile.")
        command.add_argument("--journal-sha256", required=True, help="Independently retained exact journal digest.")
        command.add_argument("--output", required=True, help="New private output file; existing files are refused.")
    rollout = commands.add_parser("plan-rollout", allow_abbrev=False)
    rollout.add_argument("--trust-store", required=True)
    rollout.add_argument(
        "--member", required=True, action="append", nargs=2, metavar=("CURRENT", "CANDIDATE"),
        help="Package pair in member order. Repeat the current path to hold a member.",
    )
    migration = commands.add_parser("plan-migration", allow_abbrev=False)
    migration.add_argument("--trust-store", required=True)
    migration.add_argument(
        "--route", required=True, action="append", nargs="+", metavar="PACKAGE",
        help="One member's current package followed by up to four successive upgrades.",
    )
    discovery = commands.add_parser("discover-migration", allow_abbrev=False)
    migration_prepare = commands.add_parser("prepare-migration-kit", allow_abbrev=False)
    recovery_discovery = commands.add_parser("discover-recovery", allow_abbrev=False)
    recovery_prepare = commands.add_parser("prepare-recovery-kit", allow_abbrev=False)
    for command in (discovery, migration_prepare, recovery_discovery, recovery_prepare):
        command.add_argument("--trust-store", required=True)
        command.add_argument(
            "--member", required=True, action="append", nargs=2, metavar=("CURRENT", "TARGET"),
            help="Fixed start and final package in member order; repeat the current package to hold a member.",
        )
        command.add_argument(
            "--bridge", action="append", nargs=2, metavar=("MEMBER", "PACKAGE"),
            help="Optional signed intermediate for a 1-based member; repeat up to six times per member.",
        )
    migration_prepare.add_argument("--output-dir", required=True)
    recovery_prepare.add_argument("--output-dir", required=True)
    recovery_prepare.add_argument(
        "--settings-copy", action="append", nargs=3, metavar=("MEMBER", "FILE", "SHA256"),
        help="Retain a pinned settings backup at the selected restore steps of one member.",
    )
    for command in (recovery_discovery, recovery_prepare):
        command.add_argument(
            "--allow-downgrade", action="store_true",
            help="Allow lower release versions at any selected step; security versions may never decrease.",
        )
        command.add_argument(
            "--settings-backup", action="append", nargs=2, type=int, default=[],
            metavar=("MEMBER", "SCHEMA"),
            help="Declare one preserved settings schema available to a member throughout discovery.",
        )
    recovery = commands.add_parser("plan-recovery", allow_abbrev=False)
    recovery.add_argument("--trust-store", required=True)
    recovery_input = recovery.add_mutually_exclusive_group(required=True)
    recovery_input.add_argument(
        "--member", action="append", nargs=2, metavar=("CURRENT", "TARGET"),
        help="Package pair in member order. Repeat the current path to hold a member.",
    )
    recovery_input.add_argument(
        "--route", action="append", nargs="+", metavar="PACKAGE",
        help="One member's current package followed by up to four recovery releases; one package holds it.",
    )
    for command in (recovery, route_prepare, route_open, route_restore):
        command.add_argument(
            "--allow-downgrade", action="store_true",
            help="Allow lower release versions without lowering any security version.",
        )
        command.add_argument(
            "--settings-backup", action="append", nargs=2, type=int, default=[],
            metavar=("MEMBER", "SCHEMA"),
            help="Declare a preserved settings schema for one member (1-based); repeat for other members.",
        )
        command.add_argument(
            "--settings-backup-step", action="append", nargs=3, type=int, default=[],
            metavar=("MEMBER", "STEP", "SCHEMA"),
            help="Declare a backup for one original route transition (1-based); cannot mix styles for one member.",
        )
    for command in (create, verify):
        command.add_argument("--initramfs-files", help="Manifest pinning all extra files in a speaker initramfs")
        command.add_argument("--expected-init-sha256", help="Required /init digest with --initramfs-files")
    for command in (rollout, migration, recovery, route_prepare, discovery, migration_prepare,
                    recovery_discovery, recovery_prepare):
        command.add_argument(
            "--initramfs-policy", action="append", nargs=3,
            metavar=("MANIFEST_SHA256", "FILES_JSON", "INIT_SHA256"),
            help="Require pinned initramfs contents for every unique release; repeat once per manifest digest.",
        )
    try:
        args = parser.parse_args(argv)
        if args.command in ("discover-migration", "prepare-migration-kit",
                            "discover-recovery", "prepare-recovery-kit"):
            from ffw_initramfs import load_policy_options

            bridges = _bridge_options(args.bridge, len(args.member))
            options = {"bridges": bridges}
            if args.command in ("discover-recovery", "prepare-recovery-kit"):
                from ffw_recovery import discover_recovery, prepare_recovery_kit
                from ffw_recovery_search import validate_recovery_inputs

                options.update(allow_downgrade=args.allow_downgrade,
                               settings_backups=_settings_backup_options(args.settings_backup))
                validate_recovery_inputs(args.member, **options)
                if args.command == "prepare-recovery-kit":
                    from ffw_recovery_settings import load_member_copy_options

                    if args.settings_copy is not None and options["settings_backups"]:
                        raise PackageError("settings_copy_conflict")
                    options["settings_copies"] = load_member_copy_options(
                        args.settings_copy, len(args.member),
                    )
                discover, prepare_discovered = discover_recovery, prepare_recovery_kit
            else:
                from ffw_migration import discover_migration, prepare_migration_kit

                discover, prepare_discovered = discover_migration, prepare_migration_kit
            options["initramfs_policies"] = load_policy_options(args.initramfs_policy)
            result = (discover(args.member, args.trust_store, **options)
                      if args.command.startswith("discover-") else
                      prepare_discovered(args.member, args.output_dir, args.trust_store, **options))
            print(_json_bytes(result).decode("ascii"), end="")
            return 0
        if args.command in ("export-settings-backup", "restore-settings-backup"):
            from ffw_settings import export_settings_backup, restore_settings_backup

            if args.command == "export-settings-backup":
                result = export_settings_backup(
                    args.journal, args.output, settings_schema=args.settings_schema,
                    expected_journal_sha256=args.journal_sha256,
                    journal_profile=args.journal_profile,
                )
            else:
                result = restore_settings_backup(
                    args.journal, args.backup, args.output,
                    expected_journal_sha256=args.journal_sha256,
                    expected_backup_sha256=args.backup_sha256,
                    journal_profile=args.journal_profile,
                )
            print(_json_bytes(result).decode("ascii"), end="")
            return 0
        if args.command in ("plan-recovery", "prepare-route-kit", "open-route-kit", "restore-route-settings"):
            if args.command == "plan-recovery" and args.member is not None and args.settings_backup_step:
                raise PackageError("invalid_arguments")
            backups = _settings_backup_options(args.settings_backup)
            step_backups = {}
            if len(args.settings_backup_step) > MAX_MEMBERS * (MAX_ROUTE_IMAGES - 1):
                raise RolloutError("invalid_settings_backup_step")
            for member, step, schema in args.settings_backup_step:
                if (member, step) in step_backups:
                    raise RolloutError("duplicate_settings_backup_step")
                step_backups[(member, step)] = schema
        if args.command in ("plan-rollout", "plan-migration", "plan-recovery", "prepare-route-kit"):
            from ffw_initramfs import load_policy_options

            image_policies = load_policy_options(args.initramfs_policy)
        if args.command == "prepare-route-kit":
            from ffw_route_kit import prepare_route_kit

            result = prepare_route_kit(
                args.route, args.output_dir, args.trust_store,
                allow_downgrade=args.allow_downgrade, settings_backups=backups,
                step_settings_backups=step_backups,
                initramfs_policies=image_policies,
                settings_copies=_settings_copy_options(args.settings_copy),
            )
            print(_json_bytes(result).decode("ascii"), end="")
            return 0
        if args.command in ("open-route-kit", "restore-route-settings"):
            from ffw_route_kit import open_route_kit, restore_route_settings

            if len(args.member_state) > MAX_MEMBERS:
                raise PackageError("invalid_kit_policy")
            try:
                states = [
                    {"route_position": int(position), "manifest_sha256": manifest,
                     "security_floor": int(floor), "settings_schema": int(settings)}
                    for position, manifest, floor, settings in args.member_state
                ]
            except ValueError:
                raise PackageError("invalid_kit_policy") from None
            select = restore_route_settings if args.command == "restore-route-settings" else open_route_kit
            restore_options = ({"member": args.member, "current_journal": args.journal,
                                "output": args.output, "expected_journal_sha256": args.journal_sha256,
                                "journal_profile": args.journal_profile,
                                "require_journal_update_state": args.require_journal_update_state}
                               if args.command == "restore-route-settings" else {})
            result = select(
                args.kit, args.trust_store, args.kit_sha256, states,
                allow_downgrade=args.allow_downgrade, settings_backups=backups,
                step_settings_backups=step_backups,
                **restore_options,
            )
            print(_json_bytes(result).decode("ascii"), end="")
            return 0
        if args.command == "prepare-kit":
            from ffw_kit import prepare_kit

            result = prepare_kit(args.previous, args.candidate, args.output_dir, args.trust_store)
            print(_json_bytes(result).decode("ascii"), end="")
            return 0
        if args.command == "open-kit":
            from ffw_kit import open_kit

            result = open_kit(
                args.kit, args.trust_store, args.kit_sha256, args.select,
                args.installed_manifest, args.security_floor, args.settings_schema,
                args.allow_downgrade,
            )
            print(_json_bytes(result).decode("ascii"), end="")
            return 0
        if args.command == "plan-rollout":
            print(_json_bytes(plan_rollout(
                args.member, args.trust_store, initramfs_policies=image_policies,
            )).decode("ascii"), end="")
            return 0
        if args.command == "plan-migration":
            print(_json_bytes(plan_migration(
                args.route, args.trust_store, initramfs_policies=image_policies,
            )).decode("ascii"), end="")
            return 0
        if args.command == "plan-recovery":
            planner = plan_recovery_migration if args.route is not None else plan_recovery
            members = args.route if args.route is not None else args.member
            result = planner(
                members, args.trust_store,
                allow_downgrade=args.allow_downgrade, settings_backups=backups,
                initramfs_policies=image_policies,
                **({"step_settings_backups": step_backups} if args.route is not None else {}),
            )
            print(_json_bytes(result).decode("ascii"), end="")
            return 0
        initramfs = None
        if args.initramfs_files is not None or args.expected_init_sha256 is not None:
            if args.require_static_elf:
                raise PackageError("invalid_artifact_policy")
            from ffw_initramfs import InitramfsPolicy

            initramfs = InitramfsPolicy.from_options(args.initramfs_files, args.expected_init_sha256)
        if args.command == "create":
            password = None
            if args.passphrase_fd is not None:
                password = read_passphrase_fd(args.passphrase_fd)
            result = create_bundle(
                args.config, args.artifact, args.private_key, args.output_dir, password,
                require_static_elf=args.require_static_elf,
                trust_store_path=args.trust_store, initramfs=initramfs,
            )
        else:
            result = verify_bundle(
                args.bundle, args.trusted_key,
                require_static_elf=args.require_static_elf,
                trust_store_path=args.trust_store, initramfs=initramfs,
            )
        print(_json_bytes(result).decode("ascii"), end="")
        return 0
    except PackageError as error:
        print(json.dumps({
            "schema": RESULT_SCHEMA, "status": "refused", "reason": error.code,
            **({"members": error.members} if isinstance(error, RolloutError) else {}),
        }, sort_keys=True), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print(json.dumps({
            "schema": RESULT_SCHEMA, "status": "refused", "reason": "interrupted",
        }, sort_keys=True), file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
