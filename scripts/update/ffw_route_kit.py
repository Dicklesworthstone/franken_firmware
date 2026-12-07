"""Self-contained signed recovery routes and restart-safe offline continuation.

The external kit pin binds the saved routes, policies and original schedule.
Observed member state and current trust are supplied independently on each open.
No device state, backup, activation hook or packaged executable is modified.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
from pathlib import Path
from typing import Any

from ffw_crypto import Crypto
from ffw_errors import PackageError
from ffw_initramfs import (
    InitramfsPolicy, MAX_POLICIES, MAX_POLICY_BYTES, MAX_TOTAL_POLICY_BYTES,
    freeze_policies,
)
from ffw_kit import _copy_package, _digest
from ffw_manifest import strict_json
from ffw_package import (
    MAX_ARTIFACT, MAX_DESCRIPTOR, MAX_MANIFEST, _check_stable, _directory, _entries,
    _external_trust_store, _identity, _initramfs_bindings, _json_bytes, _read_exact,
    _recovery_migration_plan, _regular, _verified_routes, _verify_route_bundle, _write_new,
    verify_bundle,
)
from ffw_rollout import (
    MAX_MEMBERS, MAX_ROUTE_IMAGES, RolloutError, validate_recovery_policy,
    validate_routes, validate_step_settings_backups,
)
from ffw_settings import MAX_SETTINGS_BACKUP_BYTES, SettingsBackup, _profile, restore_settings_copy
from ffw_update_state import UpdateStatePolicy

ROUTE_KIT_SCHEMA = "ffw.u02.recovery-route-kit.v1"
STEP_ROUTE_KIT_SCHEMA = "ffw.u02.recovery-route-kit.v2"
IMAGE_ROUTE_KIT_SCHEMA = "ffw.u02.recovery-route-kit.v3"
SETTINGS_ROUTE_KIT_SCHEMA = "ffw.u02.recovery-route-kit.v4"
MAX_ROUTE_KIT_RECORD = 128 * 1024
MAX_SETTINGS_COPIES = MAX_MEMBERS * (MAX_ROUTE_IMAGES - 1)
MAX_TOTAL_SETTINGS_BYTES = MAX_SETTINGS_COPIES * MAX_SETTINGS_BACKUP_BYTES
_STEP_FIELDS = {
    "member", "route_step", "current_manifest_sha256", "target_manifest_sha256",
    "downgrade", "settings_restore_schema",
}
_STATE_FIELDS = {"route_position", "manifest_sha256", "security_floor", "settings_schema"}


def _names(directory: int, allowed: set[str], required: set[str]) -> None:
    seen = set()
    with os.scandir(directory) as entries:
        for entry in entries:
            if entry.name not in allowed or entry.name in seen:
                raise PackageError("unexpected_kit_entry")
            seen.add(entry.name)
    if not required <= seen:
        raise PackageError("kit_incomplete")


@contextlib.contextmanager
def _bundle_custody(name: str, parent: int):
    """Keep every relevant bundle stable until the whole selection completes."""
    with _directory(name, parent) as directory:
        before = os.fstat(directory)
        _entries(directory)
        with contextlib.ExitStack() as files:
            for path, maximum in (("manifest.ffwm", MAX_MANIFEST), ("bundle.json", MAX_DESCRIPTOR),
                                  ("artifact.bin", MAX_ARTIFACT)):
                files.enter_context(_regular(path, maximum, directory=directory))
            yield directory
            _entries(directory)
        _check_stable(directory, before, name, parent)


def _backups(records: Any, count: int) -> dict[int, int]:
    if not isinstance(records, list) or len(records) > count:
        raise PackageError("invalid_kit")
    result = {}
    for entry in records:
        if not isinstance(entry, dict) or set(entry) != {"member", "schema"}:
            raise PackageError("invalid_kit")
        member, schema = entry["member"], entry["schema"]
        if (type(member) is not int or not 1 <= member <= count or member in result
                or type(schema) is not int or not 1 <= schema < 1 << 16):
            raise PackageError("invalid_kit")
        result[member] = schema
    return result


def _step_backups(
    records: Any, routes: list[list[str]], backups: dict[int, int],
    *, allow_empty: bool = False,
) -> dict[tuple[int, int], int]:
    """Read declarations against original routes, including completed steps."""
    if (not isinstance(records, list)
            or not (0 if allow_empty else 1) <= len(records) <= sum(len(route) - 1 for route in routes)):
        raise PackageError("invalid_kit")
    result = {}
    for entry in records:
        if not isinstance(entry, dict) or set(entry) != {"member", "route_step", "schema"}:
            raise PackageError("invalid_kit")
        member, step = entry["member"], entry["route_step"]
        if type(member) is not int or type(step) is not int or (member, step) in result:
            raise PackageError("invalid_kit")
        result[(member, step)] = entry["schema"]
    try:
        validate_step_settings_backups(
            len(routes), backups, result, route_lengths=[len(route) for route in routes],
        )
    except RolloutError:
        raise PackageError("invalid_kit") from None
    return result


def _image_policies(records: Any, routes: list[list[str]]) -> dict[str, dict[str, Any]]:
    """Require one bounded policy binding for every original unique image."""
    if not isinstance(records, list) or not 1 <= len(records) <= MAX_POLICIES:
        raise PackageError("invalid_kit")
    result = {}
    total = 0
    for entry in records:
        if (not isinstance(entry, dict)
                or set(entry) != {"manifest_sha256", "policy_sha256", "policy_size"}
                or not _digest(entry["manifest_sha256"]) or not _digest(entry["policy_sha256"])
                or type(entry["policy_size"]) is not int
                or not 1 <= entry["policy_size"] <= MAX_POLICY_BYTES
                or entry["manifest_sha256"] in result):
            raise PackageError("invalid_kit")
        result[entry["manifest_sha256"]] = entry
        total += entry["policy_size"]
    if (total > MAX_TOTAL_POLICY_BYTES
            or set(result) != {manifest for route in routes for manifest in route}):
        raise PackageError("invalid_kit")
    return result


def _copy_policies(directory: int, encoded: dict[str, bytes], custody: contextlib.ExitStack) -> None:
    """Own sanitized policy bytes through the kit's final durable publication."""
    os.mkdir("policies", 0o700, dir_fd=directory)
    policies = custody.enter_context(_directory("policies", directory))
    names = {manifest + ".json" for manifest in encoded}
    for manifest, raw in sorted(encoded.items()):
        filename = manifest + ".json"
        _write_new(policies, filename, raw)
        fd, info = custody.enter_context(_regular(filename, MAX_POLICY_BYTES, directory=policies))
        if _read_exact(fd, info.st_size) != raw:
            raise PackageError("output_integrity")
    _names(policies, names, names)
    os.fsync(policies)
    custody.callback(_check_stable, policies, os.fstat(policies), "policies", directory)


def _retained_policies(
    directory: int, bindings: dict[str, dict[str, Any]], required: set[str],
    custody: contextlib.ExitStack,
) -> dict[str, InitramfsPolicy]:
    """Revalidate only current/future pins, keeping their exact files in custody."""
    policies = custody.enter_context(_directory("policies", directory))
    before = os.fstat(policies)
    _names(policies, {manifest + ".json" for manifest in bindings},
           {manifest + ".json" for manifest in required})
    result = {}
    for manifest in sorted(required):
        binding = bindings[manifest]
        fd, info = custody.enter_context(_regular(manifest + ".json", MAX_POLICY_BYTES, directory=policies))
        if info.st_size != binding["policy_size"]:
            raise PackageError("kit_policy_digest_mismatch")
        raw = _read_exact(fd, info.st_size)
        if hashlib.sha256(raw).hexdigest() != binding["policy_sha256"]:
            raise PackageError("kit_policy_digest_mismatch")
        try:
            policy = InitramfsPolicy.from_bytes(raw)
            if policy.to_bytes() != raw:
                raise PackageError("invalid_initramfs_policy")
        except PackageError:
            raise PackageError("invalid_kit_policy") from None
        result[manifest] = policy
    custody.callback(_check_stable, policies, before, "policies", directory)
    return result


def _freeze_settings_copies(
    routes: list[list[str]], copies: dict[tuple[int, int], SettingsBackup] | None,
    backups: dict[int, int], step_backups: dict[tuple[int, int], int],
) -> tuple[dict[tuple[int, int], SettingsBackup] | None, dict[str, bytes]]:
    """Snapshot bounded settings bytes before any package or output operation."""
    if copies is None:
        return None, {}
    if not isinstance(copies, dict) or not 1 <= len(copies) <= MAX_SETTINGS_COPIES:
        raise PackageError("invalid_settings_copies")
    validate_step_settings_backups(
        len(routes), {}, {identity: 1 for identity in copies},
        route_lengths=[len(route) for route in routes],
    )
    if any(identity[0] in backups or identity in step_backups for identity in copies):
        raise PackageError("settings_copy_conflict")
    if backups or step_backups:
        raise PackageError("settings_copy_coverage")
    result, encoded = {}, {}
    total = 0
    for identity, backup in sorted(copies.items()):
        if not isinstance(backup, SettingsBackup):
            raise PackageError("invalid_settings_copies")
        raw = backup.to_bytes()
        if not 1 <= len(raw) <= MAX_SETTINGS_BACKUP_BYTES:
            raise PackageError("settings_copy_limit")
        total += len(raw)
        if total > MAX_TOTAL_SETTINGS_BYTES:
            raise PackageError("settings_copy_limit")
        frozen = SettingsBackup.from_bytes(raw)
        if frozen.to_bytes() != raw:
            raise PackageError("invalid_settings_copies")
        result[identity] = frozen
        encoded[hashlib.sha256(raw).hexdigest()] = raw
    return result, encoded


def _settings_bindings(
    records: Any, routes: list[list[str]], step_backups: dict[tuple[int, int], int],
) -> dict[tuple[int, int], dict[str, Any]]:
    if (not isinstance(records, list)
            or not 1 <= len(records) <= min(MAX_SETTINGS_COPIES, sum(len(route) - 1 for route in routes))):
        raise PackageError("invalid_kit")
    result, content = {}, {}
    total = 0
    for entry in records:
        if (not isinstance(entry, dict)
                or set(entry) != {"member", "route_step", "settings_schema", "backup_sha256", "backup_size"}
                or type(entry["member"]) is not int or type(entry["route_step"]) is not int
                or type(entry["settings_schema"]) is not int
                or not _digest(entry["backup_sha256"])
                or type(entry["backup_size"]) is not int
                or not 1 <= entry["backup_size"] <= MAX_SETTINGS_BACKUP_BYTES):
            raise PackageError("invalid_kit")
        identity = (entry["member"], entry["route_step"])
        if identity in result or step_backups.get(identity) != entry["settings_schema"]:
            raise PackageError("invalid_kit")
        metadata = (entry["settings_schema"], entry["backup_size"])
        if content.setdefault(entry["backup_sha256"], metadata) != metadata:
            raise PackageError("invalid_kit")
        result[identity] = entry
        total += entry["backup_size"]
    if total > MAX_TOTAL_SETTINGS_BYTES or set(result) != set(step_backups):
        raise PackageError("invalid_kit")
    return result


def _copy_settings(directory: int, encoded: dict[str, bytes], custody: contextlib.ExitStack) -> None:
    os.mkdir("settings", 0o700, dir_fd=directory)
    settings = custody.enter_context(_directory("settings", directory))
    names = {digest + ".json" for digest in encoded}
    for digest, raw in sorted(encoded.items()):
        filename = digest + ".json"
        _write_new(settings, filename, raw)
        fd, info = custody.enter_context(_regular(
            filename, MAX_SETTINGS_BACKUP_BYTES, directory=settings, private=True,
        ))
        if _read_exact(fd, info.st_size) != raw:
            raise PackageError("output_integrity")
    _names(settings, names, names)
    os.fsync(settings)
    custody.callback(_check_stable, settings, os.fstat(settings), "settings", directory)


def _retained_settings(
    directory: int, bindings: dict[tuple[int, int], dict[str, Any]],
    required: set[tuple[int, int]], custody: contextlib.ExitStack,
) -> dict[tuple[int, int], SettingsBackup]:
    """Own every uncompleted copy, even if a saved plan did not need it."""
    settings = custody.enter_context(_directory("settings", directory))
    before = os.fstat(settings)
    all_digests = {binding["backup_sha256"] for binding in bindings.values()}
    needed = {bindings[identity]["backup_sha256"] for identity in required}
    _names(settings, {digest + ".json" for digest in all_digests}, {digest + ".json" for digest in needed})
    values = {}
    for identity in sorted(required):
        binding = bindings[identity]
        digest = binding["backup_sha256"]
        if digest not in values:
            fd, info = custody.enter_context(_regular(
                digest + ".json", MAX_SETTINGS_BACKUP_BYTES, directory=settings, private=True,
            ))
            raw = _read_exact(fd, info.st_size)
            if info.st_size != binding["backup_size"] or hashlib.sha256(raw).hexdigest() != digest:
                raise PackageError("kit_settings_digest_mismatch")
            try:
                backup = SettingsBackup.from_bytes(raw)
                if backup.to_bytes() != raw or backup.settings_schema != binding["settings_schema"]:
                    raise PackageError("invalid_settings_backup")
            except PackageError:
                raise PackageError("invalid_kit_settings") from None
            values[digest] = backup
    custody.callback(_check_stable, settings, before, "settings", directory)
    return {identity: values[bindings[identity]["backup_sha256"]] for identity in required}


def _check_record(raw: bytes, expected: str) -> dict[str, Any]:
    """Replay all recorded route indices; no saved step is executable authority."""
    if len(raw) > MAX_ROUTE_KIT_RECORD:
        raise PackageError("invalid_kit")
    if hashlib.sha256(raw).hexdigest() != expected:
        raise PackageError("kit_digest_mismatch")
    record = strict_json(raw)
    if not isinstance(record, dict):
        raise PackageError("invalid_kit")
    schema = record.get("schema")
    fields = {"schema", "prepared_with_trust_sha256", "allow_downgrade", "settings_backups", "plan"}
    if schema in (STEP_ROUTE_KIT_SCHEMA, IMAGE_ROUTE_KIT_SCHEMA, SETTINGS_ROUTE_KIT_SCHEMA):
        fields.add("step_settings_backups")
    if schema in (IMAGE_ROUTE_KIT_SCHEMA, SETTINGS_ROUTE_KIT_SCHEMA):
        fields.add("initramfs_policies")
    if schema == SETTINGS_ROUTE_KIT_SCHEMA:
        fields.add("settings_copies")
    if (set(record) != fields or schema not in (
            ROUTE_KIT_SCHEMA, STEP_ROUTE_KIT_SCHEMA, IMAGE_ROUTE_KIT_SCHEMA, SETTINGS_ROUTE_KIT_SCHEMA)
            or not _digest(record["prepared_with_trust_sha256"])
            or type(record["allow_downgrade"]) is not bool):
        raise PackageError("invalid_kit")
    plan = record["plan"]
    if (not isinstance(plan, dict)
            or set(plan) != {"schema", "status", "trust_store_sha256", "recovery_order",
                             "steps", "members", "device_admission"}
            or plan["schema"] != "ffw.u02.recovery-migration.v1"
            or plan["status"] != "planned" or plan["device_admission"] != "not_evaluated"
            or plan["trust_store_sha256"] != record["prepared_with_trust_sha256"]
            or not isinstance(plan["members"], list)
            or not 1 <= len(plan["members"]) <= MAX_MEMBERS):
        raise PackageError("invalid_kit")
    routes = []
    for member, binding in enumerate(plan["members"], 1):
        if (not isinstance(binding, dict) or set(binding) != {"member", "route_manifest_sha256"}
                or type(binding["member"]) is not int or binding["member"] != member
                or not isinstance(binding["route_manifest_sha256"], list)
                or not 1 <= len(binding["route_manifest_sha256"]) <= MAX_ROUTE_IMAGES
                or not all(_digest(digest) for digest in binding["route_manifest_sha256"])):
            raise PackageError("invalid_kit")
        route = binding["route_manifest_sha256"]
        if any(a == b for a, b in zip(route, route[1:])):
            raise PackageError("invalid_kit")
        routes.append(route)
    backups = _backups(record["settings_backups"], len(routes))
    step_backups = (_step_backups(record["step_settings_backups"], routes, backups,
                                  allow_empty=schema == IMAGE_ROUTE_KIT_SCHEMA)
                    if schema in (STEP_ROUTE_KIT_SCHEMA, IMAGE_ROUTE_KIT_SCHEMA, SETTINGS_ROUTE_KIT_SCHEMA) else {})
    if schema == IMAGE_ROUTE_KIT_SCHEMA or (schema == SETTINGS_ROUTE_KIT_SCHEMA and record["initramfs_policies"] != []):
        _image_policies(record["initramfs_policies"], routes)
    if schema == SETTINGS_ROUTE_KIT_SCHEMA:
        if backups:
            raise PackageError("invalid_kit")
        _settings_bindings(record["settings_copies"], routes, step_backups)
    order, steps = plan["recovery_order"], plan["steps"]
    if (not isinstance(order, list) or not isinstance(steps, list)
            or len(order) != sum(len(route) - 1 for route in routes) or len(steps) != len(order)):
        raise PackageError("invalid_kit")
    positions = [0] * len(routes)
    for member, step in zip(order, steps):
        if (type(member) is not int or not 1 <= member <= len(routes)
                or not isinstance(step, dict) or set(step) != _STEP_FIELDS):
            raise PackageError("invalid_kit")
        position, route = positions[member - 1], routes[member - 1]
        if (position + 1 >= len(route) or type(step["member"]) is not int or step["member"] != member
                or type(step["route_step"]) is not int or step["route_step"] != position + 1
                or step["current_manifest_sha256"] != route[position]
                or step["target_manifest_sha256"] != route[position + 1]
                or type(step["downgrade"]) is not bool
                or (step["downgrade"] and not record["allow_downgrade"])):
            raise PackageError("invalid_kit")
        restore = step["settings_restore_schema"]
        declared = step_backups.get((member, position + 1), backups.get(member))
        if restore is not None and (type(restore) is not int or restore != declared):
            raise PackageError("invalid_kit")
        positions[member - 1] += 1
    if positions != [len(route) - 1 for route in routes]:
        raise PackageError("invalid_kit")
    return record


def prepare_route_kit(
    routes: list[list[str]], output: str, trust_store: str, *,
    allow_downgrade: bool = False, settings_backups: dict[int, int] | None = None,
    step_settings_backups: dict[tuple[int, int], int] | None = None,
    initramfs_policies: dict[str, InitramfsPolicy] | None = None,
    settings_copies: dict[tuple[int, int], SettingsBackup] | None = None,
) -> dict[str, Any]:
    """Copy every verified release, once per digest, before publishing a kit."""
    validate_routes(routes)
    backups = {} if settings_backups is None else settings_backups
    step_backups = {} if step_settings_backups is None else step_settings_backups
    validate_recovery_policy(len(routes), allow_downgrade, backups)
    validate_step_settings_backups(
        len(routes), backups, step_backups, route_lengths=[len(route) for route in routes],
    )
    copies, encoded_settings = _freeze_settings_copies(routes, settings_copies, backups, step_backups)
    if copies is not None:
        step_backups = {identity: backup.settings_schema for identity, backup in copies.items()}
    policies, encoded = freeze_policies(initramfs_policies)
    try:
        with _external_trust_store(trust_store, Crypto()) as trust, contextlib.ExitStack() as custody:
            digest, verified = _verified_routes(routes, trust_store, initramfs_policies=policies)
            if digest != trust[1]:
                raise PackageError("input_changed")
            plan = _recovery_migration_plan(
                verified, digest, allow_downgrade=allow_downgrade, settings_backups=backups,
                step_settings_backups=step_backups,
            )
            record = {
                "schema": (SETTINGS_ROUTE_KIT_SCHEMA if copies is not None
                           else IMAGE_ROUTE_KIT_SCHEMA if policies is not None
                           else STEP_ROUTE_KIT_SCHEMA if step_backups else ROUTE_KIT_SCHEMA),
                "prepared_with_trust_sha256": digest,
                "allow_downgrade": allow_downgrade,
                "settings_backups": [{"member": m, "schema": backups[m]} for m in sorted(backups)],
                "plan": plan,
                **_initramfs_bindings(verified),
            }
            if step_backups or policies is not None:
                record["step_settings_backups"] = [
                    {"member": member, "route_step": step, "schema": step_backups[(member, step)]}
                    for member, step in sorted(step_backups)
                ]
            if copies is not None:
                record.setdefault("initramfs_policies", [])
                record["settings_copies"] = [
                    {"member": member, "route_step": step, "settings_schema": backup.settings_schema,
                     "backup_sha256": hashlib.sha256(backup.to_bytes()).hexdigest(),
                     "backup_size": len(backup.to_bytes())}
                    for (member, step), backup in sorted(copies.items())
                ]
            data = _json_bytes(record)
            pin = hashlib.sha256(data).hexdigest()
            _check_record(data, pin)
            unique = {}
            for paths, receipts in zip(routes, verified):
                for path, receipt in zip(paths, receipts):
                    manifest = receipt["manifest_sha256"]
                    if manifest in unique and unique[manifest][1] != receipt:
                        raise PackageError("input_changed")
                    unique.setdefault(manifest, (path, receipt))
            destination = Path(os.path.abspath(output))
            parent = custody.enter_context(_directory(destination.parent))
            # Refuse creating an unexpected entry in any input package, before
            # the first output mutation. Source paths are reopened for copying.
            for path in dict.fromkeys(path for route in routes for path in route):
                with _directory(path) as source:
                    if _identity(os.fstat(source)) == _identity(os.fstat(parent)):
                        raise PackageError("output_inside_bundle")
            try:
                os.mkdir(destination.name, 0o700, dir_fd=parent)
            except FileExistsError:
                raise PackageError("output_exists") from None
            directory = custody.enter_context(_directory(destination.name, parent))
            if policies is not None:
                _copy_policies(directory, encoded, custody)
            if copies is not None:
                _copy_settings(directory, encoded_settings, custody)
            os.mkdir("packages", 0o700, dir_fd=directory)
            packages = custody.enter_context(_directory("packages", directory))
            for manifest in sorted(unique):
                path, receipt = unique[manifest]
                with _directory(path) as source:
                    os.mkdir(manifest, 0o700, dir_fd=packages)
                    target = custody.enter_context(_directory(manifest, packages))
                    _copy_package(source, target, receipt, custody)
                checked = (_verify_route_bundle(destination / "packages" / manifest, trust_store, policies, encoded)
                           if policies is not None else verify_bundle(
                               destination / "packages" / manifest, trust_store_path=trust_store))
                if checked != receipt:
                    raise PackageError("input_changed")
                custody.callback(_check_stable, target, os.fstat(target), manifest, packages)
            os.fsync(packages)
            _names(packages, set(unique), set(unique))
            custody.callback(_check_stable, packages, os.fstat(packages), "packages", directory)
            _write_new(directory, "kit.json", data)
            record_fd, record_info = custody.enter_context(
                _regular("kit.json", MAX_ROUTE_KIT_RECORD, directory=directory),
            )
            if _read_exact(record_fd, record_info.st_size) != data:
                raise PackageError("output_integrity")
            entries = ({"kit.json", "packages"} | ({"policies"} if policies is not None else set())
                       | ({"settings"} if copies is not None else set()))
            _names(directory, entries, entries)
            custody.callback(_check_stable, directory, os.fstat(directory), destination.name, parent)
            os.fsync(directory)
            os.fsync(parent)
            return {
                **record, "status": "prepared", "kit_sha256": pin,
                "package_count": len(unique), "device_admission": "not_evaluated",
            }
    except (OSError, ValueError, OverflowError):
        raise PackageError("file_io") from None


def _observed(states: Any) -> None:
    if not isinstance(states, list) or not 1 <= len(states) <= MAX_MEMBERS:
        raise PackageError("invalid_kit_policy")
    for state in states:
        if (not isinstance(state, dict) or set(state) != _STATE_FIELDS
                or not _digest(state["manifest_sha256"])
                or type(state["route_position"]) is not int
                or not 0 <= state["route_position"] < MAX_ROUTE_IMAGES
                or type(state["security_floor"]) is not int
                or not 0 <= state["security_floor"] < 1 << 64
                or type(state["settings_schema"]) is not int
                or not 1 <= state["settings_schema"] < 1 << 16):
            raise PackageError("invalid_kit_policy")


def open_route_kit(
    directory: str, trust_store: str, expected: str, states: list[dict[str, Any]], *,
    allow_downgrade: bool = False, settings_backups: dict[int, int] | None = None,
    step_settings_backups: dict[tuple[int, int], int] | None = None,
) -> dict[str, Any]:
    """Select the next copied release only after admitting the complete suffix."""
    return _open_route_kit(
        directory, trust_store, expected, states, allow_downgrade=allow_downgrade,
        settings_backups=settings_backups, step_settings_backups=step_settings_backups,
    )


def restore_route_settings(
    directory: str, trust_store: str, expected: str, states: list[dict[str, Any]], *,
    member: int, current_journal: str, output: str, expected_journal_sha256: str,
    journal_profile="standard",
    require_journal_update_state: bool = False,
    allow_downgrade: bool = False, settings_backups: dict[int, int] | None = None,
    step_settings_backups: dict[tuple[int, int], int] | None = None,
) -> dict[str, Any]:
    """Prepare a separate journal for only the freshly selected next member.

    The caller independently identifies and pins that member's stopped journal.
    All remaining releases and settings copies are admitted before an output is
    created. The original journal, route kit and runtime remain untouched.
    Optional native update binding checks installed claims, floor and recovery
    state under that journal's lock; actual settings schema remains a separate
    observation.
    """
    _profile(journal_profile)
    _observed(states)
    if (type(member) is not int or not 1 <= member <= len(states) or not _digest(expected_journal_sha256)
            or type(require_journal_update_state) is not bool):
        raise PackageError("invalid_kit_policy")
    return _open_route_kit(
        directory, trust_store, expected, states, allow_downgrade=allow_downgrade,
        settings_backups=settings_backups, step_settings_backups=step_settings_backups,
        restore=(member, current_journal, output, expected_journal_sha256, journal_profile,
                 require_journal_update_state),
    )


def _outside_kit(parent: int, kit_dir: int) -> None:
    """Do not create output even in a completed package the opener can retire."""
    forbidden = _identity(os.fstat(kit_dir))
    current = os.dup(parent)
    try:
        for _ in range(256):
            identity = _identity(os.fstat(current))
            if identity == forbidden:
                raise PackageError("output_inside_kit")
            ancestor = os.open("..", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                               dir_fd=current)
            if _identity(os.fstat(ancestor)) == identity:
                os.close(ancestor)
                return
            os.close(current)
            current = ancestor
        raise PackageError("invalid_output")
    finally:
        os.close(current)


def _open_route_kit(
    directory: str, trust_store: str, expected: str, states: list[dict[str, Any]], *,
    allow_downgrade: bool = False, settings_backups: dict[int, int] | None = None,
    step_settings_backups: dict[tuple[int, int], int] | None = None,
    restore: tuple[int, str, str, str, str, bool] | None = None,
) -> dict[str, Any]:
    _observed(states)
    if not _digest(expected):
        raise PackageError("invalid_kit_policy")
    backups = {} if settings_backups is None else settings_backups
    step_backups = {} if step_settings_backups is None else step_settings_backups
    validate_recovery_policy(len(states), allow_downgrade, backups)
    validate_step_settings_backups(len(states), backups, step_backups)
    try:
        with (
            _directory(directory) as kit_dir,
            _regular("kit.json", MAX_ROUTE_KIT_RECORD, directory=kit_dir) as (fd, info),
            _directory("packages", kit_dir) as packages_dir,
            _external_trust_store(trust_store, Crypto()) as trust,
            contextlib.ExitStack() as custody,
        ):
            record = _check_record(_read_exact(fd, info.st_size), expected)
            copies_checked = record["schema"] == SETTINGS_ROUTE_KIT_SCHEMA
            image_checked = (record["schema"] == IMAGE_ROUTE_KIT_SCHEMA
                             or copies_checked and bool(record["initramfs_policies"]))
            entries = ({"kit.json", "packages"} | ({"policies"} if image_checked else set())
                       | ({"settings"} if copies_checked else set()))
            _names(kit_dir, entries, entries)
            bindings = record["plan"]["members"]
            if len(states) != len(bindings):
                raise PackageError("member_state_count_mismatch")
            original_routes = [binding["route_manifest_sha256"] for binding in bindings]
            validate_step_settings_backups(
                len(bindings), backups, step_backups,
                route_lengths=[len(route) for route in original_routes],
            )
            declared = _backups(record["settings_backups"], len(bindings))
            declared_steps = (_step_backups(record["step_settings_backups"], original_routes, declared,
                                           allow_empty=image_checked)
                              if record["schema"] in (
                                  STEP_ROUTE_KIT_SCHEMA, IMAGE_ROUTE_KIT_SCHEMA, SETTINGS_ROUTE_KIT_SCHEMA) else {})
            if (any(declared.get(member) != schema for member, schema in backups.items())
                    or any(declared_steps.get(identity) != schema
                           for identity, schema in step_backups.items())):
                raise PackageError("kit_backup_mismatch")
            all_hashes = {digest for binding in bindings for digest in binding["route_manifest_sha256"]}
            suffixes = []
            for member, (binding, state) in enumerate(zip(bindings, states), 1):
                route, position = binding["route_manifest_sha256"], state["route_position"]
                if position >= len(route) or route[position] != state["manifest_sha256"]:
                    raise RolloutError("installed_manifest_mismatch", member)
                suffixes.append(route[position:])
            required = {digest for route in suffixes for digest in route}
            # Completed unused copies may have been retired. Their absence or
            # signer revocation cannot block an otherwise valid continuation.
            _names(packages_dir, all_hashes, required)
            policies = None
            if image_checked:
                policy_bindings = _image_policies(record["initramfs_policies"], original_routes)
                policies = _retained_policies(kit_dir, policy_bindings, required, custody)
            copy_bindings, copies = {}, {}
            if copies_checked:
                copy_bindings = _settings_bindings(record["settings_copies"], original_routes, declared_steps)
                required_copies = {
                    identity for identity in copy_bindings
                    if identity[1] > states[identity[0] - 1]["route_position"]
                }
                copies = _retained_settings(kit_dir, copy_bindings, required_copies, custody)
            if image_checked or copies_checked:
                custody.callback(_check_stable, packages_dir, os.fstat(packages_dir), "packages", kit_dir)
                custody.callback(_check_stable, kit_dir, os.fstat(kit_dir), directory)
            for manifest in sorted(required):
                custody.enter_context(_bundle_custody(manifest, packages_dir))
            paths = [[str(Path(directory) / "packages" / digest) for digest in route] for route in suffixes]
            digest, verified = _verified_routes(paths, trust_store, initramfs_policies=policies)
            if digest != trust[1]:
                raise PackageError("input_changed")
            for member, (expected_route, receipts) in enumerate(zip(suffixes, verified), 1):
                if [receipt["manifest_sha256"] for receipt in receipts] != expected_route:
                    raise RolloutError("kit_bundle_mismatch", member)
            planning = []
            for receipts, state in zip(verified, states):
                current = receipts[0]
                # Overlay observed state only in private planning copies.
                # Signed claims remain unchanged. A held current image is an
                # observed peer, not a request to reinstall below its floor.
                planning.append([
                    {**current, "security_version": max(current["security_version"], state["security_floor"]),
                     "settings_schema": state["settings_schema"]},
                    *receipts[1:],
                ])
            # Fresh consent is matched to original pinned identities before
            # completed declarations are discarded. Only the private suffix
            # planner uses local indices; public receipts keep original steps.
            remaining_backups = {
                (member, step - states[member - 1]["route_position"]): schema
                for (member, step), schema in step_backups.items()
                if step > states[member - 1]["route_position"]
            }
            plan = _recovery_migration_plan(
                planning, digest, allow_downgrade=allow_downgrade and record["allow_downgrade"],
                settings_backups=backups,
                step_settings_backups=remaining_backups,
            )
            steps = []
            for step in plan["steps"]:
                member = step["member"]
                selected = {
                    **step, "route_step": states[member - 1]["route_position"] + step["route_step"],
                    "bundle": "packages/" + step["target_manifest_sha256"],
                }
                if copies_checked and step["settings_restore_schema"] is not None:
                    identity = (member, selected["route_step"])
                    binding = copy_bindings.get(identity)
                    if binding is None or copies[identity].settings_schema != step["settings_restore_schema"]:
                        raise PackageError("settings_copy_coverage")
                    selected["settings_backup"] = {
                        "settings_schema": binding["settings_schema"],
                        "backup_sha256": binding["backup_sha256"], "backup_size": binding["backup_size"],
                        "file": "settings/" + binding["backup_sha256"] + ".json",
                    }
                steps.append(selected)
            next_step = None
            if steps:
                first = plan["steps"][0]
                target = verified[first["member"] - 1][first["route_step"]]
                next_step = {
                    **steps[0], "artifact_sha256": target["artifact_sha256"],
                    "artifact_size": target["artifact_size"], "security_version": target["security_version"],
                }
                if image_checked:
                    next_step.update(initramfs=target["initramfs"],
                                     policy_sha256=target["initramfs_policy"]["policy_sha256"])
            result = {
                "schema": "ffw.u02.recovery-route-selection.v1",
                "status": "selected" if steps else "complete", "kit_sha256": expected,
                "trust_store_sha256": digest,
                "observed_members": [{"member": member, **state} for member, state in enumerate(states, 1)],
                "remaining_order": plan["recovery_order"], "remaining_steps": steps,
                "next_step": next_step, "device_admission": "not_evaluated",
                **_initramfs_bindings(verified),
            }
            if restore is not None:
                if not copies_checked:
                    raise PackageError("settings_copy_required")
                if next_step is None or next_step["settings_restore_schema"] is None:
                    raise PackageError("settings_restore_not_required")
                member, current_journal, output, expected_journal_sha256, journal_profile, bind_update = restore
                if member != next_step["member"]:
                    raise PackageError("settings_restore_member_mismatch")
                update_policy = None
                if bind_update:
                    update_policy = UpdateStatePolicy.from_verified(
                        verified[member - 1][0], states[member - 1]["security_floor"],
                        [release["manifest_sha256"] for release in verified[member - 1][1:]],
                    )
                destination = Path(os.path.abspath(output))
                with _directory(destination.parent) as parent:
                    _outside_kit(parent, kit_dir)
                    restored = restore_settings_copy(
                        current_journal, output, copies[(member, next_step["route_step"])],
                        expected_journal_sha256=expected_journal_sha256,
                        journal_profile=journal_profile,
                        _output_directory=parent,
                        _update_state_policy=update_policy,
                    )
                result.update(schema="ffw.u02.recovery-route-settings.v1", status="prepared",
                              settings_restore=restored)
            return result
    except (OSError, ValueError, OverflowError):
        raise PackageError("file_io") from None

