"""Bind preserved settings to the actual steps chosen by recovery discovery.

The caller supplies one independently pinned backup per member. Every supplied
copy is validated and frozen before package discovery; only copies required by
the selected transitions are passed to the existing v4 route-kit producer.
This module neither restores journals nor grants later restoration consent.
"""

from __future__ import annotations

import re

from ffw_errors import PackageError
from ffw_rollout import MAX_MEMBERS, MAX_ROUTE_IMAGES, RolloutError
from ffw_settings import MAX_SETTINGS_BACKUP_BYTES, SettingsBackup, load_settings_backup


MAX_MEMBER_SETTINGS_BYTES = MAX_MEMBERS * MAX_SETTINGS_BACKUP_BYTES
_MAX_STEPS = MAX_MEMBERS * (MAX_ROUTE_IMAGES - 1)
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")


def _member_count(count):
    if type(count) is not int or not 1 <= count <= MAX_MEMBERS:
        raise RolloutError("invalid_member_count")


def _copy_members(copies, member_count):
    if type(copies) is not dict or not 1 <= len(copies) <= member_count:
        raise PackageError("invalid_settings_copies")
    # Validate the entire map before encoding any value. bool keys and object
    # subclasses must not substitute for an explicit member or immutable copy.
    for member, backup in copies.items():
        if (type(member) is not int or not 1 <= member <= member_count
                or type(backup) is not SettingsBackup):
            raise PackageError("invalid_settings_copies")


def freeze_member_copies(
    copies, member_count, *, settings_backups=None,
) -> dict[int, SettingsBackup] | None:
    """Freeze bounded member copies before any package, trust or output I/O.

    None preserves the existing schema-only mode. An explicit copy map must be
    nonempty and cannot be mixed with nonempty schema-only declarations. Every
    supplied copy is checked, including copies a shortest route will not need.
    """
    _member_count(member_count)
    if copies is None:
        return None
    _copy_members(copies, member_count)
    if settings_backups is not None:
        if type(settings_backups) is not dict:
            raise PackageError("invalid_recovery_policy")
        if settings_backups:
            raise PackageError("settings_copy_conflict")
    frozen = {}
    total = 0
    for member, backup in sorted(copies.items()):
        raw = backup.to_bytes()
        if not 1 <= len(raw) <= MAX_SETTINGS_BACKUP_BYTES:
            raise PackageError("settings_copy_limit")
        total += len(raw)
        if total > MAX_MEMBER_SETTINGS_BYTES:
            raise PackageError("settings_copy_limit")
        checked = SettingsBackup.from_bytes(raw)
        if checked.to_bytes() != raw:
            raise PackageError("invalid_settings_copies")
        frozen[member] = checked
    return frozen


def selected_step_copies(discovery_steps, frozen) -> dict[tuple[int, int], SettingsBackup] | None:
    """Bind only required restores using complete, original discovery steps.

    The complete ordered steps include transitions needing no restoration.
    Checking those identities prevents a filtered or shifted list from binding
    a member's copy to the wrong selected transition. A copy may serve several
    transitions of its member; unused copies are never retained in the kit.
    """
    if frozen is None:
        return None
    _copy_members(frozen, MAX_MEMBERS)
    if type(discovery_steps) not in (list, tuple) or len(discovery_steps) > _MAX_STEPS:
        raise PackageError("invalid_recovery_steps")
    selected, positions = {}, {}
    for step in discovery_steps:
        if (type(step) is not dict
                or not {"member", "route_step", "settings_restore_schema"} <= set(step)):
            raise PackageError("invalid_recovery_steps")
        member, position, schema = step["member"], step["route_step"], step["settings_restore_schema"]
        if (type(member) is not int or not 1 <= member <= MAX_MEMBERS
                or type(position) is not int or not 1 <= position < MAX_ROUTE_IMAGES
                or position != positions.get(member, 0) + 1
                or schema is not None and (type(schema) is not int or not 1 <= schema < 1 << 16)):
            raise PackageError("invalid_recovery_steps")
        positions[member] = position
        if schema is None:
            continue
        backup = frozen.get(member)
        if backup is None or type(backup.settings_schema) is not int or backup.settings_schema != schema:
            raise PackageError("settings_copy_coverage")
        selected[(member, position)] = backup
    return selected or None


def load_member_copy_options(options, member_count) -> dict[int, SettingsBackup] | None:
    """Validate every CLI declaration and pin before loading the first file."""
    _member_count(member_count)
    if options is None:
        return None
    if type(options) not in (list, tuple) or not 1 <= len(options) <= MAX_MEMBERS:
        raise PackageError("invalid_settings_copies")
    declarations = {}
    for row in options:
        if type(row) not in (list, tuple) or len(row) != 3:
            raise PackageError("invalid_settings_copies")
        member, path, expected = row
        if (type(member) is not str or type(path) is not str or not path or "\0" in path
                or type(expected) is not str or _DIGEST.fullmatch(expected) is None):
            raise PackageError("invalid_settings_copies")
        try:
            index = int(member)
        except ValueError:
            raise PackageError("invalid_settings_copies") from None
        if not 1 <= index <= member_count:
            raise PackageError("invalid_settings_copies")
        if index in declarations:
            raise PackageError("duplicate_settings_copy")
        declarations[index] = path, expected
    copies = {
        member: load_settings_backup(path, expected_backup_sha256=expected)
        for member, (path, expected) in sorted(declarations.items())
    }
    return freeze_member_copies(copies, member_count)
