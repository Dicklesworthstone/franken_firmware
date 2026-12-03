"""Serial upgrade and recovery orders for authenticated U02 package pairs."""

from __future__ import annotations

from graphlib import CycleError, TopologicalSorter
from itertools import combinations
from typing import Any

from ffw_errors import PackageError

MAX_MEMBERS = 32


class RolloutError(PackageError):
    """Indices identify the caller's inputs without disclosing paths or labels."""

    def __init__(self, code: str, *members: int) -> None:
        super().__init__(code)
        self.members = members


def wire_compatible(left: dict[str, Any], right: dict[str, Any]) -> bool:
    return (
        left["wire_read_min"] <= right["wire_schema"] <= left["wire_read_max"]
        and right["wire_read_min"] <= left["wire_schema"] <= right["wire_read_max"]
    )


def _check_identity(member: int, old: dict[str, Any], new: dict[str, Any]) -> None:
    for field, reason in (
        ("profile_id", "wrong_board"), ("hw_rev", "hardware_revision_mismatch"),
        ("isa", "isa_mismatch"), ("kernel_profile", "kernel_profile_mismatch"),
        ("calibration_schema", "calibration_schema_mismatch"),
    ):
        if old[field] != new[field]:
            raise RolloutError(reason, member)


def _check_upgrade(member: int, old: dict[str, Any], new: dict[str, Any]) -> None:
    _check_identity(member, old, new)
    if new["version"] == old["version"]:
        raise RolloutError("version_reused", member)
    if new["version"] < old["version"]:
        raise RolloutError("downgrade_not_permitted", member)
    if new["security_version"] < old["security_version"]:
        raise RolloutError("below_security_floor", member)
    if not new["settings_read_min"] <= old["settings_schema"] <= new["settings_schema"]:
        raise RolloutError("settings_incompatible", member)


def _check_group(
    pairs: list[tuple[dict[str, Any], dict[str, Any]]], target_name: str,
) -> None:
    if not 1 <= len(pairs) <= MAX_MEMBERS:
        raise RolloutError("invalid_member_count")
    for member, (old, new) in enumerate(pairs, start=1):
        if len(pairs) > 1:
            if "synchronized_groups" not in old["features"]:
                raise RolloutError("current_group_feature_missing", member)
            if "synchronized_groups" not in new["features"]:
                raise RolloutError(f"{target_name}_group_feature_missing", member)


def _serial_order(
    pairs: list[tuple[dict[str, Any], dict[str, Any]]], *,
    target_name: str, cycle_code: str,
) -> list[int]:
    graph: TopologicalSorter[int] = TopologicalSorter()
    for member, (old, new) in enumerate(pairs, start=1):
        if old["manifest_sha256"] != new["manifest_sha256"]:
            graph.add(member)
    for (a, (old_a, new_a)), (b, (old_b, new_b)) in combinations(enumerate(pairs, 1), 2):
        if not wire_compatible(old_a, old_b):
            raise RolloutError("current_group_wire_incompatible", a, b)
        if not wire_compatible(new_a, new_b):
            raise RolloutError(f"{target_name}_group_wire_incompatible", a, b)
        # If A cannot run its new image alongside B's old image, B must
        # change first. After checking both endpoints, held peers add no edges.
        if not wire_compatible(new_a, old_b):
            graph.add(a, b)
        if not wire_compatible(old_a, new_b):
            graph.add(b, a)
    try:
        return list(graph.static_order())
    except CycleError as error:
        # graphlib returns a closed walk, first member repeated at the end.
        raise RolloutError(cycle_code, *error.args[1][:-1]) from None


def upgrade_order(pairs: list[tuple[dict[str, Any], dict[str, Any]]]) -> list[int]:
    """Return 1-based member positions. Identical manifests remain in the group."""
    _check_group(pairs, "candidate")
    for member, (old, new) in enumerate(pairs, 1):
        if old["manifest_sha256"] != new["manifest_sha256"]:
            _check_upgrade(member, old, new)
    return _serial_order(
        pairs, target_name="candidate", cycle_code="no_serial_upgrade_order",
    )


def validate_recovery_policy(
    members: int, allow_downgrade: bool, settings_backups: dict[int, int],
) -> None:
    """Validate caller declarations before reading packages or trusting indices."""
    if not 1 <= members <= MAX_MEMBERS:
        raise RolloutError("invalid_member_count")
    if type(allow_downgrade) is not bool or not isinstance(settings_backups, dict):
        raise RolloutError("invalid_recovery_policy")
    if len(settings_backups) > members:
        raise RolloutError("invalid_settings_backup_member")
    for member, schema in settings_backups.items():
        if type(member) is not int or not 1 <= member <= members:
            raise RolloutError("invalid_settings_backup_member")
        if type(schema) is not int or not 1 <= schema < 1 << 16:
            raise RolloutError("invalid_settings_backup_schema", member)


def recovery_order(
    pairs: list[tuple[dict[str, Any], dict[str, Any]]], *,
    allow_downgrade: bool = False, settings_backups: dict[int, int] | None = None,
) -> tuple[list[int], dict[int, int]]:
    """Return the serial order and the required member-to-backup-schema restores.

    A recovery target may be a lower release only with explicit consent; it
    must preserve the current security version. As in U02's settings_readable,
    prefer the stored schema and require a declared backup only if the target
    cannot read it. The declaration does not prove that a backup exists or is
    safe to restore. Device admission must still validate its actual state.
    """
    backups = {} if settings_backups is None else settings_backups
    validate_recovery_policy(len(pairs), allow_downgrade, backups)
    _check_group(pairs, "target")
    restores = {}
    for member, (current, target) in enumerate(pairs, 1):
        if current["manifest_sha256"] == target["manifest_sha256"]:
            continue
        _check_identity(member, current, target)
        if target["version"] == current["version"]:
            raise RolloutError("version_reused", member)
        if target["version"] < current["version"] and not allow_downgrade:
            raise RolloutError("downgrade_not_permitted", member)
        if target["security_version"] < current["security_version"]:
            raise RolloutError("below_security_floor", member)
        low, high = target["settings_read_min"], target["settings_schema"]
        if not low <= current["settings_schema"] <= high:
            backup = backups.get(member)
            if backup is None or not low <= backup <= high:
                raise RolloutError("settings_incompatible", member)
            restores[member] = backup
    return _serial_order(
        pairs, target_name="target", cycle_code="no_serial_recovery_order",
    ), restores
