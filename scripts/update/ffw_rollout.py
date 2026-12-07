"""Serial upgrade and recovery orders for authenticated U02 package routes."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from graphlib import CycleError, TopologicalSorter
from itertools import combinations
from typing import Any

from ffw_errors import PackageError

MAX_MEMBERS = 32
MAX_ROUTE_IMAGES = 5  # installed release plus up to four signed transitions
MAX_MIGRATION_STATES = 16_384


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


def validate_routes(routes: Sequence[Sequence[Any]]) -> None:
    if not 1 <= len(routes) <= MAX_MEMBERS:
        raise RolloutError("invalid_member_count")
    for member, route in enumerate(routes, 1):
        if not 1 <= len(route) <= MAX_ROUTE_IMAGES:
            raise RolloutError("invalid_route_length", member)


def migration_order(routes: list[list[dict[str, Any]]]) -> list[int]:
    """Find a compatible interleaving of the caller's ordered forward upgrades."""
    validate_routes(routes)
    endpoints = [(route[0], route[-1]) for route in routes]
    _check_group(endpoints, "candidate")
    for member, route in enumerate(routes, 1):
        for current, target in zip(route, route[1:]):
            if len(routes) > 1 and "synchronized_groups" not in target["features"]:
                raise RolloutError("route_group_feature_missing", member)
            _check_upgrade(member, current, target)

    return _route_order(
        routes, target_name="candidate", no_order_code="no_serial_migration_order",
        limit_code="migration_search_limit",
    )


def _route_order(
    routes: list[list[dict[str, Any]]], *, target_name: str,
    no_order_code: str, limit_code: str,
) -> list[int]:
    """Schedule complete, already admitted routes without changing their policy."""
    endpoints = [(route[0], route[-1]) for route in routes]
    if all(len(route) <= 2 for route in routes):
        return _serial_order(
            endpoints, target_name=target_name, cycle_code=no_order_code,
        )
    for (a, (old_a, new_a)), (b, (old_b, new_b)) in combinations(enumerate(endpoints, 1), 2):
        if not wire_compatible(old_a, old_b):
            raise RolloutError("current_group_wire_incompatible", a, b)
        if not wire_compatible(new_a, new_b):
            raise RolloutError(f"{target_name}_group_wire_incompatible", a, b)

    budget = MAX_MIGRATION_STATES
    order = []
    for members in _coupled_members(routes):
        local_routes = [routes[i] for i in members]
        moves, examined = _interleave(
            local_routes, budget, no_order_code=no_order_code, limit_code=limit_code,
        )
        order.extend(members[i] + 1 for i in moves)
        budget -= examined
    return order


def _coupled_members(routes: list[list[dict[str, Any]]]) -> Iterator[list[int]]:
    """Group members that can constrain one another at any supplied release."""
    remaining = set(range(len(routes)))
    while remaining:
        seed = min(remaining)
        remaining.remove(seed)
        members = [seed]
        for index in members:
            neighbors = [
                peer for peer in sorted(remaining)
                if any(
                    not wire_compatible(left, right)
                    for left in routes[index] for right in routes[peer]
                )
            ]
            remaining.difference_update(neighbors)
            members.extend(neighbors)
        # Every combination across different components is wire-compatible.
        # Concatenating their schedules therefore retains all valid transitions.
        yield sorted(members)


def _interleave(
    routes: list[list[dict[str, Any]]], budget: int,
    *, no_order_code: str = "no_serial_migration_order",
    limit_code: str = "migration_search_limit",
) -> tuple[list[int], int]:
    """Return zero-based moves in one component and its search cost."""
    # Each move advances one member and changes only its pairwise compatibility.
    # Two schedules reaching the same positions have identical possible futures.
    goal = tuple(len(route) - 1 for route in routes)
    visited: set[tuple[int, ...]] = set()
    order: list[int] = []

    def search(positions: tuple[int, ...]) -> bool:
        if positions == goal:
            return True
        if positions in visited:
            return False
        if len(visited) == budget:
            raise RolloutError(limit_code)
        visited.add(positions)
        for index, position in enumerate(positions):
            if position == goal[index]:
                continue
            candidate = routes[index][position + 1]
            if any(
                other != index and not wire_compatible(candidate, routes[other][other_position])
                for other, other_position in enumerate(positions)
            ):
                continue
            following = positions[:index] + (position + 1,) + positions[index + 1:]
            order.append(index)
            if search(following):
                return True
            order.pop()
        return False

    if not search((0,) * len(routes)):
        raise RolloutError(no_order_code)
    return order, len(visited)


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


def validate_step_settings_backups(
    members: int, settings_backups: dict[int, int],
    step_settings_backups: dict[tuple[int, int], int], *,
    route_lengths: Sequence[int] | None = None,
) -> None:
    """Bind bounded declarations to exact transitions, never list offsets.

    Reopening first checks types and global bounds before file I/O, then checks
    actual route lengths from the pinned record before verifying any packages.
    A member uses either its legacy backup or individual step declarations.
    """
    if not isinstance(step_settings_backups, dict):
        raise RolloutError("invalid_recovery_policy")
    if len(step_settings_backups) > members * (MAX_ROUTE_IMAGES - 1):
        raise RolloutError("invalid_settings_backup_step")
    for identity, schema in step_settings_backups.items():
        if type(identity) is not tuple or len(identity) != 2:
            raise RolloutError("invalid_settings_backup_step")
        member, step = identity
        if type(member) is not int or not 1 <= member <= members:
            raise RolloutError("invalid_settings_backup_member")
        if (type(step) is not int or not 1 <= step < MAX_ROUTE_IMAGES
                or route_lengths is not None and step >= route_lengths[member - 1]):
            raise RolloutError("invalid_settings_backup_step", member)
        if type(schema) is not int or not 1 <= schema < 1 << 16:
            raise RolloutError("invalid_settings_backup_schema", member)
        if member in settings_backups:
            raise RolloutError("conflicting_settings_backup", member)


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
        backup = _check_recovery_step(member, current, target, allow_downgrade, backups.get(member))
        if backup is not None:
            restores[member] = backup
    return _serial_order(
        pairs, target_name="target", cycle_code="no_serial_recovery_order",
    ), restores


def _check_recovery_step(
    member: int, current: dict[str, Any], target: dict[str, Any],
    allow_downgrade: bool, backup: int | None,
) -> int | None:
    """Admit one actual change and return only its necessary settings restore."""
    _check_identity(member, current, target)
    if target["version"] == current["version"]:
        raise RolloutError("version_reused", member)
    if target["version"] < current["version"] and not allow_downgrade:
        raise RolloutError("downgrade_not_permitted", member)
    if target["security_version"] < current["security_version"]:
        raise RolloutError("below_security_floor", member)
    low, high = target["settings_read_min"], target["settings_schema"]
    if low <= current["settings_schema"] <= high:
        return None
    if backup is None or not low <= backup <= high:
        raise RolloutError("settings_incompatible", member)
    return backup


def recovery_migration_order(
    routes: list[list[dict[str, Any]]], *,
    allow_downgrade: bool = False, settings_backups: dict[int, int] | None = None,
    step_settings_backups: dict[tuple[int, int], int] | None = None,
) -> tuple[list[int], dict[tuple[int, int], int]]:
    """Interleave explicit recovery routes, admitting every intermediate release.

    Each occurrence of a member in the returned order advances its route by
    one release. Restore keys are (1-based member, 1-based transition within
    that route). A single-package route holds a member; adjacent releases must
    differ. Every transition uses the settings written by its predecessor,
    never the initial schema, and may not lower that predecessor's security
    version. Thus a bridge cannot waive a raised security floor. A member may
    retain one legacy backup schema or declare different schemas for exact
    transitions. Only necessary restores appear in the result; backup bytes,
    current validity and safe restoration remain external to this preflight.
    """
    validate_routes(routes)
    backups = {} if settings_backups is None else settings_backups
    step_backups = {} if step_settings_backups is None else step_settings_backups
    validate_recovery_policy(len(routes), allow_downgrade, backups)
    validate_step_settings_backups(
        len(routes), backups, step_backups, route_lengths=[len(route) for route in routes],
    )
    _check_group([(route[0], route[-1]) for route in routes], "target")
    restores = {}
    for member, route in enumerate(routes, 1):
        for step, (current, target) in enumerate(zip(route, route[1:]), 1):
            if len(routes) > 1 and "synchronized_groups" not in target["features"]:
                raise RolloutError("route_group_feature_missing", member)
            backup = _check_recovery_step(
                member, current, target, allow_downgrade,
                step_backups.get((member, step), backups.get(member)),
            )
            if backup is not None:
                restores[(member, step)] = backup
    return _route_order(
        routes, target_name="target", no_order_code="no_serial_recovery_order",
        limit_code="recovery_search_limit",
    ), restores
