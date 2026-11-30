"""Serial update order for a group of authenticated U02 package pairs."""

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


def _check_upgrade(member: int, old: dict[str, Any], new: dict[str, Any]) -> None:
    for field, reason in (
        ("profile_id", "wrong_board"), ("hw_rev", "hardware_revision_mismatch"),
        ("isa", "isa_mismatch"), ("kernel_profile", "kernel_profile_mismatch"),
        ("calibration_schema", "calibration_schema_mismatch"),
    ):
        if old[field] != new[field]:
            raise RolloutError(reason, member)
    if new["version"] == old["version"]:
        raise RolloutError("version_reused", member)
    if new["version"] < old["version"]:
        raise RolloutError("downgrade_not_permitted", member)
    if new["security_version"] < old["security_version"]:
        raise RolloutError("below_security_floor", member)
    if not new["settings_read_min"] <= old["settings_schema"] <= new["settings_schema"]:
        raise RolloutError("settings_incompatible", member)


def upgrade_order(pairs: list[tuple[dict[str, Any], dict[str, Any]]]) -> list[int]:
    """Return 1-based member positions. Identical manifests remain in the group."""
    if not 1 <= len(pairs) <= MAX_MEMBERS:
        raise RolloutError("invalid_member_count")
    graph: TopologicalSorter[int] = TopologicalSorter()
    for member, (old, new) in enumerate(pairs, start=1):
        if len(pairs) > 1:
            if "synchronized_groups" not in old["features"]:
                raise RolloutError("current_group_feature_missing", member)
            if "synchronized_groups" not in new["features"]:
                raise RolloutError("candidate_group_feature_missing", member)
        if old["manifest_sha256"] != new["manifest_sha256"]:
            _check_upgrade(member, old, new)
            graph.add(member)
    for (a, (old_a, new_a)), (b, (old_b, new_b)) in combinations(enumerate(pairs, 1), 2):
        if not wire_compatible(old_a, old_b):
            raise RolloutError("current_group_wire_incompatible", a, b)
        if not wire_compatible(new_a, new_b):
            raise RolloutError("candidate_group_wire_incompatible", a, b)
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
        raise RolloutError("no_serial_upgrade_order", *error.args[1][:-1]) from None
