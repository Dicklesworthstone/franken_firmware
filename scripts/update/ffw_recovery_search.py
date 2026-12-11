"""Discover bounded recovery routes from already authenticated U02 releases.

The file-facing caller must verify every supplied package, including unused
bridges. This search neither authenticates receipts nor changes device state.
Every transition uses the existing recovery policy; consent permits release
downgrades but never a decrease in security version or a change of identity.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from itertools import combinations
from typing import Any

from ffw_migration_search import MAX_BRIDGES_PER_MEMBER, validate_discovery_inputs
from ffw_rollout import (
    MAX_MIGRATION_STATES, MAX_ROUTE_IMAGES, RolloutError,
    _check_group, _check_identity, _check_recovery_step, _coupled_members,
    recovery_order, validate_recovery_policy, wire_compatible,
)


_MAX_HOPS = MAX_ROUTE_IMAGES - 1
_UNREACHABLE = _MAX_HOPS + MAX_BRIDGES_PER_MEMBER + 2


@dataclass(frozen=True)
class RecoverySelection:
    routes: list[list[dict[str, Any]]]
    order: list[int]
    # Original member position and transition within its selected route.
    restores: dict[tuple[int, int], int]
    # All admitted labels, including queued and terminal states. One budget
    # covers every interacting component; a direct solution needs no search.
    states_explored: int


def validate_recovery_inputs(
    members, bridges=None, *, allow_downgrade=False, settings_backups=None,
) -> None:
    """Check pool and policy bounds before the caller opens package files."""
    validate_discovery_inputs(members, bridges)
    validate_recovery_policy(
        len(members), allow_downgrade, {} if settings_backups is None else settings_backups,
    )


def _endpoints(members, allow_downgrade):
    _check_group(members, "target")
    for member, (current, target) in enumerate(members, 1):
        if current["manifest_sha256"] == target["manifest_sha256"]:
            continue
        _check_identity(member, current, target)
        if not allow_downgrade:
            if target["version"] == current["version"]:
                raise RolloutError("version_reused", member)
            if target["version"] < current["version"]:
                raise RolloutError("downgrade_not_permitted", member)
        if target["security_version"] < current["security_version"]:
            raise RolloutError("below_security_floor", member)
        # Settings and equal endpoint versions can be repaired by intermediate
        # releases. Only adjacent transitions are subject to version_reused.
    for (a, (old_a, new_a)), (b, (old_b, new_b)) in combinations(enumerate(members, 1), 2):
        if not wire_compatible(old_a, old_b):
            raise RolloutError("current_group_wire_incompatible", a, b)
        if not wire_compatible(new_a, new_b):
            raise RolloutError("target_group_wire_incompatible", a, b)


def _distances(edges, start):
    """Exact local distances also work when recovery edges form cycles."""
    distance = [_UNREACHABLE] * len(edges)
    distance[start] = 0
    pending = deque([start])
    while pending:
        before = pending.popleft()
        for after in edges[before]:
            if distance[after] == _UNREACHABLE:
                distance[after] = distance[before] + 1
                pending.append(after)
    return distance


def _pool(member, current, target, bridges, grouped, allow_downgrade, backup):
    if current["manifest_sha256"] == target["manifest_sha256"]:
        # Holding a member is explicit. Optional packages cannot move it.
        return [current], [()], [0]
    unique = {}
    for candidate in bridges:
        if candidate["manifest_sha256"] in (current["manifest_sha256"], target["manifest_sha256"]):
            continue
        try:
            _check_identity(member, current, candidate)
        except RolloutError:
            continue
        if (not current["security_version"] <= candidate["security_version"] <= target["security_version"]
                or grouped and "synchronized_groups" not in candidate["features"]):
            continue
        unique.setdefault(candidate["manifest_sha256"], candidate)
    choices = [current, *sorted(unique.values(), key=lambda row: (row["version"], row["manifest_sha256"])), target]
    edges = [[] for _ in choices]
    reverse = [[] for _ in choices]
    for before, old in enumerate(choices):
        for after, new in enumerate(choices):
            if before == after:
                continue
            try:
                _check_recovery_step(member, old, new, allow_downgrade, backup)
            except RolloutError:
                continue
            edges[before].append(after)
            reverse[after].append(before)
    preceding = _distances(edges, 0)
    following = _distances(reverse, len(choices) - 1)
    if following[0] > _MAX_HOPS:
        raise RolloutError("no_serial_recovery_order")
    # These are necessary exact distance bounds, not a simple-path heuristic:
    # repeated releases and cycles remain available within four transitions.
    retained = [index for index in range(len(choices)) if preceding[index] + following[index] <= _MAX_HOPS]
    remap = {original: compact for compact, original in enumerate(retained)}
    return ([choices[index] for index in retained],
            [tuple(remap[after] for after in edges[index] if after in remap) for index in retained],
            [following[index] for index in retained])


def _search_component(pools, edges, remaining_hops, budget):
    goal = tuple(len(pool) - 1 for pool in pools)
    initial = ((0,) * len(pools), (0,) * len(pools))
    if initial[0] == goal:
        return [], 0
    if budget < 1:
        raise RolloutError("recovery_search_limit")
    previous = {initial: None}
    pending = deque([initial])
    while pending:
        state = pending.popleft()
        positions, hops = state
        for member, position in enumerate(positions):
            if hops[member] == _MAX_HOPS:
                continue
            # A changed member may temporarily leave its final release to let
            # a peer cross a wire transition, then return before the group goal.
            for following in edges[member][position]:
                next_hops = hops[member] + 1
                if next_hops + remaining_hops[member][following] > _MAX_HOPS:
                    continue
                candidate = pools[member][following]
                if any(other != member and not wire_compatible(candidate, pools[other][other_position])
                       for other, other_position in enumerate(positions)):
                    continue
                next_positions = positions[:member] + (following,) + positions[member + 1:]
                next_counts = hops[:member] + (next_hops,) + hops[member + 1:]
                next_state = (next_positions, next_counts)
                if next_state in previous:
                    continue
                if len(previous) == budget:
                    raise RolloutError("recovery_search_limit")
                previous[next_state] = (state, member, following)
                if next_positions == goal:
                    moves = []
                    cursor = next_state
                    while previous[cursor] is not None:
                        cursor, selected, release = previous[cursor]
                        moves.append((selected, release))
                    return list(reversed(moves)), len(previous)
                pending.append(next_state)
    raise RolloutError("no_serial_recovery_order")


def discover_recovery(
    members, bridges=None, *, allow_downgrade=False, settings_backups=None,
) -> RecoverySelection:
    """Choose a shortest complete serial recovery within explicit finite inputs.

    Each member has fixed current/target releases and at most six optional
    bridges. At most four transitions per member are admitted. Release versions
    may increase or, with explicit consent, decrease. Security versions never
    decrease, and every group state retains mutual wire compatibility.

    Labels include both installed positions and each member's used transitions:
    the same images reached with different hop budgets have different futures.
    All queued labels share one bounded budget across independent components.
    Such components are compatible at every combination of their retained
    releases, so concatenating their shortest schedules is globally shortest.
    """
    validate_recovery_inputs(
        members, bridges, allow_downgrade=allow_downgrade, settings_backups=settings_backups,
    )
    bridges = {} if bridges is None else bridges
    backups = {} if settings_backups is None else settings_backups
    _endpoints(members, allow_downgrade)
    try:
        direct, restores = recovery_order(members, allow_downgrade=allow_downgrade, settings_backups=backups)
    except RolloutError as error:
        if error.code not in ("settings_incompatible", "version_reused", "no_serial_recovery_order"):
            raise
    else:
        return RecoverySelection([
            [current] if current["manifest_sha256"] == target["manifest_sha256"] else [current, target]
            for current, target in members
        ], direct, {(member, 1): schema for member, schema in restores.items()}, 0)
    prepared = [
        _pool(member, current, target, bridges.get(member, ()), len(members) > 1,
              allow_downgrade, backups.get(member))
        for member, (current, target) in enumerate(members, 1)
    ]
    pools = [row[0] for row in prepared]
    routes = [[pool[0]] for pool in pools]
    order, restores, explored = [], {}, 0
    for component in _coupled_members(pools):
        moves, used = _search_component(
            [pools[index] for index in component], [prepared[index][1] for index in component],
            [prepared[index][2] for index in component], MAX_MIGRATION_STATES - explored,
        )
        explored += used
        for local, release in moves:
            member = component[local]
            route, candidate = routes[member], pools[member][release]
            backup = _check_recovery_step(member + 1, route[-1], candidate, allow_downgrade, backups.get(member + 1))
            if backup is not None:
                restores[(member + 1, len(route))] = backup
            route.append(candidate)
            order.append(member + 1)
    return RecoverySelection(routes, order, restores, explored)
