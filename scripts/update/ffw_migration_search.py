"""Choose bounded forward compatibility routes from authenticated releases.

This module consumes package verifier receipts, not untrusted manifests. The
file-facing consumer must authenticate every supplied candidate, including
unused candidates, before calling it. Native device admission remains separate.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from itertools import combinations
from typing import Any

from ffw_rollout import (
    MAX_MEMBERS, MAX_MIGRATION_STATES, MAX_ROUTE_IMAGES, RolloutError,
    _check_group, _check_identity, _check_upgrade, _coupled_members,
    upgrade_order, wire_compatible,
)


MAX_BRIDGES_PER_MEMBER = 6
_MAX_HOPS = MAX_ROUTE_IMAGES - 1
_UNREACHABLE = _MAX_HOPS + MAX_BRIDGES_PER_MEMBER + 2


@dataclass(frozen=True)
class MigrationSelection:
    routes: list[list[dict[str, Any]]]
    order: list[int]
    # Includes queued and terminal states, not just expanded nodes. One shared
    # budget bounds all stored search labels across independent components.
    states_explored: int


def validate_discovery_inputs(members, bridges=None) -> None:
    """Check structural bounds before the caller opens any package files.

    Members and bridge values may contain paths or authenticated receipts. The
    raw bridge count is bounded before manifest deduplication or eligibility.
    """
    if type(members) not in (list, tuple) or not 1 <= len(members) <= MAX_MEMBERS:
        raise RolloutError("invalid_member_count")
    for member, pair in enumerate(members, 1):
        if type(pair) not in (list, tuple) or len(pair) != 2:
            raise RolloutError("invalid_member_pair", member)
    if bridges is None:
        return
    if type(bridges) is not dict:
        raise RolloutError("invalid_bridge_member")
    for member, candidates in bridges.items():
        if type(member) is not int or not 1 <= member <= len(members):
            raise RolloutError("invalid_bridge_member")
        if type(candidates) not in (list, tuple) or len(candidates) > MAX_BRIDGES_PER_MEMBER:
            raise RolloutError("invalid_bridge_count", member)


def _endpoints(members):
    """Fixed endpoints must be legal even if no bridge is selected."""
    _check_group(members, "candidate")
    for member, (current, target) in enumerate(members, 1):
        if current["manifest_sha256"] == target["manifest_sha256"]:
            continue
        try:
            _check_upgrade(member, current, target)
        except RolloutError as error:
            # A bridge can make an unreadable settings transition possible.
            # It cannot repair wrong identity or reverse a version/floor rise.
            if error.code != "settings_incompatible":
                raise
    for (a, (old_a, new_a)), (b, (old_b, new_b)) in combinations(enumerate(members, 1), 2):
        if not wire_compatible(old_a, old_b):
            raise RolloutError("current_group_wire_incompatible", a, b)
        if not wire_compatible(new_a, new_b):
            raise RolloutError("candidate_group_wire_incompatible", a, b)


def _pool(member, current, target, bridges, grouped):
    """Build a forward DAG and retain only nodes on bounded endpoint paths."""
    if current["manifest_sha256"] == target["manifest_sha256"]:
        return [current], [()], [0]
    unique = {}
    for candidate in bridges:
        if candidate["manifest_sha256"] in (current["manifest_sha256"], target["manifest_sha256"]):
            continue
        try:
            _check_identity(member, current, candidate)
        except RolloutError:
            continue
        if (not current["version"] < candidate["version"] < target["version"]
                or not current["security_version"] <= candidate["security_version"] <= target["security_version"]
                or grouped and "synchronized_groups" not in candidate["features"]):
            continue
        unique.setdefault(candidate["manifest_sha256"], candidate)
    choices = [current, *sorted(unique.values(), key=lambda row: (row["version"], row["manifest_sha256"])), target]
    edges = [[] for _ in choices]
    for before, old in enumerate(choices):
        for after in range(before + 1, len(choices)):
            try:
                _check_upgrade(member, old, choices[after])
            except RolloutError:
                continue
            edges[before].append(after)
    following = [_UNREACHABLE] * len(choices)
    following[-1] = 0
    for before in reversed(range(len(choices) - 1)):
        following[before] = min((following[after] + 1 for after in edges[before]), default=_UNREACHABLE)
    if following[0] > _MAX_HOPS:
        raise RolloutError("no_serial_migration_order")
    preceding = [_UNREACHABLE] * len(choices)
    preceding[0] = 0
    for before, successors in enumerate(edges):
        for after in successors:
            preceding[after] = min(preceding[after], preceding[before] + 1)
    retained = [index for index in range(len(choices)) if preceding[index] + following[index] <= _MAX_HOPS]
    remap = {original: compact for compact, original in enumerate(retained)}
    return ([choices[index] for index in retained],
            [tuple(remap[after] for after in edges[index] if after in remap) for index in retained],
            [following[index] for index in retained])


def _search_component(pools, edges, remaining_hops, budget):
    """Breadth-first search with exact hop-labelled group states.

    Same installed positions with different per-member hop counts can have
    different futures under the four-transition bound. They remain distinct
    labels. Forward versions make every transition acyclic; no retry or
    heuristic pruning changes reachability within the declared bounds.
    """
    goal = tuple(len(pool) - 1 for pool in pools)
    initial = ((0,) * len(pools), (0,) * len(pools))
    if initial[0] == goal:
        return [], 0
    if budget < 1:
        raise RolloutError("migration_search_limit")
    previous = {initial: None}
    pending = deque([initial])
    while pending:
        state = pending.popleft()
        positions, hops = state
        for member, position in enumerate(positions):
            if position == goal[member] or hops[member] == _MAX_HOPS:
                continue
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
                # Bound the entire discovered frontier before insertion. The
                # limit never silently converts an unfinished search to "no".
                if len(previous) == budget:
                    raise RolloutError("migration_search_limit")
                previous[next_state] = (state, member, following)
                if next_positions == goal:
                    moves = []
                    cursor = next_state
                    while previous[cursor] is not None:
                        cursor, selected, release = previous[cursor]
                        moves.append((selected, release))
                    return list(reversed(moves)), len(previous)
                pending.append(next_state)
    raise RolloutError("no_serial_migration_order")


def discover_migration(members, bridges=None) -> MigrationSelection:
    """Choose a shortest serial forward migration between fixed endpoints.

    All receipts, including unusable optional bridges, must already be verified.
    At most six bridge inputs per member and four actual transitions per member
    are considered. All intermediate group states retain bidirectional wire
    compatibility. Ties are deterministic regardless of bridge input order.

    Independent components have compatible releases in every cross-component
    combination, so their minimum-length schedules concatenate to a global
    minimum. An exhausted shared state budget leaves feasibility undetermined;
    neither it nor a proven no-path result exposes a partial migration.
    """
    validate_discovery_inputs(members, bridges)
    bridges = {} if bridges is None else bridges
    _endpoints(members)
    try:
        direct = upgrade_order(members)
    except RolloutError as error:
        if error.code not in ("settings_incompatible", "no_serial_upgrade_order"):
            raise
    else:
        # One transition per changed member is a proven global lower bound.
        return MigrationSelection([
            [current] if current["manifest_sha256"] == target["manifest_sha256"] else [current, target]
            for current, target in members
        ], direct, 0)
    prepared = [_pool(member, current, target, bridges.get(member, ()), len(members) > 1)
                for member, (current, target) in enumerate(members, 1)]
    pools = [row[0] for row in prepared]
    routes = [[pool[0]] for pool in pools]
    order, explored = [], 0
    for component in _coupled_members(pools):
        moves, used = _search_component(
            [pools[index] for index in component], [prepared[index][1] for index in component],
            [prepared[index][2] for index in component], MAX_MIGRATION_STATES - explored,
        )
        explored += used
        for local, release in moves:
            member = component[local]
            routes[member].append(pools[member][release])
            order.append(member + 1)
    return MigrationSelection(routes, order, explored)
