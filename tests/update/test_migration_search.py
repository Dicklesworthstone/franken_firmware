"""Independent route enumeration for automatic signed-bridge selection."""
from __future__ import annotations

import copy
import hashlib
import itertools
import json
from pathlib import Path
import random
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/update"))

import ffw_migration_search as search
from ffw_rollout import RolloutError


def release(version, wire=1, low=1, high=3, *, settings=1, read_min=1, security=1, **fields):
    row = {"profile_id": "synthetic-board", "hw_rev": "R1", "isa": "ppc32-be",
           "kernel_profile": "synthetic-kernel", "version": version, "security_version": security,
           "settings_schema": settings, "settings_read_min": read_min, "calibration_schema": 1,
           "wire_schema": wire, "wire_read_min": low, "wire_read_max": high,
           "features": ["synchronized_groups"], **fields}
    row["manifest_sha256"] = hashlib.sha256(json.dumps(row, sort_keys=True).encode()).hexdigest()
    return row


def can_install(before, after):
    """Policy oracle: deliberately no production admission/search helpers."""
    return (all(before[name] == after[name] for name in
                ("profile_id", "hw_rev", "isa", "kernel_profile", "calibration_schema"))
            and after["version"] > before["version"]
            and after["security_version"] >= before["security_version"]
            and after["settings_read_min"] <= before["settings_schema"] <= after["settings_schema"])


def playable(images):
    return all(reader["wire_read_min"] <= sender["wire_schema"] <= reader["wire_read_max"]
               for reader in images for sender in images)


def possible_order(routes, positions=None):
    """Exhaust every serial interleaving of already chosen complete routes."""
    positions = [0] * len(routes) if positions is None else positions
    if not playable([route[index] for route, index in zip(routes, positions)]):
        return False
    if all(index == len(route) - 1 for route, index in zip(routes, positions)):
        return True
    for member, position in enumerate(positions):
        if position + 1 < len(routes[member]):
            following = positions.copy()
            following[member] += 1
            if possible_order(routes, following):
                return True
    return False


def exhaustive_minimum(members, bridges):
    """Enumerate route permutations first, then every group interleaving.

    This does not search production's product graph or use its coupling,
    shortest-distance pruning, visited labels, budget, or BFS algorithm.
    """
    choices = []
    grouped = len(members) > 1
    for member, (current, target) in enumerate(members, 1):
        routes = []
        if current["manifest_sha256"] == target["manifest_sha256"]:
            routes = [(current,)]
        else:
            available = bridges.get(member, ())
            for count in range(min(len(available), 3) + 1):
                for intermediate in itertools.permutations(available, count):
                    route = (current, *intermediate, target)
                    if all(can_install(before, after) for before, after in zip(route, route[1:])):
                        routes.append(route)
        if grouped:
            routes = [route for route in routes if all("synchronized_groups" in image["features"] for image in route)]
        choices.append(routes)
    best = None
    for routes in itertools.product(*choices):
        moves = sum(len(route) - 1 for route in routes)
        if (best is None or moves < best) and possible_order(routes):
            best = moves
    return best


def bridge_deadlock():
    current = release(10, 1, 1, 1)
    target = release(30, 2, 2, 2)
    return [(current, target), (current, target)], {
        1: [release(20, 1, 1, 2)], 2: [release(20, 2, 1, 2)]}


class MigrationDiscoverySearchTests(unittest.TestCase):
    def assert_selection(self, members, bridges, selected):
        self.assertEqual(len(selected.routes), len(members))
        for member, ((current, target), route) in enumerate(zip(members, selected.routes), 1):
            self.assertEqual(route[0], current)
            self.assertEqual(route[-1]["manifest_sha256"], target["manifest_sha256"])
            self.assertLessEqual(len(route), 5)
            permitted = {image["manifest_sha256"] for image in (*members[member - 1], *bridges.get(member, ()))}
            self.assertTrue(all(image["manifest_sha256"] in permitted for image in route))
            self.assertTrue(all(can_install(before, after) for before, after in zip(route, route[1:])))
            if len(members) > 1:
                self.assertTrue(all("synchronized_groups" in image["features"] for image in route))
        positions = [0] * len(members)
        self.assertTrue(playable([route[0] for route in selected.routes]))
        for member in selected.order:
            self.assertIn(member, range(1, len(members) + 1))
            positions[member - 1] += 1
            self.assertLess(positions[member - 1], len(selected.routes[member - 1]))
            self.assertTrue(playable([route[index] for route, index in zip(selected.routes, positions)]))
        self.assertEqual(positions, [len(route) - 1 for route in selected.routes])
        self.assertLessEqual(selected.states_explored, search.MAX_MIGRATION_STATES)

    def test_discovers_and_interleaves_bridges_across_a_direct_deadlock(self):
        members, bridges = bridge_deadlock()
        original = copy.deepcopy((members, bridges))
        selected = search.discover_migration(members, bridges)
        self.assert_selection(members, bridges, selected)
        self.assertEqual(selected.order, [1, 2, 1, 2])
        self.assertEqual(selected.routes, [[members[index][0], bridges[index + 1][0], members[index][1]]
                                           for index in range(2)])
        self.assertEqual((members, bridges), original)

    def test_matches_independently_enumerated_minimum_routes_and_interleavings(self):
        rng = random.Random(281103)
        windows = [(wire, low, high) for wire, low, high in itertools.product(range(1, 4), repeat=3)
                   if low <= wire <= high]
        positives, negatives, bridged = 0, 0, 0
        for case in range(300):
            members, bridges = [], {}
            count = 2 if case < 240 else 3
            for member in range(1, count + 1):
                old = release(1, 1, 1, rng.choice((1, 2, 3)), security=1)
                schema = rng.randint(1, 4)
                target = release(5, 2, rng.choice((1, 2)), rng.choice((2, 3)),
                                 settings=schema, read_min=rng.randint(1, schema), security=3)
                if case % 13 == 0 and member == count:
                    target = old
                members.append((old, target))
                choices = []
                for version in ((2, 3) if count == 2 else (3,)):
                    schema = rng.randint(1, 4)
                    choices.append(release(version, *rng.choice(windows), settings=schema,
                                           read_min=rng.randint(1, schema), security=rng.randint(0, 4)))
                bridges[member] = choices
            expected = exhaustive_minimum(members, bridges)
            with self.subTest(case=case, minimum=expected):
                if expected is None:
                    negatives += 1
                    with self.assertRaises(RolloutError):
                        search.discover_migration(members, bridges)
                else:
                    positives += 1
                    selected = search.discover_migration(members, bridges)
                    self.assert_selection(members, bridges, selected)
                    self.assertEqual(len(selected.order), expected)
                    bridged += expected > sum(a["manifest_sha256"] != b["manifest_sha256"] for a, b in members)
        self.assertGreater(positives, 10)
        self.assertGreater(negatives, 10)
        self.assertGreater(bridged, 0)

    def test_shortest_route_skips_optional_but_valid_intermediate_releases(self):
        current = release(1, settings=1)
        target = release(6, settings=4, read_min=3)
        bridges = {1: [release(2, settings=2), release(3, settings=3, read_min=2),
                       release(4, settings=3, read_min=1)]}
        selected = search.discover_migration([(current, target)], bridges)
        self.assertEqual([image["version"] for image in selected.routes[0]], [1, 4, 6])
        self.assertEqual(len(selected.order), exhaustive_minimum([(current, target)], bridges))

    def test_direct_path_is_proven_shortest_without_spending_search_budget(self):
        members = [(release(1), release(8)) for _ in range(32)]
        bridges = {member: [release(version) for version in range(2, 8)] for member in range(1, 33)}
        with patch.object(search, "MAX_MIGRATION_STATES", 0):
            selected = search.discover_migration(members, bridges)
        self.assertEqual(selected.order, list(range(1, 33)))
        self.assertEqual(selected.states_explored, 0)
        self.assertTrue(all(len(route) == 2 for route in selected.routes))

    def test_ties_are_independent_of_bridge_input_order(self):
        current = release(1, settings=1)
        target = release(8, settings=3, read_min=2)
        candidates = [release(3, settings=2, security=security) for security in (0, 1)]
        candidates.extend((release(4, settings=2), release(2, settings=2), release(2, settings=2, high=4)))
        expected = search.discover_migration([(current, target)], {1: candidates})
        for order in itertools.permutations(candidates):
            with self.subTest(order=[image["manifest_sha256"][:5] for image in order]):
                self.assertEqual(search.discover_migration([(current, target)], {1: order}), expected)
        self.assertEqual(expected.routes[0][1], min(candidates[-2:], key=lambda image: image["manifest_sha256"]))

    def test_optional_unusable_releases_do_not_veto_a_valid_bridge(self):
        current, target = release(1), release(8, settings=3, read_min=2)
        usable = release(3, settings=2)
        bridges = {1: [release(2, settings=2, profile_id="other-board"),
                       release(9, settings=2), release(2, settings=2, security=2),
                       release(4, settings=2, security=0), usable, usable]}
        selected = search.discover_migration([(current, target)], bridges)
        self.assertEqual(selected.routes, [[current, usable, target]])

    def test_intermediate_group_feature_is_required_and_held_members_never_move(self):
        current = release(10, 1, 1, 2)
        target = release(30, 2, 1, 2, settings=3, read_min=2)
        members = [(current, target)] * 2
        bridges = {1: [release(20, 1, 1, 2, settings=2)],
                   2: [release(20, 2, 1, 2, settings=2)]}
        held = release(1, 1, 1, 2)
        members.append((held, held))
        bridges[3] = [release(2, 2, 1, 2)]
        selected = search.discover_migration(members, bridges)
        self.assert_selection(members, bridges, selected)
        self.assertEqual(selected.routes[2], [held])
        self.assertNotIn(3, selected.order)
        bridges[1] = [release(20, 1, 1, 2, settings=2, features=[])]
        with self.assertRaisesRegex(RolloutError, "no_serial_migration_order"):
            search.discover_migration(members, bridges)

    def test_fixed_endpoint_policy_errors_are_not_hidden_by_candidates(self):
        current = release(5, settings=2, security=3)
        target = release(9, settings=4, security=4)
        for fields, reason in (
            ({"profile_id": "wrong-board"}, "wrong_board"),
            ({"hw_rev": "R9"}, "hardware_revision_mismatch"),
            ({"isa": "mips32r2-be"}, "isa_mismatch"),
            ({"kernel_profile": "other"}, "kernel_profile_mismatch"),
            ({"calibration_schema": 2}, "calibration_schema_mismatch"),
            ({"version": 5}, "version_reused"),
            ({"version": 4}, "downgrade_not_permitted"),
            ({"security_version": 2}, "below_security_floor"),
        ):
            with self.subTest(reason=reason), self.assertRaises(RolloutError) as caught:
                search.discover_migration([(current, {**target, **fields})], {1: [release(7)]})
            self.assertEqual((caught.exception.code, caught.exception.members), (reason, (1,)))

    def test_endpoint_group_features_and_wire_compatibility_are_required(self):
        current, target = release(1), release(4)
        for members, reason in (
            ([(dict(current, features=[]), target), (current, target)], "current_group_feature_missing"),
            ([(current, dict(target, features=[])), (current, target)], "candidate_group_feature_missing"),
            ([(release(1, 1, 1, 1), target), (release(1, 2, 2, 2), target)], "current_group_wire_incompatible"),
            ([(current, release(4, 1, 1, 1)), (current, release(4, 2, 2, 2))], "candidate_group_wire_incompatible"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(RolloutError, reason):
                search.discover_migration(members)

    def test_settings_reads_each_predecessor_and_enforces_four_transitions(self):
        chain = [release(version, settings=version, read_min=max(1, version - 1)) for version in range(1, 7)]
        selected = search.discover_migration([(chain[0], chain[4])], {1: chain[1:4]})
        self.assertEqual(selected.routes, [chain[:5]])
        self.assertEqual(selected.order, [1, 1, 1, 1])
        with self.assertRaisesRegex(RolloutError, "no_serial_migration_order"):
            search.discover_migration([(chain[0], chain[5])], {1: chain[1:5]})

    def test_security_floor_cannot_rise_then_fall_through_a_bridge(self):
        current, target = release(1, security=2), release(5, settings=3, read_min=2, security=3)
        with self.assertRaisesRegex(RolloutError, "no_serial_migration_order"):
            search.discover_migration([(current, target)], {1: [release(3, settings=2, security=4)]})
        selected = search.discover_migration([(current, target)], {1: [release(3, settings=2, security=3)]})
        self.assertEqual(len(selected.order), 2)

    def test_same_installed_positions_keep_distinct_per_member_hop_budgets(self):
        members = [
            (release(1, 1, 1, 2), release(7, 3, 3, 3, settings=5, read_min=4)),
            (release(1, 1, 1, 2), release(3, 3, 1, 3)),
        ]
        bridges = {
            1: [release(2, 1, 1, 3), release(3, 3, 1, 3, settings=2),
                release(4, 4, 1, 4, settings=4, read_min=2),
                release(5, 3, 3, 3, settings=3, read_min=2),
                release(6, 3, 3, 3, settings=4, read_min=3)],
            2: [release(2, 1, 1, 3)],
        }
        # Both members can reach v3 after three global moves: A used two
        # upgrades and B one, or A one and B two. Only the latter can finish
        # within four upgrades/member. A's v4 is a shorter settings path in
        # isolation, but its wire schema is incompatible with every B release;
        # v5 requires B already at v3. Position-only deduplication therefore
        # loses the valid later label and incorrectly reports no path.
        selected = search.discover_migration(members, bridges)
        self.assert_selection(members, bridges, selected)
        self.assertEqual([[image["version"] for image in route] for route in selected.routes],
                         [[1, 3, 5, 6, 7], [1, 2, 3]])
        self.assertEqual(selected.order, [2, 1, 2, 1, 1, 1])
        self.assertEqual(len(selected.order), exhaustive_minimum(members, bridges))

    def test_independent_components_share_one_budget_and_avoid_product_explosion(self):
        chain = [release(version, settings=version, read_min=max(1, version - 1)) for version in range(1, 6)]
        members = [(chain[0], chain[-1])] * 32
        bridges = {member: chain[1:-1] for member in range(1, 33)}
        with patch.object(search, "MAX_MIGRATION_STATES", 160):
            selected = search.discover_migration(members, bridges)
            self.assert_selection(members, bridges, selected)
        self.assertEqual((len(selected.order), selected.states_explored), (128, 160))
        with patch.object(search, "MAX_MIGRATION_STATES", 159):
            with self.assertRaisesRegex(RolloutError, "migration_search_limit"):
                search.discover_migration(members, bridges)

    def test_frontier_budget_counts_terminal_state_and_exhaustion_is_not_no_path(self):
        members, bridges = bridge_deadlock()
        with patch.object(search, "MAX_MIGRATION_STATES", 4):
            with self.assertRaisesRegex(RolloutError, "migration_search_limit"):
                search.discover_migration(members, bridges)
        with patch.object(search, "MAX_MIGRATION_STATES", 5):
            selected = search.discover_migration(members, bridges)
            self.assertEqual(selected.states_explored, 5)
        # The same incompatible direct endpoints, with no bridge, have no
        # reachable successor. One state proves no path without exhausting it.
        with patch.object(search, "MAX_MIGRATION_STATES", 1):
            with self.assertRaisesRegex(RolloutError, "^no_serial_migration_order$"):
                search.discover_migration(members)

    def test_all_held_members_need_no_search_or_unrequested_changes(self):
        current = release(1)
        selected = search.discover_migration([(current, current)] * 32,
                                            {member: [release(2)] for member in range(1, 33)})
        self.assertEqual((selected.order, selected.states_explored), ([], 0))
        self.assertEqual(selected.routes, [[current]] * 32)

    def test_structural_limits_precede_receipt_or_file_access(self):
        good = [("unopened-current", "unopened-target")]
        cases = [([], None, "invalid_member_count"), (good * 33, None, "invalid_member_count"),
                 ([[]], None, "invalid_member_pair"), (["pair"], None, "invalid_member_pair"),
                 (good, [], "invalid_bridge_member"), (good, {0: []}, "invalid_bridge_member"),
                 (good, {True: []}, "invalid_bridge_member"), (good, {2: []}, "invalid_bridge_member"),
                 (good, {"1": []}, "invalid_bridge_member"), (good, {1: "path"}, "invalid_bridge_count"),
                 (good, {1: ["unopened"] * 7}, "invalid_bridge_count")]
        for members, bridges, reason in cases:
            with self.subTest(reason=reason), self.assertRaisesRegex(RolloutError, reason):
                search.discover_migration(members, bridges)
        search.validate_discovery_inputs(tuple(good), {1: ("unopened",) * 6})


if __name__ == "__main__":
    unittest.main()
