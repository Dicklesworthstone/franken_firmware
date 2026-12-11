"""Independent finite-walk oracle for signed recovery bridge selection.

These are synthetic verifier receipts. The file-facing suite separately owns
signature and payload checks; no package is executed or installed here.
"""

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

import ffw_recovery_search as search
from ffw_rollout import RolloutError, recovery_migration_order


def release(version, wire=(1, 1, 3), *, settings=1, read_min=1, security=1, **fields):
    row = {
        "profile_id": "synthetic-board", "hw_rev": "R1", "isa": "ppc32-be",
        "kernel_profile": "synthetic-kernel", "version": version, "security_version": security,
        "settings_schema": settings, "settings_read_min": read_min, "calibration_schema": 1,
        "wire_schema": wire[0], "wire_read_min": wire[1], "wire_read_max": wire[2],
        "features": ["synchronized_groups"], **fields,
    }
    row["manifest_sha256"] = hashlib.sha256(json.dumps(row, sort_keys=True).encode()).hexdigest()
    return row


def edge(before, after, consent, backup):
    """Independent adjacent policy: returns (permitted, required restoration)."""
    if (any(before[field] != after[field] for field in
            ("profile_id", "hw_rev", "isa", "kernel_profile", "calibration_schema"))
            or before["version"] == after["version"]
            or after["version"] < before["version"] and not consent
            or after["security_version"] < before["security_version"]):
        return False, None
    readable = range(after["settings_read_min"], after["settings_schema"] + 1)
    if before["settings_schema"] in readable:
        return True, None
    if backup in readable:
        return True, backup
    return False, None


def playable(images):
    return all(reader["wire_read_min"] <= sender["wire_schema"] <= reader["wire_read_max"]
               for reader in images for sender in images)


def walks(current, target, bridges, consent, backup, grouped):
    """Enumerate complete walks, including repeated start and target releases."""
    if current["manifest_sha256"] == target["manifest_sha256"]:
        return [(current,)]
    pool = {image["manifest_sha256"]: image for image in (current, *bridges, target)}
    found = []

    def visit(route):
        if route[-1]["manifest_sha256"] == target["manifest_sha256"]:
            found.append(tuple(route))
        if len(route) == 5:
            return
        for candidate in pool.values():
            if grouped and "synchronized_groups" not in candidate["features"]:
                continue
            if edge(route[-1], candidate, consent, backup)[0]:
                visit([*route, candidate])

    visit([current])
    return found


def possible_order(routes):
    """Try every complete interleaving of fixed walks, independently of BFS."""
    failed = set()

    def visit(positions):
        if positions in failed or not playable([route[index] for route, index in zip(routes, positions)]):
            return False
        if all(index + 1 == len(route) for route, index in zip(routes, positions)):
            return True
        for member, index in enumerate(positions):
            if index + 1 < len(routes[member]):
                following = list(positions)
                following[member] += 1
                if visit(tuple(following)):
                    return True
        failed.add(positions)
        return False

    return visit((0,) * len(routes))


def exhaustive_minimum(members, bridges, consent=True, backups=None):
    backups = {} if backups is None else backups
    if not playable([before for before, _after in members]) or not playable([after for _before, after in members]):
        return None
    grouped = len(members) > 1
    if grouped and any("synchronized_groups" not in image["features"] for pair in members for image in pair):
        return None
    choices = [walks(current, target, bridges.get(member, ()), consent, backups.get(member), grouped)
               for member, (current, target) in enumerate(members, 1)]
    best = None
    for routes in itertools.product(*choices):
        count = sum(len(route) - 1 for route in routes)
        if (best is None or count < best) and possible_order(routes):
            best = count
    return best


def wire_transition():
    current = release(30, (2, 2, 2))
    target = release(10, (1, 1, 1))
    return [(current, target), (current, target)], {
        1: [release(20, (2, 1, 2))], 2: [release(20, (1, 1, 2))],
    }


class RecoveryDiscoverySearchTests(unittest.TestCase):
    def discover(self, members, bridges=None, **options):
        options.setdefault("allow_downgrade", True)
        return search.discover_recovery(members, bridges, **options)

    def assert_selection(self, members, bridges, selected, *, consent=True, backups=None):
        backups = {} if backups is None else backups
        self.assertEqual(len(selected.routes), len(members))
        expected_restores = {}
        for member, ((current, target), route) in enumerate(zip(members, selected.routes), 1):
            self.assertEqual(route[0], current)
            self.assertEqual(route[-1], target)
            self.assertLessEqual(len(route), 5)
            allowed = {image["manifest_sha256"] for image in (current, target, *bridges.get(member, ()))}
            self.assertTrue(all(image["manifest_sha256"] in allowed for image in route))
            if current["manifest_sha256"] == target["manifest_sha256"]:
                self.assertEqual(route, [current])
            if len(members) > 1:
                self.assertTrue(all("synchronized_groups" in image["features"] for image in route))
            for step, (before, after) in enumerate(zip(route, route[1:]), 1):
                permitted, restore = edge(before, after, consent, backups.get(member))
                self.assertTrue(permitted)
                if restore is not None:
                    expected_restores[(member, step)] = restore
        self.assertEqual(selected.restores, expected_restores)
        positions = [0] * len(members)
        self.assertTrue(playable([route[0] for route in selected.routes]))
        for member in selected.order:
            self.assertIn(member, range(1, len(members) + 1))
            positions[member - 1] += 1
            self.assertLess(positions[member - 1], len(selected.routes[member - 1]))
            self.assertTrue(playable([route[index] for route, index in zip(selected.routes, positions)]))
        self.assertEqual(positions, [len(route) - 1 for route in selected.routes])
        self.assertLessEqual(selected.states_explored, search.MAX_MIGRATION_STATES)
        # The existing explicit-route consumer must also admit the chosen
        # transitions. It may choose a different but equally valid interleaving.
        order, restores = recovery_migration_order(
            selected.routes, allow_downgrade=consent, settings_backups=backups,
        )
        self.assertEqual(restores, expected_restores)
        self.assertEqual(len(order), len(selected.order))

    def test_discovers_required_recovery_bridges_for_a_mixed_isa_group(self):
        members, bridges = wire_transition()
        members[1] = tuple(release(image["version"],
                                  (image["wire_schema"], image["wire_read_min"], image["wire_read_max"]),
                                  isa="mips32r2-be") for image in members[1])
        bridges[2] = [release(20, (1, 1, 2), isa="mips32r2-be")]
        original = copy.deepcopy((members, bridges))
        selected = self.discover(members, bridges)
        self.assert_selection(members, bridges, selected)
        self.assertEqual(selected.order, [1, 2, 1, 2])
        self.assertEqual(len(selected.order), exhaustive_minimum(members, bridges))
        self.assertEqual((members, bridges), original)

    def test_direct_recovery_is_a_global_minimum_with_no_search_budget(self):
        current = release(30, settings=5)
        target = release(10, settings=2, read_min=2)
        with patch.object(search, "MAX_MIGRATION_STATES", 0):
            selected = self.discover([(current, target), (current, current)], settings_backups={1: 2})
        self.assertEqual(selected.routes, [[current, target], [current]])
        self.assertEqual((selected.order, selected.restores, selected.states_explored), ([1], {(1, 1): 2}, 0))

    def test_backup_is_not_restored_when_predecessor_settings_are_readable(self):
        current, target = release(3, settings=2), release(2, settings=3, read_min=1)
        selected = self.discover([(current, target)], settings_backups={1: 1})
        self.assertEqual((selected.order, selected.restores), ([1], {}))

    def test_independent_exhaustive_walks_agree_on_feasibility_and_minimum(self):
        rng = random.Random(41270611)
        windows = [(wire, low, high) for low in range(1, 4) for high in range(low, 4)
                   for wire in range(low, high + 1)]
        positive, negative, bridged = 0, 0, 0
        for case in range(160):
            members, bridges, backups = [], {}, {}
            count = 2 if case < 140 else 3
            consent = case % 5 != 0
            for member in range(1, count + 1):
                current = release(3, (2, 1, rng.choice((2, 3))), settings=rng.randint(1, 3))
                schema = rng.randint(1, 3)
                target = release(5 if not consent else 1, (1, 1, rng.choice((2, 3))),
                                 settings=schema, read_min=rng.randint(1, schema))
                if case % 11 == 0 and member == count:
                    target = current
                members.append((current, target))
                schema = rng.randint(1, 3)
                bridges[member] = [release(4 if not consent else 2, rng.choice(windows),
                                           settings=schema, read_min=rng.randint(1, schema))]
                if case % 3 == 0:
                    backups[member] = rng.randint(1, 3)
            expected = exhaustive_minimum(members, bridges, consent, backups)
            with self.subTest(case=case, minimum=expected):
                if expected is None:
                    negative += 1
                    with self.assertRaises(RolloutError):
                        self.discover(members, bridges, allow_downgrade=consent, settings_backups=backups)
                else:
                    positive += 1
                    selected = self.discover(members, bridges, allow_downgrade=consent, settings_backups=backups)
                    self.assert_selection(members, bridges, selected, consent=consent, backups=backups)
                    self.assertEqual(len(selected.order), expected)
                    bridged += expected > sum(before != after for before, after in members)
        self.assertGreater(positive, 10)
        self.assertGreater(negative, 10)
        self.assertGreater(bridged, 0)

    def test_reached_target_can_be_left_and_revisited_until_whole_group_completes(self):
        members = [
            (release(30, (1, 1, 1)), release(10, (2, 1, 2))),
            (release(30, (1, 1, 2)), release(10, (2, 1, 3), settings=4, read_min=3)),
        ]
        bridges = {
            1: [release(20, (3, 1, 3))],
            2: [release(20, (2, 1, 3), settings=2),
                release(19, (3, 2, 3), settings=3, read_min=2)],
        }
        selected = self.discover(members, bridges)
        self.assert_selection(members, bridges, selected)
        self.assertEqual([[image["version"] for image in route] for route in selected.routes],
                         [[30, 10, 20, 10], [30, 20, 19, 10]])
        self.assertEqual(selected.order, [1, 2, 1, 2, 2, 1])
        self.assertEqual(len(selected.order), exhaustive_minimum(members, bridges))

    def test_equal_endpoint_versions_can_use_a_distinct_intermediate_version(self):
        current, target = release(3, settings=1), release(3, settings=3, read_min=2)
        bridge = release(2, settings=2)
        selected = self.discover([(current, target)], {1: [bridge]})
        self.assertEqual(selected.routes, [[current, bridge, target]])
        self.assert_selection([(current, target)], {1: [bridge]}, selected)
        with self.assertRaisesRegex(RolloutError, "^version_reused$"):
            self.discover([(current, target)], {1: [bridge]}, allow_downgrade=False)

    def test_bridge_versions_can_fall_outside_the_endpoint_interval(self):
        for current_version, bridge_version, target_version in ((5, 12, 10), (10, 1, 5)):
            with self.subTest(versions=(current_version, bridge_version, target_version)):
                current = release(current_version, settings=1)
                target = release(target_version, settings=3, read_min=2)
                bridge = release(bridge_version, settings=2)
                selected = self.discover([(current, target)], {1: [bridge]})
                self.assertEqual(selected.routes, [[current, bridge, target]])
                self.assert_selection([(current, target)], {1: [bridge]}, selected)
        with self.assertRaisesRegex(RolloutError, "^no_serial_recovery_order$"):
            self.discover([(release(5), release(10, settings=3, read_min=2))],
                          {1: [release(12, settings=2)]}, allow_downgrade=False)

    def test_settings_restores_name_selected_member_steps_and_prefer_current_values(self):
        current = release(30, (2, 2, 2), settings=5)
        target = release(10, (1, 1, 1), settings=3, read_min=2)
        members = [(current, target), (current, target)]
        bridges = {1: [release(20, (2, 1, 2), settings=2, read_min=2)],
                   2: [release(20, (1, 1, 2), settings=2, read_min=2)]}
        selected = self.discover(members, bridges, settings_backups={1: 2, 2: 2})
        self.assert_selection(members, bridges, selected, backups={1: 2, 2: 2})
        self.assertEqual(selected.restores, {(1, 1): 2, (2, 1): 2})
        self.assertEqual(selected.order, [1, 2, 1, 2])
        with self.assertRaisesRegex(RolloutError, "^no_serial_recovery_order$"):
            self.discover(members, bridges, settings_backups={1: 2})

    def test_ties_and_duplicate_bridges_are_independent_of_argument_order(self):
        current, target = release(30, settings=1), release(10, settings=3, read_min=2)
        choices = [release(version, settings=2) for version in (19, 20, 21)]
        choices.append(choices[0])
        expected = self.discover([(current, target)], {1: choices})
        for permutation in itertools.permutations(choices):
            self.assertEqual(self.discover([(current, target)], {1: permutation}), expected)
        self.assertEqual(expected.routes[0][1], choices[0])

    def test_unusable_optional_releases_do_not_block_an_eligible_bridge(self):
        current, target = release(30, settings=1, security=2), release(10, settings=3, read_min=2, security=3)
        good = release(20, settings=2, security=3)
        choices = [release(19, settings=2, profile_id="other"),
                   release(21, settings=2, security=1), release(22, settings=2, security=4), good, good]
        selected = self.discover([(current, target)], {1: choices})
        self.assertEqual(selected.routes, [[current, good, target]])
        with self.assertRaisesRegex(RolloutError, "^no_serial_recovery_order$"):
            self.discover([(current, target)], {1: choices[:3]})

    def test_held_members_never_move_and_every_intermediate_requires_group_support(self):
        members, bridges = wire_transition()
        held = release(1, (1, 1, 2))
        members.append((held, held))
        bridges[3] = [release(2, (2, 1, 2))]
        # The held peer must be compatible with both fixed group endpoints.
        members[0] = (release(30, (2, 1, 2)), members[0][1])
        members[1] = (release(30, (2, 1, 2)), members[1][1])
        selected = self.discover(members, bridges)
        self.assert_selection(members, bridges, selected)
        self.assertEqual(selected.routes[2], [held])
        self.assertNotIn(3, selected.order)
        members, bridges = wire_transition()
        bridges[1] = [release(20, (2, 1, 2), features=[])]
        with self.assertRaisesRegex(RolloutError, "^no_serial_recovery_order$"):
            self.discover(members, bridges)

    def test_fixed_endpoint_identity_security_and_consent_errors_stay_precise(self):
        current, target = release(30, security=3), release(10, security=4)
        for fields, reason in (
            ({"profile_id": "other"}, "wrong_board"), ({"hw_rev": "R9"}, "hardware_revision_mismatch"),
            ({"isa": "mips32r2-be"}, "isa_mismatch"), ({"kernel_profile": "other"}, "kernel_profile_mismatch"),
            ({"calibration_schema": 2}, "calibration_schema_mismatch"),
            ({"security_version": 2}, "below_security_floor"),
        ):
            with self.subTest(reason=reason), self.assertRaises(RolloutError) as caught:
                self.discover([(current, {**target, **fields})], {1: [release(20)]})
            self.assertEqual((caught.exception.code, caught.exception.members), (reason, (1,)))
        with self.assertRaisesRegex(RolloutError, "^downgrade_not_permitted$"):
            search.discover_recovery([(current, target)], {1: [release(20)]})

    def test_initial_final_and_missing_group_capability_have_distinct_failures(self):
        current, target = release(30), release(10)
        for members, reason in (
            ([(dict(current, features=[]), target), (current, target)], "current_group_feature_missing"),
            ([(current, dict(target, features=[])), (current, target)], "target_group_feature_missing"),
            ([(release(30, (1, 1, 1)), target), (release(30, (2, 2, 2)), target)], "current_group_wire_incompatible"),
            ([(current, release(10, (1, 1, 1))), (current, release(10, (2, 2, 2)))], "target_group_wire_incompatible"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(RolloutError, reason):
                self.discover(members)

    def test_hop_bound_uses_each_predecessor_and_cannot_lower_a_raised_floor(self):
        chain = [release(60 - index, settings=index, read_min=max(1, index - 1)) for index in range(1, 7)]
        selected = self.discover([(chain[0], chain[4])], {1: chain[1:4]})
        self.assertEqual(selected.routes, [chain[:5]])
        self.assertEqual(selected.order, [1] * 4)
        with self.assertRaisesRegex(RolloutError, "^no_serial_recovery_order$"):
            self.discover([(chain[0], chain[5])], {1: chain[1:5]})
        with self.assertRaisesRegex(RolloutError, "^no_serial_recovery_order$"):
            self.discover([(chain[0], chain[2])], {1: [release(55, settings=2, security=2)]})

    def test_same_positions_preserve_distinct_per_member_remaining_hops(self):
        members = [
            (release(1, (1, 1, 2)), release(7, (3, 3, 3), settings=5, read_min=4)),
            (release(1, (1, 1, 2)), release(3, (3, 1, 3))),
        ]
        bridges = {
            1: [release(2, (1, 1, 3)), release(3, (3, 1, 3), settings=2),
                release(4, (4, 1, 4), settings=4, read_min=2),
                release(5, (3, 3, 3), settings=3, read_min=2),
                release(6, (3, 3, 3), settings=4, read_min=3)],
            2: [release(2, (1, 1, 3))],
        }
        selected = self.discover(members, bridges, allow_downgrade=False)
        self.assert_selection(members, bridges, selected, consent=False)
        self.assertEqual([[image["version"] for image in route] for route in selected.routes],
                         [[1, 3, 5, 6, 7], [1, 2, 3]])
        self.assertEqual(selected.order, [2, 1, 2, 1, 1, 1])

    def test_independent_components_share_one_discovered_state_budget(self):
        chain = [release(60 - index, settings=index, read_min=max(1, index - 1)) for index in range(1, 6)]
        members = [(chain[0], chain[-1])] * 32
        bridges = {member: chain[1:-1] for member in range(1, 33)}
        with patch.object(search, "MAX_MIGRATION_STATES", 160):
            selected = self.discover(members, bridges)
            self.assert_selection(members, bridges, selected)
        self.assertEqual((len(selected.order), selected.states_explored), (128, 160))
        with patch.object(search, "MAX_MIGRATION_STATES", 159):
            with self.assertRaisesRegex(RolloutError, "^recovery_search_limit$"):
                self.discover(members, bridges)

    def test_terminal_and_queued_states_count_and_exhaustion_is_not_no_path(self):
        chain = [release(5 - index, settings=index, read_min=max(1, index - 1)) for index in range(1, 4)]
        with patch.object(search, "MAX_MIGRATION_STATES", 2):
            with self.assertRaisesRegex(RolloutError, "^recovery_search_limit$"):
                self.discover([(chain[0], chain[-1])], {1: [chain[1]]})
        with patch.object(search, "MAX_MIGRATION_STATES", 3):
            selected = self.discover([(chain[0], chain[-1])], {1: [chain[1]]})
            self.assertEqual(selected.states_explored, 3)
        members, _bridges = wire_transition()
        with patch.object(search, "MAX_MIGRATION_STATES", 1):
            with self.assertRaisesRegex(RolloutError, "^no_serial_recovery_order$"):
                self.discover(members)

    def test_all_held_members_need_no_optional_changes_or_search(self):
        current = release(1)
        selected = self.discover([(current, current)] * 32, {member: [release(2)] for member in range(1, 33)})
        self.assertEqual(selected.routes, [[current]] * 32)
        self.assertEqual((selected.order, selected.restores, selected.states_explored), ([], {}, 0))

    def test_invalid_structural_and_policy_inputs_precede_receipt_access(self):
        pair = [("unopened-current", "unopened-target")]
        cases = [
            ([], None, {}, "invalid_member_count"), (pair * 33, None, {}, "invalid_member_count"),
            ([[]], None, {}, "invalid_member_pair"), (pair, [], {}, "invalid_bridge_member"),
            (pair, {True: []}, {}, "invalid_bridge_member"), (pair, {2: []}, {}, "invalid_bridge_member"),
            (pair, {1: "path"}, {}, "invalid_bridge_count"), (pair, {1: ["unopened"] * 7}, {}, "invalid_bridge_count"),
            (pair, None, {"allow_downgrade": 1}, "invalid_recovery_policy"),
            (pair, None, {"settings_backups": {2: 1}}, "invalid_settings_backup_member"),
            (pair, None, {"settings_backups": {True: 1}}, "invalid_settings_backup_member"),
            (pair, None, {"settings_backups": {1: True}}, "invalid_settings_backup_schema"),
        ]
        for members, bridges, options, reason in cases:
            with self.subTest(reason=reason), self.assertRaisesRegex(RolloutError, "^" + reason + "$"):
                self.discover(members, bridges, **options)
        search.validate_recovery_inputs(tuple(pair), {1: ("unopened",) * 6})


if __name__ == "__main__":
    unittest.main()
