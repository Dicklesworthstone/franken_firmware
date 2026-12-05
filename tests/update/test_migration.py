"""Safe serial migration through caller-supplied compatibility releases."""

from __future__ import annotations

import itertools
import json
from pathlib import Path
import random
import unittest
from unittest.mock import patch

from test_rollout import image
from test_package import configuration
import test_release_policy
import ffw_package as package
from ffw_rollout import MAX_ROUTE_IMAGES, RolloutError, migration_order


def playable(images):
    return all(
        reader["wire_read_min"] <= sender["wire_schema"] <= reader["wire_read_max"]
        for reader in images for sender in images
    )


def check_schedule(routes, steps):
    indices = [0] * len(routes)
    if not playable([r[0] for r in routes]):
        return False
    for member in steps:
        indices[member - 1] += 1
        if not playable([route[i] for route, i in zip(routes, indices)]):
            return False
    return all(i == len(route) - 1 for route, i in zip(routes, indices))


class RouteSearch(unittest.TestCase):
    def test_agrees_with_exhaustive_serial_schedules(self):
        rng = random.Random(72107)
        windows = [(s, low, high) for s, low, high in itertools.product(range(1, 4), repeat=3)
                   if low <= s <= high]
        # Enumerate all interleavings independently, including held members.
        for run in range(250):
            routes = [[image(i + 1, *rng.choice(windows)) for i in range(rng.randint(1, 3))]
                      for _ in range(2 + run % 2)]
            moves = [member for member, route in enumerate(routes, 1) for _ in route[1:]]
            solutions = {steps for steps in set(itertools.permutations(moves))
                         if check_schedule(routes, steps)}
            with self.subTest(run=run):
                if solutions:
                    self.assertIn(tuple(migration_order(routes)), solutions)
                else:
                    with self.assertRaises(RolloutError):
                        migration_order(routes)

    def test_can_backtrack_from_a_locally_compatible_first_move(self):
        routes = [
            [image(1, 2, 1, 3), image(2, 1, 1, 3), image(3, 1, 1, 3)],
            [image(1, 3, 1, 3), image(2, 3, 2, 3), image(3, 3, 1, 3)],
        ]
        self.assertTrue(playable([routes[0][1], routes[1][0]]))
        self.assertEqual(migration_order(routes), [2, 2, 1, 1])
        with patch("ffw_rollout.MAX_MIGRATION_STATES", 2):
            with self.assertRaisesRegex(RolloutError, "migration_search_limit"):
                migration_order(routes)

    def test_independent_routes_do_not_consume_the_backtracking_space(self):
        routes = [
            [image(1, 2, 1, 3), image(2, 1, 1, 3), image(3, 1, 1, 3)],
            [image(1, 3, 1, 3), image(2, 3, 2, 3), image(3, 3, 1, 3)],
        ]
        # Member 1 can legally move first but doing so strands member 2.
        # The 16 unrelated upgrades previously generated over 2^16 possible
        # subsets of that dead end before the first move could be reconsidered.
        routes.extend([[image(1, 2, 1, 3), image(2, 2, 1, 3)] for _ in range(16)])
        steps = migration_order(routes)
        self.assertTrue(check_schedule(routes, steps))
        self.assertEqual([s for s in steps if s <= 2], [2, 2, 1, 1])
        self.assertEqual(sorted(s for s in steps if s > 2), list(range(3, 19)))

    def test_independent_components_share_one_budget(self):
        routes = [[image(i, 1, 1, 1) for i in range(1, 4)] for _ in range(3)]
        with patch("ffw_rollout.MAX_MIGRATION_STATES", 6):
            self.assertTrue(check_schedule(routes, migration_order(routes)))
        with patch("ffw_rollout.MAX_MIGRATION_STATES", 5):
            with self.assertRaisesRegex(RolloutError, "migration_search_limit"):
                migration_order(routes)

    def test_unschedulable_intermediate_and_held_peer(self):
        stable = image(1, 1, 1, 1)
        routes = [[stable, image(2, 2, 2, 2), image(3, 1, 1, 1)], [stable]]
        with self.assertRaisesRegex(RolloutError, "no_serial_migration_order"):
            migration_order(routes)

    def test_each_transition_must_consume_its_predecessor(self):
        base = image(1, 1, 1, 1)
        via = dict(base, version=4, manifest_sha256="via", security_version=8, settings_schema=5)
        final = dict(via, version=5, manifest_sha256="new")
        for field, value, reason in (
            ("version", 4, "version_reused"), ("version", 3, "downgrade_not_permitted"),
            ("security_version", 7, "below_security_floor"), ("settings_schema", 4, "settings_incompatible"),
            ("calibration_schema", 5, "calibration_schema_mismatch"), ("hw_rev", "R9", "hardware_revision_mismatch"),
        ):
            with self.subTest(reason=reason), self.assertRaises(RolloutError) as caught:
                migration_order([[base, via, dict(final, **{field: value})]])
            self.assertEqual((caught.exception.code, caught.exception.members), (reason, (1,)))
        with self.assertRaisesRegex(RolloutError, "route_group_feature_missing"):
            migration_order([[base], [base, dict(via, features=[]), final]])

    def test_route_bounds_precede_all_file_io(self):
        for routes in ([], [[]], [["absent"] * (MAX_ROUTE_IMAGES + 1)], [["absent"]] * 33):
            with self.assertRaisesRegex(RolloutError, "invalid_member_count|invalid_route_length"):
                package.plan_migration(routes, "absent")


class SignedMigration(unittest.TestCase):
    def test_cli_crosses_a_direct_upgrade_deadlock_with_verified_bridges(self):
        files = test_release_policy.ReleasePolicyFiles()
        files.setUp()
        routes = []
        bindings = []
        for member, isa, via in ((1, "ppc32-be", 1), (2, "mips32r2-be", 2)):
            route, hashes = [], []
            for version, (wire, low, high) in enumerate(((1, 1, 1), (via, 1, 2), (2, 2, 2)), 1):
                files.config.write_text(json.dumps(dict(configuration(), isa=isa, version=version,
                    wire_schema=wire, wire_read_min=low, wire_read_max=high)), encoding="utf-8")
                path = files.root / f"member-{member}-release-{version}"
                files.select_key(int(version == 2))
                hashes.append(files.create(path, strict=False)["manifest_sha256"])
                route.append(str(path))
            routes.append(route)
            bindings.append(dict(member=member, route_manifest_sha256=hashes))
        with self.assertRaisesRegex(RolloutError, "no_serial_upgrade_order"):
            package.plan_rollout([(r[0], r[-1]) for r in routes], str(files.store))
        args = ["plan-migration", "--trust-store", files.store, "--route", *routes[0], "--route", *routes[1]]
        result = files.cli(*args)
        self.assertEqual(result.returncode, 0, result.stderr)
        plan = json.loads(result.stdout)
        self.assertEqual(plan["members"], bindings)
        self.assertEqual(plan["upgrade_order"], [1, 2, 1, 2])
        self.assertEqual(plan["device_admission"], "not_evaluated")
        self.assertNotIn(str(files.root), result.stdout)
        files.write_store(revoked=(1,))
        result = files.cli(*args)
        self.assertEqual(result.returncode, 2)
        self.assertFalse(result.stdout)
        self.assertEqual(json.loads(result.stderr)["reason"], "revoked_signing_key")
        files.write_store()
        artifact = Path(routes[1][1]) / "artifact.bin"
        data = artifact.read_bytes()
        artifact.chmod(0o600)
        artifact.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
        result = files.cli(*args)
        self.assertEqual(result.returncode, 2)
        self.assertFalse(result.stdout)
        self.assertEqual(json.loads(result.stderr)["members"], [2])
        self.assertEqual(json.loads(result.stderr)["reason"], "artifact_digest_mismatch")


if __name__ == "__main__":
    unittest.main()
