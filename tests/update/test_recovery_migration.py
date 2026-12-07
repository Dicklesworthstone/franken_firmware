"""Bridge-assisted recovery against complete-state and signed-package oracles."""

from __future__ import annotations

import itertools
import json
from pathlib import Path
import random
import unittest
from unittest.mock import patch

from test_package import configuration
import test_release_policy
import ffw_package as package
from ffw_errors import PackageError
from ffw_rollout import (
    MAX_MEMBERS, MAX_ROUTE_IMAGES, RolloutError, recovery_migration_order,
    recovery_order,
)


def image(version, wire=(2, 1, 3), **fields):
    return dict(configuration(), version=version, wire_schema=wire[0],
                wire_read_min=wire[1], wire_read_max=wire[2],
                manifest_sha256=str(version), **fields)


def playable(images):
    return all(
        reader["wire_read_min"] <= sender["wire_schema"] <= reader["wire_read_max"]
        for reader in images for sender in images
    )


def check_schedule(routes, order):
    """Replay complete fleet states independently of pairwise search decisions."""
    positions = [0] * len(routes)
    if not playable([route[0] for route in routes]):
        return False
    for member in order:
        positions[member - 1] += 1
        if positions[member - 1] >= len(routes[member - 1]):
            return False
        if not playable([route[position] for route, position in zip(routes, positions)]):
            return False
    return all(position == len(route) - 1 for route, position in zip(routes, positions))


def bridge_route(**fields):
    return [image(version, wire, **fields) for version, wire in (
        (30, (2, 2, 2)), (20, (2, 1, 2)), (19, (1, 1, 2)), (10, (1, 1, 1)),
    )]


class RecoveryRoutes(unittest.TestCase):
    def test_bridge_releases_recover_a_group_that_cannot_revert_directly(self):
        routes = [bridge_route(), bridge_route(isa="mips32r2-be")]
        with self.assertRaisesRegex(RolloutError, "no_serial_recovery_order"):
            recovery_order([(route[0], route[-1]) for route in routes], allow_downgrade=True)
        order, restores = recovery_migration_order(routes, allow_downgrade=True)
        self.assertTrue(check_schedule(routes, order))
        self.assertEqual(order, [1, 2, 1, 2, 1, 2])
        self.assertEqual(restores, {})

    def test_agrees_with_exhaustive_complete_fleet_interleavings(self):
        rng = random.Random(70261206)
        windows = [(s, lo, hi) for s, lo, hi in itertools.product(range(1, 4), repeat=3)
                   if lo <= s <= hi]
        admitted = 0
        for run in range(300):
            routes = [[image(30 - i, rng.choice(windows)) for i in range(rng.randint(1, 3))]
                      for _ in range(2 + run % 2)]
            moves = [member for member, route in enumerate(routes, 1) for _ in route[1:]]
            solutions = {order for order in set(itertools.permutations(moves))
                         if check_schedule(routes, order)}
            with self.subTest(run=run):
                if solutions:
                    order, restores = recovery_migration_order(routes, allow_downgrade=True)
                    self.assertIn(tuple(order), solutions)
                    self.assertEqual(restores, {})
                    admitted += 1
                else:
                    with self.assertRaises(RolloutError):
                        recovery_migration_order(routes, allow_downgrade=True)
        self.assertGreater(admitted, 0)
        self.assertLess(admitted, 300)

    def test_search_preserves_future_routes_and_backtracks_from_a_legal_dead_end(self):
        routes = [
            [image(30, (2, 1, 3)), image(20, (1, 1, 3)), image(10, (1, 1, 3))],
            [image(30, (3, 1, 3)), image(20, (3, 2, 3)), image(10, (3, 1, 3))],
        ]
        self.assertTrue(playable([routes[0][1], routes[1][0]]))
        order, _ = recovery_migration_order(routes, allow_downgrade=True)
        self.assertEqual(order, [2, 2, 1, 1])
        self.assertTrue(check_schedule(routes, order))
        with patch("ffw_rollout.MAX_MIGRATION_STATES", 2):
            with self.assertRaisesRegex(RolloutError, "recovery_search_limit"):
                recovery_migration_order(routes, allow_downgrade=True)

    def test_held_peer_and_terminal_group_are_never_excluded(self):
        current = image(30, (1, 1, 1))
        bridge = image(20, (2, 2, 2))
        target = image(10, (1, 1, 1))
        with self.assertRaisesRegex(RolloutError, "no_serial_recovery_order"):
            recovery_migration_order([[current, bridge, target], [current]], allow_downgrade=True)
        with self.assertRaisesRegex(RolloutError, "target_group_wire_incompatible"):
            recovery_migration_order(
                [[current, image(20, (1, 1, 2)), image(10, (2, 1, 2))], [current]],
                allow_downgrade=True,
            )

    def test_every_bridge_preserves_identity_capability_and_security(self):
        route = [image(30), image(20), image(10)]
        for field, value, reason in (
            ("profile_id", "other", "wrong_board"), ("hw_rev", "R9", "hardware_revision_mismatch"),
            ("isa", "mips32r2-be", "isa_mismatch"),
            ("kernel_profile", "other", "kernel_profile_mismatch"),
            ("calibration_schema", 9, "calibration_schema_mismatch"),
            ("features", ["protected_render"], "route_group_feature_missing"),
            ("version", 30, "version_reused"), ("security_version", 4, "below_security_floor"),
        ):
            with self.subTest(field=field), self.assertRaises(RolloutError) as caught:
                recovery_migration_order(
                    [[route[0], dict(route[1], **{field: value}), route[2]], [image(5)]],
                    allow_downgrade=True,
                )
            self.assertEqual((caught.exception.code, caught.exception.members), (reason, (1,)))
        # A bridge that raises security cannot be followed by the old floor,
        # even if the initial and final releases have matching security values.
        with self.assertRaisesRegex(RolloutError, "below_security_floor"):
            recovery_migration_order(
                [[route[0], dict(route[1], security_version=6), route[2]]],
                allow_downgrade=True,
            )

    def test_consent_applies_to_each_step_including_an_intermediate_downgrade(self):
        route = [image(10), image(20), image(15)]
        with self.assertRaisesRegex(RolloutError, "downgrade_not_permitted"):
            recovery_migration_order([route])
        self.assertEqual(recovery_migration_order([route], allow_downgrade=True), ([1, 1], {}))
        self.assertEqual(recovery_migration_order([[image(10), image(20), image(30)]]), ([1, 1], {}))

    def test_settings_follow_each_predecessor_and_restores_name_exact_steps(self):
        route = [image(30), image(20, settings_schema=6), image(10, settings_schema=4)]
        with self.assertRaisesRegex(RolloutError, "settings_incompatible"):
            recovery_migration_order([route], allow_downgrade=True)
        self.assertEqual(
            recovery_migration_order([route], allow_downgrade=True, settings_backups={1: 3}),
            ([1, 1], {(1, 2): 3}),
        )
        route = [image(v, settings_schema=s) for v, s in ((40, 5), (30, 2), (20, 5), (10, 2))]
        self.assertEqual(
            recovery_migration_order([route], allow_downgrade=True, settings_backups={1: 2}),
            ([1, 1, 1], {(1, 1): 2, (1, 3): 2}),
        )

    def test_bounds_and_backup_policy_are_checked_before_opening_packages(self):
        invalid = (
            ([], {}, "invalid_member_count"), ([[]], {}, "invalid_route_length"),
            ([["absent"]] * (MAX_MEMBERS + 1), {}, "invalid_member_count"),
            ([["absent"] * (MAX_ROUTE_IMAGES + 1)], {}, "invalid_route_length"),
            ([["absent"]], {"allow_downgrade": "yes"}, "invalid_recovery_policy"),
            ([["absent"]], {"settings_backups": {2: 3}}, "invalid_settings_backup_member"),
            ([["absent"]], {"settings_backups": {1: True}}, "invalid_settings_backup_schema"),
        )
        for routes, kwargs, reason in invalid:
            with self.subTest(reason=reason), patch.object(package, "_verified_routes") as verify:
                with self.assertRaisesRegex(PackageError, reason):
                    package.plan_recovery_migration(routes, "absent", **kwargs)
                verify.assert_not_called()

    def test_search_budget_is_shared_and_unrelated_members_do_not_hide_a_solution(self):
        routes = [
            [image(30, (2, 1, 3)), image(20, (1, 1, 3)), image(10, (1, 1, 3))],
            [image(30, (3, 1, 3)), image(20, (3, 2, 3)), image(10, (3, 1, 3))],
        ]
        routes.extend([[image(30), image(20)] for _ in range(MAX_MEMBERS - 2)])
        order, _ = recovery_migration_order(routes, allow_downgrade=True)
        self.assertTrue(check_schedule(routes, order))
        self.assertEqual([member for member in order if member <= 2], [2, 2, 1, 1])
        routes = [[image(30), image(20), image(10)] for _ in range(3)]
        with patch("ffw_rollout.MAX_MIGRATION_STATES", 6):
            self.assertTrue(check_schedule(routes, recovery_migration_order(routes, allow_downgrade=True)[0]))
        with patch("ffw_rollout.MAX_MIGRATION_STATES", 5):
            with self.assertRaisesRegex(RolloutError, "recovery_search_limit"):
                recovery_migration_order(routes, allow_downgrade=True)


class SignedRecoveryRoutes(unittest.TestCase):
    def setUp(self):
        self.files = test_release_policy.ReleasePolicyFiles()
        self.files.setUp()

    def bundle(self, name, version, wire=(2, 1, 3), **fields):
        config = dict(configuration(), version=version, wire_schema=wire[0],
                      wire_read_min=wire[1], wire_read_max=wire[2], **fields)
        self.files.config.write_text(json.dumps(config), encoding="utf-8")
        path = self.files.root / name
        receipt = self.files.create(path, strict=False)
        return str(path), receipt["manifest_sha256"]

    def cli(self, *args):
        return self.files.cli("plan-recovery", "--trust-store", self.files.store, *args)

    def test_signed_cli_crosses_wire_schema_change_and_binds_every_step(self):
        routes, bindings = [], []
        for member, isa in ((1, "ppc32-be"), (2, "mips32r2-be")):
            route, hashes = [], []
            for index, release in enumerate(bridge_route(), 0):
                self.files.select_key(int(index in (1, 2)))
                path, digest = self.bundle(
                    f"member-{member}-release-{index}", release["version"],
                    (release["wire_schema"], release["wire_read_min"], release["wire_read_max"]),
                    isa=isa, settings_schema=2 if index == 3 else 3,
                )
                route.append(path)
                hashes.append(digest)
            routes.append(route)
            bindings.append({"member": member, "route_manifest_sha256": hashes})
        args = ("--route", *routes[0], "--route", *routes[1], "--allow-downgrade",
                "--settings-backup", 1, 2, "--settings-backup", 2, 2)
        result = self.cli(*args)
        self.assertEqual(result.returncode, 0, result.stderr)
        plan = json.loads(result.stdout)
        self.assertEqual(plan["schema"], "ffw.u02.recovery-migration.v1")
        self.assertEqual(plan["status"], "planned")
        self.assertEqual(plan["recovery_order"], [1, 2, 1, 2, 1, 2])
        self.assertEqual(plan["members"], bindings)
        self.assertEqual(plan["trust_store_sha256"], self.files.write_store())
        self.assertEqual(plan["device_admission"], "not_evaluated")
        expected_steps = []
        for expected_step, expected_member in itertools.product((1, 2, 3), (1, 2)):
            hashes = bindings[expected_member - 1]["route_manifest_sha256"]
            expected_steps.append({
                "member": expected_member, "route_step": expected_step,
                "current_manifest_sha256": hashes[expected_step - 1],
                "target_manifest_sha256": hashes[expected_step], "downgrade": True,
                "settings_restore_schema": 2 if expected_step == 3 else None,
            })
        self.assertEqual(plan["steps"], expected_steps)
        self.assertNotIn(str(self.files.root), result.stdout + result.stderr)
        self.assertFalse(result.stderr)
        # The compatibility releases are authenticated inputs, not unsigned
        # waypoints exempt from current trust or payload checks.
        self.files.write_store(revoked=(1,))
        result = self.cli(*args)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stderr)["reason"], "revoked_signing_key")
        self.assertFalse(result.stdout)
        self.files.write_store()
        payload = Path(routes[1][2]) / "artifact.bin"
        raw = payload.read_bytes()
        payload.chmod(0o600)
        payload.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        result = self.cli(*args)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stderr)["reason"], "artifact_digest_mismatch")
        self.assertEqual(json.loads(result.stderr)["members"], [2])
        self.assertFalse(result.stdout)

    def test_mixed_corrective_route_records_per_step_consent_and_backup_reuse(self):
        routes, hashes = [], []
        for step, (version, schema) in enumerate(((10, 5), (20, 2), (15, 5), (30, 2))):
            path, digest = self.bundle(f"release-{step}", version, settings_schema=schema)
            routes.append(path)
            hashes.append(digest)
        held, held_digest = self.bundle("held", 50)
        result = self.cli("--route", *routes, "--route", held, "--settings-backup", 1, 2)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stderr)["reason"], "downgrade_not_permitted")
        self.assertFalse(result.stdout)
        result = self.cli("--route", *routes, "--route", held,
                          "--settings-backup", 1, 2, "--allow-downgrade")
        self.assertEqual(result.returncode, 0, result.stderr)
        plan = json.loads(result.stdout)
        self.assertEqual(plan["recovery_order"], [1, 1, 1])
        self.assertEqual([s["downgrade"] for s in plan["steps"]], [False, True, False])
        self.assertEqual([s["settings_restore_schema"] for s in plan["steps"]], [2, None, 2])
        self.assertEqual(plan["members"][1], {"member": 2, "route_manifest_sha256": [held_digest]})

    def test_cli_refuses_mixed_input_modes_and_checks_bounds_before_files(self):
        for args, reason in (
            (("--member", "missing", "missing", "--route", "missing"), "invalid_arguments"),
            (("--route",), "invalid_arguments"),
            (("--route", *(["missing"] * (MAX_ROUTE_IMAGES + 1))), "invalid_route_length"),
            (("--route", "missing", "--settings-backup", 2, 3), "invalid_settings_backup_member"),
            (("--route", "missing", "--settings-backup", 1, 2,
              "--settings-backup", 1, 3), "duplicate_settings_backup"),
        ):
            with self.subTest(reason=reason):
                result = self.cli(*args)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(json.loads(result.stderr)["reason"], reason)
                self.assertFalse(result.stdout)

    def test_all_held_routes_have_no_steps_and_verify_their_package(self):
        held, digest = self.bundle("held", 10)
        with patch.object(package, "verify_bundle", wraps=package.verify_bundle) as verify:
            plan = package.plan_recovery_migration([[held]] * MAX_MEMBERS, str(self.files.store))
        self.assertEqual(plan["recovery_order"], [])
        self.assertEqual(plan["steps"], [])
        self.assertEqual(len(plan["members"]), MAX_MEMBERS)
        self.assertEqual(plan["members"][-1], {"member": MAX_MEMBERS, "route_manifest_sha256": [digest]})
        self.assertEqual(verify.call_count, 1)


if __name__ == "__main__":
    unittest.main()
