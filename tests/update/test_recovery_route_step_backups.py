"""Step-specific settings recovery through signed routes, kits and real CLIs.

All packages and observations are synthetic. Planning selects signed payloads;
these tests neither execute firmware nor claim that settings backups exist.
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import test_route_kit
import test_route_kit_cli
from test_recovery_migration import check_schedule, image
import ffw_package as package
import ffw_route_kit as kit
from ffw_errors import PackageError
from ffw_rollout import RolloutError, recovery_migration_order, recovery_order


def settings_route(*, isa="ppc32-be"):
    return [image(version, wire, isa=isa, settings_schema=settings, settings_read_min=settings)
            for version, wire, settings in (
                (30, (2, 2, 2), 5), (20, (2, 1, 2), 3), (10, (1, 1, 2), 2))]


class StepBackupPlanning(unittest.TestCase):
    def test_distinct_backups_recover_route_that_no_single_backup_can_satisfy(self):
        routes = [settings_route()]
        for schema in range(1, 6):
            with self.subTest(legacy_schema=schema), self.assertRaisesRegex(
                    RolloutError, "settings_incompatible"):
                recovery_migration_order(routes, allow_downgrade=True, settings_backups={1: schema})
        policy = {(1, 1): 3, (1, 2): 2}
        order, restores = recovery_migration_order(
            routes, allow_downgrade=True, step_settings_backups=policy)
        self.assertEqual((order, restores), ([1, 1], policy))
        self.assertTrue(check_schedule(routes, order))
        with self.assertRaisesRegex(RolloutError, "downgrade_not_permitted"):
            recovery_migration_order(routes, step_settings_backups=policy)

    def test_backup_keys_follow_member_route_steps_not_global_schedule_positions(self):
        routes = [settings_route(), settings_route(isa="mips32r2-be")]
        policy = {(member, step): schema for member in (1, 2) for step, schema in ((1, 3), (2, 2))}
        order, restores = recovery_migration_order(
            routes, allow_downgrade=True, step_settings_backups=policy)
        self.assertEqual(order, [1, 2, 1, 2])
        self.assertEqual(restores, policy)
        self.assertTrue(check_schedule(routes, order))
        with self.assertRaisesRegex(RolloutError, "settings_incompatible"):
            recovery_migration_order(routes, allow_downgrade=True,
                                     step_settings_backups={key: value for key, value in policy.items()
                                                            if key != (2, 2)})

    def test_policy_shape_and_conflicts_are_rejected_before_package_io(self):
        routes = [["absent-current", "absent-bridge", "absent-target"]]
        cases = (
            ([], {}, "invalid_recovery_policy"),
            ({1: 3}, {}, "invalid_settings_backup_step"),
            ({(1,): 3}, {}, "invalid_settings_backup_step"),
            ({(True, 1): 3}, {}, "invalid_settings_backup_member"),
            ({(2, 1): 3}, {}, "invalid_settings_backup_member"),
            ({(1, True): 3}, {}, "invalid_settings_backup_step"),
            ({(1, 0): 3}, {}, "invalid_settings_backup_step"),
            ({(1, 3): 2}, {}, "invalid_settings_backup_step"),
            ({(1, 1): True}, {}, "invalid_settings_backup_schema"),
            ({(1, 1): 0}, {}, "invalid_settings_backup_schema"),
            ({(1, 1): 65536}, {}, "invalid_settings_backup_schema"),
            ({(1, 1): 3}, {1: 3}, "conflicting_settings_backup"),
        )
        for policy, legacy, reason in cases:
            with self.subTest(policy=policy, legacy=legacy), patch.object(
                    package, "_verified_routes") as verify:
                with self.assertRaisesRegex(PackageError, reason):
                    package.plan_recovery_migration(routes, "absent-store", allow_downgrade=True,
                                                    settings_backups=legacy,
                                                    step_settings_backups=policy)
                verify.assert_not_called()
        with self.assertRaisesRegex(RolloutError, "invalid_settings_backup_step"):
            recovery_migration_order([[image(30)]], step_settings_backups={(1, 1): 3})

    def test_legacy_direct_recovery_and_distinct_member_policy_remain_supported(self):
        direct = (image(30, settings_schema=5), image(10, settings_schema=2))
        self.assertEqual(recovery_order([direct], allow_downgrade=True, settings_backups={1: 2}),
                         ([1], {1: 2}))
        routes = [[image(30, settings_schema=5), image(20, settings_schema=3),
                   image(10, settings_schema=2)], settings_route(isa="mips32r2-be")]
        order, restores = recovery_migration_order(
            routes, allow_downgrade=True, settings_backups={1: 2},
            step_settings_backups={(2, 1): 3, (2, 2): 2})
        self.assertEqual(restores, {(1, 1): 2, (1, 2): 2, (2, 1): 3, (2, 2): 2})
        self.assertTrue(check_schedule(routes, order))


class SignedStepBackupRoutes(unittest.TestCase):
    setUp = test_route_kit.RouteKits.setUp
    bundle = test_route_kit.RouteKits.bundle
    prepare = test_route_kit.RouteKits.prepare
    states = test_route_kit.RouteKits.states
    open = test_route_kit.RouteKits.open
    saved = test_route_kit.RouteKits.saved
    accepted = test_route_kit_cli.RouteKitCLI.accepted
    refused = test_route_kit_cli.RouteKitCLI.refused

    def routes(self, *, members=2):
        result = []
        for member in range(1, members + 1):
            isa = "ppc32-be" if member == 1 else "mips32r2-be"
            result.append([
                self.bundle(f"member-{member}-step-{step}", version, wire, isa=isa,
                            settings_schema=settings, settings_read_min=settings)
                for step, (version, wire, settings) in enumerate((
                    (30, (2, 2, 2), 5), (20, (2, 1, 2), 3), (10, (1, 1, 2), 2)))])
        policy = {(member, step): schema for member in range(1, members + 1)
                  for step, schema in ((1, 3), (2, 2))}
        return result, policy

    def test_complete_route_preflight_prevents_writes_when_last_backup_is_missing(self):
        routes, policy = self.routes()
        missing_last = {key: value for key, value in policy.items() if key != (2, 2)}
        with patch.object(kit, "_copy_package", wraps=kit._copy_package) as copy_package:
            with self.assertRaises(PackageError) as failed:
                self.prepare(routes, allow_downgrade=True, step_settings_backups=missing_last)
            self.assertEqual((failed.exception.code, failed.exception.members),
                             ("settings_incompatible", (2,)))
            copy_package.assert_not_called()
        self.assertFalse(self.output.exists())
        prepared = self.prepare(routes, allow_downgrade=True, step_settings_backups=policy)
        self.assertEqual(prepared["plan"]["recovery_order"], [1, 2, 1, 2])
        # Reopening must also admit every remaining transition before returning
        # an otherwise valid next step whose own backup is available.
        with self.assertRaisesRegex(PackageError, "settings_incompatible"):
            self.open(prepared, self.states(routes), allow_downgrade=True,
                      step_settings_backups=missing_last)

    def test_v2_pin_is_deterministic_and_resume_uses_original_steps_without_original_paths(self):
        routes, policy = self.routes()
        prepared = self.prepare(routes, allow_downgrade=True, step_settings_backups=policy)
        raw = (self.output / "kit.json").read_bytes()
        self.assertEqual(prepared["schema"], "ffw.u02.recovery-route-kit.v2")
        self.assertEqual(prepared["settings_backups"], [])
        self.assertEqual(prepared["step_settings_backups"], [
            {"member": member, "route_step": step, "schema": policy[member, step]}
            for member, step in sorted(policy)])
        self.assertEqual(hashlib.sha256(raw).hexdigest(), prepared["kit_sha256"])
        again = self.prepare(routes, output=self.files.root / "same-policy-different-order",
                             allow_downgrade=True,
                             step_settings_backups=dict(reversed(tuple(policy.items()))))
        self.assertEqual(again, prepared)
        for route in routes:
            for source in route:
                Path(source).rename(Path(source).with_suffix(".offline"))
        expected = [(1, 1), (2, 1), (1, 2), (2, 2)]
        positions = [0, 0]
        for index, (member, step) in enumerate(expected):
            with self.subTest(positions=positions.copy()):
                remaining_policy = {key: value for key, value in policy.items()
                                    if key[1] > positions[key[0] - 1]}
                observed = self.states(routes, positions)
                selected = self.open(prepared, observed, allow_downgrade=True,
                                     step_settings_backups=remaining_policy)
                self.assertEqual([(row["member"], row["route_step"])
                                  for row in selected["remaining_steps"]], expected[index:])
                target = self.receipts[routes[member - 1][step]]
                current = self.receipts[routes[member - 1][step - 1]]
                next_step = selected["next_step"]
                self.assertEqual((next_step["current_manifest_sha256"], next_step["target_manifest_sha256"],
                                  next_step["settings_restore_schema"]),
                                 (current["manifest_sha256"], target["manifest_sha256"], policy[member, step]))
                self.assertEqual(next_step["artifact_sha256"], target["artifact_sha256"])
                self.assertEqual(next_step["bundle"], "packages/" + target["manifest_sha256"])
                self.assertEqual(selected, self.open(prepared, observed, allow_downgrade=True,
                                                     step_settings_backups=policy))
                self.assertEqual((self.output / "kit.json").read_bytes(), raw)
                positions[member - 1] = step
        complete = self.open(prepared, self.states(routes, positions))
        self.assertEqual((complete["status"], complete["next_step"], complete["remaining_steps"]),
                         ("complete", None, []))

    def test_resume_cannot_reuse_completed_step_or_change_pinned_policy_mode(self):
        routes, policy = self.routes(members=1)
        prepared = self.prepare(routes, allow_downgrade=True, step_settings_backups=policy)
        observed = self.states(routes, [1])
        selected = self.open(prepared, observed, allow_downgrade=True,
                             step_settings_backups={(1, 2): 2})
        self.assertEqual((selected["next_step"]["route_step"],
                          selected["next_step"]["settings_restore_schema"]), (2, 2))
        failures = (
            ({"step_settings_backups": {(1, 1): 3}}, "settings_incompatible"),
            ({"step_settings_backups": {(1, 1): 2}}, "kit_backup_mismatch"),
            ({"step_settings_backups": {(1, 2): 3}}, "kit_backup_mismatch"),
            ({"settings_backups": {1: 2}}, "kit_backup_mismatch"),
            ({"step_settings_backups": {(1, 0): 3, (1, 2): 2}}, "invalid_settings_backup_step"),
            ({"step_settings_backups": {(1, 3): 2}}, "invalid_settings_backup_step"),
        )
        for fresh, reason in failures:
            with self.subTest(fresh=fresh), self.assertRaisesRegex(PackageError, reason):
                self.open(prepared, observed, allow_downgrade=True, **fresh)
        stale = copy.deepcopy(observed)
        stale[0]["route_position"] = 0
        with self.assertRaisesRegex(PackageError, "installed_manifest_mismatch"):
            self.open(prepared, stale, allow_downgrade=True, step_settings_backups=policy)

    def test_unused_pinned_backup_is_rechecked_against_actual_observed_schema(self):
        routes = [[self.bundle("readable-current", 10, settings_schema=2),
                   self.bundle("next-release", 20, settings_schema=3)]]
        policy = {(1, 1): 2}
        prepared = self.prepare(routes, step_settings_backups=policy)
        self.assertIsNone(prepared["plan"]["steps"][0]["settings_restore_schema"])
        observed = self.states(routes)
        observed[0]["settings_schema"] = 5
        with self.assertRaisesRegex(PackageError, "settings_incompatible"):
            self.open(prepared, observed)
        selection = self.open(prepared, observed, step_settings_backups=policy)
        self.assertEqual(selection["next_step"]["settings_restore_schema"], 2)

    def test_repeated_identical_manifests_keep_distinct_original_step_backup_pins(self):
        current = self.bundle("revisited-current", 30, settings_schema=5)
        target = self.bundle("revisited-target", 20, settings_schema=3, settings_read_min=2)
        routes = [[current, target, current, target]]
        policy = {(1, 1): 3, (1, 3): 2}
        prepared = self.prepare(routes, allow_downgrade=True, step_settings_backups=policy)
        self.assertEqual([step["settings_restore_schema"] for step in prepared["plan"]["steps"]],
                         [3, None, 2])
        observed = self.states(routes, [2])
        self.assertEqual(observed[0]["manifest_sha256"], self.states(routes)[0]["manifest_sha256"])
        selected = self.open(prepared, observed, allow_downgrade=True,
                             step_settings_backups={(1, 3): 2})
        self.assertEqual((selected["next_step"]["route_step"],
                          selected["next_step"]["settings_restore_schema"]), (3, 2))
        with self.assertRaisesRegex(PackageError, "settings_incompatible"):
            self.open(prepared, observed, allow_downgrade=True, step_settings_backups={(1, 1): 3})

    def test_changed_policy_record_or_late_payload_cannot_authorize_a_selection(self):
        routes, policy = self.routes(members=1)
        prepared = self.prepare(routes, allow_downgrade=True, step_settings_backups=policy)
        raw = (self.output / "kit.json").read_bytes()
        record = json.loads(raw)
        mutations = []
        value = copy.deepcopy(record); value["step_settings_backups"][0]["schema"] = 2; mutations.append(value)
        value = copy.deepcopy(record); value["step_settings_backups"][0]["route_step"] = 2; mutations.append(value)
        value = copy.deepcopy(record); value["step_settings_backups"].append(value["step_settings_backups"][0]); mutations.append(value)
        value = copy.deepcopy(record); value["settings_backups"] = [{"member": 1, "schema": 3}]; mutations.append(value)
        value = copy.deepcopy(record); value["plan"]["steps"][1]["route_step"] = 1; mutations.append(value)
        for modified in mutations:
            encoded = package._json_bytes(modified)
            with self.subTest(modified=modified):
                with self.assertRaisesRegex(PackageError, "kit_digest_mismatch"):
                    kit._check_record(encoded, prepared["kit_sha256"])
                with self.assertRaisesRegex(PackageError, "invalid_kit"):
                    kit._check_record(encoded, hashlib.sha256(encoded).hexdigest())
        self.assertEqual(self.open(prepared, self.states(routes), allow_downgrade=True,
                                   step_settings_backups=policy)["next_step"]["route_step"], 1)
        payload = self.saved(routes[0][-1]) / "artifact.bin"
        payload.chmod(0o600)
        content = payload.read_bytes()
        payload.write_bytes(content[:-1] + bytes([content[-1] ^ 1]))
        with self.assertRaises(PackageError):
            self.open(prepared, self.states(routes), allow_downgrade=True,
                      step_settings_backups=policy)
        self.assertEqual((self.output / "kit.json").read_bytes(), raw)

    def test_legacy_kit_and_empty_step_policy_keep_v1_bytes_and_subset_consent(self):
        routes = [[self.bundle("old", 10, settings_schema=5),
                   self.bundle("new", 20, settings_schema=2)]]
        prepared = self.prepare(routes, settings_backups={1: 2})
        explicit_empty = self.prepare(routes, output=self.files.root / "empty-step-policy",
                                      settings_backups={1: 2}, step_settings_backups={})
        self.assertEqual(prepared, explicit_empty)
        self.assertEqual(prepared["schema"], "ffw.u02.recovery-route-kit.v1")
        self.assertNotIn("step_settings_backups", prepared)
        self.assertEqual(self.open(prepared, self.states(routes), settings_backups={1: 2})[
            "next_step"]["settings_restore_schema"], 2)
        observed = self.states(routes)
        observed[0]["settings_schema"] = 2
        self.assertIsNone(self.open(prepared, observed)["next_step"]["settings_restore_schema"])
        with self.assertRaisesRegex(PackageError, "kit_backup_mismatch"):
            self.open(prepared, observed, step_settings_backups={(1, 1): 2})

    def test_cli_prepares_and_resumes_original_step_with_explicit_fresh_consent(self):
        routes, _ = self.routes(members=1)
        policy = ("--allow-downgrade", "--settings-backup-step", 1, 1, 3,
                  "--settings-backup-step", 1, 2, 2)
        plan = self.accepted(self.files.cli("plan-recovery", "--trust-store", self.files.store,
                                            "--route", *routes[0], *policy))
        self.assertEqual([step["settings_restore_schema"] for step in plan["steps"]], [3, 2])
        prepared = self.accepted(self.files.cli(
            "prepare-route-kit", "--output-dir", self.output, "--trust-store", self.files.store,
            "--route", *routes[0], *policy))
        state = self.states(routes, [1])[0]
        reopen = ("open-route-kit", "--kit", self.output, "--kit-sha256", prepared["kit_sha256"],
                  "--trust-store", self.files.store, "--member-state", state["route_position"],
                  state["manifest_sha256"], state["security_floor"], state["settings_schema"])
        for source in routes[0]:
            Path(source).rename(Path(source).with_suffix(".offline"))
        self.refused(self.files.cli(*reopen, "--allow-downgrade"), "settings_incompatible", members=[1])
        selected = self.accepted(self.files.cli(*reopen, "--allow-downgrade",
                                                "--settings-backup-step", 1, 2, 2))
        self.assertEqual((selected["next_step"]["route_step"],
                          selected["next_step"]["settings_restore_schema"]), (2, 2))
        self.refused(self.files.cli(*reopen, "--allow-downgrade",
                                   "--settings-backup-step", 1, 2, 2,
                                   "--settings-backup-step", 1, 2, 2), "duplicate_settings_backup_step")
        self.refused(self.files.cli("plan-recovery", "--trust-store", self.files.store,
                                   "--member", "absent-current", "absent-target",
                                   "--settings-backup-step", 1, 1, 3), "invalid_arguments")


if __name__ == "__main__":
    unittest.main()
