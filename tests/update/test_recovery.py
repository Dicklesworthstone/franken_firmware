"""Recover signed groups without incompatible intermediate states or lost settings."""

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
from ffw_rollout import MAX_MEMBERS, RolloutError, recovery_order


def image(version, wire, **fields):
    return dict(configuration(), version=version, wire_schema=wire[0],
                wire_read_min=wire[1], wire_read_max=wire[2],
                manifest_sha256=str(version), **fields)


class RecoveryOrder(unittest.TestCase):
    def test_orders_match_independent_exhaustive_state_transitions(self):
        rng = random.Random(20312026)
        windows = [(schema, low, high) for low in range(1, 4) for high in range(low, 4)
                   for schema in range(low, high + 1)]

        def playable(images):
            return all(reader["wire_read_min"] <= sender["wire_schema"] <= reader["wire_read_max"]
                       for reader in images for sender in images)

        admitted = 0
        for run in range(1500):
            pairs = [(image(3, rng.choice(windows)), image(2, rng.choice(windows)))
                     for _ in range(2 + run % 3)]
            if run % 2:
                pairs[0] = (pairs[0][0], pairs[0][0])
            current = [before for before, _ in pairs]
            changed = [i for i, (before, after) in enumerate(pairs) if before != after]
            solutions = set()
            if playable(current):
                for order in itertools.permutations(changed):
                    state = current.copy()
                    for member in order:
                        state[member] = pairs[member][1]
                        if not playable(state):
                            break
                    else:
                        solutions.add(tuple(member + 1 for member in order))
            with self.subTest(run=run):
                if solutions:
                    order, restores = recovery_order(pairs, allow_downgrade=True)
                    self.assertIn(tuple(order), solutions)
                    self.assertEqual(restores, {})
                    admitted += 1
                else:
                    with self.assertRaises(RolloutError):
                        recovery_order(pairs, allow_downgrade=True)
        # Ensure the campaign exercises both working recoveries and refusals.
        self.assertGreater(admitted, 0)
        self.assertLess(admitted, 1500)

    def test_settings_versions_and_security_match_independent_admission_oracle(self):
        for stored, target_schema, target_min, backup, version, security, consent in itertools.product(
            (2, 3), (1, 2, 3, 4), (1, 2, 3, 4), (None, 1, 2, 3, 4),
            (1, 2, 3), (4, 5, 6), (False, True),
        ):
            if target_min > target_schema:
                continue
            current = image(2, (1, 1, 1), settings_schema=stored, settings_read_min=1)
            target = image(version, (1, 1, 1), settings_schema=target_schema,
                           settings_read_min=target_min, security_version=security)
            # A different artifact at the same version must still be refused.
            target["manifest_sha256"] = "target"
            allowed_schemas = set(range(target_min, target_schema + 1))
            if version == 2:
                reason = "version_reused"
            elif version < 2 and not consent:
                reason = "downgrade_not_permitted"
            elif security < 5:
                reason = "below_security_floor"
            elif stored not in allowed_schemas and backup not in allowed_schemas:
                reason = "settings_incompatible"
            else:
                reason = None
            backups = {} if backup is None else {1: backup}
            with self.subTest(stored=stored, schema=target_schema, minimum=target_min,
                              backup=backup, version=version, security=security, consent=consent):
                if reason:
                    with self.assertRaises(RolloutError) as caught:
                        recovery_order([(current, target)], allow_downgrade=consent,
                                       settings_backups=backups)
                    self.assertEqual((caught.exception.code, caught.exception.members), (reason, (1,)))
                else:
                    order, restores = recovery_order(
                        [(current, target)], allow_downgrade=consent, settings_backups=backups,
                    )
                    self.assertEqual(order, [1])
                    self.assertEqual(restores, {} if stored in allowed_schemas else {1: backup})

    def test_identity_and_calibration_cannot_be_changed_during_recovery(self):
        current = image(3, (1, 1, 1))
        target = image(2, (1, 1, 1))
        for field, value, reason in (
            ("profile_id", "other-board", "wrong_board"),
            ("hw_rev", "R2", "hardware_revision_mismatch"),
            ("isa", "mips32r2-be", "isa_mismatch"),
            ("kernel_profile", "other-kernel", "kernel_profile_mismatch"),
            ("calibration_schema", 2, "calibration_schema_mismatch"),
        ):
            with self.subTest(field=field), self.assertRaises(RolloutError) as caught:
                recovery_order([(current, dict(target, **{field: value}))], allow_downgrade=True)
            self.assertEqual((caught.exception.code, caught.exception.members), (reason, (1,)))

    def test_current_target_and_cycle_have_distinct_bounded_failures(self):
        current = image(3, (2, 2, 2))
        target = image(2, (1, 1, 1))
        for pairs, reason in (
            ([(current, target), (target, target)], "current_group_wire_incompatible"),
            ([(current, target), (current, current)], "target_group_wire_incompatible"),
            ([(current, target), (current, target)], "no_serial_recovery_order"),
        ):
            with self.subTest(reason=reason), self.assertRaises(RolloutError) as caught:
                recovery_order(pairs, allow_downgrade=True)
            self.assertEqual(caught.exception.code, reason)
            self.assertEqual(set(caught.exception.members), {1, 2})

    def test_invalid_policy_is_rejected_before_opening_any_file(self):
        for members, consent, backups, reason in (
            ([], False, {}, "invalid_member_count"),
            ([("none", "none")] * (MAX_MEMBERS + 1), False, {}, "invalid_member_count"),
            ([("none", "none")], "yes", {}, "invalid_recovery_policy"),
            ([("none", "none")], True, [(1, 2)], "invalid_recovery_policy"),
            ([("none", "none")], True, {0: 2}, "invalid_settings_backup_member"),
            ([("none", "none")], True, {2: 2}, "invalid_settings_backup_member"),
            ([("none", "none")], True, {True: 2}, "invalid_settings_backup_member"),
            ([("none", "none")], True, {1: True}, "invalid_settings_backup_schema"),
            ([("none", "none")], True, {1: 0}, "invalid_settings_backup_schema"),
            ([("none", "none")], True, {1: 65536}, "invalid_settings_backup_schema"),
        ):
            with self.subTest(consent=consent, backups=backups, reason=reason):
                with patch.object(package, "_verified_pairs") as verified:
                    with self.assertRaisesRegex(PackageError, reason):
                        package.plan_recovery(members, "missing", allow_downgrade=consent,
                                              settings_backups=backups)
                    verified.assert_not_called()


class SignedRecovery(unittest.TestCase):
    def setUp(self):
        self.files = test_release_policy.ReleasePolicyFiles()
        self.files.setUp()

    def bundle(self, name, version, wire=(1, 1, 2), **fields):
        fixture = self.files
        config = dict(configuration(), version=version, wire_schema=wire[0],
                      wire_read_min=wire[1], wire_read_max=wire[2], **fields)
        fixture.config.write_text(json.dumps(config), encoding="utf-8")
        fixture.artifact.write_bytes(test_release_policy.executable(config["isa"]))
        path = fixture.root / name
        receipt = fixture.create(path)
        return str(path), receipt["manifest_sha256"]

    def cli(self, *args):
        return self.files.cli("plan-recovery", "--trust-store", self.files.store, *args)

    def test_cli_recovers_in_reverse_dependency_order_with_explicit_settings_restore(self):
        first_current, h1 = self.bundle("ppc-current", 3, (2, 2, 2))
        first_target, h2 = self.bundle("ppc-target", 2, (1, 1, 2), settings_schema=2)
        other_current, _ = self.bundle("mips-current", 3, (2, 1, 2), isa="mips32r2-be")
        self.files.select_key(1)
        other_target, _ = self.bundle("mips-target", 2, (1, 1, 2), isa="mips32r2-be")
        held, h3 = self.bundle("held", 3, (2, 1, 2))
        result = self.cli(
            "--member", first_current, first_target,
            "--member", other_current, other_target, "--member", held, held,
            "--allow-downgrade", "--settings-backup", "1", "2",
            # Available backups on readable/unchanged members are not restored.
            "--settings-backup", "2", "2", "--settings-backup", "3", "1",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        plan = json.loads(result.stdout)
        self.assertEqual(plan["schema"], "ffw.u02.recovery.v1")
        self.assertEqual(plan["status"], "planned")
        self.assertEqual(plan["recovery_order"], [1, 2])
        self.assertEqual(plan["downgrade_members"], [1, 2])
        self.assertEqual(plan["settings_restores"], [{"member": 1, "schema": 2}])
        self.assertEqual(plan["members"][0], dict(member=1, current_manifest_sha256=h1,
                                               target_manifest_sha256=h2))
        self.assertEqual(plan["members"][2], dict(member=3, current_manifest_sha256=h3,
                                               target_manifest_sha256=h3))
        self.assertEqual(plan["device_admission"], "not_evaluated")
        self.assertEqual(plan["trust_store_sha256"], self.files.write_store())
        self.assertNotIn(str(self.files.root), result.stdout + result.stderr)
        self.assertFalse(result.stderr)

    def test_forward_recovery_needs_no_downgrade_consent(self):
        current, _ = self.bundle("current", 3)
        fixed, _ = self.bundle("fixed", 4, security_version=6)
        result = self.cli("--member", current, fixed)
        self.assertEqual(result.returncode, 0, result.stderr)
        plan = json.loads(result.stdout)
        self.assertEqual(plan["recovery_order"], [1])
        self.assertEqual(plan["downgrade_members"], [])
        self.assertEqual(plan["settings_restores"], [])

    def test_downgrade_consent_never_substitutes_for_settings_or_security(self):
        current, _ = self.bundle("current", 3)
        previous, _ = self.bundle("previous", 2, settings_schema=2)
        insecure, _ = self.bundle("insecure", 1, settings_schema=2, security_version=4)
        for target, options, reason in (
            (previous, (), "downgrade_not_permitted"),
            (previous, ("--allow-downgrade",), "settings_incompatible"),
            (previous, ("--allow-downgrade", "--settings-backup", "1", "1"), "settings_incompatible"),
            (insecure, ("--allow-downgrade", "--settings-backup", "1", "2"), "below_security_floor"),
        ):
            with self.subTest(reason=reason, options=options):
                result = self.cli("--member", current, target, *options)
                self.assertEqual(result.returncode, 2, result.stderr)
                refusal = json.loads(result.stderr)
                self.assertEqual((refusal["reason"], refusal["members"]), (reason, [1]))
                self.assertFalse(result.stdout)

    def test_backup_cli_rejects_duplicate_unknown_and_invalid_declarations(self):
        # Invalid declarations are refused before trying these nonexistent paths.
        for options, reason in (
            (("--settings-backup", "1", "2", "--settings-backup", "1", "2"), "duplicate_settings_backup"),
            (("--settings-backup", "2", "2"), "invalid_settings_backup_member"),
            (("--settings-backup", "-1", "2"), "invalid_settings_backup_member"),
            (("--settings-backup", "1", "0"), "invalid_settings_backup_schema"),
            (("--settings-backup", "1", "65536"), "invalid_settings_backup_schema"),
            (("--settings-backup", "1", "private-value"), "invalid_arguments"),
        ):
            with self.subTest(options=options):
                result = self.cli("--member", "missing", "missing", *options)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(json.loads(result.stderr)["reason"], reason)
                self.assertFalse(result.stdout)
                self.assertNotIn("private-value", result.stderr)

    def test_group_capability_is_required_including_held_peers(self):
        current, _ = self.bundle("current", 3)
        target, _ = self.bundle("target", 2)
        solo, _ = self.bundle("solo", 1, features=["protected_render"])
        for other_current, other_target, reason in (
            (current, solo, "target_group_feature_missing"),
            (solo, solo, "current_group_feature_missing"),
        ):
            with self.subTest(reason=reason):
                result = self.cli("--member", current, target, "--member", other_current, other_target,
                                  "--allow-downgrade")
                self.assertEqual(result.returncode, 2)
                self.assertEqual(json.loads(result.stderr)["reason"], reason)
                self.assertEqual(json.loads(result.stderr)["members"], [2])
                self.assertFalse(result.stdout)
        # A standalone recovery does not require synchronized groups.
        plan = package.plan_recovery([(current, solo)], str(self.files.store), allow_downgrade=True)
        self.assertEqual(plan["recovery_order"], [1])

    def test_revoked_current_or_target_cannot_enter_recovery_plan(self):
        current, _ = self.bundle("current", 3)
        self.files.select_key(1)
        target, _ = self.bundle("target", 2)
        for revoked in (0, 1):
            self.files.write_store(revoked=(revoked,))
            with self.subTest(revoked=revoked):
                result = self.cli("--member", current, target, "--allow-downgrade")
                self.assertEqual(result.returncode, 2)
                self.assertEqual(json.loads(result.stderr)["reason"], "revoked_signing_key")
                self.assertFalse(result.stdout)

    def test_tampered_target_and_unchanged_current_are_both_verified(self):
        current, _ = self.bundle("current", 3)
        target, _ = self.bundle("target", 2)
        for path, pair in ((target, (current, target)), (current, (current, current))):
            with self.subTest(path=Path(path).name):
                artifact = Path(path) / "artifact.bin"
                data = artifact.read_bytes()
                artifact.chmod(0o600)
                artifact.write_bytes(b"X" + data[1:])
                result = self.cli("--member", *pair, "--allow-downgrade")
                self.assertEqual(result.returncode, 2)
                self.assertEqual(json.loads(result.stderr)["reason"], "artifact_digest_mismatch")
                self.assertFalse(result.stdout)

    def test_maximum_group_all_held_has_no_mutations_or_restores(self):
        held, _ = self.bundle("held", 3)
        with patch.object(package, "verify_bundle", wraps=package.verify_bundle) as verify:
            plan = package.plan_recovery(
                [(held, held)] * MAX_MEMBERS, str(self.files.store),
                settings_backups={member: 2 for member in range(1, MAX_MEMBERS + 1)},
            )
        self.assertEqual(plan["recovery_order"], [])
        self.assertEqual(plan["settings_restores"], [])
        self.assertEqual(plan["downgrade_members"], [])
        self.assertEqual(len(plan["members"]), MAX_MEMBERS)
        self.assertEqual(verify.call_count, 1)

    def test_changing_external_trust_cannot_produce_a_plan(self):
        held, _ = self.bundle("held", 3)
        verify = package.verify_bundle

        def change_after(*args, **kwargs):
            receipt = verify(*args, **kwargs)
            self.files.write_store(revoked=(1,))
            return receipt

        with patch.object(package, "verify_bundle", side_effect=change_after):
            with self.assertRaisesRegex(PackageError, "input_changed"):
                package.plan_recovery([(held, held)], str(self.files.store))


if __name__ == "__main__":
    unittest.main()
