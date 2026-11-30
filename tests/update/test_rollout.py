"""Group planning via signed packages and an independent serial-order oracle."""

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
from ffw_rollout import MAX_MEMBERS, RolloutError, upgrade_order


def image(version, schema, low, high):
    return dict(configuration(), version=version, wire_schema=schema,
                wire_read_min=low, wire_read_max=high, manifest_sha256=str(version))


class GroupOrder(unittest.TestCase):
    def test_plans_match_exhaustive_permutations(self):
        rng = random.Random(100211)
        windows = [(schema, low, high) for low in range(1, 4) for high in range(low, 4)
                   for schema in range(low, high + 1)]
        def playable(images):
            return all(reader["wire_read_min"] <= sender["wire_schema"] <= reader["wire_read_max"]
                       for reader in images for sender in images)
        for run in range(1500):
            size = 2 + run % 3
            pairs = [(image(1, *rng.choice(windows)), image(2, *rng.choice(windows)))
                     for _ in range(size)]
            if run % 2:
                pairs[0] = (pairs[0][0], pairs[0][0])
            current = [a for a, _ in pairs]
            changed = [i for i, (a, b) in enumerate(pairs) if a != b]
            solutions = set()
            if playable(current):
                for order in itertools.permutations(changed):
                    state = current.copy()
                    for i in order:
                        state[i] = pairs[i][1]
                        if not playable(state):
                            break
                    else:
                        solutions.add(tuple(i + 1 for i in order))
            with self.subTest(run=run):
                if solutions:
                    self.assertIn(tuple(upgrade_order(pairs)), solutions)
                else:
                    with self.assertRaises(RolloutError):
                        upgrade_order(pairs)

    def test_endpoints_and_cycle_are_distinct_failures(self):
        v1 = image(1, 1, 1, 1)
        v2 = image(2, 2, 2, 2)
        for pairs, reason in (
            ([(v1, v2), (v2, v2)], "current_group_wire_incompatible"),
            ([(v1, v2), (v1, v1)], "candidate_group_wire_incompatible"),
            ([(v1, v2), (v1, v2)], "no_serial_upgrade_order"),
        ):
            with self.subTest(reason=reason), self.assertRaises(RolloutError) as caught:
                upgrade_order(pairs)
            self.assertEqual(caught.exception.code, reason)
            self.assertEqual(set(caught.exception.members), {1, 2})

    def test_per_member_checks(self):
        old = image(2, 1, 1, 2)
        newer = image(3, 2, 1, 2)
        for field, wrong, reason in (
            ("profile_id", "other", "wrong_board"), ("hw_rev", "R2", "hardware_revision_mismatch"),
            ("kernel_profile", "other", "kernel_profile_mismatch"), ("isa", "mips32r2-be", "isa_mismatch"),
            ("version", 2, "version_reused"), ("version", 1, "downgrade_not_permitted"),
            ("security_version", 4, "below_security_floor"),
            ("calibration_schema", 2, "calibration_schema_mismatch"),
            ("settings_schema", 2, "settings_incompatible"),
        ):
            with self.subTest(field=field), self.assertRaises(RolloutError) as caught:
                upgrade_order([(old, dict(newer, **{field: wrong}))])
            self.assertEqual((caught.exception.code, caught.exception.members), (reason, (1,)))

    def test_member_bound_precedes_file_io(self):
        for members in ([], [("absent", "absent")] * (MAX_MEMBERS + 1)):
            with self.assertRaisesRegex(PackageError, "invalid_member_count"):
                package.plan_rollout(members, "missing")


class SignedPlan(unittest.TestCase):
    def setUp(self):
        self.files = test_release_policy.ReleasePolicyFiles()
        self.files.setUp()

    def bundle(self, name, version, wire, *, isa="ppc32-be"):
        fixture = self.files
        config = dict(configuration(), version=version, isa=isa, wire_schema=wire[0],
                      wire_read_min=wire[1], wire_read_max=wire[2])
        fixture.config.write_text(json.dumps(config), encoding="utf-8")
        path = fixture.root / name
        receipt = fixture.create(path, strict=False)
        return str(path), receipt["manifest_sha256"]

    def test_cli_orders_mixed_architectures_and_retains_held_member(self):
        first_old, h1 = self.bundle("p-old", 1, (1, 1, 2))
        first_new, h2 = self.bundle("p-new", 2, (2, 2, 2))
        other_old, _ = self.bundle("m-old", 1, (1, 1, 2), isa="mips32r2-be")
        self.files.select_key(1)
        other_new, _ = self.bundle("m-new", 2, (2, 1, 2), isa="mips32r2-be")
        peer, h3 = self.bundle("peer", 1, (2, 1, 2))
        # The held peer's schema 2 must be readable by every starting member.
        # Member 1's candidate cannot read the old schema of member 2.
        result = self.files.cli(
            "plan-rollout", "--trust-store", self.files.store,
            "--member", first_old, first_new, "--member", other_old, other_new, "--member", peer, peer,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        plan = json.loads(result.stdout)
        self.assertEqual(plan["upgrade_order"], [2, 1])
        self.assertEqual(plan["members"][0], dict(member=1, current_manifest_sha256=h1,
                                                   candidate_manifest_sha256=h2))
        self.assertEqual(plan["members"][2], dict(member=3, current_manifest_sha256=h3,
                                                   candidate_manifest_sha256=h3))
        self.assertEqual(plan["device_admission"], "not_evaluated")
        self.assertNotIn(str(self.files.root), str(plan))

    def test_tampered_and_revoked_packages_cannot_enter_a_plan(self):
        old, _ = self.bundle("old", 1, (1, 1, 2))
        self.files.select_key(1)
        new, _ = self.bundle("new", 2, (2, 1, 2))
        self.files.write_store(revoked=(1,))
        with self.assertRaisesRegex(PackageError, "revoked_signing_key"):
            package.plan_rollout([(old, new)], str(self.files.store))
        self.files.write_store()
        artifact = Path(new) / "artifact.bin"
        original = artifact.read_bytes()
        artifact.chmod(0o600)
        artifact.write_bytes(b"X" + original[1:])
        result = self.files.cli("plan-rollout", "--member", old, new, "--trust-store", self.files.store)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stderr)["reason"], "artifact_digest_mismatch")
        self.assertEqual(json.loads(result.stderr)["members"], [1])
        self.assertFalse(result.stdout)

    def test_group_capability_is_required_even_for_wire_compatible_packages(self):
        old, _ = self.bundle("old", 1, (1, 1, 2))
        new, _ = self.bundle("new", 2, (2, 1, 2))
        config = dict(configuration(), features=["protected_render"], version=3)
        self.files.config.write_text(json.dumps(config), encoding="utf-8")
        solo = str(self.files.root / "standalone")
        self.files.create(solo, strict=False)
        for member, reason in (
            ((old, solo), "candidate_group_feature_missing"),
            ((solo, solo), "current_group_feature_missing"),
        ):
            with self.subTest(reason=reason):
                result = self.files.cli(
                    "plan-rollout", "--member", old, new, "--member", *member,
                    "--trust-store", self.files.store,
                )
                self.assertEqual(result.returncode, 2)
                refusal = json.loads(result.stderr)
                self.assertEqual((refusal["reason"], refusal["members"]), (reason, [2]))
                self.assertFalse(result.stdout)
        standalone = package.plan_rollout([(old, solo)], str(self.files.store))
        self.assertEqual(standalone["upgrade_order"], [1])

    def test_each_snapshot_once_and_trust_replacement_fails(self):
        old, _ = self.bundle("old", 1, (1, 1, 1))
        with patch.object(package, "verify_bundle", wraps=package.verify_bundle) as verify:
            result = package.plan_rollout([(old, old)] * MAX_MEMBERS, str(self.files.store))
            self.assertEqual(result["upgrade_order"], [])
            self.assertEqual(verify.call_count, 1)
        verify = package.verify_bundle
        def change_after(*args, **kwargs):
            receipt = verify(*args, **kwargs)
            self.files.write_store(revoked=(1,))
            return receipt
        with patch.object(package, "verify_bundle", side_effect=change_after):
            with self.assertRaisesRegex(PackageError, "input_changed"):
                package.plan_rollout([(old, old)], str(self.files.store))


if __name__ == "__main__":
    unittest.main()
