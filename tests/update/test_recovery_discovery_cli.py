"""Real CLI discovery and restart of signed offline recovery routes."""

from __future__ import annotations

import hashlib
from pathlib import Path
import unittest

import test_recovery_discovery as fixture
import test_route_kit_cli as cli_fixture
import test_route_kit_images as image_fixture


class RecoveryDiscoveryCLI(unittest.TestCase):
    setUp = fixture.SignedRecoveryDiscoveryTests.setUp
    bundle = fixture.SignedRecoveryDiscoveryTests.bundle
    paths = fixture.SignedRecoveryDiscoveryTests.paths
    states = fixture.SignedRecoveryDiscoveryTests.states
    bindings = fixture.SignedRecoveryDiscoveryTests.bindings
    accepted = cli_fixture.RouteKitCLI.accepted
    refused = cli_fixture.RouteKitCLI.refused

    def command(self, name, members, bridges=None, *, options=()):
        args = [name, "--trust-store", self.files.store]
        if name == "prepare-recovery-kit":
            args.extend(("--output-dir", self.output))
        for current, target in members:
            args.extend(("--member", current, target))
        for member, paths in (bridges or {}).items():
            for path in paths:
                args.extend(("--bridge", member, path))
        return self.files.cli(*args, *options)

    def reopen(self, prepared, states, *, options=()):
        args = ["open-route-kit", "--kit", self.output,
                "--kit-sha256", prepared["kit_sha256"], "--trust-store", self.files.store]
        for state in states:
            args.extend(("--member-state", state["route_position"], state["manifest_sha256"],
                         state["security_floor"], state["settings_schema"]))
        return self.files.cli(*args, *options)

    def test_cli_discovers_copies_and_resumes_the_complete_mixed_isa_recovery(self):
        routes, members, bridges = self.paths()
        policy = ("--allow-downgrade", "--settings-backup", 1, 2, "--settings-backup", 2, 2)
        found = self.accepted(self.command("discover-recovery", members, bridges, options=policy))
        self.assertEqual(found["schema"], "ffw.u02.recovery-discovery.v1")
        self.assertEqual(found["members"], self.bindings(routes))
        self.assertEqual(found["recovery_order"], [1, 2, 1, 2])
        self.assertFalse(self.output.exists())
        prepared = self.accepted(self.command("prepare-recovery-kit", members, bridges, options=policy))
        self.assertEqual(prepared["discovery"], found)
        self.assertEqual(prepared["plan"]["members"], found["members"])
        self.assertEqual(prepared["package_count"], 6)
        record = (self.output / "kit.json").read_bytes()
        self.assertEqual(hashlib.sha256(record).hexdigest(), prepared["kit_sha256"])
        for source in self.receipts:
            Path(source).rename(Path(source).with_suffix(".offline"))
        positions = [0, 0]
        for member in prepared["plan"]["recovery_order"]:
            opened = self.accepted(self.reopen(prepared, self.states(routes, positions), options=policy))
            step = opened["next_step"]
            self.assertEqual((step["member"], step["route_step"]), (member, positions[member - 1] + 1))
            self.assertEqual(step["settings_restore_schema"], 2 if step["route_step"] == 2 else None)
            self.assertTrue(step["downgrade"])
            positions[member - 1] += 1
        completed = self.accepted(self.reopen(prepared, self.states(routes, positions)))
        self.assertEqual((completed["status"], completed["next_step"]), ("complete", None))
        self.assertEqual((self.output / "kit.json").read_bytes(), record)

    def test_cli_consent_and_backup_declarations_are_not_saved_authority_to_resume(self):
        current = self.bundle("current", 30)
        target = self.bundle("target", 10, settings_schema=2)
        members = [(current, target)]
        self.refused(self.command("prepare-recovery-kit", members), "downgrade_not_permitted", members=[1])
        self.assertFalse(self.output.exists())
        self.refused(self.command("prepare-recovery-kit", members, options=("--allow-downgrade",)),
                     "no_serial_recovery_order")
        self.assertFalse(self.output.exists())
        policy = ("--allow-downgrade", "--settings-backup", 1, 2)
        prepared = self.accepted(self.command("prepare-recovery-kit", members, options=policy))
        states = self.states([[current, target]])
        self.refused(self.reopen(prepared, states), "downgrade_not_permitted")
        self.refused(self.reopen(prepared, states, options=("--allow-downgrade",)), "settings_incompatible")
        self.refused(self.reopen(prepared, states,
                                 options=("--allow-downgrade", "--settings-backup", 1, 3)), "kit_backup_mismatch")
        self.assertEqual(self.accepted(self.reopen(prepared, states, options=policy))
                         ["next_step"]["settings_restore_schema"], 2)
        states[0]["security_floor"] = 6
        self.refused(self.reopen(prepared, states, options=policy), "below_security_floor", members=[1])

    def test_cli_requires_consent_even_when_only_an_intermediate_release_is_lower(self):
        current = self.bundle("current", 10, settings_schema=2)
        bridge = self.bundle("lower-bridge", 5)
        target = self.bundle("target", 30, settings_schema=4, settings_read_min=3)
        members, bridges = [(current, target)], {1: [bridge]}
        self.refused(self.command("discover-recovery", members, bridges), "no_serial_recovery_order")
        found = self.accepted(self.command("discover-recovery", members, bridges,
                                           options=("--allow-downgrade",)))
        self.assertEqual(found["members"], self.bindings([[current, bridge, target]]))
        self.assertEqual([step["downgrade"] for step in found["steps"]], [True, False])

    def test_cli_cannot_lower_security_versions_with_downgrade_consent(self):
        current = self.bundle("current", 30)
        target = self.bundle("target", 10, security_version=4)
        self.refused(self.command("prepare-recovery-kit", [(current, target)],
                                 options=("--allow-downgrade",)), "below_security_floor", members=[1])
        self.assertFalse(self.output.exists())

    def test_cli_authenticates_unused_candidates_and_rechecks_trust_when_resuming(self):
        current = self.bundle("current", 30)
        target = self.bundle("target", 10, key=1)
        unused = self.bundle("unused", 20, key=1)
        self.files.write_store(revoked=(1,))
        self.refused(self.command("prepare-recovery-kit", [(current, current)], {1: [unused]}),
                     "revoked_signing_key", members=[1])
        self.assertFalse(self.output.exists())
        self.files.write_store()
        prepared = self.accepted(self.command("prepare-recovery-kit", [(current, target)],
                                               options=("--allow-downgrade",)))
        self.files.write_store(revoked=(1,))
        self.refused(self.reopen(prepared, self.states([[current, target]]),
                                 options=("--allow-downgrade",)), "revoked_signing_key", members=[1])

    def test_cli_bounds_and_policy_validation_precede_missing_paths_or_policies(self):
        missing = self.files.root / "never-opened-package"
        cases = (({2: [missing]}, (), "invalid_bridge_member"),
                 ({1: [missing] * 7}, (), "invalid_bridge_count"),
                 ({}, ("--settings-backup", 0, 2), "invalid_settings_backup_member"),
                 ({}, ("--settings-backup", 1, 0), "invalid_settings_backup_schema"),
                 ({}, ("--settings-backup", 1, 2, "--settings-backup", 1, 3), "duplicate_settings_backup"),
                 ({}, ("--settings-backup", "unknown", 2), "invalid_arguments"))
        for bridges, options, reason in cases:
            with self.subTest(reason=reason):
                self.refused(self.command("prepare-recovery-kit", [(missing, missing)], bridges,
                                         options=(*options, "--initramfs-policy", "a5" * 32, missing, "a5" * 32)), reason)
                self.assertFalse(self.output.exists())
        for options in (("--settings-backup-step", 1, 1, 2),
                        ("--settings-copy", 1, 1, missing, "a5" * 32)):
            with self.subTest(option=options[0]):
                self.refused(self.command("prepare-recovery-kit", [(missing, missing)], options=options),
                             "invalid_arguments")
                self.assertFalse(self.output.exists())


class RecoveryImageDiscoveryCLI(unittest.TestCase):
    setUp = image_fixture.ImageRouteTests.setUp
    bundle = image_fixture.ImageRouteTests.bundle
    policies_for = image_fixture.ImageRouteTests.policies_for
    policy_flags = image_fixture.ImageRouteTests.policy_flags
    states = image_fixture.ImageRouteTests.states
    accepted = cli_fixture.RouteKitCLI.accepted
    command = RecoveryDiscoveryCLI.command
    reopen = RecoveryDiscoveryCLI.reopen

    def test_cli_retains_only_selected_image_policies_for_portable_recovery(self):
        current = self.bundle("current", 30)
        target = self.bundle("target", 10)
        unused = self.bundle("unused", 20)
        options = ("--allow-downgrade", *self.policy_flags([[current, target, unused]]))
        prepared = self.accepted(self.command("prepare-recovery-kit", [(current, target)], {1: [unused]},
                                               options=options))
        selected = {self.receipts[path]["manifest_sha256"] for path in (current, target)}
        self.assertEqual({path.stem for path in (self.output / "policies").iterdir()}, selected)
        self.assertEqual({row["manifest_sha256"] for row in prepared["discovery"]["initramfs_policies"]}, selected)
        for source in (current, target, unused):
            Path(source).rename(Path(source).with_suffix(".offline"))
        for source in self.policy_files.values():
            source.rename(source.with_suffix(".offline"))
        opened = self.accepted(self.reopen(prepared, self.states([[current, target]]),
                                           options=("--allow-downgrade",)))
        self.assertIn("initramfs", opened["next_step"])
        self.assertEqual(opened["next_step"]["target_manifest_sha256"], self.receipts[target]["manifest_sha256"])


if __name__ == "__main__":
    unittest.main()
