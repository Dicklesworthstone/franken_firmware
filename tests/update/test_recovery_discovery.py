"""Signed recovery discovery, complete portable kits, and current input custody.

All packages use synthetic payloads and test keys. Simulated observations are
provided independently; these tests never execute or install package contents.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/update"))
sys.path.insert(0, str(ROOT / "tests/update"))

import ffw_migration as migration
import ffw_package as package
import ffw_recovery as recovery
import ffw_route_kit as kit
import ffw_settings as settings
from ffw_errors import PackageError
import test_migration_discovery
import test_route_kit
import test_route_kit_images
import test_route_settings


class SignedRecoveryDiscoveryTests(unittest.TestCase):
    setUp = test_route_kit.RouteKits.setUp
    bundle = test_route_kit.RouteKits.bundle
    states = test_route_kit.RouteKits.states
    open = test_route_kit.RouteKits.open
    bindings = test_migration_discovery.SignedDiscoveryTests.bindings
    assert_safe_schedule = test_migration_discovery.SignedDiscoveryTests.assert_safe_schedule

    def paths(self):
        routes, extras = [], {}
        for member, isa, bridge_schema in ((1, "ppc32-be", 2), (2, "mips32r2-be", 1)):
            route = [
                self.bundle(f"member-{member}-current", 30, (2, 2, 2), isa=isa),
                self.bundle(f"member-{member}-bridge", 20, (bridge_schema, 1, 2), isa=isa),
                self.bundle(f"member-{member}-target", 10, (1, 1, 1), isa=isa, settings_schema=2),
            ]
            routes.append(route)
            extras[member] = [
                self.bundle(f"member-{member}-unneeded", 15, (2, 2, 2), isa=isa), route[1],
            ]
        return routes, [(route[0], route[-1]) for route in routes], extras

    def discover(self, members, bridges=None, **policy):
        return recovery.discover_recovery(members, str(self.files.store), bridges=bridges, **policy)

    def prepare(self, members, bridges=None, *, output=None, **policy):
        return recovery.prepare_recovery_kit(
            members, str(output or self.output), str(self.files.store), bridges=bridges, **policy)

    def test_signed_mixed_isa_rollback_discovers_bridges_and_exact_restoration_steps(self):
        routes, members, bridges = self.paths()
        policy = {"allow_downgrade": True, "settings_backups": {1: 2, 2: 2}}
        with self.assertRaisesRegex(PackageError, "no_serial_recovery_order"):
            package.plan_recovery(members, str(self.files.store), **policy)
        result = self.discover(members, bridges, **policy)
        self.assertEqual(result["schema"], "ffw.u02.recovery-discovery.v1")
        self.assertEqual(result["status"], "planned")
        self.assertEqual(result["members"], self.bindings(routes))
        self.assertEqual(result["recovery_order"], [1, 2, 1, 2])
        self.assertGreater(result["states_explored"], 0)
        self.assertEqual(result["device_admission"], "not_evaluated")
        self.assertEqual([(step["member"], step["route_step"], step["settings_restore_schema"])
                          for step in result["steps"]], [(1, 1, None), (2, 1, None), (1, 2, 2), (2, 2, 2)])
        for step in result["steps"]:
            route = routes[step["member"] - 1]
            self.assertTrue(step["downgrade"])
            self.assertEqual(step["current_manifest_sha256"],
                             self.receipts[route[step["route_step"] - 1]]["manifest_sha256"])
            self.assertEqual(step["target_manifest_sha256"],
                             self.receipts[route[step["route_step"]]]["manifest_sha256"])
        self.assert_safe_schedule(routes, result["recovery_order"])
        self.assertNotIn(str(self.files.root), json.dumps(result))
        self.assertFalse(self.output.exists())

    def test_selected_complete_kit_survives_loss_of_every_original_candidate(self):
        routes, members, bridges = self.paths()
        policy = {"allow_downgrade": True, "settings_backups": {1: 2, 2: 2}}
        prepared = self.prepare(members, bridges, **policy)
        self.assertEqual(prepared["schema"], kit.ROUTE_KIT_SCHEMA)
        self.assertEqual(prepared["plan"]["members"], self.bindings(routes))
        self.assertEqual(prepared["discovery"]["members"], self.bindings(routes))
        by_step = lambda rows: sorted(rows, key=lambda row: (row["member"], row["route_step"]))
        self.assertEqual(by_step(prepared["plan"]["steps"]), by_step(prepared["discovery"]["steps"]))
        self.assert_safe_schedule(routes, prepared["plan"]["recovery_order"])
        self.assertEqual(prepared["package_count"], 6)
        selected = {self.receipts[path]["manifest_sha256"] for route in routes for path in route}
        self.assertEqual({path.name for path in (self.output / "packages").iterdir()}, selected)
        # Schema declarations do not create or claim possession of backup bytes.
        self.assertEqual({path.name for path in self.output.iterdir()}, {"kit.json", "packages"})
        record = (self.output / "kit.json").read_bytes()
        self.assertEqual(hashlib.sha256(record).hexdigest(), prepared["kit_sha256"])
        self.assertNotIn(str(self.files.root), record.decode())
        for route in routes:
            for source in route:
                saved = self.output / "packages" / self.receipts[source]["manifest_sha256"]
                for name in package.BUNDLE_FILES:
                    self.assertEqual((saved / name).read_bytes(), (Path(source) / name).read_bytes())
                    self.assertNotEqual((saved / name).stat().st_ino, (Path(source) / name).stat().st_ino)
        for source in self.receipts:
            Path(source).rename(Path(source).with_suffix(".offline"))
        positions = [0, 0]
        for member in prepared["plan"]["recovery_order"]:
            opened = self.open(prepared, self.states(routes, positions), **policy)
            step = opened["next_step"]
            self.assertEqual((step["member"], step["route_step"]), (member, positions[member - 1] + 1))
            positions[member - 1] += 1
            self.assertEqual(step["target_manifest_sha256"],
                             self.receipts[routes[member - 1][positions[member - 1]]]["manifest_sha256"])
        completed = self.open(prepared, self.states(routes, positions))
        self.assertEqual((completed["status"], completed["next_step"]), ("complete", None))
        self.assertEqual((self.output / "kit.json").read_bytes(), record)

    def test_direct_recovery_keeps_held_members_and_ignores_unused_backup_declarations(self):
        current = self.bundle("current", 30)
        target = self.bundle("target", 10)
        unused = self.bundle("unused-wrong-identity", 20, profile_id="other-board")
        found = self.discover([(current, target), (current, current)], {1: [unused], 2: [target]},
                              allow_downgrade=True, settings_backups={1: 2, 2: 2})
        self.assertEqual(found["members"], self.bindings([[current, target], [current]]))
        self.assertEqual(found["recovery_order"], [1])
        self.assertEqual(found["states_explored"], 0)
        self.assertIsNone(found["steps"][0]["settings_restore_schema"])

    def test_candidate_order_and_duplicate_inputs_do_not_change_the_receipt(self):
        _routes, members, bridges = self.paths()
        policy = {"allow_downgrade": True, "settings_backups": {1: 2, 2: 2}}
        first = self.discover(members, bridges, **policy)
        reordered = {member: [*reversed(paths), paths[-1]] for member, paths in reversed(bridges.items())}
        self.assertEqual(self.discover(members, reordered, **policy), first)
        prepared = self.prepare(members, bridges, **policy)
        repeated = self.prepare(members, reordered, output=self.files.root / "repeat-kit", **policy)
        self.assertEqual(repeated, prepared)
        self.assertNotIn(str(self.files.root), json.dumps(prepared))

    def test_net_corrective_route_requires_consent_for_its_intermediate_downgrade(self):
        current = self.bundle("current", 10, settings_schema=2)
        bridge = self.bundle("lower-bridge", 5, settings_schema=3)
        target = self.bundle("higher-target", 30, settings_schema=4, settings_read_min=3)
        members, bridges = [(current, target)], {1: [bridge]}
        with self.assertRaisesRegex(PackageError, "no_serial_recovery_order"):
            self.prepare(members, bridges)
        self.assertFalse(self.output.exists())
        selected = self.discover(members, bridges, allow_downgrade=True)
        self.assertEqual(selected["members"], self.bindings([[current, bridge, target]]))
        self.assertEqual([step["downgrade"] for step in selected["steps"]], [True, False])
        self.assertEqual([step["settings_restore_schema"] for step in selected["steps"]], [None, None])

    def test_explicit_consent_never_lowers_an_endpoint_or_intermediate_security_floor(self):
        current = self.bundle("current", 30)
        target = self.bundle("low-floor-target", 10, security_version=4)
        with self.assertRaisesRegex(PackageError, "below_security_floor"):
            self.prepare([(current, target)], allow_downgrade=True)
        self.assertFalse(self.output.exists())
        higher = self.bundle("higher-target", 40, settings_schema=4, settings_read_min=3)
        old = self.bundle("old-settings", 10, settings_schema=2)
        overshoot = self.bundle("overshoot", 20, security_version=6)
        with self.assertRaisesRegex(PackageError, "no_serial_recovery_order"):
            self.prepare([(old, higher)], {1: [overshoot]}, allow_downgrade=True)
        self.assertFalse(self.output.exists())

    def test_reopening_requires_fresh_consent_backup_and_observed_security_floor(self):
        current = self.bundle("current", 30)
        target = self.bundle("target", 10, settings_schema=2)
        routes = [[current, target]]
        policy = {"allow_downgrade": True, "settings_backups": {1: 2}}
        prepared = self.prepare([(current, target)], **policy)
        states = self.states(routes)
        with self.assertRaisesRegex(PackageError, "downgrade_not_permitted"):
            self.open(prepared, states)
        with self.assertRaisesRegex(PackageError, "settings_incompatible"):
            self.open(prepared, states, allow_downgrade=True)
        with self.assertRaisesRegex(PackageError, "kit_backup_mismatch"):
            self.open(prepared, states, allow_downgrade=True, settings_backups={1: 3})
        self.assertEqual(self.open(prepared, states, **policy)["next_step"]["settings_restore_schema"], 2)
        states[0]["security_floor"] = 6
        with self.assertRaisesRegex(PackageError, "below_security_floor"):
            self.open(prepared, states, **policy)

    def test_current_trust_revocation_invalidates_an_already_prepared_future_release(self):
        current = self.bundle("current", 30)
        target = self.bundle("target", 10, key=1)
        prepared = self.prepare([(current, target)], allow_downgrade=True)
        before = (self.output / "kit.json").read_bytes()
        self.files.write_store(revoked=(1,))
        with self.assertRaisesRegex(PackageError, "revoked_signing_key"):
            self.open(prepared, self.states([[current, target]]), allow_downgrade=True)
        self.assertEqual((self.output / "kit.json").read_bytes(), before)

    def test_unselected_packages_are_authenticated_under_current_trust_before_search(self):
        current = self.bundle("current", 30)
        target = self.bundle("target", 10)
        unused = self.bundle("unused", 20, key=1)
        for store, reason in (({"revoked": (1,)}, "revoked_signing_key"),
                              ({"members": (0,)}, "unknown_signing_key")):
            self.files.write_store(**store)
            with self.subTest(reason=reason), patch.object(recovery.search, "discover_recovery") as searched:
                with self.assertRaisesRegex(PackageError, reason) as caught:
                    self.prepare([(current, target)], {1: [unused]}, allow_downgrade=True)
                self.assertEqual(caught.exception.members, (1,))
                searched.assert_not_called()
            self.assertFalse(self.output.exists())
        self.files.write_store()
        payload = Path(unused) / "artifact.bin"
        payload.chmod(0o600)
        content = payload.read_bytes()
        payload.write_bytes(bytes([content[0] ^ 1]) + content[1:])
        with self.assertRaisesRegex(PackageError, "artifact_digest_mismatch"):
            self.prepare([(current, target)], {1: [unused]}, allow_downgrade=True)
        self.assertFalse(self.output.exists())

    def test_invalid_pool_and_policy_are_refused_before_opening_any_package_or_trust_file(self):
        members = [("absent-current", "absent-target")]
        cases = (({}, {"allow_downgrade": 1}, "invalid_recovery_policy"),
                 ({}, {"settings_backups": {True: 2}}, "invalid_settings_backup_member"),
                 ({}, {"settings_backups": {1: 0}}, "invalid_settings_backup_schema"),
                 ({2: ["absent"]}, {}, "invalid_bridge_member"),
                 ({1: ["absent"] * 7}, {}, "invalid_bridge_count"))
        for bridges, options, reason in cases:
            with self.subTest(reason=reason), patch.object(migration, "_external_trust_store") as opened:
                with self.assertRaisesRegex(PackageError, reason):
                    self.prepare(members, bridges, **options)
                opened.assert_not_called()
            self.assertFalse(self.output.exists())

    def test_changed_earlier_package_is_refused_before_output_creation(self):
        current = self.bundle("current", 30)
        target = self.bundle("target", 10)
        unused = self.bundle("unused", 20)
        verify, changed = package.verify_bundle, []

        def alter_after_later(*args, **kwargs):
            checked = verify(*args, **kwargs)
            if Path(args[0]) == Path(unused):
                payload = Path(current) / "artifact.bin"
                payload.chmod(0o600)
                payload.write_bytes(payload.read_bytes() + b"x")
                changed.append(True)
            return checked

        with patch.object(package, "verify_bundle", side_effect=alter_after_later):
            with self.assertRaisesRegex(PackageError, "input_changed"):
                self.prepare([(current, target)], {1: [unused]}, allow_downgrade=True)
        self.assertTrue(changed)
        self.assertFalse(self.output.exists())

    def test_trust_change_during_search_is_refused_before_output_creation(self):
        current = self.bundle("current", 30)
        target = self.bundle("target", 10)
        search = recovery.search.discover_recovery

        def alter_trust(*args, **kwargs):
            selected = search(*args, **kwargs)
            self.files.write_store(revoked=(1,))
            return selected

        with patch.object(recovery.search, "discover_recovery", side_effect=alter_trust):
            with self.assertRaisesRegex(PackageError, "input_changed"):
                self.prepare([(current, target)], allow_downgrade=True)
        self.assertFalse(self.output.exists())

    def test_unused_input_remains_in_custody_while_selected_packages_are_copied(self):
        current = self.bundle("current", 30)
        target = self.bundle("target", 10)
        unused = self.bundle("unused", 20)
        copied, changed = kit._copy_package, []

        def alter_after_copy(*args, **kwargs):
            result = copied(*args, **kwargs)
            if not changed:
                payload = Path(unused) / "artifact.bin"
                payload.chmod(0o600)
                content = payload.read_bytes()
                payload.write_bytes(content[:-1] + bytes([content[-1] ^ 1]))
                changed.append(True)
            return result

        with patch.object(kit, "_copy_package", side_effect=alter_after_copy):
            with self.assertRaisesRegex(PackageError, "input_changed"):
                self.prepare([(current, target)], {1: [unused]}, allow_downgrade=True)
        self.assertTrue(changed)

    def test_selected_bundle_replacement_during_copy_cannot_return_a_successful_pin(self):
        current = self.bundle("current", 30)
        target = self.bundle("target", 10)
        copied, changed = kit._copy_package, []

        def replace_after_copy(*args, **kwargs):
            result = copied(*args, **kwargs)
            if not changed:
                manifest = Path(current) / "manifest.ffwm"
                original = manifest.read_bytes()
                manifest.rename(manifest.with_suffix(".original"))
                manifest.write_bytes(original)
                manifest.chmod(0o400)
                changed.append(True)
            return result

        with patch.object(kit, "_copy_package", side_effect=replace_after_copy):
            with self.assertRaises(PackageError):
                self.prepare([(current, target)], allow_downgrade=True)
        self.assertTrue(changed)

    def test_output_inside_an_unused_candidate_or_existing_destination_is_never_created_over(self):
        current = self.bundle("current", 30)
        target = self.bundle("target", 10)
        unused = self.bundle("unused", 20)
        output = Path(unused) / "new-kit"
        with self.assertRaisesRegex(PackageError, "output_inside_bundle"):
            self.prepare([(current, target)], {1: [unused]}, output=output, allow_downgrade=True)
        self.assertFalse(output.exists())
        self.output.mkdir()
        sentinel = self.output / "keep"
        sentinel.write_bytes(b"existing")
        with self.assertRaisesRegex(PackageError, "output_exists"):
            self.prepare([(current, target)], allow_downgrade=True)
        self.assertEqual(sentinel.read_bytes(), b"existing")


class SignedRecoverySettingsCopyTests(unittest.TestCase):
    setUp = test_route_settings.RouteSettingsTests.setUp
    bundle = test_route_kit.RouteKits.bundle
    states = test_route_kit.RouteKits.states
    open = test_route_kit.RouteKits.open
    restore = test_route_settings.RouteSettingsTests.restore
    paths = SignedRecoveryDiscoveryTests.paths
    prepare = SignedRecoveryDiscoveryTests.prepare
    bindings = SignedRecoveryDiscoveryTests.bindings

    def test_discovered_step_copies_survive_every_original_and_restore_only_settings(self):
        routes, members, bridges = self.paths()
        original = self.files.root / "pinned-backup.json"
        original.write_bytes(self.backups[2].to_bytes())
        original.chmod(0o600)
        raw = original.read_bytes()
        pin = hashlib.sha256(raw).hexdigest()
        backup = settings.load_settings_backup(original, expected_backup_sha256=pin)
        prepared = self.prepare(members, bridges, allow_downgrade=True, settings_copies={1: backup, 2: backup})
        self.assertEqual(prepared["schema"], kit.SETTINGS_ROUTE_KIT_SCHEMA)
        self.assertEqual(prepared["plan"]["members"], self.bindings(routes))
        self.assertEqual(prepared["settings_backups"], [])
        self.assertEqual(prepared["step_settings_backups"], [
            {"member": member, "route_step": 2, "schema": 2} for member in (1, 2)])
        self.assertEqual(prepared["settings_copies"], [
            {"member": member, "route_step": 2, "settings_schema": 2,
             "backup_sha256": pin, "backup_size": len(raw)} for member in (1, 2)])
        self.assertEqual([path.name for path in (self.output / "settings").iterdir()], [pin + ".json"])
        self.assertEqual((self.output / "settings" / (pin + ".json")).read_bytes(), raw)
        for source in [original, *self.source_files, *map(Path, self.receipts)]:
            source.rename(source.with_suffix(source.suffix + ".offline"))
        consent = {(1, 2): 2, (2, 2): 2}
        positions = [0, 0]
        for member in prepared["plan"]["recovery_order"]:
            observed = self.states(routes, positions)
            selected = self.open(prepared, observed, allow_downgrade=True, step_settings_backups=consent)
            step = selected["next_step"]
            self.assertEqual((step["member"], step["route_step"]), (member, positions[member - 1] + 1))
            if step["route_step"] == 1:
                self.assertNotIn("settings_backup", step)
            else:
                self.assertEqual(step["settings_backup"]["backup_sha256"], pin)
                output = self.files.root / f"member-{member}-restored.journal"
                restored = self.restore(prepared, observed, member=member, output=output,
                                        allow_downgrade=True, step_settings_backups=consent)
                actual = test_route_settings.observed_journal(output.read_bytes()).state
                self.assertEqual(actual[1], dict(backup.settings))
                for namespace in range(2, 6):
                    self.assertEqual(actual[namespace], self.current_state[namespace])
                self.assertEqual(restored["settings_restore"]["backup_sha256"], pin)
                self.assertEqual(self.current.read_bytes(), self.current_bytes)
            positions[member - 1] += 1
        self.assertEqual(self.open(prepared, self.states(routes, positions))["status"], "complete")
        self.assertNotIn(str(self.files.root), json.dumps(prepared))

    def test_copied_bytes_do_not_replace_fresh_consent_state_or_current_trust(self):
        current = self.bundle("current", 30)
        target = self.bundle("target", 10, settings_schema=2, key=1)
        prepared = self.prepare([(current, target)], allow_downgrade=True, settings_copies={1: self.backups[2]})
        states = self.states([[current, target]])
        for policy, reason in (({}, "downgrade_not_permitted"),
                               ({"allow_downgrade": True}, "settings_incompatible"),
                               ({"allow_downgrade": True, "step_settings_backups": {(1, 1): 3}},
                                "kit_backup_mismatch")):
            with self.subTest(reason=reason), self.assertRaisesRegex(PackageError, reason):
                self.open(prepared, states, **policy)
        policy = {"allow_downgrade": True, "step_settings_backups": {(1, 1): 2}}
        self.assertEqual(self.open(prepared, states, **policy)["next_step"]["settings_restore_schema"], 2)
        states[0]["security_floor"] = 6
        with self.assertRaisesRegex(PackageError, "below_security_floor"):
            self.open(prepared, states, **policy)
        states[0]["security_floor"] = 5
        self.files.write_store(revoked=(1,))
        with self.assertRaisesRegex(PackageError, "revoked_signing_key"):
            self.open(prepared, states, **policy)

    def test_valid_unused_member_copies_are_excluded_from_the_selected_kit(self):
        current = self.bundle("current", 30)
        target = self.bundle("target", 10, settings_schema=2)
        prepared = self.prepare([(current, target), (current, current)], allow_downgrade=True,
                                settings_copies={1: self.backups[2], 2: self.backups[3]})
        self.assertEqual([(row["member"], row["route_step"]) for row in prepared["settings_copies"]], [(1, 1)])
        selected = hashlib.sha256(self.backups[2].to_bytes()).hexdigest()
        self.assertEqual({path.name for path in (self.output / "settings").iterdir()}, {selected + ".json"})

    def test_no_required_restoration_omits_all_copies_and_uses_the_normal_kit_format(self):
        current = self.bundle("current", 30)
        target = self.bundle("target", 10)
        prepared = self.prepare([(current, target)], allow_downgrade=True,
                                settings_backups={}, settings_copies={1: self.backups[2]})
        self.assertEqual(prepared["schema"], kit.ROUTE_KIT_SCHEMA)
        self.assertEqual(prepared["settings_backups"], [])
        self.assertNotIn("settings_copies", prepared)
        self.assertFalse((self.output / "settings").exists())
        selected = self.open(prepared, self.states([[current, target]]), allow_downgrade=True)
        self.assertIsNone(selected["next_step"]["settings_restore_schema"])
        self.assertNotIn("settings_backup", selected["next_step"])

    def test_conflicting_modes_and_invalid_unused_copies_fail_before_package_io(self):
        pairs = [("absent-current", "absent-target")] * 2
        for copies, declarations, reason in (
                ({1: self.backups[2]}, {1: 2}, "settings_copy_conflict"),
                ({1: self.backups[2]}, {2: 3}, "settings_copy_conflict"),
                ({1: self.backups[2], 2: settings.SettingsBackup(0, "a" * 64, ())}, {}, "invalid_settings_schema"),
                ({}, {}, "invalid_settings_copies")):
            with self.subTest(reason=reason), patch.object(recovery, "_verified_candidates") as opened:
                with self.assertRaisesRegex(PackageError, reason):
                    self.prepare(pairs, settings_copies=copies, settings_backups=declarations)
                opened.assert_not_called()
            self.assertFalse(self.output.exists())

    def test_member_copy_mapping_is_frozen_before_search_and_selected_step_binding(self):
        current = self.bundle("current", 30)
        target = self.bundle("target", 10, settings_schema=2)
        supplied = {1: self.backups[2]}
        search = recovery.search.discover_recovery

        def change_caller_mapping(*args, **kwargs):
            selected = search(*args, **kwargs)
            supplied[1] = self.backups[3]
            return selected

        with patch.object(recovery.search, "discover_recovery", side_effect=change_caller_mapping):
            prepared = self.prepare([(current, target)], allow_downgrade=True, settings_copies=supplied)
        expected = hashlib.sha256(self.backups[2].to_bytes()).hexdigest()
        self.assertEqual(prepared["settings_copies"][0]["backup_sha256"], expected)
        self.assertEqual((self.output / "settings" / (expected + ".json")).read_bytes(), self.backups[2].to_bytes())


class SignedRecoveryImageTests(unittest.TestCase):
    setUp = test_route_kit_images.ImageRouteTests.setUp
    bundle = test_route_kit_images.ImageRouteTests.bundle
    policies_for = test_route_kit_images.ImageRouteTests.policies_for
    states = test_route_kit_images.ImageRouteTests.states

    def test_verified_recovery_images_and_selected_policies_reopen_without_source_files(self):
        current = self.bundle("current", 30)
        target = self.bundle("target", 10)
        unused = self.bundle("unused", 20)
        prepared = recovery.prepare_recovery_kit(
            [(current, target)], str(self.output), str(self.files.store), bridges={1: [unused]},
            allow_downgrade=True, initramfs_policies=self.policies_for([[current, target, unused]]))
        self.assertEqual(prepared["schema"], kit.IMAGE_ROUTE_KIT_SCHEMA)
        selected = {self.receipts[path]["manifest_sha256"] for path in (current, target)}
        self.assertEqual({row["manifest_sha256"] for row in prepared["discovery"]["initramfs_policies"]}, selected)
        self.assertEqual({path.name for path in (self.output / "packages").iterdir()}, selected)
        self.assertEqual({path.stem for path in (self.output / "policies").iterdir()}, selected)
        self.assertNotIn("PRIVATE-SOURCE-MARKER", json.dumps(prepared))
        for source in (current, target, unused):
            Path(source).rename(Path(source).with_suffix(".offline"))
        for source in self.policy_files.values():
            source.rename(source.with_suffix(".offline"))
        opened = kit.open_route_kit(str(self.output), str(self.files.store), prepared["kit_sha256"],
                                   self.states([[current, target]]), allow_downgrade=True)
        self.assertIn("initramfs", opened["next_step"])
        self.assertEqual(opened["next_step"]["target_manifest_sha256"], self.receipts[target]["manifest_sha256"])

    def test_unused_candidate_requires_its_complete_image_policy_before_search(self):
        current = self.bundle("current", 30)
        target = self.bundle("target", 10)
        unused = self.bundle("unused", 20)
        with patch.object(recovery.search, "discover_recovery") as searched:
            with self.assertRaisesRegex(PackageError, "initramfs_policy_coverage"):
                recovery.prepare_recovery_kit(
                    [(current, target)], str(self.output), str(self.files.store), bridges={1: [unused]},
                    allow_downgrade=True, initramfs_policies=self.policies_for([[current, target]]))
            searched.assert_not_called()
        self.assertFalse(self.output.exists())

    def test_wrong_target_unused_image_is_rejected_before_search(self):
        current = self.bundle("current", 30)
        target = self.bundle("target", 10)
        wrong = self.bundle("wrong-image", 20, speaker_isa="mips32r2-be")
        with patch.object(recovery.search, "discover_recovery") as searched:
            with self.assertRaisesRegex(PackageError, "initramfs_elf_target"):
                recovery.prepare_recovery_kit(
                    [(current, target)], str(self.output), str(self.files.store), bridges={1: [wrong]},
                    allow_downgrade=True, initramfs_policies=self.policies_for([[current, target, wrong]]))
            searched.assert_not_called()
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
