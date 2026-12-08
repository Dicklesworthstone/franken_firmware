"""Signed bridge selection, portable selected kits, and exact input custody."""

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
import ffw_route_kit as kit
from ffw_errors import PackageError
import test_route_kit
import test_route_kit_images


class SignedDiscoveryTests(unittest.TestCase):
    setUp = test_route_kit.RouteKits.setUp
    bundle = test_route_kit.RouteKits.bundle
    states = test_route_kit.RouteKits.states

    def paths(self):
        routes, extras = [], {}
        for member, isa, bridge_schema in ((1, "ppc32-be", 1), (2, "mips32r2-be", 2)):
            route = [self.bundle(f"member-{member}-{version}", version, wire, isa=isa)
                     for version, wire in ((10, (1, 1, 1)), (20, (bridge_schema, 1, 2)), (30, (2, 2, 2)))]
            routes.append(route)
            extras[member] = [
                self.bundle(f"member-{member}-unneeded", 15, (1, 1, 1), isa=isa), route[1],
            ]
        return routes, [(r[0], r[-1]) for r in routes], extras

    def discover(self, members, bridges=None, **options):
        return migration.discover_migration(members, str(self.files.store), bridges=bridges, **options)

    def prepare(self, members, bridges=None, *, output=None, **options):
        return migration.prepare_migration_kit(
            members, str(output or self.output), str(self.files.store), bridges=bridges, **options)

    def bindings(self, routes):
        return [{"member": member, "route_manifest_sha256": [self.receipts[p]["manifest_sha256"] for p in route]}
                for member, route in enumerate(routes, 1)]

    def assert_safe_schedule(self, routes, order):
        # Independent wire inequalities for every intermediate installed group.
        positions = [0] * len(routes)
        for member in order:
            positions[member - 1] += 1
            installed = [self.receipts[route[position]] for route, position in zip(routes, positions)]
            for reader in installed:
                for sender in installed:
                    self.assertLessEqual(reader["wire_read_min"], sender["wire_schema"])
                    self.assertLessEqual(sender["wire_schema"], reader["wire_read_max"])
        self.assertEqual(positions, [len(route) - 1 for route in routes])

    def test_discovers_required_mixed_isa_bridges_and_omits_unneeded_signed_releases(self):
        routes, members, bridges = self.paths()
        with self.assertRaisesRegex(PackageError, "no_serial_upgrade_order"):
            package.plan_rollout(members, str(self.files.store))
        result = self.discover(members, bridges)
        self.assertEqual(result["schema"], "ffw.u02.migration-discovery.v1")
        self.assertEqual(result["status"], "planned")
        self.assertEqual(result["members"], self.bindings(routes))
        self.assertEqual(result["upgrade_order"], [1, 2, 1, 2])
        self.assertGreater(result["states_explored"], 0)
        self.assertEqual(result["device_admission"], "not_evaluated")
        self.assertNotIn(str(self.files.root), json.dumps(result))
        self.assert_safe_schedule(routes, result["upgrade_order"])
        self.assertFalse(self.output.exists())

    def test_selected_kit_reopens_and_completes_after_all_candidate_paths_go_offline(self):
        routes, members, bridges = self.paths()
        result = self.prepare(members, bridges)
        self.assertEqual(result["schema"], kit.ROUTE_KIT_SCHEMA)
        self.assertEqual(result["discovery"]["members"], self.bindings(routes))
        self.assertEqual(result["plan"]["members"], result["discovery"]["members"])
        selected = {self.receipts[p]["manifest_sha256"] for route in routes for p in route}
        self.assertEqual(result["package_count"], 6)
        self.assertEqual({p.name for p in (self.output / "packages").iterdir()}, selected)
        record = (self.output / "kit.json").read_bytes()
        self.assertEqual(hashlib.sha256(record).hexdigest(), result["kit_sha256"])
        self.assertNotIn("discovery", json.loads(record))
        for route in routes:
            for path in route:
                saved = self.output / "packages" / self.receipts[path]["manifest_sha256"]
                for name in package.BUNDLE_FILES:
                    self.assertEqual((saved / name).read_bytes(), (Path(path) / name).read_bytes())
                    self.assertNotEqual((saved / name).stat().st_ino, (Path(path) / name).stat().st_ino)
        for source in self.receipts:
            Path(source).rename(Path(source).with_suffix(".offline"))
        positions = [0, 0]
        for member in result["plan"]["recovery_order"]:
            current = kit.open_route_kit(str(self.output), str(self.files.store), result["kit_sha256"],
                                         self.states(routes, positions))
            self.assertEqual(current["next_step"]["member"], member)
            positions[member - 1] += 1
            self.assertEqual(current["next_step"]["target_manifest_sha256"],
                             self.receipts[routes[member - 1][positions[member - 1]]]["manifest_sha256"])
        final = kit.open_route_kit(str(self.output), str(self.files.store), result["kit_sha256"],
                                  self.states(routes, positions))
        self.assertEqual((final["status"], final["next_step"]), ("complete", None))
        self.assertEqual((self.output / "kit.json").read_bytes(), record)

    def test_direct_upgrade_and_held_members_need_no_optional_candidates(self):
        current = self.bundle("current", 10)
        target = self.bundle("target", 30)
        unused = self.bundle("unused-wrong-board", 20, profile_id="other-board")
        result = self.discover([(current, target), (current, current)], {1: [unused]})
        self.assertEqual(result["members"], self.bindings([[current, target], [current]]))
        self.assertEqual(result["upgrade_order"], [1])
        self.assertEqual(result["states_explored"], 0)

    def test_duplicate_paths_are_authenticated_once_and_copies_share_one_digest(self):
        current = self.bundle("current", 10)
        target = self.bundle("target", 20)
        with patch.object(package, "verify_bundle", wraps=package.verify_bundle) as verify:
            result = self.discover([(current, target)] * 3, {1: [current, target, current]})
        self.assertEqual(verify.call_count, 2)
        self.assertEqual(result["upgrade_order"], [1, 2, 3])
        copied = self.prepare([(current, target)] * 3)
        self.assertEqual(copied["package_count"], 2)

    def test_unselected_candidate_tampering_and_revocation_still_prevent_output(self):
        current = self.bundle("current", 10)
        target = self.bundle("target", 30)
        unused = self.bundle("unused", 20, key=1)
        self.files.write_store(revoked=(1,))
        with self.assertRaisesRegex(PackageError, "revoked_signing_key") as caught:
            self.prepare([(current, target)], {1: [unused]})
        self.assertEqual(caught.exception.members, (1,))
        self.assertFalse(self.output.exists())
        self.files.write_store()
        artifact = Path(unused) / "artifact.bin"
        artifact.chmod(0o600)
        original = artifact.read_bytes()
        artifact.write_bytes(bytes([original[0] ^ 1]) + original[1:])
        with self.assertRaisesRegex(PackageError, "artifact_digest_mismatch"):
            self.prepare([(current, target)], {1: [unused]})
        self.assertFalse(self.output.exists())

    def test_missing_unknown_or_excessive_inputs_fail_before_any_path_open(self):
        pairs = [("absent-current", "absent-target")]
        cases = (([], None, "invalid_member_count"),
                 ([["one"]], None, "invalid_member_pair"),
                 (pairs, {2: ["absent"]}, "invalid_bridge_member"),
                 (pairs, {True: ["absent"]}, "invalid_bridge_member"),
                 (pairs, {1: ["absent"] * 7}, "invalid_bridge_count"),
                 ([(None, "absent")], None, "invalid_migration_path"))
        for members, bridges, reason in cases:
            with self.subTest(reason=reason), patch.object(migration, "_external_trust_store") as opened:
                with self.assertRaisesRegex(PackageError, reason):
                    self.discover(members, bridges)
                opened.assert_not_called()

    def test_unavailable_candidate_and_impossible_route_leave_no_output(self):
        current = self.bundle("current", 10, (1, 1, 1))
        target = self.bundle("target", 30, (2, 2, 2))
        for bridges, reason in (({1: [str(self.files.root / "absent")]}, "file_io"),
                                 ({}, "no_serial_migration_order")):
            with self.subTest(reason=reason), self.assertRaisesRegex(PackageError, reason):
                self.prepare([(current, target)] * 2, bridges)
            self.assertFalse(self.output.exists())

    def test_changed_earlier_bundle_is_refused_before_search_can_publish_output(self):
        routes, members, bridges = self.paths()
        verify = package.verify_bundle
        source = Path(routes[0][0]) / "artifact.bin"
        changed = []

        def alter_after_later(*args, **kwargs):
            result = verify(*args, **kwargs)
            if Path(args[0]) == Path(bridges[2][-1]):
                source.chmod(0o600)
                source.write_bytes(source.read_bytes() + b"x")
                changed.append(True)
            return result

        with patch.object(package, "verify_bundle", side_effect=alter_after_later):
            with self.assertRaisesRegex(PackageError, "input_changed"):
                self.prepare(members, bridges)
        self.assertTrue(changed)
        self.assertFalse(self.output.exists())

    def test_bundle_replacement_during_copy_cannot_return_success(self):
        routes, members, bridges = self.paths()
        copied = kit._copy_package
        renamed = []

        def alter_after_copy(*args, **kwargs):
            result = copied(*args, **kwargs)
            if not renamed:
                source = Path(routes[0][0]) / "manifest.ffwm"
                original = source.read_bytes()
                source.rename(source.with_suffix(".original"))
                source.write_bytes(original)
                source.chmod(0o400)
                renamed.append(True)
            return result

        with patch.object(kit, "_copy_package", side_effect=alter_after_copy):
            with self.assertRaises(PackageError):
                self.prepare(members, bridges)
        self.assertTrue(renamed)

    def test_trust_replacement_after_search_cannot_publish_success(self):
        current = self.bundle("current", 10)
        target = self.bundle("target", 20)
        discover = migration.search.discover_migration

        def changed(*args, **kwargs):
            found = discover(*args, **kwargs)
            self.files.write_store(revoked=(1,))
            return found

        with patch.object(migration.search, "discover_migration", side_effect=changed):
            with self.assertRaisesRegex(PackageError, "input_changed"):
                self.prepare([(current, target)])
        self.assertFalse(self.output.exists())

    def test_unselected_candidate_remains_in_custody_through_output_copy(self):
        current = self.bundle("current", 10)
        target = self.bundle("target", 30)
        unused = self.bundle("unused", 20)
        copied = kit._copy_package
        changed = []

        def alter_after_copy(*args, **kwargs):
            result = copied(*args, **kwargs)
            if not changed:
                source = Path(unused) / "artifact.bin"
                source.chmod(0o600)
                content = source.read_bytes()
                source.write_bytes(content[:-1] + bytes([content[-1] ^ 1]))
                changed.append(True)
            return result

        with patch.object(kit, "_copy_package", side_effect=alter_after_copy):
            with self.assertRaisesRegex(PackageError, "input_changed"):
                self.prepare([(current, target)], {1: [unused]})
        self.assertTrue(changed)

    def test_output_inside_even_an_unused_candidate_is_refused_before_mutation(self):
        current = self.bundle("current", 10)
        target = self.bundle("target", 30)
        unused = self.bundle("unused", 20)
        output = Path(unused) / "new-kit"
        with self.assertRaisesRegex(PackageError, "output_inside_bundle"):
            self.prepare([(current, target)], {1: [unused]}, output=output)
        self.assertFalse(output.exists())

    def test_input_and_existing_output_are_never_overwritten(self):
        current = self.bundle("current", 10)
        target = self.bundle("target", 20)
        before = {(path, name): (Path(path) / name).read_bytes()
                  for path in (current, target) for name in package.BUNDLE_FILES}
        self.output.mkdir()
        sentinel = self.output / "keep"
        sentinel.write_bytes(b"existing")
        with self.assertRaisesRegex(PackageError, "output_exists"):
            self.prepare([(current, target)])
        self.assertEqual(sentinel.read_bytes(), b"existing")
        for (path, name), content in before.items():
            self.assertEqual((Path(path) / name).read_bytes(), content)


class SignedImageDiscoveryTests(unittest.TestCase):
    setUp = test_route_kit_images.ImageRouteTests.setUp
    bundle = test_route_kit_images.ImageRouteTests.bundle
    policies_for = test_route_kit_images.ImageRouteTests.policies_for
    states = test_route_kit_images.ImageRouteTests.states

    def test_complete_pool_is_checked_but_only_selected_images_and_policies_are_copied(self):
        current = self.bundle("current", 10)
        target = self.bundle("target", 30)
        unused = self.bundle("unused", 20)
        policies = self.policies_for([[current, target, unused]])
        result = migration.prepare_migration_kit(
            [(current, target)], str(self.output), str(self.files.store),
            bridges={1: [unused]}, initramfs_policies=policies)
        self.assertEqual(result["schema"], kit.IMAGE_ROUTE_KIT_SCHEMA)
        selected = {self.receipts[path]["manifest_sha256"] for path in (current, target)}
        self.assertEqual({row["manifest_sha256"] for row in result["discovery"]["initramfs_policies"]}, selected)
        self.assertEqual({p.name for p in (self.output / "packages").iterdir()}, selected)
        self.assertEqual({p.stem for p in (self.output / "policies").iterdir()}, selected)
        for path in (current, target, unused):
            Path(path).rename(Path(path).with_suffix(".offline"))
        for path in self.policy_files.values():
            path.rename(path.with_suffix(".offline"))
        opened = kit.open_route_kit(str(self.output), str(self.files.store), result["kit_sha256"],
                                    self.states([[current, target]]))
        self.assertIn("initramfs", opened["next_step"])
        self.assertNotIn("PRIVATE-SOURCE-MARKER", json.dumps(result))

    def test_missing_policy_for_an_unused_candidate_prevents_output(self):
        current = self.bundle("current", 10)
        target = self.bundle("target", 30)
        unused = self.bundle("unused", 20)
        with self.assertRaisesRegex(PackageError, "initramfs_policy_coverage"):
            migration.prepare_migration_kit(
                [(current, target)], str(self.output), str(self.files.store), bridges={1: [unused]},
                initramfs_policies=self.policies_for([[current, target]]))
        self.assertFalse(self.output.exists())

    def test_even_unused_wrong_target_images_are_inspected_before_search(self):
        current = self.bundle("current", 10)
        target = self.bundle("target", 30)
        wrong = self.bundle("wrong-image", 20, speaker_isa="mips32r2-be")
        with patch.object(migration.search, "discover_migration") as searched:
            with self.assertRaisesRegex(PackageError, "initramfs_elf_target"):
                migration.prepare_migration_kit(
                    [(current, target)], str(self.output), str(self.files.store), bridges={1: [wrong]},
                    initramfs_policies=self.policies_for([[current, target, wrong]]))
            searched.assert_not_called()
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
