"""Signed route-kit custody and observed-state continuation across CLI processes."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from test_package import configuration
import test_release_policy
import ffw_package as package
import ffw_route_kit as kit
from ffw_errors import PackageError


class RouteKits(unittest.TestCase):
    def setUp(self):
        self.files = test_release_policy.ReleasePolicyFiles()
        self.files.setUp()
        self.output = self.files.root / "route-kit"
        self.receipts = {}

    def bundle(self, name, version, wire=(2, 1, 3), *, key=0, **fields):
        cfg = dict(configuration(), version=version, wire_schema=wire[0],
                   wire_read_min=wire[1], wire_read_max=wire[2], **fields)
        self.files.select_key(key)
        self.files.config.write_text(json.dumps(cfg), encoding="utf-8")
        self.files.artifact.write_bytes(bytes([version % 256]) * (package.CHUNK_BYTES + 3))
        path = str(self.files.root / name)
        self.receipts[path] = self.files.create(path, strict=False)
        return path

    def prepare(self, routes, *, output=None, **policy):
        return kit.prepare_route_kit(routes, str(output or self.output), str(self.files.store), **policy)

    def states(self, routes, positions=None):
        positions = [0] * len(routes) if positions is None else positions
        result = []
        for route, position in zip(routes, positions):
            receipt = self.receipts[route[position]]
            result.append({
                "route_position": position, "manifest_sha256": receipt["manifest_sha256"],
                "security_floor": receipt["security_version"], "settings_schema": receipt["settings_schema"],
            })
        return result

    def open(self, receipt, states, **policy):
        return kit.open_route_kit(str(self.output), str(self.files.store), receipt["kit_sha256"],
                                  states, **policy)

    def saved(self, source):
        return self.output / "packages" / self.receipts[source]["manifest_sha256"]

    def bridge_routes(self):
        routes = []
        for member, isa in ((1, "ppc32-be"), (2, "mips32r2-be")):
            routes.append([
                self.bundle(f"member-{member}-release-{step}", version, wire, isa=isa,
                            settings_schema=2 if step == 3 else 3, key=int(step in (1, 2)))
                for step, (version, wire) in enumerate((
                    (30, (2, 2, 2)), (20, (2, 1, 2)), (19, (1, 1, 2)), (10, (1, 1, 1)),
                ))
            ])
        return routes

    def test_reopens_every_copied_bridge_after_source_paths_go_offline(self):
        routes = self.bridge_routes()
        receipt = self.prepare(routes, allow_downgrade=True, settings_backups={1: 2, 2: 2})
        self.assertEqual(receipt["package_count"], 8)
        self.assertEqual(hashlib.sha256((self.output / "kit.json").read_bytes()).hexdigest(),
                         receipt["kit_sha256"])
        for route in routes:
            for original in route:
                saved = self.saved(original)
                for name in package.BUNDLE_FILES:
                    self.assertEqual((saved / name).read_bytes(), (Path(original) / name).read_bytes())
                    self.assertNotEqual((saved / name).stat().st_ino, (Path(original) / name).stat().st_ino)
                Path(original).rename(Path(original).with_suffix(".offline"))
        positions = [0, 0]
        expected = [(1, 1), (2, 1), (1, 2), (2, 2), (1, 3), (2, 3)]
        for member, route_step in expected:
            selected = self.open(receipt, self.states(routes, positions), allow_downgrade=True,
                                 settings_backups={1: 2, 2: 2})
            step = selected["next_step"]
            target = self.receipts[routes[member - 1][route_step]]
            self.assertEqual((step["member"], step["route_step"]), (member, route_step))
            self.assertEqual(step["target_manifest_sha256"], target["manifest_sha256"])
            self.assertEqual(step["artifact_sha256"], target["artifact_sha256"])
            self.assertEqual(step["artifact_size"], target["artifact_size"])
            self.assertEqual(step["bundle"], "packages/" + target["manifest_sha256"])
            self.assertEqual(step["settings_restore_schema"], 2 if route_step == 3 else None)
            self.assertEqual(selected["device_admission"], "not_evaluated")
            self.assertNotIn(str(self.files.root), json.dumps(selected))
            # This is an independent simulated observation, not a transition
            # performed by the kit or inferred from its returned selection.
            positions[member - 1] = route_step
        complete = self.open(receipt, self.states(routes, positions))
        self.assertEqual(complete["status"], "complete")
        self.assertIsNone(complete["next_step"])
        self.assertEqual(complete["remaining_steps"], [])

    def test_equal_packages_are_deduplicated_and_publication_is_deterministic(self):
        first = self.bundle("first-copy", 10)
        second = self.bundle("second-copy", 10)
        self.assertEqual(self.receipts[first]["manifest_sha256"], self.receipts[second]["manifest_sha256"])
        routes = [[first], [second]]
        prepared = self.prepare(routes)
        again_dir = self.files.root / "second-kit"
        again = self.prepare(routes, output=again_dir)
        self.assertEqual(prepared, again)
        self.assertEqual(prepared["package_count"], 1)
        self.assertEqual((self.output / "kit.json").read_bytes(), (again_dir / "kit.json").read_bytes())
        self.assertEqual(len(list((self.output / "packages").iterdir())), 1)
        self.assertEqual(self.open(prepared, self.states(routes))["status"], "complete")

    def test_dedup_never_allows_output_inside_an_omitted_source_directory(self):
        first = self.bundle("first-copy", 10)
        second = self.bundle("second-copy", 10)
        with self.assertRaisesRegex(PackageError, "output_inside_bundle"):
            self.prepare([[first], [second]], output=Path(second) / "kit")
        self.assertEqual({p.name for p in Path(second).iterdir()}, package.BUNDLE_FILES)

    def test_revisited_manifest_requires_the_exact_observed_route_position(self):
        a = self.bundle("a", 10)
        b = self.bundle("b", 20)
        c = self.bundle("c", 30)
        routes = [[a, b, a, c]]
        receipt = self.prepare(routes, allow_downgrade=True)
        selected = self.open(receipt, self.states(routes, [2]))
        self.assertEqual(selected["remaining_order"], [1])
        self.assertEqual(selected["next_step"]["route_step"], 3)
        self.assertEqual(selected["next_step"]["target_manifest_sha256"], self.receipts[c]["manifest_sha256"])
        self.assertFalse(selected["next_step"]["downgrade"])
        with self.assertRaisesRegex(PackageError, "downgrade_not_permitted"):
            self.open(receipt, self.states(routes, [0]))
        self.assertEqual(self.open(receipt, self.states(routes, [0]), allow_downgrade=True)["next_step"]["route_step"], 1)
        inconsistent = self.states(routes, [2])
        inconsistent[0]["route_position"] = 1
        with self.assertRaisesRegex(PackageError, "installed_manifest_mismatch"):
            self.open(receipt, inconsistent, allow_downgrade=True)

    def test_completed_only_release_can_retire_but_current_and_held_releases_cannot(self):
        a = self.bundle("retiring", 10)
        b = self.bundle("current", 20, key=1)
        c = self.bundle("target", 30, key=1)
        routes = [[a, b, c]]
        receipt = self.prepare(routes)
        held_output = self.files.root / "held-kit"
        held_receipt = self.prepare([[a, b, c], [a]], output=held_output)
        self.files.write_store(revoked=(0,))
        self.assertEqual(self.open(receipt, self.states(routes, [1]))["next_step"]["route_step"], 2)
        with self.assertRaisesRegex(PackageError, "revoked_signing_key"):
            self.open(receipt, self.states(routes, [0]))
        with self.assertRaisesRegex(PackageError, "revoked_signing_key"):
            kit.open_route_kit(str(held_output), str(self.files.store), held_receipt["kit_sha256"],
                               self.states([[a, b, c], [a]], [1, 0]))
        self.saved(a).rename(self.files.root / "retired-copy")
        self.assertEqual(self.open(receipt, self.states(routes, [1]))["next_step"]["route_step"], 2)
        with self.assertRaisesRegex(PackageError, "kit_incomplete"):
            self.open(receipt, self.states(routes, [0]))

    def test_shared_current_manifest_uses_each_members_observed_settings_and_floor(self):
        a = self.bundle("a", 10, settings_schema=5)
        b = self.bundle("b", 20, settings_schema=3, security_version=8)
        routes = [[a, b], [a, b]]
        receipt = self.prepare(routes, settings_backups={1: 2, 2: 2})
        states = self.states(routes)
        states[0]["settings_schema"] = 2
        states[1]["security_floor"] = 8
        with self.assertRaisesRegex(PackageError, "settings_incompatible"):
            self.open(receipt, states)
        selection = self.open(receipt, states, settings_backups={2: 2})
        by_member = {s["member"]: s for s in selection["remaining_steps"]}
        self.assertIsNone(by_member[1]["settings_restore_schema"])
        self.assertEqual(by_member[2]["settings_restore_schema"], 2)
        self.assertEqual(selection["next_step"]["security_version"], 8)
        states[1]["security_floor"] = 9
        with self.assertRaises(PackageError) as caught:
            self.open(receipt, states, settings_backups={2: 2})
        self.assertEqual((caught.exception.code, caught.exception.members), ("below_security_floor", (2,)))

    def test_current_state_is_observed_while_future_steps_obey_all_updated_floors(self):
        a = self.bundle("a", 10)
        b = self.bundle("b", 20, security_version=8)
        held = self.bundle("held", 5)
        routes = [[a, b], [held]]
        receipt = self.prepare(routes)
        states = self.states(routes)
        states[0]["security_floor"] = 8
        states[1]["security_floor"] = 100
        selected = self.open(receipt, states)
        self.assertEqual(selected["remaining_order"], [1])
        self.assertEqual(selected["next_step"]["security_version"], 8)
        complete = self.states(routes, [1, 0])
        complete[1]["security_floor"] = 100
        self.assertEqual(self.open(receipt, complete)["status"], "complete")
        states[0]["security_floor"] = 9
        with self.assertRaisesRegex(PackageError, "below_security_floor"):
            self.open(receipt, states)

    def test_actual_first_schema_and_later_written_schema_are_distinct(self):
        a = self.bundle("a", 10, settings_schema=5)
        b = self.bundle("b", 20, settings_schema=3)
        c = self.bundle("c", 30, settings_schema=2)
        routes = [[a, b, c]]
        receipt = self.prepare(routes, settings_backups={1: 2})
        states = self.states(routes)
        states[0]["settings_schema"] = 2
        # B can read the actual schema, but C cannot read the schema B writes.
        with self.assertRaisesRegex(PackageError, "settings_incompatible"):
            self.open(receipt, states)
        selected = self.open(receipt, states, settings_backups={1: 2})
        self.assertEqual([s["settings_restore_schema"] for s in selected["remaining_steps"]], [None, 2])
        self.assertEqual([s["route_step"] for s in selected["remaining_steps"]], [1, 2])
        with self.assertRaisesRegex(PackageError, "kit_backup_mismatch"):
            self.open(receipt, states, settings_backups={1: 3})

    def test_compatible_next_move_cannot_hide_an_impossible_remaining_route(self):
        routes = [
            [self.bundle("a0", 30, (2, 1, 3)), self.bundle("a1", 20, (1, 1, 3)),
             self.bundle("a2", 10, (1, 1, 3))],
            [self.bundle("b0", 30, (3, 1, 3)), self.bundle("b1", 20, (3, 2, 3)),
             self.bundle("b2", 10, (3, 1, 3))],
        ]
        receipt = self.prepare(routes, allow_downgrade=True)
        self.assertEqual(self.open(receipt, self.states(routes), allow_downgrade=True)["next_step"]["member"], 2)
        with self.assertRaisesRegex(PackageError, "no_serial_recovery_order"):
            self.open(receipt, self.states(routes, [1, 0]), allow_downgrade=True)

    def test_incompatible_observed_group_and_missing_member_state_are_refused(self):
        routes = self.bridge_routes()
        receipt = self.prepare(routes, allow_downgrade=True, settings_backups={1: 2, 2: 2})
        with self.assertRaisesRegex(PackageError, "current_group_wire_incompatible"):
            self.open(receipt, self.states(routes, [3, 0]), allow_downgrade=True,
                      settings_backups={1: 2, 2: 2})
        with self.assertRaisesRegex(PackageError, "member_state_count_mismatch"):
            self.open(receipt, self.states(routes)[:1], allow_downgrade=True)

    def test_verified_target_cannot_change_while_a_later_package_is_checked(self):
        a, b, c = [self.bundle(name, v) for name, v in (("a", 10), ("b", 20), ("c", 30))]
        routes = [[a, b, c]]
        receipt = self.prepare(routes)
        verify = package.verify_bundle
        changed = []
        def mutate(path, *args, **kwargs):
            result = verify(path, *args, **kwargs)
            if Path(path) == self.saved(c):
                payload = self.saved(b) / "artifact.bin"
                payload.chmod(0o600)
                raw = payload.read_bytes()
                payload.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
                changed.append(True)
            return result
        with patch.object(package, "verify_bundle", side_effect=mutate):
            with self.assertRaisesRegex(PackageError, "input_changed"):
                self.open(receipt, self.states(routes))
        self.assertEqual(changed, [True])

    def test_copy_failure_and_existing_output_never_publish_or_clobber_a_kit(self):
        routes = [[self.bundle("a", 10), self.bundle("b", 20)]]
        copy_package = kit._copy_package
        calls = []
        def interrupted(*args):
            calls.append(True)
            if len(calls) == 2:
                raise OSError("interrupted")
            return copy_package(*args)
        with patch.object(kit, "_copy_package", side_effect=interrupted):
            with self.assertRaisesRegex(PackageError, "file_io"):
                self.prepare(routes)
        self.assertFalse((self.output / "kit.json").exists())
        with self.assertRaisesRegex(PackageError, "output_exists"):
            self.prepare(routes)
        self.assertEqual(self.prepare(routes, output=self.files.root / "retry")["status"], "prepared")

    def test_changed_completion_record_cannot_return_a_successful_external_pin(self):
        routes = [[self.bundle("a", 10), self.bundle("b", 20)]]
        write = kit._write_new
        def change_record(directory, name, data):
            write(directory, name, data)
            if name == "kit.json":
                record = self.output / name
                record.chmod(0o600)
                record.write_bytes(data + b" ")
        with patch.object(kit, "_write_new", side_effect=change_record):
            with self.assertRaisesRegex(PackageError, "output_integrity"):
                self.prepare(routes)

    def test_pin_shape_and_full_record_replay_are_all_required(self):
        routes = [[self.bundle("a", 10), self.bundle("b", 20), self.bundle("c", 30)]]
        receipt = self.prepare(routes)
        raw = (self.output / "kit.json").read_bytes()
        record = json.loads(raw)
        with self.assertRaisesRegex(PackageError, "kit_digest_mismatch"):
            self.open(dict(receipt, kit_sha256="a" * 64), self.states(routes))
        bad = []
        x = copy.deepcopy(record); x["outside"] = "../outside"; bad.append(x)
        x = copy.deepcopy(record); x["plan"]["steps"][0]["route_step"] = 2; bad.append(x)
        x = copy.deepcopy(record); x["plan"]["steps"][0]["member"] = True; bad.append(x)
        x = copy.deepcopy(record); x["plan"]["steps"][0]["settings_restore_schema"] = 2; bad.append(x)
        x = copy.deepcopy(record); x["plan"]["recovery_order"].pop(); x["plan"]["steps"].pop(); bad.append(x)
        x = copy.deepcopy(record); x["plan"]["members"][0]["route_manifest_sha256"][1] = "../escape"; bad.append(x)
        x = copy.deepcopy(record); x["plan"]["steps"][0]["downgrade"] = True; bad.append(x)
        for value in bad:
            modified = package._json_bytes(value)
            with self.subTest(value=value), self.assertRaisesRegex(PackageError, "invalid_kit"):
                kit._check_record(modified, hashlib.sha256(modified).hexdigest())
        path = self.output / "kit.json"
        path.chmod(0o600)
        path.write_bytes(raw + b" ")
        with self.assertRaisesRegex(PackageError, "kit_digest_mismatch"):
            self.open(receipt, self.states(routes))

    def test_complete_route_record_exceeds_single_bundle_descriptor_but_is_bounded(self):
        route = [self.bundle(f"release-{i}", i) for i in range(1, 6)]
        routes = [route] * 32
        receipt = self.prepare(routes)
        size = (self.output / "kit.json").stat().st_size
        self.assertGreater(size, package.MAX_DESCRIPTOR)
        self.assertLessEqual(size, kit.MAX_ROUTE_KIT_RECORD)
        self.assertEqual(receipt["package_count"], 5)
        self.assertEqual(len(receipt["plan"]["steps"]), 128)
        selection = self.open(receipt, self.states(routes))
        self.assertEqual(len(selection["remaining_steps"]), 128)
        self.assertEqual(selection["next_step"]["route_step"], 1)

    def test_invalid_observed_state_precedes_all_kit_file_io(self):
        base = {"route_position": 0, "manifest_sha256": "a" * 64, "security_floor": 5, "settings_schema": 3}
        for field, value in (("route_position", True), ("route_position", -1), ("route_position", 5),
                             ("security_floor", -1), ("settings_schema", 0), ("manifest_sha256", "../bad")):
            with self.subTest(field=field, value=value), patch.object(kit, "_directory") as directory:
                with self.assertRaisesRegex(PackageError, "invalid_kit_policy"):
                    kit.open_route_kit("absent", "absent", "a" * 64, [{**base, field: value}])
                directory.assert_not_called()


if __name__ == "__main__":
    unittest.main()

