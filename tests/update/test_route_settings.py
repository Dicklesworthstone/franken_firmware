"""Retained settings copies drive a real offline recovery output.

The independent U01 reference decodes the resulting ordinary-file journal.
Synthetic signed releases are never activated; this does not exercise native
Rust, physical flash or a live settings owner.
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import patch
import zlib

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/update"))
sys.path.insert(0, str(ROOT / "tests/update"))

import ffw_package as package
import ffw_route_kit as kit
import ffw_settings as settings
from ffw_errors import PackageError
import test_route_kit
import test_route_kit_images

_spec = importlib.util.spec_from_file_location("_route_settings_u01_oracle", ROOT / "tests/u01/reference.py")
assert _spec is not None and _spec.loader is not None
REF = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = REF
_spec.loader.exec_module(REF)


def journal_image(state, *, generation=12, sequence=41):
    envelope = b"FFWJFILE\x01\0\0\0" + struct.pack(">IQ", 8192, 16384) + bytes(4)
    envelope += struct.pack(">I", zlib.crc32(envelope))
    active = REF.encode_segment_header(1, generation, sequence)
    active += REF.encode_frame(REF.KIND_SNAPSHOT, sequence, REF.canonical(state))
    return envelope + active.ljust(8192, b"\xff") + b"\xff" * 8192


def observed_journal(raw):
    medium = REF.Media(8192)
    medium.media[:] = raw[32:]
    medium.view[:] = raw[32:]
    journal, recovery = REF.Journal.open(medium, REF.STANDARD)
    if recovery.compacted:
        raise AssertionError("offline output required reference recovery")
    return journal


class RouteSettingsTests(unittest.TestCase):
    bundle = test_route_kit.RouteKits.bundle
    states = test_route_kit.RouteKits.states
    prepare = test_route_kit.RouteKits.prepare
    open = test_route_kit.RouteKits.open
    saved = test_route_kit.RouteKits.saved

    def setUp(self):
        test_route_kit.RouteKits.setUp(self)
        self.current_state = {
            1: {b"volume": b"70", b"new-setting": b"current-only"},
            2: {b"controller": ("live", 7, b"CURRENT-CREDENTIAL"), b"retired": ("revoked", 9)},
            3: {b"driver": b"CURRENT-CALIBRATION"},
            4: {b"u02.inst": b"CURRENT-INSTALL-RECORD"},
            5: {b"u02.floor": 8, b"n02.revision": 700},
        }
        self.current = self.files.root / "current.journal"
        self.current_bytes = journal_image(self.current_state)
        self.current.write_bytes(self.current_bytes)
        self.current.chmod(0o600)
        self.current_pin = hashlib.sha256(self.current_bytes).hexdigest()
        self.backups = {}
        self.source_files = []
        for schema, volume in ((3, b"25"), (2, b"15")):
            old = copy.deepcopy(self.current_state)
            old[1] = {b"volume": volume, b"room": b"old-room"}
            old[2] = {b"retired": ("live", 2, b"REVOKED-OLD-CREDENTIAL")}
            old[3] = {b"driver": b"OLD-CALIBRATION"}
            old[4] = {b"u02.inst": b"OLD-INSTALL-RECORD"}
            old[5] = {b"u02.floor": 1, b"n02.revision": 2}
            raw = journal_image(old, generation=2, sequence=3)
            source = self.files.root / f"old-schema-{schema}.journal"
            source.write_bytes(raw)
            source.chmod(0o600)
            self.source_files.append(source)
            self.backups[schema] = settings.snapshot_settings(raw, schema)

    def routes(self, members=1, *, image=False):
        if image:
            self.policies, self.policy_files = {}, {}
        builder = test_route_kit_images.ImageRouteTests.bundle if image else type(self).bundle
        return [[builder(self, f"member-{member}-schema-{schema}", version,
                         settings_schema=schema, settings_read_min=schema,
                         isa="ppc32-be" if member == 1 else "mips32r2-be",
                         **({"wire_schema": wire[0], "wire_read_min": wire[1], "wire_read_max": wire[2]}
                            if image else {"wire": wire}))
                 for schema, version, wire in ((5, 30, (2, 2, 2)), (3, 20, (2, 1, 2)), (2, 10, (1, 1, 2)))]
                for member in range(1, members + 1)]

    def copies(self, members=1):
        return {(member, step): self.backups[schema]
                for member in range(1, members + 1) for step, schema in ((1, 3), (2, 2))}

    def consent(self, members=1):
        return {identity: backup.settings_schema for identity, backup in self.copies(members).items()}

    def restore(self, prepared, states, *, output=None, current=None, member=1, **policy):
        source = self.current if current is None else current
        return kit.restore_route_settings(
            str(self.output), str(self.files.store), prepared["kit_sha256"], states,
            member=member, current_journal=str(source), output=str(output or self.files.root / "restored.journal"),
            expected_journal_sha256=hashlib.sha256(source.read_bytes()).hexdigest(), **policy,
        )

    def test_retained_copies_restore_every_route_step_preserving_current_other_namespaces(self):
        routes = self.routes()
        prepared = self.prepare(routes, allow_downgrade=True, settings_copies=self.copies())
        self.assertEqual(prepared["schema"], kit.SETTINGS_ROUTE_KIT_SCHEMA)
        self.assertEqual(prepared["settings_backups"], [])
        self.assertEqual(prepared["initramfs_policies"], [])
        self.assertEqual(len(prepared["settings_copies"]), 2)
        for source in self.source_files + [Path(path) for path in routes[0]]:
            source.rename(source.with_suffix(source.suffix + ".offline"))
        for schema, backup in self.backups.items():
            raw = backup.to_bytes()
            saved = self.output / "settings" / (hashlib.sha256(raw).hexdigest() + ".json")
            self.assertEqual(saved.read_bytes(), raw)
            for secret in (b"REVOKED-OLD-CREDENTIAL", b"OLD-CALIBRATION", b"OLD-INSTALL-RECORD"):
                self.assertNotIn(secret, raw)
                self.assertNotIn(secret.hex().encode(), raw)
        source = self.current
        for position, schema in enumerate((3, 2)):
            output = self.files.root / f"restored-step-{position + 1}.journal"
            result = self.restore(prepared, self.states(routes, [position]), current=source, output=output,
                                  allow_downgrade=True, step_settings_backups=self.consent())
            self.assertEqual(result["status"], "prepared")
            self.assertEqual(result["schema"], "ffw.u02.recovery-route-settings.v1")
            next_step = result["next_step"]
            self.assertEqual((next_step["member"], next_step["route_step"]), (1, position + 1))
            self.assertEqual(next_step["settings_restore_schema"], schema)
            self.assertEqual(next_step["settings_backup"]["backup_sha256"],
                             result["settings_restore"]["backup_sha256"])
            restored = observed_journal(output.read_bytes())
            self.assertEqual(restored.state[1], dict(self.backups[schema].settings))
            for namespace in range(2, 6):
                self.assertEqual(restored.state[namespace], self.current_state[namespace])
            self.assertEqual(restored.gen, 13 + position)
            self.assertEqual(restored.next_seq, 43 + position)
            self.assertEqual(result["settings_restore"]["restored_journal_sha256"],
                             hashlib.sha256(output.read_bytes()).hexdigest())
            self.assertNotIn("CURRENT-CREDENTIAL", json.dumps(result))
            self.assertNotIn(str(self.files.root), json.dumps(result))
            self.assertEqual(result["device_admission"], "not_evaluated")
            source = output
        self.assertEqual(self.current.read_bytes(), self.current_bytes)
        complete = self.open(prepared, self.states(routes, [2]))
        self.assertEqual(complete["status"], "complete")

    def test_missing_late_copy_and_invalid_copy_policies_refuse_before_output(self):
        routes = self.routes()
        with self.assertRaisesRegex(PackageError, "settings_incompatible"):
            self.prepare(routes, allow_downgrade=True, settings_copies={(1, 1): self.backups[3]})
        self.assertFalse(self.output.exists())
        cases = [
            ({}, {}, {}, "invalid_settings_copies"),
            ({(1, True): self.backups[3]}, {}, {}, "invalid_settings_backup_step"),
            ({(True, 1): self.backups[3]}, {}, {}, "invalid_settings_backup_member"),
            ({(1, 3): self.backups[3]}, {}, {}, "invalid_settings_backup_step"),
            ({(1, 1): object()}, {}, {}, "invalid_settings_copies"),
            (self.copies(), {1: 3}, {}, "settings_copy_conflict"),
            (self.copies(), {}, {(1, 1): 3}, "settings_copy_conflict"),
            ({(1, 1): self.backups[3]}, {}, {(1, 2): 2}, "settings_copy_coverage"),
        ]
        for copies, legacy, steps, reason in cases:
            with self.subTest(reason=reason), patch.object(kit, "_verified_routes") as verify:
                with self.assertRaisesRegex(PackageError, reason):
                    self.prepare(routes, allow_downgrade=True, settings_copies=copies,
                                 settings_backups=legacy, step_settings_backups=steps)
                verify.assert_not_called()
                self.assertFalse(self.output.exists())

    def test_future_copy_damage_prevents_first_restore_and_retirement_preserves_original_identity(self):
        routes = self.routes()
        prepared = self.prepare(routes, allow_downgrade=True, settings_copies=self.copies())
        late = prepared["settings_copies"][1]
        path = self.output / "settings" / (late["backup_sha256"] + ".json")
        good = path.read_bytes()
        path.chmod(0o600)
        path.write_bytes(good.replace(b"old-room", b"bad-room") if b"old-room" in good else good + b" ")
        with self.assertRaisesRegex(PackageError, "kit_settings_digest_mismatch"):
            self.restore(prepared, self.states(routes), allow_downgrade=True,
                         step_settings_backups=self.consent())
        self.assertFalse((self.files.root / "restored.journal").exists())
        path.write_bytes(good)
        first = prepared["settings_copies"][0]
        (self.output / "settings" / (first["backup_sha256"] + ".json")).rename(self.files.root / "retired-copy")
        self.saved(routes[0][0]).rename(self.files.root / "retired-current-package")
        selection = self.open(prepared, self.states(routes, [1]), allow_downgrade=True,
                              step_settings_backups=self.consent())
        self.assertEqual(selection["next_step"]["route_step"], 2)
        self.assertEqual(selection["next_step"]["settings_backup"]["backup_sha256"], late["backup_sha256"])
        with self.assertRaisesRegex(PackageError, "settings_incompatible"):
            self.open(prepared, self.states(routes, [1]), allow_downgrade=True,
                      step_settings_backups={(1, 1): 3})

    def test_copies_do_not_replace_fresh_consent_trust_or_security_floor(self):
        routes = self.routes()
        prepared = self.prepare(routes, allow_downgrade=True, settings_copies=self.copies())
        states = self.states(routes)
        for policy, reason in (({}, "downgrade_not_permitted"),
                               ({"allow_downgrade": True}, "settings_incompatible"),
                               ({"allow_downgrade": True, "step_settings_backups": {(1, 1): 2}},
                                "kit_backup_mismatch")):
            with self.subTest(reason=reason), self.assertRaisesRegex(PackageError, reason):
                self.restore(prepared, states, **policy)
        too_high = copy.deepcopy(states)
        too_high[0]["security_floor"] = 100
        with self.assertRaisesRegex(PackageError, "below_security_floor"):
            self.restore(prepared, too_high, allow_downgrade=True, step_settings_backups=self.consent())
        self.files.write_store(revoked=(0,))
        with self.assertRaisesRegex(PackageError, "revoked"):
            self.restore(prepared, states, allow_downgrade=True, step_settings_backups=self.consent())
        self.assertFalse((self.files.root / "restored.journal").exists())

    def test_group_copy_deduplication_and_next_member_guard(self):
        routes = self.routes(2)
        prepared = self.prepare(routes, allow_downgrade=True, settings_copies=self.copies(2))
        self.assertEqual(len(prepared["settings_copies"]), 4)
        self.assertEqual(len(list((self.output / "settings").iterdir())), 2)
        with self.assertRaisesRegex(PackageError, "settings_restore_member_mismatch"):
            self.restore(prepared, self.states(routes), member=2, allow_downgrade=True,
                         step_settings_backups=self.consent(2))
        self.assertFalse((self.files.root / "restored.journal").exists())
        selection = self.open(prepared, self.states(routes, [1, 0]), allow_downgrade=True,
                              step_settings_backups=self.consent(2))
        self.assertEqual((selection["next_step"]["member"], selection["next_step"]["route_step"]), (2, 1))

    def test_image_checked_copies_preserve_both_independent_policies(self):
        routes = self.routes(image=True)
        prepared = self.prepare(routes, allow_downgrade=True, settings_copies=self.copies(),
                                initramfs_policies=self.policies)
        self.assertEqual(len(prepared["initramfs_policies"]), 3)
        restored = self.restore(prepared, self.states(routes), allow_downgrade=True,
                                step_settings_backups=self.consent())
        self.assertIn("initramfs", restored["next_step"])
        self.assertIn("policy_sha256", restored["next_step"])
        self.assertIn("settings_backup", restored["next_step"])
        bad = copy.deepcopy(self.policies)
        current_manifest = self.receipts[routes[0][0]]["manifest_sha256"]
        del bad[current_manifest]
        output = self.files.root / "bad-image-kit"
        with self.assertRaisesRegex(PackageError, "initramfs_policy_coverage"):
            self.prepare(routes, output=output, allow_downgrade=True, settings_copies=self.copies(),
                         initramfs_policies=bad)
        self.assertFalse(output.exists())

    def test_legacy_kits_select_unchanged_and_cannot_materialize_unretained_settings(self):
        routes = self.routes()
        prepared = self.prepare(routes, allow_downgrade=True, step_settings_backups=self.consent())
        self.assertEqual(prepared["schema"], kit.STEP_ROUTE_KIT_SCHEMA)
        selected = self.open(prepared, self.states(routes), allow_downgrade=True,
                             step_settings_backups=self.consent())
        self.assertNotIn("settings_backup", selected["next_step"])
        with self.assertRaisesRegex(PackageError, "settings_copy_required"):
            self.restore(prepared, self.states(routes), allow_downgrade=True,
                         step_settings_backups=self.consent())
        self.assertFalse((self.files.root / "restored.journal").exists())

    def test_restore_refuses_complete_route_and_outputs_anywhere_inside_kit(self):
        routes = self.routes()
        prepared = self.prepare(routes, allow_downgrade=True, settings_copies=self.copies())
        with self.assertRaisesRegex(PackageError, "settings_restore_not_required"):
            self.restore(prepared, self.states(routes, [2]))
        # A completed package is not reverified on resume, but it still must
        # never receive a new journal as a side effect of restoring settings.
        for parent in (self.output, self.output / "settings", self.saved(routes[0][0])):
            output = parent / "unwanted-journal"
            with self.subTest(parent=parent.name), self.assertRaisesRegex(PackageError, "output_inside_kit"):
                self.restore(prepared, self.states(routes, [1]), output=output,
                             allow_downgrade=True, step_settings_backups=self.consent())
            self.assertFalse(output.exists())

    def test_copy_replacement_after_restoration_cannot_return_success(self):
        routes = self.routes()
        prepared = self.prepare(routes, allow_downgrade=True, settings_copies=self.copies())
        binding = prepared["settings_copies"][0]
        retained = self.output / "settings" / (binding["backup_sha256"] + ".json")
        original_restore = kit.restore_settings_copy

        def replace_after(*args, **kwargs):
            result = original_restore(*args, **kwargs)
            raw = retained.read_bytes()
            retained.rename(self.files.root / "replaced-copy")
            retained.write_bytes(raw)
            return result

        with patch.object(kit, "restore_settings_copy", side_effect=replace_after):
            with self.assertRaisesRegex(PackageError, "input_changed"):
                self.restore(prepared, self.states(routes), allow_downgrade=True,
                             step_settings_backups=self.consent())
        self.assertEqual(self.current.read_bytes(), self.current_bytes)

    def test_nonprivate_or_aliased_settings_copy_cannot_authorize_a_restore(self):
        routes = self.routes()
        prepared = self.prepare(routes, allow_downgrade=True, settings_copies=self.copies())
        binding = prepared["settings_copies"][0]
        retained = self.output / "settings" / (binding["backup_sha256"] + ".json")
        retained.chmod(0o644)
        with self.assertRaisesRegex(PackageError, "private_key_permissions"):
            self.restore(prepared, self.states(routes), allow_downgrade=True,
                         step_settings_backups=self.consent())
        retained.chmod(0o400)
        os.link(retained, self.files.root / "settings-alias")
        with self.assertRaisesRegex(PackageError, "input_alias"):
            self.restore(prepared, self.states(routes), allow_downgrade=True,
                         step_settings_backups=self.consent())
        self.assertFalse((self.files.root / "restored.journal").exists())

    def test_repinned_malformed_copy_is_not_a_settings_restore_authority(self):
        routes = self.routes()
        prepared = self.prepare(routes, allow_downgrade=True, settings_copies=self.copies())
        record_path = self.output / "kit.json"
        record = json.loads(record_path.read_bytes())
        binding = record["settings_copies"][0]
        previous = self.output / "settings" / (binding["backup_sha256"] + ".json")
        value = json.loads(previous.read_bytes())
        value["credentials"] = [{"id": "must-never-replay", "secret": "forbidden"}]
        raw = package._json_bytes(value)
        digest = hashlib.sha256(raw).hexdigest()
        previous.rename(self.files.root / "retired-malformed-source")
        malformed = self.output / "settings" / (digest + ".json")
        malformed.write_bytes(raw)
        malformed.chmod(0o600)
        binding.update(backup_sha256=digest, backup_size=len(raw))
        encoded = package._json_bytes(record)
        record_path.chmod(0o600)
        record_path.write_bytes(encoded)
        with self.assertRaisesRegex(PackageError, "kit_digest_mismatch"):
            self.restore(prepared, self.states(routes), allow_downgrade=True,
                         step_settings_backups=self.consent())
        repinned = {**prepared, "kit_sha256": hashlib.sha256(encoded).hexdigest()}
        with patch.object(kit, "restore_settings_copy") as restore:
            with self.assertRaisesRegex(PackageError, "invalid_kit_settings"):
                self.restore(repinned, self.states(routes), allow_downgrade=True,
                             step_settings_backups=self.consent())
            restore.assert_not_called()
        self.assertFalse((self.files.root / "restored.journal").exists())

    def test_parent_path_swap_cannot_redirect_new_journal_inside_kit(self):
        routes = self.routes()
        prepared = self.prepare(routes, allow_downgrade=True, settings_copies=self.copies())
        ancestor = self.files.root / "outside-output"
        destination = ancestor / "settings"
        destination.mkdir(parents=True)
        moved = self.files.root / "moved-output"
        original_restore = kit.restore_settings_copy

        def swap_ancestor(*args, **kwargs):
            ancestor.rename(moved)
            ancestor.symlink_to(self.output, target_is_directory=True)
            return original_restore(*args, **kwargs)

        with patch.object(kit, "restore_settings_copy", side_effect=swap_ancestor):
            with self.assertRaisesRegex(PackageError, "input_changed"):
                self.restore(prepared, self.states(routes), output=destination / "redirected.journal",
                             allow_downgrade=True, step_settings_backups=self.consent())
        self.assertFalse((self.output / "settings/redirected.journal").exists())
        self.assertFalse((moved / "settings/redirected.journal").exists())
        self.assertEqual(self.current.read_bytes(), self.current_bytes)

    def test_observed_schema_drift_can_require_an_originally_unused_copy(self):
        routes = [[self.bundle("before", 10, settings_schema=5, settings_read_min=2),
                   self.bundle("after", 20, settings_schema=5, settings_read_min=2)]]
        prepared = self.prepare(routes, settings_copies={(1, 1): self.backups[3]})
        self.assertIsNone(prepared["plan"]["steps"][0]["settings_restore_schema"])
        states = self.states(routes)
        states[0]["settings_schema"] = 7
        restored = self.restore(prepared, states, step_settings_backups={(1, 1): 3})
        self.assertEqual(restored["next_step"]["settings_restore_schema"], 3)
        self.assertEqual(observed_journal((self.files.root / "restored.journal").read_bytes()).state[1],
                         dict(self.backups[3].settings))


if __name__ == "__main__":
    unittest.main()
