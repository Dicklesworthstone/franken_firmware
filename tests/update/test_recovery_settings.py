"""Pinned member settings become exact selected v4 recovery transitions.

The independent U01 journal oracle supplies settings inputs and consumes the
restored ordinary-file output. Synthetic packages are never activated.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/update"))
sys.path.insert(0, str(ROOT / "tests/update"))

from ffw_errors import PackageError
import ffw_recovery as recovery
import ffw_recovery_settings as copies
import ffw_route_kit as kit
import ffw_settings as settings
import test_route_settings
import test_settings_custody


def backup(schema=2, value=b"25"):
    raw = test_settings_custody.native_image([
        ("put", 1, b"volume", value),
        ("install", b"old-peer", 1, b"OLD-CREDENTIAL-EXCLUDED"),
        ("put", 3, b"driver", b"OLD-CALIBRATION-EXCLUDED"),
    ])
    return settings.snapshot_settings(raw, schema)


def step(member, position, schema=None):
    return {"member": member, "route_step": position, "settings_restore_schema": schema}


class MemberCopyFreezing(unittest.TestCase):
    def test_freezes_canonical_settings_without_other_journal_namespaces(self):
        original = backup()
        frozen = copies.freeze_member_copies({2: original}, 3)
        self.assertEqual(frozen, {2: original})
        self.assertIsNot(frozen[2], original)
        encoded = frozen[2].to_bytes()
        self.assertEqual(settings.SettingsBackup.from_bytes(encoded), frozen[2])
        self.assertEqual(frozen[2].settings, ((b"volume", b"25"),))
        for excluded in (b"OLD-CREDENTIAL-EXCLUDED", b"OLD-CALIBRATION-EXCLUDED"):
            self.assertNotIn(excluded, encoded)
            self.assertNotIn(excluded.hex().encode(), encoded)

    def test_canonicalizes_every_unused_copy_and_owns_its_mapping(self):
        first, unused = backup(), backup(3)
        supplied = {2: unused, 1: first}
        frozen = copies.freeze_member_copies(supplied, 2)
        supplied[1] = backup(9)
        self.assertEqual(list(frozen), [1, 2])
        self.assertEqual(frozen, {1: first, 2: unused})
        self.assertEqual(copies.selected_step_copies([step(1, 1, 2)], frozen), {(1, 1): first})
        invalid_unused = settings.SettingsBackup(0, "a" * 64, ())
        with self.assertRaisesRegex(PackageError, "^invalid_settings_schema$"):
            copies.freeze_member_copies({1: first, 2: invalid_unused}, 2)

    def test_validates_all_member_identities_and_types_before_encoding(self):
        good = backup()
        class Derived(settings.SettingsBackup):
            pass
        invalid = (
            {}, [], {0: good}, {True: good}, {"1": good}, {3: good}, {1: object()},
            {1: Derived(good.settings_schema, good.source_journal_sha256, good.settings)},
            {1: good, 2: object()},
        )
        for value in invalid:
            with self.subTest(value=type(value).__name__), patch.object(settings.SettingsBackup, "to_bytes") as encode:
                with self.assertRaisesRegex(PackageError, "^invalid_settings_copies$"):
                    copies.freeze_member_copies(value, 2)
                encode.assert_not_called()
        for count in (0, 33, True, "2"):
            with self.subTest(count=count), self.assertRaisesRegex(PackageError, "^invalid_member_count$"):
                copies.freeze_member_copies(None, count)

    def test_copy_mode_refuses_mixed_declarations_before_encoding(self):
        good = backup()
        for declarations, reason in (({1: 2}, "settings_copy_conflict"),
                                     ({2: 3}, "settings_copy_conflict"),
                                     ([2], "invalid_recovery_policy")):
            with self.subTest(reason=reason), patch.object(settings.SettingsBackup, "to_bytes") as encode:
                with self.assertRaisesRegex(PackageError, "^" + reason + "$"):
                    copies.freeze_member_copies({1: good}, 2, settings_backups=declarations)
                encode.assert_not_called()
        self.assertEqual(copies.freeze_member_copies({1: good}, 1, settings_backups={}), {1: good})
        self.assertIsNone(copies.freeze_member_copies(None, 1, settings_backups={1: 2}))

    def test_per_copy_and_aggregate_limits_include_repeated_supplied_bytes(self):
        value = backup()
        size = len(value.to_bytes())
        with patch.object(copies, "MAX_SETTINGS_BACKUP_BYTES", size - 1):
            with self.assertRaisesRegex(PackageError, "^settings_copy_limit$"):
                copies.freeze_member_copies({1: value}, 1)
        with patch.object(copies, "MAX_MEMBER_SETTINGS_BYTES", size * 2):
            self.assertEqual(copies.freeze_member_copies({1: value, 2: value}, 2), {1: value, 2: value})
        with patch.object(copies, "MAX_MEMBER_SETTINGS_BYTES", size * 2 - 1):
            with self.assertRaisesRegex(PackageError, "^settings_copy_limit$"):
                copies.freeze_member_copies({1: value, 2: value}, 2)
        frozen = copies.freeze_member_copies({member: value for member in range(1, 33)}, 32)
        self.assertEqual(len(frozen), 32)
        self.assertEqual(copies.MAX_MEMBER_SETTINGS_BYTES, 128 * 1024)


class SelectedCopies(unittest.TestCase):
    def setUp(self):
        self.frozen = copies.freeze_member_copies({1: backup(2), 2: backup(3)}, 3)

    def test_maps_exact_member_steps_and_reuses_only_required_copies(self):
        steps = [step(1, 1), step(2, 1, 3), step(1, 2, 2), step(3, 1), step(1, 3, 2)]
        selected = copies.selected_step_copies(steps, self.frozen)
        self.assertEqual(selected, {(2, 1): self.frozen[2], (1, 2): self.frozen[1], (1, 3): self.frozen[1]})
        self.assertIs(selected[(1, 2)], self.frozen[1])
        self.assertIs(selected[(1, 3)], self.frozen[1])
        self.assertEqual(steps, [step(1, 1), step(2, 1, 3), step(1, 2, 2), step(3, 1), step(1, 3, 2)])

    def test_no_necessary_restores_preserves_legacy_kit_format(self):
        self.assertIsNone(copies.selected_step_copies([], self.frozen))
        self.assertIsNone(copies.selected_step_copies([step(1, 1), step(2, 1)], self.frozen))
        self.assertIsNone(copies.selected_step_copies([step(1, 1, 2)], None))

    def test_missing_member_and_wrong_schema_cannot_bind_another_copy(self):
        for steps in ([step(3, 1, 2)], [step(1, 1, 3)], [step(2, 1, 2)]):
            with self.subTest(steps=steps), self.assertRaisesRegex(PackageError, "^settings_copy_coverage$"):
                copies.selected_step_copies(steps, self.frozen)

    def test_rejects_missing_shifted_duplicate_or_out_of_order_step_identities(self):
        invalid = (
            {}, [None], [{}], [{"member": 1, "route_step": 1}],
            [step(True, 1)], [step(0, 1)], [step(33, 1)], [step(1, True)],
            [step(1, 0)], [step(1, 5)], [step(1, 2, 2)],
            [step(1, 1), step(1, 1, 2)], [step(1, 1), step(1, 3, 2)],
            [step(1, 1, True)], [step(1, 1, 0)], [step(1, 1, 65536)],
            [step(1, 1)] * 129,
        )
        for steps in invalid:
            with self.subTest(steps=str(steps)[:80]), self.assertRaisesRegex(PackageError, "^invalid_recovery_steps$"):
                copies.selected_step_copies(steps, self.frozen)

    def test_full_32_member_four_transition_mapping_stays_within_existing_v4_bounds(self):
        value = backup()
        frozen = copies.freeze_member_copies({member: value for member in range(1, 33)}, 32)
        steps = [step(member, position, 2) for position in range(1, 5) for member in range(1, 33)]
        selected = copies.selected_step_copies(steps, frozen)
        self.assertEqual(len(selected), 128)
        self.assertEqual(set(selected), {(member, position) for member in range(1, 33) for position in range(1, 5)})


class PinnedCopyOptions(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="ffw-recovery-settings-"))
        self.value = backup()
        self.raw = self.value.to_bytes()
        self.path = self.root / "backup.json"
        self.path.write_bytes(self.raw)
        self.path.chmod(0o600)
        self.pin = hashlib.sha256(self.raw).hexdigest()

    def test_loads_real_pinned_private_file_and_freezes_its_settings(self):
        result = copies.load_member_copy_options([["2", str(self.path), self.pin]], 3)
        self.assertEqual(result, {2: self.value})
        self.assertIsNot(result[2], self.value)
        self.path.write_bytes(backup(3).to_bytes())
        self.assertEqual(result[2].to_bytes(), self.raw)
        self.assertIsNone(copies.load_member_copy_options(None, 3))

    def test_complete_structural_validation_precedes_the_first_file_load(self):
        valid = ["1", str(self.path), self.pin]
        invalid = (
            [], {}, [["1", str(self.path)]], [[1, str(self.path), self.pin]],
            [valid, ["2", str(self.path), "g" * 64]],
            [valid, ["2", str(self.path), self.pin + "\n"]],
            [valid, ["2", str(self.path), None]],
            [valid, ["2", "", self.pin]], [valid, ["2", "bad\0path", self.pin]],
            [valid, ["2", self.path, self.pin]],
            [valid, ["no", str(self.path), self.pin]],
            [valid, ["0", str(self.path), self.pin]],
            [valid, ["3", str(self.path), self.pin]],
            [valid] * 33,
        )
        for options in invalid:
            with self.subTest(options=str(options)[:60]), patch.object(copies, "load_settings_backup") as load:
                with self.assertRaisesRegex(PackageError, "^invalid_settings_copies$"):
                    copies.load_member_copy_options(options, 2)
                load.assert_not_called()
        for duplicate in ("1", "01", "+1"):
            with self.subTest(duplicate=duplicate), patch.object(copies, "load_settings_backup") as load:
                with self.assertRaisesRegex(PackageError, "^duplicate_settings_copy$"):
                    copies.load_member_copy_options([valid, [duplicate, str(self.path), self.pin]], 2)
                load.assert_not_called()

    def test_real_digest_permission_and_size_checks_are_preserved(self):
        with self.assertRaisesRegex(PackageError, "^settings_backup_digest_mismatch$"):
            copies.load_member_copy_options([["1", str(self.path), "0" * 64]], 1)
        self.path.chmod(0o644)
        with self.assertRaisesRegex(PackageError, "^private_key_permissions$"):
            copies.load_member_copy_options([["1", str(self.path), self.pin]], 1)
        self.path.chmod(0o600)
        self.path.write_bytes(b"x" * 4097)
        with self.assertRaisesRegex(PackageError, "^input_too_large$"):
            copies.load_member_copy_options([["1", str(self.path), self.pin]], 1)

    def test_invalid_unused_file_is_not_ignored(self):
        invalid = self.root / "invalid-unused.json"
        invalid.write_bytes(b"{}\n")
        invalid.chmod(0o600)
        digest = hashlib.sha256(invalid.read_bytes()).hexdigest()
        with self.assertRaisesRegex(PackageError, "^invalid_settings_backup$"):
            copies.load_member_copy_options([["1", str(self.path), self.pin], ["2", str(invalid), digest]], 2)


class ExistingRouteKitConsumer(unittest.TestCase):
    setUp = test_route_settings.RouteSettingsTests.setUp
    bundle = test_route_settings.RouteSettingsTests.bundle
    states = test_route_settings.RouteSettingsTests.states
    prepare = test_route_settings.RouteSettingsTests.prepare
    open = test_route_settings.RouteSettingsTests.open
    saved = test_route_settings.RouteSettingsTests.saved
    restore = test_route_settings.RouteSettingsTests.restore

    def test_selected_copies_drive_existing_v4_restart_and_journal_restore(self):
        members, bridges = [], {}
        for member, isa, wire in ((1, "ppc32-be", (2, 1, 2)), (2, "mips32r2-be", (1, 1, 2))):
            current = self.bundle(f"copy-member-{member}-current", 30, (2, 2, 2), isa=isa,
                                  settings_schema=5, settings_read_min=5)
            target = self.bundle(f"copy-member-{member}-target", 10, (1, 1, 1), isa=isa,
                                 settings_schema=3, settings_read_min=2)
            bridge = self.bundle(f"copy-member-{member}-bridge", 20, wire, isa=isa,
                                 settings_schema=2, settings_read_min=2)
            members.append((current, target))
            bridges[member] = [bridge]
        frozen = copies.freeze_member_copies({1: self.backups[2], 2: self.backups[2]}, 2)
        discovery = recovery.discover_recovery(
            members, str(self.files.store), bridges=bridges, allow_downgrade=True,
            settings_backups={member: value.settings_schema for member, value in frozen.items()},
        )
        selected = copies.selected_step_copies(discovery["steps"], frozen)
        self.assertEqual(set(selected), {(1, 1), (2, 1)})
        by_digest = {receipt["manifest_sha256"]: path for path, receipt in self.receipts.items()}
        routes = [[by_digest[digest] for digest in member["route_manifest_sha256"]]
                  for member in discovery["members"]]
        prepared = self.prepare(routes, allow_downgrade=True, settings_copies=selected)
        self.assertEqual(prepared["schema"], kit.SETTINGS_ROUTE_KIT_SCHEMA)
        self.assertEqual(prepared["settings_backups"], [])
        self.assertEqual(prepared["step_settings_backups"],
                         [{"member": member, "route_step": 1, "schema": 2} for member in (1, 2)])
        self.assertEqual(len(list((self.output / "settings").iterdir())), 1)
        for path in self.receipts:
            source = Path(path)
            source.rename(source.with_suffix(".offline"))
        for source in self.source_files:
            source.rename(source.with_suffix(".offline"))
        states = self.states(routes, [0, 0])
        with self.assertRaisesRegex(PackageError, "^settings_incompatible$"):
            self.open(prepared, states, allow_downgrade=True)
        consent = {(1, 1): 2, (2, 1): 2}
        reopened = self.open(prepared, states, allow_downgrade=True, step_settings_backups=consent)
        self.assertEqual(reopened["next_step"]["member"], 1)
        self.assertEqual(reopened["next_step"]["settings_restore_schema"], 2)
        restored = self.restore(prepared, states, allow_downgrade=True, step_settings_backups=consent)
        raw = (self.files.root / "restored.journal").read_bytes()
        actual = test_route_settings.observed_journal(raw).state
        self.assertEqual(actual[1], dict(self.backups[2].settings))
        for namespace in range(2, 6):
            self.assertEqual(actual[namespace], self.current_state[namespace])
        self.assertEqual(self.current.read_bytes(), self.current_bytes)
        self.assertEqual(restored["settings_restore"]["settings_schema"], 2)


if __name__ == "__main__":
    unittest.main()
