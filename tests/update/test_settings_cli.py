"""Actual CLI settings export, copied recovery routes and native-format restore.

The independent U01 oracle constructs and inspects synthetic journal files.
No native binary, live journal owner, device or account is involved.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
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
import ffw_settings as settings
import test_route_kit
import test_route_kit_cli

spec = importlib.util.spec_from_file_location("_settings_cli_u01_oracle", ROOT / "tests/u01/reference.py")
oracle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(oracle)


def journal_bytes(state, *, generation=7, sequence=19):
    head = bytearray(32)
    head[:8], head[8] = b"FFWJFILE", 1
    struct.pack_into(">IQ", head, 12, 8192, 16384)
    struct.pack_into(">I", head, 28, zlib.crc32(head[:28]))
    segment = oracle.encode_segment_header(1, generation, sequence)
    segment += oracle.encode_frame(2, sequence, oracle.canonical(state))
    return bytes(head) + segment + b"\xff" * (16384 - len(segment))


def read_state(raw):
    medium = oracle.Media(8192)
    medium.media[:] = raw[32:]
    medium.view[:] = raw[32:]
    owner = oracle.Journal(medium, oracle.STANDARD)
    found = [owner.scan(index) for index in range(2)]
    active = [row for row in found if row["status"] == "ok"]
    if len(active) != 1 or active[0]["tail_dirty"]:
        raise AssertionError("restored file must contain one clean native snapshot")
    return active[0]["state"]


class SettingsCLI(unittest.TestCase):
    setUp = test_route_kit.RouteKits.setUp
    bundle = test_route_kit.RouteKits.bundle
    states = test_route_kit.RouteKits.states
    accepted = test_route_kit_cli.RouteKitCLI.accepted
    refused = test_route_kit_cli.RouteKitCLI.refused

    def state(self, *, old=False):
        state = oracle.empty_state()
        state[1] = {b"volume": b"quiet" if old else b"louder", b"room": b"offline-room"}
        state[2] = ({b"peer": ("live", 2, b"SECRET-OLD-CREDENTIAL")} if old else
                    {b"peer": ("revoked", 8), b"new-peer": ("live", 11, b"SECRET-CURRENT-CREDENTIAL")})
        state[3] = {b"offline-board": b"OLD-CALIBRATION" if old else b"CURRENT-CALIBRATION"}
        state[4] = {b"installed": b"old-owner" if old else b"current-owner"}
        state[5] = {b"security-floor": 2 if old else 50, b"epoch": 1 if old else 999}
        return state

    def write_journal(self, name, state):
        path = self.files.root / name
        path.write_bytes(journal_bytes(state))
        path.chmod(0o600)
        return path, hashlib.sha256(path.read_bytes()).hexdigest()

    def export(self, schema, *, name="backup", state=None):
        source, pin = self.write_journal(name + ".journal", self.state(old=True) if state is None else state)
        output = self.files.root / (name + ".json")
        result = self.accepted(self.files.cli(
            "export-settings-backup", "--journal", source, "--journal-sha256", pin,
            "--settings-schema", schema, "--output", output))
        self.assertEqual(result["backup_sha256"], hashlib.sha256(output.read_bytes()).hexdigest())
        self.assertEqual(result["schema"], "ffw.u01.settings-result.v1")
        return source, output, result

    def test_export_and_restore_exact_settings_preserve_current_security_and_calibration(self):
        source, backup, exported = self.export(3)
        current, pin = self.write_journal("current.journal", self.state())
        before_source, before_current = source.read_bytes(), current.read_bytes()
        target = self.files.root / "restored.journal"
        restored = self.accepted(self.files.cli(
            "restore-settings-backup", "--journal", current, "--journal-sha256", pin,
            "--backup", backup, "--backup-sha256", exported["backup_sha256"], "--output", target))
        expected = self.state()
        expected[1] = self.state(old=True)[1]
        self.assertEqual(read_state(target.read_bytes()), expected)
        self.assertTrue(restored["changed"])
        self.assertEqual((restored["generation"], restored["sequence"]), (8, 20))
        self.assertEqual(restored["restored_journal_sha256"], hashlib.sha256(target.read_bytes()).hexdigest())
        self.assertEqual(source.read_bytes(), before_source)
        self.assertEqual(current.read_bytes(), before_current)
        self.assertEqual(backup.stat().st_mode & 0o777, 0o600)
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)
        encoded = backup.read_bytes()
        for private in (b"SECRET-OLD-CREDENTIAL", b"OLD-CALIBRATION", b"old-owner", b"security-floor"):
            self.assertNotIn(private, encoded)
            self.assertNotIn(private.hex().encode(), encoded)

    def test_required_pins_and_existing_output_refuse_without_source_changes(self):
        source, backup, exported = self.export(3)
        current, pin = self.write_journal("current.journal", self.state())
        target = self.files.root / "restored.journal"
        common = ["restore-settings-backup", "--journal", current, "--backup", backup, "--output", target]
        self.refused(self.files.cli(*common, "--backup-sha256", exported["backup_sha256"]), "invalid_arguments")
        self.refused(self.files.cli(*common, "--journal-sha256", pin), "invalid_arguments")
        self.refused(self.files.cli(*common, "--journal-sha256", "0" * 64,
                                   "--backup-sha256", exported["backup_sha256"]), "journal_digest_mismatch")
        self.refused(self.files.cli(*common, "--journal-sha256", pin,
                                   "--backup-sha256", "0" * 64), "settings_backup_digest_mismatch")
        self.assertFalse(target.exists())
        target.write_bytes(b"existing-owner-data")
        self.refused(self.files.cli(*common, "--journal-sha256", pin,
                                   "--backup-sha256", exported["backup_sha256"]), "output_exists")
        self.assertEqual(target.read_bytes(), b"existing-owner-data")
        self.assertEqual(hashlib.sha256(current.read_bytes()).hexdigest(), pin)
        self.assertTrue(source.exists())

    def test_copy_declarations_reject_duplicates_and_limits_before_opening_any_file(self):
        cases = [([["1", "1", "PRIVATE-ABSENT", "a" * 64]] * 2, "duplicate_settings_copy"),
                 ([["1", "0", "PRIVATE-ABSENT", "a" * 64]], "invalid_settings_copies"),
                 ([["33", "1", "PRIVATE-ABSENT", "a" * 64]], "invalid_settings_copies"),
                 ([["1", "1", "PRIVATE-ABSENT", "A" * 64]], "invalid_settings_copies"),
                 ([["1", "1", "PRIVATE-ABSENT", "a" * 64]] * 129, "invalid_settings_copies")]
        for declarations, reason in cases:
            with self.subTest(reason=reason), patch.object(settings, "load_settings_backup") as loader:
                with self.assertRaisesRegex(package.PackageError, reason):
                    package._settings_copy_options(declarations)
                loader.assert_not_called()

    def test_route_restores_original_steps_from_retained_copies_after_inputs_move_offline(self):
        first_source, first_copy, first = self.export(3, name="schema3")
        old_second = self.state(old=True)
        old_second[1] = {b"volume": b"quietest"}
        second_source, second_copy, second = self.export(2, name="schema2", state=old_second)
        route = [self.bundle(name, version, settings_schema=schema, settings_read_min=schema)
                 for name, version, schema in (("current", 30, 5), ("bridge", 20, 3), ("target", 10, 2))]
        prepared = self.accepted(self.files.cli(
            "prepare-route-kit", "--route", *route, "--output-dir", self.output,
            "--trust-store", self.files.store, "--allow-downgrade",
            "--settings-copy", 1, 1, first_copy, first["backup_sha256"],
            "--settings-copy", 1, 2, second_copy, second["backup_sha256"]))
        self.assertEqual(prepared["schema"], "ffw.u02.recovery-route-kit.v4")
        for original in [first_source, first_copy, second_source, second_copy, *map(Path, route)]:
            original.rename(original.with_suffix(original.suffix + ".offline"))
        current, pin = self.write_journal("current-state.journal", self.state())
        expected = self.state()
        for position, schema, backup_receipt, wanted in (
                (0, 3, first, self.state(old=True)[1]), (1, 2, second, old_second[1])):
            target = self.files.root / f"restored-step-{position + 1}.journal"
            observed = self.states([route], [position])[0]
            args = ["restore-route-settings", "--kit", self.output, "--kit-sha256", prepared["kit_sha256"],
                    "--trust-store", self.files.store, "--allow-downgrade", "--member", 1,
                    "--member-state", position, observed["manifest_sha256"], observed["security_floor"],
                    observed["settings_schema"], "--settings-backup-step", 1, position + 1, schema,
                    "--journal", current, "--journal-sha256", pin, "--output", target]
            if position == 0:
                args.extend(("--settings-backup-step", 1, 2, 2))
            result = self.accepted(self.files.cli(*args))
            self.assertEqual(result["schema"], "ffw.u02.recovery-route-settings.v1")
            self.assertEqual(result["next_step"]["route_step"], position + 1)
            self.assertEqual(result["settings_restore"]["backup_sha256"], backup_receipt["backup_sha256"])
            expected[1] = wanted
            self.assertEqual(read_state(target.read_bytes()), expected)
            self.assertEqual(hashlib.sha256(current.read_bytes()).hexdigest(), pin)
            current, pin = target, result["settings_restore"]["restored_journal_sha256"]

    def test_route_restore_requires_fresh_policy_and_the_selected_journal_owner(self):
        _, backup, exported = self.export(2)
        route = [self.bundle("current", 30, settings_schema=3, settings_read_min=3),
                 self.bundle("target", 20, settings_schema=2, settings_read_min=2)]
        held = self.bundle("held", 25, isa="mips32r2-be")
        prepared = self.accepted(self.files.cli(
            "prepare-route-kit", "--route", *route, "--route", held, "--output-dir", self.output,
            "--trust-store", self.files.store, "--allow-downgrade",
            "--settings-copy", 1, 1, backup, exported["backup_sha256"]))
        current, pin = self.write_journal("current.journal", self.state())
        target = self.files.root / "restored.journal"
        observed = self.states([route])[0]
        args = ["restore-route-settings", "--kit", self.output, "--kit-sha256", prepared["kit_sha256"],
                "--trust-store", self.files.store, "--member-state", 0, observed["manifest_sha256"], 5, 3,
                "--member-state", 0, self.receipts[held]["manifest_sha256"], 5, 3,
                "--journal", current, "--journal-sha256", pin, "--output", target]
        self.refused(self.files.cli(*args, "--member", 1, "--settings-backup-step", 1, 1, 2),
                     "downgrade_not_permitted")
        self.refused(self.files.cli(*args, "--member", 1, "--allow-downgrade"), "settings_incompatible")
        self.refused(self.files.cli(*args, "--member", 2, "--allow-downgrade",
                                   "--settings-backup-step", 1, 1, 2), "settings_restore_member_mismatch")
        self.assertFalse(target.exists())
        self.assertEqual(hashlib.sha256(current.read_bytes()).hexdigest(), pin)


if __name__ == "__main__":
    unittest.main()
