"""Named native journal profiles through real settings and route consumers.

The independent U01 oracle encodes and reopens both committed profiles. These
ordinary-file tests do not execute Rust or qualify a physical journal medium.
"""
from __future__ import annotations

import copy
import fcntl
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch
import zlib


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/update"))
sys.path.insert(0, str(ROOT / "tests/update"))
import ffw_settings as settings
import ffw_route_kit as kit
from ffw_errors import PackageError
import test_route_kit
import test_route_kit_cli

spec = importlib.util.spec_from_file_location("_settings_profiles_u01_oracle", ROOT / "tests/u01/reference.py")
oracle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(oracle)

# Independently transcribed committed Limits::fleet_control_development.
FLEET = oracle.Limits(16384, 1024, settings=(16, 32, 16), calibration=(32, 256, 4),
                      records=(32, 464, 4), credentials=(32, 128, 33), marks=(16, 8, 8),
                      min_flush_interval_ticks=1000, max_segment_gen=200_000)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def key(size, index, prefix=b"k"):
    return prefix + index.to_bytes(2, "big") + b"x" * (size - len(prefix) - 2)


def full_state(*, fleet=True, tombstones=True, old=False):
    state = oracle.empty_state()
    state[1] = {key(16, index, b"s"): (b"o" if old else b"n") * 32 for index in range(16)}
    state[2] = {key(32, index, b"c"):
                (("revoked", 100 + index) if tombstones and index % 3 == 0 else
                 ("live", 100 + index, bytes([index + 1]) * 128))
                for index in range(33 if fleet else 16)}
    state[3] = {key(32, index, b"a"): bytes([index + 31]) * 256 for index in range(4)}
    state[4] = {key(32, index, b"r"): bytes([index + 51]) * (464 if fleet else 256) for index in range(4)}
    state[5] = {key(16, index, b"m"): 1_000_000 + index for index in range(8)}
    return state


def journal_image(state, limits=FLEET, *, generation=7, sequence=19, transactions=()):
    header = b"FFWJFILE\x01\0\0\0" + struct.pack(">IQI", limits.segment_bytes, 2 * limits.segment_bytes, 0)
    header += struct.pack(">I", zlib.crc32(header))
    active = oracle.encode_segment_header(1, generation, sequence)
    active += oracle.encode_frame(2, sequence, oracle.canonical(state))
    for index, operations in enumerate(transactions, 1):
        active += oracle.encode_frame(1, sequence + index, oracle.encode_ops(operations))
    if len(active) > limits.segment_bytes:
        raise AssertionError("test input exceeds its segment")
    return header + active.ljust(limits.segment_bytes, b"\xff") + b"\xff" * limits.segment_bytes


def reopen(raw, limits=FLEET):
    if len(raw) != 32 + 2 * limits.segment_bytes:
        raise AssertionError("output geometry changed")
    if struct.unpack_from(">IQ", raw, 12) != (limits.segment_bytes, 2 * limits.segment_bytes):
        raise AssertionError("native file envelope changed")
    medium = oracle.Media(limits.segment_bytes)
    medium.media[:] = raw[32:]
    medium.view[:] = raw[32:]
    owner = oracle.Journal(medium, limits)
    active = [owner.scan(index) for index in range(2)]
    active = [row for row in active if row["status"] == "ok"]
    if len(active) != 1 or active[0]["tail_dirty"]:
        raise AssertionError("output requires native recovery")
    journal, recovery = oracle.Journal.open(medium, limits)
    if recovery.compacted:
        raise AssertionError("output unexpectedly compacted on open")
    return journal


class SettingsProfiles(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="ffw-settings-profiles-"))

    def write(self, name, raw):
        path = self.root / name
        path.write_bytes(raw)
        path.chmod(0o600)
        return path

    def test_full_fleet_snapshot_restores_at_exact_native_capacity(self):
        current = full_state(tombstones=False)
        old = full_state(old=True)
        self.assertEqual(len(oracle.canonical(current)), 9910)
        raw = journal_image(current)
        backup = settings.snapshot_settings(journal_image(old), 3, journal_profile="fleet")
        restored = settings.restore_journal(raw, backup, journal_profile="fleet")
        expected = copy.deepcopy(current)
        expected[1] = old[1]
        self.assertEqual(reopen(restored).state, expected)
        self.assertEqual(len(oracle.canonical(expected)), 9910)
        # Independent native encoding checks the new generation and sequence,
        # complete canonical snapshot, alternate segment and retired old magic.
        segment = oracle.encode_segment_header(1, 8, 20)
        segment += oracle.encode_frame(2, 20, oracle.canonical(expected))
        wanted = bytearray(raw)
        wanted[32:34] = b"\0\0"
        wanted[32 + 16384:] = segment.ljust(16384, b"\xff")
        self.assertEqual(restored, bytes(wanted))
        self.assertEqual(restored[:32], raw[:32])
        self.assertEqual(len(restored), 32800)

    def test_fleet_replay_preserves_all_credentials_tombstones_and_large_records(self):
        initial = full_state()
        operations = [("revoke", key(32, 1, b"c")),
                      ("put", 4, key(32, 0, b"r"), b"z" * 464)]
        raw = journal_image(initial, transactions=(operations,))
        original = reopen(raw).state
        self.assertEqual(len(original[2]), 33)
        self.assertEqual(original[2][key(32, 1, b"c")], ("revoked", 101))
        backup = settings.snapshot_settings(journal_image(full_state(old=True)), 2, journal_profile="fleet")
        restored = settings.restore_journal(raw, backup, journal_profile="fleet")
        observed = reopen(restored).state
        self.assertEqual(observed[1], full_state(old=True)[1])
        for namespace in range(2, 6):
            self.assertEqual(observed[namespace], original[namespace])
        self.assertEqual(observed[4][key(32, 0, b"r")], b"z" * 464)

    def test_backup_bytes_and_standard_receipts_do_not_gain_profile_fields(self):
        raw = journal_image(full_state(fleet=False), oracle.STANDARD)
        path = self.write("standard.journal", raw)
        default = settings.export_settings_backup(path, self.root / "default.json", settings_schema=3,
                                                   expected_journal_sha256=digest(raw))
        explicit = settings.export_settings_backup(path, self.root / "explicit.json", settings_schema=3,
                                                    expected_journal_sha256=digest(raw), journal_profile="standard")
        self.assertEqual(default, explicit)
        self.assertEqual((self.root / "default.json").read_bytes(), (self.root / "explicit.json").read_bytes())
        self.assertNotIn("journal_profile", default)
        self.assertEqual(set(json.loads((self.root / "default.json").read_bytes())),
                         {"schema", "settings_schema", "source_journal_sha256", "settings"})
        old = settings.snapshot_settings(journal_image(full_state(fleet=False, old=True), oracle.STANDARD), 2)
        self.assertEqual(settings.restore_journal(raw, old),
                         settings.restore_journal(raw, old, journal_profile="standard"))

    def test_settings_copy_can_cross_profiles_without_changing_current_geometry(self):
        standard, fleet = full_state(fleet=False), full_state()
        for source, source_limits, source_name, current, current_limits, current_name in (
                (standard, oracle.STANDARD, "standard", fleet, FLEET, "fleet"),
                (fleet, FLEET, "fleet", standard, oracle.STANDARD, "standard")):
            with self.subTest(source=source_name, current=current_name):
                source = copy.deepcopy(source)
                source[1] = {b"volume": b"quiet"}
                backup = settings.snapshot_settings(journal_image(source, source_limits), 2,
                                                      journal_profile=source_name)
                original = journal_image(current, current_limits)
                restored = settings.restore_journal(original, backup, journal_profile=current_name)
                expected = copy.deepcopy(current)
                expected[1] = source[1]
                self.assertEqual(reopen(restored, current_limits).state, expected)
                self.assertEqual(restored[:32], original[:32])

    def test_wrong_named_profile_never_infers_or_converts_geometry(self):
        for name, raw in (("standard", journal_image(full_state())),
                          ("fleet", journal_image(full_state(fleet=False), oracle.STANDARD))):
            with self.subTest(profile=name):
                path = self.write(name + ".journal", raw)
                output = self.root / (name + ".json")
                with self.assertRaisesRegex(PackageError, "journal_geometry_mismatch"):
                    settings.snapshot_settings(raw, 3, journal_profile=name)
                with self.assertRaisesRegex(PackageError, "journal_geometry_mismatch"):
                    settings.export_settings_backup(path, output, settings_schema=3,
                                                      expected_journal_sha256=digest(raw), journal_profile=name)
                self.assertFalse(output.exists())
                self.assertEqual(path.read_bytes(), raw)

    def test_invalid_profile_refuses_before_file_access_or_output(self):
        for name in (None, True, 1, [], {}, "", "FLEET", "tiny", "fleet "):
            with self.subTest(profile=name), patch.object(settings, "_regular") as opened:
                with self.assertRaisesRegex(PackageError, "invalid_journal_profile"):
                    settings.export_settings_backup("absent", "absent-output", settings_schema=2,
                                                      expected_journal_sha256="a" * 64, journal_profile=name)
                with self.assertRaisesRegex(PackageError, "invalid_journal_profile"):
                    settings.restore_settings_backup("absent", "absent-backup", "absent-output",
                        expected_journal_sha256="a" * 64, expected_backup_sha256="b" * 64, journal_profile=name)
                opened.assert_not_called()

    def test_fleet_profile_still_enforces_credential_record_and_transaction_bounds(self):
        extra_live = full_state()
        extra_live[2][key(32, 33, b"c")] = ("live", 200, b"x")
        extra_revoked = full_state()
        extra_revoked[2][key(32, 33, b"c")] = ("revoked", 200)
        long_record = full_state()
        long_record[4][key(32, 0, b"r")] = b"x" * 465
        too_many_records = full_state()
        too_many_records[4][key(32, 4, b"r")] = b"x"
        for state in (extra_live, extra_revoked, long_record, too_many_records):
            with self.subTest(credentials=len(state[2]), records=len(state[4])), \
                    self.assertRaisesRegex(PackageError, "journal_requires_recovery"):
                settings.snapshot_settings(journal_image(state), 3, journal_profile="fleet")
        operations = [("put", 4, key(32, index, b"r"), b"x" * 464) for index in range(3)]
        self.assertGreater(len(oracle.encode_ops(operations)), 1024)
        with self.assertRaisesRegex(PackageError, "journal_requires_recovery"):
            settings.snapshot_settings(journal_image(full_state(), transactions=(operations,)), 3,
                                       journal_profile="fleet")

    def test_fleet_noop_and_exhausted_generation_keep_native_semantics(self):
        state = full_state()
        raw = journal_image(state, generation=200000)
        same = settings.snapshot_settings(raw, 3, journal_profile="fleet")
        self.assertEqual(settings.restore_journal(raw, same, journal_profile="fleet"), raw)
        different = settings.snapshot_settings(journal_image(full_state(old=True)), 2, journal_profile="fleet")
        with self.assertRaisesRegex(PackageError, "journal_generation_exhausted"):
            settings.restore_journal(raw, different, journal_profile="fleet")

    def test_fleet_export_remains_private_and_exclusively_locked(self):
        raw = journal_image(full_state())
        path = self.write("fleet.journal", raw)
        output = self.root / "fleet.json"
        with path.open("rb") as active:
            fcntl.flock(active, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaisesRegex(PackageError, "journal_locked"):
                settings.export_settings_backup(path, output, settings_schema=3,
                                                  expected_journal_sha256=digest(raw), journal_profile="fleet")
        self.assertFalse(output.exists())
        receipt = settings.export_settings_backup(path, output, settings_schema=3,
                                                   expected_journal_sha256=digest(raw), journal_profile="fleet")
        self.assertEqual(receipt["settings_count"], 16)
        self.assertEqual(output.stat().st_mode & 0o777, 0o600)
        self.assertEqual(path.read_bytes(), raw)


class SettingsProfileCLI(unittest.TestCase):
    setUp = test_route_kit.RouteKits.setUp
    bundle = test_route_kit.RouteKits.bundle
    states = test_route_kit.RouteKits.states
    accepted = test_route_kit_cli.RouteKitCLI.accepted
    refused = test_route_kit_cli.RouteKitCLI.refused

    def write(self, name, state, limits=FLEET):
        path = self.files.root / name
        raw = journal_image(state, limits)
        path.write_bytes(raw)
        path.chmod(0o600)
        return path, digest(raw)

    def export(self, schema, state, name):
        path, pin = self.write(name + ".journal", state)
        output = self.files.root / (name + ".json")
        result = self.accepted(self.files.cli("export-settings-backup", "--journal", path,
            "--journal-sha256", pin, "--journal-profile", "fleet", "--settings-schema", schema,
            "--output", output))
        return output, result

    def test_fleet_cli_export_and_standalone_restore_preserve_full_native_state(self):
        old, current = full_state(old=True), full_state()
        backup, exported = self.export(3, old, "old")
        source, pin = self.write("current.journal", current)
        output = self.files.root / "restored.journal"
        result = self.accepted(self.files.cli("restore-settings-backup", "--journal", source,
            "--journal-sha256", pin, "--journal-profile", "fleet", "--backup", backup,
            "--backup-sha256", exported["backup_sha256"], "--output", output))
        expected = copy.deepcopy(current)
        expected[1] = old[1]
        self.assertEqual(reopen(output.read_bytes()).state, expected)
        self.assertEqual((result["journal_size"], result["generation"], result["sequence"]), (32800, 8, 20))
        self.assertEqual(digest(output.read_bytes()), result["restored_journal_sha256"])
        self.assertEqual(digest(source.read_bytes()), pin)
        self.assertEqual(output.stat().st_mode & 0o777, 0o600)

    def test_cli_requires_explicit_fleet_and_rejects_unknown_profiles(self):
        source, pin = self.write("fleet.journal", full_state())
        output = self.files.root / "backup.json"
        args = ("export-settings-backup", "--journal", source, "--journal-sha256", pin,
                "--settings-schema", 3, "--output", output)
        self.refused(self.files.cli(*args), "journal_geometry_mismatch")
        self.refused(self.files.cli(*args, "--journal-profile", "tiny"), "invalid_arguments")
        self.assertFalse(output.exists())
        self.assertEqual(digest(source.read_bytes()), pin)

    def test_fleet_route_cli_restores_original_steps_from_copies_after_inputs_go_offline(self):
        old3, old2 = full_state(old=True), full_state(old=True)
        old2[1] = {b"volume": b"quietest"}
        copy3, receipt3 = self.export(3, old3, "schema3")
        copy2, receipt2 = self.export(2, old2, "schema2")
        route = [self.bundle(name, version, settings_schema=schema, settings_read_min=schema)
                 for name, version, schema in (("current", 30, 5), ("bridge", 20, 3), ("target", 10, 2))]
        prepared = self.accepted(self.files.cli("prepare-route-kit", "--route", *route,
            "--trust-store", self.files.store, "--output-dir", self.output, "--allow-downgrade",
            "--settings-copy", 1, 1, copy3, receipt3["backup_sha256"],
            "--settings-copy", 1, 2, copy2, receipt2["backup_sha256"]))
        for original in (copy3, copy2, *map(Path, route)):
            original.rename(original.with_suffix(".offline"))
        current_state = full_state()
        source, pin = self.write("current.journal", current_state)
        for position, schema, wanted in ((0, 3, old3[1]), (1, 2, old2[1])):
            state = self.states([route], [position])[0]
            output = self.files.root / f"restored-step-{position + 1}.journal"
            args = ["restore-route-settings", "--kit", self.output, "--kit-sha256", prepared["kit_sha256"],
                    "--trust-store", self.files.store, "--member-state", position, state["manifest_sha256"],
                    state["security_floor"], state["settings_schema"], "--allow-downgrade",
                    "--settings-backup-step", 1, position + 1, schema, "--member", 1,
                    "--journal", source, "--journal-sha256", pin, "--output", output]
            if position == 0:
                args.extend(("--settings-backup-step", 1, 2, 2))
                self.refused(self.files.cli(*args), "journal_geometry_mismatch")
                self.assertFalse(output.exists())
            restored = self.accepted(self.files.cli(*args, "--journal-profile", "fleet"))
            current_state[1] = wanted
            self.assertEqual(reopen(output.read_bytes()).state, current_state)
            self.assertEqual(restored["next_step"]["route_step"], position + 1)
            self.assertEqual(restored["settings_restore"]["journal_size"], 32800)
            self.assertEqual(digest(source.read_bytes()), pin)
            source, pin = output, restored["settings_restore"]["restored_journal_sha256"]

    def test_route_api_validates_profile_before_opening_kit_or_journal(self):
        with patch.object(kit, "_directory") as directory:
            with self.assertRaisesRegex(PackageError, "invalid_journal_profile"):
                kit.restore_route_settings("absent", "absent", "a" * 64, [], member=1,
                    current_journal="absent", output="absent", expected_journal_sha256="b" * 64,
                    journal_profile="tiny")
            directory.assert_not_called()


if __name__ == "__main__":
    unittest.main()
