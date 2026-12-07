"""Offline U01 settings copies checked by the independent journal oracle.

No native binary or device is executed. The existing U01 reference produces
the inputs, consumes every restored image, and independently checks its bytes.
"""
from __future__ import annotations

import copy
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch
import zlib

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/update"))
import ffw_settings as settings
from ffw_errors import PackageError

SPEC = importlib.util.spec_from_file_location("settings_u01_oracle", ROOT / "tests/u01/reference.py")
oracle = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(oracle)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def envelope(medium):
    # Independent transcription of the existing FileMedium on-disk contract.
    header = b"FFWJFILE\x01\x00\x00\x00" + struct.pack(">IQI", 8192, 16384, 0)
    return header + struct.pack(">I", zlib.crc32(header)) + bytes(medium)


def recover(raw):
    medium = oracle.Media(8192)
    medium.media = bytearray(raw[32:])
    medium.view = bytearray(medium.media)
    journal, recovery = oracle.Journal.open(medium, oracle.STANDARD)
    return journal, recovery, medium


def native_image(operations):
    medium = oracle.Media(8192)
    journal, _ = oracle.Journal.open(medium, oracle.STANDARD)
    for operation in operations:
        journal.commit([operation])
    # Complete native deferred retirement before declaring an offline image
    # quiescent. Production must not perform this repair on its input.
    oracle.Journal.open(medium, oracle.STANDARD)
    return envelope(medium.media)


class SettingsCustody(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="ffw-settings-custody-"))
        self.current = self.root / "current.journal"
        self.previous = self.root / "previous.journal"
        self.backup = self.root / "settings.backup"
        self.output = self.root / "restored.journal"
        self.current_bytes = native_image([
            ("put", 1, b"volume", b"38"), ("put", 1, b"obsolete", b"remove-me"),
            ("install", b"revoked-peer", 2, b"CURRENT-RETIRED-SECRET"), ("revoke", b"revoked-peer"),
            ("install", b"live-peer", 9, b"CURRENT-LIVE-SECRET"),
            ("put", 3, b"board-profile", b"CURRENT-CALIBRATION"),
            ("put", 4, b"update", b"CURRENT-UPDATE-RECORD"),
            ("raise", b"security_floor", 99), ("raise", b"control_seq", 500),
        ])
        self.previous_bytes = native_image([
            ("put", 1, b"volume", b"16"), ("put", 1, b"mute", b"true"),
            ("install", b"revoked-peer", 1, b"DO-NOT-EXPORT-OLD-SECRET"),
            ("put", 3, b"board-profile", b"DO-NOT-EXPORT-OLD-CALIBRATION"),
            ("put", 4, b"update", b"OLD-UPDATE-RECORD"), ("raise", b"security_floor", 1),
        ])
        for path, raw in ((self.current, self.current_bytes), (self.previous, self.previous_bytes)):
            path.write_bytes(raw)
            path.chmod(0o600)

    def export(self):
        return settings.export_settings_backup(self.previous, self.backup, settings_schema=3,
                                               expected_journal_sha256=digest(self.previous_bytes))

    def restore(self, receipt=None):
        receipt = self.export() if receipt is None else receipt
        return settings.restore_settings_backup(
            self.current, self.backup, self.output, expected_journal_sha256=digest(self.current_bytes),
            expected_backup_sha256=receipt["backup_sha256"])

    def test_exports_only_bounded_settings_and_immutable_identity(self):
        receipt = self.export()
        raw = self.backup.read_bytes()
        saved = json.loads(raw)
        self.assertEqual(set(saved), {"schema", "settings_schema", "source_journal_sha256", "settings"})
        self.assertEqual(saved["schema"], "ffw.u01.settings-backup.v1")
        self.assertEqual(saved["source_journal_sha256"], digest(self.previous_bytes))
        self.assertEqual(saved["settings_schema"], 3)
        self.assertEqual(saved["settings"], [{"key_hex": b"mute".hex(), "value_hex": b"true".hex()},
                                             {"key_hex": b"volume".hex(), "value_hex": b"16".hex()}])
        for marker in (b"DO-NOT-EXPORT", b"OLD-UPDATE", b"revoked-peer", b"board-profile"):
            self.assertNotIn(marker, raw)
            self.assertNotIn(marker.hex().encode(), raw)
        self.assertEqual((receipt["backup_sha256"], receipt["backup_size"]), (digest(raw), len(raw)))
        self.assertEqual((receipt["settings_count"], receipt["device_admission"]), (2, "not_evaluated"))
        self.assertEqual(stat.S_IMODE(self.backup.stat().st_mode), 0o600)
        loaded = settings.load_settings_backup(self.backup, expected_backup_sha256=receipt["backup_sha256"])
        self.assertEqual(loaded.to_bytes(), raw)
        self.assertNotIn(b"mute".decode(), repr(loaded))
        self.assertEqual(self.previous.read_bytes(), self.previous_bytes)

    def test_restore_is_native_compaction_and_retains_current_nonsettings_state(self):
        before, _, reference_medium = recover(self.current_bytes)
        old, _, _ = recover(self.previous_bytes)
        expected_state = copy.deepcopy(before.state)
        expected_state[1] = old.state[1]
        expected_sequence, expected_generation = before.next_seq, before.gen + 1
        before._compact(expected_state)
        before._retire()
        expected = envelope(reference_medium.media)
        result = self.restore()
        raw = self.output.read_bytes()
        self.assertEqual(raw, expected)
        restored, recovered, medium = recover(raw)
        self.assertEqual(restored.state, expected_state)
        self.assertFalse(recovered.compacted or recovered.retired_stale or recovered.tail_dirty)
        self.assertEqual(envelope(medium.media), raw, "native oracle reopen must write nothing")
        self.assertEqual(restored.state[2][b"revoked-peer"], ("revoked", 2))
        self.assertEqual(restored.state[2][b"live-peer"], ("live", 9, b"CURRENT-LIVE-SECRET"))
        self.assertEqual(restored.state[5][b"security_floor"], 99)
        self.assertEqual((result["generation"], result["sequence"]), (expected_generation, expected_sequence))
        self.assertEqual((result["restored_journal_sha256"], result["journal_size"]), (digest(raw), 16416))
        self.assertTrue(result["changed"])
        self.assertNotIn(b"DO-NOT-EXPORT-OLD-SECRET", raw)
        self.assertEqual(raw[:32], self.current_bytes[:32])
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o600)
        self.assertEqual(self.current.read_bytes(), self.current_bytes)
        self.assertEqual(self.previous.read_bytes(), self.previous_bytes)
        self.assertNotIn(str(self.root), json.dumps(result))

    def test_noop_restore_is_an_exact_file_copy_without_generation_or_sequence_change(self):
        backup = settings.snapshot_settings(self.current_bytes, 5)
        result = settings.restore_settings_copy(self.current, self.output, backup,
                                                expected_journal_sha256=digest(self.current_bytes))
        self.assertFalse(result["changed"])
        self.assertEqual(self.output.read_bytes(), self.current_bytes)

    def test_empty_backup_clears_only_settings_and_repeated_restore_keeps_nonsettings(self):
        empty = settings.SettingsBackup(2, "a" * 64, ())
        cleared = settings.restore_journal(self.current_bytes, empty)
        before, _, _ = recover(self.current_bytes)
        first, _, _ = recover(cleared)
        self.assertEqual(first.state[1], {})
        self.assertEqual({ns: first.state[ns] for ns in range(2, 6)},
                         {ns: before.state[ns] for ns in range(2, 6)})
        restored = settings.restore_journal(cleared, settings.snapshot_settings(self.previous_bytes, 3))
        second, _, medium = recover(restored)
        self.assertEqual(second.gen, before.gen + 2)
        self.assertEqual(second.next_seq, before.next_seq + 2)
        self.assertEqual(envelope(medium.media), restored)
        self.assertEqual({ns: second.state[ns] for ns in range(2, 6)},
                         {ns: before.state[ns] for ns in range(2, 6)})

    def test_complete_standard_capacity_roundtrips_through_independent_oracle(self):
        operations = []
        for ns in (1, 3, 4):
            for index in range(oracle.STANDARD.entries(ns)):
                key = bytes((65 + index,)) * oracle.STANDARD.key_max(ns)
                operations.append(("put", ns, key, bytes((ns,)) * oracle.STANDARD.value_max(ns)))
        for index in range(16):
            operations.append(("install", bytes((65 + index,)) * 32, index + 1, bytes((index,)) * 128))
        for index in range(8):
            operations.append(("raise", bytes((65 + index,)) * 16, 1000 + index))
        current = native_image(operations)
        backup = settings.SettingsBackup(65535, "a" * 64,
                                          tuple((bytes((97 + i,)) * 16, b"v" * 32) for i in range(16)))
        self.assertLessEqual(len(backup.to_bytes()), 4096)
        result = settings.restore_journal(current, backup)
        restored, recovery, medium = recover(result)
        old, _, _ = recover(current)
        self.assertEqual(restored.state[1], dict(backup.settings))
        for ns in range(2, 6):
            self.assertEqual(restored.state[ns], old.state[ns])
        self.assertFalse(recovery.compacted or recovery.retired_stale)
        self.assertEqual(envelope(medium.media), result)
        self.assertEqual(len(oracle.canonical(restored.state)), settings.MAX_SNAPSHOT_BYTES)

    def test_all_native_transaction_tags_preserve_their_meaning(self):
        image = native_image([
            ("put", 1, b"removed", b"a"), ("delete", 1, b"removed"),
            ("put", 1, b"reset", b"b"), ("reset", 1), ("put", 1, b"kept", b"c"),
            ("install", b"first", 2, b"secret"), ("install", b"second", 3, b"secret-2"),
            ("reset_pairing",), ("install", b"first", 4, b"new-secret"),
            ("put", 3, b"old", b"cal"), ("reset", 3), ("put", 3, b"new", b"cal2"),
            ("put", 4, b"old", b"record"), ("delete", 4, b"old"),
            ("raise", b"floor", 7), ("raise", b"floor", 8),
        ])
        exported = settings.snapshot_settings(image, 1)
        self.assertEqual(exported.settings, ((b"kept", b"c"),))
        restored = settings.restore_journal(image, settings.snapshot_settings(self.previous_bytes, 3))
        current, _, _ = recover(image)
        result, _, _ = recover(restored)
        self.assertEqual({ns: result.state[ns] for ns in range(2, 6)},
                         {ns: current.state[ns] for ns in range(2, 6)})

    def test_dirty_unsupported_ambiguous_or_foreign_images_are_refused_without_repair(self):
        invalid = []
        raw = bytearray(self.current_bytes); raw[-1] = 0; invalid.append(raw)
        raw = bytearray(self.current_bytes); raw[32 + 16 + 8] ^= 1; invalid.append(raw)
        raw = bytearray(self.current_bytes); raw[32 + 8192:] = raw[32:32 + 8192]; invalid.append(raw)
        raw = bytearray(self.current_bytes); raw[32 + 2] = 0
        raw[32 + 12:32 + 16] = struct.pack(">I", zlib.crc32(raw[32:32 + 12])); invalid.append(raw)
        raw = bytearray(self.current_bytes); raw[8] = 2
        raw[28:32] = struct.pack(">I", zlib.crc32(raw[:28])); invalid.append(raw)
        raw = bytearray(self.current_bytes); raw[12:16] = struct.pack(">I", 16384)
        raw[28:32] = struct.pack(">I", zlib.crc32(raw[:28])); invalid.append(raw)
        raw = bytearray(self.current_bytes); raw[32 + 8192] = 17; invalid.append(raw)
        invalid.extend((envelope(b"\xff" * 16384), self.current_bytes[32:], self.current_bytes + b"extra"))
        for index, raw in enumerate(invalid):
            path, output = self.root / f"bad-{index}", self.root / f"refused-{index}"
            path.write_bytes(raw); path.chmod(0o600)
            with self.subTest(case=index), self.assertRaises(PackageError):
                settings.export_settings_backup(path, output, settings_schema=3,
                                                expected_journal_sha256=digest(raw))
            self.assertEqual(path.read_bytes(), raw)
            self.assertFalse(output.exists())

    def test_invalid_nonsettings_transactions_cannot_hide_behind_settings_export(self):
        current, _, _ = recover(self.current_bytes)
        invalid = [
            [("install", b"revoked-peer", 2, b"resurrect")],
            [("install", b"live-peer", 8, b"stale")],
            [("raise", b"security_floor", 98)],
            [("revoke", b"unknown")], [("reset", 2)], [("tomb", b"new-peer", 3)],
            [("put", 1, f"key-{i}".encode(), b"v") for i in range(17)],
        ]
        for operations in invalid:
            frame = oracle.encode_frame(oracle.KIND_TXN, current.next_seq, oracle.encode_ops(operations))
            raw = bytearray(self.current_bytes)
            start = 32 + current.active * 8192 + current.write_off
            raw[start:start + len(frame)] = frame
            with self.subTest(operations=operations), self.assertRaisesRegex(PackageError, "journal_requires_recovery"):
                settings.snapshot_settings(bytes(raw), 3)

    def test_sequence_and_generation_exhaustion_never_wrap(self):
        backup = settings.snapshot_settings(self.previous_bytes, 3)
        for exhausted in ("generation", "sequence"):
            raw = bytearray(native_image([]))
            if exhausted == "generation":
                raw[36:40] = struct.pack(">I", 200000)
            else:
                raw[40:44] = struct.pack(">I", (1 << 32) - 2)
                raw[52:56] = struct.pack(">I", (1 << 32) - 2)
                raw[56:60] = struct.pack(">I", zlib.crc32(raw[48:56] + raw[60:62]))
            raw[44:48] = struct.pack(">I", zlib.crc32(raw[32:44]))
            with self.subTest(exhausted=exhausted), self.assertRaisesRegex(
                    PackageError, f"journal_{exhausted}_exhausted"):
                settings.restore_journal(bytes(raw), backup)
            # An unchanged snapshot needs no new sequence or erase generation.
            unchanged = settings.snapshot_settings(bytes(raw), 3)
            self.assertEqual(settings.restore_journal(bytes(raw), unchanged), bytes(raw))

    def test_native_repaired_file_with_retired_legacy_dirty_segment_is_accepted(self):
        raw = bytearray(native_image([]))
        raw[34] = 0
        raw[44:48] = struct.pack(">I", zlib.crc32(raw[32:44]))
        raw[32 + 8192 - 1] = 0
        _, recovery, medium = recover(raw)
        self.assertTrue(recovery.compacted and recovery.retired_stale)
        self.assertEqual(recovery.migrated_from, 0)
        repaired = envelope(medium.media)
        self.assertEqual(settings.snapshot_settings(repaired, 3).settings, ())
        restored = settings.restore_journal(repaired, settings.snapshot_settings(self.previous_bytes, 3))
        journal, recovery, medium = recover(restored)
        self.assertFalse(recovery.compacted or recovery.retired_stale)
        self.assertEqual(journal.state[1], {b"volume": b"16", b"mute": b"true"})
        self.assertEqual(envelope(medium.media), restored)

    def test_previously_verified_output_parent_cannot_be_redirected(self):
        parent = self.root / "selected-output-parent"
        parent.mkdir()
        replacement = self.root / "other-parent"
        replacement.mkdir()
        descriptor = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            parent.rename(self.root / "retained-original-parent")
            replacement.rename(parent)
            with self.assertRaisesRegex(PackageError, "input_changed"):
                settings.restore_settings_copy(
                    self.current, parent / "restored.journal", settings.snapshot_settings(self.previous_bytes, 3),
                    expected_journal_sha256=digest(self.current_bytes), _output_directory=descriptor)
            self.assertEqual(list(parent.iterdir()), [])
            self.assertEqual(list((self.root / "retained-original-parent").iterdir()), [])
        finally:
            os.close(descriptor)

    def test_backup_parser_refuses_extra_namespaces_noncanonical_and_unbounded_values(self):
        self.export()
        original = json.loads(self.backup.read_bytes())
        cases = []
        for field, value in (("credentials", []), ("settings_schema", True), ("source_journal_sha256", "BAD")):
            changed = copy.deepcopy(original); changed[field] = value; cases.append(json.dumps(changed).encode())
        for field, value in (("key_hex", ""), ("key_hex", "aa" * 17), ("value_hex", "ab" * 33),
                             ("key_hex", "AB"), ("value_hex", "f"), ("namespace", 2)):
            changed = copy.deepcopy(original); changed["settings"][0][field] = value
            cases.append(settings._json_bytes(changed))
        changed = copy.deepcopy(original); changed["settings"].append(changed["settings"][0])
        cases.append(settings._json_bytes(changed))
        changed = copy.deepcopy(original); changed["settings"] = list(reversed(changed["settings"]))
        cases.append(settings._json_bytes(changed))
        cases.extend((self.backup.read_bytes() + b" ", b" " * 4097,
                      b'{"schema":"ffw.u01.settings-backup.v1","schema":"duplicate"}'))
        for raw in cases:
            with self.subTest(raw=raw[:50]), self.assertRaises(PackageError):
                settings.SettingsBackup.from_bytes(raw)

    def test_bad_pins_and_nonexclusive_inputs_refuse_before_output(self):
        receipt = self.export()
        with self.assertRaisesRegex(PackageError, "journal_digest_mismatch"):
            settings.restore_settings_backup(self.current, self.backup, self.output,
                                             expected_journal_sha256="0" * 64,
                                             expected_backup_sha256=receipt["backup_sha256"])
        with self.assertRaisesRegex(PackageError, "settings_backup_digest_mismatch"):
            settings.restore_settings_backup(self.current, self.backup, self.output,
                                             expected_journal_sha256=digest(self.current_bytes),
                                             expected_backup_sha256="0" * 64)
        linked = self.root / "linked-journal"
        linked.symlink_to(self.current)
        with self.assertRaisesRegex(PackageError, "input_not_regular"):
            settings.export_settings_backup(linked, self.output, settings_schema=3,
                                            expected_journal_sha256=digest(self.current_bytes))
        hardlink = self.root / "aliased-journal"
        os.link(self.current, hardlink)
        with self.assertRaisesRegex(PackageError, "input_alias"):
            settings.export_settings_backup(self.current, self.output, settings_schema=3,
                                            expected_journal_sha256=digest(self.current_bytes))
        self.assertFalse(self.output.exists())
        self.assertEqual(self.current.read_bytes(), self.current_bytes)

    def test_live_owner_lock_refuses_and_restore_keeps_lock_through_publication(self):
        receipt = self.export()
        with self.current.open("rb") as owner:
            fcntl.flock(owner.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaisesRegex(PackageError, "journal_locked"):
                self.restore(receipt)
        self.assertFalse(self.output.exists())
        publish = settings._publish

        def check_lock(*args):
            with self.current.open("rb") as contender:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(contender.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            return publish(*args)

        with patch.object(settings, "_publish", side_effect=check_lock):
            self.restore(receipt)
        with self.current.open("rb") as contender:
            fcntl.flock(contender.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_existing_output_sync_failure_and_source_change_never_report_success(self):
        receipt = self.export()
        self.output.write_bytes(b"keep-existing")
        with self.assertRaisesRegex(PackageError, "output_exists"):
            self.restore(receipt)
        self.assertEqual(self.output.read_bytes(), b"keep-existing")
        self.output = self.root / "sync-failed-output"
        with patch.object(settings.os, "fsync", side_effect=OSError("PRIVATE-ERROR-MARKER")):
            with self.assertRaisesRegex(PackageError, "settings_io_failed") as caught:
                self.restore(receipt)
        self.assertNotIn("PRIVATE", str(caught.exception))
        self.assertEqual(self.current.read_bytes(), self.current_bytes)
        self.output = self.root / "changed-source-output"
        publish = settings._publish

        def hostile_writer(*args):
            publish(*args)
            self.current.rename(self.root / "replaced-source")
            self.current.write_bytes(self.current_bytes)
            self.current.chmod(0o600)

        with patch.object(settings, "_publish", side_effect=hostile_writer):
            with self.assertRaisesRegex(PackageError, "input_changed"):
                self.restore(receipt)


if __name__ == "__main__":
    unittest.main()
