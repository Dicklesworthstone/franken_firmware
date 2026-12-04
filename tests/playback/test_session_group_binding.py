"""Bind session group admission to the exact catalog bytes used by the carrier.

These are host reader/lifecycle checks plus independent loopback receiver
processes. They do not qualify a retained driver or physical group handoff.
"""
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest import mock
import wave


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))
import group
import rooms
import session
from session_groups import SessionGroups
import test_session as fixtures


def catalog():
    return {"schema": "ffw.room-catalog.v1",
            "rooms": [{"id": 19, "label": "Room A", "profile": "prepared"},
                      {"id": 701, "label": "Room B", "profile": "prepared"}],
            "groups": [{"id": "pair", "label": "Room pair", "rooms": [701, 19]},
                       {"id": "solo", "label": "Room B alone", "rooms": [701]}]}


class CatalogBindingTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.catalog_path = self.root / "rooms.json"
        self.write_catalog(catalog())
        self.original_bytes = self.catalog_path.read_bytes()
        self.digest = hashlib.sha256(self.original_bytes).hexdigest()
        self.source = self.root / "source.wav"
        self.pcm = b"".join(struct.pack("<hh", index * 31 - 16000, 15000 - index * 29)
                            for index in range(1000))
        with wave.open(str(self.source), "wb") as target:
            target.setparams((2, 2, 48_000, 0, "NONE", ""))
            target.writeframes(self.pcm)

    def write_catalog(self, value, path=None):
        (self.catalog_path if path is None else path).write_text(
            json.dumps(value, sort_keys=True), encoding="utf-8")

    def test_matching_catalog_retains_exact_profiles_labels_and_standalone_behavior(self):
        admitted = rooms.read_group(self.catalog_path, "pair", expected_sha256=self.digest)
        self.assertEqual(admitted.id, "pair")
        self.assertEqual(admitted.label, "Room pair")
        self.assertEqual([(room.id, room.label, room.profile) for room in admitted.rooms],
                         [(19, "Room A", "prepared"), (701, "Room B", "prepared")])
        self.assertEqual(rooms.read_group(self.catalog_path, "pair"), admitted)
        owner = SessionGroups(self.catalog_path, (257,))
        self.assertEqual(owner.catalog_sha256, self.digest)
        with self.assertRaises(AttributeError):
            owner.catalog_sha256 = "0" * 64

    def test_same_member_ids_with_replaced_profiles_are_rejected_before_provisioning(self):
        changed = catalog()
        changed["rooms"][1]["profile"] = "play5"
        self.write_catalog(changed)
        self.assertEqual([room.id for room in rooms.read_group(self.catalog_path, "pair").rooms],
                         [19, 701])
        directory = self.root / "mismatched-group"
        started = mock.Mock()
        with mock.patch.object(group, "provision_receivers") as provision:
            with self.assertRaisesRegex(ValueError, "admitted snapshot"):
                group.play(Path(sys.executable), self.source, None, directory,
                           room_catalog=self.catalog_path, group_id="pair",
                           wav_start_frame=37, wav_frames=257,
                           expected_catalog_sha256=self.digest, on_started=started)
        provision.assert_not_called()
        started.assert_not_called()
        self.assertFalse((directory / "audio").exists())

    def test_labels_and_unselected_groups_are_part_of_catalog_identity(self):
        for kind in ("room_label", "group_label", "unselected_group"):
            with self.subTest(kind=kind):
                changed = catalog()
                if kind == "room_label":
                    changed["rooms"][0]["label"] = "Changed room"
                elif kind == "group_label":
                    changed["groups"][0]["label"] = "Changed pair"
                else:
                    changed["groups"][1]["rooms"] = [19]
                self.write_catalog(changed)
                # All alternatives remain structurally valid catalogs with the
                # same pair profiles. A selected-members-only comparison misses them.
                self.assertEqual([room.profile for room in rooms.read_group(self.catalog_path, "pair").rooms],
                                 ["prepared", "prepared"])
                with self.assertRaisesRegex(ValueError, "admitted snapshot"):
                    rooms.read_group(self.catalog_path, "pair", expected_sha256=self.digest)

    def test_digest_must_be_an_exact_lowercase_sha256(self):
        for digest in (True, 1, b"0" * 64, "", "0" * 63, "0" * 65, "G" * 64,
                       self.digest.upper(), self.digest + "\n"):
            with self.subTest(digest=digest):
                with mock.patch.object(rooms.os, "open") as opened:
                    with self.assertRaisesRegex(ValueError, "invalid admitted"):
                        rooms.read_group(self.catalog_path, "pair", expected_sha256=digest)
                    opened.assert_not_called()

    def test_pinned_catalog_option_is_not_silently_ignored_without_a_catalog(self):
        directory = self.root / "no-catalog"
        with mock.patch.object(group, "provision_receivers") as provision:
            with self.assertRaisesRegex(ValueError, "requires a room catalog"):
                group.play(Path(sys.executable), self.source, 2, directory,
                           wav_frames=257, expected_catalog_sha256=self.digest)
        provision.assert_not_called()
        self.assertFalse((directory / "audio").exists())

    def test_path_replacement_after_descriptor_open_cannot_substitute_new_profiles(self):
        real_fdopen = os.fdopen
        replaced = []
        changed = catalog()
        changed["rooms"][1]["profile"] = "play5"

        def replace_path(fd, *args, **kwargs):
            reader = real_fdopen(fd, *args, **kwargs)
            self.catalog_path.rename(self.root / "opened-catalog.json")
            self.write_catalog(changed)
            replaced.append(True)
            return reader

        with mock.patch.object(rooms.os, "fdopen", side_effect=replace_path):
            admitted = rooms.read_group(self.catalog_path, "pair", expected_sha256=self.digest)
        self.assertEqual(replaced, [True])
        self.assertEqual([room.profile for room in admitted.rooms], ["prepared", "prepared"])
        self.assertEqual(rooms.read_group(self.catalog_path, "pair").rooms[1].profile, "play5")

    def test_in_place_change_during_read_is_rejected_even_when_buffered_bytes_match(self):
        real_fstat = os.fstat
        original = self.catalog_path.stat()
        calls = []
        changed = catalog()
        changed["rooms"][1]["profile"] = "play5"

        def observe(fd):
            calls.append(fd)
            if len(calls) == 2:
                self.write_catalog(changed)
                # Make the observed stamp change explicit on coarse filesystems.
                os.utime(self.catalog_path, ns=(original.st_atime_ns, original.st_mtime_ns + 1_000_000_000))
            return real_fstat(fd)

        with mock.patch.object(rooms.os, "fstat", side_effect=observe):
            with self.assertRaisesRegex(ValueError, "changed during admission"):
                rooms.read_group(self.catalog_path, "pair", expected_sha256=self.digest)
        self.assertEqual(len(calls), 2)

    def test_json_parser_consumes_the_same_bytes_that_were_hashed(self):
        real_loads = json.loads
        parsed = []
        changed = catalog()
        changed["groups"][0]["label"] = "Replacement group"

        def replace_before_parse(data, **kwargs):
            self.catalog_path.rename(self.root / "hashed-catalog.json")
            self.write_catalog(changed)
            parsed.append(data.encode("utf-8"))
            return real_loads(data, **kwargs)

        with mock.patch.object(rooms.json, "loads", side_effect=replace_before_parse):
            admitted = rooms.read_group(self.catalog_path, "pair", expected_sha256=self.digest)
        self.assertEqual(parsed, [self.original_bytes])
        self.assertEqual(admitted.label, "Room pair")
        self.assertEqual(rooms.read_group(self.catalog_path, "pair").label, "Replacement group")

    def test_session_catalog_replacement_after_precheck_starts_no_receiver(self):
        directory = self.root / "session"
        tracks, options = session.prepare(
            directory, (session.Track(self.source, 37, 500),),
            room_catalog=self.catalog_path, group_id="pair")
        expected = options["_groups"].catalog_sha256
        observed = []

        class Input:
            first = True

            def read(self):
                if self.first:
                    self.first = False
                    return {"seq": 1, "command": "play"}
                return None

            def wait(self):
                raise AssertionError("a catalog identity mismatch must end the attempt")

        def replace_then_play(binary, source, members, run, **arguments):
            # The session has already passed its preliminary snapshot checks.
            observed.append(arguments.get("expected_catalog_sha256"))
            frozen = arguments["room_catalog"]
            frozen.rename(directory / "retained-original-rooms.json")
            changed = catalog()
            changed["rooms"][1]["profile"] = "play5"
            self.write_catalog(changed, frozen)
            return group.play(binary, source, members, run, **arguments)

        events = fixtures.Output()
        owner = session.Session(Path(sys.executable), directory, tracks, options,
                                Input(), events, fixtures.Signals(), play=replace_then_play)
        with mock.patch.object(
                group, "provision_receivers",
                side_effect=AssertionError("receiver started after catalog substitution")) as provision:
            self.assertEqual(owner.run(), 1)
        self.assertEqual(observed, [expected])
        provision.assert_not_called()
        self.assertFalse(any(row["event"] in {"started", "track_completed", "queue_ended"}
                             for row in events.rows))
        self.assertTrue(any(row["event"] == "rejected" and row.get("seq") == 1 for row in events.rows))
        self.assertFalse((directory / "attempt-0001/audio").exists())

    def test_matching_group_renders_exact_samples_through_independent_udp_receivers(self):
        binary = self.root / "independent-wave-peer"
        fixture = ROOT / "tests/playback/test_wave_group.py"
        binary.write_text(
            f"#!{sys.executable}\nimport runpy\n"
            f"runpy.run_path({str(fixture)!r}, run_name='__receiver__')\n", encoding="utf-8")
        binary.chmod(0o700)
        directory = self.root / "matching-group"
        started = []
        result = group.play(
            binary, self.source, None, directory, wav_start_frame=37, wav_frames=257,
            room_catalog=self.catalog_path, group_id="pair", expected_catalog_sha256=self.digest,
            on_started=started.append)
        expected = self.pcm[37 * 4:294 * 4]
        self.assertEqual(result["frames"], 257)
        self.assertEqual(result["source_pcm_sha256"], hashlib.sha256(expected).hexdigest())
        self.assertEqual(result["group"]["id"], "pair")
        self.assertEqual(result["group"]["label"], "Room pair")
        self.assertEqual(set(result["members"]), {"member-19", "member-701"})
        self.assertEqual(len(started), 1)
        self.assertEqual(started[0]["members"],
                         [{"id": 19, "profile": "prepared"}, {"id": 701, "profile": "prepared"}])
        for row in result["members"].values():
            with wave.open(str(directory / "audio" / row["file"]), "rb") as capture:
                self.assertEqual(capture.getparams()[:4], (2, 2, 48_000, 257))
                self.assertEqual(capture.readframes(257), expected)


if __name__ == "__main__":
    unittest.main()
