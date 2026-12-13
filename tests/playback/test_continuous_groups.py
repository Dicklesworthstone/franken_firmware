"""Stable room identity across independent prepared receiver windows."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest import mock
import wave

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))
import continuous
from cancellation import Cancellation
import group
import session_program
import test_wave_group as fixtures


class ContinuousGroupTests(unittest.TestCase):
    def setUp(self):
        fixtures.WaveGroupTests.setUp(self)
        self.catalog = self.directory / "rooms.json"
        self.layout = {"schema": "ffw.room-catalog.v1",
                       "rooms": [{"id": 701, "label": "Room", "profile": "prepared"},
                                 {"id": 19, "label": "Room", "profile": "prepared"},
                                 {"id": 2, "label": "Other", "profile": "play1"}],
                       "groups": [{"id": "pair", "label": "Music", "rooms": [701, 19]},
                                  {"id": "other", "label": "Music", "rooms": [19, 2]}]}
        self.catalog.write_text(json.dumps(self.layout))
        self.pcm = fixtures.WaveGroupTests.make_program(self, 24_257)
        self.out = self.directory / "run"

    def play(self):
        return continuous.play_program(self.receiver, self.source, self.out, signals=Cancellation(),
                                       room_catalog=self.catalog, group_id="pair")

    def test_playlist_cli_binds_nonsequential_room_ids_to_mix_and_capture(self):
        playlist = self.directory / "songs.json"
        playlist.write_text(json.dumps({"schema": "ffw.program-playlist.v1",
                                        "tracks": [{"path": self.source.name}] * 2}))
        mix = self.directory / "plan.json"
        mix.write_text(json.dumps({"schema": "ffw.playback-mix.v1", "active_rooms": [701]}))
        process = subprocess.run(
            [sys.executable, str(ROOT / "scripts/playback/continuous.py"), "--binary", str(self.receiver),
             "--room-catalog", str(self.catalog), "--group", "pair", "--program-playlist", str(playlist),
             "--mix", str(mix), "--output-dir", str(self.out)], capture_output=True, timeout=20)
        self.assertEqual(process.returncode, 0, process.stderr)
        result = json.loads(process.stdout)
        self.assertEqual(result, json.loads((self.out / "audio/session.json").read_text()))
        self.assertEqual(result["catalog_sha256"], hashlib.sha256(self.catalog.read_bytes()).hexdigest())
        self.assertEqual(result["group"], {"id": "pair", "label": "Music", "rooms": {
            str(i): {"label": "Room", "profile": "prepared"} for i in (19, 701)}})
        self.assertEqual(set(result["members"]), {"member-19", "member-701"})
        for room, samples in ((19, bytes(len(self.pcm) * 2)), (701, self.pcm * 2)):
            with wave.open(str(self.out / f"audio/member-{room}.wav"), "rb") as audio:
                self.assertEqual(audio.readframes(50_000), samples)
        self.assertNotIn(str(self.catalog), process.stdout.decode())

    def test_overlap_uses_one_group_across_all_windows(self):
        with mock.patch.object(session_program, "SEGMENT_FRAMES", 24_000):
            result = self.play()
        self.assertEqual([window["frames"] for window in result["segments"]], [24_000, 257])
        for index in (0, 1):
            path = self.out / f"segment-{index:04}/audio/session.json"
            receipt = json.loads(path.read_text())
            self.assertEqual(receipt["group"], result["group"])
            self.assertEqual(set(receipt["transport"]), {"701", "19"})

    def test_incomplete_ambiguous_or_protected_selection_rejected_before_preparation(self):
        for options in ({"room_catalog": self.catalog}, {"group_id": "pair"},
                        {"room_catalog": self.catalog, "group_id": "pair", "members": 2},
                        {"room_catalog": self.catalog, "group_id": "other"},
                        {"room_catalog": self.catalog, "group_id": "unavailable"}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                continuous.play_program(self.receiver, self.source, self.out, signals=Cancellation(), **options)
            self.assertFalse(self.out.exists())

    def test_catalog_replacement_after_admission_cannot_start_even_with_same_rooms(self):
        play = group.play

        def replace(*args, **kwargs):
            self.layout["rooms"][-1]["label"] = "Unselected room renamed"
            self.catalog.write_text(json.dumps(self.layout))
            return play(*args, **kwargs)

        with mock.patch.object(group, "play", side_effect=replace), \
                mock.patch.object(group, "provision_receivers") as provision:
            with self.assertRaisesRegex(ValueError, "admitted snapshot"):
                self.play()
        provision.assert_not_called()
        self.assertFalse((self.out / "audio").exists())

    def test_edit_after_final_receiver_started_prevents_publication(self):
        assemble = continuous.assemble

        def replace(*args, **kwargs):
            self.catalog.write_text(json.dumps(self.layout, indent=2))
            return assemble(*args, **kwargs)

        with mock.patch.object(continuous, "assemble", side_effect=replace):
            with self.assertRaisesRegex(ValueError, "catalog changed"):
                self.play()
        self.assertFalse((self.out / "audio").exists())

    def test_receipt_cannot_substitute_same_members_with_different_identity(self):
        assemble = continuous.assemble

        def replace(*args, **kwargs):
            path = self.out / "segment-0000/audio/session.json"
            receipt = json.loads(path.read_text())
            receipt["group"]["id"] = "other"
            path.write_text(json.dumps(receipt))
            return assemble(*args, **kwargs)

        with mock.patch.object(continuous, "assemble", side_effect=replace):
            with self.assertRaisesRegex(ValueError, "segment group"):
                self.play()
        self.assertFalse((self.out / "audio").exists())


if __name__ == "__main__":
    unittest.main()
