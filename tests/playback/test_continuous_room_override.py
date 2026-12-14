"""Custom room selections reach real overlapping senders and verified captures.

The existing independent peers authenticate UDP and report their own samples.
These checks preserve the software timeline; they do not qualify hardware.
"""
import hashlib
import json
from pathlib import Path
import sys
from threading import Lock
import unittest
import wave

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))
from album_evidence import RunEvidence
from cancellation import Cancellation
import continuous
from mix import parse_program_plan
from program_output import ProgramGroup
from session_sources import PreparedTrack
from test_session_group_process import scaled
import test_wave_group as fixture


class _EditAfterCapture(RunEvidence):
    """Change the frozen catalog after every real receiver capture completed."""

    def __init__(self, tracks, members, catalog, replacement):
        super().__init__(tracks, members)
        self.catalog, self.replacement = catalog, replacement
        self.total = sum(track.frames for track in tracks)
        self.changed = False
        self.edit_lock = Lock()

    def complete(self, index):
        super().complete(index)
        with self.edit_lock:
            if not self.changed and self.snapshot()["verified_frames"] == self.total:
                self.catalog.chmod(0o600)
                self.catalog.write_text(self.replacement)
                self.catalog.chmod(0o400)
                self.changed = True


class ContinuousRoomOverrideTests(unittest.TestCase):
    def setUp(self):
        fixture.WaveGroupTests.setUp(self)
        self.pcm = fixture.WaveGroupTests.make_program(self, 24_257)
        self.catalog = self.directory / "rooms.json"
        self.layout = {
            "schema": "ffw.room-catalog.v1",
            "rooms": [
                {"id": 19, "label": "Kitchen", "profile": "prepared"},
                {"id": 701, "label": "Lounge", "profile": "prepared"},
                {"id": 900, "label": "Office", "profile": "prepared"},
                {"id": 2, "label": "Legacy", "profile": "play1"},
            ],
            "groups": [{"id": "pair", "label": "Music", "rooms": [19, 701]}],
        }
        self.catalog.write_text(json.dumps(self.layout))
        self.catalog.chmod(0o400)
        self.out = self.directory / "run"

    def prepare(self, selection):
        self.out.mkdir(mode=0o700)
        tracks, start = [], 0
        # These are valid finite prepared windows. Their real half-second
        # boundary exercises overlapping scheduling without changing clocks.
        for index, frames in enumerate((24_000, 257)):
            pcm = self.pcm[start * 4:(start + frames) * 4]
            path = self.out / f"source-{index:03}.wav"
            with wave.open(str(path), "wb") as audio:
                audio.setparams((2, 2, 48_000, 0, "NONE", ""))
                audio.writeframes(pcm)
            tracks.append(PreparedTrack(path, frames, hashlib.sha256(path.read_bytes()).hexdigest(),
                                        hashlib.sha256(pcm).hexdigest()))
            start += frames
        plan = parse_program_plan(
            {"schema": "ffw.playback-mix.v1", "master": {"gain_percent": 50}, "active_rooms": [900]},
            members=selection.member_ids, frames=start)
        return tuple(tracks), plan

    def test_custom_nonsequential_rooms_keep_exact_mix_and_identity_across_windows(self):
        selected = ProgramGroup.read(self.catalog, "pair", room_ids=[900, 19])
        self.assertEqual((selected.room_ids, selected.member_ids), ((19, 900), (19, 900)))
        tracks, mix = self.prepare(selected)
        evidence = RunEvidence(tracks, selected.member_ids)
        result = continuous.schedule(self.receiver, self.out, tracks, 2, Cancellation(),
                                     room_group=selected, mix=mix, progress=evidence, attempt=evidence)
        expected_group = {"id": "pair", "label": "Music", "rooms": {
            "19": {"label": "Kitchen", "profile": "prepared"},
            "900": {"label": "Office", "profile": "prepared"}}}
        self.assertEqual(result["group"], expected_group)
        self.assertEqual(result["catalog_sha256"], selected.digest)
        self.assertEqual(result["catalog_sha256"], hashlib.sha256(self.catalog.read_bytes()).hexdigest())
        self.assertEqual(result, json.loads((self.out / "audio/session.json").read_bytes()))
        self.assertEqual(set(result["members"]), {"member-19", "member-900"})
        self.assertEqual([row["frames"] for row in result["segments"]], [24_000, 257])
        self.assertEqual(result["segments"][1]["anchor_ns"], result["anchor_ns"] + 500_000_000)
        self.assertNotIn(str(self.catalog), json.dumps(result))
        for index in (0, 1):
            receipt = json.loads((self.out / f"segment-{index:04}/audio/session.json").read_bytes())
            self.assertEqual(receipt["group"], expected_group)
            self.assertEqual(set(receipt["transport"]), {"19", "900"})
            self.assertEqual(receipt["anchor_ns"], result["segments"][index]["anchor_ns"])
        for member, expected in ((19, bytes(len(self.pcm))), (900, scaled(self.pcm, master=50))):
            with wave.open(str(self.out / f"audio/member-{member}.wav"), "rb") as audio:
                self.assertEqual(audio.getnframes(), 24_257)
                self.assertEqual(audio.readframes(24_258), expected)
            self.assertEqual(result["members"][f"member-{member}"]["pcm_sha256"],
                             hashlib.sha256(expected).hexdigest())
        observed = evidence.snapshot()
        self.assertEqual((observed["credit_frames"], observed["verified_frames"]), (24_257, 24_257))
        self.assertEqual([row["id"] for row in observed["started"]["members"]], [19, 900])
        self.assertTrue(evidence.retirement()["stop_confirmed"])
        self.assertFalse((self.out / "audio/member-701.wav").exists())

    def test_changed_pinned_catalog_after_real_captures_prevents_publication(self):
        selected = ProgramGroup.read(self.catalog, "pair", room_ids=[900, 19])
        tracks, mix = self.prepare(selected)
        self.layout["rooms"][-1]["label"] = "Unselected room changed"
        evidence = _EditAfterCapture(tracks, selected.member_ids, self.catalog, json.dumps(self.layout))
        with self.assertRaisesRegex(ValueError, "catalog changed"):
            continuous.schedule(self.receiver, self.out, tracks, 2, Cancellation(),
                                room_group=selected, mix=mix, progress=evidence, attempt=evidence)
        self.assertTrue(evidence.changed)
        self.assertEqual(evidence.snapshot()["verified_frames"], 24_257)
        self.assertTrue(evidence.retirement()["stop_confirmed"])
        for index in (0, 1):
            self.assertTrue((self.out / f"segment-{index:04}/audio/member-900.wav").is_file())
        self.assertFalse((self.out / "audio").exists())

    def test_presets_keep_no_override_and_invalid_custom_members_are_rejected(self):
        preset = ProgramGroup.read(self.catalog, "pair")
        self.assertIsNone(preset.room_ids)
        self.assertEqual(preset.member_ids, (19, 701))
        for invalid in ([], [19, 19], [True, 900], [19, 999], "19,900", [19, 2]):
            with self.subTest(rooms=invalid), self.assertRaises(ValueError):
                ProgramGroup.read(self.catalog, "pair", room_ids=invalid)
        self.assertFalse(self.out.exists())


if __name__ == "__main__":
    unittest.main()
