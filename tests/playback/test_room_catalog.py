"""Stable peer identities through the ordinary host coordinator."""
from copy import deepcopy
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
import wave

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
from rooms import read_group, select_group


def catalog():
    return {"schema": "ffw.room-catalog.v1",
            "rooms": [{"id": 701, "label": "Left", "profile": "prepared"},
                      {"id": 19, "label": "Right", "profile": "play1"}],
            "groups": [{"id": "pair", "label": "Pair", "rooms": [701, 19]}]}


class RoomCatalogTests(unittest.TestCase):
    def test_invalid_references_and_ambiguous_or_unbounded_identities(self):
        original = catalog()
        for section, field, value in [
                ("rooms", "id", True), ("rooms", "id", 1 << 24), ("rooms", "id", 19),
                ("rooms", "profile", "unqualified"), ("rooms", "label", "A\nB"),
                ("groups", "id", "display name"), ("groups", "rooms", [701, True]),
                ("groups", "rooms", [19, 19]), ("groups", "rooms", [77]),
                ("groups", "rooms", []), ("groups", "rooms", [19] * 9)]:
            with self.subTest(section=section, field=field, value=value):
                invalid = deepcopy(original)
                invalid[section][0][field] = value
                with self.assertRaises(ValueError):
                    select_group(invalid, "pair")
        with self.assertRaises(ValueError):
            select_group(original, "Pair")
        original["groups"] *= 2
        with self.assertRaises(ValueError):
            select_group(original, "pair")

    def test_file_admission(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "catalog.json"
            for data in [b" " * 65537, b'{"schema":1,"schema":2}', b"[" * 2000]:
                path.write_bytes(data)
                with self.assertRaises(ValueError):
                    read_group(path, "pair")

    def test_renamed_and_regrouped_room_keeps_its_mute_and_transport_id(self):
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            peer = work / "receiver"
            fixture = ROOT / "tests/playback/test_wave_group.py"
            peer.write_text(f"#!{sys.executable}\nimport runpy\n"
                            f"runpy.run_path({str(fixture)!r}, run_name='__receiver__')\n")
            peer.chmod(0o700)
            source = work / "song.wav"
            with wave.open(str(source), "wb") as out:
                out.setparams((2, 2, 48000, 0, "NONE", ""))
                out.writeframes(struct.pack("<hh", 4300, -1000) * 257)
            mix = work / "mix.json"
            mix.write_text(json.dumps({"schema": "ffw.playback-mix.v1",
                                       "members": {"701": {"muted": True}}}))
            path = work / "catalog.json"
            layout = catalog()
            for run in (1, 2):
                if run == 2:
                    layout["rooms"].reverse()
                    layout["rooms"][1]["label"] = "Renamed"
                    layout["groups"][0]["label"] = "Solo"
                    layout["groups"][0]["rooms"] = [701]
                path.write_text(json.dumps(layout))
                directory = work / str(run)
                result = subprocess.run(
                    [sys.executable, str(ROOT / "scripts/playback/group.py"), "--binary", str(peer),
                     "--input", str(source), "--group", "pair", "--room-catalog", str(path),
                     "--mix", str(mix), "--output-dir", str(directory)],
                    text=True, capture_output=True, timeout=15)
                self.assertEqual(result.returncode, 0, result.stderr)
                session = json.loads(result.stdout)
                ids = {str(i) for i in layout["groups"][0]["rooms"]}
                self.assertEqual(set(session["transport"]), ids)
                self.assertEqual(set(session["group"]["rooms"]), ids)
                self.assertEqual(session["group"]["id"], "pair")
                self.assertEqual(session["group"]["rooms"]["701"]["label"], "Left" if run == 1 else "Renamed")
                with wave.open(str(directory / "audio/member-701.wav"), "rb") as audio:
                    self.assertEqual(audio.readframes(258), bytes(257 * 4))
                if run == 1:
                    self.assertEqual(session["members"]["member-19"]["profile"], "play1")
                    with wave.open(str(directory / "audio/member-19.wav"), "rb") as audio:
                        self.assertEqual(audio.readframes(257), struct.pack("<hh", -1000, 4300) * 257)


if __name__ == "__main__":
    unittest.main()
