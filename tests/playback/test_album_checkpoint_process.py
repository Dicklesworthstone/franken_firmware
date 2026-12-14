"""Restore continuous albums through real owners and independent local peers.

The peers report their own exact or divergent stopped PCM prefixes. These
checks exercise process retirement, snapshot custody, fresh transport identity
and decoded samples; they do not qualify a hardware renderer or acoustic time.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import unittest
import wave


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/playback"))
import test_album_process as album_fixture
import test_session_process as peer
from test_session_group_process import scaled


class AlbumCheckpointProcessTests(unittest.TestCase):
    write_wave = staticmethod(peer.SessionProcessTests.write_wave)
    retire = peer.SessionProcessTests.retire
    send = peer.SessionProcessTests.send
    wait_event = peer.SessionProcessTests.wait_event
    window = album_fixture.AlbumProcessTests.window

    def setUp(self):
        album_fixture.AlbumProcessTests.setUp(self)
        catalog = json.loads(self.catalog.read_text())
        catalog["rooms"].append({"id": 900, "label": "New room", "profile": "prepared"})
        catalog["groups"].append({"id": "other", "label": "Other rooms", "rooms": [701, 900]})
        self.catalog.write_text(json.dumps(catalog))

    def launch(self, selection, *, fault=""):
        self.process = subprocess.Popen(
            [sys.executable, str(peer.SESSION), "--binary", str(self.binary), *selection,
             "--output-dir", str(self.run), "--checkpoint-on-stop"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={**os.environ, "FFW_SESSION_PROCESS_FAULT": fault}, cwd=ROOT)
        return self.wait_event("ready")

    def start_saving(self, *, fault=""):
        ready = self.launch(["--album", str(self.manifest), "--room-catalog", str(self.catalog),
                             "--group", "selected"], fault=fault)
        self.assertEqual((ready["mode"], ready["state"], ready["queue_frame"]),
                         ("album", "paused", 0))
        return ready

    def complete(self, seq, command, **fields):
        self.send(seq, command, **fields)
        return self.wait_event("completed", seq=seq)

    def stop_saving(self, seq, *, exit_code=0):
        result = self.complete(seq, "stop")
        self.assertTrue(result["stop_confirmed"])
        self.assertTrue(self.wait_event("stopped")["stop_confirmed"])
        self.assertEqual(self.process.wait(timeout=8), exit_code,
                         self.process.stderr.read().decode())
        checkpoint = self.run / "checkpoint.json"
        self.assertTrue(checkpoint.is_file())
        record = json.loads(checkpoint.read_text())
        self.assertEqual(record["schema"], "ffw.album-session-checkpoint.v1")
        return record

    def restore_saving(self, previous, *, name="restored"):
        self.retire()
        self.run = self.root / name
        self.buffer.clear()
        self.events = []
        ready = self.launch(["--restore-album", str(previous)], fault="no-hold")
        self.assertEqual((ready["mode"], ready["state"], ready["sequence"], ready["attempt"]),
                         ("album", "paused", 0, 0))
        self.assertEqual(list(self.run.glob("attempt-*")), [])
        self.assertEqual(list(self.run.rglob("*.pid")), [])
        return ready

    def assert_restore_refused(self, previous, name):
        destination = self.root / name
        result = subprocess.run(
            [sys.executable, str(peer.SESSION), "--binary", str(self.binary),
             "--restore-album", str(previous), "--output-dir", str(destination)],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=10, cwd=ROOT)
        self.assertNotEqual(result.returncode, 0, result.stderr.decode())
        rows = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertFalse(any(row.get("event") in {"ready", "started"} for row in rows), rows)
        self.assertEqual(list(destination.rglob("*.pid")), [])
        self.assertEqual(list(destination.glob("attempt-*")), [])

    def held(self, members=peer.MEMBERS):
        markers = [self.window(1) / f"member-{member}.held" for member in members]
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and not all(path.exists() for path in markers):
            time.sleep(0.005)
        self.assertTrue(all(path.exists() for path in markers), "independent peers did not hold")

    def assert_retired(self, directory, members=peer.MEMBERS):
        window = directory / "attempt-0001" / "segment-0000"
        for member in members:
            self.assertTrue((window / f"member-{member}.stop-received").exists())
            self.assertEqual((window / f"member-{member}.commands").read_text().splitlines(),
                             ["KEY", "START", "STOP"])
            with self.assertRaises(ProcessLookupError):
                os.kill(int((window / f"member-{member}.pid").read_text()), 0)

    def assert_captures(self, attempt, expected):
        directory = self.run / f"attempt-{attempt:04}" / "audio"
        receipt = json.loads((directory / "session.json").read_text())
        self.assertEqual(set(receipt["members"]), {f"member-{member}" for member in expected})
        frames = len(next(iter(expected.values()))) // 4
        self.assertEqual(receipt["frames"], frames)
        for member, samples in expected.items():
            with wave.open(str(directory / f"member-{member}.wav"), "rb") as audio:
                self.assertEqual(audio.getparams()[:4], (2, 2, 48_000, frames))
                self.assertEqual(audio.readframes(frames + 1), samples)
        return receipt

    @staticmethod
    def rewrite(path, data):
        path.chmod(0o600)
        path.write_bytes(data)
        path.chmod(0o400)

    def test_exact_mid_song_restore_owns_media_custom_rooms_and_retained_mix(self):
        self.start_saving()
        self.complete(1, "mix", ramp_frames=32, master={"gain_percent": 50},
                      members={"19": {"gain_percent": 40},
                               "701": {"gain_percent": 80, "muted": True}},
                      active_rooms=[19])
        self.complete(2, "group", group_id="selected", rooms=[900, 19])
        self.complete(3, "mix", ramp_frames=32, members={"900": {"gain_percent": 70}})
        self.complete(4, "seek_program", program=2, frame=101)
        self.send(5, "play")
        first = self.wait_event("started", attempt=1)
        self.assertEqual(first["queue_start_frame"], self.first_frames + 101)
        self.wait_event("completed", seq=5)
        self.held((19, 900))
        previous = self.run
        old_identity = {member: json.loads((self.window(1) / f"member-{member}.identity.json").read_text())
                        for member in (19, 900)}
        self.stop_saving(6)
        self.assert_retired(previous, (19, 900))
        stopped = next(row for row in self.events if row["event"] == "completed" and row.get("seq") == 6)
        self.assertEqual((stopped["program"], stopped["program_frame"], stopped["queue_frame"]),
                         (2, 357, self.first_frames + 357))

        # Remove every original pathname without deleting the test artifacts.
        # The saved canonical album and copied catalog must be sufficient.
        for original in (self.source, self.first, self.manifest, self.catalog):
            original.rename(original.with_name(f"relocated-{original.name}"))
            self.assertFalse(original.exists())
        ready = self.restore_saving(previous)
        self.assertEqual((ready["program"], ready["program_frame"], ready["queue_frame"], ready["group_id"]),
                         (2, 357, self.first_frames + 357, "selected"))
        self.assertEqual(ready["group"]["members"], [
            {"id": 19, "profile": "prepared"}, {"id": 900, "profile": "prepared"}])
        self.assertEqual(ready["mix"]["master"]["gain_percent"], 50)
        self.assertEqual(ready["mix"]["members"]["19"]["gain_percent"], 40)
        self.assertEqual(ready["mix"]["members"]["900"]["gain_percent"], 70)
        self.assertEqual(ready["mix"]["active_rooms"], [19, 900])
        # Move the old owner too: a new owner may not borrow its source paths.
        previous.rename(self.root / "relocated-saved-run")
        self.send(1, "result", result_seq=5)
        self.assertEqual(self.wait_event("rejected", seq=1)["reason"], "result_unavailable")
        self.send(2, "resume")
        restarted = self.wait_event("started", attempt=1)
        self.assertEqual(restarted["queue_start_frame"], self.first_frames + 357)
        self.wait_event("completed", seq=2)
        self.wait_event("queue_ended", attempt=1)
        self.assert_captures(1, {19: scaled(self.pcm[357 * 4:], master=50, room=40),
                                 900: scaled(self.pcm[357 * 4:], master=50, room=70)})
        for member, old in old_identity.items():
            new = json.loads((self.window(1) / f"member-{member}.identity.json").read_text())
            for field in ("key_sha256", "stream_id", "anchor_ns"):
                self.assertNotEqual(new[field], old[field], field)

        # A room absent when saved retains mute, gain and standby intent when
        # the original preset is chosen after restoration.
        self.complete(3, "group", group_id="selected")
        returned = self.complete(4, "status")
        self.assertEqual(set(returned["mix"]["members"]), {"19", "701"})
        self.assertEqual(returned["mix"]["members"]["701"]["gain_percent"], 80)
        self.assertTrue(returned["mix"]["members"]["701"]["muted"])
        self.assertEqual(returned["mix"]["active_rooms"], [19])
        self.assertFalse((self.run / "attempt-0002").exists())
        self.complete(5, "seek_program", program=2, frame=700)
        self.send(6, "play")
        self.wait_event("completed", seq=6)
        self.wait_event("queue_ended", attempt=2)
        self.assert_captures(2, {19: scaled(self.pcm[700 * 4:], master=50, room=40),
                                 701: bytes(len(self.pcm[700 * 4:]))})
        self.stop_saving(7)

    def test_unknown_cursor_survives_restart_until_an_explicit_song_seek(self):
        self.start_saving(fault="divergent")
        self.complete(1, "seek_program", program=2, frame=101)
        self.send(2, "play")
        self.wait_event("completed", seq=2)
        self.held()
        previous = self.run
        self.stop_saving(3)
        self.assert_retired(previous)
        ready = self.restore_saving(previous)
        self.assertEqual(ready["program"], 2)
        self.assertIsNone(ready["queue_frame"])
        self.assertIsNone(ready["program_frame"])
        self.assertFalse(ready["resume_available"])
        self.send(1, "resume")
        self.assertEqual(self.wait_event("rejected", seq=1)["reason"], "resume_position_unknown")
        self.assertFalse((self.run / "attempt-0001").exists())
        selected = self.complete(2, "seek_program", program=2, frame=777)
        self.assertEqual((selected["program"], selected["program_frame"], selected["queue_frame"]),
                         (2, 777, self.first_frames + 777))
        self.send(3, "resume")
        self.wait_event("completed", seq=3)
        self.wait_event("queue_ended", attempt=1)
        self.assert_captures(1, {member: self.pcm[777 * 4:] for member in peer.MEMBERS})
        self.stop_saving(4)

    def test_unconfirmed_stop_cannot_publish_or_restore_a_checkpoint(self):
        self.start_saving(fault="unconfirmed")
        self.send(1, "play")
        self.wait_event("completed", seq=1)
        self.held()
        self.send(2, "stop")
        failed = self.wait_event("failed", timeout=12)
        self.assertEqual(failed["reason"], "stop_unconfirmed")
        self.assertFalse(failed["stop_confirmed"])
        self.assertEqual(self.process.wait(timeout=5), 1)
        self.assertFalse((self.run / "checkpoint.json").exists())
        self.assert_retired(self.run)
        self.assert_restore_refused(self.run, "refused-unconfirmed")

    def test_corruption_cannot_start_receivers_and_failure_history_survives_restore(self):
        self.start_saving()
        previous = self.run
        state = self.stop_saving(1)
        saved_source = previous / state["tracks"][0]["path"]
        original = saved_source.read_bytes()
        changed = original[:-1] + bytes([original[-1] ^ 1])
        self.rewrite(saved_source, changed)
        self.assert_restore_refused(previous, "refused-corrupt")
        self.rewrite(saved_source, original)

        self.restore_saving(previous)
        copied = list(self.run.rglob("*.wav"))
        self.assertEqual(len(copied), len(state["tracks"]))
        restored_source = copied[0]
        self.rewrite(restored_source, changed)
        self.send(1, "play")
        rejected = self.wait_event("rejected", seq=1)
        self.assertEqual(rejected["reason"], "album_source_changed")
        self.wait_event("playback_failed")
        status = self.complete(2, "status")
        self.assertEqual((status["state"], status["failure_count"]), ("paused", 1))
        self.assertEqual(list(self.run.rglob("*.pid")), [])
        self.assertFalse(any(row["event"] == "started" for row in self.events))
        last_failure = status["last_failure"]
        # Repair the exact admitted bytes so a subsequently clean shutdown can
        # retain the observed failure without endorsing corrupted source data.
        self.rewrite(restored_source, original)
        failed_run = self.run
        record = self.stop_saving(3, exit_code=1)
        self.assertEqual(record["history"]["failure_count"], 1)
        self.assertEqual(record["history"]["last_failure"], last_failure)
        self.assertEqual(record["history"]["exit_code"], 1)
        ready = self.restore_saving(failed_run, name="restored-again")
        self.assertEqual((ready["failure_count"], ready["last_failure"]), (1, last_failure))
        self.assertEqual((ready["exit_code"], ready["previous_exit_code"]), (0, 1))
        self.stop_saving(1)


if __name__ == "__main__":
    unittest.main()
