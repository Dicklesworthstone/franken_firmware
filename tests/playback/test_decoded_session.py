"""Decoded session CLI journeys through existing independent localhost peers.

FFmpeg performs real local decoding. The receiver process fixture is shared with
test_session_process; it is not a Rust, hardware, or provider qualification.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import unittest

import test_session_process as fixture

ROOT = Path(__file__).resolve().parents[2]
SESSION = ROOT / "scripts/playback/session.py"
FFMPEG = shutil.which("ffmpeg")


@unittest.skipUnless(FFMPEG, "requires optional FFmpeg for decoded session CLI journeys")
class DecodedSessionProcessTests(unittest.TestCase):
    # Reuse its independent receiver and process checks without inheriting tests.
    setUp = fixture.SessionProcessTests.setUp
    write_wave = staticmethod(fixture.SessionProcessTests.write_wave)
    retire = fixture.SessionProcessTests.retire
    send = fixture.SessionProcessTests.send
    wait_event = fixture.SessionProcessTests.wait_event
    held = fixture.SessionProcessTests.held
    stop = fixture.SessionProcessTests.stop
    assert_capture = fixture.SessionProcessTests.assert_capture

    def flac(self):
        path = self.root / "local-program.flac"
        result = subprocess.run([
            FFMPEG, "-hide_banner", "-nostdin", "-loglevel", "error", "-i", str(self.source),
            "-c:a", "flac", "-threads", "1", str(path)],
            capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        return path

    def argv(self, source):
        return [sys.executable, str(SESSION), "--binary", str(self.binary), *source,
                "--room-catalog", str(self.catalog), "--group", "selected",
                "--output-dir", str(self.run)]

    def start_decoded(self, *, source=None, start=0, frames=None, playlist=None, fault=""):
        if playlist is None:
            source_args = ["--input", str(source), "--start-frame", str(start),
                           "--frames", str(frames)]
        else:
            source_args = ["--playlist", str(playlist)]
        self.process = subprocess.Popen(
            self.argv(source_args + ["--decode", "--decoder-binary", FFMPEG]),
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={**os.environ, "FFW_SESSION_PROCESS_FAULT": fault})
        ready = self.wait_event("ready")
        self.assertEqual(ready["state"], "paused")
        self.assertFalse(list(self.run.glob("attempt-*")))
        return ready

    def rejected(self, arguments):
        # A queued play would launch receivers if admission incorrectly passed.
        result = subprocess.run(
            self.argv(arguments),
            input=b'{"seq":1,"command":"play"}\n', capture_output=True, timeout=15,
            env={**os.environ, "FFW_SESSION_PROCESS_FAULT": "no-hold"})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"session failed:", result.stderr)
        self.assertFalse(result.stdout, result.stdout)
        self.assertFalse((self.run / "session.json").exists())
        self.assertFalse(list(self.run.glob("attempt-*")))
        return result

    def test_alac_excerpt_reaches_both_room_receivers(self):
        protocols = subprocess.check_output([FFMPEG, "-hide_banner", "-protocols"], timeout=10)
        if b"fd" not in protocols.split():
            self.skipTest("M4A requires FFmpeg with the fd protocol")
        path = self.root / "program.m4a"
        subprocess.run([FFMPEG, "-nostdin", "-loglevel", "error", "-i", str(self.source),
                        "-c:a", "alac", str(path)], check=True, timeout=10)
        self.start_decoded(source=path, start=91, frames=8001, fault="no-hold")
        self.send(1, "play")
        self.wait_event("queue_ended")
        self.assert_capture(1, self.pcm[91 * 4:8092 * 4])
        self.stop(2)

    def test_flac_pause_resume_uses_observed_canonical_cursor_and_frozen_source(self):
        source = self.flac()
        original_digest = hashlib.sha256(source.read_bytes()).hexdigest()
        self.start_decoded(source=source, start=37, frames=8001)
        metadata = json.loads((self.run / "session.json").read_text())
        self.assertEqual(metadata["tracks"][0]["source_start_frame"], 37)
        self.assertEqual(metadata["tracks"][0]["start_frame"], 0)
        self.assertEqual(metadata["tracks"][0]["source_sha256"], original_digest)
        self.assertTrue(metadata["tracks"][0]["decoder"]["complete"])
        self.send(1, "play")
        first = self.wait_event("started", seq=1)
        self.held()
        self.send(2, "pause")
        paused = self.wait_event("completed", seq=2)
        self.assertTrue(paused["stop_confirmed"])
        self.assertEqual(paused["frame"], 256)
        self.assertTrue(paused["resume_available"])
        source.write_bytes(b"original changed after admission")
        self.send(3, "resume")
        resumed = self.wait_event("started", seq=3, attempt=2)
        self.assertEqual(resumed["source_frame"], 256)
        self.assertNotEqual(first["stream_id"], resumed["stream_id"])
        self.wait_event("queue_ended")
        self.assert_capture(2, self.pcm[(37 + 256) * 4:(37 + 8001) * 4])
        self.stop(4)

    def test_decoded_seek_uses_excerpt_relative_frame_after_confirmed_stop(self):
        self.start_decoded(source=self.flac(), start=101, frames=9001)
        self.send(1, "play")
        first = self.wait_event("started", seq=1)
        self.held()
        self.send(2, "seek", frame=517)
        replacement = self.wait_event("started", seq=2, attempt=2)
        self.assertEqual(replacement["source_frame"], 517)
        self.assertEqual(replacement["frames"], 9001 - 517)
        self.assertNotEqual(first["stream_id"], replacement["stream_id"])
        self.wait_event("queue_ended")
        self.assert_capture(2, self.pcm[(101 + 517) * 4:(101 + 9001) * 4])
        self.stop(3)

    def test_mixed_wav_flac_queue_is_fully_admitted_before_ready_and_advances_after_completion(self):
        flac = self.flac()
        manifest = self.root / "queue.json"
        manifest.write_text(json.dumps({
            "schema": "ffw.playlist.v1",
            "tracks": [{"path": self.source.name, "start_frame": 37, "frames": 1025},
                       {"path": flac.name, "start_frame": 77, "frames": 1543}]}),
            encoding="utf-8")
        ready = self.start_decoded(playlist=manifest, fault="no-hold")
        self.assertEqual(ready["tracks"], 2)
        metadata = json.loads((self.run / "session.json").read_text())
        self.assertEqual([row["source_start_frame"] for row in metadata["tracks"]], [37, 77])
        self.assertTrue(all(row["decoder"]["complete"] for row in metadata["tracks"]))
        self.assertTrue(all((self.run / f"source-{index:03}.wav").is_file() for index in range(2)))
        self.assertNotIn(str(self.root), json.dumps(metadata))
        self.send(1, "play")
        self.wait_event("queue_ended")
        self.assert_capture(1, self.pcm[37 * 4:(37 + 1025) * 4])
        self.assert_capture(2, self.pcm[77 * 4:(77 + 1543) * 4])
        started = [row for row in self.events if row["event"] == "started"]
        self.assertEqual([row["track"] for row in started], [0, 1])
        self.assertNotEqual(started[0]["stream_id"], started[1]["stream_id"])
        first_completion = next(index for index, row in enumerate(self.events)
                                if row["event"] == "track_completed" and row["track"] == 0)
        second_start = next(index for index, row in enumerate(self.events)
                            if row["event"] == "started" and row["track"] == 1)
        self.assertLess(first_completion, second_start)
        self.stop(2)

    def test_decoder_executable_without_explicit_mode_is_rejected_before_receivers(self):
        self.rejected(["--input", str(self.source), "--decoder-binary", FFMPEG, "--frames", "100"])

    def test_compressed_single_input_requires_an_explicit_frame_horizon(self):
        result = self.rejected(["--input", str(self.flac()), "--decode"])
        self.assertIn(b"decoded_frame_horizon_required", result.stderr)

    def test_corrupt_later_queue_entry_cannot_publish_ready_or_start_receivers(self):
        bad = self.root / "corrupt.flac"
        bad.write_bytes(b"fLaC" + b"\x00" * 50)
        manifest = self.root / "broken-queue.json"
        manifest.write_text(json.dumps({
            "schema": "ffw.playlist.v1",
            "tracks": [{"path": self.source.name, "start_frame": 37, "frames": 1025},
                       {"path": bad.name, "frames": 100}]}), encoding="utf-8")
        self.rejected(["--playlist", str(manifest), "--decode", "--decoder-binary", FFMPEG])
        self.assertEqual(len(list((self.run / "decoded-sources").iterdir())), 2)


if __name__ == "__main__":
    unittest.main()
