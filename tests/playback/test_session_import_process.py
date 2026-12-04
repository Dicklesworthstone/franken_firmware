"""Import new local sources through the live session's real command pipe.

The owner and decoder run in subprocesses. Independent authenticated UDP peers
capture the selected PCM and verify its packet timeline; they implement the
process contract, not a Rust renderer or a physical speaker.
"""
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import unittest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/playback"))
import test_session_process as fixture


FFMPEG = shutil.which("ffmpeg")


class SessionImportProcessTests(unittest.TestCase):
    # Method composition shares the independent process harness without making
    # discovery collect its existing test cases a second time.
    setUp = fixture.SessionProcessTests.setUp
    write_wave = staticmethod(fixture.SessionProcessTests.write_wave)
    retire = fixture.SessionProcessTests.retire
    start = fixture.SessionProcessTests.start
    send = fixture.SessionProcessTests.send
    wait_event = fixture.SessionProcessTests.wait_event
    held = fixture.SessionProcessTests.held
    stop = fixture.SessionProcessTests.stop
    assert_capture = fixture.SessionProcessTests.assert_capture

    def new_source(self, name="new local source.wav", frames=1703):
        path = self.root / name
        pcm = b"".join(struct.pack("<hh", (index * 977 + 357) % 65536 - 32768,
                                   32767 - (index * 353 + 357) % 65536)
                       for index in range(frames))
        self.write_wave(path, pcm)
        return path, pcm

    def encoded_source(self, frames=1703):
        source, pcm = self.new_source(frames=frames)
        path = self.root / "new local source.flac"
        encoded = subprocess.run(
            [FFMPEG, "-hide_banner", "-nostdin", "-loglevel", "error",
             "-i", str(source), "-c:a", "flac", "-threads", "1", str(path)],
            capture_output=True, timeout=10)
        self.assertEqual(encoded.returncode, 0, encoded.stderr)
        return path, pcm

    def queue(self, seq):
        self.send(seq, "queue")
        return self.wait_event("completed", seq=seq)

    def original_queue(self):
        return {"revision": 0, "current_entry": 1,
                "entries": [{"entry": 1, "track": 0}]}

    def assert_imported(self, record, *, state="paused", frame=0):
        self.assertEqual((record["command"], record["effect"], record["imported_track"],
                          record["affected_entry"]), ("import", "source_imported", 1, 2))
        self.assertEqual((record["state"], record["entry"], record["track"], record["frame"]),
                         (state, 1, 0, frame))
        self.assertEqual(record["queue_revision"], 1)

    def test_raw_import_keeps_cursor_and_frozen_sources_and_retries_once(self):
        imported_path, imported_pcm = self.new_source()
        self.start(fault="no-hold")
        original_snapshot = self.run / "source-000.wav"
        original_hash = hashlib.sha256(original_snapshot.read_bytes()).hexdigest()
        self.send(1, "seek", frame=777)
        self.assertEqual(self.wait_event("completed", seq=1)["frame"], 777)
        command = {"path": str(imported_path), "start_frame": 37, "frames": 513, "after": 1}
        self.send(2, "import", **command)
        added = self.wait_event("completed", seq=2)
        self.assert_imported(added, frame=777)
        self.send(2, "import", **command)
        self.assertEqual(self.wait_event("completed", seq=2), {**added, "replayed": True})
        current = self.queue(3)
        self.assertEqual(current["sources"], 2)
        self.assertEqual(current["queue"], {
            "revision": 1, "current_entry": 1,
            "entries": [{"entry": 1, "track": 0}, {"entry": 2, "track": 1}]})
        self.assertEqual(current["frame"], 777)
        self.assertEqual(hashlib.sha256(original_snapshot.read_bytes()).hexdigest(), original_hash)
        self.assertFalse(list(self.run.glob("attempt-*")))

        # Neither replacing an earlier source nor changing the imported path
        # after admission can replace the bytes in the running session.
        self.write_wave(self.source, b"\0" * len(self.pcm))
        self.write_wave(imported_path, b"\0" * len(imported_pcm))
        self.send(4, "play")
        self.wait_event("completed", seq=4)
        self.wait_event("queue_ended")
        self.assert_capture(1, self.pcm[777 * 4:])
        self.assert_capture(2, imported_pcm[37 * 4:(37 + 513) * 4])
        self.assertEqual([(row["entry"], row["track"]) for row in self.events
                          if row["event"] == "started"], [(1, 0), (2, 1)])
        self.assertNotIn(str(imported_path), json.dumps(self.events))
        self.stop(5)

    @unittest.skipUnless(FFMPEG, "requires optional FFmpeg for real FLAC import")
    def test_encoded_import_plays_exact_excerpt_after_original_file_is_replaced(self):
        imported_path, imported_pcm = self.encoded_source()
        self.start(fault="no-hold")
        command = {"path": str(imported_path), "start_frame": 29, "frames": 510,
                   "decode": True}
        self.send(1, "import", **command)
        added = self.wait_event("completed", seq=1)
        self.assert_imported(added)
        imported_path.write_bytes(b"this is no longer a media file")
        # Replay must not reopen the path or invoke a decoder again.
        self.send(1, "import", **command)
        self.assertEqual(self.wait_event("completed", seq=1), {**added, "replayed": True})
        self.send(2, "select", entry=added["affected_entry"])
        self.assertEqual(self.wait_event("completed", seq=2)["track"], 1)
        self.send(3, "play")
        self.wait_event("completed", seq=3)
        self.wait_event("queue_ended")
        self.assert_capture(1, imported_pcm[29 * 4:(29 + 510) * 4])
        self.assertEqual(self.queue(4)["sources"], 2)
        self.assertNotIn(str(imported_path), json.dumps(self.events))
        self.stop(5)

    def test_failed_import_preserves_inventory_and_next_import_can_play(self):
        imported_path, imported_pcm = self.new_source()
        self.start(fault="no-hold")
        before = self.queue(1)
        bad = {"path": str(self.root / "missing private source.wav"), "frames": 257}
        self.send(2, "import", **bad)
        rejected = self.wait_event("rejected", seq=2)
        self.assertEqual(rejected["reason"], "source_unavailable")
        self.assertNotIn(str(self.root), json.dumps(rejected))
        self.send(2, "import", **bad)
        self.assertEqual(self.wait_event("rejected", seq=2), {**rejected, "replayed": True})
        after = self.queue(3)
        self.assertEqual((after["sources"], after["queue"], after["entry"], after["frame"]),
                         (before["sources"], before["queue"], before["entry"], before["frame"]))
        self.assertFalse(list(self.run.glob("attempt-*")))

        self.send(4, "import", path=str(imported_path), frames=257)
        added = self.wait_event("completed", seq=4)
        self.assert_imported(added)
        self.assertEqual(self.queue(5)["sources"], 2)
        self.send(6, "select", entry=added["affected_entry"])
        self.wait_event("completed", seq=6)
        self.send(7, "play")
        self.wait_event("completed", seq=7)
        self.wait_event("queue_ended")
        self.assert_capture(1, imported_pcm[:257 * 4])
        self.stop(8)

    @unittest.skipUnless(FFMPEG, "requires optional FFmpeg for real decoder failure")
    def test_short_decoded_source_cannot_publish_partial_inventory(self):
        imported_path, _ = self.encoded_source(frames=200)
        self.start(fault="no-hold")
        self.send(1, "import", path=str(imported_path), frames=201, decode=True)
        rejected = self.wait_event("rejected", seq=1)
        self.assertEqual(rejected["reason"], "output_short")
        self.assertNotIn(str(imported_path), json.dumps(rejected))
        after = self.queue(2)
        self.assertEqual((after["sources"], after["queue"], after["state"], after["frame"]),
                         (1, self.original_queue(), "paused", 0))
        # An incomplete candidate must not poison the already admitted source.
        self.send(3, "play")
        self.wait_event("completed", seq=3)
        self.wait_event("queue_ended")
        self.assert_capture(1, self.pcm)
        self.assertFalse((self.run / "attempt-0002").exists())
        self.stop(4)

    def test_ended_import_preserves_current_entry_until_explicit_selection(self):
        imported_path, imported_pcm = self.new_source()
        self.start(fault="no-hold")
        self.send(1, "play")
        self.wait_event("completed", seq=1)
        self.wait_event("queue_ended")
        self.send(2, "import", path=str(imported_path), frames=513, after=1)
        self.assert_imported(self.wait_event("completed", seq=2),
                             state="ended", frame=fixture.FRAMES)
        self.assertFalse((self.run / "attempt-0002").exists())
        current = self.queue(3)
        self.assertEqual((current["sources"], current["state"], current["entry"], current["frame"]),
                         (2, "ended", 1, fixture.FRAMES))
        self.send(4, "next")
        selected = self.wait_event("completed", seq=4)
        self.assertEqual((selected["state"], selected["entry"], selected["frame"]),
                         ("paused", 2, 0))
        self.send(5, "play")
        self.wait_event("completed", seq=5)
        self.wait_event("queue_ended")
        self.assert_capture(1, self.pcm)
        self.assert_capture(2, imported_pcm[:513 * 4])
        self.stop(6)

    def test_active_import_requires_pause_without_changing_program(self):
        imported_path, imported_pcm = self.new_source()
        self.start()
        self.send(1, "play")
        self.wait_event("completed", seq=1)
        self.held()
        command = {"path": str(imported_path), "frames": 257}
        self.send(2, "import", **command)
        self.assertEqual(self.wait_event("rejected", seq=2)["reason"],
                         "source_import_requires_pause")
        unchanged = self.queue(3)
        self.assertEqual((unchanged["sources"], unchanged["queue"], unchanged["state"]),
                         (1, self.original_queue(), "playing"))
        self.send(4, "pause")
        paused = self.wait_event("completed", seq=4)
        self.assertEqual((paused["frame"], paused["stop_confirmed"]), (256, True))
        self.send(5, "import", **command)
        self.assert_imported(self.wait_event("completed", seq=5), frame=256)
        self.send(6, "resume")
        self.wait_event("completed", seq=6)
        self.wait_event("queue_ended")
        self.assert_capture(2, self.pcm[256 * 4:])
        self.assert_capture(3, imported_pcm[:257 * 4])
        self.stop(7)


if __name__ == "__main__":
    unittest.main()
