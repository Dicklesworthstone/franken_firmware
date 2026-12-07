"""Reclaim a full source inventory in a fresh owner and play the exact queue."""

import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import unittest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/playback"))
import test_session_retained_selection_process as selection_fixture


class CompactRestoreProcessTests(unittest.TestCase):
    fixture = selection_fixture.RetainedSelectionProcessTests
    setUp = fixture.setUp
    write_wave = staticmethod(fixture.write_wave)
    retire = fixture.retire
    send = fixture.send
    wait_event = fixture.wait_event
    held = fixture.held
    stop = fixture.stop
    assert_capture = fixture.assert_capture
    wait_path = fixture.wait_path
    assert_decoder_retired = fixture.assert_decoder_retired
    complete = fixture.complete
    stop_saving = fixture.stop_saving
    owned_worker = fixture.owned_worker
    start_empty = fixture.start_empty
    assert_empty = fixture.assert_empty
    command = fixture.command
    fill_sources = fixture.fill_sources

    def restore_owner(self, previous, name, *, compact):
        self.retire()
        self.run = self.root / name
        self.buffer.clear()
        self.events, self.sequence = [], 0
        self.process = subprocess.Popen(
            [sys.executable, "-B", str(self.owner_cli), "--binary", str(self.binary),
             "--restore-session", str(previous), "--output-dir", str(self.run),
             "--checkpoint-on-stop", *(["--compact-restore"] if compact else [])],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={**os.environ, "FFW_SESSION_PROCESS_FAULT": "no-hold"})
        return self.wait_event("ready")

    def rejected_import(self, path):
        self.sequence += 1
        self.send(self.sequence, "import", path=str(path), start_frame=7, frames=111)
        self.assertEqual(self.wait_event("rejected", seq=self.sequence)["reason"], "queue_source_limit")

    def test_compact_restart_preserves_fragments_and_duplicate_entries_and_accepts_new_media(self):
        worker = self.fill_sources(fault="no-hold")
        self.command("clear_queue")
        self.command("enqueue", track=1)
        self.command("seek", frame=113)
        self.command("enqueue", track=30)
        self.command("enqueue", track=30)
        self.command("set_repeat", mode="program")
        before = self.command("queue")["queue"]
        self.assertEqual(before["entries"], [{"entry": 33, "track": 1},
                                           {"entry": 34, "track": 30},
                                           {"entry": 35, "track": 30}])
        fresh = self.root / "new-after-compaction.wav"
        fresh_pcm = struct.pack("<hh", 734, -928) * 200
        self.write_wave(fresh, fresh_pcm)
        self.rejected_import(fresh)
        previous = self.run
        saved = self.stop_saving(self.sequence + 1)
        self.assert_decoder_retired(worker)
        manifest = (previous / "checkpoint.json").read_bytes()
        self.assertEqual((saved["repeat"], saved["frame"], saved["queue"]["next_entry"]), ("program", 113, 36))

        ordinary = self.restore_owner(previous, "ordinary", compact=False)
        ordinary_worker = self.owned_worker()
        self.assertEqual((ordinary["tracks"], ordinary["entry"], ordinary["frame"]), (32, 33, 113))
        self.rejected_import(fresh)
        ordinary_saved = self.stop_saving(self.sequence + 1)
        self.assert_decoder_retired(ordinary_worker)
        self.assertEqual(ordinary_saved["storage"], saved["storage"])

        # Retired bytes may be unavailable. The unqueued first segment of the
        # selected original program remains mandatory and must also be copied.
        retained = (0, 1, 30)
        sizes, hashes = {}, {}
        for index, track in enumerate(saved["tracks"]):
            path = previous / track["path"]
            if index in retained:
                sizes[index] = path.stat().st_size
                hashes[index] = hashlib.sha256(path.read_bytes()).hexdigest()
            else:
                path.rename(path.with_suffix(path.suffix + ".retired-offline"))
        ready = self.restore_owner(previous, "compacted", compact=True)
        compact_worker = self.owned_worker()
        self.assertEqual((ready["tracks"], ready["entry"], ready["frame"], ready["repeat"], ready["state"]),
                         (3, 33, 113, "program", "paused"))
        self.assertFalse((self.run / "attempt-0001").exists())
        current = self.command("queue")["queue"]
        self.assertEqual(current["entries"], [{"entry": 33, "track": 1},
                                            {"entry": 34, "track": 2},
                                            {"entry": 35, "track": 2}])
        self.assertEqual((current["revision"], current["current_entry"]),
                         (before["revision"], before["current_entry"]))
        sources = self.command("sources")["sources"]
        self.assertEqual(sources["source_revision"], 3)
        self.assertEqual([(row["source_program"], row["tracks"]) for row in sources["source_programs"]],
                         [(1, [0, 1]), (3, [2])])
        self.assertEqual(sources["source_programs"][0]["frames"], 480257)
        for new, old in enumerate(retained):
            self.assertEqual(hashlib.sha256((self.run / f"source-{new:03}.wav").read_bytes()).hexdigest(),
                             hashes[old])
        self.assertEqual(json.loads((self.run / "rooms.json").read_text()),
                         json.loads((previous / saved["selection"]["catalog"]["path"]).read_text()))

        imported = self.command("import", path=str(fresh), start_frame=7, frames=111)
        self.assertEqual((imported["imported_track"], imported["affected_entry"], imported["frame"]),
                         (3, 36, 113))
        self.command("set_repeat", mode="off")
        self.command("play")
        self.wait_event("queue_ended")
        for attempt, samples in enumerate((self.samples[1][(480000 + 113) * 4:],
                                            self.samples[31], self.samples[31], fresh_pcm[7 * 4:118 * 4]), 1):
            self.assert_capture(attempt, samples)
        reused = self.command("enqueue_program", source_program=1)
        self.assertEqual(reused["imported_entries"], [37, 38])
        self.assertEqual([row["track"] for row in self.command("queue")["queue"]["entries"]][-2:], [0, 1])
        compacted = self.stop_saving(self.sequence + 1)
        self.assert_decoder_retired(compact_worker)
        self.assertEqual(compacted["storage"], {"source_bytes": sum(sizes.values()) + fresh.stat().st_size,
                                                "canonical_bytes": 0})
        self.assertEqual(compacted["programs"], [[0, 1], [2], [3]])
        self.assertEqual(compacted["queue"]["next_entry"], 39)
        self.assertEqual((previous / "checkpoint.json").read_bytes(), manifest)


if __name__ == "__main__":
    unittest.main()
