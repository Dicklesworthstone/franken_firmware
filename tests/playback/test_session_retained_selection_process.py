"""Select retained songs through the actual owner, worker and UDP peers.

The full source inventory remains reusable after original files disappear;
independent receiver processes authenticate exact selected samples.
"""

import json
from pathlib import Path
import struct
import sys
import unittest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/playback"))
import test_session_empty_process as empty_fixture
import test_session_playlist_process as playlist_fixture


class RetainedSelectionProcessTests(unittest.TestCase):
    fixture = empty_fixture.EmptySessionProcessTests
    setUp = fixture.setUp
    write_wave = staticmethod(fixture.write_wave)
    retire = fixture.retire
    send = fixture.send
    wait_event = fixture.wait_event
    held = fixture.held
    stop = fixture.stop
    assert_capture = playlist_fixture.PlaylistProcessTests.assert_segment_capture
    wait_path = fixture.wait_path
    assert_decoder_retired = fixture.assert_decoder_retired
    assert_original_attempt_stopped = fixture.assert_original_attempt_stopped
    complete = fixture.complete
    stop_saving = fixture.stop_saving
    restore_saving = fixture.restore_saving
    owned_worker = fixture.owned_worker
    start_empty = fixture.start_empty
    assert_empty = fixture.assert_empty

    def command(self, name, **fields):
        self.sequence += 1
        return self.complete(self.sequence, name, **fields)

    def fill_sources(self, *, fault=""):
        self.sequence = 0
        worker = self.start_empty(save=True, fault=fault)
        self.originals, self.samples = [], {}
        rows, frames = [], []
        for index in range(31):
            count = 480257 if index == 0 else 257 + index
            pcm = b"".join(struct.pack("<hh", (frame * 17 + index * 37) % 65536 - 32768,
                                       32767 - (frame * 29 + index * 53) % 65536)
                           for frame in range(count))
            path = self.root / f"retained-song-{index:02}.wav"
            self.write_wave(path, pcm)
            self.originals.append(path)
            rows.append({"path": path.name})
            self.samples[1 if index == 0 else index + 2] = pcm
            frames.extend((480000, 257) if index == 0 else (count,))
        self.expected_storage = {
            "source_bytes": sum(path.stat().st_size for path in self.originals),
            "canonical_bytes": sum(44 + count * 4 for count in frames),
        }
        manifest = self.root / "full-retained-selection.json"
        manifest.write_text(json.dumps({"schema": "ffw.program-playlist.v1", "tracks": rows}))
        selected = self.command("import_playlist", path=str(manifest))
        self.assertEqual(selected["imported_tracks"], list(range(32)))
        self.assertEqual(selected["imported_programs"], [1, *range(3, 33)])
        self.assertEqual(selected["queue_revision"], 1)
        self.originals.append(manifest)
        for path in self.originals:
            path.rename(path.with_suffix(path.suffix + ".offline"))
        return worker

    def test_atomic_selection_at_full_inventory_plays_exact_whole_songs_and_survives_restart(self):
        worker = self.fill_sources()
        before = self.command("queue")["queue"]
        sources = self.command("sources")["sources"]
        self.assertEqual((len(before["entries"]), sources["source_revision"]), (32, 32))
        imports = sorted(path.name for path in (self.run / "imports").iterdir())
        self.command("play")
        self.held()
        replaced = self.command("replace_programs", source_programs=[31, 1, 31],
                                queue_revision=before["revision"], play=True)
        self.assertEqual((replaced["effect"], replaced["state"], replaced["stop_confirmed"]),
                         ("programs_replaced", "playing", True))
        self.assertEqual(replaced["source_programs"], [31, 1, 31])
        self.assertEqual(replaced["enqueued_programs"], [33, 34, 36])
        self.assertEqual(replaced["enqueued_entries"], [33, 34, 35, 36])
        self.assertEqual((replaced["queue_revision"], replaced["entry"]), (2, 33))
        self.assert_original_attempt_stopped()
        self.assertEqual(self.owned_worker(), worker)
        self.wait_event("track_completed", attempt=5, timeout=25)
        self.wait_event("queue_ended")
        expected = (self.samples[31], self.samples[1][:480000 * 4],
                    self.samples[1][480000 * 4:], self.samples[31])
        for attempt, samples in enumerate(expected, 2):
            self.assert_capture(attempt, samples)
        self.assertEqual(self.command("sources")["sources"], sources)
        self.assertEqual(sorted(path.name for path in (self.run / "imports").iterdir()), imports)
        programs = self.command("programs")["programs"]["programs"]
        self.assertEqual([(row["program"], row["source_program"], row["tracks"]) for row in programs],
                         [(33, 31, [30]), (34, 1, [0, 1]), (36, 31, [30])])
        previous = self.run
        saved = self.stop_saving(self.sequence + 1)
        self.assert_decoder_retired(worker)
        self.assertEqual(saved["storage"], self.expected_storage)
        self.assertEqual(len(saved["tracks"]), 32)

        self.restore_saving(previous)
        self.sequence = 0
        restored_worker = self.owned_worker()
        self.assertEqual(self.command("sources")["sources"], sources)
        replaced = self.command("replace_programs", source_programs=[31, 31])
        self.assertEqual((replaced["state"], replaced["frame"], replaced["stop_confirmed"]),
                         ("paused", 0, True))
        self.assertEqual((replaced["enqueued_entries"], replaced["enqueued_programs"]), ([37, 38], [37, 38]))
        self.assertFalse((self.run / "attempt-0001").exists())
        self.command("play")
        self.wait_event("queue_ended")
        for attempt in (1, 2):
            self.assert_capture(attempt, self.samples[31])
        restored = self.stop_saving(self.sequence + 1)
        self.assert_decoder_retired(restored_worker)
        self.assertEqual((restored["programs"], restored["storage"]), (saved["programs"], saved["storage"]))


if __name__ == "__main__":
    unittest.main()
