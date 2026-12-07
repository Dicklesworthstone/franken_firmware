"""Discover and replay retained programs through real owner and UDP processes.

The worker prepares owned media and peers independently authenticate actual
PCM. This covers host behavior, not Rust or physical receiver qualification.
"""

from pathlib import Path
import struct
import sys
import unittest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/playback"))
import test_session_empty_process as empty_fixture


SEGMENT_FRAMES = 480_000
TAIL_FRAMES = 257


class SourceCatalogProcessTests(unittest.TestCase):
    setUp = empty_fixture.EmptySessionProcessTests.setUp
    write_wave = staticmethod(empty_fixture.EmptySessionProcessTests.write_wave)
    retire = empty_fixture.EmptySessionProcessTests.retire
    send = empty_fixture.EmptySessionProcessTests.send
    wait_event = empty_fixture.EmptySessionProcessTests.wait_event
    assert_capture = empty_fixture.EmptySessionProcessTests.assert_capture
    new_source = empty_fixture.EmptySessionProcessTests.new_source
    complete = empty_fixture.EmptySessionProcessTests.complete
    stop_saving = empty_fixture.EmptySessionProcessTests.stop_saving
    restore_saving = empty_fixture.EmptySessionProcessTests.restore_saving
    assert_empty = empty_fixture.EmptySessionProcessTests.assert_empty
    owned_worker = empty_fixture.EmptySessionProcessTests.owned_worker
    start_empty = empty_fixture.EmptySessionProcessTests.start_empty
    assert_decoder_retired = empty_fixture.EmptySessionProcessTests.assert_decoder_retired

    def test_cleared_catalog_pages_restore_and_replay_original_program_without_input_paths(self):
        worker = self.start_empty(save=True, fault="no-hold")
        self.assertEqual(self.complete(1, "sources")["sources"], {
            "source_revision": 0, "offset": 0, "next_offset": None, "source_programs": []})

        program = self.root / "complete-program.wav"
        samples = b"".join(struct.pack("<hh", (frame * 43 + 71) % 65536 - 32768,
                                       32767 - (frame * 59 + 11) % 65536)
                           for frame in range(SEGMENT_FRAMES + TAIL_FRAMES))
        self.write_wave(program, samples)
        admitted = self.complete(2, "import_program", path=str(program))
        self.assertEqual(admitted["imported_tracks"], [0, 1])
        original = [{"source_program": 1, "tracks": [0, 1],
                     "segment_frames": [SEGMENT_FRAMES, TAIL_FRAMES],
                     "frames": SEGMENT_FRAMES + TAIL_FRAMES}]
        excerpt, _ = self.new_source()
        for index in range(4):
            result = self.complete(index + 3, "import", path=str(excerpt),
                                   start_frame=17 + index * 19, frames=257 + index)
            self.assertEqual(result["imported_track"], index + 2)
            original.append({"source_program": index + 3, "tracks": [index + 2],
                             "segment_frames": [257 + index], "frames": 257 + index})

        before = self.complete(7, "sources")["sources"]
        self.assertEqual(before, {"source_revision": 6, "offset": 0, "next_offset": 4,
                                  "source_programs": original[:4]})
        cleared = self.complete(8, "clear_queue")
        self.assert_empty(cleared)
        self.assertEqual(cleared["queue_revision"], 6)
        self.assertEqual(self.complete(9, "sources")["sources"], before)
        last = self.complete(10, "sources", offset=4, source_revision=6)["sources"]
        self.assertEqual(last, {"source_revision": 6, "offset": 4, "next_offset": None,
                               "source_programs": original[4:]})
        self.assertFalse((self.run / "attempt-0001").exists())
        previous = self.run
        saved = self.stop_saving(11)
        self.assert_decoder_retired(worker)
        self.assertEqual(saved["queue"]["entries"], [])
        self.assertEqual(saved["programs"], [[0, 1], [2], [3], [4], [5]])
        program.rename(self.root / "program-no-longer-at-import-path.wav")
        excerpt.rename(self.root / "excerpt-no-longer-at-import-path.wav")
        self.catalog.rename(self.root / "original-catalog-no-longer-present.json")

        self.assert_empty(self.restore_saving(previous))
        restored_worker = self.owned_worker()
        self.assertEqual(self.complete(1, "sources")["sources"], before)
        self.assertEqual(self.complete(2, "sources", offset=4, source_revision=6)["sources"], last)
        replay = self.complete(3, "enqueue_program", source_program=1, queue_revision=6)
        self.assertEqual((replay["enqueued_program"], replay["imported_entries"],
                          replay["queue_revision"]), (7, [7, 8], 7))
        sought = self.complete(4, "seek_program", program=7,
                              frame=SEGMENT_FRAMES + 17, queue_revision=7)
        self.assertEqual((sought["entry"], sought["track"], sought["frame"]), (8, 1, 17))
        self.send(5, "play")
        self.wait_event("queue_ended")
        self.assert_capture(1, samples[(SEGMENT_FRAMES + 17) * 4:])
        self.assertEqual(self.complete(6, "sources")["sources"], before)
        restored = self.stop_saving(7)
        self.assert_decoder_retired(restored_worker)
        self.assertEqual(restored["programs"], saved["programs"])
        self.assertEqual(restored["storage"], saved["storage"])


if __name__ == "__main__":
    unittest.main()
