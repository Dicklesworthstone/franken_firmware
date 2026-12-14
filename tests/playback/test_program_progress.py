"""Offline observations use separate transport credit and capture evidence."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
import program_progress as progress
from program_progress import ProgramProgress, progress_pipe
from session_sources import PreparedTrack


def tracks(*sizes):
    return tuple(PreparedTrack(Path("private-song.wav"), n, "a", "b") for n in sizes)


class ProgramProgressTests(unittest.TestCase):
    def setUp(self):
        self.rd, self.wr = os.pipe()
        self.addCleanup(os.close, self.rd)
        self.addCleanup(os.close, self.wr)
        os.set_blocking(self.rd, False)
        clock = self.enterContext(patch.object(progress, "time"))
        self.now = 0
        clock.monotonic_ns.side_effect = lambda: self.now

    def events(self):
        data = bytearray()
        while True:
            try:
                part = os.read(self.rd, 8192)
            except BlockingIOError:
                break
            if not part:
                break
            data.extend(part)
        self.assertNotIn(b"private", data)
        if data:
            self.assertTrue(data.endswith(b"\n"))
        self.assertTrue(all(len(line) <= 512 for line in data.splitlines(keepends=True)))
        return [json.loads(line) for line in data.splitlines()]

    def tick(self):
        self.now += 250_000_000

    def test_progress_pipe_only_borrows_independent_writable_fifo(self):
        with progress_pipe(None, self.rd) as stream:
            self.assertIsNone(stream)
        with Path(__file__).open("rb") as ordinary:
            for fd, control in ((True, None), (-1, None), (2**40, None),
                                (ordinary.fileno(), None), (self.rd, None),
                                (self.wr, self.rd), (self.wr, self.wr)):
                with self.subTest(fd=fd, control=control), self.assertRaises(ValueError):
                    with progress_pipe(fd, control):
                        self.fail("invalid descriptor admitted")
        self.assertTrue(os.get_blocking(self.wr))
        with self.assertRaisesRegex(RuntimeError, "abort"):
            with progress_pipe(self.wr) as stream:
                self.assertFalse(os.get_blocking(stream))
                raise RuntimeError("abort")
        self.assertTrue(os.get_blocking(self.wr))
        os.set_blocking(self.wr, False)
        with progress_pipe(self.wr):
            pass
        self.assertFalse(os.get_blocking(self.wr))

    def test_rolled_over_credit_and_verification_never_skip_a_gap(self):
        with progress_pipe(self.wr) as stream:
            monitor = ProgramProgress(stream, tracks(512, 257, 13), None)
            self.tick()
            monitor.credit(1, 257)
            monitor.complete(1)
            monitor.credit(2, 7)
            monitor.credit(0, 300)
            self.tick()
            for index, invalid in ((0, 300), (0, 20), (0, 513), (True, 1), (-1, 8), (3, 1)):
                monitor.credit(index, invalid)
            monitor.credit(0, 512)
            self.tick()
            monitor.complete(0)
            self.tick()
            monitor.credit(2, 13)
            self.tick()
            monitor.complete(2)
            monitor.finish(False)
            monitor.finish(True)
        rows = self.events()
        self.assertEqual([(r["transport_credit_frames"], r["verified_frames"]) for r in rows],
                         [(0, 0), (300, 0), (776, 0), (776, 769), (782, 769), (782, 782), (782, 782)])
        self.assertEqual([r["event"] for r in rows], ["progress"] * 6 + ["interrupted"])
        for row in rows:
            self.assertEqual(row["schema"], "ffw.program-progress.v1")
            self.assertEqual(row["basis"], "transport_credit")
            self.assertEqual(row["song"], 1)
            self.assertEqual(row["total_frames"], 782)
            self.assertEqual(row["frame_in_song"], row["transport_credit_frames"])

    def test_song_number_and_offset_use_original_album_coordinates(self):
        playlist = {"programs": [{"start_frame": 0, "frames": 255},
                                 {"start_frame": 255, "frames": 1},
                                 {"start_frame": 256, "frames": 44}],
                    "first_song": 8, "first_song_offset_frames": 1000, "last_song": 10}
        with progress_pipe(self.wr) as stream:
            monitor = ProgramProgress(stream, tracks(300), playlist)
            playlist["programs"].clear()
            for n in (1, 255, 256, 300):
                self.tick()
                monitor.credit(0, n)
            monitor.complete(0)
            monitor.finish(True)
        rows = self.events()
        self.assertEqual([(r["song"], r["frame_in_song"]) for r in rows],
                         [(8, 1000), (8, 1001), (9, 0), (10, 0), (10, 44), (10, 44)])
        self.assertEqual(rows[-1]["event"], "complete")
        self.assertEqual(rows[-1]["verified_frames"], 300)

    def test_incomplete_prefix_cannot_claim_success(self):
        with progress_pipe(self.wr) as stream:
            monitor = ProgramProgress(stream, tracks(100, 300), None)
            monitor.credit(0, 99)
            monitor.credit(1, 300)
            monitor.complete(1)
            monitor.finish(True)
            self.tick()
            monitor.credit(0, 100)
            monitor.complete(0)
        start, final = self.events()
        self.assertEqual(start["transport_credit_frames"], 0)
        self.assertEqual(final["event"], "interrupted")
        self.assertEqual((final["transport_credit_frames"], final["verified_frames"]), (99, 0))

    def test_rate_limit_coalesces_credit_but_terminal_attempt_is_immediate(self):
        with progress_pipe(self.wr) as stream:
            monitor = ProgramProgress(stream, tracks(1000), None)
            for frame in range(1, 1001):
                self.now = frame * 1_000_000
                monitor.credit(0, frame)
            monitor.complete(0)
            monitor.finish(True)
        rows = self.events()
        self.assertEqual([row["transport_credit_frames"] for row in rows], [0, 250, 500, 750, 1000, 1000])
        self.assertEqual([row["seq"] for row in rows], list(range(1, 7)))
        self.assertEqual([row["dropped_events"] for row in rows], [0] * 6)

    def test_reader_backpressure_loses_records_without_losing_state_or_retrying(self):
        with progress_pipe(self.wr) as stream:
            while True:
                try:
                    os.write(self.wr, bytes(512))
                except BlockingIOError:
                    break
            monitor = ProgramProgress(stream, tracks(512), None)
            self.tick()
            monitor.credit(0, 256)
            while True:
                try:
                    self.assertEqual(set(os.read(self.rd, 8192)), {0})
                except BlockingIOError:
                    break
            self.tick()
            monitor.credit(0, 512)
            monitor.complete(0)
            monitor.finish(True)
        rows = self.events()
        self.assertEqual([(r["seq"], r["dropped_events"]) for r in rows], [(3, 2), (4, 2)])
        self.assertEqual(rows[-1]["verified_frames"], 512)

    def test_broken_reader_is_retired_without_affecting_playback(self):
        reader, writer = os.pipe()
        self.addCleanup(os.close, writer)
        os.close(reader)
        with progress_pipe(writer, self.rd) as stream, patch.object(os, "write", wraps=os.write) as writes:
            monitor = ProgramProgress(stream, tracks(1), None)
            self.tick()
            monitor.credit(0, 1)
            monitor.complete(0)
            monitor.finish(True)
            self.assertEqual(writes.call_count, 1)
        self.assertTrue(os.get_blocking(writer))

    def test_two_producers_cover_maximum_album_in_either_order(self):
        count = 720
        with progress_pipe(self.wr) as stream:
            monitor = ProgramProgress(stream, tracks(*([480_000] * count)), None)

            def produce(start):
                for index in range(start, count, 2):
                    monitor.credit(index, 480_000)
                    monitor.complete(index)

            with ThreadPoolExecutor(max_workers=2) as pool:
                list(pool.map(produce, (0, 1)))
            monitor.finish(True)
        start, final = self.events()
        self.assertEqual(start["total_frames"], 345_600_000)
        self.assertEqual(final["event"], "complete")
        self.assertEqual(final["verified_frames"], 345_600_000)
        self.assertEqual(final["transport_credit_frames"], 345_600_000)

    def test_invalid_windows_and_song_maps_do_not_emit_progress(self):
        with progress_pipe(self.wr) as stream:
            for layout in ({"programs": []}, {"programs": [{"start_frame": 0, "frames": 20}]},
                           {"programs": [{"start_frame": 1, "frames": 10}]},
                           {"first_song": False, "programs": [{"start_frame": 0, "frames": 10}]}):
                with self.assertRaises(ValueError):
                    ProgramProgress(stream, tracks(10), layout)
            for sizes in ((), (0,), (True,), (345_600_001,)):
                with self.assertRaises(ValueError):
                    ProgramProgress(stream, tracks(*sizes), None)
        self.assertEqual(self.events(), [])


if __name__ == "__main__":
    unittest.main()
