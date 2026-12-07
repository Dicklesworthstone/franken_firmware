"""Whole-program controls reuse the owner's observed STOP/START boundary."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
import wave

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))
import session
from session_queue import PlaybackQueue, QueueError
from session_imports import PreparedImport, PreparedProgram
from test_session import Input, Output, Playback, Signals, command


class WaitingInput(Input):
    def read(self):
        return self.rows.popleft() if self.rows else None


class ProgramNavigationTests(unittest.TestCase):
    def owner(self, rows=(), stops=()):
        self.output, self.playback = Output(), Playback(stops)
        tracks = (session.Track(Path("a.wav"), 37, 1000),
                  session.Track(Path("b.wav"), 11, 600),
                  session.Track(Path("c.wav"), 19, 400))
        self.input = WaitingInput(rows)
        self.session = session.Session(Path("speaker"), Path("attempts"), tracks,
                                       {"_programs": [[0, 1], [2]]},
                                       self.input, self.output, Signals(), play=self.playback)
        return self.session

    def send(self, seq, kind, *, active=False, **fields):
        self.input.rows.append(command(seq, kind, **fields))
        self.session.poll(active=active)
        return self.output.rows[-1]

    def test_next_previous_skip_entire_program_and_select_rewinds(self):
        owner = self.owner()
        owner.frame = 257
        result = self.send(1, "next_program", queue_revision=0)
        self.assertEqual((result["entry"], result["program"], result["frame"]), (3, 3, 0))
        result = self.send(2, "previous_program")
        self.assertEqual((result["entry"], result["program"], result["frame"]), (1, 1, 0))
        owner.frame = 99
        result = self.send(3, "select_program", program=1)
        self.assertEqual((result["state"], result["entry"], result["frame"]), ("paused", 1, 0))
        self.assertFalse(owner.want_play)
        self.assertFalse(self.playback.calls)

    def test_seek_boundaries_and_end_map_to_exact_source_without_start(self):
        owner = self.owner()
        for seq, position, entry, frame in ((1, 0, 1, 0), (2, 999, 1, 999),
                                             (3, 1000, 2, 0), (4, 1257, 2, 257),
                                             (5, 1600, 2, 600)):
            with self.subTest(position=position):
                result = self.send(seq, "seek_program", program=1, frame=position)
                self.assertEqual((result["entry"], result["frame"], result["program_frame"]),
                                 (entry, frame, position))
                self.assertEqual(result["target_program_frame"], position)
                self.assertFalse(owner.want_play)
        self.assertFalse(self.playback.calls)

    def test_playing_seek_and_skip_stop_before_exact_replacement_and_replay_once(self):
        rows = [command(1, "play"), command(2, "seek_program", program=1, frame=1257),
                command(2, "seek_program", program=1, frame=1257),
                command(3, "next_program"), command(4, "stop")]
        owner = self.owner(rows, ["unknown", 3, 7])
        self.assertEqual(owner.run(), 0)
        self.assertEqual([(path.name, start, frames) for path, start, frames, _ in self.playback.calls],
                         [("a.wav", 37, 1000), ("b.wav", 268, 343), ("c.wav", 19, 400)])
        self.assertEqual(self.playback.order, ["start", "observed_stop"] * 3)
        replay = next(row for row in self.output.rows if row.get("replayed"))
        self.assertEqual((replay["seq"], replay["target_program_frame"]), (2, 1257))
        result = owner._result(2)
        self.assertEqual(result["target_program_frame"], 1257)
        self.assertIsNone(result["program_frame"])

    def test_select_current_program_while_playing_still_restarts_from_beginning(self):
        owner = self.owner([command(1, "play"), command(2, "select_program", program=1),
                            command(3, "stop")], [137, 4])
        self.assertEqual(owner.run(), 0)
        self.assertEqual([call[1:3] for call in self.playback.calls], [(37, 1000), (37, 1000)])
        self.assertEqual(self.playback.order, ["start", "observed_stop"] * 2)

    def test_unconfirmed_stop_never_changes_program_or_starts_successor(self):
        for stop in ("missing", "unconfirmed"):
            with self.subTest(stop=stop):
                owner = self.owner([command(1, "play"), command(2, "next_program")], [stop])
                self.assertEqual(owner.run(), 1)
                self.assertEqual(owner.queue.current_id, 1)
                self.assertEqual(len(self.playback.calls), 1)
                self.assertEqual(owner._result(2)["reason"], "stop_unconfirmed")

    def test_invalid_and_stale_commands_leave_owner_and_queue_unchanged(self):
        owner = self.owner()
        invalid = [
            ("select_program", {"program": True}),
            ("select_program", {}),
            ("select_program", {"program": 2}),
            ("seek_program", {"program": 1, "frame": True}),
            ("seek_program", {"program": 1, "frame": -1}),
            ("seek_program", {"program": 1, "frame": 1601}),
            ("seek_program", {"program": 1}),
            ("next_program", {"queue_revision": True}),
            ("next_program", {"queue_revision": 1}),
            ("previous_program", {}),
            ("programs", {"offset": 1}),
            ("programs", {"offset": 4}),
            ("programs", {"queue_revision": None}),
        ]
        initial = owner.queue.export_state()
        for seq, (kind, fields) in enumerate(invalid, 1):
            with self.subTest(kind=kind, fields=fields):
                result = self.send(seq, kind, **fields)
                self.assertEqual(result["event"], "rejected")
                self.assertEqual(owner.queue.export_state(), initial)
                self.assertEqual(owner.frame, 0)
                self.assertFalse(owner.want_play)

    def test_status_has_no_unobserved_program_cursor(self):
        owner = self.owner()
        self.send(1, "seek_program", program=1, frame=1257)
        self.assertEqual(owner.position()["program_frame"], 1257)
        owner.state = "playing"
        self.assertIsNone(owner.position()["program_frame"])
        owner.state, owner.frame = "paused", None
        self.assertIsNone(owner.position()["program_frame"])

    def test_startup_program_preserves_its_boundary_across_canonical_sources(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "original.wav"
            pcm = b"\x11\x00\x22\x00" * 480_000 + b"\x33\x00\x44\x00" * 5
            with wave.open(str(source), "wb") as writer:
                writer.setparams((2, 2, 48000, 0, "NONE", "not compressed"))
                writer.writeframes(pcm)
            tracks, options = session.prepare(root / "run", (), program=source, members=1)
            owner = session.Session(Path("speaker"), root / "run", tracks, options,
                                    WaitingInput([]), Output(), Signals())
            self.assertEqual(owner.programs.export_state(), [[0, 1]])
            self.assertEqual(owner.position()["program_frames"], 480_005)
            self.assertEqual(owner.programs.locate(owner.queue, 1, 480_000), (2, 0))
            with wave.open(str(tracks[1].path), "rb") as reader:
                self.assertEqual(reader.readframes(5), pcm[480_000 * 4:])

    def test_program_import_publishes_one_logical_identity_without_moving_current_audio(self):
        owner = self.owner()
        owner.directory = Path("/unused/session")
        owner.options.update(members=1, profiles=None)
        owner.frame = 19
        prepared = PreparedProgram(tuple(
            PreparedImport(owner.directory / "imports" / "attempt-0001" / f"source-{index:03}.wav",
                           0, frames, "a" * 64, "b" * 64)
            for index, frames in enumerate((480_000, 257))))

        class Importer:
            def prepare(self, *_args, **_kwargs):
                return prepared

        owner.importer = Importer()
        result = self.send(1, "import_program", path="/unused/song.wav")
        self.assertEqual((result["imported_program"], result["source_program"]), (4, 4))
        self.assertEqual(owner.programs.export_state(), [[0, 1], [2], [3, 4]])
        self.assertEqual((owner.queue.revision, owner.queue.current_id, owner.frame), (1, 1, 19))
        self.assertEqual(owner.program_page()["programs"][-1]["frames"], 480_257)
        self.assertFalse(self.playback.calls)

    def test_pages_are_read_only_bounded_and_revision_fenced(self):
        output = Output()
        owner = session.Session(Path("speaker"), Path("attempts"),
                                tuple(session.Track(Path(f"{index}.wav"), 0, 1_000_000)
                                      for index in range(32)), {}, WaitingInput([]), output, Signals())
        state = owner.queue.export_state()
        base = (1 << 53) - 33
        for offset, entry in enumerate(state["entries"]):
            entry["entry"] = base + offset
        state["current_entry"], state["next_entry"] = base, base + 32
        owner.queue = PlaybackQueue.restore_state(state, track_count=32)
        ids = []
        for offset in range(0, 32, 4):
            page = owner.program_page(offset, 0)
            ids.extend(row["program"] for row in page["programs"])
            record = {"schema": session.SCHEMA, "event": "completed", "seq": (1 << 53) - 1,
                      "command": "programs", **owner.position(), "programs": page}
            self.assertLess(len(json.dumps(record).encode()), 4096)
        self.assertEqual(ids, list(range(base, base + 32)))
        self.assertEqual((owner.sequence, owner.command_count, owner.queue.revision), (0, 0, 0))
        owner.queue.commit(owner.queue.prepare({"command": "select", "entry": base + 1}))
        with self.assertRaisesRegex(QueueError, "queue_revision_mismatch"):
            owner.program_page(4, 0)

    def test_start_pending_refuses_second_transport_change_but_allows_inspection(self):
        owner = self.owner()
        self.send(1, "play")
        owner.state = "starting"
        result = self.send(2, "seek_program", program=1, frame=7, active=True)
        self.assertEqual(result["reason"], "start_pending")
        self.assertIsNone(owner.transition)
        result = self.send(3, "programs", active=True)
        self.assertEqual(result["event"], "completed")
        self.assertEqual(result["programs"]["current_program"], 1)


if __name__ == "__main__":
    unittest.main()
