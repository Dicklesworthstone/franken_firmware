"""A reusable owner can start, prepare media and settle back to an empty queue."""
import json
from pathlib import Path
import signal
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))

import session
from cancellation import PlaybackCancelled
from mix import SCHEMA as MIX_SCHEMA
from session_imports import PreparedImport, PreparedProgram, SourceImportError
from session_import_worker import ImportResult
from test_session_import_async import Input, Output, Signals
from test_session_import_cancel import ControlledImporter
from test_session_results import DelayedStart


class EmptyOwnerTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(tempfile.mkdtemp(prefix="ffw-empty-owner-"))
        self.make_owner()

    def make_owner(self, tracks=()):
        self.input, self.output, self.importer = Input(), Output(), ControlledImporter()
        self.owner = session.Session(Path("speaker"), self.directory, tracks, {},
                                     self.input, self.output, Signals(), source_importer=self.importer)
        self.sequence = 0

    def send(self, kind, *, active=False, **fields):
        self.sequence += 1
        command = {"seq": self.sequence, "command": kind, **fields}
        if kind in {"import", "import_program", "import_rtp"}:
            command = {"path": "/private/input.wav", **command}
            if kind == "import":
                command = {"frames": 500, **command}
            elif kind == "import_rtp":
                command = {"rate": 48_000, "payload_type": 96, **command}
        self.input.rows.append(command)
        self.owner.poll(active=active)
        return command, self.output.rows[-1]

    def receipt(self, command):
        return self.owner.results[command["seq"]]["response"]

    def assert_empty(self, *, sources=0):
        value = self.owner.snapshot()
        for field in ("track", "entry", "queue_index", "frame", "queue_frame", "program", "program_frame"):
            self.assertIsNone(value[field], field)
        self.assertEqual((value["state"], value["queue_frames"], value["program_frames"],
                          value["resume_available"], value["sources"]), ("paused", 0, 0, False, sources))
        self.assertEqual(value["queue"]["entries"], [])
        self.assertIsNone(value["queue"]["current_entry"])
        self.assertEqual(self.owner.program_page(), {
            "queue_revision": self.owner.queue.revision, "current_program": None,
            "offset": 0, "next_offset": None, "programs": []})
        self.assertFalse(self.owner.want_play)
        self.assertIsNone(self.owner.start_command)

    def test_empty_owner_observes_controls_without_inventing_a_cursor_or_receiver(self):
        self.assert_empty()
        for kind in ("status", "queue", "programs", "pause", "halt", "clear_queue"):
            with self.subTest(command=kind):
                self.assertEqual(self.send(kind)[1]["event"], "completed")
                self.assert_empty()
        for kind, fields in (("play", {}), ("resume", {}), ("seek", {"frame": 0}),
                             ("seek_queue", {"frame": 0}), ("next", {}), ("previous", {}),
                             ("next_program", {}), ("previous_program", {}),
                             ("select_program", {"program": 1}),
                             ("seek_program", {"program": 1, "frame": 0})):
            self.assertEqual(self.send(kind, **fields)[1]["reason"], "queue_empty")
            self.assert_empty()
        self.assertEqual((self.owner.attempt, self.owner.queue.revision, len(self.owner.tracks)), (0, 0, 0))
        stopped, _ = self.send("stop")
        self.assertTrue(self.receipt(stopped)["stop_confirmed"])
        self.assertTrue(self.owner.done)

    def test_first_import_selects_paused_then_clear_and_reuse_keep_source_identity(self):
        imported, _ = self.send("import")
        self.assert_empty()
        self.importer.finish()
        self.owner.poll()
        self.assertEqual(self.receipt(imported)["event"], "completed")
        self.assertEqual((self.owner.track, self.owner.frame, self.owner.state), (0, 0, "paused"))
        self.assertEqual(self.owner.queue.current_id, 1)
        self.assertFalse(self.owner.want_play)
        tracks, programs = self.owner.tracks, self.owner.programs
        cleared, terminal = self.send("clear_queue")
        self.assertEqual((terminal["effect"], terminal["queue_changed"], terminal["stop_confirmed"]),
                         ("queue_cleared", True, True))
        self.assert_empty(sources=1)
        self.assertIs(self.owner.tracks, tracks)
        self.assertIs(self.owner.programs, programs)
        revision = self.owner.queue.revision
        self.assertFalse(self.send("clear_queue")[1]["queue_changed"])
        self.assertEqual(self.owner.queue.revision, revision)
        _, enqueued = self.send("enqueue", track=0)
        self.assertEqual((enqueued["affected_entry"], self.owner.frame, self.owner.state), (2, 0, "paused"))
        self.input.rows.append(cleared)
        self.owner.poll()
        self.assertTrue(self.output.rows[-1]["replayed"])
        self.assertEqual(self.owner.queue.current_id, 2)
        self.assertEqual(len(self.owner.queue.entries), 1)
        self.assertFalse(self.owner.want_play)

    def test_failed_or_cancelled_first_import_leaves_empty_owner_reusable(self):
        for cancelled in (False, True):
            with self.subTest(cancelled=cancelled):
                self.make_owner()
                imported, _ = self.send("import")
                if cancelled:
                    cancellation, _ = self.send("cancel_import", import_seq=imported["seq"])
                reason = "source_import_cancelled" if cancelled else "output_short"
                self.importer.finish(error=SourceImportError(reason))
                self.owner.poll()
                self.assertEqual(self.receipt(imported)["reason"], reason)
                if cancelled:
                    self.assertEqual(self.receipt(cancellation)["event"], "completed")
                self.assert_empty()
                successor, _ = self.send("import")
                self.importer.finish()
                self.owner.poll()
                self.assertEqual(self.receipt(successor)["imported_track"], 0)
                self.assertEqual((self.owner.queue.current_id, self.owner.frame), (1, 0))

    def test_first_complete_program_is_published_together_and_selected_paused(self):
        imported, _ = self.send("import_program")
        self.assert_empty()
        sources = tuple(PreparedImport(self.directory / f"segment-{index}.wav", 0, frames,
                                       "a" * 64, "b" * 64)
                        for index, frames in enumerate((480_000, 500)))
        self.importer.ready.append(ImportResult(imported["seq"], PreparedProgram(sources)))
        self.owner.poll()
        result = self.receipt(imported)
        self.assertEqual((result["event"], result["imported_entries"], result["imported_frames"]),
                         ("completed", [1, 2], 480_500))
        self.assertEqual(self.owner.programs.export_state(), [[0, 1]])
        self.assertEqual((self.owner.track, self.owner.frame, self.owner.state), (0, 0, "paused"))
        self.assertFalse(self.owner.want_play)

    def test_final_entry_and_program_removal_leave_paused_empty_state(self):
        for kind, fields in (("remove", {"entry": 1}), ("remove_program", {"program": 1})):
            with self.subTest(kind=kind):
                self.make_owner((session.Track(Path("one.wav"), 0, 1000),))
                _, terminal = self.send(kind, **fields)
                self.assertEqual(terminal["event"], "completed")
                self.assertTrue(terminal["stop_confirmed"])
                self.assert_empty(sources=1)
                _, terminal = self.send("enqueue_program", source_program=1)
                self.assertEqual(terminal["enqueued_program"], 2)
                self.assertEqual((self.owner.frame, self.owner.track), (0, 0))
                self.assertFalse(self.owner.want_play)

    def test_active_clear_and_final_removal_publish_only_after_confirmed_stop(self):
        for kind, fields in (("clear_queue", {}), ("remove", {"entry": 1}),
                             ("remove_program", {"program": 1})):
            for confirmed in (False, True):
                with self.subTest(kind=kind, confirmed=confirmed):
                    self.make_owner((session.Track(Path("one.wav"), 0, 1000),))
                    self.owner.state = "playing"
                    before = self.owner.queue.export_state()
                    command, response = self.send(kind, active=True, **fields)
                    self.assertEqual(response["event"], "accepted")
                    self.assertEqual(self.owner.queue.export_state(), before)
                    self.assertIsNotNone(self.owner.transition)
                    stopped = PlaybackCancelled(signal.SIGTERM)
                    stopped.report = {"stop_confirmed": confirmed,
                                      "resume_position": {"status": "unknown", "source_frame": None}}
                    self.owner.stopped_attempt(stopped)
                    if confirmed:
                        self.assert_empty(sources=1)
                        self.assertEqual(self.receipt(command)["event"], "completed")
                        self.assertTrue(self.receipt(command)["stop_confirmed"])
                    else:
                        self.assertEqual(self.owner.queue.export_state(), before)
                        self.assertEqual(self.receipt(command)["reason"], "stop_unconfirmed")
                        self.assertEqual((self.owner.state, self.owner.exit_code, self.owner.done),
                                         ("failed", 1, True))

    def test_clear_can_interrupt_an_unobserved_start_without_a_successor(self):
        self.make_owner((session.Track(Path("one.wav"), 0, 1000),))
        playback = DelayedStart(before_start=2)
        self.owner.play = playback
        self.input.wait = lambda: None
        self.input.rows.extend(({"seq": 1, "command": "play"},
                                {"seq": 2, "command": "clear_queue"},
                                {"seq": 3, "command": "stop"}))
        self.assertEqual(self.owner.run(), 0)
        self.assertEqual(playback.calls, 1)
        self.assertTrue(playback.stopped)
        self.assertEqual(self.owner._result(1)["outcome"], "interrupted")
        self.assertEqual(self.owner._result(2)["effect"], "queue_cleared")
        self.assertEqual(self.owner.queue.entries, ())
        self.assertFalse(any(row["event"] == "started" for row in self.output.rows))

    def test_existing_pending_import_can_publish_paused_after_clear_stop(self):
        self.make_owner((session.Track(Path("one.wav"), 0, 1000),))
        self.owner.state = "playing"
        imported, _ = self.send("import", active=True)
        cleared, _ = self.send("clear_queue", active=True)
        self.importer.finish()
        self.owner.service_import()
        self.assertEqual(self.receipt(imported)["event"], "accepted")
        stopped = PlaybackCancelled(signal.SIGTERM)
        stopped.report = {"stop_confirmed": True, "resume_position": {"status": "unknown"}}
        self.owner.stopped_attempt(stopped)
        self.assertEqual(self.receipt(cleared)["effect"], "queue_cleared")
        self.assert_empty(sources=1)
        self.owner.service_import()
        self.assertEqual(self.receipt(imported)["imported_track"], 1)
        self.assertEqual((self.owner.queue.current_id, self.owner.track, self.owner.frame, self.owner.state),
                         (2, 1, 0, "paused"))
        self.assertFalse(self.owner.want_play)


class EmptyStartupTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(tempfile.mkdtemp(prefix="ffw-empty-startup-"))

    def arguments(self, *extra):
        return session.argument_parser().parse_args([
            "--binary", sys.executable, "--empty", "--output-dir", str(self.directory / "owner"), *extra])

    def test_empty_startup_freezes_room_mix_without_opening_media_or_decoding(self):
        catalog, mix = self.directory / "rooms.json", self.directory / "mix.json"
        catalog.write_text(json.dumps({"schema": "ffw.room-catalog.v1", "rooms": [
            {"id": 19, "label": "A", "profile": "prepared"},
            {"id": 21, "label": "B", "profile": "play5"}],
            "groups": [{"id": "first", "label": "First", "rooms": [19]},
                       {"id": "second", "label": "Second", "rooms": [21]}]}))
        mix.write_text(json.dumps({"schema": MIX_SCHEMA, "master": {"gain_percent": 37},
                                   "members": {"19": {"muted": True}}}))
        args = self.arguments("--room-catalog", str(catalog), "--group", "first", "--mix", str(mix),
                              "--decoder-binary", str(self.directory / "future-ffmpeg"))
        with mock.patch.object(session, "read_wave", side_effect=AssertionError("no source")), \
                mock.patch.object(session, "prepare_tracks", side_effect=AssertionError("no decoder")), \
                mock.patch.object(session, "prepare_program", side_effect=AssertionError("no program")):
            tracks, options = session.prepare_arguments(args)
        self.assertEqual(tracks, ())
        self.assertEqual(options["_import_options"], {"source_bytes": 0, "canonical_bytes": 0,
                                                     "decoder_binary": args.decoder_binary})
        self.assertEqual(options["_groups"].frames, ())
        self.assertEqual(options["_live_mix"]["plan"]["master"]["gain_percent"], 37)
        self.assertEqual(json.loads((args.output_dir / "session.json").read_text())["tracks"], [])
        input, output = Input(), Output()
        owner = session.Session(args.binary, args.output_dir, tracks, options, input, output, Signals())
        input.rows.append({"seq": 1, "command": "group", "group_id": "second"})
        owner.poll()
        self.assertEqual(output.rows[-1]["effect"], "group_selected")
        self.assertNotIn("outcome", output.rows[-1])
        self.assertIsNone(owner.frame)
        self.assertEqual(owner.mixer.members, (21,))
        self.assertEqual(owner.mixer.metadata()["master"]["gain_percent"], 37)
        self.assertFalse(owner.want_play)

    def test_explicit_empty_mode_rejects_startup_media_ranges(self):
        for fields in (("--frames", "10"), ("--start-frame", "1"), ("--decode",)):
            with self.subTest(fields=fields), self.assertRaisesRegex(
                    session.SessionError, "empty_has_no_media_range"):
                session.prepare_arguments(self.arguments(*fields))
        self.assertFalse((self.directory / "owner").exists())

    def test_empty_mode_does_not_skip_scheduled_mix_or_group_validation(self):
        mix = self.directory / "scheduled.json"
        mix.write_text(json.dumps({"schema": MIX_SCHEMA, "events": [
            {"at_frame": 1, "ramp_frames": 1, "master": {"muted": True}}]}))
        with self.assertRaisesRegex(session.SessionError, "scheduled_mix_requires_single_run"):
            session.prepare_arguments(self.arguments("--mix", str(mix)))
        with self.assertRaisesRegex(session.SessionError, "invalid_group_selection"):
            session.prepare(self.directory / "invalid-group", (), empty=True, members=0)
        with self.assertRaisesRegex(session.SessionError, "invalid_queue"):
            session.prepare(self.directory / "implicit-empty", ())


if __name__ == "__main__":
    unittest.main()
