"""Source publication must preserve the current program and command identity."""
from collections import deque
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
import session
from session_imports import PreparedImport, SourceImportError


class Input:
    def __init__(self):
        self.rows = deque()

    def read(self):
        return self.rows.popleft() if self.rows else None


class Output:
    def __init__(self):
        self.rows = []

    def emit(self, row):
        self.rows.append(row)

    def service(self):
        pass


class Signals:
    def check(self):
        pass


class Importer:
    def __init__(self):
        self.calls = []
        self.error = self.before_return = None

    def prepare(self, command, profiles, *, checkpoint):
        checkpoint()
        self.calls.append((dict(command), dict(profiles)))
        if self.error is not None:
            raise self.error if isinstance(self.error, SourceImportError) else SourceImportError(self.error)
        if self.before_return is not None:
            self.before_return()
        return PreparedImport(Path("/private/frozen.wav"), command["start_frame"], command["frames"],
                              "a" * 64, "b" * 64)


class ImportPublicationTests(unittest.TestCase):
    def setUp(self):
        self.input, self.output, self.importer = Input(), Output(), Importer()
        self.owner = session.Session(Path("speaker"), Path("private"),
                                     (session.Track(Path("first.wav"), 7, 1000),), {},
                                     self.input, self.output, Signals(), source_importer=self.importer)
        self.owner.frame = 19
        self.seq = 0

    def send(self, kind="import", *, active=False, **fields):
        self.seq += 1
        command = {"seq": self.seq, "command": kind, **fields}
        if kind == "import":
            command = {"path": "/private/new.wav", "frames": 500, **command}
        self.input.rows.append(command)
        self.owner.poll(active=active)
        return self.output.rows[-1]

    def test_new_source_and_entry_publish_without_changing_selection_or_cursor(self):
        result = self.send(start_frame=23)
        self.assertEqual(result["event"], "completed")
        self.assertEqual((result["effect"], result["imported_track"], result["affected_entry"]),
                         ("source_imported", 1, 2))
        self.assertEqual(self.owner.queue.metadata(), {
            "revision": 1, "current_entry": 1,
            "entries": [{"entry": 1, "track": 0}, {"entry": 2, "track": 1}]})
        self.assertEqual((self.owner.state, self.owner.frame, self.owner.want_play), ("paused", 19, False))
        self.assertEqual((self.owner.tracks[1].start_frame, self.owner.tracks[1].frames), (23, 500))
        self.assertEqual(self.owner._result(1)["imported_track"], 1)
        self.assertEqual(self.owner._result(1)["imported_frames"], 500)
        self.assertNotIn("/private", json.dumps([self.owner.snapshot(), self.output.rows, self.owner._result(1)]))

    def test_repeated_import_replays_completion_without_preparing_or_adding_again(self):
        result = self.send()
        original = {"seq": 1, "command": "import", "path": "/private/new.wav", "frames": 500}
        self.input.rows.append(original)
        self.owner.poll()
        self.assertEqual(self.output.rows[-1], {**result, "replayed": True})
        self.input.rows.append({**original, "frames": 501})
        self.owner.poll()
        self.assertEqual(self.output.rows[-1]["reason"], "sequence_conflict")
        self.assertEqual(len(self.importer.calls), 1)
        self.assertEqual(len(self.owner.tracks), 2)
        self.assertEqual(self.owner._result(1)["event"], "completed")

    def test_preparation_failure_preserves_current_program_and_allows_later_import(self):
        before = self.owner.snapshot()
        tracks = self.owner.tracks
        self.importer.error = "output_short"
        result = self.send(decode=True)
        self.assertEqual((result["event"], result["reason"]), ("rejected", "output_short"))
        after = self.owner.snapshot()
        self.assertEqual({k: v for k, v in after.items() if k != "sequence"},
                         {k: v for k, v in before.items() if k != "sequence"})
        self.assertIs(self.owner.tracks, tracks)
        self.importer.error = None
        self.assertEqual(self.send()["event"], "completed")

    def test_invalid_ranges_or_insertion_targets_never_prepare_source(self):
        for extra in ({"frames": True}, {"frames": 0}, {"frames": 1_000_001},
                      {"start_frame": -1}, {"path": "relative.wav"}, {"decode": 1},
                      {"after": 999}, {"after": True}, {"path": "https://host/file.wav"}):
            with self.subTest(extra=extra):
                self.assertEqual(self.send(**extra)["event"], "rejected")
        self.assertFalse(self.importer.calls)
        self.assertEqual(self.owner.queue.revision, 0)
        self.assertEqual(len(self.owner.tracks), 1)

    def test_full_queue_refuses_before_preparation(self):
        for _ in range(31):
            self.owner.queue.commit(self.owner.queue.prepare({"command": "enqueue", "track": 0}))
        before = self.owner.queue.metadata()
        self.assertEqual(self.send()["reason"], "queue_full")
        self.assertEqual(self.owner.queue.metadata(), before)
        self.assertFalse(self.importer.calls)
        self.assertEqual(len(self.owner.tracks), 1)

    def test_publication_revalidates_removed_insertion_target_without_partial_inventory(self):
        self.owner.queue.commit(self.owner.queue.prepare({"command": "enqueue", "track": 0}))
        self.importer.before_return = lambda: self.owner.queue.commit(
            self.owner.queue.prepare({"command": "remove", "entry": 2}))
        result = self.send(after=2)
        self.assertEqual((result["event"], result["reason"]), ("rejected", "unknown_queue_entry"))
        self.assertEqual(len(self.owner.tracks), 1)
        self.assertEqual(self.owner.queue.metadata()["entries"], [{"entry": 1, "track": 0}])
        self.importer.before_return = None
        self.assertEqual(self.send()["imported_track"], 1)

    def test_ended_or_unknown_position_import_does_not_restart_or_infer_cursor(self):
        for state, frame in (("ended", 1000), ("paused", None)):
            with self.subTest(state=state):
                self.owner.state, self.owner.frame = state, frame
                result = self.send()
                self.assertEqual((result["event"], result["state"], result["frame"]),
                                 ("completed", state, frame))
                self.assertFalse(self.owner.want_play)
                self.assertEqual(self.owner.queue.current_id, 1)

    def test_synchronous_preparer_cannot_run_at_an_active_audio_checkpoint(self):
        self.owner.state = "playing"
        result = self.send(active=True)
        self.assertEqual((result["event"], result["reason"]),
                         ("rejected", "source_import_requires_pause"))
        self.assertFalse(self.importer.calls)
        self.assertEqual(len(self.owner.tracks), 1)

    def test_uncertain_decoder_cleanup_disables_future_imports_and_preserves_playback_state(self):
        error = SourceImportError("decoder_failed")
        error.cleanup_failed = True
        self.importer.error = error
        result = self.send(decode=True)
        self.assertEqual(result["reason"], "source_import_cleanup_failed")
        self.assertEqual((self.owner.state, self.owner.frame, len(self.owner.tracks)), ("paused", 19, 1))
        self.assertEqual(self.owner.exit_code, 1)
        self.assertEqual(self.send()["reason"], "source_import_unavailable")
        self.assertEqual(len(self.importer.calls), 1)

    def test_prepared_geometry_cannot_differ_from_admitted_request(self):
        normalized = {"seq": 1, "command": "import", "path": "/private/new.wav", "frames": 500,
                      "start_frame": 0, "decode": False}
        for start, frames in ((0, 501), (1, 500), (False, 500)):
            prepared = PreparedImport(Path("/private/frozen.wav"), start, frames, "a" * 64, "b" * 64)
            with self.subTest(start=start, frames=frames), self.assertRaisesRegex(
                    SourceImportError, "invalid_prepared_import"):
                self.owner.publish_source(normalized, prepared)
        self.assertEqual(len(self.owner.tracks), 1)
        self.assertEqual(self.owner.queue.revision, 0)


if __name__ == "__main__":
    unittest.main()
