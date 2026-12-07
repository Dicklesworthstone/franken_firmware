"""Both session interfaces admit explicit compact restores through real files.

The shared parser and owner preparation are real. The service endpoint and its
worker are inert here; this module does not open a control socket or renderer.
"""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import sys
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))

import session
import session_checkpoint as checkpoint
import session_server
from session_imports import LocalSourceImporter
from wave_source import read_wave
import test_session as owner_fixture
import test_session_compact_restore as storage_fixture


class CompactRestoreCLITests(unittest.TestCase):
    def setUp(self):
        self.fixture = storage_fixture.CompactRestoreTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.directory, self.old, self.new = (
            self.fixture.directory, self.fixture.old, self.fixture.new)
        self.binary = self.directory / "no-renderer"
        self.binary.write_text("#!/bin/sh\nexit 99\n")
        self.binary.chmod(0o700)
        self.play = mock.Mock(side_effect=AssertionError("unexpected renderer start"))

    def save(self, *, empty=False):
        self.fixture.inventory(4, groups=[[0, 1], [2, 3]], queued=() if empty else (3,))
        self.fixture.with_catalog()
        self.fixture.state["selection"]["room_ids"] = [701]
        self.fixture.save()
        return self.fixture.state

    def argv(self, *extra, directory=None):
        return ["--binary", str(self.binary), "--restore-session", str(self.old),
                "--output-dir", str(directory or self.new), *extra]

    def owner(self, tracks, options):
        return session.Session(self.binary, self.new, tracks, options,
                               owner_fixture.Input([]), owner_fixture.Output(),
                               owner_fixture.Signals(), play=self.play)

    def test_opted_restore_constructs_paused_owner_with_fresh_budget_and_saved_intent(self):
        original = self.save()
        before = self.fixture.saved_bytes()
        callback = mock.Mock()
        args = session.argument_parser().parse_args(self.argv("--compact-restore"))
        self.assertIs(args.compact_restore, True)
        with mock.patch.object(checkpoint, "restore_checkpoint", wraps=checkpoint.restore_checkpoint) as restore:
            tracks, options = session.prepare_arguments(args, checkpoint=callback)
        restore.assert_called_once_with(self.old, self.new, checkpoint=callback, compact=True)
        self.assertGreater(callback.call_count, 0)
        expected_cost = sum(path.stat().st_size for path in self.fixture.paths[2:])
        self.assertEqual(options["_import_options"], {
            "source_bytes": expected_cost, "canonical_bytes": 0, "decoder_binary": None})
        self.assertEqual(options["_restored_state"]["programs"], [[0, 1]])
        for index, track in enumerate(tracks, 2):
            self.assertEqual((track.path, track.start_frame, track.frames),
                             (self.new / f"source-{index - 2:03}.wav", 37, 257 + index))
            self.assertEqual(track.source_sha256, original["tracks"][index]["source_sha256"])
            self.assertEqual(read_wave(track.path, start_frame=track.start_frame,
                                       frame_count=track.frames).pcm,
                             self.fixture.pcm[index][37 * 4:(37 + track.frames) * 4])

        owner = self.owner(tracks, options)
        state = owner.snapshot()
        self.assertEqual((state["state"], state["repeat"], state["sources"], state["track"], state["frame"]),
                         ("paused", "program", 2, 1, 113))
        expected_queue = {**original["queue"], "track_count": 2,
                          "entries": [{**row, "track": 1} for row in original["queue"]["entries"]]}
        self.assertEqual(owner.queue.export_state(), expected_queue)
        self.assertEqual((state["failure_count"], state["last_failure"], state["previous_exit_code"]),
                         (2, original["history"]["last_failure"], 0))
        self.assertEqual((state["group"]["id"], state["group"]["members"]),
                         ("solo", [{"id": 701, "profile": "prepared"}]))
        self.assertEqual(owner.mixer.export_state(), original["mix"])
        owner.mixer.select_members((19, 701))
        self.assertTrue(owner.mixer.metadata()["members"]["19"]["muted"])
        self.assertEqual(owner.mixer.metadata()["members"]["701"]["gain_percent"], 38)
        self.assertIsInstance(owner.importer, LocalSourceImporter)
        self.assertEqual((owner.importer.source_bytes, owner.importer.canonical_bytes), (expected_cost, 0))
        self.assertFalse(owner.want_play)
        self.assertEqual(self.fixture.saved_bytes(), before)
        self.play.assert_not_called()

    def test_ordinary_restore_omits_opt_in_keyword_and_preserves_all_lifetime_charges(self):
        original = self.save()
        args = session.argument_parser().parse_args(self.argv())
        self.assertIs(args.compact_restore, False)
        with mock.patch.object(checkpoint, "restore_checkpoint", wraps=checkpoint.restore_checkpoint) as restore:
            tracks, options = session.prepare_arguments(args)
        restore.assert_called_once_with(self.old, self.new, checkpoint=None)
        self.assertEqual(len(tracks), 4)
        self.assertEqual(options["_restored_state"]["queue"], original["queue"])
        self.assertEqual(options["_import_options"], {**original["storage"], "decoder_binary": None})

    def test_non_checkpoint_sources_reject_before_binary_or_destination_admission(self):
        parser = session.argument_parser()
        for kind in ("--input", "--program", "--playlist", "--empty"):
            with self.subTest(source=kind):
                target = self.directory / kind.removeprefix("--")
                source = [kind] if kind == "--empty" else [kind, str(self.directory / "missing-source")]
                args = parser.parse_args(["--binary", str(self.directory / "missing-binary"),
                                          "--output-dir", str(target), "--compact-restore", *source])
                with mock.patch.object(checkpoint, "restore_checkpoint") as restore:
                    with self.assertRaises(session.SessionError) as caught:
                        session.prepare_arguments(args)
                self.assertEqual(caught.exception.code, "compact_restore_requires_checkpoint")
                restore.assert_not_called()
                self.assertFalse(target.exists())

    def test_compact_restore_keeps_saved_configuration_authoritative(self):
        self.save()
        for extra in (("--frames", "100"), ("--members", "2"), ("--decode",)):
            with self.subTest(arguments=extra):
                args = session.argument_parser().parse_args(self.argv("--compact-restore", *extra))
                with mock.patch.object(checkpoint, "restore_checkpoint") as restore:
                    with self.assertRaises(session.SessionError) as caught:
                        session.prepare_arguments(args)
                self.assertEqual(caught.exception.code, "checkpoint_has_own_configuration")
                restore.assert_not_called()
                self.assertFalse(self.new.exists())

    def test_empty_queue_restores_without_retired_media_and_can_create_empty_owner(self):
        original = self.save(empty=True)
        for path in self.fixture.paths:
            path.rename(path.with_suffix(".offline"))
        before = self.fixture.saved_bytes()
        args = session.argument_parser().parse_args(self.argv("--compact-restore"))
        tracks, options = session.prepare_arguments(args)
        self.assertEqual(tracks, ())
        self.assertEqual(options["_import_options"], {
            "source_bytes": 0, "canonical_bytes": 0, "decoder_binary": None})
        owner = self.owner(tracks, options)
        self.assertEqual(owner.queue.export_state(), {**original["queue"], "track_count": 0})
        self.assertEqual(owner.programs.export_state(), [])
        self.assertEqual(owner.mixer.export_state(), original["mix"])
        state = owner.snapshot()
        self.assertEqual((state["state"], state["sources"], state["repeat"], state["frame"]),
                         ("paused", 0, "program", None))
        self.assertEqual((owner.importer.source_bytes, owner.importer.canonical_bytes), (0, 0))
        self.assertEqual(self.fixture.saved_bytes(), before)
        self.play.assert_not_called()

    def test_service_shared_arguments_reach_actual_paused_owner_without_socket(self):
        original = self.save()
        expected_cost = sum(path.stat().st_size for path in self.fixture.paths[2:])
        control = mock.Mock(incarnation="31" * 16)
        control.read.return_value = session.EOF
        importer = mock.Mock()
        output, errors = io.StringIO(), io.StringIO()
        with mock.patch.object(session_server, "SocketControl", return_value=control) as endpoint, \
                mock.patch.object(session_server, "SourceImportWorker", return_value=importer) as worker, \
                mock.patch.object(session.group, "play", self.play), \
                redirect_stdout(output), redirect_stderr(errors):
            result = session_server.main(self.argv("--compact-restore"))
        self.assertEqual((result, errors.getvalue()), (0, ""))
        self.assertEqual(json.loads(output.getvalue())["event"], "service_ready")
        self.assertEqual(worker.call_args.args, (self.new,))
        self.assertEqual(worker.call_args.kwargs["source_bytes"], expected_cost)
        self.assertEqual(worker.call_args.kwargs["canonical_bytes"], 0)
        ready = next(call.args[0] for call in control.emit.call_args_list if call.args[0]["event"] == "ready")
        self.assertEqual((ready["state"], ready["tracks"], ready["repeat"], ready["track"], ready["frame"]),
                         ("paused", 2, "program", 1, 113))
        self.assertEqual(ready["entry"], original["queue"]["current_entry"])
        self.assertEqual(endpoint.call_args.kwargs["sources"](0, None)["source_revision"], 2)
        importer.close.assert_called_once_with()
        control.close.assert_called_once_with()
        self.play.assert_not_called()


if __name__ == "__main__":
    unittest.main()
