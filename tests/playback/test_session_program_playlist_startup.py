"""Whole-file playlist startup, retained song identity and service restoration.

Audio transport checks use the existing independent localhost process peers;
they do not qualify a Rust renderer or physical speaker output.
"""
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import select
import shutil
import socket
import subprocess
import sys
import unittest
from unittest import mock
import wave


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))
import session
import session_imports
import session_program
import session_server
from session_playlist import PROGRAM_SCHEMA
import test_session as owner_fixture
import test_session_imports as source_fixture
import test_session_process as peer
import test_session_service_process as service


class ProgramPlaylistStartupTests(unittest.TestCase):
    retire = peer.SessionProcessTests.retire
    write_wave = staticmethod(peer.SessionProcessTests.write_wave)

    def setUp(self):
        peer.SessionProcessTests.setUp(self)
        self.pcm = source_fixture.samples(1200)
        self.write_wave(self.source, self.pcm)
        self.second = self.root / "second.wav"
        self.second_pcm = source_fixture.samples(900, 137)
        self.write_wave(self.second, self.second_pcm)
        self.manifest = self.root / "programs.json"
        self.write_manifest()

    def write_manifest(self, *, schema=PROGRAM_SCHEMA, rows=None):
        self.manifest.write_text(json.dumps({"schema": schema, "tracks": rows if rows is not None else [
            {"path": self.source.name}, {"path": self.second.name}]}))

    def arguments(self, *extra):
        return ["--binary", str(self.binary), "--program-playlist", str(self.manifest),
                "--output-dir", str(self.run), "--room-catalog", str(self.catalog),
                "--group", "selected", *extra]

    def prepare(self, *extra, checkpoint=None):
        args = session.argument_parser().parse_args(self.arguments(*extra))
        with mock.patch.object(session_program, "SEGMENT_FRAMES", 500):
            return session.prepare_arguments(args, checkpoint=checkpoint)

    def music(self, tracks):
        result = []
        for track in tracks:
            with wave.open(str(track.path), "rb") as source:
                self.assertEqual(source.getparams()[:4], (2, 2, 48000, track.frames))
                result.append(source.readframes(track.frames))
        return b"".join(result)

    def test_entire_selection_is_frozen_with_original_song_ids_and_shared_runtime_budgets(self):
        digest = hashlib.sha256(self.manifest.read_bytes()).hexdigest()
        source_cost = self.source.stat().st_size + self.second.stat().st_size
        canonical_cost = len(self.pcm) + len(self.second_pcm) + 5 * 44
        tracks, options = self.prepare()
        self.assertEqual([track.frames for track in tracks], [500, 500, 200, 500, 400])
        self.assertEqual(options["_programs"], [[0, 1, 2], [3, 4]])
        self.assertEqual(options["_import_options"], {
            "source_bytes": source_cost, "canonical_bytes": canonical_cost, "decoder_binary": None})
        inventory = json.loads((self.run / "session.json").read_text())
        self.assertEqual(inventory["playlist_sha256"], digest)
        self.assertEqual([row["source_program"] for row in inventory["tracks"]], [1, 1, 1, 4, 4])
        self.assertEqual([row["source_start_frame"] for row in inventory["tracks"]], [0, 500, 1000, 0, 500])
        self.source.write_bytes(b"external source changed")
        self.second.write_bytes(b"other external source changed")
        self.manifest.write_text("{}")
        self.assertEqual(self.music(tracks[:3]), self.pcm)
        self.assertEqual(self.music(tracks[3:]), self.second_pcm)
        owner = session.Session(self.binary, self.run, tracks, options, owner_fixture.Input([]),
                                owner_fixture.Output(), owner_fixture.Signals())
        self.assertEqual((owner.importer.source_bytes, owner.importer.canonical_bytes),
                         (source_cost, canonical_cost))
        self.assertEqual([row["source_program"] for row in owner.programs.sources()["source_programs"]], [1, 4])
        # Later imports use an independent directory while charging the startup
        # sources; a complete source pool cannot be reset by starting the worker.
        additional = self.root / "additional.wav"
        self.write_wave(additional, source_fixture.samples(100))
        with mock.patch.object(session_imports, "MAX_SOURCE_BYTES", source_cost + additional.stat().st_size - 1):
            with self.assertRaisesRegex(session_imports.SourceImportError, "snapshot_byte_limit"):
                owner.importer.prepare({"command": "import", "seq": 1, "path": str(additional),
                                        "frames": 100}, {19: "prepared", 701: "prepared"})

    def test_navigation_skips_and_seeks_whole_originals_without_starting_receivers(self):
        tracks, options = self.prepare()
        output = owner_fixture.Output()
        commands = [owner_fixture.command(1, "next_program"), owner_fixture.command(2, "previous_program"),
                    owner_fixture.command(3, "seek_program", program=4, frame=600),
                    owner_fixture.command(4, "stop")]
        with mock.patch.object(session.group, "play", side_effect=AssertionError("receiver started")):
            owner = session.Session(self.binary, self.run, tracks, options, owner_fixture.Input(commands),
                                    output, owner_fixture.Signals())
            self.assertEqual(owner.run(), 0)
        self.assertEqual((owner._result(1)["program"], owner._result(1)["entry"]), (4, 4))
        self.assertEqual((owner._result(2)["program"], owner._result(2)["entry"]), (1, 1))
        self.assertEqual((owner._result(3)["program"], owner._result(3)["entry"],
                          owner._result(3)["frame"], owner._result(3)["program_frame"]), (4, 5, 100, 600))
        self.assertEqual(owner.queue.revision, 3)

    def test_manifest_schema_is_checked_before_any_media_is_opened(self):
        self.write_manifest(schema="ffw.playlist.v1", rows=[{"path": self.source.name, "frames": 100}])
        with mock.patch.object(session_imports.playlist, "_open_sources", side_effect=AssertionError("audio opened")), \
                self.assertRaisesRegex(session.SessionError, "invalid_queue"):
            self.prepare()
        self.assertFalse((self.run / "session.json").exists())
        self.assertEqual(list((self.run / "program-playlist/imports").iterdir()), [])

    def test_excerpt_startup_still_rejects_whole_file_schema(self):
        arguments = self.arguments()
        arguments[arguments.index("--program-playlist")] = "--playlist"
        with self.assertRaisesRegex(session.SessionError, "invalid_queue"):
            session.prepare_arguments(session.argument_parser().parse_args(arguments))
        self.assertFalse(self.run.exists())

    def test_source_selection_and_excerpt_ranges_conflict_before_preparation(self):
        for flag in ("--input", "--program", "--playlist", "--restore-session", "--empty"):
            with self.subTest(flag=flag), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                session.argument_parser().parse_args(
                    self.arguments(flag, *([] if flag == "--empty" else [str(self.source)])))
        for extra in (("--frames", "100"), ("--start-frame", "1")):
            with self.subTest(extra=extra), self.assertRaisesRegex(session.SessionError, "program_has_own_ranges"):
                self.prepare(*extra)
        with self.assertRaisesRegex(session.SessionError, "explicit_decode_required"):
            self.prepare("--decoder-binary", sys.executable)
        with self.assertRaisesRegex(session.SessionError, "conflicting_program_selection"):
            session.prepare(self.run, (), program=self.source, program_playlist=self.manifest)
        self.assertFalse(self.run.exists())

    def test_aggregate_segment_and_storage_limits_never_publish_a_prefix(self):
        source_cost = self.source.stat().st_size + self.second.stat().st_size
        canonical_cost = len(self.pcm) + len(self.second_pcm) + 5 * 44
        for name, module, key, limit, reason in (
                ("segments", session, "MAX_TRACKS", 4, "program_segment_limit"),
                ("sources", session_imports, "MAX_SOURCE_BYTES", source_cost - 1, "snapshot_byte_limit"),
                ("canonical", session_imports, "MAX_CANONICAL_BYTES", canonical_cost - 1, "canonical_byte_limit")):
            self.run = self.root / name
            with self.subTest(limit=name), mock.patch.object(module, key, limit), \
                    self.assertRaisesRegex(session.SessionError, reason):
                self.prepare()
            self.assertFalse((self.run / "session.json").exists())
            self.assertEqual(list(self.run.rglob("source-*.wav")), [])

    def test_late_invalid_source_prevents_ready_inventory_and_decoding(self):
        self.second.write_bytes(b"invalid late source")
        with mock.patch.object(session_program, "prepare_program", side_effect=AssertionError("prefix prepared")), \
                self.assertRaisesRegex(session.SessionError, "invalid_wave_source"):
            self.prepare()
        self.assertFalse((self.run / "session.json").exists())
        self.assertEqual(list(self.run.rglob("source-*.wav")), [])

    def test_service_startup_and_real_worker_checkpoint_restore_whole_songs_and_settings(self):
        # Only the endpoint is inert. The shared CLI, complete source admission,
        # owner commands, worker retirement and checkpoint custody are real.
        control = mock.Mock(incarnation="71" * 16)
        control.read.side_effect = [
            owner_fixture.command(1, "mix", ramp_frames=32, master={"gain_percent": 50}),
            owner_fixture.command(2, "seek_program", program=4, frame=600),
            owner_fixture.command(3, "set_repeat", mode="program"), owner_fixture.command(4, "stop")]
        output, errors = io.StringIO(), io.StringIO()
        with mock.patch.object(session_server, "SocketControl", return_value=control) as endpoint, \
                mock.patch.object(session_program, "SEGMENT_FRAMES", 500), \
                mock.patch.object(session.group, "play", side_effect=AssertionError("renderer started")), \
                redirect_stdout(output), redirect_stderr(errors):
            code = session_server.main(self.arguments("--checkpoint-on-stop"))
        self.assertEqual((code, errors.getvalue()), (0, ""))
        self.assertEqual(json.loads(output.getvalue())["event"], "service_ready")
        self.assertEqual({call.args[0]["seq"] for call in control.emit.call_args_list
                          if call.args[0]["event"] == "completed"}, {1, 2, 3, 4})
        ready = next(call.args[0] for call in control.emit.call_args_list if call.args[0]["event"] == "ready")
        self.assertEqual((ready["state"], ready["tracks"], ready["program"], ready["frame"]), ("paused", 5, 1, 0))
        self.assertEqual([row["source_program"] for row in endpoint.call_args.kwargs["programs"](0, None)["programs"]],
                         [1, 4])
        control.close.assert_called_once_with()
        saved = json.loads((self.run / "checkpoint.json").read_text())
        self.assertEqual(saved["programs"], [[0, 1, 2], [3, 4]])
        self.assertEqual(saved["storage"], {"source_bytes": len(self.pcm) + len(self.second_pcm) + 2 * 44,
                                           "canonical_bytes": len(self.pcm) + len(self.second_pcm) + 5 * 44})
        self.assertEqual((saved["frame"], saved["queue"]["current_entry"], saved["repeat"]), (100, 5, "program"))
        self.assertEqual(saved["mix"]["plan"]["master"]["gain_percent"], 50)
        self.source.write_bytes(b"first original changed")
        self.second.write_bytes(b"second original changed")
        self.manifest.write_text("{}")
        self.catalog.write_text("{}")
        restored = self.root / "restored"
        args = session.argument_parser().parse_args(
            ["--binary", str(self.binary), "--restore-session", str(self.run), "--output-dir", str(restored)])
        tracks, options = session.prepare_arguments(args)
        owner = session.Session(self.binary, restored, tracks, options, owner_fixture.Input([]),
                                owner_fixture.Output(), owner_fixture.Signals())
        state = owner.snapshot()
        self.assertEqual((state["state"], state["entry"], state["frame"], state["program_frame"]),
                         ("paused", 5, 100, 600))
        self.assertEqual((state["group_id"], state["repeat"], state["mix"]["master"]["gain_percent"]),
                         ("selected", "program", 50))
        self.assertEqual(owner.programs.export_state(), saved["programs"])
        self.assertEqual((owner.importer.source_bytes, owner.importer.canonical_bytes),
                         (saved["storage"]["source_bytes"], saved["storage"]["canonical_bytes"]))
        self.assertEqual(self.music(tracks[:3]), self.pcm)
        self.assertEqual(self.music(tracks[3:]), self.second_pcm)
        self.assertFalse((restored / "attempt-0001").exists())

    @unittest.skipUnless(shutil.which("ffmpeg"), "requires FFmpeg")
    def test_mixed_wav_and_flac_decode_each_original_once_and_preserve_all_samples(self):
        encoded = self.root / "second.flac"
        subprocess.run(["ffmpeg", "-nostdin", "-v", "error", "-i", str(self.second),
                        "-c:a", "flac", str(encoded)], check=True, timeout=15)
        self.write_manifest(rows=[{"path": self.source.name}, {"path": encoded.name}])
        with mock.patch.object(session_program, "DecodedSource", wraps=session_program.DecodedSource) as decoder:
            tracks, options = self.prepare("--decode", "--decoder-binary", shutil.which("ffmpeg"))
        self.assertEqual(decoder.call_count, 2)
        self.assertEqual(options["_programs"], [[0, 1, 2], [3, 4]])
        self.assertEqual(self.music(tracks[:3]), self.pcm)
        self.assertEqual(self.music(tracks[3:]), self.second_pcm)
        self.assertEqual(options["_import_options"]["source_bytes"], self.source.stat().st_size + encoded.stat().st_size)


class ProgramPlaylistStartupServiceTests(unittest.TestCase):
    write_wave = staticmethod(peer.SessionProcessTests.write_wave)
    retire = peer.SessionProcessTests.retire
    failure_context = service.SessionServiceProcessTests.failure_context
    connect = service.SessionServiceProcessTests.connect
    claim = service.SessionServiceProcessTests.claim
    subscribe = service.SessionServiceProcessTests.subscribe
    controller = service.SessionServiceProcessTests.controller
    state = service.SessionServiceProcessTests.state
    submit = service.SessionServiceProcessTests.submit
    complete = service.SessionServiceProcessTests.complete
    stop = service.SessionServiceProcessTests.stop
    assert_captures = service.SessionServiceProcessTests.assert_captures

    def setUp(self):
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM):
                pass
        except PermissionError:
            self.skipTest("local sockets are unavailable in this execution environment")
        service.SessionServiceProcessTests.setUp(self)

    def start(self, source_options):
        self.process = subprocess.Popen(
            [sys.executable, str(service.SERVER), "--binary", str(self.binary), *source_options,
             "--output-dir", str(self.run), "--checkpoint-on-stop"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={**os.environ, "FFW_SESSION_PROCESS_FAULT": "no-hold"})
        self.assertTrue(select.select([self.process.stdout], [], [], 12)[0], "service startup deadline")
        line = self.process.stdout.readline()
        self.assertTrue(line, self.failure_context("service exited before ready"))
        ready = json.loads(line)
        self.assertEqual(ready["event"], "service_ready")
        self.incarnation = ready["session"]
        self.socket_path = Path(ready["socket"])

    def test_service_starts_with_whole_songs_plays_exact_audio_and_restores_settings_and_identity(self):
        first_pcm = source_fixture.samples(480257)
        second_pcm = source_fixture.samples(777, 101)
        self.write_wave(self.source, first_pcm)
        second = self.root / "second.wav"
        self.write_wave(second, second_pcm)
        manifest = self.root / "programs.json"
        manifest.write_text(json.dumps({"schema": PROGRAM_SCHEMA,
                                        "tracks": [{"path": self.source.name}, {"path": second.name}]}))
        source_bytes = self.source.stat().st_size + second.stat().st_size
        self.start(["--program-playlist", str(manifest), "--room-catalog", str(self.catalog),
                    "--group", "downstairs"])
        client = self.controller()
        self.assertEqual((self.state(client)["state"], self.state(client)["sources"]), ("paused", 3))
        programs = self.complete(client, 1, "programs")["programs"]["programs"]
        self.assertEqual([row["tracks"] for row in programs], [[0, 1], [2]])
        selected = self.complete(client, 2, "next_program")
        self.assertEqual((selected["program"], selected["entry"]), (3, 3))
        self.source.write_bytes(b"first original replaced")
        second.write_bytes(b"second original replaced")
        manifest.write_text("{}")
        self.submit(client, 3, "play")
        client.event("queue_ended")
        self.assert_captures(1, {19: second_pcm, 701: second_pcm})
        self.complete(client, 4, "mix", ramp_frames=32, master={"gain_percent": 50})
        self.complete(client, 5, "seek_program", program=1, frame=480123)
        self.complete(client, 6, "set_repeat", mode="program")
        self.stop(client, 7)
        saved = json.loads((self.run / "checkpoint.json").read_text())
        self.assertEqual(saved["programs"], [[0, 1], [2]])
        self.assertEqual(saved["storage"], {"source_bytes": source_bytes,
                                           "canonical_bytes": len(first_pcm) + len(second_pcm) + 3 * 44})
        self.assertEqual(saved["mix"]["plan"]["master"]["gain_percent"], 50)
        previous = self.run
        client.close()
        self.retire()
        self.catalog.write_text("{}")
        self.run = self.root / "restored"
        self.events = []
        self.start(["--restore-session", str(previous)])
        restored = self.controller()
        state = self.state(restored)
        self.assertEqual((state["state"], state["entry"], state["frame"], state["program_frame"]),
                         ("paused", 2, 123, 480123))
        self.assertEqual((state["group_id"], state["repeat"], state["mix"]["master"]["gain_percent"]),
                         ("downstairs", "program", 50))
        self.assertFalse((self.run / "attempt-0001").exists())
        programs = self.complete(restored, 1, "programs")["programs"]["programs"]
        self.assertEqual([row["source_program"] for row in programs], [1, 3])
        self.stop(restored, 2)
        self.assertEqual(json.loads((self.run / "checkpoint.json").read_text())["storage"], saved["storage"])


if __name__ == "__main__":
    unittest.main()
