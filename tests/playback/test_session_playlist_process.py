"""Transactional playlist selection through real owner/worker/UDP processes.

Independent peers authenticate the exact old and new PCM while synthetic
decoders expose preparation, late failure and process retirement boundaries.
These tests do not qualify physical receivers or the native service.
"""

import hashlib
import json
from pathlib import Path
import sys
import unittest
import wave

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/playback"))
import test_session_replace_process as replacement_fixture


class PlaylistProcessTests(unittest.TestCase):
    # Reuse the actual receiver and decoder gates without inheriting unrelated
    # test cases. Every command still runs through the production stdin owner.
    fixture = replacement_fixture.ProgramReplacementProcessTests
    write_wave = staticmethod(fixture.write_wave)
    setUp = fixture.setUp
    retire = fixture.retire
    send = fixture.send
    wait_event = fixture.wait_event
    stop = fixture.stop
    assert_capture = fixture.assert_capture
    new_source = fixture.new_source
    wait_path = fixture.wait_path
    assert_decoder_retired = fixture.assert_decoder_retired
    assert_original_attempt_stopped = fixture.assert_original_attempt_stopped
    complete = fixture.complete
    stop_saving = fixture.stop_saving
    restore_saving = fixture.restore_saving
    owned_worker = fixture.owned_worker
    terminal = fixture.terminal
    release_gates = fixture.release_gates
    submit = fixture.submit
    command = fixture.command
    decoder = fixture.decoder
    start_replacement_owner = fixture.start_replacement_owner
    decoder_state = fixture.decoder_state
    release_decoder = fixture.release_decoder
    assert_retired = fixture.assert_retired
    captured_old_media = fixture.captured_old_media
    stopped_old_media_waiting_acknowledgement = fixture.stopped_old_media_waiting_acknowledgement
    ended = fixture.ended

    def selection(self):
        first, first_pcm = self.new_source("first selection.wav", frames=1703)
        second, second_pcm = self.new_source("second selection.wav", frames=907)
        manifest = self.root / "selection.json"
        manifest.write_text(json.dumps({"schema": "ffw.playlist.v1", "tracks": [
            {"path": first.name, "start_frame": 13, "frames": 1000},
            {"path": second.name, "start_frame": 19, "frames": 377},
        ]}))
        return manifest, (first, second), (first_pcm[13 * 4:1013 * 4], second_pcm[19 * 4:396 * 4])

    def assert_segment_capture(self, attempt, expected):
        directory = self.run / f"attempt-{attempt:04}" / "audio"
        result = json.loads((directory / "session.json").read_text())
        self.assertEqual(result["frames"], len(expected) // 4)
        members = replacement_fixture.peer.MEMBERS
        self.assertEqual(set(result["members"]), {f"member-{member}" for member in members})
        for member in members:
            with wave.open(str(directory / f"member-{member}.wav"), "rb") as capture:
                self.assertEqual((capture.getframerate(), capture.getnchannels(), capture.getsampwidth()),
                                 (48000, 2, 2))
                self.assertEqual(capture.getnframes(), len(expected) // 4)
                self.assertEqual(capture.readframes(capture.getnframes()), expected)

    def test_whole_files_keep_program_boundaries_through_stop_exact_transport_and_restore(self):
        worker = self.start_replacement_owner(gate_capture=True, save=True)
        before = self.command("queue")["queue"]
        self.command("play")
        first, first_pcm = self.new_source("whole first.wav", frames=480000 + 257)
        second, second_pcm = self.new_source("whole second.wav", frames=377)
        manifest = self.root / "whole-selection.json"
        manifest.write_text(json.dumps({"schema": "ffw.program-playlist.v1", "tracks": [
            {"path": first.name}, {"path": second.name},
        ]}))
        expected_hash = hashlib.sha256(manifest.read_bytes()).hexdigest()
        selected = self.submit("replace_playlist", path=str(manifest), decode=True, play=True)
        first_decoder = self.decoder_state(2)
        for original in (first, second, manifest):
            original.rename(original.with_suffix(original.suffix + ".offline"))
        self.release_decoder(2)
        second_decoder = self.decoder_state(3)
        self.assert_retired(first_decoder)
        self.assertEqual(self.command("queue")["queue"], before)
        self.assertEqual(self.command("sources")["sources"]["source_revision"], 1)
        self.assertEqual(self.command("status")["state"], "playing")
        (self.run / "release-old-media").touch()
        self.captured_old_media()
        self.release_decoder(3)
        self.stopped_old_media_waiting_acknowledgement()
        (self.run / "release-stop").touch()
        completed = self.terminal("completed", selected)
        self.assertEqual((completed["effect"], completed["state"], completed["stop_confirmed"]),
                         ("playlist_replaced", "playing", True))
        self.assertEqual((completed["imported_tracks"], completed["imported_entries"],
                          completed["imported_programs"], completed["source_programs"]),
                         ([1, 2, 3], [2, 3, 4], [2, 4], [2, 4]))
        self.assertEqual(completed["playlist_sha256"], expected_hash)
        self.assertEqual(completed["queue_revision"], 1)
        self.assert_retired(second_decoder)
        self.assert_original_attempt_stopped()
        self.wait_event("track_completed", attempt=4, timeout=25)
        self.wait_event("queue_ended")
        self.assert_segment_capture(2, first_pcm[:480000 * 4])
        self.assert_segment_capture(3, first_pcm[480000 * 4:])
        self.assert_segment_capture(4, second_pcm)
        sources = self.command("sources")["sources"]
        self.assertEqual([row["tracks"] for row in sources["source_programs"]], [[0], [1, 2], [3]])
        self.assertEqual([row["frames"] for row in sources["source_programs"]],
                         [replacement_fixture.peer.FRAMES, 480257, 377])
        previous = self.run
        saved = self.stop_saving(self.sequence + 1)
        self.assert_decoder_retired(worker)
        self.assertEqual(saved["programs"], [[0], [1, 2], [3]])

        self.source.rename(self.root / "startup-original.offline")
        self.restore_saving(previous)
        self.sequence = 0
        restored_worker = self.owned_worker()
        self.assertEqual(self.command("sources")["sources"], sources)
        positioned = self.command("seek_program", program=2, frame=480000)
        self.assertEqual((positioned["track"], positioned["frame"], positioned["program"]), (2, 0, 2))
        self.command("play")
        self.ended(2)
        self.assert_segment_capture(1, first_pcm[480000 * 4:])
        self.assert_segment_capture(2, second_pcm)
        self.command("clear_queue")
        reused = self.command("enqueue_program", source_program=2)
        self.assertEqual(reused["imported_entries"], [5, 6])
        self.assertEqual([row["track"] for row in self.command("queue")["queue"]["entries"]], [1, 2])
        restored = self.stop_saving(self.sequence + 1)
        self.assert_decoder_retired(restored_worker)
        self.assertEqual(restored["programs"], saved["programs"])
        self.assertEqual(restored["storage"], saved["storage"])

    def test_full_queue_replacement_preserves_audio_until_stop_and_restores_both_exact_entries(self):
        worker = self.start_replacement_owner(gate_capture=True, save=True)
        for _ in range(31):
            self.command("enqueue", track=0)
        before = self.command("queue")["queue"]
        self.assertEqual((before["revision"], len(before["entries"])), (31, 32))
        original_sources = self.command("sources")["sources"]
        self.command("play")
        manifest, inputs, samples = self.selection()
        expected_hash = hashlib.sha256(manifest.read_bytes()).hexdigest()
        selected = self.submit("replace_playlist", path=str(manifest), decode=True, play=True)
        first = self.decoder_state(2)
        self.release_decoder(2)
        second = self.decoder_state(3)
        self.assert_retired(first)
        self.assertEqual(self.command("queue")["queue"], before)
        self.assertEqual(self.command("sources")["sources"], original_sources)
        self.assertEqual(self.command("status")["state"], "playing")

        # Both files were snapshotted before either decoder started; changes to
        # their original names cannot alter the in-flight batch or restoration.
        for path in inputs:
            path.rename(path.with_suffix(".unavailable"))
        manifest.rename(self.root / "selection-original-unavailable.json")
        (self.run / "release-old-media").touch()
        self.captured_old_media()
        self.release_decoder(3)
        self.stopped_old_media_waiting_acknowledgement()
        (self.run / "release-stop").touch()
        completed = self.terminal("completed", selected)
        self.assertEqual((completed["effect"], completed["state"], completed["entry"],
                          completed["queue_revision"], completed["stop_confirmed"]),
                         ("playlist_replaced", "playing", 33, 32, True))
        self.assertEqual((completed["imported_tracks"], completed["imported_entries"],
                          completed["imported_programs"], completed["source_programs"]),
                         ([1, 2], [33, 34], [33, 34], [2, 3]))
        self.assertEqual((completed["imported_frames"], completed["playlist_sha256"]),
                         (1377, expected_hash))
        self.assert_retired(second)
        self.assert_original_attempt_stopped()
        self.ended(3)
        self.assert_capture(2, samples[0])
        self.assert_capture(3, samples[1])
        sources = self.command("sources")["sources"]
        self.assertEqual(sources["source_revision"], 3)
        self.assertEqual([row["tracks"] for row in sources["source_programs"]], [[0], [1], [2]])

        previous = self.run
        saved = self.stop_saving(self.sequence + 1)
        self.assert_decoder_retired(worker)
        self.assertEqual(saved["programs"], [[0], [1], [2]])
        self.source.rename(self.root / "startup-original-unavailable.wav")
        self.catalog.rename(self.root / "catalog-original-unavailable.json")
        self.restore_saving(previous)
        self.sequence = 0
        restored_worker = self.owned_worker()
        self.assertEqual(self.command("sources")["sources"], sources)
        self.command("select_program", program=33)
        self.command("play")
        self.ended(2)
        self.assert_capture(1, samples[0])
        self.assert_capture(2, samples[1])
        restored = self.stop_saving(self.sequence + 1)
        self.assert_decoder_retired(restored_worker)
        self.assertEqual(restored["programs"], saved["programs"])
        self.assertEqual(restored["storage"], saved["storage"])

    def test_late_failure_and_cancellation_publish_no_prefix_and_leave_worker_reusable(self):
        worker = self.start_replacement_owner(gate_capture=True)
        original = self.command("queue")["queue"]
        sources = self.command("sources")["sources"]
        self.command("play")
        (self.run / "release-old-media").touch()
        self.captured_old_media()
        manifest, _, samples = self.selection()
        request = {"path": str(manifest), "decode": True, "play": True}
        failed = self.submit("replace_playlist", **request)
        first = self.decoder_state(2)
        self.release_decoder(2)
        bad = self.decoder_state(3)
        (self.root / "fail-decoder-3").touch()
        self.release_decoder(3)
        self.assertEqual(self.terminal("rejected", failed)["reason"], "decoder_exit")
        self.assert_retired(first)
        self.assert_retired(bad)
        self.assertEqual(self.command("queue")["queue"], original)
        self.assertEqual(self.command("sources")["sources"], sources)
        self.assertEqual(self.command("status")["state"], "playing")

        cancelled = self.submit("replace_playlist", **request)
        first = self.decoder_state(4)
        self.release_decoder(4)
        second = self.decoder_state(5)
        cancellation = self.command("cancel_import", import_seq=cancelled)
        self.assertEqual(cancellation["effect"], "source_import_cancelled")
        self.assertEqual(self.terminal("rejected", cancelled)["reason"], "source_import_cancelled")
        self.assert_retired(first)
        self.assert_retired(second)
        self.assertEqual(self.command("queue")["queue"], original)
        self.assertEqual(self.command("sources")["sources"], sources)
        self.assertEqual(self.command("status")["state"], "playing")
        self.captured_old_media()
        self.assertEqual(self.owned_worker(), worker)

        # The same worker can append a complete raw playlist after two failed
        # batches, while the original receiver attempt remains active.
        appended = self.command("import_playlist", path=str(manifest))
        self.assertEqual((appended["effect"], appended["state"], appended["entry"],
                          appended["queue_revision"], appended["imported_entries"]),
                         ("playlist_imported", "playing", 1, 1, [2, 3]))
        self.assertEqual(self.owned_worker(), worker)
        self.assertFalse((self.run / "attempt-0002").exists())
        self.assertEqual(self.decoder_count.read_text(), "5")
        (self.run / "release-capture").touch()
        self.ended(3)
        self.assert_capture(1, self.pcm)
        self.assert_capture(2, samples[0])
        self.assert_capture(3, samples[1])
        self.stop(self.sequence + 1)
        self.assert_decoder_retired(worker)


if __name__ == "__main__":
    unittest.main()
