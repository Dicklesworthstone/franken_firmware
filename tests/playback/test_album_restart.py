"""Restart only after confirmed stops, at the first incomplete capture window."""
import hashlib
import json
import os
from pathlib import Path
import signal
import struct
import sys
import threading
import unittest
from unittest.mock import patch
import wave

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))
import album
from cancellation import Cancellation, PlaybackCancelled
import continuous
import group
import test_wave_group as fixtures


class AlbumRestartTests(unittest.TestCase):
    def setUp(self):
        fixtures.WaveGroupTests.setUp(self)
        self.enterContext(patch.object(album, "SEGMENT_FRAMES", 24_000))
        self.manifest = self.directory / "album.json"
        self.mix = self.directory / "mix.json"
        self.failed = self.directory / "failed"
        self.restart = self.failed / "restart.json"
        self.songs = [self.directory / name for name in ("first.wav", "second.wav")]
        # The second song begins 13 frames before the receiver boundary. Use
        # exact multiples of 64 to make every sample of the fade independent
        # of the renderer's quantization and rounding implementation.
        self.tail = b"".join(struct.pack("<hh", 64 * i, -64 * (i + 1)) for i in range(1, 271))
        for path, pcm in zip(self.songs, (struct.pack("<hh", 640, -1280) * 23_987, self.tail)):
            with wave.open(str(path), "wb") as writer:
                writer.setparams((2, 2, 48_000, 0, "NONE", ""))
                writer.writeframes(pcm)
        self.manifest.write_text(json.dumps({"schema": "ffw.program-playlist.v1",
                                             "tracks": [{"path": song.name} for song in self.songs]}))
        self.mix.write_text(json.dumps({"schema": "ffw.playback-mix.v1", "active_rooms": [1],
                                        "events": [{"at_frame": 23_968, "ramp_frames": 64,
                                                    "active_rooms": [2]}]}))

    def interrupt(self, confirmed=True, *, preflight=False, **settings):
        first_done = threading.Event()
        play = group.play

        def stop_second(binary, source, members, directory, **options):
            if directory.name == "segment-0000":
                result = play(binary, source, members, directory, **options)
                first_done.set()
                return result
            self.assertEqual(directory.name, "segment-0001")
            self.assertTrue(first_done.wait(10), "first capture did not complete")
            if preflight:
                with patch.object(group, "read_wave", side_effect=ValueError("source unavailable")):
                    return play(binary, source, members, directory, **options)
            error = ValueError("second transport interrupted")
            error.failure_report = {
                "stop_confirmed": confirmed, "started_members": [1, 2],
                "stopped_members": [1, 2] if confirmed else [1], "completed_members": [],
                "member_errors": {} if confirmed else {"2": "stop_deadline"}}
            raise error

        with patch.object(group, "play", side_effect=stop_second), self.assertRaises(ValueError):
            continuous.play_program(self.receiver, None, self.failed, album_path=self.manifest,
                                    mix_path=self.mix, signals=Cancellation(), **settings)
        self.assertTrue(first_done.is_set())
        self.assertFalse((self.failed / "audio").exists())
        self.assertEqual(self.restart.exists(), confirmed)

    def resume(self, name, **options):
        return continuous.play_program(self.receiver, None, self.directory / name,
                                       album_path=self.manifest, restart_path=self.restart,
                                       signals=Cancellation(), **options)

    def check_audio(self, directory, start):
        original = struct.pack("<hh", 640, -1280) * 23_987 + self.tail
        remaining = 24_257 - start
        for room in (1, 2):
            expected = bytearray()
            samples = struct.iter_unpack("<hh", original[start * 4:])
            for frame, (left, right) in enumerate(samples, start):
                incoming = max(0, min(64, frame - 23_968))
                gain = incoming if room == 2 else 64 - incoming
                expected.extend(struct.pack("<hh", left * gain // 64, right * gain // 64))
            with wave.open(str(self.directory / directory / f"audio/member-{room}.wav"), "rb") as reader:
                self.assertEqual(reader.getnframes(), remaining)
                self.assertEqual(reader.readframes(remaining + 1), expected)

    def test_replays_incomplete_window_from_original_song_offset_and_ramp_phase(self):
        self.interrupt()
        result = self.resume("resumed")
        self.assertEqual(result["restart_frame"], 24_000)
        self.assertEqual(result["playlist"]["first_song"], 2)
        self.assertEqual(result["playlist"]["first_song_offset_frames"], 13)
        self.check_audio("resumed", 24_000)

    def pipe(self):
        reader, writer = os.pipe()
        self.addCleanup(os.close, reader)
        self.addCleanup(os.close, writer)
        return reader, writer

    def test_restart_restores_live_edits_and_song_range_on_original_timeline(self):
        control, commands = self.pipe()
        os.write(commands, b'{"seq":3,"ramp_frames":1,"master":{"muted":true}}\n')
        self.interrupt(start_song=1, end_song=2, song_offset_frames=5, mix_control_fd=control)
        reader, progress = self.pipe()
        result = self.resume("live", mix_control_fd=control, progress_fd=progress)
        self.assertEqual(result["frames"], 252)
        self.assertEqual(result["mix_control"]["applied"], [])
        self.assertEqual(result["mix"]["events"][0]["master"], {"muted": True})
        for member in (1, 2):
            with wave.open(str(self.directory / f"live/audio/member-{member}.wav"), "rb") as wav:
                self.assertEqual(wav.readframes(253), bytes(252 * 4))
        os.set_blocking(reader, False)
        events = [json.loads(line) for line in os.read(reader, 65536).splitlines()]
        self.assertEqual([(e["song"], e["frame_in_song"]) for e in (events[0], events[-1])],
                         [(2, 18), (2, 270)])

    def test_same_length_replacement_or_changed_members_refused_before_any_receiver(self):
        self.interrupt()
        with patch.object(group, "play") as play:
            with self.assertRaises(ValueError):
                self.resume("changed-members", members=1)
            with self.assertRaises(ValueError):
                self.resume("new-mix", mix_path=self.mix)
            with self.assertRaises(ValueError):
                self.resume("new-range", start_song=2)
            for index, song in enumerate(self.songs):
                # Both already verified samples and the remaining source bind
                # the restart. The manifest and every frame count stay equal.
                original = song.read_bytes()
                song.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
                with self.subTest(index=index), self.assertRaises(ValueError):
                    self.resume(f"changed-{index}")
                song.write_bytes(original)
            data = json.loads(self.restart.read_text())
            data["next_window"] = 0
            self.restart.write_text(json.dumps(data))
            with self.assertRaises(ValueError):
                self.resume("edited")
            play.assert_not_called()

    def test_one_unconfirmed_room_prevents_restart_even_after_a_complete_window(self):
        self.interrupt(confirmed=False)

    def test_preflight_failure_does_not_erase_previous_verified_position(self):
        self.interrupt(preflight=True)
        self.assertEqual(json.loads(self.restart.read_text())["next_window"], 1)
        self.assertFalse((self.failed / "segment-0001/failure-stop.json").exists())

    def test_legacy_mix_can_replay_but_cannot_silently_reset_the_command_sequence(self):
        self.interrupt()
        record = json.loads(self.restart.read_bytes())
        del record["last_sequence"], record["sha256"]
        encoded = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("ascii")
        record["sha256"] = hashlib.sha256(encoded).hexdigest()
        self.restart.write_text(json.dumps(record))
        control, _ = self.pipe()
        with patch.object(group, "play") as send, self.assertRaisesRegex(ValueError, "sequence"):
            self.resume("missing-seq", mix_control_fd=control)
        send.assert_not_called()
        self.resume("static")
        self.check_audio("static", 24_000)

    def test_live_delta_retry_cannot_compound_across_restart_without_pipe_and_export_failure(self):
        self.mix.write_text(json.dumps({"schema": "ffw.playback-mix.v1"}))
        with wave.open(str(self.songs[1]), "wb") as writer:
            writer.setparams((2, 2, 48_000, 0, "NONE", ""))
            writer.writeframes(self.tail * 3)
        control, commands = self.pipe()
        halve = b'{"seq":3,"ramp_frames":1,"master":{"gain_delta_percent":-50}}\n'
        os.write(commands, halve)
        self.interrupt(mix_control_fd=control)
        self.assertEqual(json.loads(self.restart.read_text())["last_sequence"], 3)

        # All receivers have exited, but the new suffix has not been verified.
        with patch.object(group, "export_member", side_effect=OSError("export failed")):
            with self.assertRaisesRegex(OSError, "export failed"):
                self.resume("without-pipe")
        self.assertFalse((self.directory / "without-pipe/audio").exists())
        self.restart = self.directory / "without-pipe/restart.json"
        self.assertEqual(json.loads(self.restart.read_text())["last_sequence"], 3)
        os.write(commands, halve + b'{"seq":4,"ramp_frames":1,"master":{"gain_delta_percent":50}}\n')
        result = self.resume("recovered", mix_control_fd=control)
        self.assertEqual(result["mix_control"]["rejected"], {"stale_sequence": 1})
        self.assertEqual(result["mix_control"]["applied"], [{"seq": 4, "at_frame": 24_256}])
        original = (self.tail * 3)[13 * 4:]
        expected = b"".join(struct.pack("<hh", left // 2, right // 2)
                            for left, right in struct.iter_unpack("<hh", original[:257 * 4]))
        expected += original[257 * 4:]
        for member in (1, 2):
            with wave.open(str(self.directory / f"recovered/audio/member-{member}.wav"), "rb") as wav:
                self.assertEqual(wav.readframes(1000), expected)

    def test_cancel_after_receiver_credit_restarts_whole_album_with_original_fade(self):
        play = group.play
        signals = Cancellation()
        credited = []

        def observe(binary, source, members, directory, **options):
            if directory.name == "segment-0000":
                def cancel(frames):
                    if not credited:
                        credited.append(frames)
                        signals._record(signal.SIGTERM, None)

                options["on_progress"] = cancel
            return play(binary, source, members, directory, **options)

        # Trigger the normal cancellation handler on actual group credit,
        # without timing sleeps or substituting receiver shutdown evidence.
        with patch.object(group, "play", side_effect=observe), self.assertRaises(PlaybackCancelled):
            continuous.play_program(self.receiver, None, self.failed, album_path=self.manifest,
                                    mix_path=self.mix, signals=signals)
        self.assertTrue(0 < credited[0] < 24_000)
        report = json.loads((self.failed / "segment-0000/cancellation.json").read_text())
        self.assertTrue(report["stop_confirmed"])
        self.assertEqual(report["stopped_members"], [1, 2])
        self.assertFalse((self.failed / "audio").exists())
        self.assertTrue(self.restart.is_file())

        # Even acknowledged partial credit cannot skip the incomplete window.
        # No mix argument is provided on restart.
        self.resume("replay")
        self.check_audio("replay", 0)


if __name__ == "__main__":
    unittest.main()
