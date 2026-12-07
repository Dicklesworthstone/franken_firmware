"""Interactive owner invariants, snapshot custody and bounded command framing.

These tests inject group STOP observations; subprocess transport coverage lives
alongside them. The injected cursor is never calculated from a wall clock.
"""
from collections import deque
import hashlib
import json
import os
from pathlib import Path
import signal
import struct
import sys
import tempfile
import unittest
import wave
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
import session
from cancellation import PlaybackCancelled


def command(seq, kind, **extra):
    return {"seq": seq, "command": kind, **extra}


class Input:
    def __init__(self, rows):
        self.rows = deque(rows)

    def read(self):
        return self.rows.popleft() if self.rows else session.EOF

    def wait(self):
        pass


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


class Playback:
    """The owner sees only completed starts and independent terminal STOP facts."""
    def __init__(self, stops):
        self.stops, self.calls, self.order = deque(stops), [], []

    def __call__(self, binary, source, members, directory, **options):
        self.calls.append((source, options["wav_start_frame"], options["wav_frames"], options))
        self.order.append("start")
        options["on_started"]({"event": "started", "stream_id": len(self.calls), "epoch": 1,
                               "frames": options["wav_frames"], "anchor_ns": 123456789,
                               "members": [{"id": 19, "profile": "prepared"}]})
        outcome = self.stops.popleft()
        if outcome == "complete":
            self.order.append("complete")
            return {"frames": options["wav_frames"]}
        try:
            for _ in range(100):
                options["cancellation"].check()
            raise AssertionError("owner did not request transition")
        except PlaybackCancelled as error:
            self.order.append("observed_stop")
            options["cancellation"].suspend()
            # More checkpoints during cleanup must not consume another command.
            options["cancellation"].check()
            if outcome == "missing":
                raise
            if outcome == "unconfirmed":
                error.report = {"stop_confirmed": False}
            else:
                error.report = {"stop_confirmed": True, "resume_position": {
                    "status": "exact" if type(outcome) is int else "unknown",
                    "source_frame": outcome if type(outcome) is int else None,
                    "reason": "clean_prepared_prefix" if type(outcome) is int else "member_position_unknown"}}
            raise


class SessionTests(unittest.TestCase):
    def run_owner(self, commands, stops, *, tracks=None):
        tracks = tracks or (session.Track(Path("source.wav"), 37, 1000),)
        output, playback = Output(), Playback(stops)
        owner = session.Session(Path("speaker"), Path("attempts"), tracks, {},
                                Input(commands), output, Signals(), play=playback)
        result = owner.run()
        return result, output.rows, playback, owner

    def test_pause_resume_uses_observed_prefix_and_waits_for_stop_before_replacement(self):
        result, events, playback, _ = self.run_owner(
            [command(1, "play"), command(2, "pause"), command(3, "resume"), command(4, "stop")],
            [257, 100])
        self.assertEqual(result, 0)
        self.assertEqual([(start, frames) for _, start, frames, _ in playback.calls], [(37, 1000), (294, 743)])
        self.assertEqual(playback.order, ["start", "observed_stop", "start", "observed_stop"])
        paused = next(row for row in events if row.get("seq") == 2 and row["event"] == "completed")
        self.assertEqual((paused["state"], paused["frame"], paused["resume_available"]), ("paused", 257, True))
        self.assertTrue(paused["stop_confirmed"])
        self.assertEqual([row["stream_id"] for row in events if row["event"] == "started"], [1, 2])

    def test_seek_while_playing_replaces_after_stop_and_uses_absolute_excerpt_position(self):
        result, events, playback, _ = self.run_owner(
            [command(1, "play"), command(2, "seek", frame=800), command(3, "stop")], ["unknown", 20])
        self.assertEqual(result, 0)
        self.assertEqual([(start, frames) for _, start, frames, _ in playback.calls], [(37, 1000), (837, 200)])
        self.assertEqual(playback.order, ["start", "observed_stop", "start", "observed_stop"])
        self.assertTrue(any(row["event"] == "completed" and row.get("seq") == 2
                            and row["state"] == "playing" for row in events))

    def test_unknown_cursor_blocks_resume_until_explicit_seek(self):
        result, events, playback, _ = self.run_owner(
            [command(1, "play"), command(2, "pause"), command(3, "resume"),
             command(4, "seek", frame=700), command(5, "play"), command(6, "stop")], ["unknown", 0])
        self.assertEqual(result, 0)
        paused = next(row for row in events if row["event"] == "completed" and row.get("seq") == 2)
        self.assertIsNone(paused["frame"])
        self.assertFalse(paused["resume_available"])
        self.assertIn({"event": "rejected", "seq": 3, "reason": "resume_position_unknown"}, events)
        self.assertEqual(playback.calls[1][1:3], (737, 300))

    def test_unknown_or_missing_stop_never_launches_successor(self):
        for stop in ("unconfirmed", "missing"):
            with self.subTest(stop=stop):
                result, events, playback, _ = self.run_owner(
                    [command(1, "play"), command(2, "seek", frame=800), command(3, "play")], [stop])
                self.assertEqual(result, 1)
                self.assertEqual(len(playback.calls), 1)
                self.assertEqual(events[-1], {"event": "failed", "repeat": "off",
                                              "reason": "stop_unconfirmed", "stop_confirmed": False})

    def test_next_and_previous_preserve_offsets_and_fence_every_attempt(self):
        tracks = (session.Track(Path("first.wav"), 37, 1000), session.Track(Path("second.wav"), 29, 900))
        result, events, playback, _ = self.run_owner(
            [command(1, "play"), command(2, "next"), command(3, "previous"), command(4, "stop")],
            ["unknown", 256, 256], tracks=tracks)
        self.assertEqual(result, 0)
        self.assertEqual([(source.name, start, frames) for source, start, frames, _ in playback.calls],
                         [("first.wav", 37, 1000), ("second.wav", 29, 900), ("first.wav", 37, 1000)])
        self.assertEqual(playback.order, ["start", "observed_stop"] * 3)

    def test_duplicate_next_cannot_skip_two_tracks(self):
        tracks = tuple(session.Track(Path(f"{index}.wav"), 0, 100) for index in range(3))
        result, events, playback, _ = self.run_owner(
            [command(1, "play"), command(2, "next"), command(2, "next"), command(3, "stop")],
            [0, 0], tracks=tracks)
        self.assertEqual(result, 0)
        self.assertEqual([path.name for path, *_ in playback.calls], ["0.wav", "1.wav"])
        replay = next(row for row in events if row.get("seq") == 2 and row.get("replayed"))
        self.assertEqual((replay["event"], replay["command"], replay["state"]),
                         ("completed", "next", "playing"))

    def test_natural_end_advances_only_after_completed_run(self):
        tracks = (session.Track(Path("first.wav"), 37, 1000), session.Track(Path("second.wav"), 29, 900))
        result, events, playback, _ = self.run_owner([command(1, "play"), command(2, "stop")],
                                                    ["complete", "complete"], tracks=tracks)
        self.assertEqual(result, 0)
        self.assertEqual(playback.order, ["start", "complete", "start", "complete"])
        self.assertEqual([row["track"] for row in events if row["event"] == "track_completed"], [0, 1])
        self.assertEqual(sum(row["event"] == "queue_ended" for row in events), 1)

    def test_input_eof_stops_active_group_without_a_new_start(self):
        result, events, playback, _ = self.run_owner([command(1, "play")], [256])
        self.assertEqual(result, 0)
        self.assertEqual(playback.order, ["start", "observed_stop"])
        self.assertEqual(events[-1], {"event": "stopped", "repeat": "off", "stop_confirmed": True, "reason": "eof"})

    def test_malformed_commands_and_out_of_range_seek_never_mutate_queue(self):
        values = [None, True, [], {"seq": 1, "command": []}, command(2, "seek", frame=True),
                  command(3, "seek", frame=1001), command(4, "resume", frame=1), command(5, "stop")]
        result, events, playback, _ = self.run_owner(values, [])
        self.assertEqual(result, 0)
        self.assertFalse(playback.calls)
        self.assertEqual(sum(row["event"] == "rejected" for row in events), 6)

    def test_status_never_invents_a_current_playback_position(self):
        result, events, _, _ = self.run_owner(
            [command(1, "play"), command(2, "status"), command(3, "stop")], [0])
        self.assertEqual(result, 0)
        status = next(row for row in events if row["event"] == "completed" and row.get("seq") == 2)
        self.assertIsNone(status["frame"])
        self.assertFalse(status["resume_available"])

    def test_eof_json_cannot_impersonate_pipe_closure(self):
        result, events, playback, _ = self.run_owner(
            [{"command": "eof"}, command(1, "play"), command(2, "stop")], [0])
        self.assertEqual(result, 0)
        self.assertEqual(len(playback.calls), 1)
        self.assertEqual(events[1], {"event": "rejected", "seq": None, "reason": "invalid_command"})


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def wav(self, name="program.wav", frames=1000):
        path = self.root / name
        data = b"".join(struct.pack("<hh", index, -index) for index in range(frames))
        with wave.open(str(path), "wb") as output:
            output.setparams((2, 2, 48000, 0, "NONE", ""))
            output.writeframes(data)
        return path, data

    def test_source_and_room_catalog_are_snapshotted_before_playback(self):
        source, pcm = self.wav()
        catalog = self.root / "rooms.json"
        catalog.write_text(json.dumps({"schema": "ffw.room-catalog.v1", "rooms": [
            {"id": 19, "label": "A", "profile": "prepared"},
            {"id": 701, "label": "B", "profile": "prepared"}],
            "groups": [{"id": "pair", "label": "Pair", "rooms": [701, 19]}]}))
        directory = self.root / "session"
        tracks, options = session.prepare(directory, (session.Track(source, 37, 500),),
                                           room_catalog=catalog, group_id="pair")
        source.write_bytes(b"replaced")
        catalog.write_text("{}")
        clip = session.read_wave(tracks[0].path, start_frame=37, frame_count=500)
        self.assertEqual(clip.pcm, pcm[37 * 4:537 * 4])
        self.assertEqual(tracks[0].pcm_sha256, hashlib.sha256(clip.pcm).hexdigest())
        selected = session.read_group(options["room_catalog"], "pair")
        self.assertEqual([room.id for room in selected.rooms], [19, 701])
        text = (directory / "session.json").read_text()
        self.assertNotIn(str(source), text)
        self.assertNotIn(str(catalog), text)

    def test_playlist_queue_has_per_track_not_aggregate_receiver_limit(self):
        path = self.root / "queue.json"
        path.write_text(json.dumps({"schema": "ffw.playlist.v1", "tracks": [
            {"path": "one.wav", "frames": session.MAX_FRAMES},
            {"path": "two.wav", "frames": session.MAX_FRAMES}]}))
        tracks = session.read_queue(path)
        self.assertEqual(len(tracks), 2)
        self.assertEqual(tracks[0].path, self.root / "one.wav")

    def test_rejects_scheduled_mix_before_receiver_work(self):
        path, _ = self.wav()
        mix = self.root / "mix.json"
        mix.write_text(json.dumps({"schema": "ffw.playback-mix.v1", "events": [
            {"at_frame": 50, "ramp_frames": 10, "master": {"gain_percent": 20}}]}))
        with self.assertRaisesRegex(session.SessionError, "scheduled_mix"):
            session.prepare(self.root / "session", (session.Track(path, 0, 1000),), mix_path=mix)

    def test_bad_later_source_prevents_entire_queue_admission(self):
        good, _ = self.wav()
        bad = self.root / "bad.wav"
        bad.write_bytes(b"not a WAV")
        with self.assertRaises(ValueError):
            session.prepare(self.root / "session", (session.Track(good, 0, 10), session.Track(bad, 0, 10)))
        self.assertFalse((self.root / "session/session.json").exists())
        self.assertFalse(list((self.root / "session").glob("attempt-*")))

    def test_changed_source_between_pause_and_resume_cannot_start_a_successor(self):
        path, _ = self.wav()
        directory = self.root / "session"
        tracks, options = session.prepare(directory, (session.Track(path, 0, 1000),))
        playback, events = Playback([256]), Output()

        def mutate_after_stop(*args, **kwargs):
            try:
                return playback(*args, **kwargs)
            except PlaybackCancelled:
                tracks[0].path.chmod(0o600)
                tracks[0].path.write_bytes(b"a different program")
                raise

        owner = session.Session(Path("speaker"), directory, tracks, options,
                                Input([command(1, "play"), command(2, "pause"), command(3, "resume")]),
                                events, Signals(), play=mutate_after_stop)
        self.assertEqual(owner.run(), 1)
        self.assertEqual(len(playback.calls), 1)
        self.assertEqual(events.rows[-1]["reason"], "snapshot_changed")

    def test_changed_frozen_mix_is_rejected_before_an_attempt(self):
        path, _ = self.wav()
        mix = self.root / "mix.json"
        mix.write_text(json.dumps({"schema": "ffw.playback-mix.v1", "master": {"gain_percent": 20}}))
        directory = self.root / "session"
        tracks, options = session.prepare(directory, (session.Track(path, 0, 1000),), mix_path=mix)
        options["mix_path"].chmod(0o600)
        options["mix_path"].write_text(json.dumps({"schema": "ffw.playback-mix.v1", "master": {"gain_percent": 100}}))
        playback, events = Playback([]), Output()
        owner = session.Session(Path("speaker"), directory, tracks, options,
                                Input([command(1, "play")]), events, Signals(), play=playback)
        self.assertEqual(owner.run(), 1)
        self.assertFalse(playback.calls)
        self.assertEqual(events.rows[-1]["reason"], "snapshot_changed")

    def test_changed_frozen_catalog_is_rejected_before_an_attempt(self):
        path, _ = self.wav()
        catalog = self.root / "rooms.json"
        value = {"schema": "ffw.room-catalog.v1", "rooms": [
            {"id": 19, "label": "A", "profile": "prepared"}],
            "groups": [{"id": "room", "label": "Room", "rooms": [19]}]}
        catalog.write_text(json.dumps(value))
        directory = self.root / "session"
        tracks, options = session.prepare(directory, (session.Track(path, 0, 1000),),
                                           room_catalog=catalog, group_id="room")
        options["room_catalog"].chmod(0o600)
        value["rooms"][0]["label"] = "A changed label"
        options["room_catalog"].write_text(json.dumps(value))
        playback, events = Playback([]), Output()
        owner = session.Session(Path("speaker"), directory, tracks, options,
                                Input([command(1, "play")]), events, Signals(), play=playback)
        self.assertEqual(owner.run(), 1)
        self.assertFalse(playback.calls)
        self.assertEqual(events.rows[-1]["reason"], "snapshot_changed")


class FramingTests(unittest.TestCase):
    def setUp(self):
        self.reader, self.writer = os.pipe()
        self.addCleanup(os.close, self.reader)
        self.addCleanup(os.close, self.writer)
        self.commands = session.Commands(self.reader)
        self.addCleanup(self.commands.close)

    def test_partial_json_never_blocks_and_newline_completes_it(self):
        os.write(self.writer, b'{"seq":1,"command":')
        self.assertIsNone(self.commands.read())
        os.write(self.writer, b'"pause"}\n')
        self.assertEqual(self.commands.read(), command(1, "pause"))

    def test_partial_line_waits_for_readiness_instead_of_spinning(self):
        os.write(self.writer, b'{"seq":1')
        self.assertIsNone(self.commands.read())
        with mock.patch.object(session.select, "select", return_value=([], [], [])) as ready:
            self.commands.wait()
        ready.assert_called_once_with([self.reader], [], [], 0.05)

    def test_json_null_is_an_invalid_record_not_a_missing_record(self):
        os.write(self.writer, b"null\n")
        with self.assertRaisesRegex(session.SessionError, "invalid_command"):
            self.commands.read()

    def test_oversized_command_is_discarded_then_next_record_survives(self):
        os.write(self.writer, b"x" * (session.MAX_COMMAND_BYTES + 1))
        with self.assertRaisesRegex(session.SessionError, "oversized"):
            self.commands.read()
        os.write(self.writer, b'\n{"seq":2,"command":"stop"}\n')
        self.assertIsNone(self.commands.read())
        self.assertEqual(self.commands.read(), command(2, "stop"))

    def test_duplicate_fields_are_rejected_before_sequence_evaluation(self):
        os.write(self.writer, b'{"seq":1,"seq":2,"command":"next"}\n')
        with self.assertRaises(session.SessionError):
            self.commands.read()


if __name__ == "__main__":
    unittest.main()
