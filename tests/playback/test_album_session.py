"""Interactive album ownership with real source views, pipes and worker threads.

Only the receiver scheduler boundary is substituted. START observations and
STOP evidence remain separate, and a gated retirement proves that a successor
cannot inherit output before its predecessor's worker has joined.
"""
from collections import deque
from copy import deepcopy
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import signal
import struct
import sys
import tempfile
from threading import Event, Thread, current_thread
import time
import unittest
from unittest import mock
import wave

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
import album
import album_session
from album_view import PreparedAlbum
from cancellation import PlaybackCancelled
from mix import SCHEMA as MIX_SCHEMA
import session
from session_mix import SessionMix
from session_sources import PreparedTrack
from wave_source import read_wave


MEMBERS = (1, 2)


class Input:
    def __init__(self):
        self.rows = deque()

    def read(self):
        return self.rows.popleft() if self.rows else None

    def wait(self):
        Event().wait(0.001)


class Output:
    def __init__(self):
        self.rows = []

    def emit(self, row):
        if len(self.rows) >= 128:
            raise AssertionError("album owner flooded its event consumer")
        self.rows.append(deepcopy(row))

    def service(self):
        pass


class Signals:
    def check(self):
        pass

    def suspend(self):
        pass


@dataclass
class Run:
    position: object = 0
    delayed_stop: bool = False
    started: Event = field(default_factory=Event)
    stopping: Event = field(default_factory=Event)
    release: Event = field(default_factory=Event)
    apply_mix: Event = field(default_factory=Event)
    mix_observed: Event = field(default_factory=Event)

    def __post_init__(self):
        if not self.delayed_stop:
            self.release.set()


class Playback:
    def __init__(self, runs):
        self.runs = deque(runs)
        self.calls = []
        self.order = []

    def __call__(self, _binary, directory, tracks, members, signals, **options):
        run = self.runs.popleft()
        number = len(self.calls) + 1
        previous_alive = bool(self.calls and self.calls[-1]["thread"].is_alive())
        call = {"tracks": tracks, "playlist": deepcopy(options["playlist"]),
                "mix": options["mix"].metadata(), "thread": current_thread(),
                "previous_alive": previous_alive,
                "pcm": b"".join(read_wave(track.path, expected_sha256=track.wav_sha256).pcm
                                  for track in tracks)}
        self.calls.append(call)
        self.order.append(("start", number))
        evidence = options["attempt"]
        evidence.begin(0)
        evidence.started(0, {"schema": "ffw.host-group-started.v1", "event": "started",
                             "stream_id": number, "epoch": 1, "anchor_ns": 1700000000000000000,
                             "frames": tracks[0].frames,
                             "members": [{"id": member, "profile": "prepared"} for member in MEMBERS]})
        # Credit deliberately exceeds the later exact STOP prefix. It must not
        # become a resume position just because it arrived before cancellation.
        evidence.credit(0, min(768, tracks[0].frames))
        run.started.set()
        deadline = time.monotonic() + 5
        while not signals.event.wait(0.005):
            if run.apply_mix.is_set():
                run.apply_mix.clear()
                options["mix"].packet(0, 256, min(256, tracks[0].frames - 256))
                run.mix_observed.set()
            if time.monotonic() > deadline:
                raise AssertionError("test owner failed to request STOP")
        run.stopping.set()
        if not run.release.wait(5):
            raise AssertionError("test did not release receiver retirement")
        error = PlaybackCancelled(signal.SIGTERM)
        exact = type(run.position) is int
        confirmed = run.position != "unconfirmed"
        error.report = {"stop_confirmed": confirmed, "frames": tracks[0].frames,
                        "started_members": list(MEMBERS),
                        "stopped_members": list(MEMBERS) if confirmed else [],
                        "completed_members": [],
                        "member_errors": {} if confirmed else {"1": "stop_unconfirmed"},
                        "sender": {"state": "stopped"},
                        "resume_position": {"status": "exact" if exact else "unknown",
                                            "source_frame": run.position if exact else None}}
        evidence.failed(0, error)
        self.order.append(("retired", number))
        raise error


class AlbumSessionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        segments = mock.patch.object(album, "SEGMENT_FRAMES", 1024)
        segments.start()
        self.addCleanup(segments.stop)
        self.pcm = b"".join(struct.pack("<hh", n - 1200, 2000 - n)
                            for n in range(2400))
        tracks = []
        for number, start in enumerate(range(0, 2400, 1024)):
            data = self.pcm[start * 4:(start + 1024) * 4]
            path = self.root / f"source-{number}.wav"
            with wave.open(str(path), "wb") as writer:
                writer.setparams((2, 2, 48000, 0, "NONE", ""))
                writer.writeframes(data)
            path.chmod(0o400)
            tracks.append(PreparedTrack(path, len(data) // 4,
                                        hashlib.sha256(path.read_bytes()).hexdigest(),
                                        hashlib.sha256(data).hexdigest()))
        self.album = PreparedAlbum(tuple(tracks), {
            "manifest_sha256": "a" * 64,
            "programs": [{"start_frame": 0, "frames": 600},
                         {"start_frame": 600, "frames": 900},
                         {"start_frame": 1500, "frames": 900}]})
        self.owners, self.runs, self.runners, self.inputs = [], [], [], []
        self.addCleanup(self.cleanup_workers)

    def cleanup_workers(self):
        for run in self.runs:
            run.release.set()
        for owner in self.owners:
            if owner.job is not None:
                owner.job.stop.event.set()
        for thread in self.runners:
            thread.join(timeout=2)
            self.assertFalse(thread.is_alive(), "owner thread leaked")
        for owner in self.owners:
            if owner.job is not None:
                owner.job.thread.join(timeout=2)
                self.assertFalse(owner.job.thread.is_alive(), "playback worker leaked")
                if owner.mix_context is not None:
                    owner.mixer.unfinished()
                    owner.mix_context.__exit__(None, None, None)
                    owner.mix_context = owner.job = None
        for commands, reader, writer in self.inputs:
            commands.close()
            os.close(reader)
            if writer is not None:
                os.close(writer)

    def owner(self):
        directory = self.root / f"owner-{len(self.owners)}"
        directory.mkdir(mode=0o700)
        mixer = SessionMix(MEMBERS, {"schema": MIX_SCHEMA})
        owner = album_session.AlbumSession(Path(sys.executable), directory, self.album,
                                           MEMBERS, None, mixer, Input(), Output(), Signals())
        self.owners.append(owner)
        return owner

    def playback(self, *runs):
        self.runs.extend(runs)
        playback = Playback(runs)
        patcher = mock.patch.object(album_session.continuous, "schedule", side_effect=playback)
        patcher.start()
        self.addCleanup(patcher.stop)
        return playback

    def issue(self, owner, sequence, kind, **fields):
        row = {"seq": sequence, "command": kind, **fields}
        owner.commands.rows.append(row)
        owner.poll()
        return row

    def pump(self, owner, condition):
        deadline = time.monotonic() + 2
        while not condition():
            owner.service_job()
            if time.monotonic() >= deadline:
                self.fail(f"owner did not reach expected state: {owner.snapshot()}; events={owner.events.rows}")
            if owner.job is not None:
                owner.job.thread.join(timeout=0.002)
        owner.service_job()

    def playing(self, owner, sequence=1, kind="play"):
        self.issue(owner, sequence, kind)
        self.pump(owner, lambda: owner.state == "playing")

    def result(self, owner, sequence):
        rows = [row for row in owner.events.rows if row.get("seq") == sequence]
        self.assertTrue(rows, f"missing result for sequence {sequence}")
        return rows[-1]

    def stop(self, owner, sequence):
        self.issue(owner, sequence, "stop")
        self.pump(owner, lambda: owner.done)
        self.assertEqual(owner.state, "stopped")
        self.assertIsNone(owner.mixer.reader)
        self.assertIsNone(owner.mixer.writer)

    def test_pause_exact_prefix_then_resume_reuses_the_correct_pcm_suffix(self):
        first, second = Run(256), Run(0)
        playback = self.playback(first, second)
        owner = self.owner()
        self.playing(owner)
        self.assertEqual(owner.snapshot()["transport"]["credit_frames"], 768)
        self.assertIsNone(owner.position()["queue_frame"])
        self.issue(owner, 2, "pause")
        self.pump(owner, lambda: owner.job is None)
        paused = self.result(owner, 2)
        self.assertEqual((paused["event"], paused["queue_frame"], paused["program_frame"]),
                         ("completed", 256, 256))
        self.assertTrue(paused["stop_confirmed"])
        self.assertTrue(paused["resume_available"])
        self.playing(owner, 3, "resume")
        resumed = playback.calls[1]
        self.assertEqual(resumed["pcm"], self.pcm[256 * 4:])
        self.assertEqual(tuple(track.frames for track in resumed["tracks"]), (768, 1024, 352))
        self.assertIs(resumed["tracks"][1], self.album.tracks[1])
        self.assertIs(resumed["tracks"][2], self.album.tracks[2])
        self.assertEqual(resumed["playlist"]["first_song_offset_frames"], 256)
        self.assertFalse(resumed["previous_alive"])
        self.stop(owner, 4)
        self.assertEqual(playback.order, [("start", 1), ("retired", 1), ("start", 2), ("retired", 2)])

    def test_unknown_pause_refuses_resume_and_seek_waits_for_previous_worker(self):
        first, second, third = Run(None), Run(None, delayed_stop=True), Run(0)
        playback = self.playback(first, second, third)
        owner = self.owner()
        self.playing(owner)
        self.issue(owner, 2, "pause")
        self.pump(owner, lambda: owner.job is None)
        self.assertIsNone(owner.cursor)
        self.assertFalse(self.result(owner, 2)["resume_available"])
        self.issue(owner, 3, "resume")
        self.assertEqual(self.result(owner, 3)["reason"], "resume_position_unknown")
        self.issue(owner, 4, "seek_queue", frame=700)
        self.assertEqual(self.result(owner, 4)["queue_frame"], 700)
        self.playing(owner, 5)
        self.assertFalse(playback.calls[1]["previous_alive"])
        old_thread = owner.job.thread
        self.issue(owner, 6, "seek_queue", frame=1300)
        self.assertTrue(second.stopping.wait(1))
        self.assertEqual(self.result(owner, 6)["event"], "accepted")
        owner.service_job()
        self.assertTrue(old_thread.is_alive())
        self.assertEqual(len(playback.calls), 2)
        self.issue(owner, 7, "resume")
        self.assertEqual(self.result(owner, 7)["reason"], "transition_pending")
        second.release.set()
        self.pump(owner, lambda: len(playback.calls) == 3 and owner.state == "playing")
        self.assertFalse(old_thread.is_alive())
        self.assertEqual(self.result(owner, 6)["event"], "completed")
        self.assertEqual(playback.calls[2]["pcm"], self.pcm[1300 * 4:])
        self.assertFalse(playback.calls[2]["previous_alive"])
        self.stop(owner, 8)

    def test_unconfirmed_stop_rejects_pending_seek_and_never_starts_successor(self):
        playback = self.playback(Run("unconfirmed"))
        owner = self.owner()
        self.playing(owner)
        self.issue(owner, 2, "seek_queue", frame=1300)
        self.pump(owner, lambda: owner.done)
        self.assertEqual((owner.state, owner.exit_code), ("failed", 1))
        self.assertEqual(len(playback.calls), 1)
        self.assertEqual((self.result(owner, 2)["event"], self.result(owner, 2)["reason"]),
                         ("rejected", "stop_unconfirmed"))
        self.assertFalse(self.result(owner, 2)["stop_confirmed"])
        self.assertIsNone(owner.job)
        self.assertIsNone(owner.mixer.writer)

    def test_source_corruption_rejects_play_without_a_successful_completion(self):
        playback = self.playback()
        owner = self.owner()
        target = self.album.tracks[-1].path
        target.chmod(0o600)
        changed = bytearray(target.read_bytes())
        changed[-1] ^= 1
        target.write_bytes(changed)
        self.issue(owner, 1, "play")
        self.pump(owner, lambda: owner.job is None)
        self.assertEqual((self.result(owner, 1)["event"], self.result(owner, 1)["reason"]),
                         ("rejected", "album_source_changed"))
        self.assertFalse(any(row["event"] in {"completed", "started"}
                             for row in owner.events.rows))
        self.assertEqual(playback.calls, [])
        self.assertEqual((owner.state, owner.cursor, owner.failure_count), ("paused", 0, 1))
        self.assertIsNone(owner.mixer.reader)
        self.assertIsNone(owner.mixer.writer)

    def test_replay_from_album_end_starts_the_whole_source_with_coherent_receipts(self):
        playback = self.playback(*(Run(0) for _ in range(4)))
        for state in ("paused", "ended"):
            for kind in ("play", "resume"):
                with self.subTest(state=state, kind=kind):
                    owner = self.owner()
                    self.issue(owner, 1, "seek_queue", frame=self.album.frames)
                    owner.state = state
                    self.playing(owner, 2, kind)
                    accepted = next(row for row in owner.events.rows
                                    if row.get("seq") == 2 and row["event"] == "accepted")
                    # Admission describes the old, coherent EOF position. The
                    # rewind takes effect only when the new worker is owned.
                    self.assertEqual((accepted["state"], accepted["program"],
                                      accepted["queue_frame"], accepted["program_frame"]),
                                     (state, 3, 2400, 900))
                    started = next(row for row in owner.events.rows if row["event"] == "started")
                    self.assertEqual(started["queue_start_frame"], 0)
                    self.assertEqual(owner.job.start, 0)
                    self.assertEqual(playback.calls[-1]["pcm"], self.pcm)
                    self.assertFalse(playback.calls[-1]["previous_alive"])
                    self.stop(owner, 3)

    def test_setup_and_thread_start_failures_leave_reusable_paused_owner(self):
        playback = self.playback(Run(0), Run(0))
        for failure in ("setup", "thread"):
            with self.subTest(failure=failure):
                owner = self.owner()
                if failure == "setup":
                    (owner.directory / "mix-0001.json").write_text("existing evidence")
                    self.issue(owner, 1, "play")
                else:
                    with mock.patch.object(album_session.Thread, "start", side_effect=RuntimeError("unavailable")):
                        self.issue(owner, 1, "play")
                self.assertEqual((self.result(owner, 1)["event"], self.result(owner, 1)["reason"]),
                                 ("rejected", "album_start_unavailable"))
                self.assertEqual((owner.state, owner.cursor, owner.attempt), ("paused", 0, 1))
                self.assertIsNone(owner.job)
                self.assertIsNone(owner.mix_context)
                self.assertIsNone(owner.mixer.reader)
                self.assertIsNone(owner.mixer.writer)
                self.assertTrue(owner.output_stop_confirmed)
                self.playing(owner, 2)
                self.assertEqual(owner.attempt, 2)
                self.stop(owner, 3)
        self.assertEqual(len(playback.calls), 2)

    def test_eof_is_latched_once_while_real_worker_retirement_is_delayed(self):
        run = Run(256, delayed_stop=True)
        self.playback(run)
        owner = self.owner()
        reader, writer = os.pipe()
        commands = session.Commands(reader)
        owner.commands = commands
        self.inputs.append((commands, reader, writer))
        outcomes = []

        def run_owner():
            try:
                outcomes.append(owner.run())
            except BaseException as error:
                outcomes.append(error)

        with mock.patch.object(commands, "read", wraps=commands.read) as read:
            thread = Thread(target=run_owner, name="album-owner-test")
            self.runners.append(thread)
            thread.start()
            os.write(writer, (json.dumps({"seq": 1, "command": "play"}) + "\n").encode())
            self.assertTrue(run.started.wait(1))
            os.close(writer)
            self.inputs[-1] = (commands, reader, None)
            self.assertTrue(run.stopping.wait(1))
            at_eof = read.call_count
            self.assertTrue(owner.input_closed)
            thread.join(timeout=0.075)
            self.assertTrue(thread.is_alive())
            self.assertEqual(read.call_count, at_eof)
            self.assertFalse(any(row.get("command") == "eof" for row in owner.events.rows))
            run.release.set()
            thread.join(timeout=2)
            self.assertFalse(thread.is_alive())
        self.assertEqual(outcomes, [0])
        self.assertEqual(owner.state, "stopped")
        self.assertEqual(sum(row["event"] == "stopped" for row in owner.events.rows), 1)
        self.assertFalse(any(row["event"] == "completed" and type(row.get("seq")) is not int
                             for row in owner.events.rows))

    def test_replay_is_idempotent_and_stale_navigation_cannot_change_selection(self):
        playback = self.playback(Run(0))
        owner = self.owner()
        command = self.issue(owner, 1, "seek_program", program=2, frame=100, queue_revision=1)
        completed = deepcopy(self.result(owner, 1))
        self.assertEqual((owner.cursor, owner.current_program, owner.revision), (700, 2, 2))
        owner.commands.rows.append(command)
        owner.poll()
        self.assertEqual(self.result(owner, 1), {**completed, "replayed": True})
        self.issue(owner, 2, "seek_queue", frame=0, queue_revision=1)
        self.assertEqual(self.result(owner, 2)["reason"], "queue_revision_mismatch")
        self.assertEqual(owner.cursor, 700)
        self.playing(owner, 3)
        self.issue(owner, 3, "play")
        self.assertTrue(self.result(owner, 3)["replayed"])
        self.assertEqual(len(playback.calls), 1)
        self.issue(owner, 3, "pause")
        self.assertEqual(self.result(owner, 3)["reason"], "sequence_conflict")
        self.assertEqual(owner.state, "playing")
        self.stop(owner, 4)

    def test_only_observed_mix_targets_survive_pause_and_resume(self):
        first, second = Run(256), Run(0)
        playback = self.playback(first, second)
        owner = self.owner()
        self.playing(owner)
        self.issue(owner, 2, "mix", ramp_frames=32, master={"gain_percent": 20},
                   members={"2": {"muted": True}})
        self.assertEqual(self.result(owner, 2)["event"], "accepted")
        self.assertEqual(owner.mixer.metadata()["master"]["gain_percent"], 100)
        first.apply_mix.set()
        self.assertTrue(first.mix_observed.wait(1))
        self.pump(owner, lambda: owner._result(2)["event"] == "completed")
        applied = self.result(owner, 2)
        self.assertEqual((applied["effect"], applied["applied_frame"], applied["ramp_frames"]),
                         ("source_mix", 256, 32))
        self.issue(owner, 3, "mix", ramp_frames=32, master={"gain_percent": 99})
        self.issue(owner, 4, "pause")
        self.pump(owner, lambda: owner.job is None)
        self.assertEqual(self.result(owner, 3)["reason"], "mix_not_applied")
        self.playing(owner, 5, "resume")
        retained = playback.calls[1]["mix"]
        self.assertEqual(retained["master"]["gain_percent"], 20)
        self.assertTrue(retained["members"]["2"]["muted"])
        self.assertFalse(retained["members"]["1"]["muted"])
        self.assertEqual(retained["events"], [])
        self.assertFalse(playback.calls[1]["previous_alive"])
        self.stop(owner, 6)


if __name__ == "__main__":
    unittest.main()
