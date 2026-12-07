"""Keep an attached owner usable after an observed playback halt.

Owner tests inject receiver facts. Process tests use the existing independent
authenticated-UDP peers and exact PCM oracles; they do not qualify Rust,
physical audio, or native provider services.
"""
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))

import session
from cancellation import PlaybackCancelled
import test_session as owner_fixture
import test_session_service_process as service_fixture
import test_session_process as peer_fixture
import test_session_checkpoint_process as checkpoint_fixture
import test_session_import_async as import_fixture
from test_session_group_process import scaled

command = owner_fixture.command


class HaltOwnerTests(unittest.TestCase):
    run_owner = owner_fixture.SessionTests.run_owner

    def terminal(self, events, sequence):
        return next(row for row in events
                    if row["event"] in {"completed", "rejected"}
                    and row.get("seq") == sequence and not row.get("replayed"))

    def test_active_halt_rewinds_unknown_cursor_and_keeps_controls_available(self):
        result, events, playback, _ = self.run_owner(
            [command(1, "play"), command(2, "halt"), command(3, "status"),
             command(4, "play"), command(5, "stop")],
            ["unknown", 20])
        self.assertEqual(result, 0)
        halted = self.terminal(events, 2)
        self.assertEqual((halted["state"], halted["frame"], halted["resume_available"]),
                         ("paused", 0, True))
        self.assertTrue(halted["stop_confirmed"])
        self.assertEqual(halted["effect"], "playback_halted")
        status = self.terminal(events, 3)
        self.assertEqual((status["state"], status["frame"], status["attempt"]),
                         ("paused", 0, 1))
        self.assertEqual([call[1:3] for call in playback.calls],
                         [(37, 1000), (37, 1000)])
        self.assertEqual(playback.order, ["start", "observed_stop"] * 2)
        self.assertEqual([row["reason"] for row in events if row["event"] == "stopped"],
                         ["stop"])

    def test_retried_halt_cannot_stop_a_later_play_attempt(self):
        result, events, playback, _ = self.run_owner(
            [command(1, "play"), command(2, "halt"), command(3, "play"),
             command(2, "halt"), command(4, "status"), command(5, "stop")],
            [257, 10])
        self.assertEqual(result, 0)
        original = self.terminal(events, 2)
        replay = next(row for row in events
                      if row.get("seq") == 2 and row.get("replayed"))
        self.assertEqual(replay, {**original, "replayed": True})
        status = self.terminal(events, 4)
        self.assertEqual((status["state"], status["attempt"]), ("playing", 2))
        self.assertEqual(len(playback.calls), 2)
        self.assertEqual(playback.order, ["start", "observed_stop"] * 2)

    def test_halt_on_paused_unknown_position_is_an_explicit_rewind(self):
        result, events, playback, _ = self.run_owner(
            [command(1, "play"), command(2, "pause"), command(3, "halt"),
             command(4, "resume"), command(5, "stop")],
            ["unknown", 0])
        self.assertEqual(result, 0)
        self.assertIsNone(self.terminal(events, 2)["frame"])
        halted = self.terminal(events, 3)
        self.assertEqual((halted["state"], halted["frame"]), ("paused", 0))
        self.assertTrue(halted["stop_confirmed"])
        self.assertEqual([call[1:3] for call in playback.calls],
                         [(37, 1000), (37, 1000)])

    def test_halt_without_stop_evidence_is_terminal_and_never_rewinds_into_play(self):
        for outcome in ("missing", "unconfirmed"):
            with self.subTest(outcome=outcome):
                result, events, playback, owner = self.run_owner(
                    [command(1, "play"), command(2, "halt"), command(3, "play")],
                    [outcome])
                self.assertEqual(result, 1)
                self.assertTrue(owner.done)
                self.assertEqual(len(playback.calls), 1)
                refused = self.terminal(events, 2)
                self.assertEqual(refused["reason"], "stop_unconfirmed")
                self.assertFalse(refused["stop_confirmed"])
                self.assertFalse(any(row["event"] == "completed" and row.get("seq") == 2
                                     for row in events))

    def test_halt_rewinds_first_segment_of_current_program(self):
        class WaitingInput(owner_fixture.Input):
            def read(self):
                return self.rows.popleft() if self.rows else None

        controls, output = WaitingInput([]), owner_fixture.Output()
        playback = owner_fixture.Playback([])
        owner = session.Session(
            Path("speaker"), Path("attempts"),
            (session.Track(Path("intro.wav"), 7, 900),
             session.Track(Path("part-1.wav"), 17, 1000),
             session.Track(Path("part-2.wav"), 23, 600)),
            {"_programs": [[0], [1, 2]]},
            controls, output, owner_fixture.Signals(), play=playback)
        controls.rows.append(command(1, "seek_program", program=2, frame=1257))
        owner.poll()
        self.assertEqual((owner.queue.current_id, owner.frame), (3, 257))
        before = tuple(owner.queue.entries)
        revision = owner.queue.revision

        controls.rows.append(command(2, "halt"))
        owner.poll()
        halted = self.terminal(output.rows, 2)
        self.assertEqual((halted["effect"], halted["state"], halted["frame"]),
                         ("playback_halted", "paused", 0))
        self.assertEqual((halted["program"], halted["program_frame"]), (2, 0))
        self.assertTrue(halted["stop_confirmed"])
        self.assertEqual(owner.queue.current_id, 2)
        self.assertEqual(owner.queue.revision, revision + 1)
        self.assertEqual(tuple(owner.queue.entries), before)
        self.assertFalse(owner.want_play)
        self.assertFalse(owner.done)
        self.assertFalse(playback.calls)

    def test_halt_can_interrupt_start_before_any_started_observation(self):
        class PendingStart(owner_fixture.Playback):
            def __call__(self, binary, source, members, directory, **options):
                if self.calls:
                    return super().__call__(binary, source, members, directory, **options)
                self.calls.append((source, options["wav_start_frame"], options["wav_frames"], options))
                self.order.append("preparing")
                try:
                    for _ in range(10):
                        options["cancellation"].check()
                    raise AssertionError("halt did not interrupt START preparation")
                except PlaybackCancelled as error:
                    self.order.append("observed_stop")
                    options["cancellation"].suspend()
                    error.report = {"stop_confirmed": True,
                                    "resume_position": {"status": "unknown"}}
                    raise

        output, playback = owner_fixture.Output(), PendingStart([0])
        owner = session.Session(
            Path("speaker"), Path("attempts"), (session.Track(Path("source.wav"), 37, 1000),),
            {}, owner_fixture.Input([command(1, "play"), command(2, "halt"),
                                    command(3, "play"), command(4, "stop")]),
            output, owner_fixture.Signals(), play=playback)
        self.assertEqual(owner.run(), 0)
        self.assertEqual(self.terminal(output.rows, 1)["outcome"], "interrupted")
        halted = self.terminal(output.rows, 2)
        self.assertEqual((halted["state"], halted["frame"]), ("paused", 0))
        self.assertTrue(halted["stop_confirmed"])
        self.assertEqual([row["seq"] for row in output.rows if row["event"] == "started"], [3])
        self.assertEqual(playback.order, ["preparing", "observed_stop", "start", "observed_stop"])



class HaltImportOwnerTests(unittest.TestCase):
    setUp = import_fixture.AsyncSourcePublicationTests.setUp
    make_owner = import_fixture.AsyncSourcePublicationTests.make_owner
    send = import_fixture.AsyncSourcePublicationTests.send
    receipt = import_fixture.AsyncSourcePublicationTests.receipt
    observe_stop = import_fixture.AsyncSourcePublicationTests.observe_stop

    def test_halt_preserves_pending_import_mix_group_and_failure_history(self):
        self.make_owner(group_id="prepared", mix=True)
        self.owner.state, self.owner.attempt_start = "playing", 19
        self.owner.failure_count, self.owner.exit_code = 1, 1
        self.owner.last_failure = {"attempt": 1, "failure_kind": "deadline", "phase": "playing"}
        before = self.owner.snapshot()
        imported, accepted = self.send(active=True)
        self.assertEqual(accepted["event"], "accepted")
        halted, accepted = self.send("halt", active=True)
        self.assertEqual(accepted["event"], "accepted")
        self.observe_stop()
        receipt = self.receipt(halted["seq"])
        self.assertEqual((receipt["event"], receipt["effect"], receipt["state"], receipt["frame"]),
                         ("completed", "playback_halted", "paused", 0))
        self.assertTrue(receipt["stop_confirmed"])
        self.assertFalse(self.owner.done)
        self.assertFalse(self.owner.want_play)
        self.assertTrue(self.importer.busy)
        self.assertEqual(self.receipt(imported["seq"])["event"], "accepted")
        after = self.owner.snapshot()
        for field in ("queue", "mix", "group", "failure_count", "last_failure"):
            self.assertEqual(after[field], before[field])
        self.assertEqual(self.owner.exit_code, 1)

        self.importer.finish()
        self.owner.poll()
        completed = self.receipt(imported["seq"])
        self.assertEqual((completed["event"], completed["effect"], completed["state"], completed["frame"]),
                         ("completed", "source_imported", "paused", 0))
        self.assertEqual((len(self.owner.tracks), self.owner.queue.current_id), (2, 1))
        self.assertEqual(self.owner.programs.export_state(), [[0], [1]])
        self.assertFalse(self.owner.done)
        self.assertFalse(self.owner.want_play)
        self.assertFalse(any(event["event"] == "stopped" for event in self.output.rows))


class HaltStdinProcessTests(unittest.TestCase):
    # The stdin owner uses real authenticated UDP peers without an AF_UNIX socket.
    setUp = peer_fixture.SessionProcessTests.setUp
    write_wave = staticmethod(peer_fixture.SessionProcessTests.write_wave)
    retire = peer_fixture.SessionProcessTests.retire
    start_saving = checkpoint_fixture.CheckpointProcessTests.start_saving
    send = peer_fixture.SessionProcessTests.send
    wait_event = peer_fixture.SessionProcessTests.wait_event
    held = peer_fixture.SessionProcessTests.held
    stop = peer_fixture.SessionProcessTests.stop
    assert_capture = peer_fixture.SessionProcessTests.assert_capture

    def test_halt_then_resume_keeps_owner_and_replays_full_frozen_program(self):
        self.start_saving()
        self.send(1, "queue")
        before = self.wait_event("completed", seq=1)["queue"]
        self.send(2, "play")
        started = self.wait_event("started", seq=2)
        self.wait_event("completed", seq=2)
        self.held()

        self.send(3, "halt")
        halted = self.wait_event("completed", seq=3)
        self.assertEqual((halted["effect"], halted["state"], halted["entry"],
                          halted["frame"], halted["program_frame"]),
                         ("playback_halted", "paused", 1, 0, 0))
        self.assertTrue(halted["stop_confirmed"])
        self.assertIsNone(self.process.poll())
        self.assertFalse((self.run / "checkpoint.json").exists())
        self.assertFalse((self.run / "attempt-0002").exists())
        self.assertFalse(any(event["event"] == "stopped" for event in self.events))
        for member in peer_fixture.MEMBERS:
            directory = self.run / "attempt-0001"
            self.assertTrue((directory / f"member-{member}.stop-received").exists())
            self.assertEqual((directory / f"member-{member}.commands").read_text().splitlines(),
                             ["KEY", "START", "STOP"])

        self.send(4, "status")
        status = self.wait_event("completed", seq=4)
        self.assertEqual((status["state"], status["frame"], status["attempt"]), ("paused", 0, 1))
        self.send(5, "queue")
        self.assertEqual(self.wait_event("completed", seq=5)["queue"], before)
        self.write_wave(self.source, b"\0" * len(self.pcm))
        self.catalog.write_text("{}")

        self.send(6, "resume")
        restarted = self.wait_event("started", seq=6)
        self.wait_event("completed", seq=6)
        self.assertEqual((restarted["source_frame"], restarted["frames"]), (0, peer_fixture.FRAMES))
        self.assertNotEqual(restarted["stream_id"], started["stream_id"])
        self.assertNotEqual(restarted["anchor_ns"], started["anchor_ns"])
        self.send(3, "halt")
        replay = self.wait_event("completed", seq=3)
        self.assertEqual(replay, {**halted, "replayed": True})
        if not any(event["event"] == "queue_ended" for event in self.events):
            self.wait_event("queue_ended")
        self.assert_capture(2, self.pcm)
        self.assertFalse((self.run / "attempt-0003").exists())
        for member in peer_fixture.MEMBERS:
            old = json.loads((self.run / "attempt-0001" / f"member-{member}.identity.json").read_text())
            new = json.loads((self.run / "attempt-0002" / f"member-{member}.identity.json").read_text())
            self.assertNotEqual(old["key_sha256"], new["key_sha256"])
        self.stop(7)
        self.assertTrue((self.run / "checkpoint.json").is_file())


class HaltServiceProcessTests(unittest.TestCase):
    # Reuse the independent peer lifecycle, not the existing test cases.
    write_wave = staticmethod(service_fixture.SessionServiceProcessTests.write_wave)
    retire = service_fixture.SessionServiceProcessTests.retire
    held = service_fixture.SessionServiceProcessTests.held
    assert_captures = service_fixture.SessionServiceProcessTests.assert_captures
    assert_old_group_stopped = service_fixture.SessionServiceProcessTests.assert_old_group_stopped
    setUp = service_fixture.SessionServiceProcessTests.setUp
    failure_context = service_fixture.SessionServiceProcessTests.failure_context
    start_service = service_fixture.SessionServiceProcessTests.start_service
    connect = service_fixture.SessionServiceProcessTests.connect
    claim = service_fixture.SessionServiceProcessTests.claim
    subscribe = service_fixture.SessionServiceProcessTests.subscribe
    controller = service_fixture.SessionServiceProcessTests.controller
    state = service_fixture.SessionServiceProcessTests.state
    submit = service_fixture.SessionServiceProcessTests.submit
    complete = service_fixture.SessionServiceProcessTests.complete
    result = service_fixture.SessionServiceProcessTests.result
    stop = service_fixture.SessionServiceProcessTests.stop

    def test_halt_reconnect_and_replay_preserve_owner_mix_and_exact_source(self):
        self.start_service(lease_seconds=60)
        first = self.controller()
        self.complete(first, 1, "mix", ramp_frames=32,
                      master={"gain_percent": 50},
                      members={"19": {"gain_percent": 40}, "701": {"muted": True}})
        before = self.state(first)
        self.submit(first, 2, "play")
        started = first.event("started", seq=2)
        first.event("completed", seq=2)
        self.held()
        halted = self.complete(first, 3, "halt")
        self.assertEqual((halted["state"], halted["frame"]), ("paused", 0))
        self.assertTrue(halted["stop_confirmed"])
        self.assert_old_group_stopped()
        self.assertIsNone(self.process.poll())
        snapshot = self.state(first)
        self.assertFalse(snapshot["done"])
        self.assertEqual(snapshot["queue"], before["queue"])
        self.assertEqual(snapshot["mix"], before["mix"])
        self.assertEqual(snapshot["group"], before["group"])
        self.assertFalse((self.run / "attempt-0002").exists())

        cursor = first.cursor
        first.close()
        replacement = self.connect()
        self.assertEqual(replacement.session, first.session)
        self.claim(replacement, reconnect=True)
        self.subscribe(replacement, after=cursor)
        self.submit(replacement, 4, "play")
        restarted = replacement.event("started", seq=4)
        replacement.event("completed", seq=4)
        self.assertEqual((restarted["source_frame"], restarted["frames"]), (0, len(self.pcm) // 4))
        self.assertNotEqual(restarted["stream_id"], started["stream_id"])
        self.assertNotEqual(restarted["anchor_ns"], started["anchor_ns"])

        self.submit(replacement, 3, "halt")
        replay = replacement.event("completed", seq=3, replayed=True)
        self.assertEqual(replay, {**halted, "replayed": True})
        replacement.event("queue_ended")
        self.assert_captures(2, {
            19: scaled(self.pcm, master=50, room=40),
            701: b"\0" * len(self.pcm)})
        self.assertFalse((self.run / "attempt-0003").exists())
        self.stop(replacement, 5)

    def test_unconfirmed_halt_does_not_claim_reusable_owner_or_start_successor(self):
        self.start_service(fault="unconfirmed", lease_seconds=60)
        client = self.controller()
        self.submit(client, 1, "play")
        client.event("completed", seq=1)
        self.held()
        self.submit(client, 2, "halt")
        refused = client.event("rejected", seq=2)
        self.assertEqual(refused["reason"], "stop_unconfirmed")
        self.assertFalse(refused["stop_confirmed"])
        self.assertEqual(client.event("failed")["reason"], "stop_unconfirmed")
        self.assertEqual(self.process.wait(timeout=5), 1)
        self.assertFalse((self.run / "attempt-0002").exists())
        self.assertFalse(any(row["event"] == "completed" and row.get("seq") == 2
                             for row in self.events))
        self.assert_old_group_stopped()


if __name__ == "__main__":
    unittest.main()
