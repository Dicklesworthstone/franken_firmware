"""Exercise the persistent session service through independent Unix-socket clients.

The service, Session owner, receiver children, and authenticated UDP packets are
real processes. Receivers and sample oracles come from independent fixtures;
no production socket client or transport code is imported. These are host
process-contract tests, not Rust-renderer or physical-speaker qualification.
"""
import json
import os
from pathlib import Path
import select
import socket
import subprocess
import sys
import time
import unittest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/playback"))
import test_session_process as fixture
import test_session_group_process as group_fixture
import test_session_recovery_process as recovery_fixture


SERVER = ROOT / "scripts/playback/session_server.py"
SCHEMA = "ffw.session-control.v1"


class RawClient:
    """Small independent JSONL peer with interleaved replies and observations."""

    def __init__(self, case, path):
        self.case = case
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.socket.settimeout(3)
        self.socket.connect(str(path))
        self.buffer = bytearray()
        self.replies = {}
        self.pending_events = []
        self.cursor = 0
        self.request_id = 0
        self.session = None
        self.lease = None
        case.addCleanup(self.close)
        hello = self.request("hello")
        case.assertEqual(hello["event"], "hello")
        self.session = hello["session"]
        case.assertEqual(self.session, case.incarnation)

    def close(self):
        self.socket.close()

    def send(self, op, **fields):
        self.request_id += 1
        request = {"op": op, "id": self.request_id}
        if op != "hello":
            request["session"] = self.session
        request.update(fields)
        self.socket.sendall((json.dumps(request, separators=(",", ":")) + "\n").encode())
        return self.request_id

    def receive(self, deadline):
        while b"\n" not in self.buffer:
            remaining = deadline - time.monotonic()
            self.case.assertGreater(remaining, 0, "control response deadline")
            readable = select.select([self.socket], [], [], remaining)[0]
            self.case.assertTrue(readable, "control response deadline")
            data = self.socket.recv(8192)
            self.case.assertTrue(data, self.case.failure_context("unexpected control EOF"))
            self.buffer.extend(data)
        line, _, tail = self.buffer.partition(b"\n")
        self.buffer[:] = tail
        row = json.loads(line)
        self.case.assertEqual(row["schema"], SCHEMA)
        self.case.assertEqual(row["session"], self.case.incarnation)
        if row["event"] == "session_event":
            self.case.assertGreater(row["cursor"], self.cursor)
            self.cursor = row["cursor"]
            record = row["record"]
            self.case.assertEqual(record["schema"], "ffw.playback-session.v1")
            self.pending_events.append(record)
            self.case.events.append(record)
        else:
            self.case.assertIs(type(row["id"]), int)
            self.replies[row["id"]] = row

    def request(self, op, *, timeout=12, **fields):
        request_id = self.send(op, **fields)
        deadline = time.monotonic() + timeout
        while request_id not in self.replies:
            self.receive(deadline)
        return self.replies.pop(request_id)

    def event(self, name, *, seq=None, attempt=None, replayed=None, timeout=12):
        deadline = time.monotonic() + timeout
        while True:
            for index, record in enumerate(self.pending_events):
                if (record["event"] == name
                        and (seq is None or record.get("seq") == seq)
                        and (attempt is None or record.get("attempt") == attempt)
                        and (replayed is None or record.get("replayed", False) == replayed)):
                    return self.pending_events.pop(index)
            self.receive(deadline)


class SessionServiceProcessTests(unittest.TestCase):
    write_wave = staticmethod(fixture.SessionProcessTests.write_wave)
    retire = fixture.SessionProcessTests.retire
    held = fixture.SessionProcessTests.held
    assert_captures = group_fixture.SessionGroupProcessTests.assert_captures
    assert_old_group_stopped = group_fixture.SessionGroupProcessTests.assert_old_group_stopped

    def setUp(self):
        group_fixture.SessionGroupProcessTests.setUp(self)

    def failure_context(self, message):
        detail = ""
        if self.process is not None and self.process.poll() is not None:
            detail = self.process.stderr.read().decode()
        return f"{message}; service_exit={self.process.poll()}; stderr={detail}; events={self.events}"

    def start_service(self, *, fault="", lease_seconds=10, recovery=False):
        if recovery:
            self.binary.write_text(
                f"#!{sys.executable}\nimport runpy\n"
                f"runpy.run_path({str(Path(recovery_fixture.__file__).resolve())!r}, "
                "run_name='__session_recovery_peer__')\n")
        self.process = subprocess.Popen(
            [sys.executable, str(SERVER), "--binary", str(self.binary),
             "--input", str(self.source), "--room-catalog", str(self.catalog),
             "--group", "downstairs", "--output-dir", str(self.run),
             "--lease-seconds", str(lease_seconds)],
            # An absent controller pipe must not end the owner's lifetime.
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={**os.environ, "FFW_SESSION_PROCESS_FAULT": fault})
        deadline = time.monotonic() + 12
        buffer = bytearray()
        while b"\n" not in buffer:
            remaining = deadline - time.monotonic()
            self.assertGreater(remaining, 0, self.failure_context("startup deadline"))
            self.assertTrue(select.select([self.process.stdout], [], [], remaining)[0],
                            self.failure_context("startup deadline"))
            data = os.read(self.process.stdout.fileno(), 8192)
            self.assertTrue(data, self.failure_context("service exited before ready"))
            buffer.extend(data)
        line, _, tail = buffer.partition(b"\n")
        self.assertEqual(tail, b"")
        ready = json.loads(line)
        self.assertEqual((ready["schema"], ready["event"]), (SCHEMA, "service_ready"))
        self.incarnation = ready["session"]
        self.assertIsInstance(self.incarnation, str)
        self.assertTrue(self.incarnation)
        self.socket_path = Path(ready["socket"])
        self.assertEqual(self.socket_path, (self.run / "control.sock").absolute())
        self.assertTrue(self.socket_path.is_socket())
        return ready

    def connect(self):
        return RawClient(self, self.socket_path)

    def claim(self, client, *, reconnect=False):
        deadline = time.monotonic() + 1
        while True:
            reply = client.request("claim")
            if reply["event"] != "error" or not reconnect:
                break
            self.assertEqual(reply["reason"], "writer_busy")
            self.assertLess(time.monotonic(), deadline, "disconnected writer retained its lease")
            time.sleep(0.005)
        self.assertEqual(reply["event"], "claimed")
        client.lease = reply["lease"]
        return reply

    def subscribe(self, client, *, after=0):
        reply = client.request("subscribe", after=after)
        self.assertEqual(reply["event"], "subscribed")
        self.assertEqual(reply["after"], after)
        return reply

    def controller(self):
        client = self.connect()
        self.claim(client)
        self.subscribe(client)
        return client

    def state(self, client):
        reply = client.request("state")
        self.assertEqual(reply["event"], "state")
        return reply["state"]

    def submit(self, client, seq, command, **fields):
        reply = client.request("command", lease=client.lease,
                               command={"seq": seq, "command": command, **fields})
        self.assertEqual((reply["event"], reply["seq"]), ("queued", seq))
        return reply

    def complete(self, client, seq, command, **fields):
        self.submit(client, seq, command, **fields)
        return client.event("completed", seq=seq)

    def result(self, client, seq):
        reply = client.request("result", seq=seq)
        self.assertEqual(reply["event"], "result")
        return reply["result"]

    def stop(self, client, seq, *, exit_code=0):
        observed = self.complete(client, seq, "stop")
        self.assertTrue(observed["stop_confirmed"])
        self.assertTrue(client.event("stopped")["stop_confirmed"])
        self.assertEqual(self.process.wait(timeout=5), exit_code)
        return observed

    def test_disconnect_reconnect_preserves_active_attempt_and_exact_audio(self):
        self.start_service(fault="no-hold")
        client = self.controller()
        self.submit(client, 1, "play")
        started = client.event("started", seq=1)
        client.event("completed", seq=1)
        cursor = client.cursor
        old_lease = client.lease
        client.close()

        replacement = self.connect()
        snapshot = self.state(replacement)
        self.assertEqual((snapshot["state"], snapshot["attempt"], snapshot["sequence"]),
                         ("playing", 1, 1))
        self.assertIsNone(snapshot["frame"])
        self.assertFalse(snapshot["done"])
        self.assertEqual(self.result(replacement, 1)["event"], "completed")
        self.claim(replacement, reconnect=True)
        self.assertNotEqual(replacement.lease, old_lease)
        self.subscribe(replacement, after=cursor)
        replacement.event("queue_ended")
        self.assertEqual(started["source_frame"], 0)
        self.assert_captures(1, {19: self.pcm, 701: self.pcm})
        self.assertFalse((self.run / "attempt-0002").exists())
        for member in (19, 701):
            self.assertFalse((self.run / "attempt-0001" /
                              f"member-{member}.stop-received").exists())
            self.assertEqual((self.run / "attempt-0001" / f"member-{member}.commands")
                             .read_text().splitlines(), ["KEY", "START", "END"])
        self.stop(replacement, 2)

    def test_queued_edit_survives_disconnect_retry_and_readonly_polling_budget(self):
        self.start_service(lease_seconds=60)
        client = self.connect()
        self.claim(client)
        # The transport receipt authorizes this edit. Its later owner result
        # cannot depend on this socket staying attached or reading events.
        self.submit(client, 1, "enqueue", track=0)
        client.close()
        replacement = self.connect()
        claim = self.claim(replacement, reconnect=True)
        self.subscribe(replacement)
        completed = replacement.event("completed", seq=1)
        self.assertEqual(completed["affected_entry"], 2)
        original = self.result(replacement, 1)
        self.assertEqual((original["event"], original["command"]), ("completed", "enqueue"))
        self.assertEqual(claim["next_seq"], 2)

        self.submit(replacement, 1, "enqueue", track=0)
        replay = replacement.event("completed", seq=1, replayed=True)
        self.assertEqual(replay, {**completed, "replayed": True})
        expected = {"revision": 1, "current_entry": 1,
                    "entries": [{"entry": 1, "track": 0}, {"entry": 2, "track": 0}]}
        # Exceed Session's mutation budget with inspection alone. Read-only
        # clients must not age out the receipt or consume sequence numbers.
        for index in range(1100):
            if index % 2:
                self.assertEqual(self.result(replacement, 1), original)
            else:
                snapshot = self.state(replacement)
                self.assertEqual((snapshot["sequence"], snapshot["queue"]), (1, expected))
        self.assertEqual(self.state(replacement)["queue"], expected)
        self.assertFalse((self.run / "attempt-0001").exists())
        self.stop(replacement, 2)

    def test_queue_mix_and_group_handoff_apply_exact_suffix_and_returning_room_state(self):
        self.start_service(lease_seconds=60)
        client = self.controller()
        stored = self.complete(client, 1, "mix", ramp_frames=32,
                               master={"gain_percent": 50},
                               members={"19": {"gain_percent": 40, "muted": True},
                                        "701": {"gain_percent": 80}})
        self.assertEqual(stored["effect"], "stored_for_next_start")
        self.complete(client, 2, "enqueue", track=0)
        self.complete(client, 3, "move", entry=2, before=1)
        self.submit(client, 4, "play")
        original = client.event("started", seq=4)
        client.event("completed", seq=4)
        self.held()
        self.submit(client, 5, "group", group_id="upstairs")
        handoff = client.event("started", seq=5)
        selected = client.event("completed", seq=5)
        self.assertTrue(selected["stop_confirmed"])
        self.assertEqual((handoff["source_frame"], handoff["group_id"]), (256, "upstairs"))
        self.assertNotEqual(handoff["stream_id"], original["stream_id"])
        self.assertNotEqual(handoff["anchor_ns"], original["anchor_ns"])
        client.event("queue_ended")
        self.assert_old_group_stopped()
        suffix = self.pcm[256 * 4:]
        self.assert_captures(2, {
            701: group_fixture.scaled(suffix, master=50, room=80),
            900: group_fixture.scaled(suffix, master=50)})
        before = json.loads((self.run / "attempt-0001/member-701.identity.json").read_text())
        after = json.loads((self.run / "attempt-0002/member-701.identity.json").read_text())
        self.assertNotEqual(before["key_sha256"], after["key_sha256"])

        self.complete(client, 6, "group", group_id="downstairs")
        snapshot = self.state(client)
        self.assertEqual(snapshot["queue"], {
            "revision": 2, "current_entry": 1,
            "entries": [{"entry": 2, "track": 0}, {"entry": 1, "track": 0}]})
        self.assertEqual(snapshot["mix"]["members"]["19"]["gain_percent"], 40)
        self.assertTrue(snapshot["mix"]["members"]["19"]["muted"])
        self.assertEqual(snapshot["mix"]["members"]["701"]["gain_percent"], 80)
        self.assertEqual(snapshot["mix"]["master"]["gain_percent"], 50)
        self.assertFalse((self.run / "attempt-0003").exists())
        self.complete(client, 7, "seek", frame=777)
        self.submit(client, 8, "play")
        self.assertEqual(client.event("started", seq=8)["source_frame"], 777)
        client.event("queue_ended")
        suffix = self.pcm[777 * 4:]
        self.assert_captures(3, {
            19: b"\0" * len(suffix),
            701: group_fixture.scaled(suffix, master=50, room=80)})
        self.stop(client, 9)

    def test_incarnation_lease_contention_and_expiry_fence_mutation_before_observed_stop(self):
        self.start_service(lease_seconds=1)
        owner = self.controller()
        contender = self.connect()
        busy = contender.request("claim")
        self.assertEqual((busy["event"], busy["reason"]), ("error", "writer_busy"))
        command = {"seq": 1, "command": "enqueue", "track": 0}
        stale = owner.request("command", session=self.incarnation + "-old",
                              lease=owner.lease, command=command)
        self.assertEqual((stale["event"], stale["reason"]), ("error", "session_mismatch"))
        foreign = contender.request("command", lease=owner.lease, command=command)
        self.assertEqual((foreign["event"], foreign["reason"]), ("error", "lease_invalid"))
        snapshot = self.state(contender)
        self.assertEqual((snapshot["sequence"], snapshot["queue"]["revision"]), (0, 0))
        self.assertEqual(len(snapshot["queue"]["entries"]), 1)
        self.assertFalse((self.run / "attempt-0001").exists())

        time.sleep(1.05)
        self.claim(contender)
        self.assertNotEqual(contender.lease, owner.lease)
        expired = owner.request("command", lease=owner.lease, command=command)
        self.assertEqual((expired["event"], expired["reason"]), ("error", "lease_invalid"))
        self.assertEqual(self.state(contender)["sequence"], 0)
        self.subscribe(contender)
        self.submit(contender, 1, "play")
        # START preparation itself can outlast this deliberately short lease.
        # Renew while collecting the asynchronous admission receipt as well as
        # while waiting for the prepared source's future presentation anchor.
        start_deadline = time.monotonic() + 12
        while not any(row["event"] == "completed" and row.get("seq") == 1
                      for row in contender.pending_events):
            self.assertLess(time.monotonic(), start_deadline, "START receipt deadline")
            renewed = contender.request("heartbeat", lease=contender.lease)
            self.assertEqual((renewed["event"], renewed["lease"]), ("renewed", contender.lease))
            if not any(row["event"] == "completed" and row.get("seq") == 1
                       for row in contender.pending_events):
                time.sleep(0.05)
        contender.event("completed", seq=1)
        # A one-second writer lease is shorter than the prepared start anchor.
        # Renew authority while receivers approach their exact held boundary.
        deadline = time.monotonic() + 5
        renew_at = 0
        held = [self.run / "attempt-0001" / f"member-{member}.held" for member in (19, 701)]
        while not all(path.exists() for path in held):
            now = time.monotonic()
            self.assertLess(now, deadline, "receiver did not reach held boundary")
            if now >= renew_at:
                renewed = contender.request("heartbeat", lease=contender.lease)
                self.assertEqual((renewed["event"], renewed["lease"]), ("renewed", contender.lease))
                renew_at = now + 0.25
            time.sleep(0.005)
        self.submit(contender, 2, "stop")
        completed = contender.event("completed", seq=2)
        self.assertTrue(completed["stop_confirmed"])
        # The completion is observable only after both receiver acknowledgments
        # and process retirement, including the former socket owner's attempt.
        self.assert_old_group_stopped()
        self.assertTrue(contender.event("stopped")["stop_confirmed"])
        self.assertEqual(self.process.wait(timeout=5), 0)
        self.assertFalse((self.run / "attempt-0002").exists())

    def test_slow_subscriber_cannot_block_healthy_controller_or_authenticated_audio(self):
        self.start_service(fault="no-hold", lease_seconds=60)
        client = self.controller()
        observer = self.connect()
        observer.socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024)
        self.subscribe(observer)
        self.submit(client, 1, "play")
        client.event("completed", seq=1)
        # The observer remains subscribed but never consumes another response
        # or event. Interleave each request with a healthy client's reply so
        # the observer's input stays bounded while its unread output fills.
        # Kernel buffering or a bounded disconnect are both permitted. Neither
        # may stall the owner, change samples, or prevent its observed STOP.
        for _ in range(768):
            try:
                observer.send("state")
            except (BrokenPipeError, ConnectionResetError):
                break
            snapshot = self.state(client)
            self.assertEqual((snapshot["attempt"], snapshot["sequence"]), (1, 1))
        snapshot = self.state(client)
        self.assertEqual((snapshot["attempt"], snapshot["sequence"]), (1, 1))
        client.event("queue_ended")
        self.assert_captures(1, {19: self.pcm, 701: self.pcm})
        self.assertEqual(self.result(client, 1)["event"], "completed")
        self.assertFalse((self.run / "attempt-0002").exists())
        self.stop(client, 2)

    def test_unconfirmed_stop_prevents_successor_even_when_new_group_excludes_failed_room(self):
        self.start_service(fault="unconfirmed")
        client = self.controller()
        self.submit(client, 1, "play")
        client.event("completed", seq=1)
        self.held()
        self.submit(client, 2, "group", group_id="solo19")
        rejected = client.event("rejected", seq=2)
        self.assertEqual(rejected["reason"], "stop_unconfirmed")
        self.assertFalse(rejected["stop_confirmed"])
        failed = client.event("failed")
        self.assertEqual(failed["reason"], "stop_unconfirmed")
        self.assertFalse(failed["stop_confirmed"])
        self.assertEqual(self.process.wait(timeout=5), 1)
        self.assertFalse((self.run / "attempt-0002").exists())
        self.assertFalse(any(row["event"] == "completed" and row.get("seq") == 2
                             for row in self.events))
        self.assert_old_group_stopped()

    def test_ordinary_failure_keeps_service_for_reconnect_and_explicit_recovery(self):
        self.start_service(recovery=True)
        client = self.controller()
        self.complete(client, 1, "mix", ramp_frames=32,
                      master={"gain_percent": 50},
                      members={"19": {"gain_percent": 40}, "701": {"muted": True}})
        self.complete(client, 2, "seek", frame=257)
        self.submit(client, 3, "play")
        rejected = client.event("rejected", seq=3)
        self.assertEqual(rejected["reason"], "playback_failed")
        self.assertTrue(rejected["stop_confirmed"])
        failure = client.event("playback_failed")
        self.assertEqual((failure["state"], failure["frame"], failure["failure_count"]),
                         ("paused", 257, 1))
        self.assertTrue(failure["recoverable"])
        self.assertTrue(failure["resume_available"])
        self.assert_old_group_stopped()
        self.assertIsNone(self.process.poll())
        self.assertFalse((self.run / "attempt-0002").exists())
        cursor = client.cursor
        client.close()

        replacement = self.connect()
        self.claim(replacement, reconnect=True)
        self.subscribe(replacement, after=cursor)
        snapshot = self.state(replacement)
        self.assertEqual((snapshot["state"], snapshot["frame"], snapshot["attempt"],
                          snapshot["failure_count"]), ("paused", 257, 1, 1))
        result = self.result(replacement, 3)
        self.assertEqual((result["event"], result["reason"]), ("rejected", "playback_failed"))
        self.assertTrue(result["stop_confirmed"])
        self.assertFalse((self.run / "attempt-0002").exists())
        self.submit(replacement, 4, "resume")
        started = replacement.event("started", seq=4)
        self.assertEqual((started["attempt"], started["source_frame"]), (2, 257))
        replacement.event("queue_ended")
        suffix = self.pcm[257 * 4:]
        self.assert_captures(2, {
            19: group_fixture.scaled(suffix, master=50, room=40),
            701: b"\0" * len(suffix)})
        completed = self.state(replacement)
        self.assertEqual((completed["state"], completed["attempt"], completed["failure_count"]),
                         ("ended", 2, 1))
        self.assertEqual(completed["last_failure"], snapshot["last_failure"])
        self.stop(replacement, 5, exit_code=1)


if __name__ == "__main__":
    unittest.main()
