"""Controller outcomes, incarnation fencing and bounded protocol handling.

Deterministic tests exercise deadlines and failures without depending on host
socket permissions. UnixSocketClientTests also use actual private Unix sockets;
they must pass on the ordinary CI runner, not be counted as covered by mocks.
"""
from collections import deque
from contextlib import contextmanager
import io
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
import session_client as client


def encode(row):
    return (json.dumps(row, separators=(",", ":")) + "\n").encode()


class Clock:
    def __init__(self):
        self.now = 100.0

    def time(self):
        return self.now


class Peer:
    """Independent scripted protocol peer, with controllable send/read failures."""

    def __init__(self, handler=None, *, incarnation="session_a", next_seq=1):
        self.handler, self.incarnation, self.next_seq = handler, incarnation, next_seq
        self.requests, self.events = [], []
        self.outgoing, self.incoming = bytearray(), bytearray()
        self.eof = self.closed = False
        self.cursor = 0
        self.pending_commands = 0
        self.lease = 7
        self.lease_seconds = 10
        self.fragment = client.MAX_FRAME_BYTES
        self.send_limit = client.MAX_REQUEST_BYTES
        self.send_error = False
        self.connections = 0
        self.scheduled = []
        self.state = {"state": "paused", "sequence": 0, "done": False,
                      "queue": {"revision": 3, "entries": [{"id": "one", "track": 0}]}}

    def reply(self, request, event, **fields):
        self.raw(encode({"schema": client.SCHEMA, "event": event, "id": request["id"],
                         "session": self.incarnation, **fields}))

    def raw(self, data):
        self.outgoing.extend(data)

    def event(self, event, *, publish=True, **fields):
        self.cursor += 1
        row = {"schema": client.SCHEMA, "event": "session_event", "session": self.incarnation,
               "cursor": self.cursor, "record": {"schema": client.SESSION_SCHEMA, "event": event, **fields}}
        self.events.append(row)
        if publish:
            self.raw(encode(row))
        return row

    def dispatch(self, request):
        self.requests.append(request)
        if self.handler is not None and self.handler(self, request):
            return
        operation = request["op"]
        if operation in {"hello", "state"}:
            fields = {"next_seq": self.next_seq, "cursor": self.cursor, "oldest_cursor": 1,
                      "pending_commands": self.pending_commands}
            if operation == "state":
                fields["state"] = self.state
            self.reply(request, operation, **fields)
        elif operation == "claim":
            self.reply(request, "claimed", lease=self.lease, lease_seconds=self.lease_seconds,
                       next_seq=self.next_seq, cursor=self.cursor, pending_commands=self.pending_commands)
        elif operation == "subscribe":
            after = request["after"]
            self.reply(request, "subscribed", after=after, cursor=self.cursor, oldest_cursor=1)
            for row in self.events:
                if row["cursor"] > after:
                    self.raw(encode(row))
        elif operation == "heartbeat":
            self.reply(request, "renewed", lease=self.lease, lease_seconds=self.lease_seconds)
        elif operation == "release":
            self.reply(request, "released", lease=self.lease)
        elif operation == "result":
            self.reply(request, "result", result={"event": "completed", "seq": request["seq"],
                                                  "command": "pause", "frame": 128, "state": "paused"})
        elif operation == "command":
            command = request["command"]
            self.next_seq = command["seq"] + 1
            self.reply(request, "queued", seq=command["seq"])
            self.event("accepted", **command)
            self.event("completed", **command, state="paused", frame=128)
        else:
            raise AssertionError(f"unexpected request {operation}")

    def settimeout(self, _):
        pass

    def setblocking(self, _):
        pass

    def connect(self, _):
        self.connections += 1

    def close(self):
        self.closed = True

    def send(self, data):
        if self.send_error:
            raise BrokenPipeError()
        count = min(self.send_limit, len(data))
        self.incoming.extend(data[:count])
        while b"\n" in self.incoming:
            line, _, tail = self.incoming.partition(b"\n")
            self.incoming = bytearray(tail)
            self.dispatch(json.loads(line))
        return count

    def recv(self, count):
        if self.outgoing:
            count = min(count, self.fragment, len(self.outgoing))
            data = bytes(self.outgoing[:count])
            del self.outgoing[:count]
            return data
        if self.eof:
            return b""
        raise BlockingIOError()


@contextmanager
def simulated(*peers):
    clock, endpoints = Clock(), deque(peers)

    def factory(family, kind):
        if family != socket.AF_UNIX or kind != socket.SOCK_STREAM:
            raise AssertionError("client must use only Unix stream sockets")
        return endpoints.popleft()

    def select_ready(readers, writers, _, timeout):
        if writers:
            return [], writers, []
        ready = [peer for peer in readers if peer.outgoing or peer.eof]
        if ready:
            return ready, [], []
        due = [when for peer in readers for when, _ in peer.scheduled]
        clock.now = min(clock.now + timeout, min(due)) if due else clock.now + timeout
        for peer in readers:
            while peer.scheduled and peer.scheduled[0][0] <= clock.now:
                _, publish = peer.scheduled.pop(0)
                publish()
        return [peer for peer in readers if peer.outgoing or peer.eof], [], []

    with mock.patch.object(client.socket, "socket", factory), \
            mock.patch.object(client.select, "select", select_ready), \
            mock.patch.object(client.time, "monotonic", clock.time):
        yield clock


class SessionClientTests(unittest.TestCase):
    def make(self, **kwargs):
        return client.SessionClient("/unused/control.sock", timeout=3, **kwargs)

    def test_reads_never_claim_or_submit_and_events_preserve_prefix(self):
        peer = Peer(next_seq=9)
        peer.event("ready", publish=False)
        peer.event("accepted", seq=8, command="pause", publish=False)
        peer.event("completed", seq=8, command="pause", publish=False)
        with simulated(peer), self.make() as controller:
            self.assertEqual(controller.status()["state"], "paused")
            self.assertEqual(controller.queue()["revision"], 3)
            self.assertEqual(controller.result(8)["frame"], 128)
            events = controller.events(after=1)
            self.assertEqual([row["cursor"] for row in events["events"]], [2, 3])
            self.assertEqual((events["after"], events["cursor"], controller.next_seq), (1, 3, 9))
        self.assertEqual([row["op"] for row in peer.requests], ["hello", "state", "state", "result", "subscribe"])
        self.assertTrue(peer.closed)

    def test_catalog_pages_are_read_under_one_session_without_claiming_a_sequence(self):
        def handler(peer, request):
            if request["op"] != "catalog":
                return False
            offset = request["offset"]
            count = 4 if offset == 0 else 1
            rooms = [{"id": i + 1, "label": str(i), "profile": "prepared"}
                     for i in range(offset, offset + count)]
            groups = [] if offset else [{"id": "pair", "label": "Pair", "rooms": [1, 5]}]
            peer.reply(request, "catalog", offset=offset, next_offset=4 if not offset else None,
                       rooms=rooms, groups=groups)
            return True
        peer = Peer(handler, next_seq=41)
        with simulated(peer), self.make() as controller:
            catalog = controller.catalog()
            self.assertEqual([r["id"] for r in catalog["rooms"]], [1, 2, 3, 4, 5])
            self.assertEqual(catalog["groups"][0]["rooms"], [1, 5])
            self.assertEqual(controller.next_seq, 41)
        self.assertEqual([row["op"] for row in peer.requests], ["hello", "catalog", "catalog"])

    def test_event_wait_returns_retained_prefix_without_waiting(self):
        peer = Peer(next_seq=9)
        peer.event("ready", publish=False)
        peer.event("queue_ended", publish=False)
        with simulated(peer) as clock, self.make() as controller:
            result = controller.events(wait_timeout=2)
            self.assertEqual(clock.now, 100)
            self.assertEqual(result["cursor"], 2)
            self.assertEqual([row["cursor"] for row in result["events"]], [1, 2])
            self.assertEqual(controller.next_seq, 9)
        self.assertEqual([row["op"] for row in peer.requests], ["hello", "subscribe"])

    def test_event_wait_returns_first_live_event_with_exact_delivered_cursor(self):
        peer = Peer(next_seq=9)
        def publish():
            peer.event("track_completed", track=0)
            peer.event("queue_ended")
        with simulated(peer) as clock, self.make() as controller:
            peer.scheduled.append((clock.now + 0.5, publish))
            result = controller.events(wait_timeout=2)
            self.assertEqual(clock.now, 100.5)
            self.assertEqual(result["cursor"], 1)
            self.assertEqual([row["cursor"] for row in result["events"]], [1])
            # A second buffered event is delivered by the next cursor query;
            # the first response never advertises an unseen cursor.
            following = controller.events(after=result["cursor"])
            self.assertEqual(following["cursor"], 2)
            self.assertEqual([row["cursor"] for row in following["events"]], [2])
            self.assertEqual(controller.next_seq, 9)
        self.assertEqual([row["op"] for row in peer.requests], ["hello", "subscribe", "subscribe"])

    def test_idle_event_wait_returns_empty_at_unchanged_cursor_and_keeps_connection(self):
        peer = Peer(next_seq=9)
        peer.event("ready", publish=False)
        with simulated(peer) as clock, self.make() as controller:
            result = controller.events(after=1, wait_timeout=0.75)
            self.assertEqual((clock.now, result["cursor"], result["events"]), (100.75, 1, []))
            self.assertFalse(peer.closed)
            self.assertEqual(controller.state()["state"], "paused")
            self.assertEqual(controller.next_seq, 9)
        self.assertEqual([row["op"] for row in peer.requests], ["hello", "subscribe", "state"])

    def test_overall_deadline_caps_idle_wait_without_fabricating_error(self):
        peer = Peer()
        with simulated(peer) as clock, client.SessionClient("/unused/control.sock", timeout=0.25) as controller:
            result = controller.events(wait_timeout=60)
            self.assertEqual((clock.now, result["cursor"], result["events"]), (100.25, 0, []))
        self.assertEqual([row["op"] for row in peer.requests], ["hello", "subscribe"])

    def test_default_event_read_remains_immediate_and_explicit_zero_does_too(self):
        peer = Peer()
        with simulated(peer) as clock, self.make() as controller:
            self.assertEqual(controller.events()["events"], [])
            self.assertEqual(controller.events(wait_timeout=0)["events"], [])
            self.assertEqual(clock.now, 100)
        self.assertEqual([row["op"] for row in peer.requests], ["hello", "subscribe", "subscribe"])

    def test_invalid_event_wait_is_rejected_before_connecting(self):
        for wait_timeout in (-1, True, "1", float("nan"), float("inf"), 61, 10 ** 1000):
            peer = Peer()
            with self.subTest(wait_timeout=str(wait_timeout)[:40]), simulated(peer):
                with self.assertRaisesRegex(client.ClientError, "invalid_wait_timeout"):
                    self.make().events(wait_timeout=wait_timeout)
            self.assertEqual(peer.connections, 0)

    def test_signal_reasons_are_accepted_only_for_stopped_events(self):
        for reason in ("SIGINT", "SIGTERM"):
            peer = Peer()
            peer.event("stopped", reason=reason, stop_confirmed=True, publish=False)
            with self.subTest(reason=reason), simulated(peer), self.make() as controller:
                result = controller.events(wait_timeout=1)
                self.assertEqual(result["events"][0]["record"]["reason"], reason)
        for event, reason in (("failed", "SIGTERM"), ("rejected", "SIGINT"), ("stopped", "SIGKILL")):
            peer = Peer()
            peer.event(event, reason=reason, publish=False)
            with self.subTest(event=event, reason=reason), simulated(peer), self.make() as controller:
                with self.assertRaisesRegex(client.ProtocolError, "invalid_session_event"):
                    controller.events(wait_timeout=1)

    def test_cli_idle_event_wait_returns_empty_json_success(self):
        peer, output = Peer(), io.StringIO()
        with simulated(peer) as clock, mock.patch.object(sys, "stdout", output):
            status = client.main(["--socket", "/unused/control.sock", "events", "--wait", "0.5"])
            self.assertEqual(clock.now, 100.5)
        record = json.loads(output.getvalue())
        self.assertEqual((status, record["event"], record["cursor"], record["events"]), (0, "events", 0, []))
        self.assertTrue(peer.closed)
        self.assertEqual([row["op"] for row in peer.requests], ["hello", "subscribe"])

    def test_claim_sequence_is_authoritative_and_subscription_precedes_submit(self):
        def handler(peer, request):
            if request["op"] == "claim":
                peer.next_seq = 44
            return False
        peer = Peer(handler)
        peer.fragment, peer.send_limit = 7, 11
        with simulated(peer), self.make() as controller:
            result = controller.command({"command": "pause"})
        self.assertEqual((result["event"], result["seq"], result["session"]), ("completed", 44, "session_a"))
        self.assertEqual(result["frame"], 128)
        self.assertEqual([row["op"] for row in peer.requests], ["hello", "claim", "subscribe", "command", "release"])
        self.assertTrue(all(row["session"] == "session_a" for row in peer.requests[1:]))

    def test_queued_and_accepted_are_not_terminal_and_lease_is_renewed(self):
        heartbeats = []
        def handler(peer, request):
            if request["op"] == "command":
                peer.reply(request, "queued", seq=request["command"]["seq"])
                peer.event("accepted", seq=1, command="pause")
                return True
            if request["op"] == "heartbeat":
                heartbeats.append(request)
                peer.reply(request, "renewed", lease=peer.lease, lease_seconds=1)
                peer.event("track_completed", track=0)
                if len(heartbeats) == 2:
                    peer.event("completed", seq=1, command="pause", frame=256)
                return True
            return False
        peer = Peer(handler)
        peer.lease_seconds = 1
        with simulated(peer) as clock, self.make() as controller:
            result = controller.command({"command": "pause"})
            self.assertGreater(clock.now, 100.6)
        self.assertEqual((len(heartbeats), result["event"], result["frame"]), (2, "completed", 256))
        self.assertEqual({row["lease"] for row in heartbeats}, {7})

    def test_no_wait_returns_admission_and_disconnect_never_stops_owner(self):
        def handler(peer, request):
            if request["op"] == "command":
                peer.reply(request, "queued", seq=request["command"]["seq"])
                return True
            return False
        peer = Peer(handler, next_seq=12)
        with simulated(peer), self.make() as controller:
            result = controller.command({"command": "next"}, wait=False)
            self.assertEqual((result["event"], result["seq"], result["session"]), ("queued", 12, "session_a"))
        self.assertEqual([row["op"] for row in peer.requests][-2:], ["command", "release"])
        self.assertEqual([row["command"]["command"] for row in peer.requests if row["op"] == "command"], ["next"])
        self.assertTrue(peer.closed)

    def test_expected_incarnation_rejects_before_claim(self):
        peer = Peer(incarnation="restarted")
        with simulated(peer), self.assertRaisesRegex(client.ProtocolError, "session_mismatch"):
            self.make(expected_session="session_a").command({"command": "play"})
        self.assertEqual([row["op"] for row in peer.requests], ["hello"])
        self.assertTrue(peer.closed)

    def test_refused_hello_retires_endpoint_before_explicit_reconnect(self):
        def handler(peer, request):
            self.assertEqual(request["op"], "hello")
            peer.reply(request, "error", reason="invalid_request")
            return True
        first, second = Peer(handler), Peer()
        controller = self.make()
        with simulated(first, second):
            with self.assertRaisesRegex(client.RemoteError, "invalid_request"):
                controller.connect()
            self.assertTrue(first.closed)
            self.assertIsNone(controller.session)
            controller.connect()
            self.assertEqual(controller.session, "session_a")
            controller.close()
        self.assertEqual([row["op"] for row in second.requests], ["hello"])

    def test_lost_ack_preserves_exact_identity_and_never_retries(self):
        def handler(peer, request):
            if request["op"] == "command":
                peer.eof = True
                return True
            return False
        peer = Peer(handler, next_seq=23)
        with simulated(peer), self.assertRaises(client.OutcomeUnknown) as caught:
            self.make().command({"command": "next"})
        self.assertEqual(caught.exception.record(), {"schema": client.SCHEMA, "event": "outcome_unknown",
                         "reason": "connection_lost", "session": "session_a", "seq": 23})
        self.assertEqual(sum(row["op"] == "command" for row in peer.requests), 1)
        self.assertTrue(peer.closed)

    def test_timeout_after_admission_is_unknown_even_if_accepted(self):
        def handler(peer, request):
            if request["op"] == "command":
                peer.reply(request, "queued", seq=1)
                peer.event("accepted", seq=1, command="pause")
                return True
            return False
        peer = Peer(handler)
        with simulated(peer) as clock, self.assertRaises(client.OutcomeUnknown) as caught:
            self.make().command({"command": "pause"})
        self.assertEqual((caught.exception.code, caught.exception.seq), ("timeout", 1))
        self.assertLessEqual(clock.now, 103.0)

    def test_possible_partial_write_failure_is_unknown(self):
        def handler(peer, request):
            if request["op"] == "subscribe":
                peer.reply(request, "subscribed", after=0, cursor=0, oldest_cursor=1)
                peer.send_error = True
                return True
            return False
        peer = Peer(handler)
        with simulated(peer), self.assertRaises(client.OutcomeUnknown) as caught:
            self.make().command({"command": "play"})
        self.assertEqual((caught.exception.code, caught.exception.seq), ("connection_lost", 1))

    def test_known_admission_refusal_is_not_unknown(self):
        def handler(peer, request):
            if request["op"] == "command":
                peer.reply(request, "error", reason="command_backpressure")
                return True
            return False
        peer = Peer(handler)
        with simulated(peer), self.make() as controller, self.assertRaises(client.RemoteError) as caught:
            controller.command({"command": "play"})
        self.assertEqual((caught.exception.code, caught.exception.seq), ("command_backpressure", 1))
        self.assertNotIsInstance(caught.exception, client.OutcomeUnknown)

    def test_reconnect_result_reconciles_without_another_mutation(self):
        def lose(peer, request):
            if request["op"] == "command":
                peer.eof = True
                return True
            return False
        first, second = Peer(lose, next_seq=6), Peer(next_seq=7)
        controller = self.make()
        with simulated(first, second):
            with self.assertRaises(client.OutcomeUnknown) as caught:
                controller.command({"command": "pause"})
            controller.connect()
            result = controller.result(caught.exception.seq)
            controller.close()
        self.assertEqual((result["event"], result["seq"]), ("completed", 6))
        self.assertEqual([row["op"] for row in second.requests], ["hello", "result"])

    def test_reconnect_keeps_original_fence_even_without_initial_expected_session(self):
        first, second = Peer(), Peer(incarnation="new_owner")
        controller = self.make()
        with simulated(first, second):
            controller.connect()
            controller.close()
            with self.assertRaisesRegex(client.ProtocolError, "session_mismatch"):
                controller.command({"command": "play"})
        self.assertEqual([row["op"] for row in second.requests], ["hello"])

    def test_external_retry_requires_expected_session(self):
        peer = Peer()
        with simulated(peer), self.assertRaisesRegex(client.ClientError, "session_required"):
            self.make().command({"command": "pause"}, seq=1)
        self.assertEqual(peer.connections, 0)

    def test_old_original_completion_does_not_mask_retry_conflict(self):
        def handler(peer, request):
            if request["op"] == "command":
                peer.reply(request, "queued", seq=5)
                peer.event("completed", seq=5, command="next", frame=99)
                peer.event("rejected", seq=5, reason="sequence_conflict")
                return True
            return False
        peer = Peer(handler, next_seq=6)
        with simulated(peer), self.make(expected_session="session_a") as controller:
            result = controller.command({"command": "pause"}, seq=5)
        self.assertEqual((result["event"], result["reason"]), ("rejected", "sequence_conflict"))

    def test_schema_rejection_before_result_cache_is_definitive_for_fenced_retry(self):
        def handler(peer, request):
            if request["op"] == "command":
                peer.reply(request, "queued", seq=5)
                peer.event("rejected", seq=5, reason="invalid_command")
                return True
            return False
        peer = Peer(handler, next_seq=6)
        with simulated(peer), self.make(expected_session="session_a") as controller:
            result = controller.command({"command": "no_such_command"}, seq=5)
        self.assertEqual((result["event"], result["reason"]), ("rejected", "invalid_command"))

    def test_pending_identical_retry_waits_for_replayed_acceptance_then_completion(self):
        def handler(peer, request):
            if request["op"] == "command":
                peer.reply(request, "queued", seq=5)
                peer.event("accepted", seq=5, command="pause", replayed=True)
                peer.event("completed", seq=5, command="pause", frame=512)
                return True
            return False
        peer = Peer(handler, next_seq=6)
        with simulated(peer), self.make(expected_session="session_a") as controller:
            result = controller.command({"command": "pause"}, seq=5)
        self.assertEqual((result["event"], result["frame"]), ("completed", 512))

    def test_prior_queued_duplicate_replays_are_drained_before_retry_subscription(self):
        def handler(peer, request):
            if request["op"] == "state":
                self.assertGreater(peer.pending_commands, 0)
                peer.pending_commands -= 1
                peer.event("completed", seq=5, command="next", replayed=True, publish=False)
                return False
            if request["op"] == "command":
                self.assertEqual(peer.pending_commands, 0)
                peer.reply(request, "queued", seq=5)
                peer.event("rejected", seq=5, reason="sequence_conflict")
                return True
            return False
        peer = Peer(handler, next_seq=6)
        peer.pending_commands = 2
        with simulated(peer), self.make(expected_session="session_a") as controller:
            result = controller.command({"command": "pause"}, seq=5)
        subscription = next(row for row in peer.requests if row["op"] == "subscribe")
        self.assertEqual(subscription["after"], 2)
        self.assertEqual((result["event"], result["reason"], result["cursor"]),
                         ("rejected", "sequence_conflict", 3))
        self.assertEqual([row["op"] for row in peer.requests],
                         ["hello", "claim", "state", "state", "subscribe", "command", "release"])

    def test_sequence_is_refreshed_after_old_fifo_is_drained(self):
        def handler(peer, request):
            if request["op"] == "state":
                peer.pending_commands, peer.next_seq = 0, 7
                peer.event("rejected", seq=999, reason="invalid_command", publish=False)
            return False
        peer = Peer(handler, next_seq=1000)
        peer.pending_commands = 1
        with simulated(peer), self.make() as controller:
            result = controller.command({"command": "pause"})
        self.assertEqual(result["seq"], 7)
        self.assertEqual(next(row["after"] for row in peer.requests if row["op"] == "subscribe"), 1)

    def test_waiting_for_old_fifo_keeps_lease_alive_and_never_submits_on_timeout(self):
        peer = Peer()
        peer.pending_commands, peer.lease_seconds = 1, 1
        with simulated(peer) as clock, self.assertRaisesRegex(client.ClientError, "timeout") as caught:
            self.make().command({"command": "pause"})
        self.assertNotIsInstance(caught.exception, client.OutcomeUnknown)
        operations = [row["op"] for row in peer.requests]
        self.assertIn("heartbeat", operations)
        self.assertNotIn("command", operations)
        self.assertLessEqual(clock.now, 103.2)

    def test_same_instance_may_deliberately_retry_identical_known_command(self):
        calls = []
        def handler(peer, request):
            if request["op"] == "command":
                calls.append(request)
                peer.reply(request, "queued", seq=1)
                peer.next_seq = 2
                peer.event("completed", seq=1, command="pause", replayed=len(calls) > 1)
                return True
            return False
        peer = Peer(handler)
        with simulated(peer), self.make() as controller:
            first = controller.command({"command": "pause"})
            retry = controller.command({"command": "pause"}, seq=first["seq"])
            with self.assertRaisesRegex(client.ClientError, "sequence_conflict"):
                controller.command({"command": "next"}, seq=first["seq"])
        self.assertTrue(retry["replayed"])
        self.assertEqual(len(calls), 2)

    def test_exhaustion_blocks_auto_sequence_but_allows_fenced_retry(self):
        def handler(peer, request):
            if request["op"] == "command":
                peer.reply(request, "queued", seq=client.MAX_SAFE_INT)
                peer.event("completed", seq=client.MAX_SAFE_INT, command="pause", replayed=True)
                return True
            return False
        peer = Peer(handler, next_seq=None)
        with simulated(peer), self.make(expected_session="session_a") as controller:
            with self.assertRaisesRegex(client.ClientError, "sequence_exhausted"):
                controller.command({"command": "pause"})
        self.assertNotIn("command", [row["op"] for row in peer.requests])
        peer = Peer(handler, next_seq=None)
        with simulated(peer), self.make(expected_session="session_a") as controller:
            result = controller.command({"command": "pause"}, seq=client.MAX_SAFE_INT)
        self.assertEqual(result["seq"], client.MAX_SAFE_INT)

    def test_history_unavailable_is_explicit_initially_and_after_subscribe(self):
        for after_ack in (False, True):
            def handler(peer, request):
                if request["op"] == "subscribe":
                    if after_ack:
                        peer.reply(request, "subscribed", after=0, cursor=1, oldest_cursor=1)
                    peer.reply(request, "error", reason="event_history_unavailable")
                    return True
                return False
            peer = Peer(handler)
            with self.subTest(after_ack=after_ack), simulated(peer), self.make() as controller:
                with self.assertRaisesRegex(client.RemoteError, "event_history_unavailable"):
                    controller.events()

    def test_result_unavailable_does_not_trigger_replay(self):
        def handler(peer, request):
            if request["op"] == "result":
                peer.reply(request, "error", reason="result_unavailable")
                return True
            return False
        peer = Peer(handler)
        with simulated(peer), self.make(expected_session="session_a") as controller:
            with self.assertRaisesRegex(client.RemoteError, "result_unavailable"):
                controller.result(30)
        self.assertEqual([row["op"] for row in peer.requests], ["hello", "result"])

    def test_late_history_gap_allows_immediate_explicit_reconnect(self):
        def handler(peer, request):
            if request["op"] == "subscribe":
                peer.reply(request, "subscribed", after=0, cursor=1, oldest_cursor=1)
                peer.reply(request, "error", reason="event_history_unavailable")
                return True
            return False
        first, second = Peer(handler), Peer()
        second.cursor = 1
        controller = self.make()
        with simulated(first, second):
            with self.assertRaisesRegex(client.RemoteError, "event_history_unavailable"):
                controller.events()
            controller.connect()
            self.assertEqual(controller.state()["state"], "paused")
            controller.close()
        self.assertTrue(first.closed)
        self.assertEqual([row["op"] for row in second.requests], ["hello", "state"])

    def test_malformed_duplicate_nonfinite_and_oversize_responses_fail_closed(self):
        cases = [b"null\n", b"[]\n", b"{invalid}\n", b' {"id":1,"id":1}\n', b'{"n":NaN}\n',
                 b'{"n":1e999}\n', b"\xff\n", b"x" * client.MAX_FRAME_BYTES]
        for raw in cases:
            def handler(peer, request):
                peer.raw(raw)
                return True
            peer = Peer(handler)
            with self.subTest(raw=raw[:40]), simulated(peer), self.assertRaises(client.ProtocolError):
                self.make().connect()
            self.assertTrue(peer.closed)

    def test_wrong_reply_id_wrong_seq_stale_session_and_cursor_gap_are_not_skipped(self):
        for problem in ("id", "seq", "session", "cursor", "event"):
            def handler(peer, request):
                if request["op"] == "command":
                    if problem in {"id", "seq"}:
                        altered = {**request, "id": 999} if problem == "id" else request
                        peer.reply(altered, "queued", seq=999 if problem == "seq" else 1)
                    else:
                        peer.reply(request, "queued", seq=1)
                        row = peer.event("completed", publish=False, seq=1, command="pause")
                        if problem == "session":
                            row["session"] = "restarted"
                        elif problem == "cursor":
                            row["cursor"] = 2
                        else:
                            row["record"]["event"] = []
                        peer.raw(encode(row))
                    return True
                return False
            peer = Peer(handler)
            with self.subTest(problem=problem), simulated(peer), self.assertRaises(client.OutcomeUnknown) as caught:
                self.make().command({"command": "pause"})
            self.assertEqual((caught.exception.session, caught.exception.seq), ("session_a", 1))
            self.assertTrue(peer.closed)

    def test_lost_heartbeat_is_unknown_and_wait_is_bounded(self):
        def handler(peer, request):
            if request["op"] == "command":
                peer.reply(request, "queued", seq=1)
                return True
            return request["op"] == "heartbeat"
        peer = Peer(handler)
        peer.lease_seconds = 1
        with simulated(peer) as clock, self.assertRaises(client.OutcomeUnknown) as caught:
            self.make().command({"command": "pause"})
        self.assertEqual(caught.exception.code, "lease_renewal_timeout")
        self.assertLess(clock.now, 101)

    def test_malformed_rejection_reason_during_retry_is_unknown_not_raw_exception(self):
        for reason in ([], {}, None, "x" * 97):
            def handler(peer, request):
                if request["op"] == "command":
                    peer.reply(request, "queued", seq=5)
                    peer.event("rejected", seq=5, reason=reason)
                    return True
                return False
            peer = Peer(handler, next_seq=6)
            with self.subTest(reason=reason), simulated(peer), self.assertRaises(client.OutcomeUnknown) as caught:
                self.make(expected_session="session_a").command({"command": "pause"}, seq=5)
            self.assertEqual((caught.exception.code, caught.exception.session, caught.exception.seq),
                             ("invalid_session_event", "session_a", 5))
            self.assertTrue(peer.closed)

    def test_rejected_heartbeat_is_unknown_not_known_command_refusal(self):
        def handler(peer, request):
            if request["op"] == "command":
                peer.reply(request, "queued", seq=1)
                return True
            if request["op"] == "heartbeat":
                peer.reply(request, "error", reason="lease_invalid")
                return True
            return False
        peer = Peer(handler)
        peer.lease_seconds = 1
        with simulated(peer), self.assertRaises(client.OutcomeUnknown) as caught:
            self.make().command({"command": "pause"})
        self.assertEqual(caught.exception.code, "lease_invalid")

    def test_huge_integer_lease_duration_is_bounded_before_float_conversion(self):
        for operation in ("claim", "heartbeat"):
            def handler(peer, request):
                if request["op"] == operation:
                    peer.reply(request, "claimed" if operation == "claim" else "renewed",
                               lease=peer.lease, lease_seconds=10 ** 1000,
                               next_seq=1, cursor=0, pending_commands=0)
                    return True
                if request["op"] == "command":
                    peer.reply(request, "queued", seq=1)
                    return True
                return False
            peer = Peer(handler)
            peer.lease_seconds = 1
            error_type = client.ProtocolError if operation == "claim" else client.OutcomeUnknown
            with self.subTest(operation=operation), simulated(peer), self.assertRaises(error_type) as caught:
                self.make().command({"command": "pause"})
            self.assertEqual(caught.exception.code, "invalid_response")
            self.assertEqual(sum(row["op"] == "command" for row in peer.requests),
                             0 if operation == "claim" else 1)
            self.assertTrue(peer.closed)

    def test_event_retention_is_bounded_while_waiting_for_command(self):
        def handler(peer, request):
            if request["op"] == "command":
                peer.reply(request, "queued", seq=1)
                for index in range(300):
                    peer.event("track_completed", track=index)
                peer.event("completed", seq=1, command="pause")
                return True
            return False
        peer = Peer(handler)
        with simulated(peer), self.make() as controller:
            result = controller.command({"command": "pause"})
            self.assertEqual(len(controller._history), client.MAX_HISTORY_EVENTS)
        self.assertEqual(result["cursor"], 301)

    def test_invalid_input_is_rejected_without_connection(self):
        for payload in ({"command": "pause", "seq": 1}, [], {"command": []},
                        {"command": "seek", "frame": float("nan")}, {"command": "x" * 5000}):
            peer = Peer()
            with self.subTest(payload=str(payload)[:40]), simulated(peer), self.assertRaises(client.ClientError):
                self.make().command(payload)
            self.assertEqual(peer.connections, 0)
        for timeout in (0, -1, True, float("nan"), float("inf"), 61, 10 ** 1000):
            with self.subTest(timeout=timeout), self.assertRaisesRegex(client.ClientError, "invalid_timeout"):
                client.SessionClient("control.sock", timeout=timeout)

    def test_import_source_uses_same_owner_sequence_and_explicit_admission(self):
        peer = Peer(next_seq=9)
        with simulated(peer), self.make() as controller:
            result = controller.import_source(Path("media/new song.flac"), frames=700,
                                              start_frame=37, decode=True, after=4, wait=False)
        sent = next(row["command"] for row in peer.requests if row["op"] == "command")
        self.assertEqual(sent, {"seq": 9, "command": "import",
                                "path": str(Path("media/new song.flac").absolute()),
                                "frames": 700, "start_frame": 37, "decode": True, "after": 4})
        self.assertEqual((result["event"], result["seq"], result["session"]),
                         ("queued", 9, "session_a"))

    def test_invalid_source_import_never_connects_or_claims_a_writer(self):
        for extra in ({"frames": True}, {"frames": 0}, {"frames": 1_000_001},
                      {"path": b"file.wav"}, {"path": "https://example.invalid/media"},
                      {"path": "a" * 1025}, {"path": ""}, {"start_frame": -1},
                      {"decode": 1}, {"after": True}):
            peer = Peer()
            fields = {"path": "new.wav", "frames": 500, **extra}
            with self.subTest(extra=extra), simulated(peer), self.assertRaisesRegex(
                    client.ClientError, "invalid_source_import"):
                self.make().import_source(**fields)
            self.assertEqual(peer.connections, 0)

    def test_import_retry_retains_instance_fence(self):
        peer = Peer()
        with simulated(peer), self.assertRaisesRegex(client.ClientError, "session_required"):
            self.make().import_source("new.wav", frames=500, seq=7)
        self.assertEqual(peer.connections, 0)

    def test_cli_import_returns_owner_admission_and_normalizes_local_path(self):
        peer, output = Peer(next_seq=12), io.StringIO()
        with simulated(peer), mock.patch.object(sys, "stdout", output):
            status = client.main(["--socket", "/unused/control.sock", "import", "new.flac",
                                  "--frames", "800", "--start-frame", "40", "--decode",
                                  "--after", "2", "--no-wait"])
        record = json.loads(output.getvalue())
        self.assertEqual((status, record["event"], record["seq"]), (0, "queued", 12))
        sent = next(row["command"] for row in peer.requests if row["op"] == "command")
        self.assertEqual(sent, {"seq": 12, "command": "import", "path": str(Path("new.flac").absolute()),
                                "frames": 800, "start_frame": 40, "decode": True, "after": 2})
        self.assertTrue(peer.closed)

    def test_cli_closes_before_output_and_reports_known_vs_unknown_outcomes(self):
        for disposition, expected_exit, expected_event in (("complete", 0, "completed"),
                                                         ("reject", 2, "rejected"),
                                                         ("lost", 3, "outcome_unknown")):
            def handler(peer, request):
                if request["op"] == "command" and disposition != "complete":
                    if disposition == "lost":
                        peer.eof = True
                    else:
                        peer.reply(request, "queued", seq=1)
                        peer.event("rejected", seq=1, reason="resume_position_unknown")
                    return True
                return False
            peer = Peer(handler)
            owner = self
            class CheckedOutput(io.StringIO):
                def write(self, text):
                    owner.assertTrue(peer.closed, "stdout must never retain the socket/lease")
                    return super().write(text)
            output = CheckedOutput()
            with self.subTest(disposition=disposition), simulated(peer), mock.patch.object(sys, "stdout", output):
                status = client.main(["--socket", "/unused/control.sock", "command", '{"command":"pause"}'])
            record = json.loads(output.getvalue())
            self.assertEqual((status, record["event"], record["session"], record["seq"]),
                             (expected_exit, expected_event, "session_a", 1))


class UnixPeer:
    """A real private listener, intentionally independent of SocketControl."""

    def __init__(self, *handlers):
        self.directory = tempfile.TemporaryDirectory(prefix="ffw_client_")
        self.path = str(Path(self.directory.name) / "control.sock")
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(self.path)
        self.listener.listen(2)
        self.listener.settimeout(5)
        self.handlers, self.errors = handlers, []
        self.thread = threading.Thread(target=self.run, daemon=True)

    def run(self):
        try:
            for handler in self.handlers:
                endpoint, _ = self.listener.accept()
                with endpoint:
                    endpoint.settimeout(5)
                    with endpoint.makefile("rb") as reader:
                        handler(endpoint, reader)
        except BaseException as error:
            self.errors.append(error)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, kind, *_):
        self.thread.join(6)
        self.listener.close()
        self.directory.cleanup()
        if kind is None:
            if self.thread.is_alive():
                raise AssertionError("Unix test server did not terminate")
            if self.errors:
                raise self.errors[0]


class UnixSocketClientTests(unittest.TestCase):
    def read(self, reader, operation):
        line = reader.readline(client.MAX_REQUEST_BYTES + 1)
        self.assertTrue(line.endswith(b"\n"))
        row = json.loads(line)
        self.assertEqual(row["op"], operation)
        if operation != "hello":
            self.assertEqual(row["session"], "unix_session")
        return row

    def reply(self, endpoint, request, event, **fields):
        endpoint.sendall(encode({"schema": client.SCHEMA, "event": event, "id": request["id"],
                                 "session": "unix_session", **fields}))

    def handshake(self, endpoint, reader, *, next_seq=1):
        self.reply(endpoint, self.read(reader, "hello"), "hello", next_seq=next_seq, cursor=0,
                   oldest_cursor=1, pending_commands=0)

    def admit(self, endpoint, reader):
        self.handshake(endpoint, reader)
        self.reply(endpoint, self.read(reader, "claim"), "claimed", lease=9, lease_seconds=1,
                   next_seq=1, cursor=0, pending_commands=0)
        self.reply(endpoint, self.read(reader, "subscribe"), "subscribed", after=0, cursor=0, oldest_cursor=1)
        return self.read(reader, "command")

    def test_real_socket_heartbeat_interleaving_and_observed_completion(self):
        def handler(endpoint, reader):
            command = self.admit(endpoint, reader)
            self.reply(endpoint, command, "queued", seq=1)
            endpoint.sendall(encode({"schema": client.SCHEMA, "event": "session_event", "session": "unix_session",
                                     "cursor": 1, "record": {"schema": client.SESSION_SCHEMA, "event": "accepted",
                                                               "seq": 1, "command": "pause"}}))
            heartbeat = self.read(reader, "heartbeat")
            self.assertEqual(heartbeat["lease"], 9)
            self.reply(endpoint, heartbeat, "renewed", lease=9, lease_seconds=1)
            event = encode({"schema": client.SCHEMA, "event": "session_event", "session": "unix_session",
                            "cursor": 2, "record": {"schema": client.SESSION_SCHEMA, "event": "completed",
                                                      "seq": 1, "command": "pause", "frame": 384}})
            endpoint.sendall(event[:13])
            endpoint.sendall(event[13:])
            self.reply(endpoint, self.read(reader, "release"), "released", lease=9)
            self.assertEqual(reader.read(1), b"")
        with UnixPeer(handler) as server:
            with client.SessionClient(server.path, timeout=3) as controller:
                result = controller.command({"command": "pause"})
        self.assertEqual((result["event"], result["frame"]), ("completed", 384))

    def test_real_socket_wait_observes_sigterm_stop_before_eof(self):
        def handler(endpoint, reader):
            self.handshake(endpoint, reader)
            self.reply(endpoint, self.read(reader, "subscribe"), "subscribed", after=0, cursor=0, oldest_cursor=1)
            endpoint.sendall(encode({"schema": client.SCHEMA, "event": "session_event", "session": "unix_session",
                                     "cursor": 1, "record": {"schema": client.SESSION_SCHEMA, "event": "stopped",
                                                               "reason": "SIGTERM", "stop_confirmed": True}}))
            # Service exit follows the final event. The observer must return that
            # evidence without another receive turning it into a connection error.
        with UnixPeer(handler) as server:
            with client.SessionClient(server.path, timeout=3) as controller:
                result = controller.events(wait_timeout=2)
        self.assertEqual(result["cursor"], 1)
        self.assertEqual(result["events"][0]["record"],
                         {"schema": client.SESSION_SCHEMA, "event": "stopped",
                          "reason": "SIGTERM", "stop_confirmed": True})

    def test_real_socket_lost_ack_then_reconnect_and_result_without_resubmit(self):
        def dropped(endpoint, reader):
            command = self.admit(endpoint, reader)
            self.assertEqual(command["command"], {"seq": 1, "command": "pause"})
        def reconciled(endpoint, reader):
            self.handshake(endpoint, reader, next_seq=2)
            request = self.read(reader, "result")
            self.reply(endpoint, request, "result", result={"seq": 1, "command": "pause",
                                                            "event": "completed", "frame": 64})
            self.assertEqual(reader.read(1), b"")
        with UnixPeer(dropped, reconciled) as server:
            controller = client.SessionClient(server.path, timeout=3)
            with self.assertRaises(client.OutcomeUnknown) as caught:
                controller.command({"command": "pause"})
            controller.connect()
            result = controller.result(caught.exception.seq)
            controller.close()
        self.assertEqual((caught.exception.session, caught.exception.seq, result["frame"]), ("unix_session", 1, 64))

    def test_cli_subprocess_no_wait_disconnects_with_exact_receipt(self):
        def handler(endpoint, reader):
            request = self.admit(endpoint, reader)
            self.reply(endpoint, request, "queued", seq=1)
            self.reply(endpoint, self.read(reader, "release"), "released", lease=9)
            self.assertEqual(reader.read(1), b"")
        with UnixPeer(handler) as server:
            run = subprocess.run([sys.executable, str(ROOT / "scripts/playback/session_client.py"),
                                  "--socket", server.path, "--timeout", "3", "command",
                                  '{"command":"next"}', "--no-wait"], capture_output=True, text=True, timeout=5)
        self.assertEqual(run.returncode, 0, run.stderr + run.stdout)
        receipt = json.loads(run.stdout)
        self.assertEqual((receipt["event"], receipt["session"], receipt["seq"]), ("queued", "unix_session", 1))


if __name__ == "__main__":
    unittest.main()
