"""Real Unix-socket tests for bounded attachable Session control."""
import errno
import json
import os
from pathlib import Path
import socket
import stat
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
import session_socket as control


class SocketControlTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.path = self.directory / "control.sock"
        self.clock = [100.0]
        self.state = {"sequence": 0, "done": False, "state": "paused",
                      "frame": 0, "queue": {"entries": [{"id": 1, "track": 0}]}}
        self.results = {}
        self.owner = control.SocketControl(
            self.path, snapshot=lambda: dict(self.state),
            result=lambda sequence: self.results.get(sequence),
            clock=lambda: self.clock[0], incarnation="test-session")
        self.addCleanup(self.owner.close)
        self.records, self.buffers, self.ended = {}, {}, set()
        self.request_id = 0

    def connect(self):
        peer = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(peer.close)
        peer.settimeout(1.0)
        peer.connect(str(self.path))
        peer.setblocking(False)
        self.records[peer] = []
        self.buffers[peer] = bytearray()
        self.owner.service()
        return peer

    def collect(self, peer):
        while True:
            try:
                data = peer.recv(8192)
            except BlockingIOError:
                break
            except ConnectionResetError:
                self.ended.add(peer)
                break
            if not data:
                self.ended.add(peer)
                break
            self.buffers[peer].extend(data)
        while b"\n" in self.buffers[peer]:
            line, _, tail = self.buffers[peer].partition(b"\n")
            self.buffers[peer] = bytearray(tail)
            row = json.loads(line)
            self.assertEqual(row["schema"], control.SCHEMA)
            self.assertEqual(row["session"], self.owner.incarnation)
            self.records[peer].append(row)

    def send(self, peer, operation, **fields):
        self.request_id += 1
        request = {"op": operation, "id": self.request_id}
        if operation != "hello":
            request["session"] = self.owner.incarnation
        request.update(fields)
        peer.sendall((json.dumps(request, separators=(",", ":")) + "\n").encode())
        return self.request_id

    def reply(self, peer, request_id):
        for _ in range(32):
            self.owner.service()
            self.collect(peer)
            for index, row in enumerate(self.records[peer]):
                if row.get("id") == request_id:
                    return self.records[peer].pop(index)
        self.fail(f"no response to request {request_id}")

    def request(self, peer, operation, **fields):
        return self.reply(peer, self.send(peer, operation, **fields))

    def claim(self, peer):
        response = self.request(peer, "claim")
        self.assertEqual(response["event"], "claimed")
        return response["lease"]

    def command(self, peer, lease, seq, kind="play", **fields):
        return self.request(peer, "command", lease=lease,
                            command={"seq": seq, "command": kind, **fields})

    def test_private_socket_retains_path_and_refuses_reuse(self):
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        self.assertTrue(stat.S_ISSOCK(self.path.stat().st_mode))
        self.owner.close()
        self.owner.close()
        self.assertTrue(self.path.exists())
        with self.assertRaisesRegex(control.SocketControlError, "socket_path_exists"):
            control.SocketControl(self.path, snapshot=lambda: {}, result=lambda _: None)

    def test_parent_requires_owner_only_directory_and_refuses_symlink(self):
        public = self.directory / "public"
        public.mkdir(mode=0o755)
        with self.assertRaisesRegex(control.SocketControlError, "socket_directory_not_private"):
            control.SocketControl(public / "control.sock", snapshot=lambda: {}, result=lambda _: None)
        private = self.directory / "private"
        private.mkdir(mode=0o700)
        alias = self.directory / "alias"
        alias.symlink_to(private, target_is_directory=True)
        with self.assertRaisesRegex(control.SocketControlError, "socket_directory_not_private"):
            control.SocketControl(alias / "control.sock", snapshot=lambda: {}, result=lambda _: None)

    def test_existing_file_or_dangling_symlink_is_never_replaced(self):
        existing = self.directory / "existing"
        existing.write_bytes(b"preserve")
        dangling = self.directory / "dangling"
        dangling.symlink_to(self.directory / "absent")
        for path in (existing, dangling):
            with self.subTest(path=path.name):
                with self.assertRaisesRegex(control.SocketControlError, "socket_path_exists"):
                    control.SocketControl(path, snapshot=lambda: {}, result=lambda _: None)
        self.assertEqual(existing.read_bytes(), b"preserve")
        self.assertTrue(dangling.is_symlink())

    def test_constructor_never_calls_owner_or_clock(self):
        callback = mock.Mock(side_effect=AssertionError("owner not bound"))
        adapter = control.SocketControl(self.directory / "second.sock", snapshot=callback,
                                        result=callback, clock=callback, incarnation="second")
        self.addCleanup(adapter.close)
        callback.assert_not_called()

    def test_configuration_and_directory_owner_are_checked(self):
        for seconds in (True, 0, 61, 10 ** 1000, float("nan"), float("inf"), "10"):
            with self.subTest(seconds=seconds):
                with self.assertRaisesRegex(control.SocketControlError, "invalid_control_configuration"):
                    control.SocketControl(self.directory / "bad.sock", snapshot=lambda: {},
                                          result=lambda _: None, lease_seconds=seconds)
        with mock.patch.object(control.os, "getuid", return_value=os.getuid() + 1):
            with self.assertRaisesRegex(control.SocketControlError, "socket_directory_not_private"):
                control.SocketControl(self.directory / "alien.sock", snapshot=lambda: {},
                                      result=lambda _: None)

    def test_hello_and_state_pair_snapshot_with_exact_cursor(self):
        peer = self.connect()
        self.owner.emit({"event": "ready"})
        hello = self.request(peer, "hello")
        self.assertEqual(hello["event"], "hello")
        self.assertEqual((hello["next_seq"], hello["cursor"], hello["oldest_cursor"]), (1, 1, 1))
        response = self.request(peer, "state")
        self.assertEqual(response["state"], self.state)
        self.assertEqual((response["next_seq"], response["cursor"], response["oldest_cursor"]), (1, 1, 1))
        self.assertIsNone(self.owner.read())

    def test_pending_fifo_count_is_paired_with_the_owner_cursor(self):
        peer = self.connect()
        claimed = self.request(peer, "claim")
        self.assertEqual(claimed["pending_commands"], 0)
        self.command(peer, claimed["lease"], 1, "pause")
        self.command(peer, claimed["lease"], 1, "pause")
        for operation in ("hello", "state", "claim"):
            reply = self.request(peer, operation)
            self.assertEqual((reply["pending_commands"], reply["cursor"]), (2, 0))
        self.assertEqual(self.owner.read()["seq"], 1)
        self.state["sequence"] = 1
        self.owner.emit({"event": "completed", "seq": 1, "command": "pause"})
        reply = self.request(peer, "state")
        self.assertEqual((reply["pending_commands"], reply["cursor"]), (1, 1))
        self.assertEqual(self.owner.read()["seq"], 1)
        self.owner.emit({"event": "completed", "seq": 1, "command": "pause", "replayed": True})
        reply = self.request(peer, "state")
        self.assertEqual((reply["pending_commands"], reply["cursor"], reply["next_seq"]), (0, 2, 2))

    def test_incarnation_fences_every_operation_after_hello(self):
        peer = self.connect()
        for operation, fields in (
            ("state", {}), ("claim", {}), ("heartbeat", {"lease": 1}),
            ("release", {"lease": 1}), ("result", {"seq": 1}),
            ("subscribe", {"after": 0}),
            ("command", {"lease": 1, "command": {"seq": 1, "command": "play"}}),
        ):
            with self.subTest(operation=operation):
                response = self.request(peer, operation, session="old-incarnation", **fields)
                self.assertEqual(response["reason"], "session_mismatch")
        self.assertIsNone(self.owner.read())

    def test_strict_envelopes_and_json_do_not_fail_healthy_clients(self):
        healthy = self.connect()
        for wire in (
            b'{"op":"hello","id":1,"id":2}\n',
            b'{"op":"hello","id":NaN}\n',
            b'{"op":"hello","id":Infinity}\n',
            b'{"op":"hello","id":1e999}\n',
            b'{"op":"hello","id":true}\n',
            b'{"op":"hello","id":0}\n',
            b'{"op":"hello","id":9007199254740992}\n',
            b'{"op":"hello","id":1,"extra":' + b'[' * 40 + b'0' + b']' * 40 + b'}\n',
            b'[]\n', b'not json\n', b'\xff\n',
        ):
            with self.subTest(wire=wire):
                bad = self.connect()
                bad.sendall(wire)
                self.owner.service()
                self.collect(bad)
                self.assertIn(bad, self.ended)
                self.assertEqual(self.request(healthy, "hello")["event"], "hello")
                self.assertIsNone(self.owner.read())
        self.assertEqual(self.request(healthy, "hello", schema=control.SCHEMA)["reason"], "invalid_request")
        self.assertEqual(self.request(healthy, "unknown")["reason"], "invalid_request")

    def test_fragmentation_pipelining_and_oversize_are_bounded(self):
        peer = self.connect()
        peer.sendall(b'{"op":"hello",')
        self.owner.service()
        self.collect(peer)
        self.assertEqual(self.records[peer], [])
        peer.sendall(b'"id":100}\n{"op":"hello","id":101}\n')
        self.owner.service()
        self.collect(peer)
        self.assertEqual([row["id"] for row in self.records[peer]], [100])
        self.owner.service()
        self.collect(peer)
        self.assertEqual([row["id"] for row in self.records[peer]], [100, 101])
        peer.sendall(b"x" * control.MAX_INPUT_BYTES)
        self.owner.service()
        self.collect(peer)
        self.assertIn(peer, self.ended)
        self.assertIsNone(self.owner.read())

    def test_connection_limit_preserves_admitted_clients(self):
        clients = [self.connect() for _ in range(control.MAX_CLIENTS)]
        extra = self.connect()
        self.collect(extra)
        self.assertIn(extra, self.ended)
        for peer in clients:
            self.assertEqual(self.request(peer, "hello")["event"], "hello")
        self.assertEqual(len(self.owner._clients), control.MAX_CLIENTS)

    def test_listener_pressure_preserves_writer_and_later_accepts_waiting_peer(self):
        writer = self.connect()
        lease = self.claim(writer)
        listener = mock.Mock(wraps=self.owner._listener)
        listener.accept.side_effect = OSError(errno.EMFILE, "descriptor pressure")
        with mock.patch.object(self.owner, "_listener", listener):
            status = self.request(writer, "state")
            self.assertEqual(status["state"], self.state)
            self.assertEqual(status["admission"], {
                "failures": 1, "last_error": "process_descriptor_limit", "retry_after_ms": 50})
            pending = self.connect()
            identifier = self.send(pending, "hello")
            self.owner.service()
            self.collect(pending)
            self.assertEqual(self.records[pending], [])
            self.assertEqual(len(self.owner._clients), 1)
            self.assertEqual(self.command(writer, lease, 1, "pause")["event"], "queued")
            self.assertEqual(self.owner.read(), {"seq": 1, "command": "pause"})
            self.assertEqual(listener.accept.call_count, 1)

            listener.accept.side_effect = None
            self.clock[0] += control.ACCEPT_RETRY_SECONDS
            hello = self.reply(pending, identifier)
            self.assertEqual(hello["event"], "hello")
            self.assertEqual(hello["admission"]["retry_after_ms"], 0)
            self.assertEqual(len(self.owner._clients), 2)
            self.assertEqual(self.request(pending, "claim")["reason"], "writer_busy")
            self.assertEqual(self.command(writer, lease, 2, "stop")["event"], "queued")
            self.assertEqual(self.owner.read(), {"seq": 2, "command": "stop"})

    def test_each_client_gets_one_decode_per_checkpoint(self):
        first, second = self.connect(), self.connect()
        for index in range(10):
            first.sendall((json.dumps({"op": "hello", "id": index + 100}) + "\n").encode())
        identifier = self.send(second, "hello")
        self.owner.service()
        self.collect(first)
        self.collect(second)
        self.assertEqual(len(self.records[first]), 1)
        self.assertEqual(self.records[second][0]["id"], identifier)

    def test_lease_is_connection_bound_and_monotonic(self):
        first, second = self.connect(), self.connect()
        lease = self.claim(first)
        self.assertEqual(self.claim(first), lease)
        self.assertEqual(self.request(second, "claim")["reason"], "writer_busy")
        self.assertEqual(self.command(second, lease, 1)["reason"], "lease_invalid")
        self.assertEqual(self.request(second, "heartbeat", lease=lease)["reason"], "lease_invalid")
        self.assertEqual(self.request(second, "release", lease=lease)["reason"], "lease_invalid")
        self.assertEqual(self.request(first, "release", lease=lease)["event"], "released")
        replacement = self.claim(second)
        self.assertGreater(replacement, lease)
        self.assertEqual(self.command(first, lease, 1)["reason"], "lease_invalid")
        self.assertEqual(self.command(second, replacement, 1)["event"], "queued")
        self.assertEqual(self.owner.read(), {"seq": 1, "command": "play"})

    def test_expiry_and_heartbeat_use_monotonic_deadline(self):
        first, second = self.connect(), self.connect()
        lease = self.claim(first)
        self.clock[0] += 9
        renewed = self.request(first, "heartbeat", lease=lease)
        self.assertEqual(renewed["event"], "renewed")
        self.assertEqual(renewed["lease_seconds"], 10)
        self.clock[0] += 9
        self.assertEqual(self.request(second, "claim")["reason"], "writer_busy")
        self.clock[0] += 1
        self.assertEqual(self.command(first, lease, 1)["reason"], "lease_invalid")
        replacement = self.claim(second)
        self.assertGreater(replacement, lease)
        self.clock[0] -= 100
        self.assertEqual(self.command(first, lease, 1)["reason"], "lease_invalid")

    def test_disconnect_keeps_admitted_fifo_and_reserved_sequences(self):
        first = self.connect()
        lease = self.claim(first)
        self.assertEqual(self.command(first, lease, 30)["event"], "queued")
        self.assertEqual(self.command(first, lease, 2, "pause")["event"], "queued")
        first.close()
        self.owner.service()
        second = self.connect()
        claimed = self.request(second, "claim")
        self.assertGreater(claimed["lease"], lease)
        self.assertEqual(claimed["next_seq"], 31)
        self.assertEqual(self.request(second, "hello")["next_seq"], 31)
        self.assertEqual(self.request(second, "state")["next_seq"], 31)
        self.assertEqual(self.owner.read(), {"seq": 30, "command": "play"})
        self.state["sequence"] = 30  # Real owner admission precedes the next service pass.
        self.assertEqual(self.owner.read(), {"seq": 2, "command": "pause"})
        self.assertIsNone(self.owner.read())
        self.assertEqual(self.request(second, "state")["next_seq"], 31)

    def test_rejected_unadmitted_sequence_does_not_poison_future_claims(self):
        peer = self.connect()
        lease = self.claim(peer)
        self.command(peer, lease, control.MAX_SAFE_INT, "unknown-command")
        self.assertIsNone(self.request(peer, "state")["next_seq"])
        self.assertEqual(self.owner.read()["seq"], control.MAX_SAFE_INT)
        # Session rejects an unknown command before remembering its sequence.
        self.assertEqual(self.request(peer, "state")["next_seq"], 1)
        self.assertEqual(self.request(peer, "claim")["next_seq"], 1)

    def test_exhausted_sequence_space_still_allows_inspection_and_exact_retry(self):
        peer = self.connect()
        self.state["sequence"] = control.MAX_SAFE_INT
        claim = self.request(peer, "claim")
        self.assertIsNone(claim["next_seq"])
        self.assertIsNone(self.request(peer, "hello")["next_seq"])
        self.assertIsNone(self.request(peer, "state")["next_seq"])
        saved = {"event": "completed", "seq": control.MAX_SAFE_INT, "command": "pause"}
        self.results[control.MAX_SAFE_INT] = saved
        self.assertEqual(self.request(peer, "result", seq=control.MAX_SAFE_INT)["result"], saved)
        self.assertEqual(self.command(peer, claim["lease"], control.MAX_SAFE_INT, "pause")["event"],
                         "queued")
        self.assertEqual(self.owner.read(), {"seq": control.MAX_SAFE_INT, "command": "pause"})

    def test_expiry_does_not_revoke_already_queued_command(self):
        peer = self.connect()
        lease = self.claim(peer)
        self.command(peer, lease, 7, "seek", frame=42)
        self.clock[0] += 10
        self.owner.service()
        self.assertEqual(self.owner.read(), {"seq": 7, "command": "seek", "frame": 42})
        self.assertEqual(self.command(peer, lease, 8)["reason"], "lease_invalid")

    def test_command_backpressure_is_explicit_and_does_not_reserve_rejected_sequence(self):
        peer = self.connect()
        lease = self.claim(peer)
        for seq in range(1, control.MAX_PENDING_COMMANDS + 1):
            self.assertEqual(self.command(peer, lease, seq)["event"], "queued")
        self.assertEqual(self.command(peer, lease, 999)["reason"], "command_backpressure")
        self.assertEqual(self.request(peer, "hello")["next_seq"], control.MAX_PENDING_COMMANDS + 1)
        self.assertEqual(self.owner.read()["seq"], 1)
        self.assertEqual(self.command(peer, lease, control.MAX_PENDING_COMMANDS + 1)["event"], "queued")
        observed = []
        while (command := self.owner.read()) is not None:
            observed.append(command["seq"])
        self.assertEqual(observed, list(range(2, control.MAX_PENDING_COMMANDS + 2)))

    def test_sequence_validation_and_semantic_owner_authority(self):
        peer = self.connect()
        lease = self.claim(peer)
        for sequence in (True, 0, -1, 1.0, "1", control.MAX_SAFE_INT + 1):
            with self.subTest(sequence=sequence):
                self.assertEqual(self.command(peer, lease, sequence)["reason"], "invalid_request")
                self.assertIsNone(self.owner.read())
        # Exact duplicates and conflicting payloads reach the owner's own
        # replay cache. The adapter must not invent a second semantic authority.
        for kind in ("play", "play", "pause", "future-command"):
            self.assertEqual(self.command(peer, lease, 1, kind)["event"], "queued")
        self.assertEqual([self.owner.read()["command"] for _ in range(4)],
                         ["play", "play", "pause", "future-command"])

    def test_results_distinguish_transport_queue_owner_result_and_unavailable(self):
        peer = self.connect()
        lease = self.claim(peer)
        self.command(peer, lease, 5)
        self.assertEqual(self.request(peer, "result", seq=5)["result"],
                         {"event": "queued", "seq": 5, "command": "play"})
        saved = {"event": "completed", "seq": 5, "command": "play", "state": "ended"}
        self.results[5] = saved
        self.assertEqual(self.request(peer, "result", seq=5)["result"], saved)
        self.assertEqual(self.request(peer, "result", seq=99)["reason"], "result_unavailable")
        for sequence in (False, 0, 1.0, "5"):
            self.assertEqual(self.request(peer, "result", seq=sequence)["reason"], "invalid_request")
        self.assertEqual(self.owner.read()["seq"], 5)
        self.assertIsNone(self.owner.read())

    def test_readonly_queries_never_enter_command_fifo(self):
        peer = self.connect()
        for _ in range(1100):
            self.assertEqual(self.request(peer, "state")["state"]["sequence"], 0)
        self.assertIsNone(self.owner.read())
        self.assertEqual(self.request(peer, "hello")["next_seq"], 1)

    def test_terminal_owner_rejects_new_commands_with_valid_lease(self):
        peer = self.connect()
        lease = self.claim(peer)
        self.state["done"] = True
        self.assertEqual(self.command(peer, lease, 1)["reason"], "session_ended")
        self.assertEqual(self.request(peer, "state")["state"]["done"], True)
        self.assertIsNone(self.owner.read())

    def test_replay_is_incremental_ordered_and_preserves_records(self):
        original = {"event": "ready", "nested": {"name": "original"}}
        self.owner.emit(original)
        original["nested"]["name"] = "mutated"
        for index in range(1, 10):
            self.owner.emit({"event": "position", "frame": index})
        peer = self.connect()
        response = self.request(peer, "subscribe", after=0)
        self.assertEqual(response["event"], "subscribed")
        self.assertEqual(response["cursor"], 10)
        events = self.records[peer]
        self.assertEqual(len(events), control.MAX_REPLAY_PER_SERVICE)
        self.assertEqual(events[0]["record"]["nested"]["name"], "original")
        self.assertEqual(events[0]["record"]["schema"], control.SESSION_SCHEMA)
        self.assertNotIn("id", events[0])
        for _ in range(5):
            self.owner.service()
            self.collect(peer)
        self.assertEqual([row["cursor"] for row in events], list(range(1, 11)))
        self.owner.emit({"event": "completed", "seq": 1})
        self.owner.service()
        self.collect(peer)
        self.assertEqual(events[-1]["cursor"], 11)

    def test_history_bounds_gap_errors_and_state_recovery(self):
        for _ in range(control.MAX_HISTORY_EVENTS + 2):
            self.owner.emit({"event": "tick"})
        peer = self.connect()
        self.assertEqual(self.request(peer, "subscribe", after=0)["reason"], "event_history_unavailable")
        self.assertEqual(self.request(peer, "subscribe", after=self.owner.cursor + 1)["reason"], "invalid_cursor")
        self.assertEqual(self.request(peer, "subscribe", after=True)["reason"], "invalid_cursor")
        response = self.request(peer, "state")
        self.assertEqual(response["oldest_cursor"], 3)
        self.assertEqual(self.request(peer, "subscribe", after=response["cursor"])["event"], "subscribed")
        self.owner.emit({"event": "new"})
        self.owner.service()
        self.collect(peer)
        self.assertEqual([row["cursor"] for row in self.records[peer]], [response["cursor"] + 1])
        for _ in range(control.MAX_HISTORY_EVENTS):
            self.owner.emit({"event": "large", "text": "a" * 3900})
        self.assertLessEqual(len(self.owner._history), control.MAX_HISTORY_EVENTS)
        self.assertLessEqual(self.owner._history_bytes, control.MAX_HISTORY_BYTES)

    def test_live_history_loss_is_explicit_and_isolates_slow_client(self):
        lagging, healthy = self.connect(), self.connect()
        subscribe = self.request(lagging, "subscribe", after=0)
        for _ in range(control.MAX_HISTORY_EVENTS + 1):
            self.owner.emit({"event": "tick"})
        self.owner.service()
        self.collect(lagging)
        self.assertIn(lagging, self.ended)
        self.assertEqual(self.records[lagging][-1]["reason"], "event_history_unavailable")
        self.assertEqual(self.records[lagging][-1]["id"], subscribe["id"])
        self.assertEqual(self.request(healthy, "hello")["event"], "hello")

    def test_slow_output_disconnect_does_not_affect_healthy_owner(self):
        slow, healthy = self.connect(), self.connect()
        endpoint = self.owner._clients[0]
        endpoint.socket.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1024)
        self.state["padding"] = "x" * 7000
        for _ in range(128):
            if endpoint not in self.owner._clients:
                break
            self.send(slow, "state")
            self.owner.service()
            self.assertLessEqual(endpoint.output_bytes, control.MAX_OUTPUT_BYTES)
        self.assertNotIn(endpoint, self.owner._clients)
        self.assertEqual(self.request(healthy, "state")["state"], self.state)
        lease = self.claim(healthy)
        self.assertEqual(self.command(healthy, lease, 1)["event"], "queued")
        self.assertEqual(self.owner.read()["seq"], 1)

    def test_emit_uses_no_callbacks_or_sockets_and_service_uses_no_filesystem(self):
        peer = self.connect()
        self.request(peer, "subscribe", after=0)
        with mock.patch.object(self.owner, "_snapshot", side_effect=AssertionError("callback")), \
                mock.patch.object(self.owner, "_result", side_effect=AssertionError("callback")):
            self.owner.emit({"event": "ready"})
        self.collect(peer)
        self.assertEqual(self.records[peer], [])
        with mock.patch("builtins.open", side_effect=AssertionError("filesystem")), \
                mock.patch.object(control.Path, "lstat", side_effect=AssertionError("filesystem")), \
                mock.patch.object(control.os, "open", side_effect=AssertionError("filesystem")), \
                mock.patch.object(control.os, "chmod", side_effect=AssertionError("filesystem")), \
                mock.patch.object(control.os, "stat", side_effect=AssertionError("filesystem")):
            self.owner.service()
            self.collect(peer)
            self.assertEqual(self.request(peer, "state")["event"], "state")
            self.owner.drain(timeout=0)
            self.owner.close()
        self.assertEqual(self.records[peer][0]["record"]["event"], "ready")

    def test_drain_flushes_terminal_retained_tail_without_prequeued_bytes(self):
        peer = self.connect()
        self.request(peer, "subscribe", after=0)
        for index in range(9):
            self.owner.emit({"event": "position", "frame": index})
        self.owner.emit({"event": "stopped", "stop_confirmed": True})
        self.state["done"] = True
        self.assertFalse(any(client.outgoing for client in self.owner._clients))
        self.assertTrue(self.owner.drain(timeout=1))
        self.collect(peer)
        self.assertEqual([row["cursor"] for row in self.records[peer]], list(range(1, 11)))
        self.assertEqual(self.records[peer][-1]["record"]["event"], "stopped")

    def test_drain_deadline_and_idle_wait_are_bounded(self):
        peer = self.connect()
        endpoint = self.owner._clients[0]
        self.owner._queue(endpoint, b"x" * 100)
        with mock.patch.object(self.owner, "_send"), \
                mock.patch.object(control.time, "monotonic", side_effect=[0, 0.1, 0.2]), \
                mock.patch.object(control.select, "select") as select_call:
            self.assertFalse(self.owner.drain(timeout=0.2))
            self.assertEqual(select_call.call_args.args[-1], control.WAIT_SECONDS)
        endpoint.outgoing.clear()
        endpoint.output_bytes = 0
        with mock.patch.object(control.select, "select") as select_call:
            self.owner.wait()
            self.assertEqual(select_call.call_args.args[-1], control.WAIT_SECONDS)
        for timeout in (-1, float("nan"), True, 61, 10 ** 1000):
            with self.assertRaises(control.SocketControlError):
                self.owner.drain(timeout)

    def test_invalid_owner_events_are_bounded_and_do_not_advance_cursor(self):
        for event in ([], {"event": "bad", "number": float("nan")},
                      {"schema": "other"}, {"event": "large", "text": "x" * 4096}):
            with self.subTest(event_type=type(event).__name__):
                with self.assertRaisesRegex(control.SocketControlError, "control_event_limit"):
                    self.owner.emit(event)
                self.assertEqual(self.owner.cursor, 0)
        self.owner.emit({"event": "ready"})
        self.assertEqual(self.owner.cursor, 1)


if __name__ == "__main__":
    unittest.main()
