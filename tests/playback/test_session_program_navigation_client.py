"""Logical program reads and controls retain client fencing and size bounds."""
from copy import deepcopy
import io
import json
from pathlib import Path
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
import session_client as client


def rows(count):
    return [{"program": index + 1, "source_program": index + 1,
             "entries": [index + 1], "tracks": [index], "frames": 8,
             "queue_start_frame": index * 8, "queue_end_frame": (index + 1) * 8}
            for index in range(count)]


def page(items, offset, *, revision=7, current=1):
    return {"queue_revision": revision, "current_program": current, "offset": offset,
            "next_offset": offset + 4 if offset + 4 < len(items) else None,
            "programs": deepcopy(items[offset:offset + 4])}


class ProgramNavigationClientTests(unittest.TestCase):
    def controller(self):
        controller = client.SessionClient("/unused/control.sock", expected_session="owner_a")
        self.addCleanup(controller.close)
        return controller

    def test_reads_pin_one_revision_and_never_claim_a_writer(self):
        controller, items = self.controller(), rows(9)
        calls = []

        def read(operation, deadline, **fields):
            calls.append((operation, deadline, fields))
            return page(items, fields["offset"])

        with mock.patch.object(controller, "_connect"), mock.patch.object(controller, "_roundtrip", read):
            result = controller.programs()
        self.assertEqual(result, {"queue_revision": 7, "current_program": 1, "programs": items})
        self.assertEqual([row[0] for row in calls], ["programs"] * 3)
        self.assertEqual([row[2] for row in calls],
                         [{"offset": 0, "queue_revision": None},
                          {"offset": 4, "queue_revision": 7},
                          {"offset": 8, "queue_revision": 7}])
        self.assertEqual(len({row[1] for row in calls}), 1)

    def test_all_32_occurrences_finish_in_eight_pages(self):
        controller, items = self.controller(), rows(32)
        calls = []

        def read(operation, deadline, **fields):
            calls.append(fields)
            return page(items, fields["offset"])

        with mock.patch.object(controller, "_connect"), mock.patch.object(controller, "_roundtrip", read):
            self.assertEqual(controller.programs()["programs"], items)
        self.assertEqual(len(calls), 8)

    def test_server_revision_refusal_cannot_return_a_partial_queue(self):
        controller, calls = self.controller(), []

        def read(operation, deadline, **fields):
            calls.append(fields)
            if fields["offset"]:
                raise client.RemoteError("queue_revision_mismatch", operation="programs", session="owner_a")
            return page(rows(5), 0)

        with mock.patch.object(controller, "_connect"), mock.patch.object(controller, "_roundtrip", read):
            with self.assertRaisesRegex(client.RemoteError, "queue_revision_mismatch"):
                controller.programs()
        self.assertEqual(len(calls), 2)

    def test_inconsistent_pages_are_rejected_without_retry(self):
        mutations = [
            lambda p: p.update(queue_revision=8),
            lambda p: p.update(current_program=2),
            lambda p: p.update(offset=0),
            lambda p: p.update(next_offset=4),
            lambda p: p["programs"][0].update(program=1, entries=[1]),
            lambda p: p["programs"][0].update(queue_start_frame=0),
        ]
        for mutate in mutations:
            with self.subTest(mutate=mutate):
                controller = self.controller()
                first, second = page(rows(5), 0), page(rows(5), 4)
                mutate(second)
                with mock.patch.object(controller, "_connect"), mock.patch.object(
                        controller, "_roundtrip", side_effect=[first, second]) as read:
                    with self.assertRaisesRegex(client.ProtocolError, "invalid_response"):
                        controller.programs()
                self.assertEqual(read.call_count, 2)

    def test_malformed_rows_and_cursors_never_become_program_metadata(self):
        invalid = [
            lambda p: p.update(queue_revision=True),
            lambda p: p.update(current_program=20),
            lambda p: p.update(programs=[]),
            lambda p: p.update(next_offset=0),
            lambda p: p["programs"][0].update(frames=True),
            lambda p: p["programs"][0].update(entries=[1, 1], tracks=[0, 0]),
            lambda p: p["programs"][0].update(tracks=[False]),
            lambda p: p["programs"][0].update(source_program=33),
            lambda p: p["programs"][0].update(queue_end_frame=9),
            lambda p: p["programs"][0].update(path="/private/media.wav"),
        ]
        for mutate in invalid:
            with self.subTest(mutate=mutate):
                controller = self.controller()
                malformed = page(rows(1), 0)
                mutate(malformed)
                with mock.patch.object(controller, "_connect"), mock.patch.object(
                        controller, "_roundtrip", return_value=malformed):
                    with self.assertRaisesRegex(client.ProtocolError, "invalid_response"):
                        controller.programs()

    def test_typed_controls_preserve_explicit_revision_sequence_and_wait(self):
        controller = self.controller()
        cases = [
            ("next_program", (), {"command": "next_program"}),
            ("previous_program", (), {"command": "previous_program"}),
            ("select_program", (19,), {"command": "select_program", "program": 19}),
            ("seek_program", (19, 480123), {"command": "seek_program", "program": 19, "frame": 480123}),
        ]
        with mock.patch.object(controller, "command", return_value={"event": "queued"}) as submit:
            for method, args, payload in cases:
                with self.subTest(method=method):
                    getattr(controller, method)(*args, queue_revision=0, seq=73, wait=False)
                    submit.assert_called_with({**payload, "queue_revision": 0}, seq=73, wait=False)
            controller.select_program(3)
            submit.assert_called_with({"command": "select_program", "program": 3}, seq=None, wait=True)

    def test_invalid_navigation_does_not_connect_or_submit(self):
        controller = self.controller()
        cases = [
            ("next_program", (), {"queue_revision": True}),
            ("previous_program", (), {"queue_revision": -1}),
            ("select_program", (True,), {}),
            ("select_program", (0,), {}),
            ("seek_program", (1, False), {}),
            ("seek_program", (1, -1), {}),
            ("seek_program", (1, client.MAX_SAFE_INT + 1), {}),
        ]
        with mock.patch.object(controller, "command") as submit, mock.patch.object(controller, "_connect") as connect:
            for method, args, kwargs in cases:
                with self.subTest(method=method, args=args, kwargs=kwargs):
                    with self.assertRaisesRegex(client.ClientError, "invalid_program_command"):
                        getattr(controller, method)(*args, **kwargs)
            submit.assert_not_called()
            connect.assert_not_called()

    def test_cli_typed_navigation_keeps_underscore_wire_commands(self):
        cases = [
            (["next-program"], {"command": "next_program"}),
            (["previous-program"], {"command": "previous_program"}),
            (["select-program", "8"], {"command": "select_program", "program": 8}),
            (["seek-program", "8", "480001"],
             {"command": "seek_program", "program": 8, "frame": 480001}),
        ]
        for argv, payload in cases:
            with self.subTest(argv=argv), mock.patch.object(client.SessionClient, "_connect"), mock.patch.object(
                    client.SessionClient, "command", return_value={"event": "queued", "seq": 13}) as submit:
                output = io.StringIO()
                with mock.patch.object(sys, "stdout", output):
                    code = client.main(["--socket", "/unused/control.sock", *argv,
                                        "--queue-revision", "4", "--seq", "13", "--no-wait"])
                self.assertEqual(code, 0)
                self.assertEqual(json.loads(output.getvalue())["seq"], 13)
                submit.assert_called_once_with({**payload, "queue_revision": 4}, seq=13, wait=False)

    def test_cli_programs_uses_the_read_only_inspection(self):
        expected = {"queue_revision": 0, "current_program": 1, "programs": rows(1)}
        with mock.patch.object(client.SessionClient, "_connect"), mock.patch.object(
                client.SessionClient, "programs", return_value=expected) as read, mock.patch.object(
                client.SessionClient, "command") as submit:
            output = io.StringIO()
            with mock.patch.object(sys, "stdout", output):
                code = client.main(["--socket", "/unused/control.sock", "programs"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(output.getvalue())["programs"], expected)
        read.assert_called_once_with()
        submit.assert_not_called()


if __name__ == "__main__":
    unittest.main()
