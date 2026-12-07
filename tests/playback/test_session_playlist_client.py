"""Playlist client requests use the existing complete-observation protocol."""
import io
import json
from pathlib import Path
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))
import session_client as client
from test_session_client import Peer, simulated


class PlaylistClientTests(unittest.TestCase):
    def make(self, **options):
        return client.SessionClient("/unused/control.sock", timeout=8, **options)

    def test_batch_requests_preserve_normalized_paths_and_distinct_intent(self):
        cases = (("import_playlist", {}, {"decode": False}),
                 ("import_playlist", {"decode": True, "after": 7}, {"decode": True, "after": 7}),
                 ("replace_playlist", {}, {"decode": False, "play": False}),
                 ("replace_playlist", {"decode": True, "play": True}, {"decode": True, "play": True}))
        for name, options, expected in cases:
            peer = Peer(next_seq=9)
            with self.subTest(name=name, options=options), simulated(peer), self.make() as controller:
                receipt = getattr(controller, name)(Path("media/playlist.json"), wait=False, **options)
            payload = next(row["command"] for row in peer.requests if row["op"] == "command")
            self.assertEqual(payload, {"seq": 9, "command": name,
                                       "path": str(Path("media/playlist.json").absolute()), **expected})
            self.assertEqual((receipt["event"], receipt["session"], receipt["seq"]), ("queued", "session_a", 9))
            self.assertEqual(sum(row["op"] == "claim" for row in peer.requests), 1)
            self.assertEqual(sum(row["op"] == "release" for row in peer.requests), 1)

    def test_invalid_inputs_never_open_a_connection(self):
        shared = ({"path": b"playlist.json"}, {"path": ""}, {"path": "bad\x00path"},
                  {"path": "https://example.invalid/playlist"}, {"path": "a" * 1025},
                  {"path": "\ud800"}, {"decode": 1}, {"decode": None})
        for name, extra in (("import_playlist", ({"after": True}, {"after": 0})),
                            ("replace_playlist", ({"play": 1}, {"play": None}))):
            for fields in (*shared, *extra):
                peer = Peer()
                with self.subTest(name=name, fields=fields), simulated(peer), self.assertRaises(client.ClientError):
                    getattr(self.make(), name)(**{"path": "selection.json", **fields})
                self.assertFalse(peer.requests)
                self.assertEqual(peer.connections, 0)

    def test_waiting_tracks_complete_batch_receipt_and_renews_writer_lease(self):
        for name in ("import_playlist", "replace_playlist"):
            def handler(peer, request):
                if request["op"] != "command":
                    return False
                seq = request["command"]["seq"]
                peer.reply(request, "queued", seq=seq)
                peer.event("accepted", seq=seq, command=name)
                peer.scheduled.append((104.0, lambda: peer.event("started", seq=seq, state="playing")))
                peer.scheduled.append((104.5, lambda: peer.event(
                    "completed", seq=seq, command=name, state="playing",
                    effect="playlist_replaced" if name == "replace_playlist" else "playlist_imported",
                    imported_tracks=[1, 2], imported_entries=[8, 9], imported_programs=[8, 9],
                    source_programs=[2, 3], imported_frames=1377, playlist_sha256="a" * 64)))
                return True
            peer = Peer(handler)
            with self.subTest(name=name), simulated(peer) as clock, self.make() as controller:
                receipt = getattr(controller, name)("selection.json")
                self.assertEqual(clock.now, 104.5)
            self.assertEqual(receipt["imported_programs"], [8, 9])
            self.assertEqual(receipt["playlist_sha256"], "a" * 64)
            self.assertIn("heartbeat", [row["op"] for row in peer.requests])
            self.assertEqual(sum(row["op"] == "command" for row in peer.requests), 1)

    def test_explicit_retry_requires_exact_session_and_changed_payload_conflicts(self):
        peer = Peer()
        with simulated(peer), self.assertRaisesRegex(client.ClientError, "session_required"):
            self.make().replace_playlist("selection.json", seq=4)
        self.assertEqual(peer.connections, 0)
        peer = Peer(incarnation="new_owner")
        with simulated(peer), self.assertRaisesRegex(client.ClientError, "session_mismatch"):
            self.make(expected_session="old_owner").replace_playlist("selection.json", seq=4)
        self.assertEqual([row["op"] for row in peer.requests], ["hello"])

        peer = Peer(next_seq=4)
        with simulated(peer), self.make() as controller:
            first = controller.replace_playlist("selection.json", wait=False)
            controller.replace_playlist("selection.json", seq=first["seq"], wait=False)
            with self.assertRaisesRegex(client.ClientError, "sequence_conflict"):
                controller.replace_playlist("selection.json", play=True, seq=first["seq"], wait=False)
        commands = [row["command"] for row in peer.requests if row["op"] == "command"]
        self.assertEqual(commands, [commands[0], commands[0]])

    def test_unknown_outcome_never_resubmits_selection_automatically(self):
        def handler(peer, request):
            if request["op"] == "command":
                peer.eof = True
                return True
            return False
        peer = Peer(handler, next_seq=12)
        with simulated(peer), self.assertRaises(client.OutcomeUnknown) as caught:
            self.make().import_playlist("selection.json")
        self.assertEqual((caught.exception.session, caught.exception.seq), ("session_a", 12))
        self.assertEqual(sum(row["op"] == "command" for row in peer.requests), 1)

    def test_cli_forwards_supported_flags_and_preserves_refusal_status(self):
        cases = (("import-playlist", ["--decode", "--after", "6", "--no-wait"],
                  "import_playlist", {"decode": True, "after": 6, "seq": None, "wait": False}),
                 ("replace-playlist", ["--decode", "--play"],
                  "replace_playlist", {"decode": True, "play": True, "seq": None, "wait": True}))
        for operation, flags, method, options in cases:
            with self.subTest(operation=operation), mock.patch.object(client, "SessionClient") as factory:
                owner = factory.return_value
                getattr(owner, method).return_value = {"event": "rejected", "reason": "playlist_track_limit", "seq": 1}
                output = io.StringIO()
                with mock.patch("sys.stdout", output):
                    status = client.main(["--socket", "/unused/control.sock", operation, "selection.json", *flags])
                self.assertEqual(status, 2)
                getattr(owner, method).assert_called_once_with("selection.json", **options)
                self.assertEqual(json.loads(output.getvalue())["reason"], "playlist_track_limit")
                factory.return_value.__exit__.assert_called_once()

    def test_cli_refuses_ranges_and_mixed_append_replacement_fields(self):
        for operation, fields in (("import-playlist", ["--play"]),
                                  ("replace-playlist", ["--after", "1"]),
                                  ("import-playlist", ["--frames", "5"]),
                                  ("replace-playlist", ["--start-frame", "0"])):
            with self.subTest(operation=operation, fields=fields), mock.patch("sys.stderr", io.StringIO()), \
                    mock.patch.object(client, "SessionClient") as factory, self.assertRaises(SystemExit):
                client.main(["--socket", "/unused/control.sock", operation, "selection.json", *fields])
            factory.assert_not_called()


if __name__ == "__main__":
    unittest.main()
