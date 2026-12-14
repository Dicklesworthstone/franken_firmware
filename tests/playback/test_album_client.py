"""Explicit album pages extend inspection without widening finite playback."""
from copy import deepcopy
import json
from pathlib import Path
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
import session_client as client
from session_queue import QueueError
from session_socket import SocketControl, _Client


def songs(count, frames=48_000):
    return [{"program": index + 1, "source_program": index + 1,
             "entries": [index + 1], "tracks": [index], "frames": frames,
             "queue_start_frame": index * frames,
             "queue_end_frame": (index + 1) * frames}
            for index in range(count)]


def page(items, offset, *, current=1, revision=1, album=True):
    return {**({"mode": "album"} if album else {}),
            "queue_revision": revision, "current_program": current,
            "offset": offset, "next_offset": offset + 4 if offset + 4 < len(items) else None,
            "programs": deepcopy(items[offset:offset + 4])}


class AlbumClientTests(unittest.TestCase):
    def controller(self):
        controller = client.SessionClient("/unused/control.sock", expected_session="album_owner")
        self.addCleanup(controller.close)
        return controller

    def read(self, items, *, album=True, current=1):
        controller, calls = self.controller(), []

        def reply(operation, deadline, **fields):
            calls.append((operation, deadline, fields))
            return page(items, fields["offset"], current=current, album=album)

        with mock.patch.object(controller, "_connect"), mock.patch.object(
                controller, "_roundtrip", reply):
            result = controller.programs()
        return result, calls

    def invalid_pages(self, pages):
        controller = self.controller()
        with mock.patch.object(controller, "_connect"), mock.patch.object(
                controller, "_roundtrip", side_effect=pages) as read:
            with self.assertRaisesRegex(client.ProtocolError, "invalid_response"):
                controller.programs()
        return read.call_count

    def test_128_songs_cover_two_hours_under_one_read_deadline(self):
        items = songs(128, frames=2_700_000)
        result, calls = self.read(items, current=128)
        self.assertEqual(result, {"mode": "album", "queue_revision": 1,
                                  "current_program": 128, "programs": items})
        self.assertEqual(items[-1]["queue_end_frame"], 345_600_000)
        self.assertEqual([row[0] for row in calls], ["programs"] * 32)
        self.assertEqual([row[2] for row in calls], [
            {"offset": offset, "queue_revision": 1 if offset else None}
            for offset in range(0, 128, 4)])
        self.assertEqual(len({row[1] for row in calls}), 1)

    def test_single_two_hour_song_is_not_split_into_receiver_windows(self):
        items = songs(1, frames=345_600_000)
        result, calls = self.read(items)
        self.assertEqual(result["programs"], items)
        self.assertEqual(len(calls), 1)

    def test_album_mode_is_explicit_and_cannot_change_between_pages(self):
        for invalid in (None, False, 1, [], "finite", "ALBUM"):
            with self.subTest(mode=invalid):
                malformed = page(songs(1), 0)
                malformed["mode"] = invalid
                self.assertEqual(self.invalid_pages([malformed]), 1)
        for first_album, second_album in ((True, False), (False, True)):
            with self.subTest(first_album=first_album):
                items = songs(5)
                self.assertEqual(self.invalid_pages([
                    page(items, 0, album=first_album),
                    page(items, 4, album=second_album)]), 2)

    def test_album_rows_reject_invalid_numbers_ranges_and_song_identity(self):
        mutations = [
            lambda p: p.update(offset=True),
            lambda p: p.update(queue_revision=True),
            lambda p: p.update(current_program=True),
            lambda p: p.update(current_program=2),
            lambda p: p.update(next_offset=True),
            lambda p: p["programs"][0].update(program=True),
            lambda p: p["programs"][0].update(program=2, entries=[2]),
            lambda p: p["programs"][0].update(source_program=True),
            lambda p: p["programs"][0].update(source_program=0),
            lambda p: p["programs"][0].update(source_program=129),
            lambda p: p["programs"][0].update(source_program=2),
            lambda p: p["programs"][0].update(entries=[1, 2], tracks=[0, 1]),
            lambda p: p["programs"][0].update(tracks=[False]),
            lambda p: p["programs"][0].update(tracks=[1]),
            lambda p: p["programs"][0].update(tracks=[128]),
            lambda p: p["programs"][0].update(frames=True),
            lambda p: p["programs"][0].update(frames=0, queue_end_frame=0),
            lambda p: p["programs"][0].update(frames=345_600_001, queue_end_frame=345_600_001),
            lambda p: p["programs"][0].update(queue_start_frame=False),
            lambda p: p["programs"][0].update(queue_start_frame=1),
            lambda p: p["programs"][0].update(queue_end_frame=48_001),
            lambda p: p["programs"][0].update(source_start_frame=0),
        ]
        for mutate in mutations:
            with self.subTest(mutate=mutate):
                malformed = page(songs(1), 0)
                mutate(malformed)
                self.assertEqual(self.invalid_pages([malformed]), 1)
        self.assertEqual(self.invalid_pages([page([], 0, current=None)]), 1)

    def test_total_frames_and_song_count_are_bounded_even_when_each_row_fits(self):
        self.assertEqual(self.invalid_pages([page(songs(2, frames=172_800_001), 0)]), 1)
        items = songs(129)
        pages = [page(items, offset) for offset in range(0, 128, 4)]
        self.assertEqual(self.invalid_pages(pages), 32)

    def test_stale_revision_or_selection_never_returns_a_mixed_album(self):
        items = songs(5)
        for fields in ({"revision": 2}, {"current": 2}):
            with self.subTest(fields=fields):
                self.assertEqual(self.invalid_pages([page(items, 0), page(items, 4, **fields)]), 2)

    def test_finite_inventory_retains_32_entries_and_32_million_frame_limits(self):
        items = songs(32, frames=1_000_000)
        result, calls = self.read(items, album=False)
        self.assertEqual(result, {"queue_revision": 1, "current_program": 1, "programs": items})
        self.assertEqual(len(calls), 8)
        too_many = songs(33)
        self.assertEqual(self.invalid_pages([
            page(too_many, offset, album=False) for offset in range(0, 32, 4)]), 8)
        self.assertEqual(self.invalid_pages([page(songs(1, frames=32_000_001), 0, album=False)]), 1)
        for fields in ({"source_program": 33}, {"tracks": [32]}):
            with self.subTest(fields=fields):
                malformed = page(songs(1), 0, album=False)
                malformed["programs"][0].update(fields)
                self.assertEqual(self.invalid_pages([malformed]), 1)


class AlbumSocketPageTests(unittest.TestCase):
    """Exercise the transport's actual request decoder and JSON response."""

    def setUp(self):
        self.control = object.__new__(SocketControl)
        self.control.incarnation = "album_owner"
        self.peer = _Client(socket=None)
        self.control._clients = [self.peer]
        self.calls = []
        self.items = songs(128)

        def programs(offset, revision):
            self.calls.append((offset, revision))
            if revision != 1:
                raise QueueError("queue_revision_mismatch")
            return page(self.items, offset)

        self.control._programs = programs
        self.control._sources = None

    def request(self, operation="programs", *, offset=124, revision=1):
        self.control._request(self.peer, {
            "op": operation, "id": 1, "session": "album_owner", "offset": offset,
            "queue_revision" if operation == "programs" else "source_revision": revision}, 0.0)
        data = self.peer.outgoing.pop()
        self.peer.output_bytes -= len(data)
        self.assertLess(len(data), 4096)
        return json.loads(data)

    def test_last_album_page_reaches_owner_and_preserves_mode(self):
        reply = self.request()
        self.assertEqual((reply["event"], reply["mode"], reply["offset"], reply["next_offset"]),
                         ("programs", "album", 124, None))
        self.assertEqual([r["program"] for r in reply["programs"]], [125, 126, 127, 128])
        self.assertEqual(self.calls, [(124, 1)])

    def test_transport_limit_does_not_replace_owner_revision_or_finite_limits(self):
        stale = self.request(revision=0)
        self.assertEqual(stale["reason"], "queue_revision_mismatch")

        def finite_owner(offset, revision):
            if offset >= 32:
                raise QueueError("invalid_program_offset")
            return page(songs(32), offset, album=False)

        self.control._programs = finite_owner
        self.assertEqual(self.request(offset=32)["reason"], "invalid_program_offset")
        self.assertEqual(self.request(offset=28)["event"], "programs")

    def test_program_offsets_are_strict_and_source_offsets_remain_32(self):
        for offset in (True, -4, 1, 125, 128, 256, []):
            with self.subTest(offset=offset):
                self.assertEqual(self.request(offset=offset)["reason"], "invalid_program_offset")
        self.assertEqual(self.calls, [])
        self.assertEqual(self.request("sources", offset=32)["reason"], "invalid_source_offset")
        self.assertEqual(self.request("sources", offset=0)["reason"], "source_catalog_required")


if __name__ == "__main__":
    unittest.main()
