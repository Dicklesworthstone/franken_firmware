"""Controllers enumerate retained source programs with strict complete paging."""
from copy import deepcopy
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


def programs(lengths):
    result, start = [], 0
    for length in lengths:
        tracks = list(range(start, start + length))
        frames = [13 + track for track in tracks]
        result.append({"source_program": start + 1, "tracks": tracks,
                       "segment_frames": frames, "frames": sum(frames)})
        start += length
    return result


def page(items, offset):
    return {"source_revision": sum(len(row["tracks"]) for row in items),
            "offset": offset, "next_offset": offset + 4 if offset + 4 < len(items) else None,
            "source_programs": deepcopy(items[offset:offset + 4])}


def source_peer(items, *, mutate=None, refuse_later=False):
    def handler(peer, request):
        if request["op"] != "sources":
            return False
        if request["offset"] and refuse_later:
            peer.reply(request, "error", reason="source_revision_mismatch")
        else:
            result = page(items, request["offset"])
            if mutate is not None:
                mutate(result)
            peer.reply(request, "sources", **result)
        return True
    return Peer(handler, next_seq=41)


class SourceCatalogClientTests(unittest.TestCase):
    def test_mixed_programs_are_read_completely_without_claiming_or_consuming_sequence(self):
        items = programs((2, 1, 3, 1, 2, 1, 1, 2, 1))
        peer = source_peer(items)
        peer.fragment = 11
        with simulated(peer), client.SessionClient("/unused/control.sock") as controller:
            result = controller.sources()
            self.assertEqual(result, {"source_revision": 14, "source_programs": items})
            self.assertEqual(controller.next_seq, 41)
        self.assertEqual([row["op"] for row in peer.requests], ["hello"] + ["sources"] * 3)
        self.assertEqual([(row["offset"], row["source_revision"]) for row in peer.requests[1:]],
                         [(0, None), (4, 14), (8, 14)])
        self.assertEqual(peer.connections, 1)

    def test_empty_and_maximum_inventories_finish_with_exact_coverage(self):
        for lengths, pages in (((), 1), ((32,), 1), ((1,) * 32, 8)):
            with self.subTest(lengths=lengths):
                items = programs(lengths)
                if lengths == (32,):
                    items[0]["segment_frames"] = [1000000] * 32
                    items[0]["frames"] = 32000000
                peer = source_peer(items)
                with simulated(peer), client.SessionClient("/unused/control.sock") as controller:
                    self.assertEqual(controller.sources(),
                                     {"source_revision": sum(lengths), "source_programs": items})
                self.assertEqual([row["op"] for row in peer.requests], ["hello"] + ["sources"] * pages)

    def test_import_between_pages_fails_without_retry_or_partial_return(self):
        peer = source_peer(programs((1,) * 5), refuse_later=True)
        with simulated(peer), client.SessionClient("/unused/control.sock") as controller:
            with self.assertRaisesRegex(client.RemoteError, "source_revision_mismatch"):
                controller.sources()
            self.assertEqual(controller.next_seq, 41)
        self.assertEqual([row["op"] for row in peer.requests], ["hello", "sources", "sources"])
        self.assertEqual(peer.connections, 1)

    def test_changed_revision_skipped_offset_and_duplicate_partition_are_rejected(self):
        mutations = {
            "revision": lambda p: p.update(source_revision=6),
            "offset": lambda p: p.update(offset=0),
            "cursor": lambda p: p.update(next_offset=8),
            "duplicate_id": lambda p: p["source_programs"][0].update(source_program=1),
            "duplicate_track": lambda p: p["source_programs"][0].update(tracks=[0]),
            "empty_suffix": lambda p: p.update(source_programs=[]),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name):
                def later(result):
                    if result["offset"]:
                        mutate(result)
                peer = source_peer(programs((1,) * 5), mutate=later)
                with simulated(peer), client.SessionClient("/unused/control.sock") as controller:
                    with self.assertRaisesRegex(client.ProtocolError, "invalid_response"):
                        controller.sources()
                self.assertEqual(len(peer.requests), 3)
                self.assertEqual(peer.connections, 1)

    def test_malformed_geometry_and_noncanonical_partitions_never_escape_validation(self):
        mutations = {
            "boolean_revision": lambda p: p.update(source_revision=True),
            "oversized_inventory": lambda p: p.update(source_revision=33),
            "boolean_offset": lambda p: p.update(offset=False),
            "missing_cursor": lambda p: p.pop("next_offset"),
            "cursor_without_full_page": lambda p: p.update(next_offset=4),
            "empty_inventory_mismatch": lambda p: p.update(source_programs=[]),
            "partial_coverage": lambda p: p.update(source_revision=4),
            "excess_coverage": lambda p: p.update(source_revision=2),
            "boolean_id": lambda p: p["source_programs"][0].update(source_program=True),
            "wrong_id": lambda p: p["source_programs"][0].update(source_program=2),
            "noncanonical_tracks": lambda p: p["source_programs"][0].update(tracks=[0, 2, 1]),
            "duplicate_track": lambda p: p["source_programs"][0].update(tracks=[0, 1, 1]),
            "boolean_track": lambda p: p["source_programs"][0].update(tracks=[False, 1, 2]),
            "empty_program": lambda p: p["source_programs"][0].update(tracks=[]),
            "short_geometry": lambda p: p["source_programs"][0].update(segment_frames=[13]),
            "boolean_horizon": lambda p: p["source_programs"][0].update(segment_frames=[True, 14, 15]),
            "zero_horizon": lambda p: p["source_programs"][0].update(segment_frames=[0, 14, 15]),
            "oversized_horizon": lambda p: p["source_programs"][0].update(segment_frames=[1000001, 14, 15]),
            "boolean_total": lambda p: p["source_programs"][0].update(frames=True),
            "incorrect_total": lambda p: p["source_programs"][0].update(frames=43),
            "path_field": lambda p: p["source_programs"][0].update(path="/private/track.wav"),
            "missing_field": lambda p: p["source_programs"][0].pop("tracks"),
            "nonobject_program": lambda p: p["source_programs"].__setitem__(0, None),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name):
                peer = source_peer(programs((3,)), mutate=mutate)
                with simulated(peer), client.SessionClient("/unused/control.sock") as controller:
                    with self.assertRaisesRegex(client.ProtocolError, "invalid_response"):
                        controller.sources()
                self.assertEqual([row["op"] for row in peer.requests], ["hello", "sources"])

    def test_malformed_empty_page_is_not_accepted_as_an_empty_catalog(self):
        for mutate in (lambda p: p.update(source_revision=1),
                       lambda p: p.update(next_offset=4)):
            peer = source_peer([], mutate=mutate)
            with simulated(peer), client.SessionClient("/unused/control.sock") as controller:
                with self.assertRaisesRegex(client.ProtocolError, "invalid_response"):
                    controller.sources()

    def test_all_pages_share_one_deadline(self):
        controller = client.SessionClient("/unused/control.sock")
        self.addCleanup(controller.close)
        calls, items = [], programs((1,) * 9)

        def read(operation, deadline, **fields):
            calls.append((operation, deadline, fields))
            return page(items, fields["offset"])

        with mock.patch.object(controller, "_connect"), mock.patch.object(controller, "_roundtrip", read):
            self.assertEqual(controller.sources()["source_programs"], items)
        self.assertEqual([row[0] for row in calls], ["sources"] * 3)
        self.assertEqual(len({row[1] for row in calls}), 1)

    def test_cli_emits_complete_retained_catalog_without_writer_lease(self):
        items, output = programs((2, 1, 3, 1, 2)), io.StringIO()
        peer = source_peer(items)
        with simulated(peer), mock.patch.object(sys, "stdout", output):
            code = client.main(["--socket", "/unused/control.sock", "sources"])
        result = json.loads(output.getvalue())
        self.assertEqual((code, result["event"], result["session"]), (0, "sources", "session_a"))
        self.assertEqual(result["sources"], {"source_revision": 9, "source_programs": items})
        self.assertEqual([row["op"] for row in peer.requests], ["hello", "sources", "sources"])


if __name__ == "__main__":
    unittest.main()
