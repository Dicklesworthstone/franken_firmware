"""Resume evidence across two overlapping receiver windows stays independent of credit."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
from album import MAX_ALBUM_FRAMES, MAX_ALBUM_SEGMENTS
from album_evidence import RunEvidence
from session_sources import PreparedTrack


MEMBERS = (19, 701)


def tracks(*sizes):
    return tuple(PreparedTrack(Path("private-input.wav"), size, "a", "b") for size in sizes)


def started(frames=480000, members=MEMBERS):
    return {"schema": "ffw.host-group-started.v1", "event": "started", "stream_id": 5,
            "epoch": 1, "frames": frames, "anchor_ns": 1700000000123456789,
            "members": [{"id": member, "profile": "prepared"} for member in members]}


def report(frame=256, *, members=MEMBERS):
    return {"stop_confirmed": True, "started_members": list(members),
            "stopped_members": list(members), "completed_members": [], "member_errors": {},
            "resume_position": {"status": "exact", "source_frame": frame,
                                "min_source_frame": frame, "max_source_frame": frame}}


def stop(evidence, index, observation, field="report", **attrs):
    error = ValueError("private child diagnostic")
    setattr(error, field, observation)
    for name, value in attrs.items():
        setattr(error, name, value)
    evidence.failed(index, error)


class AlbumEvidenceTests(unittest.TestCase):
    def test_bounded_admission_and_unlaunched_signal(self):
        invalid_members = [(), (19, 19), (701, 19), (True,), (0,), (1 << 24,),
                           ("19",), list(MEMBERS), tuple(range(1, 10))]
        for members in invalid_members:
            with self.subTest(members=members), self.assertRaises(ValueError):
                RunEvidence(tracks(480000), members)
        invalid_tracks = [(), tracks(True), tracks(0), tracks(1_000_001),
                          tracks(*([1] * (MAX_ALBUM_SEGMENTS + 1))),
                          tracks(*([1_000_000] * (MAX_ALBUM_FRAMES // 1_000_000 + 1)))]
        for selected in invalid_tracks:
            with self.subTest(size=len(selected)), self.assertRaises(ValueError):
                RunEvidence(selected, MEMBERS)
        evidence = RunEvidence(tracks(7, 480000, 257), MEMBERS)
        evidence.failed(0, KeyboardInterrupt())
        self.assertEqual(evidence.origin, 0)
        self.assertEqual(evidence.retirement(),
                         {"stop_confirmed": True, "source_frame": 0, "reason": "not_started"})
        self.assertEqual(evidence.snapshot(), {"started": None, "credit_frames": 0, "verified_frames": 0})

    def test_progress_does_not_prove_stop_or_skip_an_earlier_capture(self):
        evidence = RunEvidence(tracks(480000, 257), MEMBERS)
        for index in (0, 1):
            evidence.begin(index)
        evidence.credit(1, 257)
        evidence.complete(1)
        evidence.complete(1)
        self.assertEqual(evidence.snapshot()["credit_frames"], 0)
        self.assertEqual(evidence.snapshot()["verified_frames"], 0)
        evidence.credit(0, 480000)
        self.assertEqual(evidence.snapshot()["credit_frames"], 480257)
        self.assertFalse(evidence.retirement()["stop_confirmed"])
        evidence.complete(0)
        self.assertEqual(evidence.snapshot()["verified_frames"], 480257)
        self.assertEqual(evidence.retirement()["source_frame"], 480257)

    def test_exact_stops_use_common_prefix_across_short_and_complete_windows(self):
        evidence = RunEvidence(tracks(7, 480000, 257), MEMBERS)
        evidence.begin(0)
        evidence.begin(1)
        stop(evidence, 1, report(123), "failure_report")
        evidence.complete(0)
        self.assertEqual(evidence.retirement(),
                         {"stop_confirmed": True, "source_frame": 130, "reason": "clean_prepared_prefix"})
        self.assertEqual(evidence.snapshot()["verified_frames"], 7)
        self.assertEqual(evidence.snapshot()["credit_frames"], 0)

    def test_successor_output_after_a_hole_prevents_exact_resume(self):
        for successor in (0, 1, 257, None):
            evidence = RunEvidence(tracks(480000, 257), MEMBERS)
            evidence.begin(0)
            evidence.begin(1)
            stop(evidence, 0, report(479744))
            if successor == 257:
                evidence.complete(1)
            else:
                stop(evidence, 1, report(successor))
            result = evidence.retirement()
            self.assertTrue(result["stop_confirmed"])
            self.assertEqual(result["source_frame"], 479744 if successor == 0 else None)
            if successor in (1, 257):
                self.assertEqual(result["reason"], "noncontiguous_source_prefix")

    def test_no_started_receiver_can_retire_with_zero_without_position_metadata(self):
        evidence = RunEvidence(tracks(480000, 257), MEMBERS)
        evidence.begin(0)
        evidence.complete(0)
        evidence.begin(1)
        stop(evidence, 1, {"stop_confirmed": True, "started_members": [], "stopped_members": [],
                           "completed_members": [], "member_errors": {}}, "window_retirement")
        self.assertEqual(evidence.retirement()["source_frame"], 480000)
        evidence = RunEvidence(tracks(480000), MEMBERS)
        evidence.begin(0)
        stop(evidence, 0, {"stop_confirmed": True, "started_members": list(MEMBERS),
                           "stopped_members": [], "completed_members": list(MEMBERS),
                           "member_errors": {}}, "window_retirement")
        self.assertTrue(evidence.retirement()["stop_confirmed"])
        self.assertIsNone(evidence.retirement()["source_frame"])

    def test_original_started_members_cannot_disappear_from_stop_denominator(self):
        evidence = RunEvidence(tracks(480000), MEMBERS)
        evidence.begin(0)
        evidence.started(0, started())
        stop(evidence, 0, report(0, members=(19,)))
        self.assertFalse(evidence.retirement()["stop_confirmed"])
        # A genuinely partial START has safe retirement, but never establishes
        # a positive shared cursor for a member that did not start.
        for cursor in (0, 256):
            evidence = RunEvidence(tracks(480000), MEMBERS)
            evidence.begin(0)
            stop(evidence, 0, report(cursor, members=(19,)))
            self.assertTrue(evidence.retirement()["stop_confirmed"])
            self.assertEqual(evidence.retirement()["source_frame"], 0 if cursor == 0 else None)

    def test_malformed_stop_and_failed_cleanup_never_grant_restart(self):
        variants = [None, {}, {**report(), "stop_confirmed": 1},
                    {**report(), "stop_confirmed": False}, {**report(), "cleanup_failed": True},
                    {**report(), "member_errors": {"701": "stop_deadline"}},
                    {**report(), "started_members": [19, True]},
                    {**report(), "stopped_members": [19, 19]},
                    {**report(), "stopped_members": [19, 702]},
                    {**report(), "completed_members": [701]}, {**report(), "frames": 123},
                    {**report(), "sender": {"state": "incomplete"}},
                    {**report(), "sender": {"state": "stopped", "error": "stop_deadline"}}]
        for observation in variants:
            with self.subTest(report=observation):
                evidence = RunEvidence(tracks(480000), MEMBERS)
                evidence.begin(0)
                evidence.credit(0, 480000)
                stop(evidence, 0, observation, "failure_report")
                self.assertEqual(evidence.retirement(),
                                 {"stop_confirmed": False, "source_frame": None, "reason": "stop_unconfirmed"})
        evidence = RunEvidence(tracks(480000), MEMBERS)
        evidence.begin(0)
        stop(evidence, 0, report(), cleanup_failed=True)
        self.assertFalse(evidence.retirement()["stop_confirmed"])
        stop(evidence, 0, report())
        self.assertFalse(evidence.retirement()["stop_confirmed"])
        with self.assertRaises(ValueError):
            evidence.complete(0)

    def test_invalid_positions_remain_unknown_despite_full_credit(self):
        variants = [{**report(), "resume_position": value} for value in
                    (None, {"status": "unknown", "source_frame": 1},
                     {"status": "exact", "source_frame": True},
                     {"status": "exact", "source_frame": -1},
                     {"status": "exact", "source_frame": 480001},
                     {"status": "exact", "source_frame": 256, "max_source_frame": 512})]
        variants.append({**report(), "member_positions": {
            "19": {"profile": "prepared", "source_frame": 256},
            "701": {"profile": "prepared", "source_frame": 512}}})
        for observation in variants:
            with self.subTest(report=observation):
                evidence = RunEvidence(tracks(480000), MEMBERS)
                evidence.begin(0)
                evidence.credit(0, 480000)
                stop(evidence, 0, observation)
                self.assertEqual(evidence.retirement(),
                                 {"stop_confirmed": True, "source_frame": None, "reason": "position_unknown"})

    def test_first_start_snapshot_is_bounded_and_detached(self):
        evidence = RunEvidence(tracks(480000, 257), MEMBERS)
        detail = started()
        detail["private_path"] = "never retain this"
        evidence.begin(1)
        evidence.started(1, started(257))
        self.assertIsNone(evidence.snapshot()["started"])
        evidence.begin(0)
        evidence.started(0, detail)
        expected = deepcopy(started())
        detail["members"][0]["id"] = 1
        detail["anchor_ns"] = 1
        actual = evidence.snapshot()
        self.assertEqual(actual["started"], expected)
        actual["started"]["members"].clear()
        self.assertEqual(evidence.snapshot()["started"], expected)
        self.assertNotIn("private", repr(evidence.snapshot()))
        for index in (True, -1, 2, "0"):
            with self.subTest(index=index), self.assertRaises(ValueError):
                evidence.credit(index, 0)
        for frames in (True, -1, 480001, "0"):
            with self.subTest(frames=frames), self.assertRaises(ValueError):
                evidence.credit(0, frames)
        with self.assertRaises(ValueError):
            evidence.started(0, started())

    def test_concurrent_workers_preserve_monotonic_detached_progress(self):
        sizes = (257,) * 64
        evidence = RunEvidence(tracks(*sizes), MEMBERS)

        def work(index):
            evidence.begin(index)
            evidence.started(index, started(257))
            evidence.credit(index, 256)
            evidence.credit(index, 1)
            evidence.credit(index, 257)
            evidence.complete(index)
            evidence.complete(index)
            return evidence.snapshot()

        with ThreadPoolExecutor(max_workers=8) as pool:
            observations = list(pool.map(work, range(len(sizes))))
        total = sum(sizes)
        self.assertEqual(evidence.snapshot()["credit_frames"], total)
        self.assertEqual(evidence.snapshot()["verified_frames"], total)
        self.assertEqual(evidence.retirement()["source_frame"], total)
        for row in observations:
            self.assertTrue(0 <= row["verified_frames"] <= total)
            self.assertTrue(0 <= row["credit_frames"] <= total)


if __name__ == "__main__":
    unittest.main()
