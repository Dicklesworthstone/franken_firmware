"""Deferred signals and independently observed finite-group stop contracts."""
from copy import deepcopy
import json
import os
from pathlib import Path
import signal
import sys
from types import SimpleNamespace
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/source_runtime"))
import cancellation
from cancellation import Cancellation, PlaybackCancelled, stop_group
import test_protected_oracle


def child(name):
    return {"name": name, "events": [], "open": 2, "status": None}


def finish(process, terminal, *, code=0, open_pipes=0):
    process["events"].append(terminal)
    process["open"] = open_pipes
    process["status"] = SimpleNamespace(si_code=os.CLD_EXITED, si_status=code)


def prepared(member, *, frames=257, complete=False):
    return {"event": "done", "peer_id": member, "expected_frames": frames,
            "captured_frames": frames if complete else 0,
            "real_blocks": (frames + 255) // 256 if complete else 0,
            "muted_blocks": 0, "concealed_blocks": 0, "playout_rejected": 0,
            "finish_permitted": complete}


def protected(member, *, complete=False, permitted=False):
    event = deepcopy(test_protected_oracle.ProtectedOracleTests.completion())
    event.update(event="done" if complete else "stopped", peer_id=member,
                 finish_permitted=complete or permitted)
    return event


class ObservedChildren:
    """A deterministic event/exit observer; no receiver or renderer behavior."""

    def __init__(self, actions=()):
        self.deadline = 100.0
        self.now = 0.0
        self.actions = list(actions)
        self.commands = []
        self.first_pump_commands = None
        self.pumps = 0
        self.validations = []

    def command(self, process, command):
        self.commands.append((process["name"], command))
        if process.get("command_failure"):
            raise ValueError(process["name"] + " closed its command pipe")

    def status(self, process):
        return process["status"]

    def pump(self):
        if self.first_pump_commands is None:
            self.first_pump_commands = list(self.commands)
        self.pumps += 1
        self.now += 0.25
        if self.actions:
            self.actions.pop(0)()

    def event(self, process, name):
        matches = [event for event in process["events"] if event["event"] == name]
        if len(matches) != 1:
            raise ValueError("missing or ambiguous observed event")
        return matches[0]

    def completed(self, process):
        if process["status"] is None or process["open"]:
            raise AssertionError("completion helper would block behind another peer")
        if process["status"].si_status != 0:
            raise ValueError("unexpected process exit")
        self.validations.append(process["name"])


class SignalTests(unittest.TestCase):
    def test_signals_only_record_first_request_until_safe_checkpoint(self):
        original = {number: signal.getsignal(number) for number in (signal.SIGINT, signal.SIGTERM)}
        control = Cancellation()
        self.assertEqual({number: signal.getsignal(number) for number in original}, original)
        with control:
            control.check()
            signal.raise_signal(signal.SIGTERM)
            # The actual signal handler returned without raising or cleaning up.
            self.assertEqual(control.signum, signal.SIGTERM)
            signal.raise_signal(signal.SIGINT)
            self.assertEqual(control.signum, signal.SIGTERM)
            with self.assertRaises(PlaybackCancelled) as caught:
                control.check()
            self.assertEqual(caught.exception.signum, signal.SIGTERM)
            self.assertIsInstance(caught.exception, KeyboardInterrupt)
            control.suspend()
            control.suspend()
            signal.raise_signal(signal.SIGTERM)
            control.check()
        self.assertEqual({number: signal.getsignal(number) for number in original}, original)

    def test_signals_during_cleanup_are_retained_without_interrupting_cleanup(self):
        with Cancellation() as control:
            control.suspend()
            signal.raise_signal(signal.SIGINT)
            control.check()
            self.assertEqual(control.signum, signal.SIGINT)

    def test_original_handlers_return_when_body_raises(self):
        original = {number: signal.getsignal(number) for number in (signal.SIGINT, signal.SIGTERM)}
        with self.assertRaisesRegex(ValueError, "body failed"):
            with Cancellation():
                raise ValueError("body failed")
        self.assertEqual({number: signal.getsignal(number) for number in original}, original)

    def test_partial_install_failure_restores_previously_installed_handler(self):
        original = signal.getsignal(signal.SIGINT)
        install = signal.signal

        def reject_term(number, handler):
            if number == signal.SIGTERM:
                raise ValueError("installation refused")
            return install(number, handler)

        with mock.patch.object(signal, "signal", side_effect=reject_term):
            with self.assertRaisesRegex(ValueError, "installation refused"):
                with Cancellation():
                    self.fail("partial installation cannot enter")
        self.assertEqual(signal.getsignal(signal.SIGINT), original)


class GroupStopTests(unittest.TestCase):
    def stop(self, children, receivers, *, profiles=None, frames=257, started=None, end=(), sender=None):
        profiles = profiles or dict.fromkeys(receivers, "prepared")
        with mock.patch.object(cancellation.time, "monotonic", side_effect=lambda: children.now):
            result = stop_group(children, receivers, profiles, frames, 1_000_000_000,
                                set(receivers) if started is None else started, end, sender)
        self.assertEqual(children.deadline, 100.0)
        return result

    def test_all_stop_requests_precede_any_wait(self):
        one, two, sender = child("member-1"), child("member-2"), child("sender")
        sender["go_sent"] = True
        children = ObservedChildren([
            lambda: finish(two, prepared(2)),
            lambda: finish(sender, {"event": "stopped", "published_frames": 13}),
            lambda: finish(one, prepared(1)),
        ])
        result = self.stop(children, {1: one, 2: two}, sender=sender)
        self.assertEqual(set(children.first_pump_commands),
                         {("member-1", "STOP\n"), ("member-2", "STOP\n"), ("sender", "STOP\n")})
        self.assertEqual(result["stopped_members"], [1, 2])
        self.assertEqual(result["completed_members"], [])
        self.assertEqual(result["sender"]["state"], "stopped")
        self.assertEqual(result["sender"]["published_frames"], 13)
        self.assertTrue(result["stop_confirmed"])

    def test_hung_first_member_does_not_hide_healthy_second_member(self):
        one, two = child("member-1"), child("member-2")
        children = ObservedChildren([lambda: finish(two, prepared(2))])
        result = self.stop(children, {1: one, 2: two})
        self.assertEqual(result["stopped_members"], [2])
        self.assertEqual(result["member_errors"], {"1": "stop_deadline"})
        self.assertFalse(result["stop_confirmed"])
        self.assertEqual(children.now, 5.0)
        self.assertEqual(children.pumps, 20)

    def test_unstarted_receivers_receive_no_stop_and_are_not_acknowledgments(self):
        one, two = child("member-1"), child("member-2")
        children = ObservedChildren([lambda: finish(two, prepared(2))])
        result = self.stop(children, {1: one, 2: two}, started={2})
        self.assertEqual(children.commands, [("member-2", "STOP\n")])
        self.assertEqual(result["started_members"], [2])
        self.assertEqual(result["unstarted_members"], [1])
        self.assertEqual(result["stopped_members"], [2])
        self.assertTrue(result["stop_confirmed"])
        self.assertEqual(result["sender"], {"state": "not_started", "stop_requested": False})

    def test_natural_completion_after_end_is_not_relabeled_stop(self):
        one, two = child("member-1"), child("member-2")
        children = ObservedChildren([lambda: finish(one, prepared(1, complete=True)),
                                     lambda: finish(two, protected(2, complete=True))])
        result = self.stop(children, {1: one, 2: two}, profiles={1: "prepared", 2: "play5"}, end={1, 2})
        self.assertEqual(result["completed_members"], [1, 2])
        self.assertEqual(result["stopped_members"], [])
        self.assertTrue(result["stop_confirmed"])
        self.assertEqual(children.validations, ["member-1"])

    def test_protected_stop_after_end_requires_unchanged_custody_contract(self):
        for field, value in ((None, None), ("in_flight", 1), ("pending_buffers", 1),
                             ("stop_acknowledged", False), ("use_after_free", 1),
                             ("modified_while_owned", 1), ("state", "draining")):
            receiver = child("member-1")
            event = protected(1, permitted=True)
            if field is not None:
                event["render"][field] = value
            children = ObservedChildren([lambda: finish(receiver, event)])
            with self.subTest(field=field):
                result = self.stop(children, {1: receiver}, profiles={1: "play5"}, end={1})
                self.assertEqual(result["stop_confirmed"], field is None)
                self.assertEqual(result["stopped_members"], [1] if field is None else [])

    def test_finish_permission_cannot_be_invented_and_partial_audio_is_not_completion(self):
        cases = [("prepared", prepared(1, complete=True), set()),
                 ("play5", protected(1, permitted=True), set()),
                 ("play5", protected(1, complete=True), set())]
        incomplete = prepared(1, complete=True)
        incomplete["captured_frames"] = 256
        cases.append(("prepared", incomplete, {1}))
        for profile, event, permitted in cases:
            receiver = child("member-1")
            children = ObservedChildren([lambda: finish(receiver, event)])
            with self.subTest(profile=profile, event=event["event"], permitted=permitted):
                result = self.stop(children, {1: receiver}, profiles={1: profile}, end=permitted)
                self.assertFalse(result["stop_confirmed"])
                self.assertEqual(result["member_errors"], {"1": "invalid_receiver_terminal"})

    def test_prepared_stop_counts_are_typed_and_bounded(self):
        mutations = [("peer_id", True), ("expected_frames", True), ("captured_frames", True),
                     ("captured_frames", -1), ("captured_frames", 2), ("real_blocks", False),
                     ("concealed_blocks", False), ("playout_rejected", False)]
        for field, value in mutations:
            event = prepared(1, frames=1)
            event[field] = value
            receiver = child("member-1")
            children = ObservedChildren([lambda: finish(receiver, event)])
            with self.subTest(field=field, value=value):
                result = self.stop(children, {1: receiver}, frames=1)
                self.assertFalse(result["stop_confirmed"])

    def test_protected_stop_geometry_rejects_boolean_frame_count(self):
        receiver = child("member-1")
        event = protected(1)
        event["render"]["expected_frames"] = True
        children = ObservedChildren([lambda: finish(receiver, event)])
        result = self.stop(children, {1: receiver}, frames=1, profiles={1: "play5"})
        self.assertFalse(result["stop_confirmed"])

    def test_terminal_text_alone_requires_successful_exit_and_both_pipe_eofs(self):
        for state in ("alive", "open-pipe", "nonzero"):
            receiver = child("member-1")
            finish(receiver, prepared(1), code=7 if state == "nonzero" else 0,
                   open_pipes=1 if state == "open-pipe" else 0)
            if state == "alive":
                receiver["status"] = None
            children = ObservedChildren()
            with self.subTest(state=state):
                result = self.stop(children, {1: receiver})
                self.assertFalse(result["stop_confirmed"])
                self.assertEqual(result["stopped_members"], [])

    def test_command_pipe_race_can_be_settled_only_by_independent_terminal_evidence(self):
        receiver = child("member-1")
        receiver["command_failure"] = True
        children = ObservedChildren([lambda: finish(receiver, prepared(1, complete=True))])
        result = self.stop(children, {1: receiver}, end={1})
        self.assertEqual(result["completed_members"], [1])
        self.assertTrue(result["stop_confirmed"])

    def test_ambiguous_terminal_is_not_an_acknowledgment(self):
        receiver = child("member-1")
        finish(receiver, prepared(1))
        receiver["events"].append({"event": "summary"})
        result = self.stop(ObservedChildren(), {1: receiver})
        self.assertFalse(result["stop_confirmed"])

    def test_sender_pre_go_stop_and_post_go_frame_bounds(self):
        cases = [(False, None, True), (True, 0, True), (True, 257, True),
                 (True, None, False), (True, True, False), (True, -1, False), (True, 258, False)]
        for go, count, valid in cases:
            sender = child("sender")
            sender["go_sent"] = go
            event = {"event": "stopped"}
            if count is not None:
                event["published_frames"] = count
            children = ObservedChildren([lambda: finish(sender, event)])
            with self.subTest(go=go, count=count):
                result = self.stop(children, {}, sender=sender)
                self.assertEqual(result["stop_confirmed"], valid)
                self.assertEqual(result["sender"]["state"], "stopped" if valid else "incomplete")

    def test_sender_already_done_or_incomplete_is_never_labeled_stopped(self):
        for name, code in (("done", 0), ("summary", 2)):
            receiver, sender = child("member-1"), child("sender")
            finish(receiver, prepared(1, complete=True))
            finish(sender, {"event": name, "published_frames": 257, "anchor_ns": 1_000_000_000,
                            "peers": [{"peer": 1, "counters": {"media_sent_packets": 2,
                                                                 "reports_accepted": 1}}]}, code=code)
            children = ObservedChildren()
            with self.subTest(name=name):
                result = self.stop(children, {1: receiver}, end={1}, sender=sender)
                self.assertEqual(result["sender"]["state"], "completed" if name == "done" else "incomplete")
                self.assertFalse(result["sender"]["stop_requested"])
                self.assertEqual(children.commands, [])
                self.assertEqual(result["stop_confirmed"], name == "done")

    def test_malformed_first_child_diagnostic_does_not_hide_healthy_peer(self):
        one, two = child("member-1"), child("member-2")

        def broken():
            finish(one, prepared(1))
            raise ValueError("member-1 emitted private/path/that/must/not/escape")

        children = ObservedChildren([broken, lambda: finish(two, prepared(2))])
        result = self.stop(children, {1: one, 2: two})
        self.assertEqual(result["stopped_members"], [2])
        self.assertEqual(result["member_errors"], {"1": "observation_failed"})
        self.assertNotIn("private", json.dumps(result))

    def test_agreeing_clean_prefixes_preserve_exact_software_resume_frame(self):
        for count, blocks in ((0, 0), (256, 1), (257, 2)):
            receivers = {19: child("member-19"), 701: child("member-701")}
            for member, receiver in receivers.items():
                event = prepared(member)
                event.update(captured_frames=count, real_blocks=blocks)
                finish(receiver, event)
            with self.subTest(count=count):
                result = self.stop(ObservedChildren(), receivers)
                self.assertTrue(result["stop_confirmed"])
                self.assertEqual(result["resume_position"], {
                    "status": "exact", "source_frame": count, "reason": "clean_prepared_prefix",
                    "min_source_frame": count, "max_source_frame": count,
                    "basis": "software_preparation_prefix"})
                for member in ("19", "701"):
                    self.assertEqual(result["member_positions"][member], {
                        "profile": "prepared", "state": "stopped", "source_frame": count,
                        "basis": "prepared_pcm_prefix", "captured_frames": count,
                        "real_blocks": blocks, "muted_blocks": 0, "concealed_blocks": 0,
                        "playout_rejected": 0, "reason": "clean_prepared_prefix"})

    def test_nonuniform_members_never_become_an_approximate_group_cursor(self):
        one, two = child("member-1"), child("member-2")
        ahead = prepared(2)
        ahead.update(captured_frames=256, real_blocks=1)
        finish(one, prepared(1))
        finish(two, ahead)
        result = self.stop(ObservedChildren(), {1: one, 2: two})
        self.assertTrue(result["stop_confirmed"])
        self.assertEqual(result["resume_position"], {
            "status": "unknown", "source_frame": None, "reason": "nonuniform_member_positions",
            "min_source_frame": 0, "max_source_frame": 256,
            "basis": "software_preparation_prefix"})
        self.assertEqual(result["member_positions"]["2"]["source_frame"], 256)

    def test_clean_stop_does_not_fill_gaps_in_prepared_cursor_evidence(self):
        mutations = ({"captured_frames": 1, "real_blocks": 1},
                     {"captured_frames": 257, "real_blocks": 3},
                     {"concealed_blocks": 1}, {"muted_blocks": 1},
                     {"playout_rejected": 1}, {"real_blocks": None})
        for changes in mutations:
            receiver, event = child("member-1"), prepared(1)
            event.update(changes)
            if changes == {"real_blocks": None}:
                del event["real_blocks"]
            finish(receiver, event)
            with self.subTest(changes=changes):
                result = self.stop(ObservedChildren(), {1: receiver})
                self.assertTrue(result["stop_confirmed"], "output stopped even when its cursor is unknown")
                self.assertIsNone(result["member_positions"]["1"]["source_frame"])
                self.assertEqual(result["resume_position"]["status"], "unknown")
                self.assertEqual(result["resume_position"]["reason"], "member_position_unknown")

    def test_protected_input_and_submission_counts_are_not_an_output_cursor(self):
        for complete in (False, True):
            one, two = child("member-1"), child("member-2")
            finish(one, prepared(1, complete=True))
            finish(two, protected(2, complete=complete))
            with self.subTest(complete=complete):
                result = self.stop(ObservedChildren(), {1: one, 2: two},
                                   profiles={1: "prepared", 2: "play5"}, end={1, 2})
                self.assertTrue(result["stop_confirmed"])
                self.assertEqual(result["member_positions"]["2"], {
                    "profile": "play5", "state": "completed" if complete else "stopped",
                    "source_frame": None, "basis": "protected_source_consumption",
                    "reason": "output_position_unknown", "source_frames_pulled": 257,
                    "submitted_frames": 512})
                self.assertEqual(result["resume_position"]["status"], "unknown")
                self.assertEqual(result["resume_position"]["reason"], "member_position_unknown")

    def test_failed_member_or_sender_prevents_group_resume_despite_known_peer(self):
        for failure in ("member", "sender"):
            one, two, sender = child("member-1"), child("member-2"), child("sender")
            finish(one, prepared(1))
            finish(two, prepared(2), code=1 if failure == "member" else 0)
            finish(sender, {"event": "summary", "published_frames": 0}, code=2)
            with self.subTest(failure=failure):
                result = self.stop(ObservedChildren(), {1: one, 2: two},
                                   sender=sender if failure == "sender" else None)
                self.assertFalse(result["stop_confirmed"])
                self.assertEqual(result["resume_position"]["status"], "unknown")
                self.assertEqual(result["resume_position"]["reason"], "stop_unconfirmed")
                if failure == "member":
                    self.assertEqual(set(result["member_positions"]), {"1"})

    def test_before_start_zero_requires_no_inference_from_wall_time(self):
        receiver = child("member-1")
        result = self.stop(ObservedChildren(), {1: receiver}, started=set())
        self.assertTrue(result["stop_confirmed"])
        self.assertEqual(result["member_positions"], {})
        self.assertEqual(result["resume_position"], {
            "status": "exact", "source_frame": 0, "reason": "not_started",
            "min_source_frame": 0, "max_source_frame": 0,
            "basis": "software_preparation_prefix"})


if __name__ == "__main__":
    unittest.main()
