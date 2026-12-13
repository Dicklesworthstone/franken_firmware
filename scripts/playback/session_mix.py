"""Own per-attempt interactive mix commands and retain applied target settings.

A callback acknowledges selection of a common PCM transform, never physical
playout. Only observed applied commands alter settings inherited by later runs.
"""
from contextlib import contextmanager
from copy import deepcopy
import json
import os
import re

from mix import MixError, apply_settings, normalize_event, parse_plan
from pcm import MAX_FRAMES


MAX_PENDING = 16
MAX_RECORD_BYTES = 2048
MAX_RETAINED_MEMBERS = 64
STATE_SCHEMA = "ffw.playback-session-mix-state.v1"
_MEMBER_ID = re.compile(r"[1-9][0-9]{0,7}\Z", re.ASCII)


class SessionMixError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(f"session mix: {code}")


class SessionMix:
    def __init__(self, members, plan):
        admitted = parse_plan(plan, members=members, frames=MAX_FRAMES)
        self.state = admitted.metadata()
        if self.state["events"]:
            raise SessionMixError("scheduled_mix_requires_single_run")
        self.members = admitted.members
        self._retained = deepcopy(self.state["members"])
        self._standby = set(self.members).difference(self.state.get("active_rooms", self.members))
        self.pending = {}
        self.reader = self.writer = None
        self.frames = None

    def metadata(self):
        return deepcopy(self.state)

    def export_state(self):
        """Snapshot settled targets for current and previously selected rooms.

        A pending command is intent rather than an observed applied target. An
        attached attempt also owns descriptors and potentially unfinished ramps;
        neither belongs in a recoverable static configuration. The session must
        settle the attempt and account for unapplied commands first.
        """
        if (self.reader is not None or self.writer is not None or self.frames is not None
                or self.pending):
            raise SessionMixError("mix_attempt_still_active")
        saved = {"schema": STATE_SCHEMA, "members": list(self.members),
                 "plan": self.metadata(), "retained": deepcopy(self._retained)}
        absent = self._standby.difference(self.members)
        if absent:
            saved["absent_standby"] = sorted(absent)
        return saved

    @classmethod
    def restore_state(cls, state):
        """Admit one bounded, complete saved target configuration.

        The ordinary mix parser validates gains, mute and routing. Requiring its
        complete normalized output prevents omitted mute fields from silently
        falling back to unmuted defaults. Past ramps are not replayed, and no
        pending command or live descriptor is recreated.
        """
        if (type(state) is not dict
                or set(state) - {"absent_standby"} != {"schema", "members", "plan", "retained"}
                or state["schema"] != STATE_SCHEMA):
            raise SessionMixError("invalid_mix_state")
        members, plan, retained = state["members"], state["plan"], state["retained"]
        if (type(members) is not list or not 1 <= len(members) <= 8
                or any(type(member) is not int or not 1 <= member <= 0xffffff for member in members)
                or members != sorted(set(members))
                or type(plan) is not dict
                or set(plan) - {"active_rooms"} != {"schema", "master", "members", "events"}
                or type(plan["events"]) is not list or plan["events"]
                or type(retained) is not dict or not 1 <= len(retained) <= MAX_RETAINED_MEMBERS
                or any(type(member) is not str or not _MEMBER_ID.fullmatch(member)
                       or int(member) > 0xffffff for member in retained)):
            raise SessionMixError("invalid_mix_state")
        try:
            restored = cls(members, plan)
            if restored.metadata() != plan:
                raise SessionMixError("invalid_mix_state")
            normalized = {}
            for member, settings in retained.items():
                admitted = parse_plan(
                    {"schema": plan["schema"], "members": {member: settings}},
                    members=(int(member),), frames=MAX_FRAMES).metadata()["members"][member]
                if admitted != settings:
                    raise SessionMixError("invalid_mix_state")
                normalized[member] = admitted
            if any(normalized.get(member) != settings
                   for member, settings in restored.state["members"].items()):
                raise SessionMixError("invalid_mix_state")
        except MixError:
            raise SessionMixError("invalid_mix_state") from None
        absent = state.get("absent_standby", [])
        if (type(absent) is not list or len(absent) > len(normalized)
                or any(type(member) is not int or str(member) not in normalized
                       or member in members for member in absent)
                or absent != sorted(set(absent))):
            raise SessionMixError("invalid_mix_state")
        restored._standby.update(absent)
        restored._retained = normalized
        return restored

    def normalize(self, command):
        try:
            return normalize_event(
                {"at_frame": 0, **{key: value for key, value in command.items()
                                  if key in {"ramp_frames", "master", "members", "active_rooms"}}},
                self.members, MAX_FRAMES, -1)
        except MixError as error:
            raise SessionMixError(error.code) from None

    def update(self, record):
        if "active_rooms" in record:
            self.state["active_rooms"] = list(record["active_rooms"])
            self._standby.update(self.members)
            self._standby.difference_update(record["active_rooms"])
        apply_settings(self.state["master"], record.get("master", {}))
        for member, settings in record.get("members", {}).items():
            apply_settings(self.state["members"][member], settings)
            self._retained[member] = dict(self.state["members"][member])

    def select_members(self, members):
        """Retain observed room targets across an acknowledged group handoff.

        The owner must settle the previous attempt and reject unapplied changes
        first. Removed rooms keep their last observed settings; previously
        unseen rooms start at unity gain, unmuted, with stereo routing.
        """
        if self.reader is not None or self.writer is not None or self.pending:
            raise SessionMixError("mix_attempt_still_active")
        try:
            defaults = parse_plan({"schema": self.state["schema"]},
                                  members=members, frames=MAX_FRAMES)
        except MixError as error:
            raise SessionMixError(error.code) from None
        selected = defaults.metadata()
        if len(set(self._retained) | set(selected["members"])) > MAX_RETAINED_MEMBERS:
            raise SessionMixError("mix_member_limit")
        retained = deepcopy(self._retained)
        # Include every current room even when no explicit update was issued.
        retained.update(deepcopy(self.state["members"]))
        for member, settings in selected["members"].items():
            retained.setdefault(member, settings)
        selected["master"] = dict(self.state["master"])
        if self._standby or "active_rooms" in self.state:
            selected["active_rooms"] = [peer for peer in defaults.members if peer not in self._standby]
        selected["members"] = {member: dict(retained[member]) for member in selected["members"]}
        self.members, self.state, self._retained = defaults.members, selected, retained

    @contextmanager
    def attempt(self, directory, attempt, frames):
        if self.reader is not None or self.pending:
            raise SessionMixError("mix_attempt_still_active")
        # Write a fresh static plan for this attempt. Past ramps are not replayed
        # at different source offsets after a seek; their observed targets persist.
        path = directory / f"mix-{attempt:04}.json"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        with os.fdopen(os.open(path, flags, 0o600), "w", encoding="utf-8") as target:
            json.dump(self.state, target, sort_keys=True)
            target.write("\n")
            os.fchmod(target.fileno(), 0o400)
        reader, writer = os.pipe()
        self.reader, self.writer, self.frames = reader, writer, frames
        try:
            os.set_blocking(writer, False)
            yield {"mix_path": path, "mix_control_fd": reader}
        finally:
            # Close only this owner's descriptors; group.control_pipe has
            # already restored its borrowed reader's mode on return.
            self.reader = self.writer = self.frames = None
            try:
                os.close(writer)
            finally:
                os.close(reader)

    def queue(self, sequence, record):
        if self.writer is None:
            raise SessionMixError("mix_attempt_unavailable")
        if len(self.pending) >= MAX_PENDING:
            raise SessionMixError("mix_pending_limit")
        wire = {"seq": sequence, **{key: value for key, value in record.items()
                                   if key != "at_frame"}}
        data = (json.dumps(wire, sort_keys=True, separators=(",", ":")) + "\n").encode()
        # Records fit PIPE_BUF, so the nonblocking pipe admits the whole command
        # or nothing. It never leaves a truncated command behind on backpressure.
        if len(data) > min(MAX_RECORD_BYTES, os.fpathconf(self.writer, "PC_PIPE_BUF")):
            raise SessionMixError("mix_command_too_large")
        try:
            written = os.write(self.writer, data)
        except BlockingIOError:
            raise SessionMixError("mix_queue_full") from None
        except OSError:
            raise SessionMixError("mix_pipe_unavailable") from None
        if written != len(data):
            raise SessionMixError("mix_pipe_write_incomplete")
        self.pending[sequence] = deepcopy(record)

    def applied(self, observation):
        if not isinstance(observation, dict):
            raise SessionMixError("invalid_mix_observation")
        sequence = observation.get("seq")
        record = self.pending.get(sequence) if type(sequence) is int else None
        at = observation.get("at_frame")
        if (record is None or type(at) is not int or self.frames is None
                or not 0 <= at < self.frames
                or {key: value for key, value in observation.items() if key not in {"seq", "at_frame"}}
                != {key: value for key, value in record.items() if key != "at_frame"}):
            raise SessionMixError("invalid_mix_observation")
        self.pending.pop(sequence)
        self.update(record)
        return sequence, at, record["ramp_frames"]

    def rejected(self, observation):
        if not isinstance(observation, dict):
            raise SessionMixError("invalid_mix_rejection")
        sequence = observation.get("seq")
        if (type(sequence) is not int or sequence not in self.pending
                or not isinstance(observation.get("code"), str)):
            raise SessionMixError("invalid_mix_rejection")
        self.pending.pop(sequence)
        return sequence, observation["code"]

    def unfinished(self):
        pending = tuple(self.pending)
        self.pending.clear()
        return pending
