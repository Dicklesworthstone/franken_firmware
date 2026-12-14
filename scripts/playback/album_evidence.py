"""Bounded observations from overlapping album workers for one control owner.

Transport credit and START observations describe progress. Resume positions
come only from independently completed captures or confirmed receiver stops.
The owner calls retirement after the scheduler has joined every worker.
"""
from copy import deepcopy
from threading import Lock

from album import MAX_ALBUM_FRAMES, MAX_ALBUM_SEGMENTS
from album_restart import _confirmed
from pcm import MAX_FRAMES


_NEW, _RUNNING, _STOPPED, _COMPLETE, _UNCONFIRMED = range(5)


class RunEvidence:
    """One fixed slot per admitted window, without an event queue or disk reads."""

    def __init__(self, tracks, members):
        if (type(tracks) not in (tuple, list) or not 1 <= len(tracks) <= MAX_ALBUM_SEGMENTS
                or type(members) is not tuple or not 1 <= len(members) <= 8
                or any(type(member) is not int or not 1 <= member <= 0xffffff for member in members)
                or members != tuple(sorted(set(members)))):
            raise ValueError("invalid album evidence selection")
        frames = tuple(getattr(track, "frames", None) for track in tracks)
        if (any(type(count) is not int or not 1 <= count <= MAX_FRAMES for count in frames)
                or sum(frames) > MAX_ALBUM_FRAMES):
            raise ValueError("invalid album evidence frames")
        self._members, self._frames = members, frames
        self._all_members = (1 << len(members)) - 1
        self._states = [_NEW] * len(frames)
        self._positions = [0] * len(frames)
        self._started = [0] * len(frames)
        self._credits = [0] * len(frames)
        self._first_start = None
        self._lock = Lock()

    @property
    def origin(self):
        return 0

    def _index(self, index):
        if type(index) is not int or not 0 <= index < len(self._frames):
            raise ValueError("invalid album evidence window")

    def begin(self, index):
        self._index(index)
        with self._lock:
            if self._states[index] != _NEW:
                raise ValueError("album evidence window already launched")
            self._states[index], self._positions[index] = _RUNNING, None

    def started(self, index, detail):
        """Retain the first complete START acknowledgment and each group's IDs."""
        self._index(index)
        if (type(detail) is not dict or detail.get("schema") != "ffw.host-group-started.v1"
                or detail.get("event") != "started" or type(detail.get("frames")) is not int
                or detail["frames"] != self._frames[index]
                or type(detail.get("stream_id")) is not int or not 1 <= detail["stream_id"] < 1 << 64
                or type(detail.get("epoch")) is not int or not 0 <= detail["epoch"] < 1 << 64
                or type(detail.get("anchor_ns")) is not int or not 0 < detail["anchor_ns"] < 1 << 63
                or type(detail.get("members")) is not list
                or len(detail["members"]) != len(self._members)):
            raise ValueError("invalid album START observation")
        ids = []
        for member in detail["members"]:
            if (type(member) is not dict or type(member.get("id")) is not int
                    or member["id"] not in self._members or member.get("profile") != "prepared"):
                raise ValueError("invalid album START members")
            ids.append(member["id"])
        if tuple(sorted(ids)) != self._members:
            raise ValueError("invalid album START members")
        # Copy only the bounded public fields, never a future callback payload
        # containing paths, extra diagnostics or transport credentials.
        observed = {key: detail[key] for key in
                    ("schema", "event", "stream_id", "epoch", "frames", "anchor_ns")}
        observed["members"] = [{"id": member, "profile": "prepared"} for member in self._members]
        with self._lock:
            if self._states[index] != _RUNNING or self._started[index]:
                raise ValueError("unexpected album START observation")
            self._started[index] = self._all_members
            if index == 0:
                self._first_start = observed

    def credit(self, index, frames):
        """Record minimum transport credit, without changing stop evidence."""
        self._index(index)
        if type(frames) is not int or not 0 <= frames <= self._frames[index]:
            raise ValueError("invalid album transport credit")
        with self._lock:
            self._credits[index] = max(self._credits[index], frames)

    def complete(self, index):
        """The scheduler has independently validated this entire group capture."""
        self._index(index)
        with self._lock:
            if self._states[index] == _COMPLETE:
                return  # One observer may serve both the progress and attempt hooks.
            if self._states[index] != _RUNNING:
                raise ValueError("unexpected album capture completion")
            self._states[index] = _COMPLETE
            self._positions[index] = self._frames[index]
            self._started[index] = self._all_members

    def _stopped(self, index, report):
        if type(report) is not dict:
            return False, None, 0
        for key in ("started_members", "stopped_members", "completed_members"):
            if type(report.get(key)) is not list or len(report[key]) > len(self._members):
                return False, None, 0
        if (not _confirmed(report, self._members)
                or "frames" in report and (type(report["frames"]) is not int
                                           or report["frames"] != self._frames[index])):
            return False, None, 0
        sender = report.get("sender")
        if sender is not None and (type(sender) is not dict or "error" in sender
                                   or sender.get("state") not in {"not_started", "stopped", "completed"}):
            return False, None, 0
        started = report["started_members"]
        mask = sum(1 << self._members.index(member) for member in started)
        if self._started[index] & ~mask:
            return False, None, mask
        if not started:
            return True, 0, mask
        position = report.get("resume_position")
        if type(position) is not dict or position.get("status") != "exact":
            return True, None, mask
        frame = position.get("source_frame")
        if (type(frame) is not int or not 0 <= frame <= self._frames[index]
                or frame > 0 and mask != self._all_members):
            return True, None, mask
        for key in ("min_source_frame", "max_source_frame"):
            if key in position and (type(position[key]) is not int or position[key] != frame):
                return True, None, mask
        positions = report.get("member_positions")
        if positions is not None:
            if (type(positions) is not dict or len(positions) != len(started)
                    or set(positions) != {str(member) for member in started}):
                return True, None, mask
            for row in positions.values():
                if (type(row) is not dict or row.get("profile") != "prepared"
                        or type(row.get("source_frame")) is not int or row["source_frame"] != frame):
                    return True, None, mask
        return True, frame, mask

    def failed(self, index, error):
        self._index(index)
        with self._lock:
            if self._states[index] != _RUNNING:
                return  # A pre-launch cancellation cannot create a started receiver.
            report = None
            for name in ("failure_report", "report", "window_retirement"):
                report = getattr(error, name, None)
                if report is not None:
                    break
            confirmed, frame, mask = self._stopped(index, report)
            if getattr(error, "cleanup_failed", False):
                confirmed = False
            self._states[index] = _STOPPED if confirmed else _UNCONFIRMED
            self._positions[index] = frame if confirmed else None
            self._started[index] |= mask

    def snapshot(self):
        """Return detached START metadata and separate contiguous progress counts."""
        with self._lock:
            credit = verified = 0
            for frames, count in zip(self._frames, self._credits):
                credit += count
                if count != frames:
                    break
            for frames, state in zip(self._frames, self._states):
                if state != _COMPLETE:
                    break
                verified += frames
            return {"started": deepcopy(self._first_start), "credit_frames": credit,
                    "verified_frames": verified}

    def retirement(self):
        """Inspect the original group only after every launched worker has joined."""
        with self._lock:
            result = {"stop_confirmed": True, "source_frame": None, "reason": "position_unknown"}
            if any(state in {_RUNNING, _UNCONFIRMED} for state in self._states):
                return {**result, "stop_confirmed": False, "reason": "stop_unconfirmed"}
            if any(frame is None for frame in self._positions):
                return result
            cursor = 0
            hole = False
            for frames, position in zip(self._frames, self._positions):
                if hole and position:
                    return {**result, "reason": "noncontiguous_source_prefix"}
                if not hole:
                    cursor += position
                    hole = position < frames
            return {**result, "source_frame": cursor,
                    "reason": "clean_prepared_prefix" if any(self._started) else "not_started"}
