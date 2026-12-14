"""Local, single-writer gain/mute controls for the finite group coordinator."""
from collections import deque
from copy import deepcopy
from contextlib import contextmanager
import fcntl
import os
import stat

from mix import MAX_EVENTS, SCHEMA, MixEnvelopes, MixError, MixRenderer, decode_json, normalize_event, parse_plan
from pcm import BLOCK_FRAMES


# Read and consider at most one bounded record per new PCM packet. A writer
# cannot stall media waiting for a newline or rewrite an already sealed packet.
MAX_LINE = 2048
MAX_SEQUENCE = (1 << 53) - 1


@contextmanager
def control_pipe(fd, pcm_input):
    """Borrow an independent, exclusively read FIFO; restore the caller's mode."""
    if fd is None:
        yield
        return
    if type(fd) is not int or not 0 <= fd <= 0x7fffffff:
        raise MixError("invalid_control_fd")
    try:
        info = os.fstat(fd)
        flags = fcntl.fcntl(fd, fcntl.F_GETFL)
        if (not stat.S_ISFIFO(info.st_mode) or flags & os.O_ACCMODE == os.O_WRONLY
                or pcm_input is not None and os.path.samestat(info, os.fstat(pcm_input.fileno()))):
            raise MixError("expected_independent_control_pipe")
        blocking = os.get_blocking(fd)
        os.set_blocking(fd, False)
    except OSError as error:
        raise MixError("invalid_control_fd") from error
    try:
        yield
    finally:
        os.set_blocking(fd, blocking)


class LiveMix:
    def __init__(self, fd, plan, members, frames, *, on_applied=None, on_rejected=None,
                 last_sequence=0):
        if type(last_sequence) is not int or not 0 <= last_sequence <= MAX_SEQUENCE:
            raise MixError("invalid_sequence")
        self.last_sequence = last_sequence
        if any(observer is not None and not callable(observer)
               for observer in (on_applied, on_rejected)):
            raise MixError("invalid_observer")
        self.on_applied, self.on_rejected = on_applied, on_rejected
        self.fd = fd
        plan = plan or parse_plan({"schema": SCHEMA}, members=members, frames=frames)
        self.frames = plan.frames
        self.members = plan.members
        self.initial = plan.metadata()
        self.scheduled = deque(self.initial["events"])
        self.live_events = []
        self.envelopes = MixEnvelopes(self.initial["master"], self.initial["members"],
                                      self.initial.get("active_rooms"))
        self.plan = MixRenderer(self.frames, self.members, self.envelopes.rooms(self.members))
        self.buffer = bytearray()
        self.discarding = False
        self.eof = False
        self.applied = []
        self.rejected = {}

    def metadata(self):
        report = deepcopy(self.initial)
        report["events"] = sorted(report["events"] + deepcopy(self.live_events),
                                  key=lambda event: event["at_frame"])
        return report

    def receipt(self):
        return {"applied": list(self.applied), "rejected": dict(self.rejected),
                "eof_observed": self.eof}

    def _line(self):
        if b"\n" not in self.buffer and not self.eof:
            try:
                data = os.read(self.fd, MAX_LINE + 1)
            except BlockingIOError:
                return None
            self.eof = not data
            self.buffer.extend(data)
        line, sep, tail = self.buffer.partition(b"\n")
        if sep:
            self.buffer = tail
            if self.discarding:
                self.discarding = False
                return None
            if len(line) > MAX_LINE:
                raise MixError("oversized_command")
            return line
        if self.discarding:
            self.buffer.clear()
        elif len(line) > MAX_LINE:
            self.buffer.clear()
            self.discarding = True
            raise MixError("oversized_command")
        elif self.eof and self.buffer:
            self.buffer.clear()
            raise MixError("incomplete_command")
        return None

    def before_block(self, frame, *, count=BLOCK_FRAMES):
        """Return one common PCM transform and observe any selected live change.

        Observations precede packet publication and do not prove delivery or
        playout. Observer failures propagate to the owner's normal stop path.
        """
        changed = False
        applied = rejected = None
        # The sender seals blocks in order. Scheduled and interactive changes
        # share one compiler, including scheduled events inside this packet.
        while self.scheduled and self.scheduled[0]["at_frame"] < frame:
            self.envelopes.apply(self.scheduled.popleft())
            changed = True
        try:
            line = self._line()
            if line is not None:
                applied = self._apply(line, frame)
                changed = True
        except MixError as error:
            self.rejected[error.code] = self.rejected.get(error.code, 0) + 1
            rejected = {"seq": getattr(error, "sequence", None), "code": error.code}
        while self.scheduled and self.scheduled[0]["at_frame"] < frame + count:
            self.envelopes.apply(self.scheduled.popleft())
            changed = True
        if changed:
            self.plan = MixRenderer(self.frames, self.members, self.envelopes.rooms(self.members))
        # Call only after replacing the immutable snapshot. Do not catch a
        # callback's MixError as another rejected command. A callback receives
        # independent values and cannot rewrite the plan or retained receipt.
        if applied is not None and self.on_applied is not None:
            self.on_applied(deepcopy(applied))
        if rejected is not None and self.on_rejected is not None:
            self.on_rejected(rejected)
        return self.plan

    def _apply(self, line, frame):
        command = decode_json(line)
        sequence = command.get("seq") if isinstance(command, dict) else None
        correlation = (sequence if type(sequence) is int and 1 <= sequence <= MAX_SEQUENCE
                       else None)
        try:
            if (not isinstance(command, dict)
                    or not command.keys() <= {"seq", "ramp_frames", "master", "members", "active_rooms"}):
                raise MixError("invalid_command")
            sequence = command.pop("seq", None)
            if type(sequence) is not int or not 1 <= sequence <= MAX_SEQUENCE:
                raise MixError("invalid_sequence")
            if sequence <= self.last_sequence:
                raise MixError("stale_sequence")
            if len(self.initial["events"]) + len(self.live_events) >= MAX_EVENTS:
                raise MixError("event_limit")
            if self.scheduled and self.scheduled[0]["at_frame"] == frame:
                raise MixError("scheduled_frame")
            record = normalize_event({**command, "at_frame": frame}, self.members, self.frames, frame - 1)
        except MixError as error:
            # Only a successfully decoded, bounded integer identifies a rejected
            # request. Malformed JSON, duplicate fields and framing errors never
            # receive a guessed sequence extracted from raw input.
            error.sequence = correlation
            raise
        self.envelopes.apply(record)
        self.live_events.append(record)
        self.last_sequence = sequence
        self.applied.append({"seq": sequence, "at_frame": frame})
        return {"seq": sequence, **record}
