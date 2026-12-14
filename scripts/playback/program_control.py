"""One pipe, command history and gain envelope across overlapping receivers."""
from dataclasses import dataclass
from threading import Lock

from live_mix import LiveMix
from mix import MixError, MixPlan, MixRenderer, SCHEMA, parse_program_plan
from pcm import BLOCK_FRAMES, FRAME_BYTES, MAX_FRAMES


def window_metadata(plan, start, frames):
    """Only changes before the end of a window can affect its samples."""
    prefix = [event for event in plan["events"] if event["at_frame"] < start + frames]
    return {"schema": "ffw.program-live-mix-window.v1", "start_frame": start,
            "frames": frames, "plan": {**plan, "events": prefix}}


@dataclass(frozen=True)
class _Packet:
    snapshot: MixRenderer
    offset: int
    frame: int
    count: int

    def render(self, member, start_frame, pcm):
        if (type(start_frame) is not int or start_frame != self.frame
                or not isinstance(pcm, bytes) or len(pcm) != self.count * FRAME_BYTES):
            raise MixError("invalid_pcm_range")
        return self.snapshot.render(member, self.offset + self.frame, pcm)


class ProgramControl:
    """Serialize packet decisions, leaving socket sends and mixing independent.

    A pre-rolled successor can request its first packet before a delayed
    predecessor finishes. Only the furthest packet can take a command. A
    lagging sender uses the same immutable ramp history at its own position.
    """

    def __init__(self, fd, plan, members, frames, *, last_sequence=0,
                 on_applied=None, on_rejected=None):
        if plan is None:
            plan = parse_program_plan({"schema": SCHEMA}, members=members, frames=frames)
        if type(plan) is not MixPlan or plan.frames != frames or plan.members != tuple(sorted(members)):
            raise MixError("invalid_program_mix")
        self.members, self.frames = plan.members, frames
        self._live = LiveMix(fd, plan, plan.members, frames, last_sequence=last_sequence,
                             on_applied=on_applied, on_rejected=on_rejected)
        self._next = 0
        self._lock = Lock()

    def metadata(self):
        with self._lock:
            return self._live.metadata()

    def receipt(self):
        with self._lock:
            return self._live.receipt()

    @property
    def last_sequence(self):
        with self._lock:
            return self._live.last_sequence

    def packet(self, start, local, count):
        at = start + local
        with self._lock:
            if at >= self._next:
                self._live.before_block(at, count=count)
                self._next = at + count
            return _Packet(self._live.plan, start, local, count)


@dataclass(frozen=True)
class ProgramLiveWindow:
    owner: ProgramControl
    start: int
    frames: int

    def __post_init__(self):
        if (type(self.owner) is not ProgramControl or type(self.start) is not int
                or self.start < 0 or type(self.frames) is not int
                or not 1 <= self.frames <= MAX_FRAMES or self.start + self.frames > self.owner.frames):
            raise MixError("invalid_program_window")

    @property
    def members(self):
        return self.owner.members

    def before_block(self, frame):
        if type(frame) is not int or not 0 <= frame < self.frames or frame % BLOCK_FRAMES:
            raise MixError("invalid_pcm_range")
        return self.owner.packet(self.start, frame, min(BLOCK_FRAMES, self.frames - frame))

    def metadata(self):
        return window_metadata(self.owner.metadata(), self.start, self.frames)
