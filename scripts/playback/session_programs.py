"""Stable whole-program identity over a bounded finite-segment playback queue.

Source groups describe original programs. Queue occurrences describe the actual
committed order: only adjacent, successive segments of the same source program
belong to one occurrence. Repeating, moving or removing segments never silently
fills a gap or merges a repeated segment into its original program.

This model does not start receivers or change the finite transport timeline.
"""
from __future__ import annotations

from dataclasses import dataclass

from pcm import MAX_FRAMES
from session_queue import MAX_ENTRIES, MAX_ENTRY_ID, MAX_TRACKS, PlaybackQueue


class ProgramError(ValueError):
    """A bounded program-identity or navigation refusal."""

    def __init__(self, code):
        self.code = code
        super().__init__(f"session programs: {code}")


def _frames(values, *, allow_empty=False):
    if (type(values) not in (list, tuple)
            or not int(not allow_empty) <= len(values) <= MAX_TRACKS
            or any(type(count) is not int or not 1 <= count <= MAX_FRAMES
                   for count in values)):
        raise ProgramError("invalid_program_frames")
    return tuple(values)


def _groups(values, count):
    if type(values) not in (list, tuple) or len(values) > MAX_TRACKS:
        raise ProgramError("invalid_program_state")
    result, expected = [], 0
    for values_in_group in values:
        if (type(values_in_group) not in (list, tuple)
                or not 1 <= len(values_in_group) <= MAX_TRACKS
                or expected + len(values_in_group) > count):
            raise ProgramError("invalid_program_state")
        group = []
        for track in values_in_group:
            # Original source ordinals are contiguous and never reused. Requiring
            # exact ordered coverage keeps identity independent of queue edits.
            if type(track) is not int or track != expected:
                raise ProgramError("invalid_program_state")
            group.append(track)
            expected += 1
        result.append(tuple(group))
    if expected != count:
        raise ProgramError("invalid_program_state")
    return tuple(result)


@dataclass(frozen=True, slots=True, init=False)
class ProgramCatalog:
    """Immutable source grouping; queue edits are projected without mutation.

    A source program's ID is its first source ordinal plus one. An occurrence's
    ID is its first queue entry ID. Neither depends on its current list offset.
    Public projections are fresh values and contain no file paths.
    """

    frames: tuple[int, ...]
    _groups: tuple[tuple[int, ...], ...]
    _source_programs: tuple[int, ...]

    def __init__(self, frames, groups=None):
        admitted = _frames(frames, allow_empty=True)
        if groups is None:
            groups = tuple((track,) for track in range(len(admitted)))
        grouped = _groups(groups, len(admitted))
        object.__setattr__(self, "frames", admitted)
        object.__setattr__(self, "_groups", grouped)
        object.__setattr__(self, "_source_programs",
                           tuple(group[0] + 1 for group in grouped for _track in group))

    def append(self, frames, *, whole_program):
        """Prepare a replacement catalog before the owner's atomic publication."""
        if type(whole_program) is not bool:
            raise ProgramError("invalid_program_append")
        added = _frames(frames)
        if len(self.frames) + len(added) > MAX_TRACKS:
            raise ProgramError("program_source_limit")
        tracks = tuple(range(len(self.frames), len(self.frames) + len(added)))
        groups = (tracks,) if whole_program else tuple((track,) for track in tracks)
        return ProgramCatalog(self.frames + added, self._groups + groups)

    def export_state(self):
        """Return detached JSON source groups, independent of playback order."""
        return [list(group) for group in self._groups]

    def sources(self):
        """Describe retained original programs without depending on the queue.

        Source ordinals and their partitions are immutable after publication.
        The admitted track count therefore fences this append-only inventory,
        including after a clear or a verified checkpoint restoration.
        """
        return {"source_revision": len(self.frames), "source_programs": [
            {"source_program": group[0] + 1, "tracks": list(group),
             "segment_frames": [self.frames[track] for track in group],
             "frames": sum(self.frames[track] for track in group)}
            for group in self._groups]}

    @classmethod
    def restore_state(cls, state, *, frames):
        """Restore exact JSON grouping; never infer a missing boundary."""
        if (type(state) is not list or len(state) > MAX_TRACKS
                or any(type(group) is not list for group in state)):
            raise ProgramError("invalid_program_state")
        return cls(frames, state)

    def metadata(self, queue):
        """Describe every occurrence from committed finite queue entries.

        A removed middle segment creates two occurrences, even though both keep
        their source program ID. Repeated or reversed segments likewise begin
        a new occurrence. Its frame range includes only its actual entries.
        """
        if (not isinstance(queue, PlaybackQueue) or queue.track_count != len(self.frames)
                or len(queue.entries) > MAX_ENTRIES):
            raise ProgramError("program_queue_mismatch")
        if not queue.entries:
            if queue.current_id is not None:
                raise ProgramError("program_queue_mismatch")
            return {"queue_revision": queue.revision, "current_program": None,
                    "programs": []}
        programs, cursor, current = [], 0, None
        for entry in queue.entries:
            program = self._source_programs[entry.track]
            if (programs and programs[-1]["source_program"] == program
                    and entry.track == programs[-1]["tracks"][-1] + 1):
                row = programs[-1]
            else:
                row = {"program": entry.entry, "source_program": program,
                       "entries": [], "tracks": [], "frames": 0,
                       "queue_start_frame": cursor, "queue_end_frame": cursor}
                programs.append(row)
            count = self.frames[entry.track]
            row["entries"].append(entry.entry)
            row["tracks"].append(entry.track)
            row["frames"] += count
            cursor += count
            row["queue_end_frame"] = cursor
            if entry.entry == queue.current_id:
                current = row["program"]
        if current is None:
            raise ProgramError("program_queue_mismatch")
        return {"queue_revision": queue.revision, "current_program": current,
                "programs": programs}

    def current(self, queue):
        """Return the detached occurrence containing the current segment."""
        value = self.metadata(queue)
        if value["current_program"] is None:
            return None
        return next(row for row in value["programs"]
                    if row["program"] == value["current_program"])

    def _find(self, queue, program):
        if type(program) is not int or not 1 <= program <= MAX_ENTRY_ID:
            raise ProgramError("invalid_program_id")
        for row in self.metadata(queue)["programs"]:
            if row["program"] == program:
                return row
        raise ProgramError("unknown_program_id")

    def select(self, queue, program):
        """Validate an occurrence ID and return its first real queue entry."""
        return self._find(queue, program)["entries"][0]

    def occurrence(self, queue, program):
        """Return an occurrence's detached segment list for an atomic queue edit."""
        return self._find(queue, program)

    def source_tracks(self, source_program):
        """Resolve a stable source program to all of its original admitted segments."""
        if type(source_program) is not int or not 1 <= source_program <= MAX_TRACKS:
            raise ProgramError("invalid_source_program_id")
        for group in self._groups:
            if group[0] + 1 == source_program:
                return group
        raise ProgramError("unknown_source_program_id")

    def neighbor(self, queue, direction):
        """Select the adjacent occurrence, including from an interior segment."""
        if type(direction) is not str or direction not in {"next", "previous"}:
            raise ProgramError("invalid_program_direction")
        value = self.metadata(queue)
        rows = value["programs"]
        if not rows:
            raise ProgramError("queue_empty")
        index = next(index for index, row in enumerate(rows)
                     if row["program"] == value["current_program"])
        target = index + (1 if direction == "next" else -1)
        if not 0 <= target < len(rows):
            raise ProgramError("no_next_program" if direction == "next"
                               else "no_previous_program")
        return rows[target]["entries"][0]

    def locate(self, queue, program, frame):
        """Map an occurrence-relative frame to its real segment and offset.

        Interior boundaries select the following segment. The exact end selects
        the final segment's one-past-end cursor, matching existing queue seeks.
        """
        row = self._find(queue, program)
        if type(frame) is not int or not 0 <= frame <= row["frames"]:
            raise ProgramError("invalid_program_frame")
        offset = 0
        for entry, track in zip(row["entries"], row["tracks"]):
            count = self.frames[track]
            if frame < offset + count:
                return entry, frame - offset
            offset += count
        return row["entries"][-1], self.frames[row["tracks"][-1]]

