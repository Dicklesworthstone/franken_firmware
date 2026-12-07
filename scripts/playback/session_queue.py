"""Bounded edits and source admission for a session's immutable snapshots.

Entry identity is independent of both source identity and queue position. A
source may appear several times, but removed entry IDs are never reused. The
session owner prepares an immutable edit before it requests an output stop and
commits it only after that stop is confirmed. This model performs no file I/O,
starts no receivers and never infers an audio cursor.
"""
from __future__ import annotations

from dataclasses import dataclass, field


MAX_ENTRIES = 32
MAX_TRACKS = 32
MAX_ENTRY_ID = (1 << 53) - 1
MAX_REVISION = (1 << 53) - 1
MAX_SEQUENCE = (1 << 53) - 1
STATE_SCHEMA = "ffw.playback-queue-state.v1"


class QueueError(ValueError):
    """A bounded command or transaction failure without source pathnames."""

    def __init__(self, code):
        self.code = code
        super().__init__(f"session queue: {code}")


@dataclass(frozen=True, slots=True)
class QueueEntry:
    entry: int
    track: int


@dataclass(frozen=True, slots=True)
class QueuePlan:
    """One proposed edit, bound to an exact owner and its prior queue state."""

    _owner: object = field(repr=False)
    _command: tuple[tuple[str, str | int], ...] = field(repr=False)
    _before_entries: tuple[QueueEntry, ...] = field(repr=False)
    _before_next_id: int = field(repr=False)
    base_revision: int
    before_id: int | None
    after_id: int | None
    entry: int | None
    target_track: int | None
    entries: tuple[QueueEntry, ...]
    next_id: int
    changed: bool

    @property
    def changes_current(self):
        return self.before_id != self.after_id

    @property
    def target_entry(self):
        return self.after_id

    @property
    def details(self):
        # Return a fresh projection: a caller cannot mutate the transaction by
        # retaining or annotating a command receipt.
        return {"queue_revision": self.base_revision + int(self.changed),
                "affected_entry": self.entry, "target_entry": self.after_id,
                "target_track": self.target_track, "queue_changed": self.changed}


@dataclass(frozen=True, slots=True)
class QueueImportPlan(QueuePlan):
    """Publish one newly admitted source and its first entry together."""

    _before_track_count: int = field(repr=False)
    imported_track: int
    track_count: int

    @property
    def details(self):
        return {**QueuePlan.details.fget(self), "imported_track": self.imported_track,
                "track_count": self.track_count}


@dataclass(frozen=True, slots=True)
class QueueImportsPlan(QueuePlan):
    """Publish every segment of one admitted program in a single revision."""

    _before_track_count: int = field(repr=False)
    imported_tracks: tuple[int, ...]
    imported_entries: tuple[int, ...]
    track_count: int

    @property
    def details(self):
        return {"queue_revision": self.base_revision + int(self.changed),
                "imported_tracks": list(self.imported_tracks),
                "imported_entries": list(self.imported_entries),
                "target_entry": self.after_id, "target_track": self.target_track,
                "queue_changed": self.changed, "track_count": self.track_count}


@dataclass(frozen=True, slots=True)
class QueueBatchPlan(QueuePlan):
    """One atomic edit of an owner's resolved program occurrence or sources."""

    _command: tuple[tuple[str, str | int | tuple[int, ...]], ...] = field(repr=False)
    _before_track_count: int = field(repr=False)
    affected_entries: tuple[int, ...]
    imported_entries: tuple[int, ...]

    @property
    def details(self):
        value = {"queue_revision": self.base_revision + int(self.changed),
                 "affected_entries": list(self.affected_entries),
                 "target_entry": self.after_id, "target_track": self.target_track,
                 "queue_changed": self.changed}
        if self.imported_entries:
            value["imported_entries"] = list(self.imported_entries)
        return value


class PlaybackQueue:
    """A fixed-capacity queue referencing independently frozen source snapshots."""

    def __init__(self, track_count):
        if type(track_count) is not int or not 0 <= track_count <= MAX_TRACKS:
            raise QueueError("invalid_track_count")
        self._track_count = track_count
        self._entries = tuple(QueueEntry(index + 1, index) for index in range(track_count))
        self._current_id = 1 if track_count else None
        self._next_id = track_count + 1
        self._revision = 0
        self._owner = object()

    @property
    def entries(self):
        """Committed playback order, with immutable entries independent of sources."""
        return self._entries

    @property
    def current_id(self):
        return self._current_id

    @property
    def current_index(self):
        if self._current_id is None:
            return None
        return next(index for index, entry in enumerate(self._entries)
                    if entry.entry == self._current_id)

    @property
    def current_track(self):
        index = self.current_index
        return None if index is None else self._entries[index].track

    @property
    def revision(self):
        return self._revision

    @property
    def track_count(self):
        return self._track_count

    def metadata(self):
        return {"revision": self._revision, "current_entry": self._current_id,
                "entries": [{"entry": entry.entry, "track": entry.track}
                            for entry in self._entries]}

    def export_state(self):
        """Snapshot durable identity, including IDs of entries already removed.

        The next-ID high-water mark is not derivable from visible entries: a
        removed tail must not lend its identity to a different source after a
        restart. This contains committed state only, never prepared edits or
        the in-memory owner token. File publication belongs to the session.
        """
        return {"schema": STATE_SCHEMA, "track_count": self._track_count,
                "next_entry": self._next_id, **self.metadata()}

    @classmethod
    def restore_state(cls, state, *, track_count):
        """Rebuild one fully validated queue against the admitted source count.

        A fresh owner token fences every edit prepared by the old instance.
        Nothing on an existing queue is mutated, including on invalid input.
        """
        if type(track_count) is not int or not 0 <= track_count <= MAX_TRACKS:
            raise QueueError("invalid_track_count")
        if (type(state) is not dict or set(state) != {
                "schema", "track_count", "revision", "current_entry", "next_entry", "entries"}
                or state["schema"] != STATE_SCHEMA
                or type(state["track_count"]) is not int
                or state["track_count"] != track_count):
            raise QueueError("invalid_queue_state")
        revision, current, next_id = (state["revision"], state["current_entry"],
                                      state["next_entry"])
        entries = state["entries"]
        if (type(revision) is not int or not 0 <= revision <= MAX_REVISION
                or current is not None and (type(current) is not int
                                           or not 1 <= current <= MAX_ENTRY_ID)
                or type(next_id) is not int or not track_count < next_id <= MAX_ENTRY_ID + 1
                or type(entries) is not list or len(entries) > MAX_ENTRIES):
            raise QueueError("invalid_queue_state")
        admitted, seen = [], set()
        for row in entries:
            if (type(row) is not dict or set(row) != {"entry", "track"}
                    or type(row["entry"]) is not int or not 1 <= row["entry"] < next_id
                    or row["entry"] in seen or type(row["track"]) is not int
                    or not 0 <= row["track"] < track_count):
                raise QueueError("invalid_queue_state")
            seen.add(row["entry"])
            admitted.append(QueueEntry(row["entry"], row["track"]))
        if (bool(admitted) != (current is not None)
                or current is not None and current not in seen):
            raise QueueError("invalid_queue_state")
        restored = cls(track_count)
        restored._entries, restored._current_id = tuple(admitted), current
        restored._next_id, restored._revision = next_id, revision
        return restored

    def neighbor(self, direction):
        if type(direction) is not str or direction not in {"next", "previous"}:
            raise QueueError("invalid_queue_direction")
        if self._current_id is None:
            raise QueueError("queue_empty")
        index = self.current_index + (1 if direction == "next" else -1)
        if not 0 <= index < len(self._entries):
            raise QueueError("no_next_track" if direction == "next" else "no_previous_track")
        return self._entries[index].entry

    def _find(self, entry_id):
        if type(entry_id) is not int or not 1 <= entry_id <= MAX_ENTRY_ID:
            raise QueueError("invalid_queue_entry")
        for index, entry in enumerate(self._entries):
            if entry.entry == entry_id:
                return index
        raise QueueError("unknown_queue_entry")

    def prepare(self, command):
        """Validate an edit and return its effect without changing any state.

        enqueue references a zero-based admitted source index; all other entry
        references are stable, one-based IDs. Omitted after/before means append.
        An optional seq is validated but belongs to the session's result cache,
        not this model. Queue inspection is handled by metadata().
        """
        if type(command) is not dict or type(command.get("command")) is not str:
            raise QueueError("invalid_queue_command")
        kind = command["command"]
        fields = {"enqueue": ({"command", "track"}, {"seq", "after"}),
                  "remove": ({"command", "entry"}, {"seq"}),
                  "move": ({"command", "entry"}, {"seq", "before"}),
                  "select": ({"command", "entry"}, {"seq"}),
                  "clear_queue": ({"command"}, {"seq"})}
        if kind not in fields:
            raise QueueError("invalid_queue_command")
        required, optional = fields[kind]
        if (not required <= command.keys() or command.keys() - required - optional
                or "seq" in command and (type(command["seq"]) is not int
                                         or not 1 <= command["seq"] <= MAX_SEQUENCE)):
            raise QueueError("invalid_queue_command")

        entries = list(self._entries)
        current, next_id = self._current_id, self._next_id
        if kind == "enqueue":
            track = command["track"]
            if type(track) is not int or not 0 <= track < self._track_count:
                raise QueueError("invalid_queue_track")
            index = self._find(command["after"]) + 1 if "after" in command else len(entries)
            if len(entries) >= MAX_ENTRIES:
                raise QueueError("queue_full")
            if next_id > MAX_ENTRY_ID:
                raise QueueError("queue_entry_id_limit")
            affected = next_id
            entries.insert(index, QueueEntry(affected, track))
            next_id += 1
            if current is None:
                current = affected
        elif kind == "clear_queue":
            affected, current = current, None
            entries = []
        else:
            affected = command["entry"]
            index = self._find(affected)
            if kind == "select":
                current = affected
            elif kind == "remove":
                entries.pop(index)
                if current == affected:
                    # The old next entry takes over, or the previous one when
                    # removing the tail. A source restart is the owner's job.
                    current = (entries[min(index, len(entries) - 1)].entry
                               if entries else None)
            else:
                before = command.get("before")
                if "before" in command:
                    self._find(before)
                if before != affected:
                    moving = entries.pop(index)
                    target = (next(i for i, entry in enumerate(entries) if entry.entry == before)
                              if "before" in command else len(entries))
                    entries.insert(target, moving)

        after = tuple(entries)
        changed = after != self._entries or current != self._current_id
        if changed and self._revision >= MAX_REVISION:
            raise QueueError("queue_revision_limit")
        return QueuePlan(
            self._owner, tuple(sorted((key, value) for key, value in command.items() if key != "seq")),
            self._entries, self._next_id, self._revision, self._current_id, current,
            affected, next((entry.track for entry in after if entry.entry == current), None),
            after, next_id, changed)

    def commit(self, plan):
        """Publish an exact prepared transaction, refusing stale or altered plans."""
        if type(plan) is not QueuePlan or plan._owner is not self._owner:
            raise QueueError("invalid_queue_plan")
        if (plan.base_revision != self._revision or plan.before_id != self._current_id
                or plan._before_entries != self._entries or plan._before_next_id != self._next_id):
            raise QueueError("stale_queue_plan")
        try:
            expected = self.prepare(dict(plan._command))
        except (QueueError, TypeError, ValueError):
            raise QueueError("invalid_queue_plan") from None
        if plan != expected:
            raise QueueError("invalid_queue_plan")
        # Use the independently reconstructed state, not arbitrary fields from
        # a caller-created dataclass. All checks precede the first mutation.
        self._entries = expected.entries
        self._current_id = expected.after_id
        self._next_id = expected.next_id
        self._revision += int(expected.changed)
        return self.metadata()

    def prepare_batch(self, command):
        """Resolve one bounded multi-entry edit without changing any queue state.

        The session resolves logical program identity before calling this
        method. Move/remove require the exact contiguous entry IDs, in queue
        order. Enqueue and replace take admitted source ordinals and assign
        fresh entry IDs to the whole batch. Each operation consumes at most one
        revision; they never admit or retire a source.
        """
        if type(command) is not dict or type(command.get("command")) is not str:
            raise QueueError("invalid_queue_command")
        kind = command["command"]
        fields = {"enqueue": ({"command", "tracks"}, {"seq", "after"}),
                  "replace": ({"command", "tracks"}, {"seq"}),
                  "move": ({"command", "entries"}, {"seq", "before"}),
                  "remove": ({"command", "entries"}, {"seq", "target"})}
        if kind not in fields:
            raise QueueError("invalid_queue_command")
        required, optional = fields[kind]
        if (not required <= command.keys() or command.keys() - required - optional
                or "seq" in command and (type(command["seq"]) is not int
                                         or not 1 <= command["seq"] <= MAX_SEQUENCE)):
            raise QueueError("invalid_queue_command")

        current, next_id = self._current_id, self._next_id
        imported = ()
        if kind in {"enqueue", "replace"}:
            tracks = command["tracks"]
            if (type(tracks) is not tuple or not 1 <= len(tracks) <= MAX_ENTRIES
                    or any(type(track) is not int or not 0 <= track < self._track_count
                           for track in tracks)):
                raise QueueError("invalid_queue_track")
            index = self._find(command["after"]) + 1 if "after" in command else len(self._entries)
            if (0 if kind == "replace" else len(self._entries)) + len(tracks) > MAX_ENTRIES:
                raise QueueError("queue_full")
            if next_id + len(tracks) - 1 > MAX_ENTRY_ID:
                raise QueueError("queue_entry_id_limit")
            imported = affected = tuple(range(next_id, next_id + len(tracks)))
            added = tuple(QueueEntry(entry, track) for entry, track in zip(affected, tracks))
            after = added if kind == "replace" else self._entries[:index] + added + self._entries[index:]
            next_id += len(tracks)
            if current is None or kind == "replace":
                current = affected[0]
        else:
            affected = command["entries"]
            if (type(affected) is not tuple or not 1 <= len(affected) <= MAX_ENTRIES
                    or any(type(entry) is not int or not 1 <= entry <= MAX_ENTRY_ID
                           for entry in affected) or len(set(affected)) != len(affected)):
                raise QueueError("invalid_queue_entries")
            indexes = tuple(self._find(entry) for entry in affected)
            index = indexes[0]
            if indexes != tuple(range(index, index + len(affected))):
                raise QueueError("noncontiguous_queue_entries")
            end = index + len(affected)
            remaining = self._entries[:index] + self._entries[end:]
            if kind == "remove":
                after = remaining
                if "target" in command:
                    self._find(command["target"])
                    if current not in affected or command["target"] in affected:
                        raise QueueError("invalid_queue_target")
                    current = command["target"]
                elif current in affected:
                    # Select the old following entry, or the old previous tail.
                    # The owner resets its cursor only after observed STOP and
                    # may name the first entry of the previous whole program.
                    current = (after[min(index, len(after) - 1)].entry
                               if after else None)
            else:
                if "before" in command:
                    self._find(command["before"])
                if command.get("before") in affected:
                    after = self._entries
                else:
                    target = (next(i for i, entry in enumerate(remaining)
                                   if entry.entry == command["before"])
                              if "before" in command else len(remaining))
                    moving = self._entries[index:end]
                    after = remaining[:target] + moving + remaining[target:]

        changed = after != self._entries or current != self._current_id
        if changed and self._revision >= MAX_REVISION:
            raise QueueError("queue_revision_limit")
        return QueueBatchPlan(
            self._owner, tuple(sorted((key, value) for key, value in command.items() if key != "seq")),
            self._entries, self._next_id, self._revision, self._current_id, current,
            affected[0], next((entry.track for entry in after if entry.entry == current), None),
            after, next_id, changed, self._track_count, affected, imported)

    def commit_batch(self, plan):
        """Publish one exact batch, fencing stale owners, input and forged fields."""
        if type(plan) is not QueueBatchPlan or plan._owner is not self._owner:
            raise QueueError("invalid_queue_plan")
        if (type(plan.changed) is not bool
                or any(type(value) is not int for value in (
                    plan.base_revision, plan.entry, plan.next_id, plan._before_next_id,
                    plan._before_track_count))
                or any(value is not None and type(value) is not int
                       for value in (plan.before_id, plan.after_id, plan.target_track))
                or any(type(entries) is not tuple or len(entries) > MAX_ENTRIES
                       or any(type(entry) is not QueueEntry or type(entry.entry) is not int
                              or type(entry.track) is not int for entry in entries)
                       for entries in (plan._before_entries, plan.entries))
                or type(plan.affected_entries) is not tuple
                or not 1 <= len(plan.affected_entries) <= MAX_ENTRIES
                or type(plan.imported_entries) is not tuple
                or len(plan.imported_entries) > MAX_ENTRIES
                or any(type(entry) is not int
                       for entry in plan.affected_entries + plan.imported_entries)
                or type(plan._command) is not tuple or not 2 <= len(plan._command) <= 3
                or any(type(item) is not tuple or len(item) != 2 or type(item[0]) is not str
                       or type(item[1]) not in (str, int, tuple)
                       or type(item[1]) is tuple and (
                           not 1 <= len(item[1]) <= MAX_ENTRIES
                           or any(type(value) is not int for value in item[1]))
                       for item in plan._command)):
            raise QueueError("invalid_queue_plan")
        if (plan.base_revision != self._revision or plan.before_id != self._current_id
                or plan._before_entries != self._entries or plan._before_next_id != self._next_id
                or plan._before_track_count != self._track_count):
            raise QueueError("stale_queue_plan")
        try:
            expected = self.prepare_batch(dict(plan._command))
        except (QueueError, TypeError, ValueError):
            raise QueueError("invalid_queue_plan") from None
        if plan != expected:
            raise QueueError("invalid_queue_plan")
        self._entries = expected.entries
        self._current_id = expected.after_id
        self._next_id = expected.next_id
        self._revision += int(expected.changed)
        return self.metadata()

    def prepare_import(self, command):
        """Reserve the next source index and a stable entry without mutation.

        Source snapshotting and receiver admission belong to the session owner.
        This method only validates the final in-memory publication, which can
        run while the current entry continues to play. Omitted after appends.
        """
        if (type(command) is not dict or command.get("command") != "import"
                or type(command.get("command")) is not str
                or command.keys() - {"command", "seq", "after"}
                or "seq" in command and (type(command["seq"]) is not int
                                         or not 1 <= command["seq"] <= MAX_SEQUENCE)):
            raise QueueError("invalid_queue_command")
        if self._track_count >= MAX_TRACKS:
            raise QueueError("queue_source_limit")
        index = (self._find(command["after"]) + 1
                 if "after" in command else len(self._entries))
        if len(self._entries) >= MAX_ENTRIES:
            raise QueueError("queue_full")
        if self._next_id > MAX_ENTRY_ID:
            raise QueueError("queue_entry_id_limit")
        if self._revision >= MAX_REVISION:
            raise QueueError("queue_revision_limit")
        entries = list(self._entries)
        entries.insert(index, QueueEntry(self._next_id, self._track_count))
        current = self._next_id if self._current_id is None else self._current_id
        track = self._track_count if self._current_id is None else self.current_track
        return QueueImportPlan(
            self._owner, tuple(sorted((key, value) for key, value in command.items() if key != "seq")),
            self._entries, self._next_id, self._revision, self._current_id, current,
            self._next_id, track, tuple(entries), self._next_id + 1, True,
            self._track_count, self._track_count, self._track_count + 1)

    def commit_import(self, plan):
        """Publish an exact source/entry pair, rejecting stale or altered plans."""
        if type(plan) is not QueueImportPlan or plan._owner is not self._owner:
            raise QueueError("invalid_queue_plan")
        if (type(plan.changed) is not bool
                or any(type(value) is not int for value in (
                    plan.base_revision, plan.after_id, plan.entry,
                    plan.target_track, plan.next_id, plan._before_next_id,
                    plan._before_track_count, plan.imported_track, plan.track_count))
                or plan.before_id is not None and type(plan.before_id) is not int
                or any(type(entries) is not tuple or any(
                    type(entry) is not QueueEntry or type(entry.entry) is not int
                    or type(entry.track) is not int for entry in entries)
                    for entries in (plan._before_entries, plan.entries))):
            raise QueueError("invalid_queue_plan")
        if (plan.base_revision != self._revision or plan.before_id != self._current_id
                or plan._before_entries != self._entries or plan._before_next_id != self._next_id
                or plan._before_track_count != self._track_count):
            raise QueueError("stale_queue_plan")
        try:
            expected = self.prepare_import(dict(plan._command))
        except (QueueError, TypeError, ValueError):
            raise QueueError("invalid_queue_plan") from None
        if plan != expected:
            raise QueueError("invalid_queue_plan")
        # Reconstruct before publishing either half: normal enqueue must never
        # observe an admitted index whose first queue entry failed to install.
        self._track_count = expected.track_count
        self._entries = expected.entries
        self._current_id = expected.after_id
        self._next_id = expected.next_id
        self._revision += 1
        return self.metadata()

    def prepare_imports(self, command, count):
        """Reserve a whole program's contiguous sources and entries together.

        The owner has already frozen each finite segment before publication.
        This model never inserts a partial program or consumes one revision per
        segment. An empty queue selects the first new entry; an existing current
        entry stays selected on append. Replacement selects the new first entry,
        retains old source identities and leaves the old queue intact until commit.
        """
        if (type(command) is not dict or type(command.get("command")) is not str
                or command["command"] not in {"import_program", "replace_program", "import_playlist", "replace_playlist"}
                or command.keys() - ({"command", "seq"} if command["command"] in {"replace_program", "replace_playlist"}
                                     else {"command", "seq", "after"})
                or "seq" in command and (type(command["seq"]) is not int
                                         or not 1 <= command["seq"] <= MAX_SEQUENCE)):
            raise QueueError("invalid_queue_command")
        if type(count) is not int or not 1 <= count <= MAX_TRACKS:
            raise QueueError("invalid_import_count")
        if self._track_count + count > MAX_TRACKS:
            raise QueueError("queue_source_limit")
        replacing = command["command"] in {"replace_program", "replace_playlist"}
        index = (self._find(command["after"]) + 1
                 if "after" in command else len(self._entries))
        if count + (0 if replacing else len(self._entries)) > MAX_ENTRIES:
            raise QueueError("queue_full")
        if self._next_id + count - 1 > MAX_ENTRY_ID:
            raise QueueError("queue_entry_id_limit")
        if self._revision >= MAX_REVISION:
            raise QueueError("queue_revision_limit")
        tracks = tuple(range(self._track_count, self._track_count + count))
        identities = tuple(range(self._next_id, self._next_id + count))
        added = tuple(QueueEntry(entry, track) for entry, track in zip(identities, tracks))
        entries = added if replacing else self._entries[:index] + added + self._entries[index:]
        select_first = replacing or self._current_id is None
        current = identities[0] if select_first else self._current_id
        track = tracks[0] if select_first else self.current_track
        return QueueImportsPlan(
            self._owner, tuple(sorted((key, value) for key, value in command.items() if key != "seq")),
            self._entries, self._next_id, self._revision, self._current_id, current,
            self._next_id, track, entries, self._next_id + count, True,
            self._track_count, tracks, identities, self._track_count + count)

    def commit_imports(self, plan):
        """Publish a complete prepared program, refusing stale or forged plans."""
        if type(plan) is not QueueImportsPlan or plan._owner is not self._owner:
            raise QueueError("invalid_queue_plan")
        if (type(plan.changed) is not bool
                or any(type(value) is not int for value in (
                    plan.base_revision, plan.after_id, plan.entry,
                    plan.target_track, plan.next_id, plan._before_next_id,
                    plan._before_track_count, plan.track_count))
                or plan.before_id is not None and type(plan.before_id) is not int
                or any(type(entries) is not tuple or len(entries) > MAX_ENTRIES
                       or any(type(entry) is not QueueEntry or type(entry.entry) is not int
                              or type(entry.track) is not int for entry in entries)
                       for entries in (plan._before_entries, plan.entries))
                or any(type(values) is not tuple or not 1 <= len(values) <= MAX_TRACKS
                       or any(type(value) is not int for value in values)
                       for values in (plan.imported_tracks, plan.imported_entries))
                or type(plan._command) is not tuple or not 1 <= len(plan._command) <= 2
                or any(type(item) is not tuple or len(item) != 2 or type(item[0]) is not str
                       or type(item[1]) not in {str, int} for item in plan._command)):
            raise QueueError("invalid_queue_plan")
        if (plan.base_revision != self._revision or plan.before_id != self._current_id
                or plan._before_entries != self._entries or plan._before_next_id != self._next_id
                or plan._before_track_count != self._track_count):
            raise QueueError("stale_queue_plan")
        try:
            expected = self.prepare_imports(dict(plan._command), len(plan.imported_tracks))
        except (QueueError, TypeError, ValueError):
            raise QueueError("invalid_queue_plan") from None
        if plan != expected:
            raise QueueError("invalid_queue_plan")
        self._track_count = expected.track_count
        self._entries = expected.entries
        self._current_id = expected.after_id
        self._next_id = expected.next_id
        self._revision += 1
        return self.metadata()
