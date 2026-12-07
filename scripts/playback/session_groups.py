"""Admit named group changes against a session's immutable local catalog.

Preparation uses the frozen in-memory catalog, changes no selected group, and
performs no filesystem I/O or receiver operations. The session owner commits a
prepared selection only after its old output holders have confirmed STOP; that
ownership fence is deliberately outside this module. Catalog revalidation can
block on ordinary file I/O and therefore belongs to that stopped commit path.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import os
from pathlib import Path
import stat

import group
from mix import MixError, decode_json
from pcm import MAX_FRAMES
from rooms import GROUP_ID, MAX_BYTES, Group, parse_catalog, resolve_rooms


MAX_TRACKS = 32
# Admission checks finite geometry, not a prediction of the next real anchor.
# group.play independently validates its observed future timeline before START.
ADMISSION_ANCHOR_NS = 2_000_000_000


class SessionGroupError(ValueError):
    """Stable failures without catalog contents or local pathnames."""

    def __init__(self, code):
        self.code = code
        super().__init__(f"session group: {code}")


def _stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def _read_catalog(path):
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        with os.fdopen(os.open(path, flags), "rb") as source:
            before = os.fstat(source.fileno())
            if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= MAX_BYTES:
                raise SessionGroupError("invalid_group_catalog")
            data = source.read(MAX_BYTES + 1)
            if (len(data) != before.st_size
                    or _stamp(os.fstat(source.fileno())) != _stamp(before)
                    or _stamp(os.stat(path, follow_symlinks=False)) != _stamp(before)):
                raise SessionGroupError("group_catalog_changed")
        return data
    except OSError:
        raise SessionGroupError("group_catalog_unavailable") from None


@dataclass(frozen=True)
class GroupSelection:
    """An immutable, owner-bound proposal; profile dictionaries are fresh copies."""

    _group: Group
    _owner: object = field(repr=False, compare=False)
    _revision: int = field(repr=False)

    @property
    def group_id(self):
        return self._group.id

    @property
    def profiles(self):
        return {room.id: room.profile for room in self._group.rooms}

    @property
    def member_ids(self):
        return tuple(room.id for room in self._group.rooms)

    def metadata(self):
        return {"id": self.group_id, "label": self._group.label,
                "members": [{"id": room.id, "profile": room.profile}
                            for room in self._group.rooms]}


@dataclass(frozen=True, slots=True)
class SourceAdmission:
    """An additional source horizon admitted against one exact group state."""

    _owner: object = field(repr=False)
    _revision: int = field(repr=False)
    _before_frames: tuple[int, ...] = field(repr=False)
    _current: GroupSelection | None = field(repr=False)
    frames: int
    horizons: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class SourcesAdmission:
    """An entire program's horizons admitted against one exact group state."""

    _owner: object = field(repr=False)
    _revision: int = field(repr=False)
    _before_frames: tuple[int, ...] = field(repr=False)
    _current: GroupSelection | None = field(repr=False)
    frames: tuple[int, ...]
    horizons: tuple[int, ...]


class SessionGroups:
    """Keep one bounded catalog and independently admit each intended handoff."""

    def __init__(self, catalog_path, frames):
        if (not isinstance(frames, (tuple, list)) or len(frames) > MAX_TRACKS
                or any(type(count) is not int or not 1 <= count <= MAX_FRAMES
                       for count in frames)):
            raise SessionGroupError("invalid_group_track_horizons")
        self.path = Path(catalog_path).absolute()
        data = _read_catalog(self.path)
        try:
            catalog = decode_json(data)
            self._rooms, self._groups = parse_catalog(catalog)
        except (MixError, ValueError, TypeError):
            raise SessionGroupError("invalid_group_catalog") from None
        self.frames = tuple(frames)
        self._digest = hashlib.sha256(data).hexdigest()
        self._owner, self._revision = object(), 0
        self.current = None

    def catalog_page(self, offset):
        """Return preset definitions and rooms from the frozen catalog, in file order."""
        # Four of each leaves room for worst-case escaped 80-character labels
        # in the 16 KiB control reply. The catalog is immutable across pages.
        if type(offset) is not int or not 0 <= offset < 64 or offset % 4:
            raise SessionGroupError("invalid_catalog_offset")
        end = offset + 4
        rooms = list(self._rooms.values())[offset:end]
        groups = list(self._groups.values())[offset:end]
        return {"offset": offset,
                "next_offset": end if end < max(len(self._groups), len(self._rooms)) else None,
                "rooms": [{"id": r.id, "label": r.label, "profile": r.profile} for r in rooms],
                "groups": [{"id": g.id, "label": g.label, "rooms": [r.id for r in g.rooms]}
                           for g in groups]}

    def _verify_catalog(self):
        if hashlib.sha256(_read_catalog(self.path)).hexdigest() != self._digest:
            raise SessionGroupError("group_catalog_changed")

    def prepare(self, group_id, room_ids=None):
        """Validate a replacement entirely in memory, leaving selection intact.

        Every immutable source horizon must fit. A protected-only group can
        admit a longer source than a group containing a prepared receiver; a
        later switch must not discover that difference after stopping output.
        This method can run at an active media checkpoint. Do not reopen or
        hash the catalog here: O_NONBLOCK does not bound regular-file I/O.
        Commit checks the snapshot only after the old output has stopped.
        """
        if not isinstance(group_id, str) or not GROUP_ID.fullmatch(group_id):
            raise SessionGroupError("invalid_group_id")
        selected = self._groups.get(group_id)
        if selected is None:
            raise SessionGroupError("group_unavailable")
        if room_ids is not None:
            try:
                selected = Group(selected.id, selected.label, resolve_rooms(room_ids, self._rooms))
            except ValueError:
                raise SessionGroupError("invalid_group_rooms") from None
        profiles = {room.id: room.profile for room in selected.rooms}
        try:
            for count in self.frames:
                group.validate_session(count, ADMISSION_ANCHOR_NS, profiles)
        except ValueError:
            raise SessionGroupError("receiver_frame_limit") from None
        return GroupSelection(selected, self._owner, self._revision)

    def commit(self, selection):
        """Install an admitted selection after the caller's output-stop fence."""
        if (not isinstance(selection, GroupSelection) or selection._owner is not self._owner
                or not isinstance(selection._group, Group)):
            raise SessionGroupError("invalid_group_selection")
        if selection._revision != self._revision:
            raise SessionGroupError("stale_group_selection")
        # Re-admit the proposal against immutable profiles before installation.
        admitted = self.prepare(selection.group_id, selection.member_ids)
        if selection._group != admitted._group:
            raise SessionGroupError("invalid_group_selection")
        self._verify_catalog()
        self.current = selection
        self._revision += 1

    def is_current(self, selection):
        return self.current is not None and self.current._group == selection._group

    @property
    def room_override(self):
        if self.current is None or self.current._group == self._groups[self.current.group_id]:
            return None
        return self.current.member_ids

    def prepare_source(self, frames):
        """Admit a frozen source's horizon without disk or receiver operations.

        The selected group's geometry must fit immediately. Other groups are
        checked against the enlarged inventory on their next prepare(), so a
        protected receiver may admit a source too long for a prepared receiver.
        """
        if type(frames) is not int or not 1 <= frames <= MAX_FRAMES:
            raise SessionGroupError("invalid_group_track_horizons")
        if len(self.frames) >= MAX_TRACKS:
            raise SessionGroupError("group_source_limit")
        if self.current is not None:
            try:
                group.validate_session(frames, ADMISSION_ANCHOR_NS, self.current.profiles)
            except ValueError:
                raise SessionGroupError("receiver_frame_limit") from None
        return SourceAdmission(self._owner, self._revision, self.frames, self.current,
                               frames, self.frames + (frames,))

    def commit_source(self, plan):
        """Extend horizons in memory and invalidate older group selections."""
        if type(plan) is not SourceAdmission or plan._owner is not self._owner:
            raise SessionGroupError("invalid_group_source_plan")
        if (type(plan._revision) is not int
                or any(type(counts) is not tuple or any(type(count) is not int for count in counts)
                       for counts in (plan._before_frames, plan.horizons))):
            raise SessionGroupError("invalid_group_source_plan")
        if (plan._revision != self._revision or plan._before_frames != self.frames
                or plan._current is not self.current):
            raise SessionGroupError("stale_group_source_plan")
        try:
            expected = self.prepare_source(plan.frames)
        except (SessionGroupError, TypeError, ValueError):
            raise SessionGroupError("invalid_group_source_plan") from None
        if plan != expected:
            raise SessionGroupError("invalid_group_source_plan")
        self.frames = expected.horizons
        self._revision += 1

    def prepare_sources(self, frames):
        """Admit all program segments without changing current group or horizons."""
        if (type(frames) is not tuple or not 1 <= len(frames) <= MAX_TRACKS
                or any(type(count) is not int or not 1 <= count <= MAX_FRAMES
                       for count in frames)):
            raise SessionGroupError("invalid_group_track_horizons")
        if len(self.frames) + len(frames) > MAX_TRACKS:
            raise SessionGroupError("group_source_limit")
        if self.current is not None:
            profiles = self.current.profiles
            try:
                for count in frames:
                    group.validate_session(count, ADMISSION_ANCHOR_NS, profiles)
            except ValueError:
                raise SessionGroupError("receiver_frame_limit") from None
        return SourcesAdmission(self._owner, self._revision, self.frames, self.current,
                                frames, self.frames + frames)

    def commit_sources(self, plan):
        """Publish the complete horizon batch in memory, advancing one revision."""
        if type(plan) is not SourcesAdmission or plan._owner is not self._owner:
            raise SessionGroupError("invalid_group_source_plan")
        if (type(plan._revision) is not int
                or type(plan._before_frames) is not tuple
                or len(plan._before_frames) > MAX_TRACKS
                or any(type(count) is not int for count in plan._before_frames)
                or any(type(counts) is not tuple or not 1 <= len(counts) <= MAX_TRACKS
                       or any(type(count) is not int for count in counts)
                       for counts in (plan.frames, plan.horizons))):
            raise SessionGroupError("invalid_group_source_plan")
        if (plan._revision != self._revision or plan._before_frames != self.frames
                or plan._current is not self.current):
            raise SessionGroupError("stale_group_source_plan")
        try:
            expected = self.prepare_sources(plan.frames)
        except (SessionGroupError, TypeError, ValueError):
            raise SessionGroupError("invalid_group_source_plan") from None
        if plan != expected:
            raise SessionGroupError("invalid_group_source_plan")
        self.frames = expected.horizons
        self._revision += 1

    @property
    def catalog_sha256(self):
        """Identity of the frozen bytes that defined every admitted group."""
        return self._digest

    def metadata(self):
        return None if self.current is None else self.current.metadata()
