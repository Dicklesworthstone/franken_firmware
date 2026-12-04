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
from rooms import GROUP_ID, MAX_BYTES, Group, Room, select_group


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


class SessionGroups:
    """Keep one bounded catalog and independently admit each intended handoff."""

    def __init__(self, catalog_path, frames):
        if (not isinstance(frames, (tuple, list)) or not 1 <= len(frames) <= MAX_TRACKS
                or any(type(count) is not int or not 1 <= count <= MAX_FRAMES
                       for count in frames)):
            raise SessionGroupError("invalid_group_track_horizons")
        self.path = Path(catalog_path).absolute()
        data = _read_catalog(self.path)
        try:
            catalog = decode_json(data)
            definitions = catalog.get("groups") if isinstance(catalog, dict) else None
            if (not isinstance(definitions, list) or not definitions
                    or not isinstance(definitions[0], dict)):
                raise SessionGroupError("invalid_group_catalog")
            # select_group validates ALL rooms and group definitions, including
            # definitions other than the first or currently selected group.
            select_group(catalog, definitions[0].get("id"))
            rooms = {row["id"]: Room(**row) for row in catalog["rooms"]}
            groups = {row["id"]: Group(row["id"], row["label"],
                                      tuple(rooms[member] for member in sorted(row["rooms"])))
                      for row in definitions}
        except (MixError, ValueError, TypeError):
            raise SessionGroupError("invalid_group_catalog") from None
        self.frames = tuple(frames)
        self._digest = hashlib.sha256(data).hexdigest()
        self._groups = groups
        self._owner, self._revision = object(), 0
        self.current = None

    def _verify_catalog(self):
        if hashlib.sha256(_read_catalog(self.path)).hexdigest() != self._digest:
            raise SessionGroupError("group_catalog_changed")

    def prepare(self, group_id):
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
                or self._groups.get(selection.group_id) != selection._group):
            raise SessionGroupError("invalid_group_selection")
        if selection._revision != self._revision:
            raise SessionGroupError("stale_group_selection")
        self._verify_catalog()
        self.current = selection
        self._revision += 1

    @property
    def catalog_sha256(self):
        """Identity of the frozen bytes that defined every admitted group."""
        return self._digest

    def metadata(self):
        return None if self.current is None else self.current.metadata()
