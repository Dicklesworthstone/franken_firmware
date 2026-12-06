"""Resolve a group in a local room catalog before provisioning any receivers."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
import re
import stat

from protected import BOARD_CHANNELS


MAX_BYTES = 64 * 1024
GROUP_ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,47}")


@dataclass(frozen=True)
class Room:
    id: int
    label: str
    profile: str


@dataclass(frozen=True)
class Group:
    id: str
    label: str
    rooms: tuple[Room, ...]

    def metadata(self):
        return {"id": self.id, "label": self.label,
                "rooms": {str(room.id): {"label": room.label, "profile": room.profile}
                          for room in self.rooms}}


def _label(value):
    return (isinstance(value, str) and value.isprintable() and 1 <= len(value) <= 80
            and value == value.strip())


def _room_id(value):
    return type(value) is int and 1 <= value <= 0xffffff


def resolve_rooms(ids, by_room):
    if (not isinstance(ids, (list, tuple)) or not 1 <= len(ids) <= 8
            or any(not _room_id(room) or room not in by_room for room in ids)
            or len(set(ids)) != len(ids)):
        raise ValueError("invalid, unknown or repeated room in group")
    return tuple(by_room[i] for i in sorted(ids))


def parse_catalog(catalog):
    if (not isinstance(catalog, dict) or set(catalog) != {"schema", "rooms", "groups"}
            or catalog["schema"] != "ffw.room-catalog.v1"):
        raise ValueError("invalid room catalog schema")
    rooms = catalog["rooms"]
    groups = catalog["groups"]
    if not isinstance(rooms, list) or not 1 <= len(rooms) <= 64:
        raise ValueError("a catalog requires one to 64 rooms")
    if not isinstance(groups, list) or not 1 <= len(groups) <= 64:
        raise ValueError("a catalog requires one to 64 groups")
    by_room = {}
    for row in rooms:
        if (not isinstance(row, dict) or set(row) != {"id", "label", "profile"}
                or not _room_id(row["id"]) or row["id"] in by_room or not _label(row["label"])
                or row["profile"] not in ("prepared", *BOARD_CHANNELS)):
            raise ValueError("invalid or duplicate room in catalog")
        by_room[row["id"]] = Room(**row)
    by_group = {}
    for row in groups:
        if (not isinstance(row, dict) or set(row) != {"id", "label", "rooms"}
                or not isinstance(row["id"], str) or not GROUP_ID.fullmatch(row["id"])
                or row["id"] in by_group or not _label(row["label"])):
            raise ValueError("invalid or duplicate group in catalog")
        by_group[row["id"]] = Group(row["id"], row["label"], resolve_rooms(row["rooms"], by_room))
    return by_room, by_group


def select_group(catalog, group_id, *, room_ids=None):
    by_room, by_group = parse_catalog(catalog)
    if group_id not in by_group:
        raise ValueError("group ID is absent from room catalog")
    preset = by_group[group_id]
    if room_ids is None:
        return preset
    return Group(preset.id, preset.label, resolve_rooms(room_ids, by_room))


def _unique(pairs):
    row = dict(pairs)
    if len(row) != len(pairs):
        raise ValueError("duplicate field in room catalog")
    return row


def read_group(path, group_id, *, expected_sha256=None, room_ids=None):
    """Resolve only the bytes bound to an optional admitted catalog identity.

    The digest and JSON parser consume the same bounded read. A caller's
    earlier pathname check cannot authorize replacement catalog bytes here.
    """
    if expected_sha256 is not None and (not isinstance(expected_sha256, str)
                                       or not re.fullmatch(r"[0-9a-f]{64}", expected_sha256)):
        raise ValueError("invalid admitted room catalog digest")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source:
        before = os.fstat(source.fileno())
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= MAX_BYTES:
            raise ValueError("expected a regular room catalog of at most 64 KiB")
        data = source.read(MAX_BYTES + 1)
        after = os.fstat(source.fileno())
        if (len(data) != before.st_size or before.st_mtime_ns != after.st_mtime_ns
                or before.st_ctime_ns != after.st_ctime_ns):
            raise ValueError("room catalog changed during admission")
    if expected_sha256 is not None and hashlib.sha256(data).hexdigest() != expected_sha256:
        raise ValueError("room catalog differs from the admitted snapshot")
    try:
        catalog = json.loads(data.decode("utf-8"), object_pairs_hook=_unique)
    except (UnicodeError, ValueError, RecursionError) as error:
        raise ValueError("invalid room catalog JSON") from error
    return select_group(catalog, group_id, room_ids=room_ids)
