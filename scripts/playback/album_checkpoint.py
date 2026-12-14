"""Durable canonical media and settled intent for a stopped continuous album.

The owner proves independent receiver retirement before publication. A saved
cursor describes a software source prefix and grants no output authority.
Restore copies verified canonical windows and the pinned catalog into a fresh
private directory. It never decodes original sources, resumes a lease, opens a
socket, or starts a receiver. All I/O belongs after shutdown or before startup.

The finite session's bounded file-custody helpers are shared, while this schema
retains album geometry and its own PCM-derived limits without widening finite
queue or storage admission.
"""
from contextlib import contextmanager
from copy import deepcopy
import hashlib
import os
from pathlib import Path
import re
import secrets
import stat

import album
from album_view import PreparedAlbum
from pcm import FRAME_BYTES
from rooms import GROUP_ID, select_group
import session_checkpoint as custody
from session_mix import SessionMix, SessionMixError
from session_sources import PreparedTrack, WAVE_HEADER_BYTES
from wave_source import read_wave


SCHEMA = "ffw.album-session-checkpoint.v1"
CHECKPOINT_NAME = custody.CHECKPOINT_NAME
MAX_CHECKPOINT_BYTES = custody.MAX_CHECKPOINT_BYTES
MAX_CATALOG_BYTES = custody.MAX_CATALOG_BYTES
MAX_SOURCE_BYTES = WAVE_HEADER_BYTES + album.SEGMENT_FRAMES * FRAME_BYTES
MAX_CANONICAL_BYTES = (album.MAX_ALBUM_FRAMES * FRAME_BYTES
                       + album.MAX_ALBUM_SEGMENTS * WAVE_HEADER_BYTES)
MAX_ARTIFACT_BYTES = MAX_CANONICAL_BYTES + MAX_CATALOG_BYTES
MAX_COUNTER = (1 << 53) - 1
_REASON = re.compile(r"[a-z][a-z0-9_]{0,63}\Z", re.ASCII)
CheckpointError = custody.CheckpointError


def _state(value):
    fields = {"schema", "tracks", "playlist", "selection", "mix", "cursor",
              "current_program", "history"}
    if (not custody._fields(value, fields) or value["schema"] != SCHEMA
            or type(value["tracks"]) is not list
            or not 1 <= len(value["tracks"]) <= album.MAX_ALBUM_SEGMENTS):
        raise CheckpointError("invalid_checkpoint_state")
    paths, prepared = set(), []
    for track in value["tracks"]:
        if (not custody._fields(track, {"path", "start_frame", "frames", "source_sha256", "pcm_sha256"})
                or type(track["start_frame"]) is not int or track["start_frame"] != 0
                or not custody._integer(track["frames"], 1, album.SEGMENT_FRAMES)
                or not custody._digest(track["source_sha256"])
                or not custody._digest(track["pcm_sha256"])):
            raise CheckpointError("invalid_checkpoint_track")
        components = custody._relative(track["path"])
        if track["path"] in paths or track["path"] == CHECKPOINT_NAME:
            raise CheckpointError("invalid_checkpoint_track")
        paths.add(track["path"])
        # Geometry validation performs no reads. The actual files are opened
        # beneath pinned directory descriptors in _verify_artifacts below.
        prepared.append(PreparedTrack(Path("/").joinpath(*components), track["frames"],
                                      track["source_sha256"], track["pcm_sha256"]))
    try:
        source = PreparedAlbum(prepared, value["playlist"])
    except (ValueError, TypeError):
        raise CheckpointError("invalid_checkpoint_album") from None
    mapping = source.playlist
    if mapping != value["playlist"] or set(mapping) != {"manifest_sha256", "programs"}:
        raise CheckpointError("complete_album_required")
    cursor, current = value["cursor"], value["current_program"]
    if (not custody._integer(current, 1, source.song_count)
            or cursor is not None and (not custody._integer(cursor, 0, source.frames)
                                       or source.song_at(cursor)[0] != current)):
        raise CheckpointError("invalid_checkpoint_frame")

    selection = value["selection"]
    fields = {"members", "profiles", "group_id", "catalog"}
    if type(selection) is not dict or set(selection) not in (fields, fields | {"room_ids"}):
        raise CheckpointError("invalid_checkpoint_selection")
    catalog = selection["catalog"]
    if catalog is None:
        if ("room_ids" in selection or selection["group_id"] is not None
                or not custody._integer(selection["members"], 1, 8)
                or type(selection["profiles"]) is not list
                or len(selection["profiles"]) != selection["members"]
                or any(type(profile) is not str or profile != "prepared"
                       for profile in selection["profiles"])):
            raise CheckpointError("invalid_checkpoint_selection")
    else:
        if (not custody._fields(catalog, {"path", "sha256"})
                or not custody._digest(catalog["sha256"])
                or selection["members"] is not None or selection["profiles"] is not None
                or type(selection["group_id"]) is not str or not GROUP_ID.fullmatch(selection["group_id"])):
            raise CheckpointError("invalid_checkpoint_selection")
        custody._relative(catalog["path"])
        if catalog["path"] in paths or catalog["path"] == CHECKPOINT_NAME:
            raise CheckpointError("invalid_checkpoint_selection")
        if "room_ids" in selection:
            ids = selection["room_ids"]
            if (type(ids) is not list or not 1 <= len(ids) <= 8
                    or any(not custody._integer(room, 1, 0xffffff) for room in ids)
                    or ids != sorted(set(ids))):
                raise CheckpointError("invalid_checkpoint_selection")
    try:
        SessionMix.restore_state(value["mix"])
    except (ValueError, TypeError):
        raise CheckpointError("invalid_checkpoint_models") from None
    history = value["history"]
    if (not custody._fields(history, {"failure_count", "last_failure", "exit_code"})
            or not custody._integer(history["failure_count"], 0, MAX_COUNTER)
            or type(history["exit_code"]) is not int or history["exit_code"] not in {0, 1, 130, 143}):
        raise CheckpointError("invalid_checkpoint_history")
    failure = history["last_failure"]
    if history["failure_count"] == 0:
        if failure is not None:
            raise CheckpointError("invalid_checkpoint_history")
    elif (not custody._fields(failure, {"reason", "attempt"})
          or not custody._integer(failure["attempt"], 1, 256)
          or type(failure["reason"]) is not str or not _REASON.fullmatch(failure["reason"])):
        raise CheckpointError("invalid_checkpoint_history")
    return deepcopy(value)


def _selection(state, catalog):
    selected = state["selection"]
    if catalog is None:
        members = tuple(range(1, selected["members"] + 1))
        known = set(members)
    else:
        try:
            group = select_group(catalog, selected["group_id"], room_ids=selected.get("room_ids"))
        except (ValueError, TypeError, KeyError):
            raise CheckpointError("invalid_checkpoint_catalog") from None
        if any(room.profile != "prepared" for room in group.rooms):
            raise CheckpointError("continuous_album_requires_prepared")
        members = tuple(room.id for room in group.rooms)
        known = {row["id"] for row in catalog["rooms"]}
    mixer = SessionMix.restore_state(state["mix"])
    if mixer.members != members or not set(map(int, state["mix"]["retained"])) <= known:
        raise CheckpointError("checkpoint_mix_selection_mismatch")


def _wave(source, track, checkpoint):
    expected_bytes = WAVE_HEADER_BYTES + track["frames"] * FRAME_BYTES
    if source.size != expected_bytes:
        raise CheckpointError("invalid_checkpoint_source_size")
    custody._step(checkpoint)
    try:
        clip = read_wave(source.pinned_path, start_frame=0, frame_count=track["frames"],
                         expected_sha256=track["source_sha256"])
    except (ValueError, OSError):
        raise CheckpointError("invalid_checkpoint_source") from None
    if clip.source_frames != track["frames"] or clip.frames != track["frames"]:
        raise CheckpointError("invalid_checkpoint_source_size")
    if clip.sha256 != track["pcm_sha256"]:
        raise CheckpointError("source_pcm_mismatch")
    source.verify()
    custody._step(checkpoint)


def _verify_artifacts(root, state, checkpoint, *, sync=False):
    total, seals = 0, []
    for track in state["tracks"]:
        with custody._artifact(root, track["path"], MAX_SOURCE_BYTES) as source:
            total += source.size
            if total > MAX_CANONICAL_BYTES:
                raise CheckpointError("checkpoint_storage_mismatch")
            source.hash_or_copy(track["source_sha256"], checkpoint)
            _wave(source, track, checkpoint)
            if sync:
                source.sync()
            seals.append((track["path"], MAX_SOURCE_BYTES, custody._stamp(source.before)))
    catalog = None
    if state["selection"]["catalog"] is not None:
        reference = state["selection"]["catalog"]
        with custody._artifact(root, reference["path"], MAX_CATALOG_BYTES) as source:
            total += source.size
            if total > MAX_ARTIFACT_BYTES:
                raise CheckpointError("checkpoint_storage_mismatch")
            data = source.read(checkpoint)
            if hashlib.sha256(data).hexdigest() != reference["sha256"]:
                raise CheckpointError("artifact_digest_mismatch")
            catalog = custody._json(data)
            if sync:
                source.sync()
            seals.append((reference["path"], MAX_CATALOG_BYTES, custody._stamp(source.before)))
    _selection(state, catalog)
    custody._verify_seals(root, seals)
    return seals


@contextmanager
def _loaded(root, checkpoint):
    # Keep the source manifest and all earlier verified names bound through a
    # complete restore copy, including the final validation of its new files.
    with custody._artifact(root, CHECKPOINT_NAME, MAX_CHECKPOINT_BYTES) as manifest:
        state = _state(custody._json(manifest.read(checkpoint)))
        seals = _verify_artifacts(root, state, checkpoint)
        manifest.verify()
        yield state
        custody._verify_seals(root, seals)
        manifest.verify()


def save_checkpoint(directory, state, *, checkpoint=None):
    """Publish verified settled intent after the caller's complete STOP fence."""
    custody._callback(checkpoint)
    try:
        detached = _state(custody._json(custody._encoded(state)))
        data = custody._encoded(detached)
        with custody._root(directory) as root:
            try:
                os.stat(CHECKPOINT_NAME, dir_fd=root.fd, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise CheckpointError("checkpoint_exists")
            seals = _verify_artifacts(root, detached, checkpoint, sync=True)
            root.sync()
            name = f"checkpoint-pending-{secrets.token_hex(8)}.json"
            descriptor = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                 0o600, dir_fd=root.fd)
            try:
                custody._write(descriptor, data, checkpoint)
                os.fchmod(descriptor, 0o400)
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            os.fsync(root.fd)
            custody._step(checkpoint)
            with custody._artifact(root, name, MAX_CHECKPOINT_BYTES) as pending:
                if pending.read(None) != data:
                    raise CheckpointError("checkpoint_preparation_changed")
                custody._verify_seals(root, seals)
                pending.verify()
                try:
                    os.link(name, CHECKPOINT_NAME, src_dir_fd=root.fd, dst_dir_fd=root.fd,
                            follow_symlinks=False)
                except FileExistsError:
                    raise CheckpointError("checkpoint_exists") from None
                final = os.stat(CHECKPOINT_NAME, dir_fd=root.fd, follow_symlinks=False)
                if not stat.S_ISREG(final.st_mode) or custody._identity(final) != custody._identity(os.fstat(pending.fd)):
                    raise CheckpointError("checkpoint_preparation_changed")
            root.sync()
            root.verify()
        return hashlib.sha256(data).hexdigest()
    except (OSError, ValueError, TypeError, UnicodeError) as error:
        raise custody._io_failure(error) from None


def load_checkpoint(directory, *, checkpoint=None):
    """Return detached state after verifying every canonical window and room."""
    custody._callback(checkpoint)
    try:
        with custody._root(directory) as root, _loaded(root, checkpoint) as state:
            return state
    except (OSError, ValueError, TypeError, UnicodeError) as error:
        raise custody._io_failure(error) from None


def restore_checkpoint(source_dir, new_dir, *, checkpoint=None):
    """Copy an admitted whole album before a fresh paused owner is constructed.

    Originals, decoder inputs, attempts, captures and transport identities are
    never copied. Each new canonical WAV is independently hashed and decoded
    for validation. A failed copy stays unqualified and publishes no checkpoint.
    """
    custody._callback(checkpoint)
    try:
        with custody._root(source_dir) as original, _loaded(original, checkpoint) as state:
            with custody._root(new_dir, create=True) as target:
                copies = []
                for index, track in enumerate(state["tracks"]):
                    name = f"source-{index:03}.wav"
                    with custody._artifact(original, track["path"], MAX_SOURCE_BYTES) as source:
                        descriptor = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                             0o600, dir_fd=target.fd)
                        try:
                            source.hash_or_copy(track["source_sha256"], checkpoint, destination=descriptor)
                            os.fchmod(descriptor, 0o400)
                            os.fsync(descriptor)
                        finally:
                            os.close(descriptor)
                    track["path"] = name
                    copies.append((name, MAX_SOURCE_BYTES, custody._stamp(os.stat(
                        name, dir_fd=target.fd, follow_symlinks=False))))
                catalog = state["selection"]["catalog"]
                if catalog is not None:
                    with custody._artifact(original, catalog["path"], MAX_CATALOG_BYTES) as source:
                        descriptor = os.open("rooms.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                             0o600, dir_fd=target.fd)
                        try:
                            source.hash_or_copy(catalog["sha256"], checkpoint, destination=descriptor)
                            os.fchmod(descriptor, 0o400)
                            os.fsync(descriptor)
                        finally:
                            os.close(descriptor)
                    catalog["path"] = "rooms.json"
                    copies.append(("rooms.json", MAX_CATALOG_BYTES, custody._stamp(os.stat(
                        "rooms.json", dir_fd=target.fd, follow_symlinks=False))))
                custody._verify_seals(target, copies)
                _verify_artifacts(target, state, checkpoint, sync=True)
                target.sync()
                target.verify()
                return state
    except (OSError, ValueError, TypeError, UnicodeError) as error:
        raise custody._io_failure(error) from None
