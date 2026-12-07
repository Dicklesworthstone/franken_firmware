"""Durable source custody for an orderly stopped local playback owner.

The caller establishes observed receiver STOP and successful importer cleanup
before calling ``save_checkpoint``. This module never establishes output
authority, starts a process, or turns a saved cursor into proof of playback.
Restoration copies verified snapshots into a new private run directory; it
does not reuse old processes, sockets, command results, or transport secrets.

All work is blocking and belongs after shutdown or before controller startup.
Every source is opened beneath a pinned private directory without following
symlinks. A checkpoint is published once, after source and directory fsyncs,
using an exclusive hard link. Its small preparation file is retained so failed
publication never requires deleting another file or replacing a checkpoint.
"""
from __future__ import annotations

from contextlib import ExitStack, contextmanager, nullcontext
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat

import group
from pcm import MAX_FRAMES
from rooms import GROUP_ID, select_group
from rtp_source import validate_rtp_metadata
from session_mix import SessionMix, SessionMixError
from session_queue import PlaybackQueue, QueueError
from session_programs import ProgramCatalog, ProgramError
from wave_source import read_wave


SCHEMA = "ffw.session-checkpoint.v1"
CHECKPOINT_NAME = "checkpoint.json"
MAX_CHECKPOINT_BYTES = 256 * 1024
MAX_CATALOG_BYTES = 64 * 1024
MAX_SOURCE_BYTES = 32 * 1024 * 1024
MAX_ARTIFACT_BYTES = 128 * 1024 * 1024
MAX_STORAGE_BYTES = 64 * 1024 * 1024
MAX_TRACKS = 32
COPY_BYTES = 64 * 1024
MAX_JSON_DEPTH = 16
_HASH = re.compile(r"[0-9a-f]{64}\Z")
_PROFILES = frozenset({"prepared", "play1", "play5"})
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK


class CheckpointError(ValueError):
    """Stable errors containing neither source paths nor checkpoint contents."""

    def __init__(self, code):
        self.code = code
        super().__init__(f"session checkpoint: {code}")


def _integer(value, low, high):
    return type(value) is int and low <= value <= high


def _fields(value, names):
    return type(value) is dict and set(value) == set(names)


def _digest(value):
    return type(value) is str and _HASH.fullmatch(value) is not None


def _relative(value):
    if (type(value) is not str or not value or len(value.encode("utf-8")) > 1024
            or "\\" in value or "\x00" in value):
        raise CheckpointError("invalid_artifact_path")
    components = value.split("/")
    if (len(components) > 16 or any(component in {"", ".", ".."}
                                     or len(component.encode("utf-8")) > 255
                                     for component in components)):
        raise CheckpointError("invalid_artifact_path")
    return components


def _unique(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError("duplicate field")
    return value


def _json(data):
    try:
        # Bound nesting before json.loads allocates recursive containers; the
        # schema's deepest retained-room settings are well below this ceiling.
        depth, quoted, escaped = 0, False, False
        for byte in data:
            if quoted:
                if escaped:
                    escaped = False
                elif byte == 92:
                    escaped = True
                elif byte == 34:
                    quoted = False
            elif byte == 34:
                quoted = True
            elif byte in (91, 123):
                depth += 1
                if depth > MAX_JSON_DEPTH:
                    raise ValueError("JSON nesting limit")
            elif byte in (93, 125):
                depth -= 1
        return json.loads(data.decode("utf-8"), object_pairs_hook=_unique,
                          parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    except (ValueError, UnicodeError, RecursionError):
        raise CheckpointError("invalid_checkpoint_json") from None


def _encoded(value):
    try:
        data = (json.dumps(value, ensure_ascii=True, sort_keys=True,
                           separators=(",", ":"), allow_nan=False) + "\n").encode("ascii")
    except (ValueError, TypeError, RecursionError, UnicodeError):
        raise CheckpointError("invalid_checkpoint_state") from None
    if not 0 < len(data) <= MAX_CHECKPOINT_BYTES:
        raise CheckpointError("checkpoint_byte_limit")
    return data


def _step(checkpoint):
    if checkpoint is not None:
        checkpoint()


def _callback(checkpoint):
    if checkpoint is not None and not callable(checkpoint):
        raise CheckpointError("invalid_checkpoint_callback")


def _identity(info):
    return info.st_dev, info.st_ino


def _stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns, info.st_uid)


def _private(info):
    return (stat.S_ISDIR(info.st_mode) and not stat.S_IMODE(info.st_mode) & 0o077
            and info.st_uid == os.geteuid())


class _Root:
    def __init__(self, path, stack, *, create=False):
        raw = os.fspath(path)
        if type(raw) is not str or "\x00" in raw or ".." in raw.split("/"):
            raise CheckpointError("invalid_checkpoint_directory")
        self.path = Path(raw).absolute()
        parts = self.path.parts[1:]
        if not parts:
            raise CheckpointError("private_directory_required")
        parent = os.open("/", _DIR_FLAGS)
        stack.callback(os.close, parent)
        self.chain = []
        for index, component in enumerate(parts):
            final = index == len(parts) - 1
            if create and final:
                try:
                    os.mkdir(component, 0o700, dir_fd=parent)
                except FileExistsError:
                    raise CheckpointError("restore_directory_exists") from None
            try:
                child = os.open(component, _DIR_FLAGS, dir_fd=parent)
            except FileNotFoundError:
                if not create or final:
                    raise
                os.mkdir(component, 0o700, dir_fd=parent)
                child = os.open(component, _DIR_FLAGS, dir_fd=parent)
            stack.callback(os.close, child)
            self.chain.append((parent, component, child))
            parent = child
        self.fd = parent
        if not _private(os.fstat(self.fd)):
            raise CheckpointError("private_directory_required")

    def verify(self):
        if not _private(os.fstat(self.fd)):
            raise CheckpointError("private_directory_required")
        for parent, name, descriptor in self.chain:
            named = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if not stat.S_ISDIR(named.st_mode) or _identity(named) != _identity(os.fstat(descriptor)):
                raise CheckpointError("checkpoint_directory_changed")

    def sync(self):
        # Flush child entries before the parents that name those directories.
        for _, _, descriptor in reversed(self.chain):
            os.fsync(descriptor)


@contextmanager
def _root(path, *, create=False):
    with ExitStack() as stack:
        yield _Root(path, stack, create=create)


class _Artifact:
    def __init__(self, root, relative, limit, stack):
        self.root = root
        self.chain = []
        components = _relative(relative)
        parent = root.fd
        for component in components[:-1]:
            child = os.open(component, _DIR_FLAGS, dir_fd=parent)
            stack.callback(os.close, child)
            self.chain.append((parent, component, child))
            parent = child
        self.parent, self.name = parent, components[-1]
        self.fd = os.open(self.name, _READ_FLAGS, dir_fd=parent)
        stack.callback(os.close, self.fd)
        self.before = os.fstat(self.fd)
        if not stat.S_ISREG(self.before.st_mode) or not 0 < self.before.st_size <= limit:
            raise CheckpointError("invalid_artifact_file")
        self.size = self.before.st_size

    @property
    def pinned_path(self):
        # Linux host playback already requires Linux process and descriptor
        # facilities. Only this intentionally opened /proc descriptor alias is
        # followed; the basename remains protected by read_wave's O_NOFOLLOW.
        return Path(f"/proc/self/fd/{self.parent}") / self.name

    def verify(self):
        if (_stamp(self.before) != _stamp(os.fstat(self.fd))
                or _stamp(self.before) != _stamp(os.stat(
                    self.name, dir_fd=self.parent, follow_symlinks=False))):
            raise CheckpointError("artifact_changed")
        for parent, name, descriptor in self.chain:
            named = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if not stat.S_ISDIR(named.st_mode) or _identity(named) != _identity(os.fstat(descriptor)):
                raise CheckpointError("artifact_changed")
        self.root.verify()

    def read(self, checkpoint):
        os.lseek(self.fd, 0, os.SEEK_SET)
        parts, remaining = [], self.size
        while remaining:
            _step(checkpoint)
            data = os.read(self.fd, min(COPY_BYTES, remaining))
            if not data:
                raise CheckpointError("artifact_changed")
            parts.append(data)
            remaining -= len(data)
        self.verify()
        return b"".join(parts)

    def hash_or_copy(self, expected, checkpoint, *, destination=None):
        digest = hashlib.sha256()
        os.lseek(self.fd, 0, os.SEEK_SET)
        remaining = self.size
        while remaining:
            _step(checkpoint)
            data = os.read(self.fd, min(COPY_BYTES, remaining))
            if not data:
                raise CheckpointError("artifact_changed")
            digest.update(data)
            remaining -= len(data)
            if destination is not None:
                _write(destination, data, checkpoint)
        self.verify()
        if digest.hexdigest() != expected:
            raise CheckpointError("artifact_digest_mismatch")

    def wave(self, track, checkpoint):
        _step(checkpoint)
        try:
            clip = read_wave(self.pinned_path, start_frame=track["start_frame"],
                             frame_count=track["frames"], expected_sha256=track["source_sha256"])
        except (ValueError, OSError):
            raise CheckpointError("invalid_checkpoint_source") from None
        if clip.frames != track["frames"] or clip.sha256 != track["pcm_sha256"]:
            raise CheckpointError("source_pcm_mismatch")
        self.verify()
        _step(checkpoint)

    def sync(self):
        os.fsync(self.fd)
        for _, _, descriptor in reversed(self.chain):
            os.fsync(descriptor)
        os.fsync(self.root.fd)


@contextmanager
def _artifact(root, relative, limit):
    with ExitStack() as stack:
        yield _Artifact(root, relative, limit, stack)


def _state(value):
    fields = {"schema", "tracks", "queue", "mix", "selection", "frame", "storage", "history"}
    if (type(value) is not dict or not fields <= set(value) <= fields | {"programs", "repeat"}
            or value["schema"] != SCHEMA or type(value["tracks"]) is not list
            or not 0 <= len(value["tracks"]) <= MAX_TRACKS):
        raise CheckpointError("invalid_checkpoint_state")
    # Preserve legacy manifests exactly: their missing repeat policy is treated
    # as off by the owner, without rewriting their saved shape or digest.
    if "repeat" in value and (type(value["repeat"]) is not str
                              or value["repeat"] not in {"off", "program", "queue"}):
        raise CheckpointError("invalid_checkpoint_state")
    paths = set()
    for track in value["tracks"]:
        fields = {"path", "start_frame", "frames", "source_sha256", "pcm_sha256"}
        if (type(track) is not dict or set(track) not in (fields, fields | {"rtp"})
                or not _integer(track["frames"], 1, MAX_FRAMES)
                or not _integer(track["start_frame"], 0, (1 << 63) - 1 - track["frames"])
                or not _digest(track["source_sha256"]) or not _digest(track["pcm_sha256"])):
            raise CheckpointError("invalid_checkpoint_track")
        if "rtp" in track:
            try:
                rtp = validate_rtp_metadata(track["rtp"])
                if (track["start_frame"] != 0 or rtp["canonical_frames"] != track["frames"]
                        or rtp["canonical_pcm_sha256"] != track["pcm_sha256"]):
                    raise ValueError("RTP source binding")
            except (ValueError, TypeError):
                raise CheckpointError("invalid_checkpoint_track") from None
        _relative(track["path"])
        if track["path"] in paths or track["path"] == CHECKPOINT_NAME:
            raise CheckpointError("invalid_checkpoint_track")
        paths.add(track["path"])
    try:
        queue = PlaybackQueue.restore_state(value["queue"], track_count=len(value["tracks"]))
        if "programs" in value:
            ProgramCatalog.restore_state(value["programs"], frames=tuple(
                track["frames"] for track in value["tracks"]))
        if value["mix"] is not None:
            SessionMix.restore_state(value["mix"])
    except (QueueError, SessionMixError, ProgramError):
        raise CheckpointError("invalid_checkpoint_models") from None
    # An empty playback queue has no selected source or cursor, even when its
    # retained source catalog remains available for later enqueue commands.
    # Unknown cursors on nonempty queues retain their existing meaning.
    current = queue.current_track
    if ((current is None and value["frame"] is not None)
            or current is not None and value["frame"] is not None
            and not _integer(value["frame"], 0, value["tracks"][current]["frames"])):
        raise CheckpointError("invalid_checkpoint_frame")

    selection = value["selection"]
    fields = {"members", "profiles", "group_id", "catalog"}
    if type(selection) is not dict or set(selection) not in (fields, fields | {"room_ids"}):
        raise CheckpointError("invalid_checkpoint_selection")
    catalog = selection["catalog"]
    if "room_ids" in selection:
        ids = selection["room_ids"]
        if (catalog is None or type(ids) is not list or not 1 <= len(ids) <= 8
                or any(not _integer(room, 1, 0xffffff) for room in ids)
                or ids != sorted(set(ids))):
            raise CheckpointError("invalid_checkpoint_selection")
    if catalog is None:
        if (not _integer(selection["members"], 1, 8) or selection["group_id"] is not None
                or type(selection["profiles"]) is not list
                or len(selection["profiles"]) != selection["members"]
                or any(type(profile) is not str or profile not in _PROFILES for profile in selection["profiles"])):
            raise CheckpointError("invalid_checkpoint_selection")
    else:
        if (not _fields(catalog, {"path", "sha256"}) or not _digest(catalog["sha256"])
                or selection["members"] is not None or selection["profiles"] is not None
                or type(selection["group_id"]) is not str or not GROUP_ID.fullmatch(selection["group_id"])):
            raise CheckpointError("invalid_checkpoint_selection")
        _relative(catalog["path"])
        if catalog["path"] in paths or catalog["path"] == CHECKPOINT_NAME:
            raise CheckpointError("invalid_checkpoint_selection")
    storage = value["storage"]
    if (not _fields(storage, {"source_bytes", "canonical_bytes"})
            or any(not _integer(count, 0, MAX_STORAGE_BYTES) for count in storage.values())):
        raise CheckpointError("invalid_checkpoint_storage")
    history = value["history"]
    if (not _fields(history, {"failure_count", "last_failure", "exit_code"})
            or not _integer(history["failure_count"], 0, 256)
            or type(history["exit_code"]) is not int or history["exit_code"] not in {0, 1, 130, 143}):
        raise CheckpointError("invalid_checkpoint_history")
    failure = history["last_failure"]
    if history["failure_count"] == 0:
        if failure is not None:
            raise CheckpointError("invalid_checkpoint_history")
    elif (not _fields(failure, {"attempt", "failure_kind", "phase"})
          or not _integer(failure["attempt"], 1, 256)
          or type(failure["failure_kind"]) is not str
          or failure["failure_kind"] not in {"decoder_failed", "transport_failed", "io_failed", "process_failed", "validation_failed", "playback_failed"}
          or type(failure["phase"]) is not str
          or failure["phase"] not in {"preparing", "provisioning", "playback", "finishing", "exporting", "unknown"}):
        raise CheckpointError("invalid_checkpoint_history")
    return deepcopy(value)


def _selection(state, catalog):
    selection = state["selection"]
    if catalog is None:
        profiles = dict(enumerate(selection["profiles"], 1))
        known_rooms = set(profiles)
    else:
        try:
            chosen = select_group(catalog, selection["group_id"], room_ids=selection.get("room_ids"))
        except (ValueError, TypeError, KeyError):
            raise CheckpointError("invalid_checkpoint_catalog") from None
        profiles = {room.id: room.profile for room in chosen.rooms}
        known_rooms = {row["id"] for row in catalog["rooms"]}
    if state["mix"] is not None:
        mixer = SessionMix.restore_state(state["mix"])
        if set(mixer.members) != set(profiles) or not set(map(int, state["mix"]["retained"])) <= known_rooms:
            raise CheckpointError("checkpoint_mix_selection_mismatch")
    try:
        for track in state["tracks"]:
            group.validate_session(track["frames"], 2_000_000_000, profiles)
    except ValueError:
        raise CheckpointError("receiver_frame_limit") from None


def _verify_artifacts(root, state, checkpoint, *, sync=False, track_indices=None):
    total, seals = 0, []
    tracks = (state["tracks"] if track_indices is None
              else (state["tracks"][index] for index in track_indices))
    for track in tracks:
        with _artifact(root, track["path"], MAX_SOURCE_BYTES) as source:
            total += source.size
            if total > min(MAX_ARTIFACT_BYTES, sum(state["storage"].values())):
                raise CheckpointError("checkpoint_storage_mismatch")
            source.hash_or_copy(track["source_sha256"], checkpoint)
            source.wave(track, checkpoint)
            if sync:
                source.sync()
            seals.append((track["path"], MAX_SOURCE_BYTES, _stamp(source.before)))
    catalog = None
    if state["selection"]["catalog"] is not None:
        reference = state["selection"]["catalog"]
        with _artifact(root, reference["path"], MAX_CATALOG_BYTES) as source:
            data = source.read(checkpoint)
            if hashlib.sha256(data).hexdigest() != reference["sha256"]:
                raise CheckpointError("artifact_digest_mismatch")
            catalog = _json(data)
            if sync:
                source.sync()
            seals.append((reference["path"], MAX_CATALOG_BYTES, _stamp(source.before)))
    _selection(state, catalog)
    _verify_seals(root, seals)
    return seals


def _verify_seals(root, seals):
    # Keep earlier verified files bound while later files are read or copied.
    # No user callback occurs between this final comparison and publication.
    for relative, limit, expected in seals:
        with _artifact(root, relative, limit) as source:
            if _stamp(source.before) != expected:
                raise CheckpointError("artifact_changed")
            source.verify()
    root.verify()


def _write(descriptor, data, checkpoint):
    view = memoryview(data)
    while view:
        _step(checkpoint)
        written = os.write(descriptor, view[:COPY_BYTES])
        if written <= 0:
            raise CheckpointError("checkpoint_write_failed")
        view = view[written:]


def _load(root, checkpoint):
    with _artifact(root, CHECKPOINT_NAME, MAX_CHECKPOINT_BYTES) as source:
        data = source.read(checkpoint)
        state = _state(_json(data))
        _verify_artifacts(root, state, checkpoint)
        source.verify()
    return state


def _compact_state(state):
    """Keep whole original programs needed by the queue, across a new owner.

    Entry identities and their high-water mark stay unchanged. Only source
    ordinals change, together with every queue/group reference to them.
    """
    groups = state.get("programs", [[index] for index in range(len(state["tracks"]))])
    queued = {entry["track"] for entry in state["queue"]["entries"]}
    groups = [group for group in groups if any(index in queued for index in group)]
    retained = tuple(index for group in groups for index in group)
    mapping = {previous: current for current, previous in enumerate(retained)}
    compacted = deepcopy(state)
    compacted["tracks"] = [compacted["tracks"][index] for index in retained]
    compacted["queue"]["track_count"] = len(retained)
    for entry in compacted["queue"]["entries"]:
        entry["track"] = mapping[entry["track"]]
    if "programs" in compacted:
        compacted["programs"] = [[mapping[index] for index in group] for group in groups]
    return compacted, retained


@contextmanager
def _compact_restore_state(root, checkpoint):
    # Keep the full manifest and the selected artifacts in custody through the
    # final copied-file verification. Retired bytes are unnecessary, but every
    # metadata field and the original room/profile contract remain validated.
    with _artifact(root, CHECKPOINT_NAME, MAX_CHECKPOINT_BYTES) as manifest:
        original = _state(_json(manifest.read(checkpoint)))
        state, retained = _compact_state(original)
        seals = _verify_artifacts(root, original, checkpoint, track_indices=retained)
        copied_bytes = sum(seal[2][3] for seal in seals[:len(retained)])
        if copied_bytes > MAX_STORAGE_BYTES:
            raise CheckpointError("compact_snapshot_byte_limit")
        # All copied full WAVs are fresh frozen source snapshots, as at raw
        # startup. No decoder output is produced in this new directory. This
        # conservative classification needs no guessed historical provenance.
        state["storage"] = {"source_bytes": copied_bytes, "canonical_bytes": 0}
        state = _state(state)
        manifest.verify()
        yield state
        _verify_seals(root, seals)
        manifest.verify()


def _io_failure(error):
    if isinstance(error, CheckpointError):
        return error
    if isinstance(error, FileExistsError):
        return CheckpointError("checkpoint_file_exists")
    return CheckpointError("checkpoint_io_failed")


def save_checkpoint(directory, state, *, checkpoint=None):
    """Publish one verified stopped-session manifest; return its SHA-256.

    The caller must already have confirmed all output STOPs and clean producer
    shutdown. Existing checkpoints are never replaced, even if identical.
    An interrupted preparation leaves no final checkpoint and can be retried.
    """
    _callback(checkpoint)
    try:
        detached = _state(_json(_encoded(state)))
        data = _encoded(detached)
        with _root(directory) as root:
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
                _write(descriptor, data, checkpoint)
                os.fchmod(descriptor, 0o400)
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            os.fsync(root.fd)
            _step(checkpoint)
            with _artifact(root, name, MAX_CHECKPOINT_BYTES) as pending:
                if pending.read(None) != data:
                    raise CheckpointError("checkpoint_preparation_changed")
                _verify_seals(root, seals)
                pending.verify()
                try:
                    os.link(name, CHECKPOINT_NAME, src_dir_fd=root.fd, dst_dir_fd=root.fd,
                            follow_symlinks=False)
                except FileExistsError:
                    raise CheckpointError("checkpoint_exists") from None
                final = os.stat(CHECKPOINT_NAME, dir_fd=root.fd, follow_symlinks=False)
                if not stat.S_ISREG(final.st_mode) or _identity(final) != _identity(os.fstat(pending.fd)):
                    raise CheckpointError("checkpoint_preparation_changed")
            root.sync()
            root.verify()
        return hashlib.sha256(data).hexdigest()
    except (OSError, ValueError, TypeError, UnicodeError) as error:
        raise _io_failure(error) from None


def load_checkpoint(directory, *, checkpoint=None):
    """Read and fully verify a bounded checkpoint without modifying its run."""
    _callback(checkpoint)
    try:
        with _root(directory) as root:
            return _load(root, checkpoint)
    except (OSError, ValueError, TypeError, UnicodeError) as error:
        raise _io_failure(error) from None


def restore_checkpoint(source_dir, new_dir, *, checkpoint=None, compact=False):
    """Copy admitted snapshots to a new private run and return remapped state.

    File hashes, PCM ranges, catalog membership and model state are checked
    before any destination directory is created, then checked on the actual
    copies. A failed copy remains unqualified and never starts any process.
    No checkpoint is published for the new owner until it later stops cleanly.

    Explicit compact mode retains only complete original source-program groups
    referenced by the queue. It starts fresh accounting in this new directory:
    copied full WAV bytes charge the 64 MiB source-snapshot pool, and canonical
    output charges start at zero. A larger retained set refuses compact mode;
    ordinary restore preserves its original geometry and lifetime charges.
    Old runs are never changed, and no live owner receives refunded capacity.
    """
    _callback(checkpoint)
    if type(compact) is not bool:
        raise CheckpointError("invalid_compact_restore")
    try:
        with _root(source_dir) as original:
            admitted = (_compact_restore_state(original, checkpoint) if compact
                        else nullcontext(_load(original, checkpoint)))
            with admitted as state:
                with _root(new_dir, create=True) as target:
                    copy_seals = []
                    for index, track in enumerate(state["tracks"]):
                        name = f"source-{index:03}.wav"
                        with _artifact(original, track["path"], MAX_SOURCE_BYTES) as source:
                            descriptor = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                                 0o600, dir_fd=target.fd)
                            try:
                                source.hash_or_copy(track["source_sha256"], checkpoint, destination=descriptor)
                                os.fchmod(descriptor, 0o400)
                                os.fsync(descriptor)
                            finally:
                                os.close(descriptor)
                        track["path"] = name
                        copy_seals.append((name, MAX_SOURCE_BYTES, _stamp(os.stat(
                            name, dir_fd=target.fd, follow_symlinks=False))))
                    catalog = state["selection"]["catalog"]
                    if catalog is not None:
                        with _artifact(original, catalog["path"], MAX_CATALOG_BYTES) as source:
                            descriptor = os.open("rooms.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                                 0o600, dir_fd=target.fd)
                            try:
                                source.hash_or_copy(catalog["sha256"], checkpoint, destination=descriptor)
                                os.fchmod(descriptor, 0o400)
                                os.fsync(descriptor)
                            finally:
                                os.close(descriptor)
                        catalog["path"] = "rooms.json"
                        copy_seals.append(("rooms.json", MAX_CATALOG_BYTES, _stamp(os.stat(
                            "rooms.json", dir_fd=target.fd, follow_symlinks=False))))
                    _verify_seals(target, copy_seals)
                    _verify_artifacts(target, state, checkpoint, sync=True)
                    target.sync()
                    original.verify()
                    target.verify()
                    return state
    except (OSError, ValueError, TypeError, UnicodeError) as error:
        raise _io_failure(error) from None
