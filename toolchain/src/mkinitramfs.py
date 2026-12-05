#!/usr/bin/env python3
"""Deterministic newc-format CPIO initramfs builder and independent verifier.

Spec: https://www.kernel.org/doc/html/latest/driver-api/early-userspace/buffer-format.html

Repairs and invariants (E07 / ffw-ll1):
- Explicit (major, minor) tuple handling: never pass already-unpacked major numbers
  through os.major()/os.minor().
- Independent parser advances via aligned `dataoff = (off + 110 + namesize + 3) & ~3`
  followed by `off = dataoff + ((filesize + 3) & ~3)`, never by aligning the unpadded
  sum `110 + namesize + filesize`.
- Deterministic gzip output (`mtime=0`, empty filename header).
- No hardcoded personal paths; paths are passed explicitly or derived from
  `FFW_BUILD_DIR` / repository-relative `build/`.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import pathlib
import re
import stat
import sys
import tempfile
import zlib
from typing import Any, Iterable

S_IFMT = 0o170000
S_IFDIR = 0o040000
S_IFCHR = 0o020000
S_IFREG = 0o100000

NEWC_MAGIC = b"070701"
TRAILER_NAME = "TRAILER!!!"
MAX_PAYLOAD_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_ENTRIES = 4096
MAX_MANIFEST_BYTES = 1024 * 1024
FILES_SCHEMA = "ffw.initramfs.files.v1"

DEFAULT_DEVICE_NODES: tuple[tuple[str, int, tuple[int, int]], ...] = (
    ("dev/console", S_IFCHR | 0o600, (5, 1)),
    ("dev/ttyS0", S_IFCHR | 0o600, (4, 64)),
    ("dev/ttyPZ0", S_IFCHR | 0o600, (204, 192)),
    ("dev/null", S_IFCHR | 0o666, (1, 3)),
    ("dev/zero", S_IFCHR | 0o666, (1, 5)),
    # P02's explicit legacy entropy provider opens this device, never urandom.
    # Making the node available neither seeds the pool nor changes that policy.
    ("dev/random", S_IFCHR | 0o600, (1, 8)),
    ("dev/urandom", S_IFCHR | 0o666, (1, 9)),
)

DEFAULT_DIRS: tuple[str, ...] = (".", "dev", "proc", "sys", "tmp")


def check_archive_path(name: str) -> None:
    """Require an unambiguous Linux pathname within the archive root."""
    if not isinstance(name, str) or not name or len(name.encode("utf-8")) >= 4096:
        raise ValueError("archive path must be nonempty and shorter than PATH_MAX")
    parts = name.split("/")
    if (name.startswith("/") or len(parts) > 32 or "\\" in name
            or any(ord(char) < 32 or ord(char) == 127 for char in name)
            or any(part in ("", ".", "..") or len(part.encode("utf-8")) > 255 for part in parts)):
        raise ValueError("noncanonical or escaping archive path")


def read_regular_file(path: pathlib.Path, limit: int) -> bytes:
    """Read a bounded snapshot without following a leaf symlink or opening a FIFO."""
    flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("input must be an ordinary regular file")
        if info.st_size > limit:
            raise ValueError("input exceeds its byte limit")
        data = source.read(limit + 1)
        if len(data) > limit:
            raise ValueError("input exceeds its byte limit")
        return data


def image_limit(requested: int | None) -> int:
    if requested is None:
        return MAX_ARCHIVE_BYTES
    if type(requested) is not int or not 1 <= requested <= MAX_ARCHIVE_BYTES:
        raise ValueError(f"image byte budgets must be in 1..{MAX_ARCHIVE_BYTES}")
    return requested


def decompress_archive(
    archive_bytes: bytes, *, max_archive_bytes: int | None = None, max_cpio_bytes: int | None = None,
) -> bytes:
    """Apply the stored-image limit and bound the complete expanded CPIO, including padding."""
    archive_limit = image_limit(max_archive_bytes)
    cpio_limit = image_limit(max_cpio_bytes)
    if len(archive_bytes) > archive_limit:
        raise ValueError(f"archive exceeds its byte limit of {archive_limit}")
    raw = archive_bytes
    if archive_bytes[:2] == b"\x1f\x8b":
        with gzip.GzipFile(fileobj=io.BytesIO(archive_bytes)) as source:
            raw = source.read(cpio_limit + 1)
    if len(raw) > cpio_limit:
        raise ValueError(f"uncompressed archive exceeds its byte limit of {cpio_limit}")
    return raw


def normalize_dev_tuple(dev: tuple[int, int] | None) -> tuple[int, int]:
    """Return explicit (rdevmajor, rdevminor) integers without os.major/os.minor corruption."""
    if dev is None:
        return (0, 0)
    if not isinstance(dev, tuple) or len(dev) != 2:
        raise ValueError(f"device specification must be a 2-tuple (major, minor), got {dev!r}")
    if any(type(value) is not int for value in dev):
        raise ValueError("device major/minor must be integers, not coerced values")
    maj, minr = dev
    if maj < 0 or minr < 0 or maj > 0xFFFFFFFF or minr > 0xFFFFFFFF:
        raise ValueError(f"device major/minor out of 32-bit range: {(maj, minr)!r}")
    return (maj, minr)


def encode_newc_entry(
    name: str,
    mode: int,
    data: bytes = b"",
    dev: tuple[int, int] | None = None,
    ino: int = 1,
    nlink: int | None = None,
) -> bytes:
    """Encode a single SVR4 newc (070701) CPIO entry with 4-byte header and data padding."""
    name_bytes = name.encode("utf-8") + b"\0"
    namesize = len(name_bytes)
    filesize = len(data)
    if nlink is None:
        nlink = 2 if (mode & S_IFMT) == S_IFDIR else 1
    rdevmaj, rdevmin = normalize_dev_tuple(dev)

    fields = [
        NEWC_MAGIC,
        f"{ino & 0xFFFFFFFF:08X}".encode("ascii"),
        f"{mode & 0xFFFFFFFF:08X}".encode("ascii"),
        b"00000000",  # uid
        b"00000000",  # gid
        f"{nlink & 0xFFFFFFFF:08X}".encode("ascii"),
        b"00000000",  # mtime (0 for deterministic output)
        f"{filesize & 0xFFFFFFFF:08X}".encode("ascii"),
        b"00000000",  # devmajor
        b"00000000",  # devminor
        f"{rdevmaj:08X}".encode("ascii"),
        f"{rdevmin:08X}".encode("ascii"),
        f"{namesize:08X}".encode("ascii"),
        b"00000000",  # check
    ]
    buf = io.BytesIO()
    buf.write(b"".join(fields))
    assert buf.tell() == 110
    buf.write(name_bytes)
    hdr_pad = (4 - (buf.tell() % 4)) % 4
    if hdr_pad:
        buf.write(b"\0" * hdr_pad)
    if data:
        buf.write(data)
        data_pad = (4 - (len(data) % 4)) % 4
        if data_pad:
            buf.write(b"\0" * data_pad)
    return buf.getvalue()


def build_cpio_bytes(
    init_bytes: bytes,
    extra_entries: Iterable[tuple[str, int, bytes, tuple[int, int] | None]] = (),
) -> bytes:
    """Build a deterministic newc archive, emitting directories before their children.

    Extra entries may be regular files, directories or explicit character devices.
    Ambiguous file/directory prefixes are rejected before encoding any entries.
    """
    if not isinstance(init_bytes, bytes) or len(init_bytes) > MAX_PAYLOAD_BYTES:
        raise ValueError("init payload exceeds its byte limit or is not bytes")
    extras = []
    modes = {name: S_IFDIR | 0o755 for name in DEFAULT_DIRS}
    modes.update({name: mode for name, mode, _ in DEFAULT_DEVICE_NODES})
    modes["init"] = S_IFREG | 0o755
    total = len(init_bytes)
    for name, mode, data, dev in extra_entries:
        if len(extras) >= MAX_ENTRIES:
            raise ValueError("too many extra archive entries")
        check_archive_path(name)
        if name in modes or name == TRAILER_NAME:
            raise ValueError("extra entry collides with an existing archive entry")
        if (type(mode) is not int or mode < 0 or mode & ~0o177777
                or (mode & S_IFMT) not in (S_IFREG, S_IFDIR, S_IFCHR)):
            raise ValueError("unsupported extra archive entry mode")
        if not isinstance(data, bytes):
            raise ValueError("extra entry data must be bytes")
        if (mode & S_IFMT) != S_IFREG and data:
            raise ValueError("directories and devices cannot contain payload data")
        if (mode & S_IFMT) != S_IFCHR and dev is not None:
            raise ValueError("only a character device can carry device numbers")
        normalize_dev_tuple(dev)
        total += len(data)
        if total > MAX_PAYLOAD_BYTES:
            raise ValueError("combined payload exceeds its byte limit")
        modes[name] = mode
        extras.append((name, mode, data, dev))

    parents = set()
    for name, _, _, _ in extras:
        parts = name.split("/")
        for depth in range(1, len(parts)):
            parent = "/".join(parts[:depth])
            if parent == TRAILER_NAME or (parent in modes and (modes[parent] & S_IFMT) != S_IFDIR):
                raise ValueError("archive path parent is not a directory")
            if parent not in modes:
                parents.add(parent)
    if len(modes) + len(parents) + 1 > MAX_ENTRIES:
        raise ValueError("too many archive entries including parent directories")

    buf = io.BytesIO()
    ino = 300

    for dname in DEFAULT_DIRS:
        ino += 1
        buf.write(encode_newc_entry(dname, S_IFDIR | 0o755, ino=ino))

    for dev_name, dev_mode, dev_tuple in DEFAULT_DEVICE_NODES:
        ino += 1
        buf.write(encode_newc_entry(dev_name, dev_mode, dev=dev_tuple, ino=ino))

    ino += 1
    buf.write(encode_newc_entry("init", S_IFREG | 0o755, data=init_bytes, ino=ino))

    # Canonical depth/name order is independent of manifest order, and preserves
    # explicitly requested directory modes instead of generating duplicates.
    directories = [(name, S_IFDIR | 0o755, b"", None) for name in parents]
    directories.extend(entry for entry in extras if (entry[1] & S_IFMT) == S_IFDIR)
    for name, mode, data, dev in sorted(directories, key=lambda entry: (entry[0].count("/"), entry[0])):
        ino += 1
        buf.write(encode_newc_entry(name, mode, data=data, dev=dev, ino=ino))
    for name, mode, data, dev in sorted(
            (entry for entry in extras if (entry[1] & S_IFMT) != S_IFDIR), key=lambda entry: entry[0]):
        ino += 1
        buf.write(encode_newc_entry(name, mode, data=data, dev=dev, ino=ino))

    buf.write(encode_newc_entry(TRAILER_NAME, 0, data=b"", dev=None, ino=0, nlink=1))
    tail_pad = (512 - (buf.tell() % 512)) % 512
    if tail_pad:
        buf.write(b"\0" * tail_pad)
    if buf.tell() > MAX_ARCHIVE_BYTES:
        raise ValueError("uncompressed archive exceeds its byte limit")
    return buf.getvalue()


def compress_deterministic_gzip(raw_cpio: bytes) -> bytes:
    """Compress `raw_cpio` into deterministic gzip bytes (mtime=0, empty filename)."""
    out = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=out, compresslevel=9, mtime=0) as gz:
        gz.write(raw_cpio)
    return out.getvalue()


def parse_cpio_bytes(raw: bytes) -> list[dict[str, Any]]:
    """Independently parse a raw newc CPIO archive and verify alignment/padding invariants."""
    if len(raw) > MAX_ARCHIVE_BYTES:
        raise ValueError("uncompressed archive exceeds its byte limit")
    entries: list[dict[str, Any]] = []
    off = 0
    saw_trailer = False
    seen_names: set[str] = set()

    while off < len(raw):
        if raw[off:off + 6] == b"\0" * min(6, len(raw) - off) and not any(raw[off:]):
            break
        if len(entries) >= MAX_ENTRIES:
            raise ValueError("too many archive entries")
        if off + 110 > len(raw):
            raise ValueError(f"truncated CPIO header at offset {off}")
        magic = raw[off : off + 6]
        if magic != NEWC_MAGIC:
            raise ValueError(f"invalid CPIO magic at offset {off}: {magic!r}")
        encoded_fields = [raw[off + 6 + i * 8 : off + 14 + i * 8] for i in range(13)]
        if any(re.fullmatch(rb"[0-9a-fA-F]{8}", field) is None for field in encoded_fields):
            raise ValueError(f"malformed hex header field at offset {off}")
        fields = [int(field, 16) for field in encoded_fields]

        (
            ino,
            mode,
            uid,
            gid,
            nlink,
            mtime,
            filesize,
            devmajor,
            devminor,
            rdevmajor,
            rdevminor,
            namesize,
            check,
        ) = fields

        if namesize < 1:
            raise ValueError(f"invalid namesize {namesize} at offset {off}")
        name_end = off + 110 + namesize
        if name_end > len(raw):
            raise ValueError(f"truncated entry name at offset {off}")
        name_with_nul = raw[off + 110 : name_end]
        if name_with_nul[-1:] != b"\0":
            raise ValueError(f"entry name missing trailing NUL at offset {off}")
        if b"\0" in name_with_nul[:-1]:
            raise ValueError(f"embedded NUL in entry name at offset {off}")
        name = name_with_nul[:-1].decode("utf-8")
        if name in seen_names:
            raise ValueError(f"duplicate CPIO entry {name!r}")
        seen_names.add(name)
        if name != ".":
            check_archive_path(name)

        # Crucial invariant: align header+namesize first, then align filesize separately.
        dataoff = (name_end + 3) & ~3
        if raw[name_end:dataoff] != b"\0" * (dataoff - name_end):
            raise ValueError(f"non-zero header padding at offset {name_end}..{dataoff}")

        data_end = dataoff + filesize
        if data_end > len(raw):
            raise ValueError(f"truncated entry data for {name!r} at offset {dataoff}")
        data = raw[dataoff:data_end]

        next_off = dataoff + ((filesize + 3) & ~3)
        if next_off > len(raw):
            raise ValueError(f"truncated data padding for {name!r} at offset {data_end}")
        if raw[data_end:next_off] != b"\0" * (next_off - data_end):
            raise ValueError(f"non-zero data padding for {name!r} at offset {data_end}..{next_off}")

        entry = {
            "name": name,
            "ino": ino,
            "mode": mode,
            "uid": uid,
            "gid": gid,
            "nlink": nlink,
            "mtime": mtime,
            "filesize": filesize,
            "dev": (devmajor, devminor),
            "rdev": (rdevmajor, rdevminor),
            "namesize": namesize,
            "check": check,
            "sha256": hashlib.sha256(data).hexdigest(),
            "data": data,
        }
        entries.append(entry)
        off = next_off

        if name == TRAILER_NAME:
            if filesize != 0:
                raise ValueError("TRAILER!!! must not contain data")
            saw_trailer = True
            if raw[off:] != b"\0" * len(raw[off:]):
                raise ValueError(f"non-zero bytes after TRAILER!!! at offset {off}")
            break

    if not saw_trailer:
        raise ValueError("missing TRAILER!!! entry in CPIO archive")
    return entries


def verify_initramfs_bytes(
    archive_bytes: bytes,
    expected_init_sha256: str | None = None,
    *,
    require_legacy_random: bool = False,
    max_archive_bytes: int | None = None,
    max_cpio_bytes: int | None = None,
    files_manifest: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Verify the archive, optionally requiring the selected legacy entropy device.

    Historical archives without that provider remain verifiable. When present,
    its node is always checked; new builds require it explicitly.
    """
    raw = decompress_archive(archive_bytes, max_archive_bytes=max_archive_bytes, max_cpio_bytes=max_cpio_bytes)

    entries = parse_cpio_bytes(raw)
    by_name = verify_boot_entries(entries, expected_init_sha256, require_legacy_random)
    receipt = {
        "uncompressed_bytes": len(raw),
        "compressed_bytes": len(archive_bytes) if archive_bytes[:2] == b"\x1f\x8b" else None,
        "archive_sha256": hashlib.sha256(archive_bytes).hexdigest(),
        "raw_cpio_sha256": hashlib.sha256(raw).hexdigest(),
        "init_sha256": by_name["init"]["sha256"],
        "init_size": by_name["init"]["filesize"],
        "entry_count": len(entries),
        "devices": {
            dev_name: {"mode": oct(by_name[dev_name]["mode"]), "rdev": list(by_name[dev_name]["rdev"])}
            for dev_name, _, _ in DEFAULT_DEVICE_NODES
            if dev_name in by_name
        },
    }
    if max_archive_bytes is not None or max_cpio_bytes is not None:
        receipt["image_budget"] = {
            "archive_bytes": len(archive_bytes), "max_archive_bytes": image_limit(max_archive_bytes),
            "cpio_bytes": len(raw), "max_cpio_bytes": image_limit(max_cpio_bytes),
        }
    if files_manifest is not None:
        receipt["extra_files"] = verify_manifest_entries(by_name, files_manifest)
    return receipt


def verify_boot_entries(
    entries: list[dict[str, Any]], expected_init_sha256: str | None, require_legacy_random: bool,
) -> dict[str, dict[str, Any]]:
    """Verify boot entries and return their name index for other image consumers."""
    verify_archive_tree(entries)
    by_name = {e["name"]: e for e in entries}

    if require_legacy_random and "dev/random" not in by_name:
        raise ValueError("missing required device node 'dev/random'")

    for required_dir in DEFAULT_DIRS:
        if required_dir not in by_name:
            raise ValueError(f"missing required directory {required_dir!r}")
        if (by_name[required_dir]["mode"] & S_IFMT) != S_IFDIR:
            raise ValueError(f"entry {required_dir!r} is not a directory")

    for dev_name, dev_mode, expected_rdev in DEFAULT_DEVICE_NODES:
        if dev_name not in by_name:
            if dev_name == "dev/random" and not require_legacy_random:
                continue
            raise ValueError(f"missing required device node {dev_name!r}")
        ent = by_name[dev_name]
        if ent["mode"] != dev_mode:
            raise ValueError(
                f"device {dev_name!r} mode mismatch: got {oct(ent['mode'])}, expected {oct(dev_mode)}"
            )
        if ent["rdev"] != expected_rdev:
            raise ValueError(
                f"device {dev_name!r} rdev mismatch: got {ent['rdev']}, expected {expected_rdev}"
            )

    if "init" not in by_name:
        raise ValueError("missing required 'init' executable")
    init_ent = by_name["init"]
    if init_ent["mode"] != (S_IFREG | 0o755):
        raise ValueError(f"unexpected init mode {oct(init_ent['mode'])}")
    if expected_init_sha256 is not None and init_ent["sha256"] != expected_init_sha256:
        raise ValueError(
            f"init sha256 mismatch: archive has {init_ent['sha256']}, expected {expected_init_sha256}"
        )

    return by_name


RESERVED_NAMES = frozenset({"init", TRAILER_NAME, *DEFAULT_DIRS, *(name for name, _, _ in DEFAULT_DEVICE_NODES)})


def verify_archive_tree(entries: Iterable[dict[str, Any]]) -> None:
    """Verify unpacking semantics, including parents and independent file custody."""
    directories = set()
    for entry in entries:
        name = entry["name"]
        if name == TRAILER_NAME:
            continue
        if (entry["mode"] & S_IFMT) != S_IFDIR and entry["nlink"] != 1:
            # newc links share (ino, devmajor, devminor); later data can replace
            # the bytes of an earlier path despite its own per-entry hash.
            raise ValueError("hard-linked archive entries are outside this profile")
        if "/" in name and name.rsplit("/", 1)[0] not in directories:
            raise ValueError("archive parent directory is missing or follows its child")
        if (entry["mode"] & S_IFMT) == S_IFDIR:
            if entry["filesize"]:
                raise ValueError("archive directory contains payload data")
            directories.add(name)


def check_extra_files(extra_files: Iterable[tuple[str, int, bytes]]) -> list[tuple[str, int, bytes]]:
    """Validate bounded regular files with unambiguous, noncolliding archive paths."""
    checked: list[tuple[str, int, bytes]] = []
    seen: set[str] = set()
    total = 0
    for name, mode, data in extra_files:
        try:
            check_archive_path(name)
        except ValueError as exc:
            raise ValueError("extra file name must be a plain relative path within archive bounds") from exc
        if name in RESERVED_NAMES or name in seen:
            raise ValueError(f"extra file name collides with an existing archive entry: {name!r}")
        if type(mode) is not int or (mode & ~0o777) != S_IFREG:
            raise ValueError(f"extra file {name!r} must be a regular file mode with ordinary permissions")
        if not isinstance(data, bytes):
            raise ValueError(f"extra file {name!r} data must be bytes")
        total += len(data)
        if len(checked) >= MAX_ENTRIES or total > MAX_PAYLOAD_BYTES:
            raise ValueError("extra files exceed archive resource bounds")
        seen.add(name)
        checked.append((name, mode, data))
    nondirectories = seen | {"init", TRAILER_NAME, *(name for name, _, _ in DEFAULT_DEVICE_NODES)}
    for name in seen:
        parts = name.split("/")
        if any("/".join(parts[:depth]) in nondirectories for depth in range(1, len(parts))):
            raise ValueError("extra file parent is not a directory")
    return checked


def verify_extra_files(archive_bytes: bytes, extra_files: Iterable[tuple[str, int, bytes]]) -> dict[str, Any]:
    """Parse the finished archive independently and confirm each extra file is present with the mode and bytes that
    were handed in. Returns name -> {mode, size, sha256} as read back from the archive."""
    entries = parse_cpio_bytes(decompress_archive(archive_bytes))
    verify_archive_tree(entries)
    by_name = {entry["name"]: entry for entry in entries}
    read_back: dict[str, Any] = {}
    for name, mode, data in extra_files:
        entry = by_name.get(name)
        if entry is None:
            raise ValueError(f"extra file {name!r} is missing from the archive")
        if entry["mode"] != mode:
            raise ValueError(f"extra file {name!r} mode mismatch: got {oct(entry['mode'])}, expected {oct(mode)}")
        if entry["data"] != data:
            raise ValueError(f"extra file {name!r} contents differ from what was packed")
        read_back[name] = {"mode": oct(entry["mode"]), "size": entry["filesize"], "sha256": entry["sha256"]}
    return read_back


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field in payload manifest")
        result[key] = value
    return result


def load_files_manifest(path: str | os.PathLike[str]) -> list[dict[str, Any]]:
    """Load pinned payload declarations; source paths are relative to this file.

    The manifest is an input to composition, never embedded into the image.
    Each file declares its complete destination, permissions and expected digest.
    """
    manifest_path = pathlib.Path(path)
    try:
        manifest = json.loads(read_regular_file(manifest_path, MAX_MANIFEST_BYTES),
                              object_pairs_hook=_unique_object)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("invalid JSON payload manifest") from exc
    if (not isinstance(manifest, dict) or set(manifest) != {"schema", "files"}
            or manifest["schema"] != FILES_SCHEMA or not isinstance(manifest["files"], list)):
        raise ValueError("invalid payload manifest schema or fields")
    if len(manifest["files"]) > MAX_ENTRIES:
        raise ValueError("too many payload manifest files")
    files = []
    for item in manifest["files"]:
        if not isinstance(item, dict) or set(item) != {"source", "path", "mode", "sha256"}:
            raise ValueError("payload file requires source, path, mode and sha256")
        source, mode, digest = item["source"], item["mode"], item["sha256"]
        if (not isinstance(source, str) or not source or len(source) > 4096
                or any(ord(char) < 32 for char in source)):
            raise ValueError("invalid payload source path")
        check_archive_path(item["path"])
        if not isinstance(mode, str) or re.fullmatch(r"0[0-7]{3}", mode) is None:
            raise ValueError("payload mode must be four octal digits without special permission bits")
        if not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None:
            raise ValueError("payload sha256 must be 64 lowercase hexadecimal digits")
        files.append({"source": manifest_path.parent / source, "path": item["path"],
                      "mode": S_IFREG | int(mode, 8), "sha256": digest})
    check_extra_files((item["path"], item["mode"], b"") for item in files)
    return files


def read_manifest_payloads(files: list[dict[str, Any]]) -> list[tuple[str, int, bytes]]:
    """Hash the exact bounded snapshots that will be encoded into the archive."""
    extras = []
    total = 0
    for item in files:
        data = read_regular_file(item["source"], MAX_PAYLOAD_BYTES - total)
        if hashlib.sha256(data).hexdigest() != item["sha256"]:
            raise ValueError("payload does not match its pinned sha256")
        total += len(data)
        extras.append((item["path"], item["mode"], data))
    return extras


def verify_manifest_payloads(archive_bytes: bytes, files: list[dict[str, Any]]) -> dict[str, Any]:
    """Verify the complete archive tree from pins, without reopening source files."""
    entries = parse_cpio_bytes(decompress_archive(archive_bytes))
    verify_archive_tree(entries)
    by_name = {entry["name"]: entry for entry in entries}
    return verify_manifest_entries(by_name, files)


def verify_manifest_entries(
    by_name: dict[str, dict[str, Any]], files: list[dict[str, Any]],
) -> dict[str, Any]:
    """Check the complete payload manifest against a parsed, tree-verified index."""
    expected = set(RESERVED_NAMES)
    result = {}
    for item in files:
        name = item["path"]
        parts = name.split("/")
        expected.update("/".join(parts[:depth]) for depth in range(1, len(parts) + 1))
        entry = by_name.get(name)
        if entry is None or entry["mode"] != item["mode"] or entry["sha256"] != item["sha256"]:
            raise ValueError("archive payload is missing or differs from manifest mode/hash")
        result[name] = {"mode": oct(entry["mode"]), "size": entry["filesize"], "sha256": entry["sha256"]}
    if set(by_name) != expected:
        raise ValueError("archive tree differs from the complete payload manifest")
    for name in expected - RESERVED_NAMES - {item["path"] for item in files}:
        if by_name[name]["mode"] != S_IFDIR | 0o755:
            raise ValueError("generated payload parent has an unexpected directory mode")
    return result


def copy_output_access(path: pathlib.Path, target: int) -> None:
    """Retain ownership, ordinary mode and Linux POSIX access ACL on replacement."""
    try:
        existing = path.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISREG(existing.st_mode):
        raise ValueError("output must be an ordinary regular file")
    flags = os.O_WRONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags), "wb") as previous:
        source = previous.fileno()
        info = os.fstat(source)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("output must be an ordinary regular file")
        staged = os.fstat(target)
        if (info.st_uid, info.st_gid) != (staged.st_uid, staged.st_gid):
            os.fchown(target, info.st_uid, info.st_gid)
        os.fchmod(target, info.st_mode & 0o777)
        if sys.platform.startswith("linux"):
            acl = "system.posix_acl_access"
            if acl in os.listxattr(source):
                os.setxattr(target, acl, os.getxattr(source, acl))
            elif acl in os.listxattr(target):
                os.removexattr(target, acl)


def publish_archive(path: pathlib.Path, archive: bytes, exclusive: bool) -> None:
    """Publish a complete, synced inode under the requested image name."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".ffw-initramfs-", dir=path.parent) as stage:
        staged = pathlib.Path(stage) / "image"
        # The private staging directory hides unfinished bytes even when the
        # output mode is group/world readable. New images honor the caller's umask.
        fd = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        with os.fdopen(fd, "wb") as output:
            if not exclusive:
                copy_output_access(path, fd)
            output.write(archive)
            output.flush()
            os.fsync(fd)
        if exclusive:
            os.link(staged, path)
        else:
            os.replace(staged, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)


def build(
    init_path: str | os.PathLike[str],
    out_path: str | os.PathLike[str],
    extra_files: Iterable[tuple[str, int, bytes]] = (),
    *,
    exclusive: bool = False,
    expected_init_sha256: str | None = None,
    max_archive_bytes: int | None = None,
    max_cpio_bytes: int | None = None,
) -> dict[str, Any]:
    """Build a deterministic `.cpio.gz` initramfs from `init_path` and verify it independently.

    `extra_files` are `(name, mode, bytes)` regular files packed after `init`.
    New archives always provide the legacy entropy device, including with no extra files.
    `exclusive=True` refuses to replace an existing output, including one created by a competing writer.
    """
    init_p = pathlib.Path(init_path)
    out_p = pathlib.Path(out_path)
    if not init_p.is_file():
        raise FileNotFoundError(f"init binary does not exist: {init_p}")
    if out_p.resolve() == init_p.resolve() or (out_p.exists() and os.path.samefile(init_p, out_p)):
        raise ValueError("output would overwrite the init input")
    extras = check_extra_files(extra_files)
    init_bytes = read_regular_file(init_p, MAX_PAYLOAD_BYTES)
    init_sha256 = hashlib.sha256(init_bytes).hexdigest()
    if expected_init_sha256 is not None and init_sha256 != expected_init_sha256:
        raise ValueError("init input does not match its pinned sha256")

    raw_cpio = build_cpio_bytes(init_bytes, extra_entries=[(name, mode, data, None) for name, mode, data in extras])
    if len(raw_cpio) > image_limit(max_cpio_bytes):
        raise ValueError(f"uncompressed archive exceeds its byte limit of {max_cpio_bytes}")
    gz_bytes = compress_deterministic_gzip(raw_cpio)
    receipt = verify_initramfs_bytes(gz_bytes, expected_init_sha256=init_sha256,
                                     require_legacy_random=True, max_archive_bytes=max_archive_bytes,
                                     max_cpio_bytes=max_cpio_bytes)
    if extras:
        receipt["extra_files"] = verify_extra_files(gz_bytes, extras)

    publish_archive(out_p, gz_bytes, exclusive)
    receipt["init_path"] = str(init_p)
    receipt["out_path"] = str(out_p)
    return receipt


def self_test() -> dict[str, Any]:
    """Run unit/property checks across all 16 (namesize % 4, filesize % 4) combinations and error paths."""
    modulo_cases = 0
    extra = []
    for name_mod in range(4):
        for data_mod in range(4):
            # Construct name of exact length modulo 4
            base = f"mod_{name_mod}_{data_mod}_"
            pad_len = (name_mod - (len(base) % 4)) % 4
            name = base + ("x" * pad_len)
            assert len(name) % 4 == name_mod
            data = bytes(((i * 37 + name_mod * 7 + data_mod) & 0xFF) for i in range(16 + data_mod))
            assert len(data) % 4 == data_mod
            extra.append((name, S_IFREG | 0o644, data, None))
            modulo_cases += 1

    fake_init = b"\x7fELF\x01\x02\x01\x00" + b"FFW_SYNTHETIC_INIT_PAYLOAD"
    expected_sha = hashlib.sha256(fake_init).hexdigest()
    raw = build_cpio_bytes(fake_init, extra_entries=extra)
    gz1 = compress_deterministic_gzip(raw)
    gz2 = compress_deterministic_gzip(raw)
    if gz1 != gz2:
        raise AssertionError("deterministic gzip produced non-identical outputs")

    receipt = verify_initramfs_bytes(gz1, expected_init_sha256=expected_sha)
    parsed = {e["name"]: e for e in parse_cpio_bytes(raw)}
    for name, _, data, _ in extra:
        if parsed[name]["data"] != data:
            raise AssertionError(f"payload corruption for modulo case {name}")

    # Negative oracle 1: corrupted device major/minor (simulating old os.major(5) -> (0, 5) bug)
    bad_dev_raw = raw.replace(
        encode_newc_entry("dev/console", S_IFCHR | 0o600, dev=(5, 1), ino=306),
        encode_newc_entry("dev/console", S_IFCHR | 0o600, dev=(0, 5), ino=306),
    )
    try:
        verify_initramfs_bytes(bad_dev_raw, expected_init_sha256=expected_sha)
        raise AssertionError("corrupted (0, 5) device node was not rejected")
    except ValueError:
        pass

    # Negative oracle 2: missing TRAILER!!!
    no_trailer = encode_newc_entry(".", S_IFDIR | 0o755, ino=1)
    try:
        parse_cpio_bytes(no_trailer)
        raise AssertionError("archive without TRAILER!!! was not rejected")
    except ValueError:
        pass

    # Negative oracle 3: wrong init sha256
    try:
        verify_initramfs_bytes(gz1, expected_init_sha256="0" * 64)
        raise AssertionError("mismatched init sha256 was not rejected")
    except ValueError:
        pass

    return {
        "status": "PASS",
        "modulo_4x4_cases": modulo_cases,
        "deterministic_gzip": True,
        "negative_oracles": ["bad_device_tuple_0_5", "missing_trailer", "init_sha256_mismatch"],
        "receipt": receipt,
    }


def resolve_default_build_dir(repo_root: pathlib.Path) -> pathlib.Path:
    env_dir = os.environ.get("FFW_BUILD_DIR")
    if env_dir:
        return pathlib.Path(env_dir)
    return repo_root / "build"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true", help="Run internal 4x4 alignment and negative oracle suite")
    parser.add_argument("--init", type=str, help="Path to init ELF binary to package")
    parser.add_argument("--out", type=str, help="Output .cpio.gz path")
    parser.add_argument("--verify", type=str, help="Verify an existing .cpio or .cpio.gz archive")
    parser.add_argument("--require-legacy-random", action="store_true",
                        help="Require /dev/random when verifying a legacy-entropy archive")
    parser.add_argument("--expected-init-sha256", type=str, default=None, help="Expected SHA-256 of /init")
    parser.add_argument("--files-manifest", help="Pinned JSON payload manifest for composition or verification")
    parser.add_argument("--exclusive", action="store_true", help="Refuse to replace an existing output archive")
    parser.add_argument("--build-dir", type=str, default=None, help="Build root containing hello-init-target and initramfs/")
    parser.add_argument("--max-archive-bytes", type=int, help="Maximum stored image size in bytes")
    parser.add_argument("--max-cpio-bytes", type=int, help="Maximum expanded CPIO size, including padding")
    args = parser.parse_args(argv)
    budgets = {"max_archive_bytes": args.max_archive_bytes, "max_cpio_bytes": args.max_cpio_bytes}
    if args.self_test and any(limit is not None for limit in budgets.values()):
        parser.error("image byte budgets require composition or verification")
    for limit in budgets.values():
        image_limit(limit)

    if bool(args.init) != bool(args.out):
        parser.error("--init and --out must be supplied together")
    if sum((args.self_test, bool(args.verify), bool(args.init))) > 1:
        parser.error("choose self-test, verify, or init/out composition")
    if args.files_manifest and not (args.verify or args.init):
        parser.error("--files-manifest requires --verify or --init/--out")
    if args.exclusive and (args.verify or args.self_test):
        parser.error("--exclusive only applies to archive composition")

    if args.self_test:
        res = self_test()
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    if args.verify:
        data = read_regular_file(pathlib.Path(args.verify), image_limit(args.max_archive_bytes))
        files = load_files_manifest(args.files_manifest) if args.files_manifest else None
        res = verify_initramfs_bytes(data, expected_init_sha256=args.expected_init_sha256,
                                    require_legacy_random=args.require_legacy_random, files_manifest=files, **budgets)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    if args.init and args.out:
        files = load_files_manifest(args.files_manifest) if args.files_manifest else []
        output = pathlib.Path(args.out)
        inputs = [item["source"] for item in files]
        if args.files_manifest:
            inputs.append(pathlib.Path(args.files_manifest))
        for source in inputs:
            if output.resolve() == source.resolve() or (output.exists() and os.path.samefile(output, source)):
                raise ValueError("output would overwrite a payload input or manifest")
        res = build(args.init, args.out, read_manifest_payloads(files), exclusive=args.exclusive,
                    expected_init_sha256=args.expected_init_sha256, **budgets)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    repo_root = pathlib.Path(__file__).resolve().parents[2]
    build_dir = pathlib.Path(args.build_dir) if args.build_dir else resolve_default_build_dir(repo_root)
    target_root = build_dir / "hello-init-target"
    out_root = build_dir / "initramfs"

    receipts = {}
    for arch, triple in (
        ("mips", "mips-unknown-linux-musl"),
        ("ppc", "powerpc-unknown-linux-musl"),
    ):
        binary = target_root / triple / "release" / "ffw-hello-init"
        out_path = out_root / f"initramfs-{arch}.cpio.gz"
        receipts[arch] = build(binary, out_path, exclusive=args.exclusive,
                               expected_init_sha256=args.expected_init_sha256, **budgets)

    print(json.dumps({"status": "PASS", "archives": receipts}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ValueError as exc:
        print(f"error[archive]: {exc}", file=sys.stderr)
        sys.exit(2)
    except (OSError, EOFError, zlib.error) as exc:
        print(f"error[archive_io]: input/output operation failed ({type(exc).__name__})", file=sys.stderr)
        sys.exit(2)
