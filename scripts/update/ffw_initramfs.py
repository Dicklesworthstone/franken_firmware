"""Release checks for signed, hash-pinned speaker initramfs images."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import re
import struct
import sys
from typing import Any
import zlib

from ffw_errors import PackageError
from ffw_manifest import ISAS, strict_json
from ffw_rollout import MAX_MEMBERS, MAX_ROUTE_IMAGES

# Both release tools use the bounded newc profile of the archive producer.
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "toolchain/src"))
import mkinitramfs


POLICY_SCHEMA = "ffw.u02.initramfs-policy.v1"
MAX_POLICY_BYTES = 1024 * 1024
MAX_TOTAL_POLICY_BYTES = 8 * 1024 * 1024
MAX_POLICIES = MAX_MEMBERS * MAX_ROUTE_IMAGES


def _digest(value: Any) -> bool:
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _policy_files(files: Any, *, recorded: bool) -> list[dict[str, Any]]:
    """Admit the same complete tree pins without retaining build-source paths."""
    if not isinstance(files, list):
        raise PackageError("invalid_initramfs_policy")
    if len(files) > mkinitramfs.MAX_ENTRIES:
        raise PackageError("initramfs_policy_limit")
    result = []
    for item in files:
        required = {"path", "mode", "sha256"}
        if (not isinstance(item, dict)
                or set(item) not in ((required,) if recorded else (required, required | {"source"}))
                or not _digest(item["sha256"])):
            raise PackageError("invalid_initramfs_policy")
        mode = item["mode"]
        if recorded:
            if type(mode) is not str or re.fullmatch(r"0[0-7]{3}", mode) is None:
                raise PackageError("invalid_initramfs_policy")
            mode = mkinitramfs.S_IFREG | int(mode, 8)
        result.append({"path": item["path"], "mode": mode, "sha256": item["sha256"]})
    try:
        mkinitramfs.check_extra_files((item["path"], item["mode"], b"") for item in result)
    except (ValueError, TypeError, UnicodeError):
        raise PackageError("invalid_initramfs_policy") from None
    return sorted(result, key=lambda item: item["path"])


def _check_elf(data: bytes, isa: int) -> None:
    """Check the executable header, target and file-backed entry point."""
    if len(data) < 52 or data[:7] != b"\x7fELF\x01\x02\x01":
        raise PackageError("initramfs_elf_format")
    kind, machine, version, entry, phoff, _, flags, ehsize, phsize, count = struct.unpack_from(
        ">HHIIIIIHHH", data, 16,
    )
    if machine != {ISAS["ppc32-be"]: 20, ISAS["mips32r2-be"]: 8}[isa]:
        raise PackageError("initramfs_elf_target")
    if machine == 8 and (flags >> 28 != 7 or flags & 0x20 or (flags & 0xf000) not in (0, 0x1000)):
        raise PackageError("initramfs_elf_target")
    if (version != 1 or kind not in (2, 3) or ehsize != 52 or phsize != 32
            or phoff < ehsize or not 1 <= count <= 1024 or phoff + count * phsize > len(data)):
        raise PackageError("initramfs_elf_format")
    entry_is_mapped = False
    for index in range(count):
        ptype, offset, vaddr, _, filesz, memsz, permissions, align = struct.unpack_from(
            ">8I", data, phoff + index * phsize,
        )
        if ptype in (2, 3):  # PT_DYNAMIC, PT_INTERP
            raise PackageError("initramfs_dynamic_elf")
        if ptype != 1:  # PT_LOAD
            continue
        if (filesz > memsz or offset + filesz > len(data) or vaddr + memsz > 1 << 32
                or (align > 1 and (align & (align - 1) or (vaddr - offset) % align))):
            raise PackageError("initramfs_elf_format")
        if permissions & 1 and vaddr <= entry < vaddr + filesz:
            entry_is_mapped = True
    if not entry_is_mapped:
        raise PackageError("initramfs_elf_entry")


@dataclass
class InitramfsPolicy:
    files: list[dict[str, Any]]
    init_digest: str
    max_size = mkinitramfs.MAX_ARCHIVE_BYTES

    @classmethod
    def from_options(cls, files_path: str | None, init_digest: str | None) -> InitramfsPolicy:
        if files_path is None or init_digest is None or not re.fullmatch(r"[0-9a-f]{64}", init_digest):
            raise PackageError("invalid_initramfs_options")
        try:
            files = mkinitramfs.load_files_manifest(files_path)
        except (ValueError, OSError):
            raise PackageError("invalid_initramfs_files") from None
        return cls(files, init_digest)

    def to_bytes(self) -> bytes:
        """Encode only independent archive expectations for a portable kit."""
        if not _digest(self.init_digest):
            raise PackageError("invalid_initramfs_policy")
        files = _policy_files(self.files, recorded=False)
        record = {
            "schema": POLICY_SCHEMA, "init_sha256": self.init_digest,
            "files": [{"path": item["path"], "mode": f"{item['mode'] & 0o777:04o}",
                       "sha256": item["sha256"]} for item in files],
        }
        raw = (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
        if len(raw) > MAX_POLICY_BYTES:
            raise PackageError("initramfs_policy_limit")
        return raw

    @classmethod
    def from_bytes(cls, raw: bytes) -> InitramfsPolicy:
        """Read bounded sanitized pins, never source paths or executable code."""
        if not isinstance(raw, bytes):
            raise PackageError("invalid_initramfs_policy")
        if len(raw) > MAX_POLICY_BYTES:
            raise PackageError("initramfs_policy_limit")
        try:
            record = strict_json(raw)
        except PackageError:
            raise PackageError("invalid_initramfs_policy") from None
        if (not isinstance(record, dict) or set(record) != {"schema", "init_sha256", "files"}
                or record["schema"] != POLICY_SCHEMA or not _digest(record["init_sha256"])):
            raise PackageError("invalid_initramfs_policy")
        return cls(_policy_files(record["files"], recorded=True), record["init_sha256"])

    def inspect(self, data: bytes, isa: int) -> dict[str, Any]:
        try:
            entries = mkinitramfs.parse_cpio_bytes(mkinitramfs.decompress_archive(data))
            by_name = mkinitramfs.verify_boot_entries(entries, self.init_digest, True)
            mkinitramfs.verify_manifest_entries(by_name, self.files)
        except (ValueError, OSError, EOFError, zlib.error):
            raise PackageError("initramfs_tree_mismatch") from None
        if sum(e["filesize"] for e in entries) > mkinitramfs.MAX_PAYLOAD_BYTES:
            raise PackageError("initramfs_payload_limit")
        for e in entries:
            if e["uid"] or e["gid"]:
                raise PackageError("initramfs_owner")
            if (e["mode"] & mkinitramfs.S_IFMT == mkinitramfs.S_IFCHR) and e["filesize"]:
                raise PackageError("initramfs_device_contents")
        if any(by_name[name]["mode"] != (mkinitramfs.S_IFDIR | 0o755) for name in mkinitramfs.DEFAULT_DIRS):
            raise PackageError("initramfs_directory_mode")
        _check_elf(by_name["init"]["data"], isa)
        speakers = 0
        for name in ("franken-speaker", "usr/bin/franken-speaker"):
            if name in by_name:
                if by_name[name]["mode"] != (mkinitramfs.S_IFREG | 0o755):
                    raise PackageError("initramfs_speaker_mode")
                _check_elf(by_name[name]["data"], isa)
                speakers += 1
        return {
            "speaker_executables": speakers,
            "init_sha256": self.init_digest,
            "init_elf_target": next(name for name, code in ISAS.items() if code == isa),
            "pinned_files": len(self.files),
            "entries": len(entries),
        }


def freeze_policies(
    policies: dict[str, InitramfsPolicy] | None,
) -> tuple[dict[str, InitramfsPolicy] | None, dict[str, bytes]]:
    """Take bounded private snapshots before route verification or publication.

    None requests the legacy opaque mode. An explicit empty mapping retains
    image-checked intent and will fail the route's exact coverage requirement.
    """
    if policies is None:
        return None, {}
    if not isinstance(policies, dict):
        raise PackageError("invalid_initramfs_policy")
    if len(policies) > MAX_POLICIES:
        raise PackageError("initramfs_policy_limit")
    if any(not _digest(manifest) or type(policy) is not InitramfsPolicy
           for manifest, policy in policies.items()):
        raise PackageError("invalid_initramfs_policy")
    frozen, encoded = {}, {}
    total = 0
    for manifest, policy in sorted(policies.items()):
        raw = policy.to_bytes()
        total += len(raw)
        if total > MAX_TOTAL_POLICY_BYTES:
            raise PackageError("initramfs_policy_limit")
        encoded[manifest] = raw
        frozen[manifest] = InitramfsPolicy.from_bytes(raw)
    return frozen, encoded


def load_policy_options(options: list[list[str]] | None) -> dict[str, InitramfsPolicy] | None:
    """Bound repeatable CLI declarations before opening any pin manifest."""
    if options is None:
        return None
    if len(options) > MAX_POLICIES:
        raise PackageError("initramfs_policy_limit")
    seen = set()
    for manifest, _, _ in options:
        if not _digest(manifest):
            raise PackageError("invalid_initramfs_policy")
        if manifest in seen:
            raise PackageError("duplicate_initramfs_policy")
        seen.add(manifest)
    policies = {}
    total = 0
    for manifest, files, init in options:
        raw = InitramfsPolicy.from_options(files, init).to_bytes()
        total += len(raw)
        if total > MAX_TOTAL_POLICY_BYTES:
            raise PackageError("initramfs_policy_limit")
        policies[manifest] = InitramfsPolicy.from_bytes(raw)
    return policies
