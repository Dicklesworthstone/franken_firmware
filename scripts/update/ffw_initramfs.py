"""Release checks for signed, hash-pinned speaker initramfs images."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
import struct
import sys
from typing import Any
import zlib

from ffw_errors import PackageError
from ffw_manifest import ISAS

# Both release tools use the bounded newc profile of the archive producer.
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "toolchain/src"))
import mkinitramfs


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
