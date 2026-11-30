"""Bounded, opt-in preflight for a static ELF userspace update artifact.

This checks ELF declarations and load spans on the caller's already-open file.
It neither executes instructions nor qualifies a kernel, floating-point ABI,
board, resident-memory budget or boot path. In particular, an ELF MIPS r2 flag
alone also describes revisions 3/5; present ABI-flags records are reconciled,
and their absence stays explicit in the result.

Layout references:
https://gabi.xinuos.com/elf/02-eheader.html
https://gabi.xinuos.com/elf/07-pheader.html
https://github.com/llvm/llvm-project/blob/main/llvm/include/llvm/BinaryFormat/ELF.h

The initial profile is deliberately limited to ELF32 big-endian ET_EXEC,
System V/GNU OSABI version zero, PPC with zero e_flags, or explicit MIPS32r2
O32 with no machine/ASE/special ABI flags. Static PIE and extended header
numbering are outside this profile. Load spans use an explicit 4 KiB mapping
page for this check and must occupy distinct mapping pages. Other page sizes
and actual kernel compatibility are not qualified. Sections may be absent after stripping.
"""

from __future__ import annotations

import os
import stat
import struct
from typing import Any

from ffw_errors import PackageError

PROFILE = "ffw.static-elf.v1"
MAX_PROGRAM_HEADERS = 1024
MAX_SECTION_HEADERS = 4096
ELF_HEADER_SIZE = 52
PROGRAM_HEADER_SIZE = 32
SECTION_HEADER_SIZE = 40
ADDRESS_LIMIT = 1 << 32
MAPPING_PAGE_BYTES = 4096
PT_NULL = 0
PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PT_SHLIB = 5
PT_PHDR = 6
PT_TLS = 7
PT_MIPS_ABIFLAGS = 0x70000003
SHT_MIPS_ABIFLAGS = 0x7000002A
SHF_COMPRESSED = 0x800


def _read(fd: int, offset: int, length: int) -> bytes:
    """Read a previously bounded span without changing the caller's offset."""
    result = bytearray()
    while len(result) < length:
        chunk = os.pread(fd, length - len(result), offset + len(result))
        if not chunk:
            raise PackageError("elf_truncated")
        result.extend(chunk)
    return bytes(result)


def _span(offset: int, length: int, size: int, code: str) -> None:
    if offset > size or length > size - offset:
        raise PackageError(code)


def _table(
    offset: int, count: int, stride: int, expected_stride: int,
    maximum: int, size: int, code: str,
) -> None:
    if (
        not 1 <= count <= maximum
        or stride != expected_stride
        or offset < ELF_HEADER_SIZE
    ):
        raise PackageError(code)
    _span(offset, count * stride, size, code)


def _target(machine: int, flags: int, isa: str) -> None:
    expected = {"ppc32-be": 20, "mips32r2-be": 8}
    if isa not in expected or machine != expected[isa]:
        raise PackageError("elf_target_mismatch")
    if isa == "ppc32-be":
        if flags != 0:
            raise PackageError("elf_abi")
        return
    # NOREORDER, PIC and CPIC do not imply a dynamic loader. Reject all
    # undeclared machine/ASE, N32/N64/EABI, FP64 and NaN2008 flag variants.
    if (
        flags & 0xF0000000 != 0x70000000
        or flags & 0x0000F000 != 0x00001000
        or flags & ~(0xF0000000 | 0x00001000 | 0x7)
    ):
        raise PackageError("elf_abi")


def _abi_record(
    fd: int, offset: int, length: int, size: int, previous: bytes | None,
) -> bytes:
    if length != 24:
        raise PackageError("elf_mips_abiflags")
    _span(offset, length, size, "elf_mips_abiflags")
    raw = _read(fd, offset, length)
    (
        version, level, revision, gpr, cpr1, cpr2, fp_abi,
        isa_ext, ases, flags1, flags2,
    ) = struct.unpack(">H6B4I", raw)
    if (
        version != 0 or level != 32 or revision != 2 or gpr != 1
        or cpr1 not in (0, 1, 2) or cpr2 != 0 or fp_abi > 7
        or isa_ext != 0 or ases != 0 or flags1 & ~1 or flags2 != 0
    ):
        raise PackageError("elf_mips_abiflags")
    # Full records must agree, including floating-point declarations; this
    # does not establish whether a selected board supports those declarations.
    if previous is not None and raw != previous:
        raise PackageError("elf_mips_conflict")
    return raw


def _sections(
    fd: int, size: int, offset: int, stride: int, count: int, names: int,
    isa: str, abi: bytes | None,
) -> bytes | None:
    if offset == 0:
        if count != 0 or names != 0 or stride not in (0, SECTION_HEADER_SIZE):
            raise PackageError("elf_section_headers")
        return abi
    _table(
        offset, count, stride, SECTION_HEADER_SIZE, MAX_SECTION_HEADERS,
        size, "elf_section_headers",
    )
    if names >= count:
        raise PackageError("elf_section_headers")
    raw = _read(fd, offset, count * stride)
    for index in range(count):
        (
            _name, kind, flags, _address, start, length,
            _link, _info, _alignment, _entry_size,
        ) = struct.unpack_from(">10I", raw, index * stride)
        if index == 0 and kind != 0:
            raise PackageError("elf_section_headers")
        # NULL and NOBITS have no file payload. Other section spans must fit,
        # even though only typed MIPS ABI metadata is interpreted here.
        if kind not in (0, 8):
            _span(start, length, size, "elf_section_bounds")
        if isa == "mips32r2-be" and kind == SHT_MIPS_ABIFLAGS:
            if flags & SHF_COMPRESSED:
                raise PackageError("elf_mips_abiflags")
            abi = _abi_record(fd, start, length, size, abi)
    return abi


def _mapped(
    offset: int, address: int, length: int,
    loads: list[tuple[int, int, int]],
) -> bool:
    """An auxiliary file image must describe the same bytes as its load map."""
    return any(
        start <= offset and offset + length <= start + filesz
        and virtual + (offset - start) == address
        for start, virtual, filesz in loads
    )


def _inspect(fd: int, size: int, isa: str) -> dict[str, Any]:
    if size < ELF_HEADER_SIZE:
        raise PackageError("elf_header")
    raw = _read(fd, 0, ELF_HEADER_SIZE)
    if raw[:4] != b"\x7fELF":
        raise PackageError("elf_bad_magic")
    if raw[4] != 1:
        raise PackageError("elf_class")
    if raw[5] != 2:
        raise PackageError("elf_byte_order")
    if raw[6] != 1:
        raise PackageError("elf_version")
    if raw[7] not in (0, 3) or raw[8] != 0:
        raise PackageError("elf_abi")
    (
        kind, machine, version, entry, phoff, shoff, flags, ehsize,
        phstride, phcount, shstride, shcount, shnames,
    ) = struct.unpack_from(">HHIIIIIHHHHHH", raw, 16)
    if version != 1:
        raise PackageError("elf_version")
    if ehsize != ELF_HEADER_SIZE:
        raise PackageError("elf_header")
    if kind != 2:
        raise PackageError("elf_type")
    _target(machine, flags, isa)
    _table(
        phoff, phcount, phstride, PROGRAM_HEADER_SIZE, MAX_PROGRAM_HEADERS,
        size, "elf_program_headers",
    )
    headers = _read(fd, phoff, phcount * phstride)
    load_count = 0
    memory_bytes = 0
    previous_address = -1
    previous_end = 0
    previous_mapping_end = 0
    entry_backed = False
    loads: list[tuple[int, int, int]] = []
    phdr = None
    tls = None
    abi = None
    for index in range(phcount):
        (
            segment, offset, address, _physical, filesz, memsz,
            permissions, alignment,
        ) = struct.unpack_from(">8I", headers, index * phstride)
        # Every field except p_type is unspecified for PT_NULL.
        if segment == PT_NULL:
            continue
        if segment in (PT_DYNAMIC, PT_INTERP):
            raise PackageError("elf_dynamic")
        if segment == PT_SHLIB:
            raise PackageError("elf_segment_type")
        _span(offset, filesz, size, "elf_segment_bounds")
        if segment == PT_TLS:
            # p_align aligns the per-thread template, not a new load mapping.
            # Only initialized bytes must be in a load's file-backed image;
            # the zero-filled TLS tail need not occupy ordinary image memory.
            if (
                tls is not None or filesz > memsz
                or address + memsz > ADDRESS_LIMIT or permissions != 4
            ):
                raise PackageError("elf_tls")
            if alignment not in (0, 1) and alignment & (alignment - 1):
                raise PackageError("elf_segment_alignment")
            tls = (offset, address, filesz)
            continue
        if segment == PT_PHDR:
            if (
                phdr is not None or load_count != 0 or offset != phoff
                or filesz != phcount * phstride or memsz != filesz
                or address + memsz > ADDRESS_LIMIT
            ):
                raise PackageError("elf_phdr")
            if alignment not in (0, 1) and (
                alignment & (alignment - 1)
                or address % alignment != offset % alignment
            ):
                raise PackageError("elf_segment_alignment")
            phdr = (offset, address, filesz)
            continue
        if isa == "mips32r2-be" and segment == PT_MIPS_ABIFLAGS:
            abi = _abi_record(fd, offset, filesz, size, abi)
        if segment != PT_LOAD:
            continue
        if filesz > memsz or address + memsz > ADDRESS_LIMIT:
            raise PackageError("elf_segment_bounds")
        if (
            address % MAPPING_PAGE_BYTES != offset % MAPPING_PAGE_BYTES
            or alignment not in (0, 1) and (
                alignment & (alignment - 1)
                or address % alignment != offset % alignment
            )
        ):
            raise PackageError("elf_segment_alignment")
        if address < previous_address:
            raise PackageError("elf_load_order")
        if memsz and address < previous_end:
            raise PackageError("elf_load_overlap")
        if memsz:
            # The kernel maps whole pages. Byte-disjoint loads sharing a page
            # can overwrite earlier file bytes or execution permissions.
            # This initial profile excludes shared load pages entirely.
            mapping_start = address // MAPPING_PAGE_BYTES * MAPPING_PAGE_BYTES
            mapping_end = (
                (address + memsz + MAPPING_PAGE_BYTES - 1)
                // MAPPING_PAGE_BYTES * MAPPING_PAGE_BYTES
            )
            if mapping_start < previous_mapping_end:
                raise PackageError("elf_load_page_overlap")
            previous_mapping_end = mapping_end
        previous_address = address
        previous_end = max(previous_end, address + memsz)
        load_count += 1
        loads.append((offset, address, filesz))
        memory_bytes += memsz
        # A normal PPC32/MIPS instruction is 4 bytes, not an arbitrary byte
        # in the zero-filled tail. Compressed MIPS encodings are excluded.
        if (
            permissions & 1 and entry % 4 == 0
            and address <= entry and entry + 4 <= address + filesz
        ):
            entry_backed = True
    if phdr is not None and not _mapped(*phdr, loads):
        raise PackageError("elf_phdr")
    if tls is not None and tls[2] and not _mapped(*tls, loads):
        raise PackageError("elf_tls")
    if load_count == 0 or not entry_backed:
        raise PackageError("elf_entry_point")
    abi = _sections(fd, size, shoff, shstride, shcount, shnames, isa, abi)
    return {
        "profile": PROFILE,
        "status": "checked",
        "isa": isa,
        "elf_class": 32,
        "byte_order": "big",
        "mapping_page_bytes": MAPPING_PAGE_BYTES,
        "elf_type": "ET_EXEC",
        "entry_point": entry,
        "program_headers": phcount,
        "load_segments": load_count,
        "declared_load_memory_bytes": memory_bytes,
        "isa_revision_evidence": (
            "mips_abiflags_v0" if abi is not None else "elf_header_only"
        ),
        "mips_abi_flags": (
            "present_consistent" if abi is not None
            else "absent" if isa == "mips32r2-be" else "not_applicable"
        ),
        "runtime_compatibility": "not_evaluated",
    }


def _fingerprint(info: os.stat_result) -> tuple[int, ...]:
    return (
        info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
        info.st_ctime_ns, info.st_mode, info.st_nlink,
    )


def validate_elf_artifact(fd: int, size: int, isa: str) -> dict[str, Any]:
    """Check the initial static ELF profile on an ordinary open descriptor.

    The caller owns the descriptor and separately binds these bytes to the
    signed artifact digest. No path is reopened and the file offset is unchanged
    on both success and refusal. Reads and allocations are bounded by the
    1,024 program and 4,096 section header limits, not the artifact's size.
    """
    if type(size) is not int or not ELF_HEADER_SIZE <= size < ADDRESS_LIMIT:
        raise PackageError("elf_header")
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_size != size:
            raise PackageError("elf_input")
        result = _inspect(fd, size, isa)
        if _fingerprint(os.fstat(fd)) != _fingerprint(before):
            raise PackageError("elf_changed")
        return result
    except OSError:
        raise PackageError("elf_io") from None
