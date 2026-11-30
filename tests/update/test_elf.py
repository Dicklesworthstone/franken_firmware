"""Independent byte fixtures for the opt-in static ELF package preflight.

No payload is run, loaded or assembled. Fixtures encode the published ELF32
layout with literal values rather than production constants, and remain in
fresh temporary directories for inspection.
"""

from __future__ import annotations

import os
from pathlib import Path
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "update"))

import ffw_elf as elf
from ffw_errors import PackageError


def image(
    *, machine: int = 20, flags: int = 0, entry: int = 0x11000,
    segments: list[tuple[int, ...]] | None = None, size: int = 0x1004,
    sections: list[tuple[int, ...]] | None = None,
    section_offset: int = 0x1800,
    payloads: tuple[tuple[int, bytes], ...] = (),
) -> bytes:
    if segments is None:
        segments = [(1, 0, 0x10000, 0x10000, 0x1004, 0x1104, 5, 0x1000)]
    section_count = len(sections) if sections is not None else 0
    raw = bytearray(size)
    raw[:16] = b"\x7fELF" + bytes((1, 2, 1)) + bytes(9)
    raw[16:52] = struct.pack(
        ">HHIIIIIHHHHHH", 2, machine, 1, entry, 52,
        section_offset if sections is not None else 0, flags, 52,
        32, len(segments), 40 if sections is not None else 0,
        section_count, 0,
    )
    for index, segment in enumerate(segments):
        struct.pack_into(">8I", raw, 52 + index * 32, *segment)
    if sections is not None:
        for index, section in enumerate(sections):
            struct.pack_into(">10I", raw, section_offset + index * 40, *section)
    if size >= 0x1004:
        raw[0x1000:0x1004] = b"\x48\x00\x00\x00"  # One PPC branch instruction.
    for offset, data in payloads:
        raw[offset:offset + len(data)] = data
    return bytes(raw)


def changed(raw: bytes, offset: int, format_: str, value: int) -> bytes:
    result = bytearray(raw)
    struct.pack_into(">" + format_, result, offset, value)
    return bytes(result)


def abi_record(
    *, version: int = 0, level: int = 32, revision: int = 2,
    gpr: int = 1, cpr1: int = 1, cpr2: int = 0, fp: int = 1,
    extension: int = 0, ases: int = 0, flags1: int = 1, flags2: int = 0,
) -> bytes:
    return struct.pack(
        ">H6B4I", version, level, revision, gpr, cpr1, cpr2, fp,
        extension, ases, flags1, flags2,
    )


def mips_image(
    records: tuple[bytes, ...] = (), *, typed_sections: bool = False,
) -> bytes:
    segments = [(1, 0, 0x10000, 0x10000, 0x1004, 0x1104, 5, 0x1000)]
    sections = [(0,) * 10] if typed_sections else None
    payloads = []
    for index, record in enumerate(records):
        offset = 0x1200 + index * 0x40
        payloads.append((offset, record))
        if sections is not None:
            # No name table or conventional section name is needed: sh_type
            # identifies the ABI record independently of names.
            sections.append(
                (0, 0x7000002A, 2, 0, offset, len(record), 0, 0, 8, 24)
            )
        else:
            segments.append(
                (0x70000003, offset, 0, 0, len(record), len(record), 4, 8)
            )
    return image(
        machine=8, flags=0x70001007, segments=segments, size=0x2000,
        sections=sections, payloads=tuple(payloads),
    )


class StaticElfPreflight(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.root = Path(tempfile.mkdtemp(prefix="ffw-u02-elf-"))
        cls.sequence = 0

    def file(self, raw: bytes) -> Path:
        type(self).sequence += 1
        path = self.root / ("case-%05d.elf" % self.sequence)
        path.write_bytes(raw)
        return path

    def inspect(self, raw: bytes, isa: str = "ppc32-be") -> dict:
        with self.file(raw).open("rb") as handle:
            return elf.validate_elf_artifact(handle.fileno(), len(raw), isa)

    def refused(self, raw: bytes, code: str, isa: str = "ppc32-be") -> None:
        with self.assertRaises(PackageError) as caught:
            self.inspect(raw, isa)
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(str(caught.exception), code)

    def test_literal_ppc_header_and_program_table_positive(self) -> None:
        # Independently written 52-byte ELF header and 32-byte PT_LOAD.
        prefix = bytes.fromhex(
            "7f454c46010201000000000000000000"
            "0002 0014 00000001 00011000 00000034 00000000 00000000"
            "0034 0020 0001 0000 0000 0000"
            "00000001 00000000 00010000 00010000"
            "00001004 00001104 00000005 00001000"
        )
        self.assertEqual(len(prefix), 84)
        raw = prefix + bytes(0x1000 - len(prefix)) + bytes.fromhex("48000000")
        result = self.inspect(raw)
        self.assertEqual(result["profile"], "ffw.static-elf.v1")
        self.assertEqual(result["status"], "checked")
        self.assertEqual(result["entry_point"], 0x11000)
        self.assertEqual(result["program_headers"], 1)
        self.assertEqual(result["load_segments"], 1)
        self.assertEqual(result["declared_load_memory_bytes"], 0x1104)
        self.assertEqual(result["mips_abi_flags"], "not_applicable")
        self.assertEqual(result["runtime_compatibility"], "not_evaluated")

    def test_explicit_mips_o32_header_and_benign_code_flags(self) -> None:
        for flags in range(8):
            with self.subTest(code_flags=flags):
                result = self.inspect(
                    image(machine=8, flags=0x70001000 | flags), "mips32r2-be",
                )
                self.assertEqual(result["mips_abi_flags"], "absent")
                self.assertEqual(result["isa_revision_evidence"], "elf_header_only")
                self.assertEqual(result["runtime_compatibility"], "not_evaluated")

    def test_multiple_loads_bss_and_rwx_have_no_unrequested_policy(self) -> None:
        result = self.inspect(image(
            segments=[
                (1, 0, 0x10000, 0, 0x1004, 0x1104, 7, 0x1000),
                (1, 0x1004, 0x20004, 0, 32, 64, 6, 0x1000),
            ],
            size=0x1024,
        ))
        self.assertEqual(result["load_segments"], 2)
        self.assertEqual(result["declared_load_memory_bytes"], 0x1104 + 64)

    def test_linux_osabi_and_no_alignment_values_are_supported(self) -> None:
        self.inspect(changed(image(), 7, "B", 3))
        for alignment in (0, 1):
            self.inspect(changed(image(), 52 + 28, "I", alignment))

    def test_offset_and_descriptor_ownership_preserved_on_success_and_error(self) -> None:
        for raw, isa in ((image(), "ppc32-be"), (image(), "mips32r2-be")):
            with self.subTest(isa=isa), self.file(raw).open("rb") as handle:
                os.lseek(handle.fileno(), 123, os.SEEK_SET)
                try:
                    elf.validate_elf_artifact(handle.fileno(), len(raw), isa)
                except PackageError as error:
                    self.assertEqual(error.code, "elf_target_mismatch")
                self.assertEqual(os.lseek(handle.fileno(), 0, os.SEEK_CUR), 123)
                self.assertEqual(os.fstat(handle.fileno()).st_size, len(raw))

    def test_invalid_file_size_is_bounded_before_reading(self) -> None:
        with mock.patch.object(elf.os, "pread") as read:
            for size in (-1, 0, 51, True, 1 << 32):
                with self.subTest(size=size), self.assertRaises(PackageError) as caught:
                    elf.validate_elf_artifact(-1, size, "ppc32-be")
                self.assertEqual(caught.exception.code, "elf_header")
            read.assert_not_called()
        self.refused(b"\x7fELF" + bytes(47), "elf_header")

    def test_bad_magic_class_endianness_and_versions(self) -> None:
        for offset, format_, value, code in (
            (0, "B", 0, "elf_bad_magic"),
            (4, "B", 0, "elf_class"),
            (4, "B", 2, "elf_class"),
            (5, "B", 1, "elf_byte_order"),
            (6, "B", 0, "elf_version"),
            (20, "I", 2, "elf_version"),
            (40, "H", 51, "elf_header"),
        ):
            with self.subTest(offset=offset, value=value):
                self.refused(changed(image(), offset, format_, value), code)

    def test_objects_shared_objects_static_pie_and_cores_refused(self) -> None:
        for kind in (0, 1, 3, 4):
            self.refused(changed(image(), 16, "H", kind), "elf_type")

    def test_manifest_target_and_machine_must_agree(self) -> None:
        self.refused(image(machine=8, flags=0x70001000), "elf_target_mismatch")
        self.refused(image(), "elf_target_mismatch", "mips32r2-be")
        self.refused(image(machine=21), "elf_target_mismatch")
        self.refused(image(), "elf_target_mismatch", "unknown-target")

    def test_non_linux_abi_or_ppc_special_flags_refused(self) -> None:
        for offset, format_, value in (
            (7, "B", 9), (8, "B", 1), (36, "I", 0x80000000),
            (36, "I", 0x00010000), (36, "I", 1),
        ):
            self.refused(changed(image(), offset, format_, value), "elf_abi")

    def test_mips_wrong_arch_abi_machine_ase_and_special_flags_refused(self) -> None:
        for flags in (
            0x50001000, 0x80001000, 0x90001000, 0x70000000,
            0x70002000, 0x70003000, 0x70001020, 0x70001040,
            0x70001100, 0x70001200, 0x70001400, 0x70001008,
            0x72001000, 0x74001000, 0x78001000, 0x708B1000,
        ):
            with self.subTest(flags=hex(flags)):
                self.refused(image(machine=8, flags=flags), "elf_abi", "mips32r2-be")

    def test_program_header_table_bounds_and_extended_counts(self) -> None:
        for offset, format_, value in (
            (28, "I", 0), (28, "I", 51), (28, "I", 0xFFFFFFFF),
            (28, "I", 0x1004 - 31), (42, "H", 31), (42, "H", 33),
            (44, "H", 0), (44, "H", 1025), (44, "H", 0xFFFF),
        ):
            with self.subTest(offset=offset, value=value):
                self.refused(
                    changed(image(), offset, format_, value), "elf_program_headers",
                )

    def test_exact_program_header_limit_reads_only_bounded_metadata(self) -> None:
        raw = image(
            segments=[
                (1, 0x10000, 0x10000, 0, 4, 4, 5, 0x1000),
                *[(0,) * 8 for _ in range(1023)],
            ],
            entry=0x10000, size=0x10004,
        )
        real_read = os.pread
        with mock.patch.object(elf.os, "pread", wraps=real_read) as read:
            result = self.inspect(raw)
        self.assertEqual(result["program_headers"], 1024)
        self.assertLessEqual(max(call.args[1] for call in read.call_args_list), 32768)
        self.assertEqual(sum(call.args[1] for call in read.call_args_list), 52 + 32768)

    def test_null_program_headers_ignore_unspecified_fields(self) -> None:
        self.inspect(image(segments=[
            (0, *([0xFFFFFFFF] * 7)),
            (1, 0, 0x10000, 0, 0x1004, 0x1104, 5, 0x1000),
        ]))

    def test_dynamic_program_headers_are_refused_even_if_empty(self) -> None:
        for kind in (2, 3):
            raw = image(segments=[
                (1, 0, 0x10000, 0, 0x1004, 0x1104, 5, 0x1000),
                (kind, 0, 0, 0, 0, 0, 0, 0),
            ])
            self.refused(raw, "elf_dynamic")

    def test_segment_file_and_virtual_spans_cannot_overflow(self) -> None:
        for offset, value in (
            (52 + 4, 0x1005),
            (52 + 16, 0x1005),
            (52 + 20, 0x1003),
            (52 + 8, 0xFFFFF000),
            (52 + 20, 0xFFFFFFFF),
        ):
            self.refused(changed(image(), offset, "I", value), "elf_segment_bounds")

    def test_zero_length_segment_past_file_end_is_not_valid(self) -> None:
        raw = image(segments=[
            (1, 0, 0x10000, 0, 0x1004, 0x1104, 5, 0x1000),
            (4, 0x1005, 0, 0, 0, 0, 0, 0),
        ])
        self.refused(raw, "elf_segment_bounds")

    def test_alignment_must_be_power_of_two_and_congruent(self) -> None:
        self.refused(changed(image(), 52 + 28, "I", 3), "elf_segment_alignment")
        self.refused(changed(image(), 52 + 8, "I", 0x10001), "elf_segment_alignment")

    def test_entry_must_be_an_aligned_file_backed_executable_instruction(self) -> None:
        for entry in (0xFFFF, 0x10001, 0x11004, 0x11100, 0x12000):
            with self.subTest(entry=hex(entry)):
                self.refused(image(entry=entry), "elf_entry_point")
        self.refused(changed(image(), 52 + 24, "I", 6), "elf_entry_point")
        self.refused(changed(image(), 52 + 16, "I", 0x1003), "elf_entry_point")
        self.refused(image(segments=[(0,) * 8]), "elf_entry_point")

    def test_overlapping_load_memory_and_descending_load_order_refused(self) -> None:
        self.refused(image(segments=[
            (1, 0, 0x10000, 0, 0x1004, 0x1104, 5, 1),
            (1, 0, 0x11000, 0, 4, 4, 4, 1),
        ]), "elf_load_overlap")
        self.refused(image(segments=[
            (1, 0, 0x10000, 0, 0x1004, 0x1104, 5, 1),
            (1, 0, 0x8000, 0, 4, 4, 4, 1),
        ]), "elf_load_order")

    def test_empty_load_and_gnu_stack_do_not_invent_entry_bytes(self) -> None:
        result = self.inspect(image(segments=[
            (1, 0, 0x10000, 0, 0x1004, 0x1104, 5, 1),
            (1, 0, 0x20000, 0, 0, 0, 0, 0),
            (0x6474E551, 0, 0, 0, 0, 0, 6, 16),
        ]))
        self.assertEqual(result["declared_load_memory_bytes"], 0x1104)

    def test_mips_program_abi_record_and_soft_float_record_positive(self) -> None:
        for record in (
            abi_record(), abi_record(cpr1=0, fp=3, flags1=0),
        ):
            result = self.inspect(mips_image((record,)), "mips32r2-be")
            self.assertEqual(result["mips_abi_flags"], "present_consistent")
            self.assertEqual(result["isa_revision_evidence"], "mips_abiflags_v0")
            self.assertEqual(result["runtime_compatibility"], "not_evaluated")

    def test_mips_revision_extensions_and_unknown_abi_fields_refused(self) -> None:
        for fields in (
            {"version": 1}, {"level": 64}, {"revision": 3}, {"revision": 5},
            {"gpr": 2}, {"cpr1": 3}, {"cpr2": 1}, {"fp": 8},
            {"extension": 1}, {"ases": 1}, {"flags1": 2}, {"flags2": 1},
        ):
            with self.subTest(fields=fields):
                self.refused(
                    mips_image((abi_record(**fields),)),
                    "elf_mips_abiflags", "mips32r2-be",
                )

    def test_mips_abi_record_length_is_exact(self) -> None:
        for record in (b"", abi_record()[:-1], abi_record() + b"\0"):
            self.refused(
                mips_image((record,)), "elf_mips_abiflags", "mips32r2-be",
            )

    def test_identical_mips_program_records_allowed_conflicting_ones_refused(self) -> None:
        self.inspect(mips_image((abi_record(), abi_record())), "mips32r2-be")
        self.refused(
            mips_image((abi_record(), abi_record(cpr1=0, fp=3, flags1=0))),
            "elf_mips_conflict", "mips32r2-be",
        )

    def test_typed_mips_section_is_read_without_name_table(self) -> None:
        result = self.inspect(
            mips_image((abi_record(),), typed_sections=True), "mips32r2-be",
        )
        self.assertEqual(result["mips_abi_flags"], "present_consistent")
        self.refused(
            mips_image((abi_record(revision=5),), typed_sections=True),
            "elf_mips_abiflags", "mips32r2-be",
        )

    def test_mips_program_and_section_metadata_must_agree(self) -> None:
        def combined(second: bytes) -> bytes:
            return image(
                machine=8, flags=0x70001000, size=0x2000,
                segments=[
                    (1, 0, 0x10000, 0, 0x1004, 0x1104, 5, 0x1000),
                    (0x70000003, 0x1200, 0, 0, 24, 24, 4, 8),
                ],
                sections=[
                    (0,) * 10,
                    (0, 0x7000002A, 2, 0, 0x1240, 24, 0, 0, 8, 24),
                ],
                payloads=((0x1200, abi_record()), (0x1240, second)),
            )
        self.inspect(combined(abi_record()), "mips32r2-be")
        self.refused(
            combined(abi_record(cpr1=0, fp=3, flags1=0)),
            "elf_mips_conflict", "mips32r2-be",
        )

    def test_compressed_mips_abi_section_is_outside_profile(self) -> None:
        raw = mips_image((abi_record(),), typed_sections=True)
        raw = changed(raw, 0x1800 + 40 + 8, "I", 0x802)
        self.refused(raw, "elf_mips_abiflags", "mips32r2-be")

    def test_malformed_or_extended_section_tables_refused(self) -> None:
        raw = image(size=0x2000, sections=[(0,) * 10])
        for offset, format_, value in (
            (32, "I", 51), (32, "I", 0xFFFFFFFF),
            (32, "I", 0x2000 - 39), (46, "H", 39),
            (48, "H", 0), (48, "H", 4097),
            (50, "H", 1), (50, "H", 0xFFFF),
        ):
            with self.subTest(offset=offset, value=value):
                self.refused(changed(raw, offset, format_, value), "elf_section_headers")
        self.refused(changed(raw, 0x1800 + 4, "I", 1), "elf_section_headers")
        for offset, value in ((46, 39), (48, 1), (50, 1)):
            self.refused(changed(image(), offset, "H", value), "elf_section_headers")

    def test_exact_section_limit_and_absent_sections(self) -> None:
        raw = image(
            size=0x2000 + 4096 * 40,
            sections=[(0,) * 10 for _ in range(4096)],
            section_offset=0x2000,
        )
        real_read = os.pread
        with mock.patch.object(elf.os, "pread", wraps=real_read) as read:
            self.inspect(raw)
        self.assertLessEqual(max(call.args[1] for call in read.call_args_list), 4096 * 40)
        self.inspect(changed(image(), 46, "H", 40))

    def test_nobits_section_has_no_file_payload_but_regular_sections_do(self) -> None:
        sections = [(0,) * 10, (0, 8, 3, 0, 0xFFFFFFFF, 100, 0, 0, 1, 0)]
        self.inspect(image(size=0x2000, sections=sections))
        sections[1] = (0, 1, 3, 0, 0xFFFFFFFF, 100, 0, 0, 1, 0)
        self.refused(image(size=0x2000, sections=sections), "elf_section_bounds")

    def test_wrong_declared_size_and_special_descriptors_never_read(self) -> None:
        with self.file(image()).open("rb") as handle:
            with self.assertRaises(PackageError) as caught:
                elf.validate_elf_artifact(handle.fileno(), 0x1005, "ppc32-be")
            self.assertEqual(caught.exception.code, "elf_input")
        read_fd, write_fd = os.pipe()
        try:
            with mock.patch.object(elf.os, "pread") as read:
                with self.assertRaises(PackageError) as caught:
                    elf.validate_elf_artifact(read_fd, 52, "ppc32-be")
                self.assertEqual(caught.exception.code, "elf_input")
                read.assert_not_called()
        finally:
            os.close(read_fd)
            os.close(write_fd)

    def test_short_reads_complete_without_advancing_descriptor(self) -> None:
        real_read = os.pread

        def limited(fd: int, count: int, offset: int) -> bytes:
            return real_read(fd, min(3, count), offset)

        with mock.patch.object(elf.os, "pread", side_effect=limited):
            self.inspect(image())

    def test_premature_eof_and_os_errors_are_named_and_redacted(self) -> None:
        with mock.patch.object(elf.os, "pread", return_value=b""):
            self.refused(image(), "elf_truncated")
        with mock.patch.object(elf.os, "pread", side_effect=OSError("private/path/value")):
            self.refused(image(), "elf_io")
        with self.assertRaises(PackageError) as caught:
            elf.validate_elf_artifact(-1, 52, "ppc32-be")
        self.assertEqual(str(caught.exception), "elf_io")

    def test_descriptor_mutation_during_preflight_cannot_report_success(self) -> None:
        raw = image()
        with self.file(raw).open("rb") as handle:
            before = os.fstat(handle.fileno())
            fields = {
                name: getattr(before, name) for name in (
                    "st_dev", "st_ino", "st_size", "st_mtime_ns",
                    "st_ctime_ns", "st_mode", "st_nlink",
                )
            }
            fields["st_mtime_ns"] += 1
            after = SimpleNamespace(**fields)
            with mock.patch.object(elf.os, "fstat", side_effect=(before, after)):
                with self.assertRaises(PackageError) as caught:
                    elf.validate_elf_artifact(handle.fileno(), len(raw), "ppc32-be")
            self.assertEqual(caught.exception.code, "elf_changed")


    def test_load_mapping_page_applies_even_when_p_align_is_zero_or_one(self) -> None:
        for alignment in (0, 1):
            self.refused(image(segments=[
                (1, 0, 0x10004, 0, 0x1004, 0x1104, 5, alignment),
            ]), "elf_segment_alignment")
            result = self.inspect(image(segments=[
                (1, 4, 0x10004, 0, 0x1000, 0x1104, 5, alignment),
            ]))
            self.assertEqual(result["mapping_page_bytes"], 4096)

    def test_reserved_shlib_segment_is_not_a_static_executable(self) -> None:
        self.refused(image(segments=[
            (1, 0, 0x10000, 0, 0x1004, 0x1104, 5, 0x1000),
            (5, 0, 0, 0, 0, 0, 0, 0),
        ]), "elf_segment_type")

    def test_valid_program_header_descriptor_precedes_and_maps_to_load(self) -> None:
        result = self.inspect(image(segments=[
            (6, 52, 0x10034, 0, 64, 64, 4, 4),
            (1, 0, 0x10000, 0, 0x1004, 0x1104, 5, 0x1000),
        ]))
        self.assertEqual(result["program_headers"], 2)

    def test_program_header_descriptor_bounds_order_duplicates_and_mapping(self) -> None:
        valid = [
            (6, 52, 0x10034, 0, 64, 64, 4, 4),
            (1, 0, 0x10000, 0, 0x1004, 0x1104, 5, 0x1000),
        ]
        for descriptor in (
            (6, 56, 0x10038, 0, 64, 64, 4, 4),
            (6, 52, 0x10034, 0, 63, 63, 4, 4),
            (6, 52, 0x10034, 0, 64, 65, 4, 4),
            (6, 52, 0x20034, 0, 64, 64, 4, 4),
            (6, 52, 0x10038, 0, 64, 64, 4, 4),
            (6, 52, 0xFFFFFFF0, 0, 64, 64, 4, 4),
        ):
            with self.subTest(descriptor=descriptor):
                self.refused(image(segments=[descriptor, valid[1]]), "elf_phdr")
        self.refused(image(segments=list(reversed(valid))), "elf_phdr")
        self.refused(image(segments=[
            (6, 52, 0x10034, 0, 96, 96, 4, 4),
            (6, 52, 0x10034, 0, 96, 96, 4, 4),
            valid[1],
        ]), "elf_phdr")
        self.refused(image(segments=[
            (6, 52, 0x10034, 0, 64, 64, 4, 3), valid[1],
        ]), "elf_segment_alignment")

    def test_static_tls_initialization_and_zero_tail_are_supported(self) -> None:
        result = self.inspect(image(segments=[
            (1, 0, 0x10000, 0, 0x1004, 0x1104, 5, 0x1000),
            # Only these four initialized bytes occupy the load image.
            # TLS's much larger zero tail is per-thread storage.
            (7, 0x1000, 0x11000, 0, 4, 0x8000, 4, 16),
        ]))
        self.assertEqual(result["declared_load_memory_bytes"], 0x1104)
        self.inspect(image(segments=[
            (1, 0, 0x10000, 0, 0x1004, 0x1104, 5, 0x1000),
            (7, 0x1004, 0x20000, 0, 0, 128, 4, 1),
        ]))

    def test_invalid_tls_templates_are_not_loadable_static_declarations(self) -> None:
        load = (1, 0, 0x10000, 0, 0x1004, 0x1104, 5, 0x1000)
        for template in (
            (7, 0x1000, 0x11000, 0, 4, 0, 4, 16),
            (7, 0x1000, 0xFFFFFFFC, 0, 4, 8, 4, 4),
            (7, 0x1000, 0x11000, 0, 4, 8, 6, 4),
            (7, 0x1000, 0x21000, 0, 4, 8, 4, 4),
            (7, 0x1000, 0x11004, 0, 4, 8, 4, 4),
        ):
            with self.subTest(template=template):
                self.refused(image(segments=[load, template]), "elf_tls")
        self.refused(image(segments=[
            load, (7, 0x1000, 0x11000, 0, 4, 8, 4, 3),
        ]), "elf_segment_alignment")
        self.refused(image(segments=[
            load, (7, 0x1000, 0x11000, 0, 4, 8, 4, 4),
            (7, 0x1000, 0x11000, 0, 4, 8, 4, 4),
        ]), "elf_tls")


    def test_byte_disjoint_loads_cannot_clobber_an_earlier_mapping_page(self) -> None:
        self.refused(image(
            segments=[
                (1, 0, 0x10000, 0, 0x84, 0x84, 5, 0x1000),
                (1, 0x1084, 0x10084, 0, 4, 4, 6, 0x1000),
            ],
            entry=0x10080, size=0x1088,
            payloads=((0x80, bytes.fromhex("48000000")),),
        ), "elf_load_page_overlap")
        # BSS's rounded final page also belongs to the first load.
        self.refused(image(
            segments=[
                (1, 0, 0x10000, 0, 0x84, 0x1001, 5, 0x1000),
                (1, 0x1084, 0x11084, 0, 4, 4, 6, 0x1000),
            ],
            entry=0x10080, size=0x1088,
        ), "elf_load_page_overlap")

    def test_distinct_and_exactly_adjacent_load_pages_remain_supported(self) -> None:
        for offset, address in ((0x1000, 0x11000), (0x1084, 0x11084)):
            result = self.inspect(image(
                segments=[
                    (1, 0, 0x10000, 0, 0x84, 0x84, 5, 0x1000),
                    (1, offset, address, 0, 4, 4, 6, 0x1000),
                ],
                entry=0x10080, size=0x1088,
                payloads=((0x80, bytes.fromhex("48000000")),),
            ))
            self.assertEqual(result["load_segments"], 2)


if __name__ == "__main__":
    unittest.main()
