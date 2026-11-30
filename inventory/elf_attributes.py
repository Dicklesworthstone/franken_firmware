"""Bounded GNU ELF object-attributes v1 parsing for image evidence.

Only explicit file-scope GNU tag 4 is interpreted. Unknown vendors and
non-file scopes remain opaque; their length envelopes must still be valid.
This reports a declaration, not executable validity or target compatibility.

Format sources (the GNU vendor uses the ARM-style OAv1 envelope):
https://sourceware.org/binutils/docs/as/GNU-Object-Attributes.html
https://github.com/ARM-software/abi-aa/blob/main/addenda32/addenda32.rst
https://gnu.googlesource.com/binutils-gdb/+/afbe444945daaf102c438da2e513109e6a6a5907/bfd/elf-attrs.c

PowerPC tag 4 includes two independent two-bit fields, FP and long double:
https://sourceware.org/legacy-ml/binutils/2016-09/msg00167.html
"""
from __future__ import annotations

MAX_ATTRIBUTE_BYTES = 64 * 1024
MAX_VENDOR_BYTES = 256
MAX_STRING_BYTES = 4096

_MESSAGES = {
    "elf_attribute_malformed": "GNU attribute metadata has an invalid encoding or length",
    "elf_attribute_unsupported": "GNU attribute metadata uses an unsupported format or value",
    "elf_attribute_conflict": "GNU file-level floating-point declarations disagree",
    "elf_attribute_too_large": "GNU attribute metadata exceeds the parser limits",
}


class ElfAttributeError(Exception):
    """A stable refusal whose message never includes image data or caller values."""

    def __init__(self, code):
        self.code = code
        self.message = _MESSAGES[code]
        super().__init__(self.message)


class _Reader:
    def __init__(self, data, start, end, endianness):
        self.data, self.pos, self.end, self.endianness = data, start, end, endianness

    def u32(self):
        if self.end - self.pos < 4:
            raise ElfAttributeError("elf_attribute_malformed")
        value = int.from_bytes(self.data[self.pos:self.pos + 4], self.endianness)
        self.pos += 4
        return value

    def uleb32(self):
        # ULEB128 has no byte-order dependence. Accept non-minimal encodings,
        # which the format does not prohibit, but never more than 32 value bits.
        value = 0
        for shift in (0, 7, 14, 21, 28):
            if self.pos == self.end:
                raise ElfAttributeError("elf_attribute_malformed")
            byte = self.data[self.pos]
            self.pos += 1
            if shift == 28 and byte & 0xF0:
                raise ElfAttributeError("elf_attribute_malformed")
            value |= (byte & 0x7F) << shift
            if not byte & 0x80:
                return value
        raise ElfAttributeError("elf_attribute_malformed")

    def ntbs(self, limit):
        # Search only this scope, not the next subsection or vendor payload.
        stop = self.data.find(b"\0", self.pos, min(self.end, self.pos + limit + 1))
        if stop == -1:
            code = "elf_attribute_too_large" if self.end - self.pos > limit else "elf_attribute_malformed"
            raise ElfAttributeError(code)
        value = self.data[self.pos:stop]
        self.pos = stop + 1
        return value

    def span(self, start, length):
        """Consume a child whose declared length includes its prefix fields."""
        if length < self.pos - start or length > self.end - start:
            raise ElfAttributeError("elf_attribute_malformed")
        end = start + length
        child = _Reader(self.data, self.pos, end, self.endianness)
        self.pos = end
        return child


def _float_name(value, machine):
    if machine == 8:  # EM_MIPS: 0 means no dependence on the FP calling ABI.
        if value > 7:
            raise ElfAttributeError("elf_attribute_unsupported")
        return None if value == 0 else "soft" if value == 3 else "hard"
    # EM_PPC/EM_PPC64: low two bits are FP; next two are long-double ABI.
    # Higher bits are not defined by the supported tag version. Do not silently
    # accept them just because the low two bits happen to be familiar.
    if value > 15:
        raise ElfAttributeError("elf_attribute_unsupported")
    fp = value & 3
    return None if fp == 0 else "soft" if fp == 2 else "hard"


def gnu_float_abi(data, endianness, machine):
    """Return (float_abi, raw_tag4) from one OAv1 attributes section.

    endianness is "little" or "big"; machine is ELF EM_MIPS (8), EM_PPC
    (20), or EM_PPC64 (21). The coarse ABI is "hard", "soft", or None.
    An absent tag has raw value None; explicit zero, or PowerPC's
    long-double-only values, retain their raw value while leaving the coarse
    FP ABI unknown. No encoding here establishes softfp.

    All file-scope tag-4 declarations must agree exactly, including PowerPC
    precision/long-double bits. Equal duplicates are accepted. This parses one
    object, so it does not merge different ABIs using a linker's rules.
    Section/symbol scopes and unknown vendor payloads are skipped by their
    validated spans, never treated as file-level facts. GNU file attributes
    use odd tags for NTBS strings and even tags for ULEB32 values, except tag
    32 (compatibility), which contains both an integer and a string.

    Raises ElfAttributeError on malformed, conflicting, oversized, or
    unsupported input. The caller must also reconcile this declaration with
    the ELF header and any .MIPS.abiflags record before using it as evidence.
    """
    if endianness not in ("little", "big") or type(machine) is not int or machine not in (8, 20, 21):
        raise ElfAttributeError("elf_attribute_unsupported")
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise ElfAttributeError("elf_attribute_malformed")
    try:
        length = data.nbytes if isinstance(data, memoryview) else len(data)
        if length > MAX_ATTRIBUTE_BYTES:
            raise ElfAttributeError("elf_attribute_too_large")
        data = bytes(data)
    except (ValueError, TypeError):
        raise ElfAttributeError("elf_attribute_malformed") from None
    if not data:
        raise ElfAttributeError("elf_attribute_malformed")
    if data[0] != ord("A"):
        raise ElfAttributeError("elf_attribute_unsupported")
    section = _Reader(data, 1, len(data), endianness)
    raw = None
    while section.pos < section.end:
        start = section.pos
        vendor = section.span(start, section.u32())
        name = vendor.ntbs(MAX_VENDOR_BYTES)
        if name != b"gnu":
            continue
        while vendor.pos < vendor.end:
            start = vendor.pos
            scope = vendor.uleb32()
            attributes = vendor.span(start, vendor.u32())
            if scope != 1:  # Tag_Section=2, Tag_Symbol=3, or an unknown scope.
                continue
            while attributes.pos < attributes.end:
                tag = attributes.uleb32()
                if tag == 32:
                    attributes.uleb32()
                    attributes.ntbs(MAX_STRING_BYTES)
                elif tag & 1:
                    attributes.ntbs(MAX_STRING_BYTES)
                else:
                    value = attributes.uleb32()
                    if tag == 4:
                        _float_name(value, machine)  # Validate before any claim.
                        if raw is not None and value != raw:
                            raise ElfAttributeError("elf_attribute_conflict")
                        raw = value
    return (_float_name(raw, machine), raw) if raw is not None else (None, None)
