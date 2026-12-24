"""Tests for lib.cuckoo.common.dotnet_utils."""

import os
import struct
from unittest.mock import MagicMock, patch

import pefile

from lib.cuckoo.common.dotnet_utils import (
    _get_bsjb_metadata_size,
    _is_memory_mapped_pe,
    dotnet_user_strings,
    rebuild_dotnet_pe,
)


def _make_test_pe(include_bsjb: bool = True, include_cor20: bool = True) -> bytes:
    """Build a minimal synthetic PE32 with BSJB metadata and optional COR20 header."""
    # DOS Header
    dos_header = bytearray(128)
    dos_header[0:2] = b"MZ"
    struct.pack_into("<I", dos_header, 60, 0x80)

    # NT Signature
    nt_sig = b"PE\x00\x00"

    # File Header: Machine=0x14c, NumSections=1, SizeOptHeader=224, Char=0x102
    file_header = struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, 224, 0x102)

    # Optional Header: 96 bytes fields + 128 bytes data directories = 224 bytes
    # Format: HBBIIIIIIIIIHHHHHHIIIIHHIIIIII
    opt_header_fields = struct.pack(
        "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
        0x10B,    # Magic (PE32)
        1,        # MajorLinkerVersion
        0,        # MinorLinkerVersion
        0x1000,   # SizeOfCode
        0x1000,   # SizeOfInitializedData
        0,        # SizeOfUninitializedData
        0x1000,   # AddressOfEntryPoint
        0x1000,   # BaseOfCode
        0x2000,   # BaseOfData
        0x400000, # ImageBase
        0x1000,   # SectionAlignment
        0x200,    # FileAlignment (initial non-aligned)
        4,        # MajorOperatingSystemVersion
        0,        # MinorOperatingSystemVersion
        0,        # MajorImageVersion
        0,        # MinorImageVersion
        4,        # MajorSubsystemVersion
        0,        # MinorSubsystemVersion
        0,        # Reserved1
        0x3000,   # SizeOfImage
        0x200,    # SizeOfHeaders
        0,        # CheckSum
        3,        # Subsystem (Windows CUI)
        0,        # DllCharacteristics
        0x100000, # SizeOfStackReserve
        0x1000,   # SizeOfStackCommit
        0x100000, # SizeOfHeapReserve
        0x1000,   # SizeOfHeapCommit
        0,        # LoaderFlags
        16,       # NumberOfRvaAndSizes
    )

    data_dirs = bytearray(16 * 8)
    opt_header = opt_header_fields + data_dirs

    # Section Header: 40 bytes
    sec_name = b".text\x00\x00\x00"
    sec_header = struct.pack("<8sIIIIIIHHI", sec_name, 0x1000, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)

    headers = dos_header + nt_sig + file_header + opt_header + sec_header
    headers = headers.ljust(0x1000, b"\x00")

    body = bytearray(0x1000)

    if include_bsjb:
        vstr = b"v4.0.30319\x00\x00"
        vlen = len(vstr)
        streams = bytearray()
        # Stream 1: offset=0x40, size=0x100, name="#~"
        streams += struct.pack("<II", 0x40, 0x100) + b"#~\x00\x00"
        # Stream 2: offset=0x140, size=0x200, name="#Strings"
        streams += struct.pack("<II", 0x140, 0x200) + b"#Strings\x00\x00\x00\x00"

        bsjb = b"BSJB" + struct.pack("<HHII", 1, 1, 0, vlen) + vstr + struct.pack("<HH", 0, 2) + streams
        bsjb_offset_in_sec = 0x200  # RVA = 0x1200
        body[bsjb_offset_in_sec : bsjb_offset_in_sec + len(bsjb)] = bsjb

        if include_cor20:
            metadata_rva = 0x1000 + bsjb_offset_in_sec
            cor20 = struct.pack("<IHHIIII", 0x48, 2, 5, metadata_rva, 0x340, 1, 0) + (b"\x00" * 48)
            body[0x100 : 0x100 + 72] = cor20

    return bytes(headers + body)


def test_get_bsjb_metadata_size():
    data = _make_test_pe(include_bsjb=True, include_cor20=True)
    bsjb_offset = data.find(b"BSJB")
    assert bsjb_offset != -1
    size = _get_bsjb_metadata_size(data, bsjb_offset)
    assert size == 0x340  # 0x140 + 0x200


def test_get_bsjb_metadata_size_truncated():
    assert _get_bsjb_metadata_size(b"BSJB\x01\x00", 0) == 0


def test_rebuild_dotnet_pe_with_existing_cor20():
    raw = _make_test_pe(include_bsjb=True, include_cor20=True)
    pe_orig = pefile.PE(data=raw)
    assert pe_orig.OPTIONAL_HEADER.DATA_DIRECTORY[14].VirtualAddress == 0

    rebuilt = rebuild_dotnet_pe(raw)
    assert rebuilt != raw

    pe = pefile.PE(data=rebuilt)
    cor20_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
    assert cor20_dir.VirtualAddress == 0x1100
    assert cor20_dir.Size == 0x48

    # Verify section alignment was fixed
    sec = pe.sections[0]
    assert sec.PointerToRawData == sec.VirtualAddress
    assert sec.SizeOfRawData == 0x1000
    assert pe.OPTIONAL_HEADER.FileAlignment == pe.OPTIONAL_HEADER.SectionAlignment


def test_rebuild_dotnet_pe_synthesizes_cor20():
    raw = _make_test_pe(include_bsjb=True, include_cor20=False)
    pe_orig = pefile.PE(data=raw)
    assert pe_orig.OPTIONAL_HEADER.DATA_DIRECTORY[14].VirtualAddress == 0

    rebuilt = rebuild_dotnet_pe(raw)
    assert rebuilt != raw

    pe = pefile.PE(data=rebuilt)
    cor20_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
    assert cor20_dir.VirtualAddress != 0
    assert cor20_dir.Size == 0x48

    # Verify synthesized COR20 header content
    cor20_bytes = rebuilt[cor20_dir.VirtualAddress : cor20_dir.VirtualAddress + 0x48]
    cb, major, minor, meta_rva, meta_size, flags, entry_token = struct.unpack_from("<IHHIIII", cor20_bytes, 0)
    assert cb == 0x48
    assert major == 2
    assert minor == 5
    assert meta_rva == 0x1200
    assert meta_size == 0x340
    assert flags == 1


def test_rebuild_dotnet_pe_non_pe():
    data = b"not a pe file at all"
    assert rebuild_dotnet_pe(data) == data


def test_rebuild_dotnet_pe_no_bsjb():
    raw = _make_test_pe(include_bsjb=False, include_cor20=False)
    rebuilt = rebuild_dotnet_pe(raw)
    pe = pefile.PE(data=rebuilt)
    assert pe.OPTIONAL_HEADER.DATA_DIRECTORY[14].VirtualAddress == 0
    assert pe.OPTIONAL_HEADER.DATA_DIRECTORY[14].Size == 0


def test_dotnet_user_strings_empty():
    assert dotnet_user_strings(data=b"") == []


def test_rebuild_dotnet_pe_preserves_valid_file_aligned_pe():
    """An already valid file-aligned .NET PE must not be rewritten or corrupted."""
    dos_header = bytearray(128)
    dos_header[0:2] = b"MZ"
    struct.pack_into("<I", dos_header, 60, 0x80)
    nt_sig = b"PE\x00\x00"
    file_header = struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, 224, 0x102)
    opt_fields = struct.pack(
        "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
        0x10B, 1, 0, 0x400, 0, 0, 0x2000, 0x2000, 0x3000, 0x400000,
        0x1000, 0x200, 4, 0, 0, 0, 4, 0, 0, 0x3000, 0x200, 0, 3, 0,
        0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
    )
    data_dirs = bytearray(16 * 8)
    # Valid COM descriptor at RVA 0x2008 (file offset 0x208), size 0x48
    struct.pack_into("<II", data_dirs, 14 * 8, 0x2008, 0x48)
    sec_header = struct.pack("<8sIIIIIIHHI", b".text\x00\x00\x00", 0x400, 0x2000, 0x400, 0x200, 0, 0, 0, 0, 0x60000020)
    headers = (dos_header + nt_sig + file_header + opt_fields + data_dirs + sec_header).ljust(0x200, b"\x00")
    body = bytearray(0x400)
    # Non-zero code at start of section, COR20 at 0x8 (RVA 0x2008), BSJB at 0x100 (RVA 0x2100)
    body[0:8] = b"\x90" * 8
    body[0x8 : 0x8 + 72] = struct.pack("<IHHIIII", 0x48, 2, 5, 0x2100, 0x100, 1, 0) + (b"\x00" * 48)
    body[0x100:0x104] = b"BSJB"
    raw = bytes(headers + body)

    assert rebuild_dotnet_pe(raw) == raw


def test_rebuild_dotnet_pe_does_not_overwrite_pe_headers():
    """Synthesized COR20 must never be written inside the DOS/PE/section header region."""
    raw = bytearray(_make_test_pe(include_bsjb=True, include_cor20=False))
    # Fill section padding before BSJB with non-zero bytes so only header zeros exist below 0x200.
    bsjb_offset = raw.find(b"BSJB")
    raw[0x200:bsjb_offset] = b"\x90" * (bsjb_offset - 0x200)
    # Keep zero padding in DOS header (offset 0x40..0x80) and data directories — must never be touched.
    orig_headers = bytes(raw[:0x200])

    rebuilt = rebuild_dotnet_pe(bytes(raw))
    assert rebuilt[:0x200] == orig_headers


def test_rebuild_dotnet_pe_invalid_section_alignment():
    """Zero or non-power-of-two SectionAlignment must return data unchanged."""
    raw = bytearray(_make_test_pe(include_bsjb=True, include_cor20=False))
    pe = pefile.PE(data=bytes(raw))
    opt_off = pe.OPTIONAL_HEADER.get_file_offset()
    pe.close()
    # Set SectionAlignment (offset 32 in OptionalHeader) to 0
    struct.pack_into("<I", raw, opt_off + 32, 0)
    assert rebuild_dotnet_pe(bytes(raw)) == bytes(raw)


def test_rebuild_dotnet_pe_does_not_synthesize_cor20_in_unmapped_gap():
    """Synthesized COR20 must never be placed in the unmapped [headers_end:first_va] gap."""
    raw = bytearray(_make_test_pe(include_bsjb=True, include_cor20=False))
    bsjb_offset = raw.find(b"BSJB")
    assert bsjb_offset == 0x1200
    # Keep [0x200:0x1000] zero-padded (memory-mapped gap), but fill [0x1000:bsjb_offset]
    # with non-zero bytes so no 72-byte zero block exists inside the mapped section before BSJB.
    raw[0x1000:bsjb_offset] = b"\x90" * (bsjb_offset - 0x1000)

    rebuilt = rebuild_dotnet_pe(bytes(raw))
    # Unmapped gap must remain untouched (all zeros)
    assert rebuilt[0x200:0x1000] == b"\x00" * 0xE00
    pe = pefile.PE(data=rebuilt)
    assert pe.OPTIONAL_HEADER.DATA_DIRECTORY[14].VirtualAddress == 0
    assert pe.OPTIONAL_HEADER.DATA_DIRECTORY[14].Size == 0
    pe.close()


def test_is_memory_mapped_pe_false_for_file_aligned_zero_padded_first_section():
    """File-aligned PE with zero-padded first section and no COM descriptor must not be treated as memory-mapped."""
    dos_header = bytearray(128)
    dos_header[0:2] = b"MZ"
    struct.pack_into("<I", dos_header, 60, 0x80)
    nt_sig = b"PE\x00\x00"
    file_header = struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, 224, 0x102)
    opt_fields = struct.pack(
        "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
        0x10B, 1, 0, 0x1000, 0, 0, 0x1000, 0x1000, 0x2000, 0x400000,
        0x1000, 0x200, 4, 0, 0, 0, 4, 0, 0, 0x2000, 0x200, 0, 3, 0,
        0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
    )
    data_dirs = bytearray(16 * 8)  # Missing/zeroed COM descriptor
    sec_header = struct.pack("<8sIIIIIIHHI", b".text\x00\x00\x00", 0x1000, 0x1000, 0x1000, 0x200, 0, 0, 0, 0, 0x60000020)
    headers = (dos_header + nt_sig + file_header + opt_fields + data_dirs + sec_header).ljust(0x200, b"\x00")
    # First 0xE00 bytes of section (file offsets 0x200..0x1000) are zeros; code starts at 0x1000
    body = bytearray(0x1000)
    body[0xE00:0xE10] = b"\x90" * 16
    raw = bytes(headers + body)  # len == 0x1200 == raw_end < virtual_end (0x2000)

    pe = pefile.PE(data=raw)
    try:
        assert _is_memory_mapped_pe(pe, raw, 0x200) is False
    finally:
        pe.close()

    rebuilt = rebuild_dotnet_pe(raw)
    assert rebuilt == raw


def test_is_memory_mapped_pe_false_when_first_va_equals_headers_end():
    """File-aligned PE where first_va == headers_end must not be falsely flagged as memory-mapped."""
    dos_header = bytearray(128)
    dos_header[0:2] = b"MZ"
    struct.pack_into("<I", dos_header, 60, 0x80)
    nt_sig = b"PE\x00\x00"
    file_header = struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, 224, 0x102)
    opt_fields = struct.pack(
        "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
        0x10B, 1, 0, 0x400, 0, 0, 0x1000, 0x1000, 0x2000, 0x400000,
        0x1000, 0x1000, 4, 0, 0, 0, 4, 0, 0, 0x2000, 0x1000, 0, 3, 0,
        0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
    )
    data_dirs = bytearray(16 * 8)
    sec_header = struct.pack("<8sIIIIIIHHI", b".text\x00\x00\x00", 0x400, 0x1000, 0x400, 0x1000, 0, 0, 0, 0, 0x60000020)
    headers = (dos_header + nt_sig + file_header + opt_fields + data_dirs + sec_header).ljust(0x1000, b"\x00")
    body = b"\x90" * 0x400
    raw = bytes(headers + body)

    pe = pefile.PE(data=raw)
    try:
        assert _is_memory_mapped_pe(pe, raw, 0x1000) is False
    finally:
        pe.close()
    assert rebuild_dotnet_pe(raw) == raw


def test_rebuild_dotnet_pe_zero_virtual_size_and_clamping():
    """Misc_VirtualSize == 0 must not zero SizeOfRawData, and SizeOfRawData must be clamped to EOF."""
    # Case 1: Misc_VirtualSize == 0 with non-zero SizeOfRawData (0x200)
    raw_zero_vsize = bytearray(_make_test_pe(include_bsjb=True, include_cor20=True))
    pe = pefile.PE(data=bytes(raw_zero_vsize))
    sec_off = pe.sections[0].get_file_offset()
    pe.close()
    struct.pack_into("<I", raw_zero_vsize, sec_off + 8, 0)  # Misc_VirtualSize = 0
    rebuilt = rebuild_dotnet_pe(bytes(raw_zero_vsize))
    pe_rebuilt = pefile.PE(data=rebuilt)
    assert pe_rebuilt.sections[0].SizeOfRawData == 0x1000
    assert pe_rebuilt.sections[0].PointerToRawData + pe_rebuilt.sections[0].SizeOfRawData <= len(rebuilt)
    pe_rebuilt.close()

    # Case 2: Misc_VirtualSize == 0 and SizeOfRawData == 0 -> falls back to EOF span
    raw_both_zero = bytearray(raw_zero_vsize)
    struct.pack_into("<I", raw_both_zero, sec_off + 16, 0)  # SizeOfRawData = 0
    rebuilt_both = rebuild_dotnet_pe(bytes(raw_both_zero))
    pe_both = pefile.PE(data=rebuilt_both)
    assert pe_both.sections[0].SizeOfRawData == 0x1000
    pe_both.close()

    # Case 3: Misc_VirtualSize exceeds buffer length -> clamped to len(modified) - PointerToRawData
    raw_oversized = bytearray(_make_test_pe(include_bsjb=True, include_cor20=True))
    struct.pack_into("<I", raw_oversized, sec_off + 8, 0x5000)  # Misc_VirtualSize = 0x5000
    rebuilt_clamped = rebuild_dotnet_pe(bytes(raw_oversized))
    pe_clamped = pefile.PE(data=rebuilt_clamped)
    assert pe_clamped.sections[0].PointerToRawData == 0x1000
    assert pe_clamped.sections[0].SizeOfRawData == len(rebuilt_clamped) - 0x1000
    pe_clamped.close()


def test_cape_process_file_rebuilds_to_temp_file_and_cleans_up(tmp_path):
    """CAPE.process_file must not write *_rebuilt into the source directory and must handle None metadata."""
    from modules.processing import CAPE as cape_module

    src_dir = tmp_path / "procdump"
    src_dir.mkdir()
    dump_file = src_dir / "dump.bin"
    dump_file.write_bytes(_make_test_pe(include_bsjb=True, include_cor20=True))

    cape = cape_module.CAPE.__new__(cape_module.CAPE)
    captured = {}

    def fake_inner(file_path, append_file, metadata, *, category, duplicated, metadata_key):
        captured["active_path"] = file_path
        captured["metadata_key"] = metadata_key
        captured["exists_during_call"] = os.path.exists(file_path)

    cape._process_file_inner = fake_inner

    fake_conf = MagicMock()
    fake_conf.CAPE.get.side_effect = lambda key, default=None: True if key == "dotnet_rebuild" else default

    with patch.object(cape_module, "processing_conf", fake_conf):
        cape.process_file(
            str(dump_file),
            False,
            {"metadata": None},
            category="procdump",
            duplicated={"sha256": set()},
        )

    assert captured["exists_during_call"] is True
    assert captured["metadata_key"] == str(dump_file)
    assert captured["active_path"] != str(dump_file)
    # Temp file cleaned up in finally
    assert not os.path.exists(captured["active_path"])
    # Source directory contains only the original dump file (no *_rebuilt pollution)
    assert [p.name for p in src_dir.iterdir()] == ["dump.bin"]
