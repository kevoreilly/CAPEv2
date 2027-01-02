import logging
import struct

try:
    import dnfile

    HAVE_DNFILE = True
    logging.getLogger("dnfile").setLevel(logging.CRITICAL)
    logging.getLogger("dnfile.stream").setLevel(logging.CRITICAL)
except ImportError:
    HAVE_DNFILE = False


log = logging.getLogger("dotnet_utils")


def dotnet_user_strings(file: str = False, data: bytes = False, dn_whitelisting: list = []) -> list:
    """
    Extracts user strings from a .NET file or data blob using dnfile.

    Args:
        file (str): Path to the .NET file. Default is False.
        data (bytes): Byte data of the .NET file. Default is False.
        dn_whitelisting (list): List of string patterns to whitelist. Default is an empty list.

    Returns:
        list: A list of extracted user strings that are not in the whitelist.

    Raises:
        Exception: If there is an error processing the .NET file or data.
    """

    if not HAVE_DNFILE:
        return []
    if not file and not data:
        return []

    dn = None
    dn_strings = []
    try:
        if file:
            dn = dnfile.dnPE(file)
        elif data:
            dn = dnfile.dnPE(data=data)

        if not dn or not hasattr(dn, "net") or not hasattr(dn.net, "metadata") or not hasattr(dnfile, "streams"):
            return []

        us = dn.net.metadata.streams.get(b"#US", None)
        if us:
            size = us.sizeof()
            offset = 1
            while offset < size:
                ret = us.get_with_size(offset)
                if not ret:
                    break

                buf, readlen = ret
                try:
                    if not buf.endswith(b"\x00\x00\x00"):
                        buf = buf[:-1]
                    s = dnfile.stream.UserString(buf)
                    if s.value and not any(pattern in s.value for pattern in dn_whitelisting):
                        dn_strings.append(s.value)
                except UnicodeDecodeError:
                    log.debug("Bad string: %s", buf.replace(b"\x00", b""))
                # continue to next entry
                offset += readlen
    except Exception as e:
        log.error("dnFile error: %s", e)
    finally:
        if dn is not None and hasattr(dn, "close"):
            dn.close()

    return dn_strings



def _get_bsjb_metadata_size(data: bytes, bsjb_offset: int) -> int:
    """Calculate the total size of the .NET metadata from the BSJB root header."""
    try:
        if len(data) < bsjb_offset + 20:
            return 0
        # BSJB header layout (ECMA-335 II.24.2.1):
        # 0: Signature "BSJB" (4 bytes)
        # 4: MajorVersion (2 bytes)
        # 6: MinorVersion (2 bytes)
        # 8: Reserved (4 bytes)
        # 12: Length of version string (4 bytes)
        vlen = struct.unpack_from("<I", data, bsjb_offset + 12)[0]
        if bsjb_offset + 16 + vlen + 4 > len(data):
            return 0
        streams_offset = bsjb_offset + 16 + vlen
        _, nstreams = struct.unpack_from("<HH", data, streams_offset)
        cur = streams_offset + 4
        max_end = 0
        for _ in range(nstreams):
            if cur + 8 > len(data):
                break
            s_offset, s_size = struct.unpack_from("<II", data, cur)
            cur += 8
            # Stream name is null-terminated ASCII, 4-byte aligned
            name_end = data.find(b"\x00", cur)
            if name_end == -1:
                break
            name_len = name_end - cur + 1
            padded_len = (name_len + 3) & ~3
            cur += padded_len
            if s_offset + s_size > max_end:
                max_end = s_offset + s_size
        return max_end
    except Exception:
        return 0


def _is_valid_dotnet_layout(pe, data: bytes) -> bool:
    """Return True if the PE already has a valid COM descriptor pointing to BSJB."""
    dotnet_dir_index = 14  # IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR
    if dotnet_dir_index >= len(pe.OPTIONAL_HEADER.DATA_DIRECTORY):
        return False
    dotnet_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[dotnet_dir_index]
    if dotnet_dir.VirtualAddress == 0 or dotnet_dir.Size < 0x48:
        return False
    try:
        cor20_off = pe.get_offset_from_rva(dotnet_dir.VirtualAddress)
    except Exception:
        return False
    if cor20_off is None or cor20_off < 0 or cor20_off + 0x48 > len(data):
        return False
    cb, _, _, meta_rva = struct.unpack_from("<IHHI", data, cor20_off)
    if cb != 0x48 or meta_rva == 0:
        return False
    try:
        meta_off = pe.get_offset_from_rva(meta_rva)
    except Exception:
        return False
    return meta_off is not None and 0 <= meta_off <= len(data) - 4 and data[meta_off : meta_off + 4] == b"BSJB"


def _is_memory_mapped_pe(pe, data: bytes, headers_end: int) -> bool:
    """Heuristically distinguish memory-mapped PE dumps from file-aligned PEs."""
    if not pe.sections:
        return False
    # If all sections already have PointerToRawData == VirtualAddress, no
    # memory-to-file section realignment is needed.
    if all(s.PointerToRawData == s.VirtualAddress for s in pe.sections if s.VirtualAddress > 0):
        return False
    first_va = min(s.VirtualAddress for s in pe.sections)
    max_va = max(s.VirtualAddress for s in pe.sections)
    if first_va < headers_end or max_va >= len(data):
        return False
    # In a memory-mapped dump, the gap between PE headers and the first mapped section
    # is zero-padded; in a file-aligned PE, the first section's raw data begins there.
    if first_va > headers_end and any(data[headers_end:first_va]):
        return False
    # If the buffer ends at or before the file-aligned raw end while virtual layout
    # extends past EOF, the PE is file-aligned (even if the first section starts with
    # zero padding or first_va == headers_end).
    raw_end = max((s.PointerToRawData + s.SizeOfRawData for s in pe.sections if s.SizeOfRawData), default=0)
    virtual_end = max(
        (s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData) for s in pe.sections),
        default=0,
    )
    if raw_end and len(data) <= raw_end and virtual_end > len(data):
        return False
    # When first_va == headers_end there is no header-to-section zero gap to verify;
    # require the buffer to cover the virtual extent of sections and exceed raw_end.
    if first_va == headers_end and (not raw_end or len(data) <= raw_end):
        return False
    return True


def rebuild_dotnet_pe(data: bytes) -> bytes:
    """Rebuilds a .NET PE file dumped from memory (Memory Layout to File Layout).

    Fixes section alignments and attempts to restore missing .NET headers
    by locating the BSJB metadata signature.
    """
    try:
        import pefile
    except ImportError:
        return data

    try:
        pe = pefile.PE(data=data, fast_load=False)
    except pefile.PEFormatError:
        return data

    try:
        sec_align = pe.OPTIONAL_HEADER.SectionAlignment
        if sec_align <= 0 or (sec_align & (sec_align - 1)) != 0:
            return data

        # Leave already-valid .NET PEs untouched.
        if _is_valid_dotnet_layout(pe, data):
            return data

        last_sec_hdr_end = (
            pe.sections[-1].get_file_offset() + 40
            if pe.sections
            else pe.OPTIONAL_HEADER.get_file_offset() + pe.FILE_HEADER.SizeOfOptionalHeader
        )
        headers_end = max(pe.OPTIONAL_HEADER.SizeOfHeaders, last_sec_hdr_end)
        memory_mapped = _is_memory_mapped_pe(pe, data, headers_end)

        modified = bytearray(data)

        # 1. Align Sections (Memory to File Layout conversion) only for memory-mapped dumps
        if memory_mapped:
            # Match FileAlignment to SectionAlignment
            pe.OPTIONAL_HEADER.FileAlignment = sec_align
            alignment_mask = sec_align - 1
            sorted_vas = sorted(s.VirtualAddress for s in pe.sections if s.VirtualAddress > 0)

            # Update Section Headers
            for section in pe.sections:
                sec_off = section.get_file_offset()
                if sec_off + 24 > len(modified):
                    continue
                section.PointerToRawData = section.VirtualAddress
                # SizeOfRawData should be VirtualSize aligned to FileAlignment;
                # do not zero out SizeOfRawData when Misc_VirtualSize is 0.
                if section.Misc_VirtualSize > 0:
                    raw_size = (section.Misc_VirtualSize + alignment_mask) & ~alignment_mask
                elif section.SizeOfRawData > 0:
                    raw_size = (section.SizeOfRawData + alignment_mask) & ~alignment_mask
                else:
                    next_vas = [va for va in sorted_vas if va > section.VirtualAddress]
                    span = (next_vas[0] if next_vas else len(modified)) - section.VirtualAddress
                    raw_size = max(0, span)

                max_avail = max(0, len(modified) - section.PointerToRawData)
                section.SizeOfRawData = min(raw_size, max_avail)

                # Overwrite physical bytes in header
                struct.pack_into("<I", modified, sec_off + 16, section.SizeOfRawData)
                struct.pack_into("<I", modified, sec_off + 20, section.PointerToRawData)

            # Overwrite FileAlignment in the optional header (offset 36 in Standard/Windows fields)
            opt_off = pe.OPTIONAL_HEADER.get_file_offset()
            if opt_off + 40 <= len(modified):
                struct.pack_into("<I", modified, opt_off + 36, pe.OPTIONAL_HEADER.FileAlignment)

        # Valid mapped section byte ranges in `modified` for COR20 lookup/synthesis
        section_ranges = []
        for section in pe.sections:
            sec_start = section.VirtualAddress if memory_mapped else section.PointerToRawData
            sec_size = section.SizeOfRawData
            if sec_start >= headers_end and sec_size > 0:
                sec_end = min(len(modified), sec_start + sec_size)
                if sec_end > sec_start:
                    section_ranges.append((sec_start, sec_end))
        section_ranges.sort()
        first_section_start = section_ranges[0][0] if section_ranges else headers_end

        # 2. Restore .NET Data Directory if missing
        dotnet_dir_index = 14  # IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR
        if dotnet_dir_index < len(pe.OPTIONAL_HEADER.DATA_DIRECTORY):
            dotnet_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[dotnet_dir_index]
            if dotnet_dir.VirtualAddress == 0 or dotnet_dir.Size == 0:
                bsjb_offset = modified.find(b"BSJB", first_section_start)
                if bsjb_offset != -1:
                    if memory_mapped:
                        metadata_rva = bsjb_offset
                    else:
                        metadata_rva = pe.get_rva_from_offset(bsjb_offset) or 0
                    if metadata_rva == 0:
                        return bytes(modified)

                    metadata_size = _get_bsjb_metadata_size(modified, bsjb_offset)
                    if metadata_size == 0:
                        metadata_size = len(modified) - bsjb_offset

                    # Backwards scan for existing IMAGE_COR20_HEADER (cb=0x48, Major=2, Minor=5, MetaData=metadata_rva)
                    search_prefix = struct.pack("<IHHI", 0x48, 2, 5, metadata_rva)
                    cor20_offset = 0
                    cor20_rva = 0

                    search_start = max(first_section_start, bsjb_offset - 4096)
                    for i in range(bsjb_offset - 12, search_start - 1, -1):
                        if modified[i : i + 12] == search_prefix:
                            cand_rva = i if memory_mapped else (pe.get_rva_from_offset(i) or 0)
                            if cand_rva != 0:
                                cor20_offset = i
                                cor20_rva = cand_rva
                                break

                    dir_offset = dotnet_dir.get_file_offset()
                    if cor20_offset != 0:
                        # Update MetaData.Size if zero
                        if cor20_offset + 16 <= len(modified):
                            existing_meta_size = struct.unpack_from("<I", modified, cor20_offset + 12)[0]
                            if existing_meta_size == 0 and metadata_size > 0:
                                struct.pack_into("<I", modified, cor20_offset + 12, metadata_size)
                    elif dir_offset + 8 <= len(modified):
                        # Synthesize an IMAGE_COR20_HEADER (72 = 0x48 bytes)
                        # ECMA-335 II.25.3.3:
                        # cb (4), Major (2), Minor (2), MetaData.RVA (4), MetaData.Size (4),
                        # Flags (4), EntryPointToken (4), + 6 * 8-byte empty data directories = 72 bytes
                        cor20_header = struct.pack(
                            "<IHHIIII",
                            0x48,           # cb
                            2,              # MajorRuntimeVersion
                            5,              # MinorRuntimeVersion
                            metadata_rva,   # MetaData.VirtualAddress
                            metadata_size,  # MetaData.Size
                            1,              # Flags (COMIMAGE_FLAGS_ILONLY)
                            0,              # EntryPointToken
                        ) + (b"\x00" * 48)

                        # Look for 72 bytes of zero padding inside valid section ranges before bsjb_offset
                        zero_block = b"\x00" * 72
                        cand_offset = -1
                        for sec_start, sec_end in reversed(section_ranges):
                            slice_end = min(sec_end, bsjb_offset)
                            if slice_end - sec_start < 72:
                                continue
                            pad_pos = modified.rfind(zero_block, sec_start, slice_end)
                            if pad_pos != -1:
                                cand_rva = pad_pos if memory_mapped else (pe.get_rva_from_offset(pad_pos) or 0)
                                if cand_rva != 0:
                                    cand_offset = pad_pos
                                    cor20_rva = cand_rva
                                    break

                        if cand_offset != -1 and cor20_rva != 0:
                            cor20_offset = cand_offset
                            modified[cor20_offset : cor20_offset + 72] = cor20_header

                    if cor20_offset != 0 and cor20_rva != 0 and dir_offset + 8 <= len(modified):
                        struct.pack_into("<II", modified, dir_offset, cor20_rva, 0x48)

        return bytes(modified)
    finally:
        pe.close()

