# Copyright (C) 2010-2015 Cuckoo Foundation.
# This file is part of Cuckoo Sandbox - http://www.cuckoosandbox.org
# See the file 'docs/LICENSE' for copying permission.

import functools
import os
import pathlib
import struct
import tempfile
from unittest import mock

import pytest

from lib.cuckoo.common import quarantine
from lib.cuckoo.common.quarantine import bytearray_xor, mbam_unquarantine, mse_unquarantine, trend_unquarantine, unquarantine
from lib.cuckoo.common.utils import store_temp_file

# from tcr_misc import get_sample


"""
@pytest.fixture
def grab_sample():
    def _grab_sample(sample_hash):
        sample_location = pathlib.Path(__file__).absolute().parent.as_posix() + "/test_objects/" + sample_hash
        get_sample(hash=sample_hash, download_location=sample_location)
        return sample_location

    return _grab_sample
"""

QUARANTINED_DATA = b"\xff\xee\xdd\xcc\xbb\xaa"


@pytest.fixture
def empty_file():
    empty_file = tempfile.NamedTemporaryFile(suffix=".but")
    yield empty_file
    empty_file.close()


@pytest.fixture
def temp_trend_qarantined_pe(tmp_path):
    def trend_tag(code: int, tag_data: bytes) -> bytes:
        return struct.pack("<BH", code, len(tag_data)) + tag_data

    def write_quarantine_file(dir):
        tags = b"".join(
            [
                trend_tag(1, ("C:\\" + "\0").encode("utf-16le")),
                trend_tag(2, ("dangerous.exe" + "\0").encode("utf-16le")),
                trend_tag(3, b"win32"),
                trend_tag(4, b"\x00"),
                trend_tag(5, b"\x01"),
                trend_tag(6, b"\x00\x00\x00\x00"),
                trend_tag(7, b"\x01\x00\x00\x00"),
            ]
        )
        magic = 0x58425356
        offset = len(tags) + 10
        numtags = 7
        header = struct.pack("<IIH", magic, offset, numtags)
        file_data = bytearray(header)
        file_data.extend(tags)
        file_data.extend(b"\x00" * 10)
        file_data.extend(QUARANTINED_DATA)
        file_data = bytearray_xor(file_data, 0xFF)
        qfilepath = os.path.join(dir, "quarantined_file")
        with open(qfilepath, "wb") as qfil:
            qfil.write(file_data)
        return qfilepath

    qpath = write_quarantine_file(tmp_path)
    yield qpath
    os.unlink(qpath)


def ole_file(streams):
    """Build a minimal OLE file with one directory entry below the root for every stream.

    The names must be sorted like in a real file: shorter names first, then by letter.
    """
    end_of_chain, no_stream = 0xFFFFFFFE, 0xFFFFFFFF
    # the header is followed by the sectors: 0 = FAT, 1 = directory, 2 and later = data
    fat = [0xFFFFFFFD, end_of_chain]
    body = b""
    entries = [("Root Entry", 5, no_stream, 1, end_of_chain, 0)]
    for index, (name, content) in enumerate(streams, start=1):
        sectors = -(-len(content) // 512)
        first = len(fat)
        fat += [*range(first + 1, first + sectors), end_of_chain]
        body += content.ljust(sectors * 512, b"\0")
        entries.append((name, 2, index + 1 if index < len(streams) else no_stream, no_stream, first, len(content)))
    directory = b""
    for name, kind, right, child, first, size in entries:
        raw = name.encode("utf-16le") + b"\0\0"
        directory += raw.ljust(64, b"\0") + struct.pack("<HBB3I", len(raw), kind, 1, no_stream, right, child)
        directory += b"\0" * 36 + struct.pack("<IQ", first, size)
    header = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 16 + struct.pack("<5H6x", 0x3E, 3, 0xFFFE, 9, 6)
    header += struct.pack("<9I", 0, 1, 1, 0, 0, end_of_chain, 0, end_of_chain, 0) + struct.pack("<109I", 0, *[no_stream] * 108)
    fat += [no_stream] * (128 - len(fat))
    return header + struct.pack("<128I", *fat) + directory.ljust(512, b"\0") + body


class TestOriginalName:
    """The unquarantined file has the content and the name of the original file."""

    content = b"MZ" + bytes(range(256)) * 20

    @pytest.fixture(autouse=True)
    def _isolate_temp_dir(self, tmp_path, monkeypatch):
        out_dir = tmp_path / "out"
        out_dir.mkdir()
        monkeypatch.setattr(quarantine, "store_temp_file", functools.partial(store_temp_file, path=str(out_dir).encode()))

    def check(self, tmp_path, quarantined, name, expected_name):
        path = tmp_path / name
        path.write_bytes(quarantined)
        result = pathlib.Path(unquarantine(str(path)).decode())
        assert result != path
        assert result.is_relative_to(tmp_path)
        assert result.read_bytes() == self.content
        assert result.name == expected_name

    @pytest.mark.parametrize("suffix", [".bup", ""])
    @pytest.mark.parametrize(
        "orig_line,expected_name",
        [
            ("OriginalName=C:\\Users\\bob\\evil.exe\r\n", "evil.exe"),
            ("OriginalName=C:\\Users\\bob\\evil.exe\0junk\r\n", "evil.exe"),
            ("OriginalName=C:\\\r\n", "McAfeeDequarantineFile"),
            ("", "McAfeeDequarantineFile"),
        ],
    )
    def test_mcafee(self, tmp_path, suffix, orig_line, expected_name):
        details = f"[Details]\r\nNumberOfFiles=1\r\n\r\n[File_0]\r\nObjectType=5\r\n{orig_line}"
        streams = [
            ("File_0", bytes(bytearray_xor(bytearray(self.content), 0x6A))),
            ("Details", bytes(bytearray_xor(bytearray(details.encode().ljust(5000)), 0x6A))),
        ]
        self.check(tmp_path, ole_file(streams), "7e8a1f" + suffix, expected_name)

    def test_mcafee_skips_unreadable_stream(self, tmp_path, monkeypatch):
        import olefile

        details = "[Details]\r\nNumberOfFiles=2\r\n\r\n[File_0]\r\nOriginalName=a.exe\r\n[File_1]\r\nOriginalName=b.exe\r\n"
        streams = [
            ("File_0", bytes(bytearray_xor(bytearray(b"A" * 5000), 0x6A))),
            ("File_1", bytes(bytearray_xor(bytearray(self.content), 0x6A))),
            ("Details", bytes(bytearray_xor(bytearray(details.encode().ljust(5000)), 0x6A))),
        ]
        orig_open = olefile.OleFileIO.openstream

        def flaky_open(self_ole, filename, *args, **kwargs):
            if filename == ["File_0"]:
                raise OSError("corrupt stream")
            return orig_open(self_ole, filename, *args, **kwargs)

        monkeypatch.setattr(olefile.OleFileIO, "openstream", flaky_open)
        self.check(tmp_path, ole_file(streams), "7e8a1f.bup", "b.exe")

    def test_other_ole_file_is_not_mcafee(self, tmp_path):
        path = tmp_path / "document.doc"
        path.write_bytes(ole_file([("File_0", self.content)]))
        assert unquarantine(str(path)) == str(path).encode()

    def test_other_ole_file_with_non_ini_details_is_not_mcafee(self, tmp_path):
        path = tmp_path / "document_with_details.doc"
        streams = [
            ("File_0", self.content),
            ("Details", b"not a mcafee ini".ljust(5000)),
        ]
        path.write_bytes(ole_file(streams))
        assert unquarantine(str(path)) == str(path).encode()

    @pytest.mark.parametrize(
        "original,expected_name",
        [
            (b"C:\\Users\\bob\\recycler.lnk", "recycler.lnk"),
            (b"C:\\", "SEPDequarantineFile"),
            (b"", "SEPDequarantineFile"),
        ],
    )
    def test_symantec(self, tmp_path, original, expected_name):
        header = struct.pack("<I", 0x1290) + original.ljust(384, b"\0")
        size = struct.pack("<Q", len(self.content))
        inverted = bytes(bytearray_xor(bytearray(self.content), 0xFF))
        body = b"".join(
            [
                b"\x09" + struct.pack("<I", 8) + size,
                b"\x04" + size,
                b"\x09" + struct.pack("<I", len(inverted)) + inverted,
            ]
        )
        data = bytearray_xor(bytearray((b"\0" * 0x28) + body), 0x5A)
        self.check(tmp_path, header.ljust(0x1290, b"\0") + bytes(data), "1A2B3C.VBN", expected_name)

    @pytest.mark.parametrize(
        "original,expected_name",
        [
            ("d\u00f6ner.exe", "d\u00f6ner.exe"),
            ("d\u00f6ner.exe\0junk", "d\u00f6ner.exe"),
            ("C:\\", "UnknownTrendFile.bin"),
            ("", "UnknownTrendFile.bin"),
        ],
    )
    def test_trend(self, tmp_path, original, expected_name):
        tags = b"".join(
            struct.pack("<BH", code, len(value)) + value
            for code, value in (
                (2, f"{original}\0".encode("utf-16le")),
                (6, struct.pack("<I", 0)),
                (7, struct.pack("<I", 1)),
            )
        )
        data = struct.pack("<IIH", 0x58425356, len(tags), 3) + tags + self.content
        self.check(tmp_path, bytes(bytearray_xor(bytearray(data), 0xFF)), "VS123.000", expected_name)

    @pytest.mark.parametrize(
        "original,expected_name",
        [
            ("C:\\Users\\bob\\evil.exe", "evil.exe"),
            ("C:\\Users\\bob\\evil.exe\0junk", "evil.exe"),
            ("C:\\", "KAVDequarantineFile"),
            ("", "KAVDequarantineFile"),
        ],
    )
    def test_kaspersky(self, tmp_path, original, expected_name):
        key = bytes([0xE2, 0x45, 0x48, 0xEC, 0x69, 0x0E, 0x5C, 0xAC])

        def crypt(value):
            return bytes(byte ^ key[index % len(key)] for index, byte in enumerate(value))

        name = b"cNP_QB_FULLNAME\0"
        record = crypt(struct.pack("<I", len(name)) + name + f"{original}\0".encode("utf-16le"))
        meta = struct.pack("<I", len(record)) + record + b"\0" * 4
        header = bytearray(0x40)
        struct.pack_into("<I", header, 0, 0x42514C4B)
        struct.pack_into("<I", header, 8, len(header))
        struct.pack_into("<I", header, 0x10, len(header) + len(self.content))
        struct.pack_into("<I", header, 0x20, len(meta))
        struct.pack_into("<I", header, 0x30, len(self.content))
        self.check(tmp_path, bytes(header) + crypt(self.content) + meta, "a1b2c3.klq", expected_name)


class TestUnquarantine:
    # disabled for test
    """
    def test_mcafee(self, grab_sample):
        sample_hash = "14f715be9d422d367d0a5233515fa1c770728e4a3ff396b1936d1fa30965cc5d"
        sample_location = grab_sample(sample_hash)
        assert (
            unquarantine(sample_location).rsplit(b"/", 1)[-1] == b"14f715be9d422d367d0a5233515fa1c770728e4a3ff396b1936d1fa30965cc5d"
        )

    def test_kaspersky(self, grab_sample):
        sample_hash = "b1c3bea84e2b5931b2ef8397e8ea3ee982cceacaa3987bf870cb712cd5015cc0"
        sample_location = grab_sample(sample_hash)
        assert unquarantine(sample_location).rsplit(b"/", 1)[-1] == b"KAVDequarantineFile"

    def test_trend(self, grab_sample):
        sample_hash = "0b2a20864392f2dd911aed79218e0ed44fd77b299d4b9bd9108c59fe4e551baf"
        sample_location = grab_sample(sample_hash)
        assert (
            unquarantine(sample_location).rsplit(b"/", 1)[-1] == b"0b2a20864392f2dd911aed79218e0ed44fd77b299d4b9bd9108c59fe4e551baf"
        )

    def test_xorff(self, grab_sample):
        sample_hash = "f78151a41250f2bb1b5ca6bd61a427ad1fcf353febb1461e68c52025490827e2"
        sample_location = grab_sample(sample_hash)
        assert (
            xorff_unquarantine(sample_location).rsplit(b"/", 1)[-1]
            == b"f78151a41250f2bb1b5ca6bd61a427ad1fcf353febb1461e68c52025490827e2"
        )

    """

    """
    tmp_path = unquarantine(filename)
    if tmp_path:
        filename = tmp_path
    """

    @pytest.mark.skipif(
        not (pathlib.Path(__file__).parent / "data" / "quarantine").exists(), reason="Required data file is not present"
    )
    def test_mbam(self):
        assert (
            mbam_unquarantine("tests/data/quarantine/d0f51ff313ede61e1c4d7d57b644507a4bd46455e3e617e66c922c8c0c07024b.mbam").rsplit(
                b"/", 1
            )[-1]
            == b"MBAMDequarantineFile"
        )

    @pytest.mark.skipif(
        not (pathlib.Path(__file__).parent / "data" / "quarantine").exists(), reason="Required data file is not present"
    )
    def test_mse(self):
        assert (
            mse_unquarantine("tests/data/quarantine/70dbb01654db5a1518091377f27f9a382657c5e32ecdec5074680215dc3a7f65.mse").rsplit(
                b"/", 1
            )[-1]
            == b"d8e43dfb7662e0eeb26821f"
        )

    """
    def test_sep(self, grab_sample):
        sample_hash = "24589c208c371766bfe9f12fbbc02805500cfee75b3fb051ca8d3ba51edf0cac"
        sample_location = grab_sample(sample_hash)
        assert unquarantine(sample_location).rsplit(b"/", 1)[-1] == b"recycler.lnk"
    """

    def test_ext_err(self, empty_file):
        assert unquarantine(empty_file.name) == empty_file.name.encode()

    def test_trend_unquarantine_normal_file(self, temp_pe32):
        """Test only the file header (first 10 bytes) is XOR'd for non-quarantined files."""
        # The expected output is None for the sub-function direct call
        expected = None

        def bytearray_xor_wrapper(data, key):
            expected_header_length = 10
            actual_header_length = len(data)
            # We only want to see the 10 byte header here if the file is not
            # quarantined.
            assert expected_header_length == actual_header_length
            return data

        def store_temp_file_(filedata, filename, path=None):
            return expected

        # Mock `store_temp_file` to give us visibility into the call.
        with mock.patch("lib.cuckoo.common.quarantine.store_temp_file") as mock_store_temp_file:
            mock_store_temp_file.side_effect = store_temp_file_
            # Mock `bytearray_xor` to give us visibility into any calls.
            with mock.patch("lib.cuckoo.common.quarantine.bytearray_xor") as bytearray_xor_mock:
                bytearray_xor_mock.side_effect = bytearray_xor_wrapper
                actual = trend_unquarantine(temp_pe32)
        # Check there is only a single call to `bytearray_xor`. Two calls means
        # it XOR'd the whole file, which is not what we want.
        bytearray_xor_mock.assert_called_once()
        # Check that it didn't try to save any new files.
        mock_store_temp_file.assert_not_called()
        # Ensure `None` response when no action was performed.
        assert actual == expected

    def test_trend_unquarantine_quarantined_file(self, temp_trend_qarantined_pe, tmp_path):
        """Test the whole file is XOR'd for quarantined files."""
        # We expect the output to be None
        expected = os.path.join(tmp_path, "unqarantined_file")

        def store_temp_file_(filedata, filename, path=None):
            return expected

        # Mock `store_temp_file` to give us visibility into the call.
        with mock.patch("lib.cuckoo.common.quarantine.store_temp_file") as mock_store_temp_file:
            mock_store_temp_file.side_effect = store_temp_file_
            # Mock `bytearray_xor` to give us visibility into the calls.
            with mock.patch("lib.cuckoo.common.quarantine.bytearray_xor") as mock_bytearray_xor:
                mock_bytearray_xor.side_effect = bytearray_xor
                actual = trend_unquarantine(temp_trend_qarantined_pe)
        # Check there are two calls to `bytearray_xor`. One for the header and
        # one for the full file.
        mock_bytearray_xor.assert_has_calls([mock.call(mock.ANY, mock.ANY), mock.call(mock.ANY, mock.ANY)])
        # Assert that it attempts to create a new file with unquarantined data.
        # mock_store_temp_file.assert_called_once_with(QUARANTINED_DATA, mock.ANY)
        # Check that `trend_unquarantine` returns the filepath of the new file.
        assert actual == expected
