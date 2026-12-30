# import pytest

import pathlib

import pytest

from lib.cuckoo.common.objects import File

try:
    import yara

    HAVE_YARA = True
except ImportError:
    HAVE_YARA = False


try:
    import yara_x

    HAVE_YARA_X = True
except ImportError:
    HAVE_YARA_X = False


def test_yara_x():
    if not HAVE_YARA_X:
        return

    rules = yara_x.compile(
        """
        rule test {
            strings:
            $a = "foobar"
            condition:
            $a
        }"""
    )

    results = rules.scan(b"foobar")

    assert results.matching_rules[0].identifier == "test"
    assert results.matching_rules[0].patterns[0].identifier == "$a"
    assert results.matching_rules[0].patterns[0].matches[0].offset == 0
    assert results.matching_rules[0].patterns[0].matches[0].length == 6


def test_yara():
    if not HAVE_YARA:
        return

    rules = yara.compile(
        source="""
        rule Test {
            strings:
                $ = "aaaaa"
                $ = "bbbbb"
                $ = "ccccc"
            condition:
                any of them
        }
    """
    )
    # print("Yara version %s" % yara.__version__)
    matches = rules.match(data="asdfklahjsdflkhjsd aaaaa dfgkhjadsfgjklsdfhgk")
    assert isinstance(matches[0].strings[0], yara.StringMatch)

    _ = yara.compile(source='import "dotnet" rule a { condition: false }')


@pytest.mark.skipif(not (pathlib.Path(__file__).parent / "data" / "malware").exists(), reason="Required data file is not present")
def test_get_yaras():
    File.init_yara()
    yara_matches = File("tests/data/malware/f8a6eddcec59934c42ea254cdd942fb62917b5898f71f0feeae6826ba4f3470d").get_yara(
        category="CAPE"
    )
    assert yara_matches == [
        {
            "name": "BumbleBee",
            "meta": {"author": "enzo & kevoreilly", "description": "BumbleBee Payload", "cape_type": "BumbleBee Payload"},
            "strings": ["{ 84 C0 74 09 33 C9 FF 15 34 AF 15 00 CC 33 C9 E8 34 8E 12 00 48 8B C8 E8 }", "/gate"],
            "addresses": {"antivm1": 34936, "str_gate": 1911968},
        }
    ]


def test_bumblebee_yara_str_proximity():
    if not HAVE_YARA_X and not HAVE_YARA:
        return

    rule_path = pathlib.Path(__file__).resolve().parents[1] / "data" / "yara" / "CAPE" / "BumbleBee.yar"

    # Unrelated "bumblebee" and "/gate" substrings far apart in a PE must not trigger BumbleBee (#3334)
    benign_pe = (
        b"MZ"
        + b"\x00" * 64
        + b"spotify.bumblebee.trackcontentfilter.v1"
        + b"\x00" * 256
        + b"%s/v1/gateway/message"
    )
    # Contiguous Boost.Asio .rdata C2 strings ("/gate\x00\x00\x00bumblebee\x00") in early BumbleBee payloads must match
    payload_pe = b"MZ" + b"\x00" * 64 + b"context\x00engine\x00\x00/gate\x00\x00\x00bumblebee\x00"

    if HAVE_YARA_X:
        compiler = yara_x.Compiler(relaxed_re_syntax=True)
        compiler.add_source(rule_path.read_text(encoding="utf-8"))
        rules_x = compiler.build()
        assert [m.identifier for m in rules_x.scan(benign_pe).matching_rules] == []
        assert [m.identifier for m in rules_x.scan(payload_pe).matching_rules] == ["BumbleBee"]
    else:
        rules = yara.compile(filepath=str(rule_path))
        assert [m.rule for m in rules.match(data=benign_pe)] == []
        assert [m.rule for m in rules.match(data=payload_pe)] == ["BumbleBee"]


def test_get_yara_caps_matched_strings_and_bytes(tmp_path, monkeypatch):
    if not HAVE_YARA_X:
        pytest.skip("yara_x not installed")

    rule_src = r"""
    rule ManyMatches {
        meta:
            description = "Rule matching many distinct spans"
        strings:
            $a = /HIT_[0-9]{4}_[A-Z]{20}/
            $b = "TAIL_MARKER"
        condition:
            $a and $b
    }
    """
    compiled = yara_x.compile(rule_src)
    payload = b"".join(f"HIT_{i:04d}_{'A' * 20} ".encode() for i in range(250)) + b"TAIL_MARKER"
    sample = tmp_path / "sample.bin"
    sample.write_bytes(payload)

    monkeypatch.setattr(File, "yara_initialized", True)
    monkeypatch.setattr(File, "yara_rules", {"test_cat": compiled})
    monkeypatch.setattr(File, "MAX_YARA_STRINGS_PER_RULE", 10)
    monkeypatch.setattr(File, "MAX_YARA_STRING_BYTES", 12)

    hits = File(str(sample)).get_yara(category="test_cat")
    assert len(hits) == 1
    hit = hits[0]
    assert hit["name"] == "ManyMatches"
    assert len(hit["strings"]) == 10
    assert all(len(s) <= 12 for s in hit["strings"])
    assert "a" in hit["addresses"]
    assert hit["addresses"]["b"] == payload.index(b"TAIL_MARKER")

    # 0 disables both caps
    monkeypatch.setattr(File, "MAX_YARA_STRINGS_PER_RULE", 0)
    monkeypatch.setattr(File, "MAX_YARA_STRING_BYTES", 0)
    unbounded = File(str(sample)).get_yara(category="test_cat")[0]
    assert len(unbounded["strings"]) == 251
    assert any(len(s) == 29 for s in unbounded["strings"])


def test_load_yara_limits_reads_config_and_falls_back():
    assert File._load_yara_limits({"yara_max_strings_per_rule": "25", "yara_max_string_bytes": "128"}) == (25, 128)
    assert File._load_yara_limits({"yara_max_strings_per_rule": 0, "yara_max_string_bytes": 0}) == (0, 0)
    assert File._load_yara_limits({"yara_max_strings_per_rule": "bad"}) == (100, 512)
    # Default config in conf/default/cuckoo.conf.default resolves cleanly
    assert File._load_yara_limits() == (100, 512)


"""
def test_yara_moduels():
    if not HAVE_YARA:
        return
    assert sorted(yara.modules) == ["console", "cuckoo", "dotnet", "elf", "hash", "magic", "math", "pe", "string", "tests", "time"]
"""
