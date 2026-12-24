import socket

import dpkt
import pytest

import modules.processing.network as net
from lib.cuckoo.common.irc import ircMessage

LOGIN = b"NICK bot-1234\r\nUSER bot 8 * :b\xc3\xb6t\r\nJOIN #control key\r\n"


def commands(messages):
    return [(message["command"], message["params"]) for message in messages]


def test_client_messages():
    assert ircMessage().isthereIRC(LOGIN)
    assert commands(ircMessage().getClientMessages(LOGIN)) == [
        ("NICK", "bot-1234"),
        ("USER", "bot 8 * :b\u00f6t"),
        ("JOIN", "#control key"),
    ]


def test_server_messages():
    data = LOGIN + b":irc-1.example.com 001 bot-1234 :Welcome\r\n:irc-1.example.com 266 bot-1234 :Users\r\n"
    messages = ircMessage().getServerMessagesFilter(data, ["266"])
    assert commands(messages) == [("001", "bot-1234 :Welcome")]
    assert messages[0]["prefix"] == ":irc-1.example.com"


def test_user_only_utf8_realname_is_irc():
    assert ircMessage().isthereIRC(b"USER bot 8 * :b\xc3\xb6t\r\n")


def test_ctcp_after_login_is_preserved():
    data = b"NICK bot-1234\r\nPRIVMSG #c :\x01VERSION\x01\r\n"
    assert commands(ircMessage().getClientMessages(data)) == [
        ("NICK", "bot-1234"),
        ("PRIVMSG", "#c :\x01VERSION\x01"),
    ]


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"USER bob\r\n",  # POP3 or FTP
        b"USER bob@example.com\r\nPASS secret\r\n",
        b"USER bot 8 * :\xff\xfe\r\n",
        b"PASS secret\r\n",
        b":irc.example.com 001 bot-1234 :Welcome\r\n",
        b"\x16\x03\x01\x00NICK bot\r\n\xff\xfe",
        b"\x16\x03\x01\nNICK bot\r\n",
        b"HELLO NICK bot\r\n",
        b"NICK",
        b"NICK \r\n",
        b"NICK foo bar\r\n",
        b"NICK \x00\xff\r\n",
    ],
)
def test_other_data_is_not_irc(data):
    assert not ircMessage().isthereIRC(data)


def test_irc_in_pcap(tmp_path, monkeypatch):
    path = tmp_path / "dump.pcap"
    with path.open("wb") as f:
        writer = dpkt.pcap.Writer(f)
        for number, (dport, data) in enumerate(((6667, LOGIN), (110, b"USER bob\r\n"))):
            tcp = dpkt.tcp.TCP(sport=50000 + number, dport=dport, flags=dpkt.tcp.TH_ACK | dpkt.tcp.TH_PUSH, data=data)
            ip = dpkt.ip.IP(
                src=socket.inet_aton("192.168.1.2"), dst=socket.inet_aton("192.168.1.3"), p=dpkt.ip.IP_PROTO_TCP, data=tcp
            )
            writer.writepkt(bytes(dpkt.ethernet.Ethernet(data=ip)), ts=number + 1)
    monkeypatch.setattr(net, "PCAP_TYPE", "pcap", raising=False)
    monkeypatch.setattr(net, "enabled_passlist", False)
    results = net.Pcap(str(path), {}, {}).run()
    assert len(results["tcp"]) == 2
    assert [(message["command"], message["dport"]) for message in results["irc"]] == [
        ("NICK", 6667),
        ("USER", 6667),
        ("JOIN", 6667),
    ]
