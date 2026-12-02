"""Tables marked data-cape-table get the cape-tables.js column picker (DataTables), which needs a header row
of <th> and the same number of cells in every body row. Render the real templates and check that."""

from html.parser import HTMLParser
from types import SimpleNamespace

import pytest
from django.template.loader import render_to_string

PROC = {"process_name": "a.exe", "process_id": 1, "processes": [{"process_name": "a.exe", "process_id": 1}]}
CONN = {"src": "10.0.0.5", "sport": 49700, "dst": "1.2.3.4", "dport": 443, "source": "behavior", **PROC}
HOSTS = [
    {"ip": "1.2.3.4", "country_name": "Nowhere", "asn": "AS1", "asn_name": "Net", "hostname": "a.example", **PROC},
    {"ip": "5.6.7.8", "country_name": "", "asn": "", "hostname": "", **PROC},
]
NETWORK = {
    "tcp": [CONN, CONN],
    "udp": [CONN],
    "dns": [{"request": "a.example", "type": "A", "answers": [{"type": "A", "data": "1.2.3.4"}], **PROC}],
    "hosts": HOSTS,
    "irc": [{"command": "JOIN", "params": "#chan", "type": "client", **PROC}],
    "icmp": [{"src": "10.0.0.5", "dst": "1.2.3.4", "type": 8, "data": "ping", **PROC}],
    "smtp_ex": [{"dst": "1.2.3.4", "req": {"headers": "h", "mail_body": "b"}, "resp": {"banner": "220"}, **PROC}],
    "http_ex": [{"protocol": "http", "host": "a.example", "uri": "/", "request": "GET / HTTP/1.1", "response": "HTTP/1.1 200 OK", **PROC}],
    "https_ex": [],
}
# The plain smtp/http tables render only when the *_ex data is absent.
NETWORK_PLAIN = {
    "smtp": [{"dst": "1.2.3.4", "raw": "EHLO", **PROC}],
    "http": [{"uri": "http://a.example/", "data": "GET / HTTP/1.1", **PROC}],
}

CASES = [
    ("_tcp", NETWORK, {"network-tcp"}),
    ("_udp", NETWORK, {"network-udp"}),
    ("_dns", NETWORK, {"network-dns"}),
    ("_hosts", NETWORK, {"network-hosts"}),
    ("_hosts_not_ajax", NETWORK, {"network-hosts"}),
    ("_irc", NETWORK, {"network-irc"}),
    ("_icmp", NETWORK, {"network-icmp"}),
    ("_smtp", NETWORK, {"network-smtp"}),
    ("_smtp", NETWORK_PLAIN, {"network-smtp"}),
    ("_http", NETWORK, {"network-http"}),
    ("_http", NETWORK_PLAIN, {"network-http"}),
]


class MarkedTables(HTMLParser):
    """Collect the rows (as lists of cell tags) of each data-cape-table table, ignoring nested tables' cells."""

    def __init__(self):
        super().__init__()
        self.stack, self.found = [], []

    def handle_starttag(self, tag, attrs):
        if tag == "table":
            self.stack.append({"key": dict(attrs).get("data-cape-table"), "rows": []})
        elif self.stack and tag == "tr":
            self.stack[-1]["rows"].append([])
        elif self.stack and tag in ("td", "th") and self.stack[-1]["rows"]:
            self.stack[-1]["rows"][-1].append(tag)

    def handle_endtag(self, tag):
        if tag == "table" and self.stack:
            table = self.stack.pop()
            if table["key"]:
                self.found.append(table)


@pytest.mark.parametrize("proc_map", [True, False])
@pytest.mark.parametrize("template, network, keys", CASES)
def test_marked_tables_have_uniform_columns(template, network, keys, proc_map):
    context = {
        "network": network,
        "analysis": {"network": network},
        "settings": SimpleNamespace(NETWORK_PROC_MAP=proc_map),
        "config": {},
        "domainlookups": {},
        "id": 1,
    }
    parser = MarkedTables()
    parser.feed(render_to_string(f"analysis/network/{template}.html", context))

    assert {t["key"] for t in parser.found} == keys
    for table in parser.found:
        header, *body = table["rows"]
        assert header and set(header) == {"th"}, table["key"]
        assert body, f"{table['key']}: no body rows rendered"
        for row in body:
            assert len(row) == len(header), f"{table['key']}: row has {len(row)} cells, header has {len(header)}"
