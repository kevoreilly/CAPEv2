import os
from io import StringIO

try:
    import re2 as re
except ImportError:
    import re

from collections import OrderedDict
from uuid import NAMESPACE_DNS, uuid3

from django.template.defaultfilters import register
from django.utils.html import escape
from django.utils.safestring import mark_safe


@register.filter("is_string")
def is_string(value):
    return isinstance(value, str)


@register.filter("comma_join")
def comma_join(value):
    return ",".join(str(task) for task in value)


@register.filter("network_rn")
def network_rn_func(value):
    """get basename from path"""
    if isinstance(value, bytes):
        value = value.decode()
    return list(filter(None, value.split("\r\n")))


@register.filter("filename")
def filename(value):
    """get basename from path"""
    return os.path.basename(value)


@register.filter("mongo_id")
def mongo_id(value):
    """Retrieve _id value.
    @todo: it will be removed in future.
    """
    if isinstance(value, dict):
        if "_id" in value:
            return str(value.get("_id", ""))
        return ""

    # Return value
    return str(value)


@register.filter("is_dict")
def is_dict(value):
    """Checks if value is an instance of dict"""
    return isinstance(value, dict)


@register.filter
def get_item(dictionary, key):
    return dictionary.get(key, "")


malware_name_url_pattern = """<a href="/analysis/search/detections:{malware_name}"><span style="font-weight: bold;">{malware_name}</span></a>"""


@register.filter("get_detection_by_pid")
def get_detection_by_pid(dictionary, key):
    if not dictionary:
        return
    detections = dictionary.get(str(key), "")
    if detections:
        if len(detections) > 1:
            output = " -> ".join([malware_name_url_pattern.format(malware_name=name) for name in detections])
        else:
            output = malware_name_url_pattern.format(malware_name=detections[0])

        return mark_safe(output)


@register.filter(name="dehex")
def dehex(value):
    return re.sub(r"\\x[0-9a-f]{2}", "", value)


@register.filter(name="sort")
def sort(value):
    if isinstance(value, dict):
        sorteddict = OrderedDict()
        sortedkeys = sorted(value.keys())
        for key in sortedkeys:
            sorteddict[key] = value[key]
        return sorteddict
    return value


@register.filter(name="format_cli")
def format_cli(cli, length):
    if cli.startswith('"'):
        ret = " ".join(cli[cli[1:].index('"') + 2 :].split()).strip()
    else:
        ret = " ".join(cli.split()[1:]).strip()
    if len(ret) >= length + 15:
        ret = ret[:length] + " ...(truncated)"
    # Return blank string instead of 'None'
    if not ret:
        return ""
    return ret


@register.filter(name="flare_capa_capability")
def flare_capa_capabilities(obj, *args, **kwargs):
    result = StringIO()

    def _print(lvl, s):
        result.write((lvl * "  ") + s)

    _print(1, '<table class="table table-striped table-hover table-bordered">\n')
    _print(1, "<thead>\n")
    _print(1, "<tr>\n")
    _print(1, '<th scope="col">Namespace</th>\n')
    _print(1, '<th scope="col">Capability</th>\n')
    _print(2, "</tr>\n")
    _print(3, "</thead>\n")
    _print(3, "<tbody>\n")
    for namespaces, capabilities in obj.get("CAPABILITY", {}).items():
        _print(4, "<tr>\n")
        _print(4, '<th width="25%" scope="row">' + namespaces + "</th>\n")
        _print(4, "<td>\n")
        for capability in capabilities:
            _print(5, "<li>" + capability + "</li>\n")
        _print(4, "</td>\n")
        _print(3, "</tr>\n")
    _print(2, "</tbody>\n")
    _print(1, "</table>\n")

    ret_result = result.getvalue()
    result.close()
    return mark_safe(ret_result)


@register.filter(name="flare_capa_attck")
def flare_capa_attck(obj, *args, **kwargs):
    result = StringIO()

    def _print(lvl, s):
        result.write((lvl * "  ") + s)

    _print(1, '<table class="table table-striped table-hover table-bordered">\n')
    _print(1, "<thead>\n")
    _print(1, "<tr>\n")
    _print(1, '<th scope="col">ATT&CK Tactic</th>\n')
    _print(1, '<th scope="col">ATT&CK Technique</th>\n')
    _print(2, "</tr>\n")
    _print(3, "</thead>\n")
    _print(3, "<tbody>\n")
    for tactic, techniques in obj.get("ATTCK", {}).items():
        _print(4, "<tr>\n")
        _print(4, '<th width="25%" scope="row">' + tactic + "</th>\n")
        _print(4, "<td>\n")
        for technique in techniques:
            _print(5, "<li>" + technique + "</li>\n")

        _print(4, "</td>\n")
        _print(3, "</tr>\n")
    _print(2, "</tbody>\n")
    _print(1, "</table>\n")

    ret_result = result.getvalue()
    result.close()
    return mark_safe(ret_result)


@register.filter(name="flare_capa_mbc")
def flare_capa_mbc(obj, *args, **kwargs):
    result = StringIO()

    def _print(lvl, s):
        result.write((lvl * "  ") + s)

    _print(1, '<table class="table table-striped table-hover table-bordered">\n')
    _print(1, "<thead>\n")
    _print(1, "<tr>\n")
    _print(1, '<th scope="col">MBC Objective</th>\n')
    _print(1, '<th scope="col">MBC Behavior</th>\n')
    _print(2, "</tr>\n")
    _print(3, "</thead>\n")
    _print(3, "<tbody>\n")
    for objective, behaviors in obj.get("MBC", {}).items():
        _print(4, "<tr>\n")
        _print(4, '<th width="25%" scope="row">' + objective + "</th>\n")
        _print(4, "<td>\n")
        for behavior in behaviors:
            _print(5, "<li>" + behavior + "</li>\n")

        _print(4, "</td>\n")
        _print(3, "</tr>\n")
    _print(2, "</tbody>\n")
    _print(1, "</table>\n")

    ret_result = result.getvalue()
    result.close()
    return mark_safe(ret_result)


# Thanks Sandor
@register.simple_tag
def malware_config(obj, *args, **kwargs):
    """Custom Django tag for improved malware config rendering.
    This tag will render Python dicts as tables, and Python lists as
    unordered lists. Empty dicts and lists are rendered as empty fields.
    Single element lists are expanded and rendered as regular values.
    """
    level = kwargs.get("level") or 0
    result = StringIO()

    def _print(lvl, s):
        result.write((lvl * "  ") + str(s))

    if isinstance(obj, dict):
        if obj:
            _print(0, "\n")
            _print(level + 0, "<table>\n")
            for key, val in obj.items():
                _print(level + 1, "<tr>\n")
                _print(level + 2, "<td>" + malware_config(key, level=level + 3) + "</td>\n")
                _print(level + 2, "<td>" + malware_config(val, level=level + 3) + "</td>\n")
                _print(level + 1, "</tr>\n")
            _print(level + 0, "</table>\n")
            _print(level - 1, "")
    elif isinstance(obj, list):
        if obj:
            if len(obj) > 1:
                _print(0, "\n")
                _print(level + 0, '<ul style="margin: 0;columns: 4;">\n')
                for item in obj:
                    _print(level + 1, "<li>" + malware_config(item, level=level + 2) + "</li>\n")
                _print(level + 0, "</ul>\n")
                _print(level - 1, "")
            else:
                result.write(malware_config(obj[0]))
    else:
        result.write(escape(str(obj)))

    ret_result = result.getvalue()
    result.close()
    return mark_safe(ret_result)


@register.filter(name="playback_url")
def playback_url(task_id):
    session_id = uuid3(NAMESPACE_DNS, str(task_id)).hex[:16]
    return f"{task_id}_{session_id}"


@register.filter
def split_csv(value):
    if not value:
        return []
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    return [t.strip() for t in str(value).split(",") if t.strip()]

@register.filter
def cert_chain_signers(signers):
    return [s for s in (signers or []) if "Certificate Chain" in s.get("name", "")]


@register.filter
def ts_chain_signers(signers):
    return [s for s in (signers or []) if "Timestamp Chain" in s.get("name", "")]


@register.filter
def format_js_event(event):
    """Render one js_log event as plain text; the template autoescapes it."""
    if not isinstance(event, dict):
        return str(event)
    head = f"[{event.get('ts', '')}] pid {event.get('pid', '?')} {event.get('event', 'unknown')}"
    if event.get("request_id") is not None:
        head += f" #{event['request_id']}"
    lines = [head]
    for key, value in event.items():
        if key in ("ts", "source", "event", "pid", "request_id") or value in (None, "", [], {}):
            continue
        if isinstance(value, dict) and ("text" in value or "stream" in value or "dropped" in value):
            # A body: its text, plus where the rest went (stream file, cut short, not saved).
            notes = ", ".join(f"{k}={v}" for k, v in value.items() if k != "text" and v is not None and v is not False and v != "")
            lines.append(f"{key}:{f' [{notes}]' if notes else ''}")
            if value.get("text"):
                lines.append(str(value["text"]))
        elif isinstance(value, dict):
            lines.append(f"{key}:")
            lines.extend(f"  {k}: {v}" for k, v in value.items())
        elif isinstance(value, list):
            lines.append(f"{key}: {' '.join(str(v) for v in value)}")
        else:
            lines.append(f"{key}: {value}")
    return "\n".join(lines)
