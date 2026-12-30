import pathlib
import re
import unittest

TEMPLATES_ROOT = pathlib.Path(__file__).resolve().parents[2] / "web" / "templates"
JQUERY_AJAX_RE = re.compile(r"(?:\$|jQuery)\.(?:ajax|get|post|getJSON|getScript)\b|\.load\s*\(")


class TestAnalysisTemplatesNoJQueryAjax(unittest.TestCase):
    def test_no_jquery_ajax_in_web_templates(self):
        offenders = []
        for path in sorted(TEMPLATES_ROOT.rglob("*.html")):
            text = path.read_text(encoding="utf-8")
            for lineno, line in enumerate(text.splitlines(), 1):
                if JQUERY_AJAX_RE.search(line):
                    offenders.append(f"{path.relative_to(TEMPLATES_ROOT)}:{lineno}: {line.strip()}")
        self.assertEqual(offenders, [], "Unexpected jQuery AJAX calls found:\n" + "\n".join(offenders))

    def test_search_forms_use_htmx(self):
        for rel, url_name in (
            ("analysis/behavior/_search.html", "search_behavior"),
            ("analysis/strace/_search.html", "search_strace"),
        ):
            text = (TEMPLATES_ROOT / rel).read_text(encoding="utf-8")
            self.assertIn(f'hx-post="{{% url "{url_name}" id %}}"', text)
            self.assertIn('hx-target="#search-results"', text)
            self.assertIn('hx-swap="innerHTML"', text)
            self.assertNotIn("<script", text)

    def test_fetch_templates_send_ajax_header(self):
        for rel in (
            "analysis/behavior/_processes.html",
            "analysis/strace/_processes.html",
            "analysis/overview/_signatures.html",
            "analysis/eventlogs/index.html",
            "analysis/network/_tcp.html",
        ):
            text = (TEMPLATES_ROOT / rel).read_text(encoding="utf-8")
            self.assertIn("fetch(", text, f"Expected fetch() in {rel}")
            self.assertIn("X-Requested-With", text, f"Expected X-Requested-With header in {rel}")
            self.assertIn("XMLHttpRequest", text, f"Expected XMLHttpRequest header value in {rel}")
