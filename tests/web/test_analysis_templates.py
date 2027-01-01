import pathlib
import re
import unittest

TEMPLATES_ROOT = pathlib.Path(__file__).resolve().parents[2] / "web" / "templates"
STATIC_ROOT = pathlib.Path(__file__).resolve().parents[2] / "web" / "static"
JQUERY_AJAX_RE = re.compile(r"(?:\$|jQuery)\.(?:ajax|get|post|getJSON|getScript)\b|\.load\s*\(")
LEGACY_BS4_RE = re.compile(
    r"\b(?:font-weight-(?:bold|normal|light|bolder|lighter)|text-monospace|text-(?:sm-|md-|lg-|xl-)?(?:left|right)|thead-(?:dark|light)|btn-block|sr-only|badge-(?:primary|secondary|success|danger|warning|info|light|dark|pill))\b"
    r"|\bdata-(?:toggle|target|dismiss|placement)="
)
EXTERNAL_CSS_IMPORT_RE = re.compile(r"@import\s+url\(['\"]?https?://", re.IGNORECASE)
FONT_URL_RE = re.compile(r'url\(["\']?\.\./webfonts/([^"\')]+)["\']?\)')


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


class TestWebShellModernization(unittest.TestCase):
    def test_stylesheets_are_airgap_safe_and_fonts_exist(self):
        for rel in ("css/bootstrap.min.css", "css/cape-theme.css", "css/style.css"):
            css = (STATIC_ROOT / rel).read_text(encoding="utf-8")
            self.assertIsNone(
                EXTERNAL_CSS_IMPORT_RE.search(css),
                f"External CDN @import found in web/static/{rel}",
            )
            self.assertNotIn("fonts.googleapis.com", css, f"External Google Fonts URL in web/static/{rel}")

        theme_css = (STATIC_ROOT / "css/cape-theme.css").read_text(encoding="utf-8")
        referenced_fonts = FONT_URL_RE.findall(theme_css)
        self.assertGreaterEqual(len(referenced_fonts), 2, "Expected self-hosted WOFF2 fonts in cape-theme.css")
        for font_name in referenced_fonts:
            font_path = STATIC_ROOT / "webfonts" / font_name
            self.assertTrue(font_path.is_file(), f"Missing self-hosted font: web/static/webfonts/{font_name}")
            self.assertGreater(font_path.stat().st_size, 1024)

    def test_base_shell_theme_assets_and_cleanup(self):
        base_html = (TEMPLATES_ROOT / "base.html").read_text(encoding="utf-8")
        self.assertIn('data-bs-theme="dark"', base_html)
        self.assertIn("css/cape-theme.css", base_html)
        self.assertIn("js/cape-ui.js", base_html)
        self.assertIn("<main ", base_html)
        self.assertIn("js/cape-tables.js", base_html)
        for removed in (
            "bootstrap-fileupload.js",
            "bootstrap-transition.js",
            "bootstrap-social.min.css",
            "moment.min.js",
            "lightbox.css",
            "lightbox.js",
        ):
            self.assertNotIn(removed, base_html, f"Legacy or report-only asset still in base.html: {removed}")

    def test_all_templates_have_no_legacy_bs4_classes(self):
        offenders = []
        for path in sorted(TEMPLATES_ROOT.rglob("*.html")):
            text = path.read_text(encoding="utf-8")
            for lineno, line in enumerate(text.splitlines(), 1):
                match = LEGACY_BS4_RE.search(line)
                if match:
                    offenders.append(f"{path.relative_to(TEMPLATES_ROOT)}:{lineno}: {match.group(0)}")
        self.assertEqual(offenders, [], "Deprecated BS4 classes/attributes found:\n" + "\n".join(offenders))

        header_html = (TEMPLATES_ROOT / "header.html").read_text(encoding="utf-8")
        self.assertIn('class="navbar', header_html)
        self.assertIn('id="cape-theme-toggle"', header_html)
        self.assertIn('aria-current="page"', header_html)

    def test_command_palette_and_shortcuts_wired(self):
        base_html = (TEMPLATES_ROOT / "base.html").read_text(encoding="utf-8")
        self.assertIn('id="capeCommandPalette"', base_html)
        self.assertIn('id="cape-cmdk-input"', base_html)
        shortcuts_js = (STATIC_ROOT / "js/cape-shortcuts.js").read_text(encoding="utf-8")
        self.assertIn("openCommandPalette", shortcuts_js)
        self.assertIn("capeCommandPalette", shortcuts_js)

    def test_report_template_gates_lightbox_on_screenshots(self):
        report_html = (TEMPLATES_ROOT / "analysis/report.html").read_text(encoding="utf-8")
        self.assertIn("css/lightbox.css", report_html)
        self.assertIn("js/lightbox.js", report_html)
        self.assertIn("{% if analysis.shots %}", report_html)

