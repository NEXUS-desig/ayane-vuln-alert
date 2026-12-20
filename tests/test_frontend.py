import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WEB = ROOT / "web"


class FrontendStaticTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.index = (WEB / "index.html").read_text(encoding="utf-8")
        cls.css = (WEB / "style.css").read_text(encoding="utf-8")
        cls.js = (WEB / "app.js").read_text(encoding="utf-8")

    def test_web_assets_exist_and_are_non_empty(self):
        for name in ("index.html", "style.css", "app.js"):
            path = WEB / name
            self.assertTrue(path.is_file(), name)
            self.assertGreater(len(path.read_text(encoding="utf-8").strip()), 0, name)

    def test_index_has_theme_toggle_and_app_script(self):
        self.assertIn('id="theme-toggle"', self.index)
        self.assertIn('<script src="/app.js" defer></script>', self.index)
        self.assertIn('href="/style.css"', self.index)
        self.assertIn('lang="zh-CN"', self.index)
        self.assertIn("漏洞预警", self.index)

    def test_index_has_no_external_resources_or_inline_script(self):
        self.assertNotIn("http://", self.index)
        self.assertNotIn("https://", self.index)
        self.assertNotIn("//cdn", self.index)
        scripts = re.findall(r"<script\b[^>]*>", self.index)
        self.assertEqual(len(scripts), 1)
        self.assertIn("src=", scripts[0])

    def test_web_assets_have_no_inline_styles_blocked_by_csp(self):
        # CSP 的 style-src 只有 'self'（没有 'unsafe-inline'），页面与脚本都不得内联样式。
        self.assertNotIn("style=", self.index)
        self.assertNotIn("<style", self.index.lower())
        self.assertNotIn(".style.", self.js)
        self.assertNotIn("cssText", self.js)
        self.assertNotIn('setAttribute("style"', self.js)
        self.assertNotIn("setAttribute('style'", self.js)

    def test_index_has_semantic_structure(self):
        for tag in ("<header", "<main", "<footer"):
            self.assertIn(tag, self.index)

    def test_app_js_avoids_html_injection_apis(self):
        for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"):
            self.assertNotIn(forbidden, self.js)
        self.assertIn("textContent", self.js)

    def test_app_js_routes_theme_and_debounce(self):
        self.assertIn("vuln-theme", self.js)
        self.assertIn("localStorage", self.js)
        self.assertIn("prefers-color-scheme", self.js)
        self.assertIn("hashchange", self.js)
        self.assertIn("#/vuln/", self.js)
        self.assertIn("history.replaceState", self.js)
        self.assertIn("250", self.js)
        self.assertIn("data-theme", self.js)

    def test_app_js_consumes_api_contract(self):
        for endpoint in ("/api/stats", "/api/vulnerabilities", "/api/sources"):
            self.assertIn(endpoint, self.js)
        self.assertIn("http:", self.js)
        self.assertIn("https:", self.js)
        self.assertIn("noopener", self.js)
        self.assertIn("noreferrer", self.js)
        self.assertIn("module.exports", self.js)

    def test_app_js_has_no_external_urls(self):
        self.assertNotIn("http://", self.js)
        self.assertNotIn("https://", self.js)

    def test_app_js_date_precision_hint_matches_backend_text(self):
        self.assertIn("原始来源仅提供日期（显示为 00:00:00）", self.js)
        self.assertNotIn("时分为 00:00:00", self.js)

    def test_app_js_source_filter_uses_stats_db_sources(self):
        self.assertIn("stats.sources", self.js)
        self.assertIn("buildSourceOptions", self.js)
        self.assertNotIn("populateSourceOptions(sourceSelect, list)", self.js)
        self.assertNotIn("populateSourceOptions(sourceSelect, sourcesCache)", self.js)

    def test_app_js_auto_refresh_contract(self):
        self.assertIn("vuln-autorefresh", self.js)
        self.assertIn("autoRefreshStored", self.js)
        self.assertIn("visibilitychange", self.js)
        self.assertIn("setInterval(autoRefreshTick", self.js)
        self.assertIn("clearInterval(autoRefreshTimer)", self.js)
        self.assertIn("自动刷新", self.js)
        self.assertIn(".auto-toggle", self.css)
        self.assertIn(".refresh-time", self.css)
        self.assertIn(".list-meta-side", self.css)

    def test_css_root_and_dark_theme_variables(self):
        root = re.search(r":root\s*\{(.*?)\}", self.css, re.S)
        self.assertIsNotNone(root)
        root_body = root.group(1)
        for token in (
            "--bg: #ffffff;",
            "--bg-subtle: #f7f8fa;",
            "--text: #111827;",
            "--border: #e5e7eb;",
            "--accent: #1d4ed8;",
        ):
            self.assertIn(token, root_body)
        dark = re.search(r'\[data-theme="dark"\]\s*\{(.*?)\}', self.css, re.S)
        self.assertIsNotNone(dark)
        dark_body = dark.group(1)
        self.assertIn("--bg: #111317;", dark_body)
        self.assertIn("--text: #e5e7eb;", dark_body)

    def test_css_visual_constraints(self):
        lowered = self.css.lower()
        self.assertNotIn("gradient", lowered)
        self.assertNotIn("box-shadow", lowered)
        self.assertNotIn("animation", lowered)
        self.assertNotIn("@keyframes", lowered)
        self.assertIn("120ms", self.css)
        transitions = re.findall(r"transition\s*:\s*([^;]+);", lowered)
        self.assertTrue(transitions)
        durations = re.findall(r"(\d+(?:\.\d+)?)(ms|s)\b", " ; ".join(transitions))
        self.assertTrue(durations)
        for value, unit in durations:
            self.assertEqual((value, unit), ("120", "ms"), transitions)

    def test_css_no_external_resources(self):
        lowered = self.css.lower()
        self.assertNotIn("http://", lowered)
        self.assertNotIn("https://", lowered)
        self.assertNotIn("@import", lowered)
        self.assertNotIn("url(", lowered)

    def test_css_responsive_rules(self):
        self.assertIn("@media", self.css)
        self.assertIn("768px", self.css)
        self.assertIn("overflow-x: auto", self.css)

    def test_css_semantic_tokens_present(self):
        self.assertIn("var(--font-mono)", self.css)
        self.assertIn(".kev-badge", self.css)
        for cls in (".sev-critical", ".sev-high", ".sev-medium", ".sev-low", ".sev-unknown"):
            self.assertIn(cls, self.css)


if __name__ == "__main__":
    unittest.main()
