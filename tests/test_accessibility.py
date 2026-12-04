"""WCAG 2.2 AA structural, semantic, keyboard-focus, and security-header checks."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

from bs4 import BeautifulSoup
from fastapi.testclient import TestClient

from agent_module.api import AgentService, create_fastapi_app
from agent_module.config import Settings

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"


class TestDashboardAccessibility(unittest.TestCase):
    def setUp(self) -> None:
        self.svc = AgentService(
            settings=Settings(
                gateway_mode="in_process",
                database_url="sqlite:///:memory:",
                guard_api_key="a11y-token",
            )
        )
        self.client = TestClient(create_fastapi_app(self.svc))
        self.resp = self.client.get("/")
        self.html = self.resp.text
        self.soup = BeautifulSoup(self.html, "html.parser")
        self.css = (STATIC_DIR / "styles.css").read_text(encoding="utf-8")
        self.js = (STATIC_DIR / "app.js").read_text(encoding="utf-8")

    def tearDown(self) -> None:
        self.svc.store.close()
        self.svc.audit_store.close()

    def test_document_language_title_landmarks_and_skip_link(self) -> None:
        self.assertEqual(self.resp.status_code, 200)
        html_tag = self.soup.find("html")
        self.assertIsNotNone(html_tag)
        self.assertEqual(html_tag.get("lang"), "en")

        title = self.soup.find("title")
        self.assertIsNotNone(title)
        self.assertTrue(len(title.get_text(strip=True)) > 5)

        skip = self.soup.find("a", class_="skip-link")
        self.assertIsNotNone(skip)
        self.assertEqual(skip.get("href"), "#main-content")

        for landmark in ("header", "nav", "main", "footer"):
            self.assertIsNotNone(self.soup.find(landmark), f"Missing <{landmark}> landmark")

        main = self.soup.find("main")
        self.assertEqual(main.get("id"), "main-content")

    def test_heading_hierarchy_has_single_h1_and_no_skipped_levels(self) -> None:
        h1s = self.soup.find_all("h1")
        self.assertEqual(len(h1s), 1)
        levels = [int(tag.name[1]) for tag in self.soup.find_all(re.compile(r"^h[1-6]$"))]
        for prev, curr in zip(levels, levels[1:]):
            self.assertLessEqual(curr - prev, 1, f"Skipped heading level: h{prev} -> h{curr}")

    def test_all_form_controls_have_explicit_labels_and_semantic_table(self) -> None:
        label_fors = {lbl.get("for") for lbl in self.soup.find_all("label") if lbl.get("for")}
        for ctrl in self.soup.find_all(["input", "select", "textarea"]):
            ctrl_id = ctrl.get("id")
            self.assertTrue(ctrl_id and ctrl_id in label_fors, f"Unlabeled control: {ctrl}")

        table = self.soup.find("table")
        self.assertIsNotNone(table)
        self.assertIsNotNone(table.find("caption"))
        ths = table.find_all("th")
        self.assertGreaterEqual(len(ths), 6)
        self.assertTrue(all(th.get("scope") == "col" for th in ths))

    def test_live_regions_alertdialog_and_non_color_badges(self) -> None:
        self.assertIsNotNone(self.soup.find(attrs={"role": "status", "aria-live": "polite"}))
        self.assertIsNotNone(self.soup.find(attrs={"role": "alert", "aria-live": "assertive"}))
        dlg = self.soup.find(attrs={"role": "alertdialog", "aria-modal": "true"})
        self.assertIsNotNone(dlg)
        self.assertTrue(dlg.get("aria-labelledby"))
        self.assertTrue(dlg.get("aria-describedby"))

        # Badges must carry explicit text prefixes ([OK], [X], [!]), never rely on color alone
        self.assertIn("[OK] ALLOW", self.js)
        self.assertIn("[X] DENY", self.js)
        self.assertIn("[!] APPROVAL", self.js)
        self.assertIn("Escape", self.js)

    def test_css_focus_visible_reduced_motion_dark_mode_touch_targets_and_csp(self) -> None:
        self.assertIn(":focus-visible", self.css)
        self.assertIn("prefers-reduced-motion", self.css)
        self.assertIn("prefers-color-scheme: dark", self.css)
        self.assertIn("min-height: 44px", self.css)

        # No inline script/style/CDN dependencies and strict CSP present
        self.assertNotIn("https://", self.html)
        self.assertNotIn("http://", self.html)
        for script_tag in self.soup.find_all("script"):
            self.assertEqual(script_tag.get_text(strip=True), "")
            self.assertTrue(script_tag.get("src", "").startswith("/static/"))

        csp = self.resp.headers.get("content-security-policy", "")
        self.assertIn("default-src 'self'", csp)
        self.assertIn("frame-ancestors 'none'", csp)


if __name__ == "__main__":
    unittest.main()

