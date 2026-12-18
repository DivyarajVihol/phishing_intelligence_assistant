"""Integration and NEVER-OPEN security tests for redirect checker UI, JSON, and PDF."""
import json
import re
from unittest.mock import MagicMock, patch

from django.test import TestCase, override_settings

from apps.analysis.services import analyse_url
from apps.core.types import Finding, ThreatLookup


class TestRedirectIntegrationAndViews(TestCase):
    """Verify flag gating, submit notice, and defanged hop rendering across result, report, JSON, and PDF."""

    def _no_intel(self, parsed: object, settings_obj: object) -> list[ThreatLookup]:
        return [
            ThreatLookup(source="phishtank", status="no_match"),
            ThreatLookup(source="urlhaus", status="no_match"),
        ]

    @patch("apps.analysis.services.check_redirects")
    @patch("apps.threat_intel.service.query_sources")
    def test_flag_off_returns_no_redirect_findings(self, mock_intel: MagicMock, mock_redir: MagicMock) -> None:
        """Assert ENABLE_REDIRECT_CHECK=False skips check_redirects and stores no redirect findings."""
        mock_intel.side_effect = self._no_intel
        inv = analyse_url("https://example.com/")
        mock_redir.assert_not_called()
        self.assertFalse(inv.findings.filter(check_name__startswith="redirect.").exists())

    def test_submit_notice_shown_only_when_flag_enabled(self) -> None:
        """Assert submit page shows redirect notice only when ENABLE_REDIRECT_CHECK is True."""
        resp_off = self.client.get("/")
        self.assertNotContains(resp_off, "Redirect checking is enabled")

        with override_settings(ENABLE_REDIRECT_CHECK=True):
            resp_on = self.client.get("/")
            self.assertContains(resp_on, "Redirect checking is enabled")

    @override_settings(ENABLE_REDIRECT_CHECK=True)
    @patch("apps.analysis.services.check_redirects")
    @patch("apps.threat_intel.service.query_sources")
    def test_hops_displayed_defanged_and_never_open_across_outputs(
        self, mock_intel: MagicMock, mock_redir: MagicMock
    ) -> None:
        """Assert hops appear defanged in result, report, JSON, and PDF with no href/src/action."""
        mock_intel.side_effect = self._no_intel
        hops = [
            {
                "source": "hxxps://hop-one[.]example/start",
                "destination": "hxxps://hop-two[.]org/final",
                "status_code": 302,
            }
        ]
        mock_redir.return_value = [
            Finding(
                check_name="redirect.chain",
                category="enrichment",
                status="flagged",
                severity="low",
                explanation="Redirected to a different registered domain (1 hop).",
                evidence={"hops": hops, "hop_count": 1, "final_status": 200, "cross_domain": True},
                source="redirect",
            )
        ]
        inv = analyse_url("https://hop-one.example/start")

        attr_pattern = re.compile(r'(?:href|src|action|formaction)\s*=\s*["\']([^"\']*)["\']', re.IGNORECASE)
        for url_path in (f"/result/{inv.id}/", f"/report/{inv.id}/"):
            resp = self.client.get(url_path)
            self.assertEqual(resp.status_code, 200)
            html = resp.content.decode("utf-8")
            self.assertIn("hxxps://hop-one[.]example/start", html)
            self.assertIn("hxxps://hop-two[.]org/final", html)
            for attr_val in attr_pattern.findall(html):
                self.assertNotIn("hop-one", attr_val)
                self.assertNotIn("hop-two", attr_val)
                self.assertNotIn("hxxp", attr_val)

        json_resp = self.client.get(f"/report/{inv.id}/json/")
        self.assertEqual(json_resp.status_code, 200)
        data = json.loads(json_resp.content.decode("utf-8"))
        redir_items = [e for e in data["enrichment_findings"] if e["check_name"] == "redirect.chain"]
        self.assertEqual(len(redir_items), 1)
        self.assertEqual(redir_items[0]["hops"], hops)

        pdf_resp = self.client.get(f"/report/{inv.id}/pdf/")
        self.assertEqual(pdf_resp.status_code, 200)
        self.assertTrue(pdf_resp.content.startswith(b"%PDF-"))
        self.assertNotIn(b"/URI", pdf_resp.content)

    @override_settings(ENABLE_REDIRECT_CHECK=True)
    @patch("apps.ml_engine.predict.predict")
    @patch("apps.threat_intel.service.query_sources")
    def test_ip_host_skips_ml_and_first_target_block_adds_no_points(
        self, mock_intel: MagicMock, mock_predict: MagicMock
    ) -> None:
        """Assert IP host records ml.prediction not_run, first-target block is not_run, and pages render cleanly."""
        mock_intel.side_effect = self._no_intel
        inv = analyse_url("http://192.168.1.10/login")

        mock_predict.assert_not_called()
        ml_finding = inv.findings.get(check_name="ml.prediction")
        self.assertEqual(ml_finding.status, "not_run")
        self.assertEqual(ml_finding.severity, "info")
        self.assertFalse(inv.ml_predictions.exists())
        self.assertNotEqual(inv.overall_level, "inconclusive")

        redir_finding = inv.findings.get(check_name="redirect.blocked")
        self.assertEqual(redir_finding.status, "not_run")
        self.assertEqual(redir_finding.severity, "info")

        for path in (f"/result/{inv.id}/", f"/report/{inv.id}/"):
            resp = self.client.get(path)
            self.assertEqual(resp.status_code, 200)
            self.assertContains(resp, "ML is not applicable to IP-address hosts")
            self.assertNotContains(resp, "Blocked reason:")

        pdf_resp = self.client.get(f"/report/{inv.id}/pdf/")
        self.assertEqual(pdf_resp.status_code, 200)
        self.assertTrue(pdf_resp.content.startswith(b"%PDF-"))
        json_resp = self.client.get(f"/report/{inv.id}/json/")
        self.assertEqual(json_resp.status_code, 200)
        self.assertIsNone(json.loads(json_resp.content.decode("utf-8"))["ml_prediction"])
