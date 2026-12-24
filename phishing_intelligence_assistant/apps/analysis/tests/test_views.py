"""Unit and security tests for analysis views and templates."""
import re
from datetime import date, datetime, timezone as dt_timezone
from unittest.mock import MagicMock, patch

from django.test import TestCase
from django.utils import timezone, translation

from apps.analysis.models import (
    FindingRecord,
    Investigation,
    MLPredictionRecord,
    ParsedURLRecord,
    ThreatIntelLookupRecord,
)
from apps.analysis.services import analyse_url
from apps.analysis.templatetags.dates import fmt_date, fmt_datetime
from apps.core.types import ThreatLookup
from apps.url_analyzer.defang import defang_url

LIMITATION_NOTICE = (
    "These results are indicators for investigation. They do not independently establish that a "
    "website is malicious or safe. A missing threat-feed record does not mean a URL is safe."
)


class TestAnalysisViews(TestCase):
    """Test suite for submit and result pages, including NEVER-OPEN security checks."""

    def _mock_no_match(self, parsed: object, settings: object) -> list[ThreatLookup]:
        return [
            ThreatLookup(source="phishtank", status="no_match"),
            ThreatLookup(source="urlhaus", status="no_match"),
        ]

    def test_get_submit_page_returns_200(self) -> None:
        """Assert GET request on '/' renders the submission page with 200."""
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "analysis/submit.html")
        self.assertContains(response, "PhishTank and URLhaus")

    @patch("apps.threat_intel.service.query_sources")
    def test_valid_post_redirects_to_result(self, mock_query: MagicMock) -> None:
        """Assert valid POST submission creates investigation and redirects to /result/<id>/."""
        mock_query.side_effect = self._mock_no_match
        response = self.client.post("/", {"url": "https://example.com/login"})

        self.assertEqual(response.status_code, 302)
        location = response["Location"]
        self.assertTrue(location.startswith("/result/"))

        investigation_id = int(location.strip("/").split("/")[-1])
        self.assertTrue(Investigation.objects.filter(id=investigation_id).exists())

    def test_invalid_input_shows_message_and_saves_nothing(self) -> None:
        """Assert invalid URL shows error message and does not persist records."""
        response = self.client.post("/", {"url": "ftp://unsupported.com"})

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Unsupported scheme")
        self.assertEqual(Investigation.objects.count(), 0)

    @patch("apps.threat_intel.service.query_sources")
    def test_result_page_contains_evidence_sections_and_unavailable(
        self, mock_query: MagicMock
    ) -> None:
        """Assert result page contains all required sections including unavailable checks."""
        mock_query.return_value = [
            ThreatLookup(source="phishtank", status="unavailable", error="Timeout"),
            ThreatLookup(source="urlhaus", status="no_match"),
        ]
        investigation = analyse_url("https://example.com/test")

        response = self.client.get(f"/result/{investigation.id}/")
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "analysis/result.html")

        # Section 1: Command line & Verdict
        self.assertContains(response, "analyst@phish-intel:~$")
        self.assertContains(response, "VERDICT")
        self.assertContains(response, "Inconclusive")

        # Section 3-7: Findings, Nothing found, Unavailable, Limits, Technical details
        self.assertContains(response, "Findings")
        self.assertContains(response, "Nothing found by these checks")
        self.assertContains(response, "Unavailable / not completed")
        self.assertContains(response, "What this tool cannot see")
        self.assertContains(response, "Technical details")
        self.assertContains(response, "phishtank")
        self.assertContains(response, "check log")
        self.assertContains(response, "next steps")

        # Limitation notice verbatim and no score/points/risk-band leaks
        self.assertContains(response, "This tool does not read the page content, so it can miss a fake login page.")
        self.assertContains(response, LIMITATION_NOTICE)
        self.assertNotContains(response, "Points Breakdown")
        self.assertNotContains(response, "/ 100")

    @patch("apps.threat_intel.service.query_sources")
    def test_result_threat_intel_no_match_with_record_id_and_ml_labels(
        self, mock_query: MagicMock
    ) -> None:
        """Assert record ID on no_match shows clarification text and ML labels are formatted."""
        mock_query.return_value = [
            ThreatLookup(source="phishtank", status="no_match", record_id="99999"),
            ThreatLookup(source="urlhaus", status="no_match"),
        ]
        investigation = analyse_url("https://example.com/test")

        response = self.client.get(f"/result/{investigation.id}/")
        self.assertEqual(response.status_code, 200)
        html = response.content.decode()

        # Record ID on no_match plain text
        self.assertIn("<code>99999</code>", html)
        self.assertIn("Reported to this source but not confirmed as phishing", html)
        self.assertNotIn('href="99999"', html)

        # ML label and note in technical details
        self.assertIn("not phishing-like", html.lower())
        self.assertNotIn(">benign<", html)

    def test_result_page_ml_phishing_like_label(self) -> None:
        """Assert ML predicted_class phishing_like displays as Phishing-like."""
        inv = Investigation.objects.create(
            submitted_url="https://phish.target.com",
            status="completed",
            overall_level="high",
            score=80,
            summary="High risk.",
        )
        ParsedURLRecord.objects.create(
            investigation=inv,
            original="https://phish.target.com",
            normalized="https://phish.target.com/",
            scheme="https",
            hostname="phish.target.com",
            registered_domain="target.com",
        )
        MLPredictionRecord.objects.create(
            investigation=inv,
            model_name="domain-lr",
            model_version="1.0.0",
            score=0.95,
            threshold=0.62,
            predicted_class="phishing_like",
        )
        response = self.client.get(f"/result/{inv.id}/")
        self.assertEqual(response.status_code, 200)
        html = response.content.decode()
        self.assertIn("Phishing-like", html)
        self.assertNotIn(">phishing_like<", html)

    def test_inconclusive_shows_no_score(self) -> None:
        """Assert inconclusive investigation with score None hides score line."""
        investigation = Investigation.objects.create(
            submitted_url="https://unknown-site.xyz",
            status="completed",
            overall_level="inconclusive",
            score=None,
            summary="Inconclusive: Insufficient check coverage.",
        )
        ParsedURLRecord.objects.create(
            investigation=investigation,
            original="https://unknown-site.xyz",
            normalized="https://unknown-site.xyz/",
            scheme="https",
            hostname="unknown-site.xyz",
            registered_domain="unknown-site.xyz",
        )
        FindingRecord.objects.create(
            investigation=investigation,
            check_name="lexical.check",
            category="heuristic",
            status="unavailable",
            severity="info",
            explanation="Module unavailable",
        )

        response = self.client.get(f"/result/{investigation.id}/")
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Inconclusive")
        self.assertNotContains(response, " / 100")
        self.assertNotContains(response, "higher means more suspicious")

    def test_no_open_check_at_every_risk_level(self) -> None:
        """Assert NEVER-OPEN rules: no href/iframe/img/action pointing to submitted URL."""
        test_levels = [
            ("high", 85),
            ("medium", 45),
            ("low_observed", 10),
            ("inconclusive", None),
        ]
        raw_url = "https://hostile-phish-target.example.com/login?token=abc"
        defanged = defang_url(raw_url)

        for level, score in test_levels:
            with self.subTest(level=level):
                inv = Investigation.objects.create(
                    submitted_url=raw_url,
                    status="completed",
                    overall_level=level,
                    score=score,
                    summary=f"Analysis summary for {level}.",
                )
                ParsedURLRecord.objects.create(
                    investigation=inv,
                    original=raw_url,
                    normalized="https://hostile-phish-target.example.com/login?token=abc",
                    scheme="https",
                    hostname="hostile-phish-target.example.com",
                    registered_domain="example.com",
                    path="/login",
                    query="token=abc",
                )
                FindingRecord.objects.create(
                    investigation=inv,
                    check_name="lexical.test",
                    category="heuristic",
                    status="flagged" if level == "high" else "clear",
                    severity="high" if level == "high" else "info",
                    explanation="Sample check",
                )

                response = self.client.get(f"/result/{inv.id}/")
                self.assertEqual(response.status_code, 200)
                html = response.content.decode()

                # Defanged URL must appear
                self.assertIn(defanged, html)

                # Raw submitted URL string must NOT appear anywhere in the HTML
                self.assertNotIn(raw_url, html)

                # Assert no clickable links, iframe, img, or form action pointing to submitted host
                for tag in ("a", "iframe", "img", "form"):
                    attr = "src" if tag in ("iframe", "img") else ("href" if tag == "a" else "action")
                    matches = re.findall(rf'<{tag}[^>]*{attr}=["\']([^"\']+)["\']', html, re.IGNORECASE)
                    for target in matches:
                        self.assertNotIn("hostile-phish-target.example.com", target)
                        self.assertNotIn("hxxp", target)

    def test_xss_url_is_escaped(self) -> None:
        """Assert malicious script tags in submitted URLs are HTML-escaped."""
        xss_url = "http://example.com/search?q=<script>alert('xss')</script>"
        inv = Investigation.objects.create(
            submitted_url=xss_url,
            status="completed",
            overall_level="medium",
            score=30,
            summary="Medium risk.",
        )
        ParsedURLRecord.objects.create(
            investigation=inv,
            original=xss_url,
            normalized="http://example.com/search?q=%3Cscript%3Ealert('xss')%3C/script%3E",
            scheme="http",
            hostname="example.com",
            registered_domain="example.com",
        )

        response = self.client.get(f"/result/{inv.id}/")
        self.assertEqual(response.status_code, 200)
        html = response.content.decode()
        self.assertNotIn("<script>alert('xss')</script>", html)
        self.assertIn("&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;", html)

    def test_word_safe_never_appears_in_result_page(self) -> None:
        """Assert word 'safe' never appears outside of the verbatim limitation notice."""
        levels = ["high", "medium", "low_observed", "inconclusive"]
        for level in levels:
            inv = Investigation.objects.create(
                submitted_url="https://clean-site.org",
                status="completed",
                overall_level=level,
                score=10 if level != "inconclusive" else None,
                summary=f"Assessment result for {level}.",
            )
            ParsedURLRecord.objects.create(
                investigation=inv,
                original="https://clean-site.org",
                normalized="https://clean-site.org/",
                scheme="https",
                hostname="clean-site.org",
                registered_domain="clean-site.org",
            )
            FindingRecord.objects.create(
                investigation=inv,
                check_name="lexical.length",
                category="heuristic",
                status="clear",
                severity="info",
                explanation="Length within acceptable bounds.",
            )

            response = self.client.get(f"/result/{inv.id}/")
            self.assertEqual(response.status_code, 200)
            html = response.content.decode()

            # Ensure 'safe' is never used as badge, status, or level
            self.assertNotIn("badge--safe", html)
            self.assertNotIn("status: safe", html.lower())
            self.assertNotIn("verdict: safe", html.lower())

            # Remove all occurrences of the verbatim limitation notice from HTML
            # and verify the word 'safe' does not appear anywhere else
            notice_pattern = re.compile(re.escape(LIMITATION_NOTICE), re.IGNORECASE)
            html_without_notice = notice_pattern.sub("", html)
            self.assertNotIn("safe", html_without_notice.lower())


class TestDateFormattingDisplay(TestCase):
    """Test suite for uniform English date and datetime formatting filters and views."""

    def test_fmt_date_filter(self) -> None:
        """Assert fmt_date formats date and ISO string to d-M-Y."""
        d = date(2026, 11, 24)
        self.assertEqual(fmt_date(d), "24-Nov-2026")
        self.assertEqual(fmt_date("2026-11-24"), "24-Nov-2026")

    def test_fmt_datetime_filter(self) -> None:
        """Assert fmt_datetime formats to d-M-Y h:i A IST handling noon, midnight, and UTC->IST."""
        dt_pm = datetime(2026, 11, 24, 15, 22)
        self.assertEqual(fmt_datetime(dt_pm), "24-Nov-2026 03:22 PM IST")

        dt_midnight = datetime(2026, 11, 24, 0, 5)
        self.assertEqual(fmt_datetime(dt_midnight), "24-Nov-2026 12:05 AM IST")

        dt_noon = datetime(2026, 11, 24, 12, 30)
        self.assertEqual(fmt_datetime(dt_noon), "24-Nov-2026 12:30 PM IST")

        dt_utc = datetime(2026, 11, 24, 15, 22, tzinfo=dt_timezone.utc)
        self.assertEqual(fmt_datetime(dt_utc), "24-Nov-2026 08:52 PM IST")

    def test_none_gives_dash(self) -> None:
        """Assert None or empty values return '-'."""
        self.assertEqual(fmt_date(None), "-")
        self.assertEqual(fmt_datetime(None), "-")
        self.assertEqual(fmt_date(""), "-")
        self.assertEqual(fmt_datetime(""), "-")

    def test_english_locale_override(self) -> None:
        """Assert formatting stays in English regardless of active translation locale."""
        cur_lang = translation.get_language()
        try:
            translation.activate("de")
            d = date(2026, 3, 24)
            dt = datetime(2026, 3, 24, 15, 22)
            self.assertEqual(fmt_date(d), "24-Mar-2026")
            self.assertEqual(fmt_datetime(dt), "24-Mar-2026 03:22 PM IST")
        finally:
            translation.activate(cur_lang)

    def test_pages_display_new_format(self) -> None:
        """Assert result, history, and dashboard pages render dates in the unified IST format."""
        from zoneinfo import ZoneInfo

        target_dt = timezone.now().replace(hour=15, minute=22, second=0, microsecond=0)
        ist_dt = target_dt.astimezone(ZoneInfo("Asia/Kolkata"))
        expected_date = ist_dt.strftime("%d-%b-%Y")
        expected_dt = f"{ist_dt.strftime('%d-%b-%Y %I:%M %p')} IST"
        inv = Investigation.objects.create(
            submitted_url="https://date-format-check.com/login",
            overall_level="high",
            score=85,
            summary="High risk assessment.",
        )
        Investigation.objects.filter(id=inv.id).update(submitted_at=target_dt)
        ParsedURLRecord.objects.create(
            investigation=inv,
            original="https://date-format-check.com/login",
            normalized="https://date-format-check.com/login",
            scheme="https",
            hostname="date-format-check.com",
            registered_domain="date-format-check.com",
        )
        ThreatIntelLookupRecord.objects.create(
            investigation=inv,
            source="phishtank",
            matched=True,
            query_status="match",
            queried_at=target_dt,
        )

        # 1. Result page
        res_resp = self.client.get(f"/result/{inv.id}/")
        self.assertEqual(res_resp.status_code, 200)
        res_html = res_resp.content.decode()
        self.assertIn(expected_dt, res_html)

        # 2. History page
        hist_resp = self.client.get("/history/")
        self.assertEqual(hist_resp.status_code, 200)
        hist_html = hist_resp.content.decode()
        self.assertIn(expected_dt, hist_html)

        # 3. Dashboard page
        dash_resp = self.client.get("/dashboard/")
        self.assertEqual(dash_resp.status_code, 200)
        dash_html = dash_resp.content.decode()
        self.assertIn(expected_date, dash_html)


class TestDesignFoundation(TestCase):
    """Tests for dark terminal foundation, main page recent checks, and no inline styles."""

    def test_main_page_renders_shell_and_empty_recent(self) -> None:
        """Assert '/' renders 200 with terminal header, active nav, and empty recent state."""
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        html = response.content.decode()
        self.assertIn("phish-intel", html)
        self.assertIn("Is this URL worth checking?", html)
        self.assertIn("run check", html)
        self.assertIn("What gets checked", html)
        self.assertIn("No checks yet", html)
        self.assertIn('class="is-active">analyse</a>', html)

    def test_main_page_recent_checks_latest_four_defanged(self) -> None:
        """Assert '/' shows at most 4 latest investigations defanged and never clickable."""
        for idx in range(5):
            Investigation.objects.create(
                submitted_url=f"https://recent-{idx}.example.com/path",
                overall_level="low_observed",
                score=0,
                summary="No indicators.",
            )
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        html = response.content.decode()
        self.assertNotIn("recent-0", html)
        for idx in range(1, 5):
            self.assertIn(f"hxxps://recent-{idx}[.]example[.]com/path", html)
            self.assertNotIn(f"https://recent-{idx}.example.com/path", html)
        self.assertIn("no indicators", html)

    def test_no_open_and_no_score_for_every_verdict_on_result_page(self) -> None:
        """Assert result page hides score/points and obeys NEVER-OPEN for all 5 verdicts."""
        cases = [
            ("high", 90, [], "Investigate"),
            ("medium", 40, [], "Take a closer look"),
            ("low_observed", 2, [("dns.records", "enrichment", "flagged", "low")], "Quick look suggested"),
            ("low_observed", 0, [], "No indicators found"),
            ("inconclusive", None, [], "Inconclusive"),
        ]
        for idx, (lvl, sc, findings_spec, expected_verdict) in enumerate(cases):
            raw = f"https://verdict-{idx}.example.com/login?a=1"
            inv = Investigation.objects.create(submitted_url=raw, overall_level=lvl, score=sc, summary="x")
            for chk, cat, st, sev in findings_spec:
                FindingRecord.objects.create(
                    investigation=inv, check_name=chk, category=cat, status=st, severity=sev, explanation="ind"
                )
            resp = self.client.get(f"/result/{inv.id}/")
            self.assertEqual(resp.status_code, 200)
            html = resp.content.decode()
            self.assertIn(expected_verdict, html)
            self.assertIn(defang_url(raw), html)
            self.assertNotIn(raw, html)
            self.assertNotIn("Points Breakdown", html)
            self.assertNotIn("/ 100", html)
            self.assertNotIn("High risk", html)
            self.assertNotIn("Medium risk", html)
            self.assertNotIn("Low observed risk", html)

    def test_clear_dns_records_titled_dns_records_not_no_address_records(self) -> None:
        """Assert clear dns.records finding renders as 'DNS records' in Nothing found."""
        inv = Investigation.objects.create(
            submitted_url="https://dns-ok.example.com", overall_level="low_observed", score=0, summary="x"
        )
        FindingRecord.objects.create(
            investigation=inv, check_name="dns.records", category="enrichment",
            status="clear", severity="info", explanation="A/AAAA records resolved.",
        )
        resp = self.client.get(f"/result/{inv.id}/")
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "DNS records: A/AAAA records resolved.")
        self.assertNotContains(resp, "No address records")

    def test_no_inline_styles_in_templates(self) -> None:
        """Assert no HTML template contains an inline style= attribute."""
        from pathlib import Path
        from django.conf import settings

        templates_dir = Path(settings.BASE_DIR) / "templates"
        for html_file in templates_dir.rglob("*.html"):
            content = html_file.read_text(encoding="utf-8")
            self.assertNotIn("style=", content, f"Inline style found in {html_file}")


