"""Fake-lookup tests for ml.evaluation.age_study."""
import logging
import tempfile
import unittest
from pathlib import Path

from apps.core.types import Finding, ParsedURL
from ml.evaluation.age_study import run_age_study


class AgeStudyTests(unittest.TestCase):
    """Tests for RDAP age study using fake lookups (no network)."""

    def test_age_study_skips_shared_hosting_caches_and_writes_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ds = root / "dataset.csv"
            ds.write_text("registered_domain\n", encoding="utf-8")
            pt = root / "phishtrap.csv"
            pt.write_text(
                "url,label,source,first_seen\n"
                "https://1.2.3.4/login,1,phishing_database,2026-10-03\n"
                "https://bad.github.io/x,1,phishing_database,2026-10-03\n"
                "https://new-phish.com/a,1,phishing_database,2026-10-03\n"
                "https://old-phish.com/a,1,phishing_database,2026-10-01\n",
                encoding="utf-8",
            )
            maj = root / "majestic.csv"
            maj.write_text("GlobalRank,Domain\n50001,good-site.com\n50002,app.herokuapp.com\n", encoding="utf-8")
            cache_csv = root / "cache.csv"
            out_md = root / "AGE_STUDY.md"
            calls: list[str] = []

            def fake_rdap(parsed: ParsedURL) -> list[Finding]:
                calls.append(parsed.registered_domain)
                ages = {"new-phish.com": 10, "old-phish.com": 120, "good-site.com": 400}
                age = ages.get(parsed.registered_domain)
                if age is None:
                    return [Finding("rdap.domain_age", "enrichment", "unavailable", "info", "missing", {}, "rdap")]
                return [Finding("rdap.domain_age", "enrichment", "clear", "info", "ok", {"age_days": age}, "rdap")]

            run_age_study(pt, maj, ds, cache_csv, out_md, limit=10, seed=42, rdap_fn=fake_rdap, delay_seconds=0.0)
            self.assertEqual(set(calls), {"new-phish.com", "old-phish.com", "good-site.com"})
            calls.clear()
            run_age_study(pt, maj, ds, cache_csv, out_md, limit=10, seed=42, rdap_fn=fake_rdap, delay_seconds=0.0)
            self.assertEqual(calls, [])
            text = out_md.read_text(encoding="utf-8")
            self.assertIn("Age Distribution by Set", text)
            self.assertIn("Flagged Count by Age Cut-off", text)
            self.assertIn("Dead or removed domains", text)

    def test_age_study_stops_cleanly_on_rate_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ds = root / "dataset.csv"
            ds.write_text("registered_domain\n", encoding="utf-8")
            pt = root / "phishtrap.csv"
            pt.write_text(
                "url,label,source,first_seen\n"
                "https://first.com/a,1,phishing_database,2026-10-03\n"
                "https://second.com/a,1,phishing_database,2026-10-02\n",
                encoding="utf-8",
            )
            maj = root / "majestic.csv"
            maj.write_text("GlobalRank,Domain\n50001,benign.com\n", encoding="utf-8")
            cache_csv = root / "cache.csv"
            out_md = root / "AGE_STUDY.md"
            rdap_logger = logging.getLogger("apps.url_analyzer.domain_checks")

            def rate_limited_rdap(parsed: ParsedURL) -> list[Finding]:
                if parsed.registered_domain == "second.com":
                    rdap_logger.warning("RDAP lookup failed: 429 Too Many Requests")
                    return [Finding("rdap.domain_age", "enrichment", "unavailable", "info", "429", {}, "rdap")]
                return [Finding("rdap.domain_age", "enrichment", "clear", "info", "ok", {"age_days": 5}, "rdap")]

            run_age_study(pt, maj, ds, cache_csv, out_md, limit=10, seed=42, rdap_fn=rate_limited_rdap, delay_seconds=0.0)
            self.assertIn("Rate-limited early stop**: Yes", out_md.read_text(encoding="utf-8"))
            self.assertIn("first.com,5", cache_csv.read_text(encoding="utf-8"))
            self.assertNotIn("second.com", cache_csv.read_text(encoding="utf-8"))
