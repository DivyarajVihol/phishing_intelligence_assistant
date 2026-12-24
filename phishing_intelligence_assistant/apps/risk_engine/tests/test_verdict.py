"""Unit tests for user-facing verdict derivation and 'Why it matters' explanations."""
import unittest

from apps.core.types import Finding, ThreatLookup
from apps.risk_engine.explanations import GENERIC_WHY_IT_MATTERS, get_check_title, get_why_it_matters
from apps.risk_engine.verdict import (
    VERDICT_CLOSER_LOOK,
    VERDICT_INCONCLUSIVE,
    VERDICT_INVESTIGATE,
    VERDICT_NO_INDICATORS,
    VERDICT_QUICK_LOOK,
    derive_verdict,
)


def _finding(check_name: str = "lexical.url_length", status: str = "clear", severity: str = "info") -> Finding:
    return Finding(check_name=check_name, category="heuristic", status=status, severity=severity, explanation="x")


class TestVerdictRules(unittest.TestCase):
    """Verify all 6 verdict rules in docs/09_REDESIGN.md and info-finding behaviour."""

    def test_high_level_gives_investigate(self) -> None:
        self.assertEqual(derive_verdict("high", []), VERDICT_INVESTIGATE)

    def test_inconclusive_level_gives_inconclusive(self) -> None:
        self.assertEqual(derive_verdict("inconclusive", [_finding(status="flagged", severity="low")]), VERDICT_INCONCLUSIVE)

    def test_medium_level_gives_closer_look(self) -> None:
        self.assertEqual(derive_verdict("medium", []), VERDICT_CLOSER_LOOK)

    def test_high_domain_age_alone_gives_closer_look(self) -> None:
        rdap_high = Finding(
            check_name="rdap.domain_age", category="enrichment", status="flagged",
            severity="high", explanation="Domain age is 5 days.",
        )
        self.assertEqual(derive_verdict("low_observed", [rdap_high]), VERDICT_CLOSER_LOOK)

    def test_medium_domain_age_plus_ml_gives_closer_look(self) -> None:
        rdap_med = Finding(
            check_name="rdap.domain_age", category="enrichment", status="flagged",
            severity="medium", explanation="Domain age is 25 days.",
        )
        ml_flagged = Finding(
            check_name="ml.prediction", category="ml", status="flagged",
            severity="medium", explanation="ML scored phishing-like.",
        )
        self.assertEqual(derive_verdict("low_observed", [rdap_med, ml_flagged]), VERDICT_CLOSER_LOOK)

    def test_ml_alone_gives_quick_look(self) -> None:
        ml_flagged = Finding(
            check_name="ml.prediction", category="ml", status="flagged",
            severity="medium", explanation="ML scored phishing-like.",
        )
        self.assertEqual(derive_verdict("low_observed", [ml_flagged]), VERDICT_QUICK_LOOK)

    def test_parivaahan_low_dns_finding_gives_quick_look(self) -> None:
        dns_low = Finding(
            check_name="dns.records", category="enrichment", status="flagged",
            severity="low", explanation="No A or AAAA records found.",
        )
        rdap_info = Finding(
            check_name="rdap.domain_age", category="enrichment", status="clear",
            severity="info", explanation="Domain age is 93 days.",
        )
        self.assertEqual(derive_verdict("low_observed", [dns_low, rdap_info]), VERDICT_QUICK_LOOK)

    def test_unavailable_finding_or_lookup_gives_inconclusive(self) -> None:
        self.assertEqual(derive_verdict("low_observed", [_finding(status="unavailable")]), VERDICT_INCONCLUSIVE)
        lk = ThreatLookup(source="phishtank", status="unavailable")
        self.assertEqual(derive_verdict("low_observed", [], [lk]), VERDICT_INCONCLUSIVE)

    def test_clear_and_info_findings_give_no_indicators(self) -> None:
        info_flagged = _finding(check_name="rdap.domain_age", status="flagged", severity="info")
        self.assertEqual(derive_verdict("low_observed", [info_flagged, _finding(status="clear")]), VERDICT_NO_INDICATORS)

    def test_explanations_known_and_fallback(self) -> None:
        self.assertNotEqual(get_why_it_matters("dns.records"), GENERIC_WHY_IT_MATTERS)
        self.assertEqual(get_why_it_matters("unknown.custom_check"), GENERIC_WHY_IT_MATTERS)
        self.assertEqual(get_check_title("dns.records", "flagged"), "No address records")
        self.assertEqual(get_check_title("dns.records", "clear"), "DNS records")
