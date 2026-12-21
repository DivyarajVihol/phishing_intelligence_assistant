"""Analysis service orchestrator (Phase 9)."""
from django.conf import settings

from apps.analysis.models import Investigation
from apps.analysis.persistence import get_investigation_context, save_investigation
from apps.analysis.runners import (
    run_brand,
    run_dns_rdap,
    run_lexical,
    run_ml,
    run_obfuscation,
    run_redirects,
    run_threat_intel,
)
from apps.ml_engine.predict import predict
from apps.risk_engine.engine import assess
from apps.threat_intel import service as threat_intel_service
from apps.url_analyzer.brand import check_brand_similarity
from apps.url_analyzer.domain_checks import check_dns, check_rdap
from apps.url_analyzer.lexical import check_lexical
from apps.url_analyzer.obfuscation import check_obfuscation
from apps.url_analyzer.parser import parse_url
from apps.url_analyzer.redirects import check_redirects

__all__ = ["analyse_url", "get_investigation_context"]


def analyse_url(raw: str) -> Investigation:
    """Analyze a suspicious URL end-to-end and persist investigation records."""
    max_len = int(getattr(settings, "MAX_URL_LENGTH", 2048))
    parsed = parse_url(raw, max_len=max_len)

    lexical_findings = run_lexical(parsed, check_fn=check_lexical)
    obfuscation_findings = run_obfuscation(parsed, check_fn=check_obfuscation)
    brand_findings = run_brand(parsed, check_fn=check_brand_similarity)
    ml_pred, ml_findings = run_ml(parsed, predict_fn=predict)
    lookups, intel_findings = run_threat_intel(parsed, intel_service=threat_intel_service)
    enrichment_findings = (
        run_dns_rdap(parsed, dns_fn=check_dns, rdap_fn=check_rdap)
        + run_redirects(parsed, redirect_fn=check_redirects)
    )

    all_findings = (
        lexical_findings + obfuscation_findings + brand_findings
        + ml_findings + intel_findings + enrichment_findings
    )
    assessment = assess(all_findings)

    return save_investigation(
        raw=raw,
        parsed=parsed,
        findings=all_findings,
        lookups=lookups,
        ml_pred=ml_pred,
        assessment=assessment,
    )
