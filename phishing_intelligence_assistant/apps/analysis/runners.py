"""Check runner helpers for URL analysis (isolates module failures as unavailable)."""
import logging
from typing import Callable, Optional

from django.conf import settings

from apps.core.types import Finding, ParsedURL, Prediction, ThreatLookup
from apps.ml_engine.predict import predict
from apps.threat_intel import service as threat_intel_service
from apps.url_analyzer.brand import check_brand_similarity
from apps.url_analyzer.domain_checks import check_dns, check_rdap
from apps.url_analyzer.lexical import check_lexical
from apps.url_analyzer.obfuscation import check_obfuscation
from apps.url_analyzer.redirects import check_redirects

logger = logging.getLogger(__name__)


def run_lexical(parsed: ParsedURL, check_fn: Callable[[ParsedURL], list[Finding]] = check_lexical) -> list[Finding]:
    """Execute lexical heuristic checks, catching exceptions as unavailable findings."""
    try:
        return check_fn(parsed)
    except Exception as exc:
        logger.warning("Lexical checks failed: %s", exc)
        return [Finding(
            check_name="lexical.error", category="heuristic", status="unavailable", severity="info",
            explanation="Lexical heuristic checks were unavailable.",
            evidence={"error": "Module execution failed"}, source="lexical",
        )]


def run_obfuscation(parsed: ParsedURL, check_fn: Callable[[ParsedURL], list[Finding]] = check_obfuscation) -> list[Finding]:
    """Execute obfuscation checks, catching exceptions as unavailable findings."""
    try:
        return check_fn(parsed)
    except Exception as exc:
        logger.warning("Obfuscation checks failed: %s", exc)
        return [Finding(
            check_name="obfuscation.error", category="heuristic", status="unavailable", severity="info",
            explanation="Obfuscation checks were unavailable.",
            evidence={"error": "Module execution failed"}, source="obfuscation",
        )]


def run_brand(parsed: ParsedURL, check_fn: Callable[[ParsedURL], list[Finding]] = check_brand_similarity) -> list[Finding]:
    """Execute brand similarity checks, catching exceptions as unavailable findings."""
    try:
        return check_fn(parsed)
    except Exception as exc:
        logger.warning("Brand similarity checks failed: %s", exc)
        return [Finding(
            check_name="brand.error", category="heuristic", status="unavailable", severity="info",
            explanation="Brand similarity checks were unavailable.",
            evidence={"error": "Module execution failed"}, source="brand",
        )]


def run_dns_rdap(parsed: ParsedURL, dns_fn: Callable = check_dns, rdap_fn: Callable = check_rdap) -> list[Finding]:
    """Execute DNS and RDAP enrichment checks only when ENABLE_DNS_RDAP is True."""
    if not getattr(settings, "ENABLE_DNS_RDAP", False):
        return []
    timeout = float(getattr(settings, "EXTERNAL_TIMEOUT_SECONDS", 5))
    findings: list[Finding] = []
    for fn, chk, src in ((dns_fn, "dns.records", "dns"), (rdap_fn, "rdap.domain_age", "rdap")):
        try:
            findings.extend(fn(parsed, timeout=timeout))
        except Exception as exc:
            logger.warning("%s check failed: %s", src.upper(), exc)
            findings.append(Finding(
                check_name=chk, category="enrichment", status="unavailable", severity="info",
                explanation=f"{src.upper()} check was unavailable.", source=src,
            ))
    return findings


def run_redirects(parsed: ParsedURL, redirect_fn: Callable = check_redirects) -> list[Finding]:
    """Execute controlled redirect checks only when ENABLE_REDIRECT_CHECK is True."""
    if not getattr(settings, "ENABLE_REDIRECT_CHECK", False):
        return []
    timeout = float(getattr(settings, "EXTERNAL_TIMEOUT_SECONDS", 5))
    try:
        return redirect_fn(parsed, timeout=timeout)
    except Exception as exc:
        logger.warning("Redirect check failed: %s", exc)
        return [Finding(
            check_name="redirect.chain", category="enrichment", status="unavailable", severity="info",
            explanation="Redirect check was unavailable.", source="redirect",
        )]


def _ml_finding_for_prediction(pred: Prediction) -> Finding:
    """Build a Finding object from a successful ML Prediction."""
    flagged = pred.label == "phishing_like"
    explanation = (
        f"ML model scored URL as phishing-like (score {pred.score:.4f} >= {pred.threshold:.4f})."
        if flagged
        else f"ML model scored URL as benign (score {pred.score:.4f} < {pred.threshold:.4f})."
    )
    return Finding(
        check_name="ml.prediction",
        category="ml",
        status="flagged" if flagged else "clear",
        severity="medium" if flagged else "info",
        explanation=explanation,
        evidence={
            "score": pred.score, "threshold": pred.threshold,
            "model_name": pred.model_name, "model_version": pred.model_version, "label": pred.label,
        },
        source=pred.model_name,
    )


def run_ml(parsed: ParsedURL, predict_fn: Callable[[ParsedURL], Prediction] = predict) -> tuple[Optional[Prediction], list[Finding]]:
    """Execute ML prediction, skipping IP-literal hosts and mapping failures."""
    if parsed.is_ip_host:
        return None, [Finding(
            check_name="ml.prediction", category="ml", status="not_run", severity="info",
            explanation="ML is not applicable to IP-address hosts (the model was trained on domain names).",
            evidence={"reason": "ip_host"}, source="ml_engine",
        )]
    try:
        pred = predict_fn(parsed)
        return pred, [_ml_finding_for_prediction(pred)]
    except Exception as exc:
        logger.warning("ML prediction failed: %s", exc)
        return None, [Finding(
            check_name="ml.prediction", category="ml", status="unavailable", severity="info",
            explanation="ML model prediction was unavailable.",
            evidence={"error": "Model prediction unavailable"}, source="ml_engine",
        )]


def run_threat_intel(parsed: ParsedURL, intel_service=threat_intel_service) -> tuple[list[ThreatLookup], list[Finding]]:
    """Execute threat intelligence queries and return lookups and findings."""
    try:
        lookups = intel_service.query_sources(parsed, settings)
        findings = intel_service.to_findings(lookups)
        return lookups, findings
    except Exception as exc:
        logger.warning("Threat intelligence lookup failed: %s", exc)
        return [], [Finding(
            check_name="intel.service", category="intel", status="unavailable", severity="info",
            explanation="Threat intelligence lookups were unavailable.",
            evidence={"error": "Threat intelligence service unavailable"}, source="threat_intel",
        )]
