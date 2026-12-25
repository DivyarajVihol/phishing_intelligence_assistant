"""Offline evaluation pipeline and metric aggregation (plain Python)."""
from collections import Counter
from dataclasses import dataclass
from typing import Callable, Optional

from apps.core.types import Finding, ParsedURL, Prediction
from apps.ml_engine.predict import predict
from apps.risk_engine.engine import assess
from apps.risk_engine.verdict import derive_verdict
from apps.url_analyzer.brand import check_brand_similarity
from apps.url_analyzer.defang import defang_url
from apps.url_analyzer.lexical import check_lexical
from apps.url_analyzer.obfuscation import check_obfuscation

VERDICT_KEYS = ("investigate", "closer_look", "quick_look", "no_indicators", "inconclusive")
QUICK_OR_HIGHER = {"quick_look", "closer_look", "investigate"}
CLOSER_OR_HIGHER = {"closer_look", "investigate"}
TARGET_TLDS = ("com", "nl", "in")


@dataclass(frozen=True)
class EvalRecord:
    """Single URL evaluation outcome."""

    url: str
    defanged_url: str
    registered_domain: str
    suffix: str
    verdict_key: str
    verdict_label: str
    flagged_checks: tuple[str, ...]
    score: Optional[int]
    level: str


def _not_run_external_findings() -> list[Finding]:
    """Return not_run findings for feeds, DNS, RDAP, and redirects."""
    specs = (
        ("intel.phishtank", "intel", "phishtank"),
        ("intel.urlhaus", "intel", "urlhaus"),
        ("dns.records", "enrichment", "dns"),
        ("rdap.domain_age", "enrichment", "rdap"),
        ("redirect.chain", "enrichment", "redirect"),
    )
    return [
        Finding(
            check_name=name, category=cat, status="not_run", severity="info",
            explanation=f"{src} not run in offline baseline.", source=src,
        )
        for name, cat, src in specs
    ]


def _run_ml_offline(
    parsed: ParsedURL, predict_fn: Callable[[ParsedURL], Prediction],
) -> Finding:
    """Run ML prediction or return not_run for IP-literal hosts."""
    if parsed.is_ip_host:
        return Finding(
            check_name="ml.prediction", category="ml", status="not_run",
            severity="info", explanation="ML skipped for IP host.", source="ml_engine",
        )
    pred = predict_fn(parsed)
    flagged = pred.label == "phishing_like"
    return Finding(
        check_name="ml.prediction", category="ml",
        status="flagged" if flagged else "clear",
        severity="medium" if flagged else "info",
        explanation=f"ML score {pred.score:.4f} (threshold {pred.threshold:.4f}).",
        evidence={"score": pred.score, "threshold": pred.threshold},
        source=pred.model_name,
    )


def evaluate_url(
    parsed: ParsedURL, predict_fn: Callable[[ParsedURL], Prediction] = predict,
) -> EvalRecord:
    """Run local URL pipeline (no DB, no network) and derive verdict."""
    findings = (
        check_lexical(parsed)
        + check_obfuscation(parsed)
        + check_brand_similarity(parsed)
        + [_run_ml_offline(parsed, predict_fn)]
        + _not_run_external_findings()
    )
    assessment = assess(findings)
    verdict = derive_verdict(assessment.level, findings)
    flagged = tuple(
        f.check_name for f in findings
        if f.status == "flagged" and f.severity != "info"
    )
    return EvalRecord(
        url=parsed.original,
        defanged_url=defang_url(parsed.original),
        registered_domain=parsed.registered_domain,
        suffix=parsed.suffix.lower(),
        verdict_key=verdict.key,
        verdict_label=verdict.label,
        flagged_checks=flagged,
        score=assessment.score,
        level=assessment.level,
    )


def _tld_breakdown(records: list[EvalRecord]) -> dict[str, dict]:
    """Compute detection/flagging rates for target TLDs (.com, .nl, .in)."""
    out: dict[str, dict] = {}
    for tld in TARGET_TLDS:
        subset = [r for r in records if r.suffix == tld]
        n = len(subset)
        quick = sum(1 for r in subset if r.verdict_key in QUICK_OR_HIGHER)
        closer = sum(1 for r in subset if r.verdict_key in CLOSER_OR_HIGHER)
        out[tld] = {
            "total": n,
            "quick_count": quick,
            "quick_rate": (quick / n) if n else 0.0,
            "closer_count": closer,
            "closer_rate": (closer / n) if n else 0.0,
        }
    return out


def summarize_set(records: list[EvalRecord], is_positive_set: bool) -> dict:
    """Aggregate verdict counts, rates, TLD stats, check causes, and samples."""
    total = len(records)
    verdict_counts = {k: 0 for k in VERDICT_KEYS}
    for r in records:
        verdict_counts[r.verdict_key] = verdict_counts.get(r.verdict_key, 0) + 1
    quick_n = sum(verdict_counts[k] for k in QUICK_OR_HIGHER)
    closer_n = sum(verdict_counts[k] for k in CLOSER_OR_HIGHER)
    check_counts = Counter(chk for r in records for chk in r.flagged_checks)
    if is_positive_set:
        samples = [r for r in records if r.verdict_key not in QUICK_OR_HIGHER][:10]
    else:
        samples = [r for r in records if r.verdict_key in QUICK_OR_HIGHER][:10]
    return {
        "total": total,
        "verdict_counts": verdict_counts,
        "quick_or_higher_count": quick_n,
        "quick_or_higher_rate": (quick_n / total) if total else 0.0,
        "closer_or_higher_count": closer_n,
        "closer_or_higher_rate": (closer_n / total) if total else 0.0,
        "tlds": _tld_breakdown(records),
        "check_counts": dict(check_counts.most_common()),
        "samples": samples,
    }
