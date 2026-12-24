"""Presentation helpers for verdict, findings, check log, and recent checks."""
from typing import Any, Optional

from apps.core.types import Finding, ThreatLookup
from apps.risk_engine.explanations import get_check_title, get_why_it_matters
from apps.risk_engine.verdict import Verdict, derive_verdict

_SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}
_SOURCE_NAMES = {"phishtank": "PhishTank", "urlhaus": "URLhaus"}


def to_core_findings(finding_records: list[Any]) -> list[Finding]:
    """Convert ORM FindingRecord objects to core Finding dataclasses."""
    return [
        Finding(
            check_name=f.check_name,
            category=f.category,
            status=f.status,
            severity=f.severity,
            explanation=f.explanation,
            evidence=f.evidence,
            source=f.source,
            checked_at=f.checked_at,
        )
        for f in finding_records
    ]


def to_core_lookups(lookup_records: list[Any]) -> list[ThreatLookup]:
    """Convert ORM ThreatIntelLookupRecord objects to core ThreatLookup dataclasses."""
    return [
        ThreatLookup(
            source=lk.source,
            status=lk.query_status,
            record_id=lk.source_record_id,
            detail=lk.response_summary or {},
            queried_at=lk.queried_at,
            error=lk.error or "",
        )
        for lk in lookup_records
    ]


def derive_investigation_verdict(
    overall_level: str, finding_records: list[Any], lookup_records: list[Any]
) -> Verdict:
    """Derive user-facing Verdict from stored investigation records."""
    return derive_verdict(
        overall_level,
        to_core_findings(finding_records),
        to_core_lookups(lookup_records),
    )


def build_findings_display(finding_records: list[Any]) -> list[dict[str, Any]]:
    """Build flagged findings sorted strongest first with 'Why it matters'."""
    flagged = [f for f in finding_records if f.status == "flagged"]
    flagged.sort(key=lambda f: _SEVERITY_RANK.get(f.severity, 9))
    items: list[dict[str, Any]] = []
    for f in flagged:
        is_info = f.severity == "info"
        items.append({
            "check_name": f.check_name,
            "severity": f.severity,
            "tag": "[INFO]" if is_info else "[WARN]",
            "tag_class": "tag-info" if is_info else "tag-warn",
            "title": get_check_title(f.check_name, f.status),
            "explanation": f.explanation,
            "why_it_matters": get_why_it_matters(f.check_name),
            "hops": (f.evidence or {}).get("hops", []),
        })
    return items


def build_nothing_found(
    finding_records: list[Any], lookup_records: list[Any], ml_pred: Optional[Any]
) -> list[str]:
    """Build list of checks that completed and found no suspicious indicators."""
    lines: list[str] = []
    for lk in lookup_records:
        if lk.query_status == "no_match":
            name = _SOURCE_NAMES.get(lk.source.lower(), lk.source.title())
            lines.append(f"{name}: No match found in this source at the time of lookup")
    heuristics = [f for f in finding_records if f.category == "heuristic"]
    if not any(f.status in ("flagged", "unavailable") for f in heuristics):
        lines.append("URL structure and wording: no findings")
    if ml_pred and ml_pred.predicted_class == "benign":
        lines.append(f"ML domain model: not phishing-like ({ml_pred.score:.2f}, threshold {ml_pred.threshold:.2f})")
    for f in finding_records:
        if f.category == "enrichment" and f.status == "clear":
            lines.append(f"{get_check_title(f.check_name, f.status)}: {f.explanation}")
    return lines


def build_unavailable_items(
    finding_records: list[Any], lookup_records: list[Any]
) -> list[dict[str, str]]:
    """Build separate list of unavailable or not-completed checks."""
    items = [
        {"name": get_check_title(f.check_name, f.status), "detail": f.explanation or "Unavailable"}
        for f in finding_records if f.status == "unavailable"
    ]
    for lk in lookup_records:
        if lk.query_status == "unavailable":
            name = _SOURCE_NAMES.get(lk.source.lower(), lk.source.title())
            items.append({"name": name, "detail": lk.error or "Service unavailable"})
    return items


def build_check_log(
    parsed: Optional[Any],
    finding_records: list[Any],
    lookup_records: list[Any],
    ml_pred: Optional[Any],
) -> list[tuple[str, str]]:
    """Build real check log statuses (done / unavailable / skipped)."""
    intel_st = (
        "unavailable" if any(l.query_status == "unavailable" for l in lookup_records)
        else ("done" if any(l.query_status in ("match", "no_match") for l in lookup_records) else "skipped")
    )
    heur_st = "unavailable" if any(f.category == "heuristic" and f.status == "unavailable" for f in finding_records) else "done"
    ml_st = (
        "done" if ml_pred
        else ("unavailable" if any(f.category == "ml" and f.status == "unavailable" for f in finding_records) else "skipped")
    )
    dns_rdap = [f for f in finding_records if f.check_name.startswith(("dns.", "rdap."))]
    dr_st = (
        "unavailable" if any(f.status == "unavailable" for f in dns_rdap)
        else ("done" if any(f.status in ("flagged", "clear") for f in dns_rdap) else "skipped")
    )
    return [
        ("parse url", "done" if parsed else "unavailable"),
        ("threat feeds", intel_st),
        ("url heuristics", heur_st),
        ("ml model", ml_st),
        ("dns / rdap", dr_st),
    ]
