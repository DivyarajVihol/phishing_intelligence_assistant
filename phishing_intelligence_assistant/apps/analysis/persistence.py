"""Persistence and view-context builders for URL investigations."""
from typing import Optional

from django.db import transaction

from apps.analysis.models import (
    FindingRecord,
    Investigation,
    MLPredictionRecord,
    ParsedURLRecord,
    ThreatIntelLookupRecord,
)
from apps.core.types import Assessment, Finding, ParsedURL, Prediction, ThreatLookup
from apps.risk_engine.engine import assess

_LEVEL_MAP = {
    "high": ("High risk", "badge--high"),
    "medium": ("Medium risk", "badge--medium"),
    "low_observed": ("Low observed risk", "badge--low"),
    "inconclusive": ("Inconclusive", "badge--inconclusive"),
}


def _save_parsed_url(investigation: Investigation, parsed: ParsedURL) -> None:
    """Create the ParsedURLRecord associated with an investigation."""
    ParsedURLRecord.objects.create(
        investigation=investigation,
        original=parsed.original,
        normalized=parsed.normalized,
        scheme=parsed.scheme,
        scheme_assumed=parsed.scheme_assumed,
        hostname=parsed.hostname,
        subdomain=parsed.subdomain,
        registered_domain=parsed.registered_domain,
        suffix=parsed.suffix,
        port=parsed.port,
        userinfo=parsed.userinfo,
        path=parsed.path,
        query=parsed.query,
        fragment=parsed.fragment,
        is_ip_host=parsed.is_ip_host,
    )


def _save_findings(investigation: Investigation, findings: list[Finding]) -> None:
    """Bulk-create FindingRecord rows for an investigation."""
    FindingRecord.objects.bulk_create([
        FindingRecord(
            investigation=investigation,
            check_name=f.check_name,
            category=f.category,
            status=f.status,
            severity=f.severity,
            explanation=f.explanation,
            evidence=f.evidence,
            source=f.source,
            checked_at=f.checked_at,
        ) for f in findings
    ])


def _save_lookups(investigation: Investigation, lookups: list[ThreatLookup]) -> None:
    """Bulk-create ThreatIntelLookupRecord rows for an investigation."""
    ThreatIntelLookupRecord.objects.bulk_create([
        ThreatIntelLookupRecord(
            investigation=investigation,
            source=lk.source,
            queried_at=lk.queried_at,
            query_status=lk.status,
            matched=(lk.status == "match"),
            source_record_id=lk.record_id,
            response_summary=lk.detail,
            error=lk.error,
        ) for lk in lookups
    ])


def save_investigation(
    raw: str, parsed: ParsedURL, findings: list[Finding], lookups: list[ThreatLookup],
    ml_pred: Optional[Prediction], assessment: Assessment,
) -> Investigation:
    """Persist investigation and its related analytical records."""
    with transaction.atomic():
        investigation = Investigation.objects.create(
            submitted_url=raw, status="completed", overall_level=assessment.level,
            score=assessment.score, summary=assessment.summary,
            model_version=ml_pred.model_version if ml_pred else "",
        )
        _save_parsed_url(investigation, parsed)
        _save_findings(investigation, findings)
        _save_lookups(investigation, lookups)
        if ml_pred is not None:
            MLPredictionRecord.objects.create(
                investigation=investigation, model_name=ml_pred.model_name,
                model_version=ml_pred.model_version, predicted_class=ml_pred.label,
                score=ml_pred.score, threshold=ml_pred.threshold,
            )
        return investigation


def get_investigation_context(investigation: Investigation) -> dict:
    """Prepare structured template context for investigation result page."""
    finding_records = list(investigation.findings.all())
    lookups = list(investigation.threat_lookups.all())
    finding_objs = [
        Finding(
            check_name=f.check_name, category=f.category, status=f.status,
            severity=f.severity, explanation=f.explanation, evidence=f.evidence,
            source=f.source, checked_at=f.checked_at,
        ) for f in finding_records
    ]
    assessment = assess(finding_objs)
    label, badge_cls = _LEVEL_MAP.get(
        investigation.overall_level, ("Inconclusive", "badge--inconclusive")
    )
    return {
        "investigation": investigation,
        "parsed": investigation.parsed_urls.first(),
        "ml_pred": investigation.ml_predictions.first(),
        "level_label": label,
        "badge_class": badge_cls,
        "assessment": assessment,
        "show_score": (investigation.overall_level != "inconclusive" and assessment.score is not None),
        "threat_lookups": lookups,
        "local_findings": [f for f in finding_records if f.category == "heuristic" and f.status != "unavailable"],
        "enrichment_findings": [f for f in finding_records if f.category == "enrichment" and f.status != "unavailable"],
        "unavailable_findings": [f for f in finding_records if f.status == "unavailable"],
        "unavailable_lookups": [l for l in lookups if l.query_status == "unavailable"],
    }
