"""User-facing verdict derivation from internal assessment and findings (plain Python)."""
from dataclasses import dataclass
from typing import Optional

from apps.core.types import Finding, ThreatLookup
from apps.risk_engine.engine import _resolve_group


@dataclass(frozen=True)
class Verdict:
    """User-facing triage verdict derived from internal assessment and findings."""

    key: str
    label: str
    short_label: str
    symbol: str
    css_class: str
    sentence: str


VERDICT_INVESTIGATE = Verdict(
    key="investigate",
    label="Investigate",
    short_label="investigate",
    symbol="x",
    css_class="verdict--investigate",
    sentence="Strong indicators or a threat-feed match. Treat this link as suspicious.",
)

VERDICT_CLOSER_LOOK = Verdict(
    key="closer_look",
    label="Take a closer look",
    short_label="closer look",
    symbol="!!",
    css_class="verdict--closer",
    sentence="Several indicators were found. A closer look is recommended.",
)

VERDICT_QUICK_LOOK = Verdict(
    key="quick_look",
    label="Quick look suggested",
    short_label="quick look",
    symbol="!",
    css_class="verdict--quick",
    sentence="Minor indicators found. Nothing conclusive, but read the findings before trusting this link.",
)

VERDICT_NO_INDICATORS = Verdict(
    key="no_indicators",
    label="No indicators found",
    short_label="no indicators",
    symbol="--",
    css_class="verdict--clear",
    sentence="These checks found nothing. This is not a clearance.",
)

VERDICT_INCONCLUSIVE = Verdict(
    key="inconclusive",
    label="Inconclusive",
    short_label="inconclusive",
    symbol="?",
    css_class="verdict--inconclusive",
    sentence="Not enough checks completed to give a view.",
)


def derive_verdict(
    level: str,
    findings: list[Finding],
    lookups: Optional[list[ThreatLookup]] = None,
) -> Verdict:
    """Derive user-facing Verdict from internal level and findings (first match wins)."""
    if level == "high":
        return VERDICT_INVESTIGATE
    if level == "inconclusive":
        return VERDICT_INCONCLUSIVE
    if level == "medium":
        return VERDICT_CLOSER_LOOK

    if level == "low_observed":
        has_high = any(f.status == "flagged" and f.severity == "high" for f in findings)
        med_high_groups = {
            _resolve_group(f)
            for f in findings
            if f.status == "flagged" and (f.severity in ("medium", "high") or f.category == "ml")
        }
        if has_high or len(med_high_groups) >= 2:
            return VERDICT_CLOSER_LOOK

    has_flagged_finding = any(
        f.status == "flagged" and f.severity in ("low", "medium", "high")
        for f in findings
    )
    if level == "low_observed" and has_flagged_finding:
        return VERDICT_QUICK_LOOK

    has_unavailable = any(f.status == "unavailable" for f in findings) or any(
        lk.status == "unavailable" for lk in (lookups or [])
    )
    if has_unavailable:
        return VERDICT_INCONCLUSIVE

    return VERDICT_NO_INDICATORS
