"""Markdown report renderer for docs/BASELINE.md."""
from ml.evaluation.pipeline import VERDICT_KEYS

VERDICT_DISPLAY = {
    "investigate": "Investigate",
    "closer_look": "Take a closer look",
    "quick_look": "Quick look suggested",
    "no_indicators": "No indicators found",
    "inconclusive": "Inconclusive",
}


def _pct(val: float) -> str:
    """Format a 0-1 ratio as a percentage string."""
    return f"{val * 100:.2f}%"


def _verdict_table(summaries: dict[str, dict]) -> list[str]:
    """Build verdict count table across all evaluation sets."""
    lines = [
        "## Verdict Counts per Set",
        "",
        "| Set | Total | Investigate | Take a closer look | Quick look suggested | No indicators found | Inconclusive |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for name, s in summaries.items():
        vc = s["verdict_counts"]
        row = [str(s["total"])] + [str(vc.get(k, 0)) for k in VERDICT_KEYS]
        lines.append(f"| {name} | " + " | ".join(row) + " |")
    return lines


def _rates_table(summaries: dict[str, dict]) -> list[str]:
    """Build detection rate and false-alarm rate summary table."""
    lines = [
        "",
        "## Detection & False-Alarm Rates",
        "",
        "| Set | Role | Quick look or higher | Closer look or higher |",
        "|---|---|---:|---:|",
    ]
    for name, s in summaries.items():
        role = "Detection rate (phishing)" if "Phishing" in name else "False-alarm rate (benign)"
        q = f"{s['quick_or_higher_count']}/{s['total']} ({_pct(s['quick_or_higher_rate'])})"
        c = f"{s['closer_or_higher_count']}/{s['total']} ({_pct(s['closer_or_higher_rate'])})"
        lines.append(f"| {name} | {role} | {q} | {c} |")
    return lines


def _tld_table(summaries: dict[str, dict]) -> list[str]:
    """Build per-TLD (.com, .nl, .in) breakdown table."""
    lines = [
        "",
        "## TLD Breakdown (`.com`, `.nl`, `.in`)",
        "",
        "| Set | TLD | Count | Quick look or higher | Closer look or higher |",
        "|---|---|---:|---:|---:|",
    ]
    for name, s in summaries.items():
        for tld, stats in s["tlds"].items():
            q = f"{stats['quick_count']}/{stats['total']} ({_pct(stats['quick_rate'])})"
            c = f"{stats['closer_count']}/{stats['total']} ({_pct(stats['closer_rate'])})"
            lines.append(f"| {name} | `.{tld}` | {stats['total']} | {q} | {c} |")
    return lines


def _check_causes_section(summaries: dict[str, dict]) -> list[str]:
    """Build table of which checks caused flags in each set."""
    lines = [
        "",
        "## Checks Causing Flags",
        "",
        "| Set | Check (`check_name`) | Flagged URLs |",
        "|---|---|---:|",
    ]
    for name, s in summaries.items():
        if not s["check_counts"]:
            lines.append(f"| {name} | *(none)* | 0 |")
            continue
        for chk, count in s["check_counts"].items():
            lines.append(f"| {name} | `{chk}` | {count} |")
    return lines


def _samples_section(title: str, records: list) -> list[str]:
    """Build defanged sample list for missed phishing or false alarms."""
    lines = ["", f"## {title}", "", "| # | Defanged URL | Verdict | Flagged Checks |", "|---:|---|---|---|"]
    if not records:
        lines.append("| - | *(none)* | - | - |")
        return lines
    for idx, r in enumerate(records, start=1):
        chks = ", ".join(f"`{c}`" for c in r.flagged_checks) if r.flagged_checks else "*(none)*"
        lines.append(f"| {idx} | `{r.defanged_url}` | {r.verdict_label} | {chks} |")
    return lines


def _limits_section() -> list[str]:
    """Build explicit limitations section."""
    return [
        "",
        "## Limitations",
        "",
        "- **Offline only**: Threat intelligence feeds (PhishTank, URLhaus), DNS, RDAP, and redirect checks were `not_run`. Only local checks (lexical, obfuscation, brand similarity, and ML) contributed to verdicts.",
        "- **Mostly bare domains**: The Majestic benign set consists entirely of bare homepage URLs (`https://domain/`), whereas real-world benign traffic and the hard benign set include paths and query strings.",
        "- **Third-party labels**: Phishing labels come from a third-party list (`Phishing.Database` via Hugging Face `PhishTrap`) and may contain stale, parked, or mislabeled entries; Majestic Million ranks popularity rather than verified benignity.",
        "",
    ]


def render_baseline_md(summaries: dict[str, dict], metadata: dict) -> str:
    """Render complete docs/BASELINE.md content."""
    lines = [
        "# Detection Baseline Evaluation",
        "",
        f"- **Generated at (UTC)**: {metadata['generated_at']}",
        f"- **Random seed**: {metadata['seed']}",
        f"- **Excluded training domains**: {metadata['excluded_domains']}",
        f"- **Command**: `python -m ml.evaluation.run`",
        "",
    ]
    lines.extend(_verdict_table(summaries))
    lines.extend(_rates_table(summaries))
    lines.extend(_tld_table(summaries))
    lines.extend(_check_causes_section(summaries))
    phish_samples = summaries.get("Phishing (Phishing.Database)", {}).get("samples", [])
    benign_samples = summaries.get("Benign (Majestic 50k-100k)", {}).get("samples", [])
    hard_samples = summaries.get("Hard Benign (30 URLs)", {}).get("samples", [])
    lines.extend(_samples_section("10 Missed Phishing (Defanged)", phish_samples))
    lines.extend(_samples_section("10 False Alarms - Majestic Benign (Defanged)", benign_samples))
    if hard_samples:
        lines.extend(_samples_section("False Alarms - Hard Benign (Defanged)", hard_samples))
    lines.extend(_limits_section())
    return "\n".join(lines)
