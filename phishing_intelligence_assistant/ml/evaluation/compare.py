"""Compare curated gov/bank look-alike additions against Variant A and update docs/EVALUATION.md."""
import time
from pathlib import Path

from apps.url_analyzer.brand import check_brand_similarity
from apps.url_analyzer.constants import _LOOKALIKE_ONLY_DOMAINS
from apps.url_analyzer.defang import defang_url
from apps.url_analyzer.parser import parse_url
from ml.evaluation.datasets import (
    load_benign_set,
    load_excluded_domains,
    load_hard_benign_set,
    load_phishing_set,
)
from ml.evaluation.pipeline import evaluate_url, summarize_set
from ml.evaluation.run import (
    DEFAULT_DATASET_CSV,
    DEFAULT_HARD_BENIGN,
    DEFAULT_MAJESTIC_CSV,
    DEFAULT_PHISHTRAP_CSV,
)

BASE_DIR = Path(__file__).resolve().parents[2]
EVALUATION_MD = BASE_DIR / "docs" / "EVALUATION.md"


def _fmt_rate(s: dict, count_key: str, rate_key: str) -> str:
    """Format count/total (pct%) rate string."""
    return f"{s[count_key]}/{s['total']} ({s[rate_key] * 100:.2f}%)"


def _render_md(
    phish: dict,
    benign: dict,
    hard: dict,
    new_benign_flags: list[tuple[str, str, str, str]],
    avg_ms: float,
    total: int,
) -> str:
    """Render docs/EVALUATION.md with gov/bank before/after and preserved historical tables."""
    lines = [
        "# Look-Alike Check Evaluation (Gov & Bank Additions)", "",
        f"- **Verified run**: {total} URLs in {avg_ms:.3f} ms/URL (`docs/BASELINE.md` unchanged)",
        "",
        "## Before vs After (Curated Variant A -> Curated + Gov/Bank Additions)", "",
        "| Set | Before Quick+ | After Quick+ | Before Closer+ | After Closer+ |",
        "|---|---:|---:|---:|---:|",
        f"| Phishing (`Phishing.Database`, n=2,000) | 967/2000 (48.35%) | {_fmt_rate(phish, 'quick_or_higher_count', 'quick_or_higher_rate')} | 344/2000 (17.20%) | {_fmt_rate(phish, 'closer_or_higher_count', 'closer_or_higher_rate')} |",
        f"| Benign (`Majestic 50k-100k`, n=3,000) | 341/3000 (11.37%) | {_fmt_rate(benign, 'quick_or_higher_count', 'quick_or_higher_rate')} | 55/3000 (1.83%) | {_fmt_rate(benign, 'closer_or_higher_count', 'closer_or_higher_rate')} |",
        f"| Hard Benign (n=30) | 16/30 (53.33%) | {_fmt_rate(hard, 'quick_or_higher_count', 'quick_or_higher_rate')} | 2/30 (6.67%) | {_fmt_rate(hard, 'closer_or_higher_count', 'closer_or_higher_rate')} |",
        "",
        "## Newly Flagged Benign URLs (Defanged)", "",
        "| # | Defanged URL | Verdict | Resembled Brand (Severity) |",
        "|---:|---|---|---|",
    ]
    if not new_benign_flags:
        lines.append("| - | *(none)* | - | - |")
    else:
        for idx, (durl, verdict, brand, sev) in enumerate(new_benign_flags, start=1):
            lines.append(f"| {idx} | `{durl}` | {verdict} | `{brand}` ({sev}) |")
    lines.extend([
        "", "## Selection Decision", "",
        "- **Selection rule**: Benign Quick+ rise under 0.5 percentage points and `parivaahan[.]nl` flagged.",
        "- **Outcome**: Only **Variant A** (curated brands + `parivahan[.]gov[.]in`, homoglyph + doubled/dropped/edit-distance-1 + old dist-2 min length 8) passed. Variant A gave **no measured gain** on the test set (`48.35%` Quick+ / `17.20%` Closer+, identical to baseline).",
        "- **Cleanup**: The files that produced the other variants (`data/reference_domains.csv`, `ml/evaluation/build_reference_domains.py`, `ml/evaluation/variants.py`) were removed.", "",
        "## Historical Record: 50k Run Flags per Rule", "",
        "| Rule | Phishing Flagged | Benign (Majestic) Flagged |",
        "|---|---:|---:|",
        "| Homoglyph substitution | 0 | 0 |",
        "| Distance 1 (doubled/dropped letter) | 16 | 36 |",
        "| Distance 1 (1-char substitution) | 21 | 68 |",
        "| Distance 2 | 21 | 36 |",
        "| Hyphen-separated part (>=7 chars) | 70 | 46 |",
        "| Same label, different suffix | 15 | 145 |", "",
        "## Historical Record: Variant Comparison (Baseline vs 50k vs A, B, C)", "",
        "| Variant | Phishing Quick+ | Phishing Closer+ | Benign Quick+ | Benign Closer+ | Hard Quick+ | Hard Closer+ | `parivaahan[.]nl` |",
        "|---|---:|---:|---:|---:|---:|---:|---|",
        "| Baseline (before) | 967/2000 (48.35%) | 344/2000 (17.20%) | 341/3000 (11.37%) | 55/3000 (1.83%) | 16/30 (53.33%) | 2/30 (6.67%) | No |",
        "| Current (50k, removed) | 1025/2000 (51.25%) | 373/2000 (18.65%) | 647/3000 (21.57%) | 63/3000 (2.10%) | 16/30 (53.33%) | 1/30 (3.33%) | Yes (medium) |",
        "| Variant A (applied) | 967/2000 (48.35%) | 344/2000 (17.20%) | 341/3000 (11.37%) | 55/3000 (1.83%) | 16/30 (53.33%) | 2/30 (6.67%) | Yes (medium) |",
        "| Variant B (A + top 10k narrow, removed) | 970/2000 (48.50%) | 346/2000 (17.30%) | 370/3000 (12.33%) | 56/3000 (1.87%) | 16/30 (53.33%) | 1/30 (3.33%) | Yes (medium) |",
        "| Variant C (A + top 2k dist-1, removed) | 970/2000 (48.50%) | 344/2000 (17.20%) | 361/3000 (12.03%) | 56/3000 (1.87%) | 17/30 (56.67%) | 1/30 (3.33%) | Yes (medium) |",
    ])
    return "\n".join(lines) + "\n"


def main() -> None:
    """Re-run evaluation, collect newly flagged benign URLs, and update docs/EVALUATION.md."""
    excluded = load_excluded_domains(DEFAULT_DATASET_CSV)
    phish_urls = load_phishing_set(DEFAULT_PHISHTRAP_CSV, excluded, limit=2000, seed=42)
    benign_urls = load_benign_set(DEFAULT_MAJESTIC_CSV, excluded, limit=3000, seed=42)
    hard_urls = load_hard_benign_set(DEFAULT_HARD_BENIGN)
    t0 = time.perf_counter()
    phish = summarize_set([evaluate_url(u) for u in phish_urls], is_positive_set=True)
    benign = summarize_set([evaluate_url(u) for u in benign_urls], is_positive_set=False)
    hard = summarize_set([evaluate_url(u) for u in hard_urls], is_positive_set=False)
    elapsed = time.perf_counter() - t0
    new_brands = {defang_url(d) for d in _LOOKALIKE_ONLY_DOMAINS}
    new_benign_flags: list[tuple[str, str, str, str]] = []
    for u in benign_urls + hard_urls:
        fs = check_brand_similarity(u)
        if fs and fs[0].evidence.get("matched_brand") in new_brands:
            rec = evaluate_url(u)
            new_benign_flags.append((rec.defanged_url, rec.verdict_label, fs[0].evidence["matched_brand"], fs[0].severity))
    total = len(phish_urls) + len(benign_urls) + len(hard_urls)
    EVALUATION_MD.write_text(_render_md(phish, benign, hard, new_benign_flags, (elapsed * 1000.0) / total, total), encoding="utf-8")
    print(f"Updated {EVALUATION_MD} ({total} URLs in {elapsed:.2f}s). New benign flags: {len(new_benign_flags)}")


if __name__ == "__main__":
    main()
