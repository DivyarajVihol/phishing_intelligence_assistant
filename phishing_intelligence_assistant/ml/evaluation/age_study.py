"""Offline-safe RDAP domain age study for phishing vs benign domains."""
import csv
import logging
import random
import time
from pathlib import Path
from typing import Callable, Optional

import tldextract

from apps.core.types import Finding, ParsedURL
from apps.url_analyzer.domain_checks import check_rdap
from apps.url_analyzer.parser import InvalidURLError, parse_url
from ml.evaluation.datasets import load_benign_set, load_excluded_domains
from ml.evaluation.run import DEFAULT_DATASET_CSV, DEFAULT_MAJESTIC_CSV, DEFAULT_PHISHTRAP_CSV

BASE_DIR = Path(__file__).resolve().parents[2]
DEFAULT_CACHE_CSV = BASE_DIR / "ml" / "data" / "processed" / "age_study_cache.csv"
DEFAULT_OUTPUT_MD = BASE_DIR / "docs" / "AGE_STUDY.md"
_PRIVATE_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True)
AGE_BUCKETS = ("<30", "30-89", "90-179", "180-364", "365+", "unknown")
CUTOFFS = (30, 90, 180, 365)


class _RateLimitDetector(logging.Handler):
    """Detect HTTP 429 rate-limit warnings emitted by check_rdap."""

    def __init__(self) -> None:
        super().__init__()
        self.rate_limited = False

    def emit(self, record: logging.LogRecord) -> None:
        msg = record.getMessage().lower()
        if "429" in msg or "too many requests" in msg or "rate" in msg:
            self.rate_limited = True


def _is_shared_or_ip(parsed: ParsedURL) -> bool:
    """Return True if parsed host is an IP literal or uses a private-PSL shared suffix."""
    if parsed.is_ip_host or not parsed.registered_domain:
        return True
    return _PRIVATE_EXTRACTOR(parsed.hostname).suffix != parsed.suffix


def select_phishing_domains(phishtrap_csv: Path, limit: int = 200) -> list[ParsedURL]:
    """Select newest Phishing.Database domains by first_seen, skipping IPs and shared hosting."""
    candidates: list[tuple[str, str, ParsedURL]] = []
    with phishtrap_csv.open(encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            if row.get("source") != "phishing_database" or str(row.get("label")) != "1":
                continue
            try:
                parsed = parse_url((row.get("url") or "").strip())
            except InvalidURLError:
                continue
            if _is_shared_or_ip(parsed):
                continue
            candidates.append(((row.get("first_seen") or "").strip(), parsed.registered_domain.lower(), parsed))
    candidates.sort(key=lambda item: (item[0], item[1]), reverse=True)
    seen: set[str] = set()
    selected: list[ParsedURL] = []
    for _, dom, parsed in candidates:
        if dom not in seen:
            seen.add(dom)
            selected.append(parsed)
            if len(selected) >= limit:
                break
    return selected


def select_benign_domains(majestic_csv: Path, dataset_csv: Path, limit: int = 200, seed: int = 42) -> list[ParsedURL]:
    """Select benign domains from the Majestic 50k-100k sample, skipping shared hosting."""
    excluded = load_excluded_domains(dataset_csv)
    sample = load_benign_set(majestic_csv, excluded, limit=3000, seed=seed)
    filtered = [p for p in sample if not _is_shared_or_ip(p)]
    rng = random.Random(seed)
    return rng.sample(filtered, min(limit, len(filtered)))


def _load_cache(cache_csv: Path) -> dict[str, Optional[int]]:
    """Load cached domain -> age_days (None for unknown) from CSV."""
    if not cache_csv.exists():
        return {}
    cache: dict[str, Optional[int]] = {}
    with cache_csv.open(encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            dom = (row.get("domain") or "").strip().lower()
            raw_age = (row.get("age_days") or "").strip()
            if dom:
                cache[dom] = int(raw_age) if raw_age else None
    return cache


def _append_cache(cache_csv: Path, domain: str, age_days: Optional[int]) -> None:
    """Append a single domain age lookup result to the cache CSV."""
    cache_csv.parent.mkdir(parents=True, exist_ok=True)
    write_header = not cache_csv.exists()
    with cache_csv.open("a", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        if write_header:
            writer.writerow(["domain", "age_days"])
        writer.writerow([domain, "" if age_days is None else age_days])


def lookup_ages(
    domains: list[ParsedURL],
    cache: dict[str, Optional[int]],
    cache_csv: Path,
    rdap_fn: Callable[[ParsedURL], list[Finding]] = check_rdap,
    delay_seconds: float = 2.0,
) -> bool:
    """Look up uncached domains via rdap_fn with delay; return True if rate-limited."""
    detector = _RateLimitDetector()
    rdap_logger = logging.getLogger("apps.url_analyzer.domain_checks")
    rdap_logger.addHandler(detector)
    last_call = 0.0
    try:
        for parsed in domains:
            dom = parsed.registered_domain.lower()
            if dom in cache:
                continue
            wait = delay_seconds - (time.monotonic() - last_call)
            if last_call > 0 and wait > 0:
                time.sleep(wait)
            findings = rdap_fn(parsed)
            last_call = time.monotonic()
            if detector.rate_limited:
                return True
            age = findings[0].evidence.get("age_days") if findings and findings[0].status != "unavailable" else None
            cache[dom] = int(age) if age is not None else None
            _append_cache(cache_csv, dom, cache[dom])
        return False
    finally:
        rdap_logger.removeHandler(detector)


def _bucket_for_age(age: Optional[int]) -> str:
    """Map age_days (or None) to report bucket."""
    if age is None:
        return "unknown"
    if age < 30:
        return "<30"
    if age < 90:
        return "30-89"
    if age < 180:
        return "90-179"
    if age < 365:
        return "180-364"
    return "365+"


def _summarize_ages(domains: list[ParsedURL], cache: dict[str, Optional[int]]) -> dict:
    """Compute bucket counts and cutoff flagging counts for a domain set."""
    buckets = {b: 0 for b in AGE_BUCKETS}
    ages: list[int] = []
    for p in domains:
        dom = p.registered_domain.lower()
        age = cache.get(dom)
        buckets[_bucket_for_age(age)] += 1
        if age is not None:
            ages.append(age)
    cutoffs = {c: sum(1 for a in ages if a < c) for c in CUTOFFS}
    return {"total": len(domains), "known": len(ages), "buckets": buckets, "cutoffs": cutoffs}


def render_age_study_md(phish_stats: dict, benign_stats: dict, rate_limited: bool) -> str:
    """Render docs/AGE_STUDY.md with age bucket and cutoff flagging tables."""
    lines = [
        "# Domain Age Study (RDAP)", "",
        f"- **Phishing sample**: {phish_stats['total']} newest `Phishing.Database` domains (`{phish_stats['known']}` known age, `{phish_stats['buckets']['unknown']}` unknown)",
        f"- **Benign sample**: {benign_stats['total']} `Majestic` 50k-100k domains (`{benign_stats['known']}` known age, `{benign_stats['buckets']['unknown']}` unknown)",
        f"- **Rate-limited early stop**: {'Yes' if rate_limited else 'No'}", "",
        "## Age Distribution by Set", "",
        "| Set | Total | <30d | 30-89d | 90-179d | 180-364d | 365+d | Unknown |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for name, st in (("Phishing (Phishing.Database)", phish_stats), ("Benign (Majestic 50k-100k)", benign_stats)):
        b = st["buckets"]
        vals = [str(st["total"])] + [str(b[k]) for k in AGE_BUCKETS]
        lines.append(f"| {name} | " + " | ".join(vals) + " |")
    lines.extend([
        "", "## Flagged Count by Age Cut-off (`age_days < cutoff`)", "",
        "| Set | Known Age | <30 days | <90 days | <180 days | <365 days |",
        "|---|---:|---:|---:|---:|---:|",
    ])
    for name, st in (("Phishing (Phishing.Database)", phish_stats), ("Benign (Majestic 50k-100k)", benign_stats)):
        c = st["cutoffs"]
        vals = [str(st["known"])] + [f"{c[k]} ({(c[k] / st['known'] * 100):.1f}%)" if st["known"] else "0" for k in CUTOFFS]
        lines.append(f"| {name} | " + " | ".join(vals) + " |")
    lines.extend([
        "", "## Notes & Bias", "",
        "- **Dead or removed domains**: Phishing domains that have already been taken down, expired, or removed from registry RDAP servers return `unknown`, which may bias the phishing age distribution toward surviving or longer-lived domains.",
        "- **Scope**: RDAP queries `rdap.org` for the registered domain only; no submitted URLs were requested or opened.", "",
    ])
    return "\n".join(lines)


def run_age_study(
    phishtrap_csv: Path = DEFAULT_PHISHTRAP_CSV,
    majestic_csv: Path = DEFAULT_MAJESTIC_CSV,
    dataset_csv: Path = DEFAULT_DATASET_CSV,
    cache_csv: Path = DEFAULT_CACHE_CSV,
    output_md: Path = DEFAULT_OUTPUT_MD,
    limit: int = 200,
    seed: int = 42,
    rdap_fn: Callable[[ParsedURL], list[Finding]] = check_rdap,
    delay_seconds: float = 2.0,
) -> Path:
    """Run RDAP age study with caching and write docs/AGE_STUDY.md."""
    phish = select_phishing_domains(phishtrap_csv, limit=limit)
    benign = select_benign_domains(majestic_csv, dataset_csv, limit=limit, seed=seed)
    cache = _load_cache(cache_csv)
    limited = lookup_ages(phish, cache, cache_csv, rdap_fn=rdap_fn, delay_seconds=delay_seconds)
    if not limited:
        limited = lookup_ages(benign, cache, cache_csv, rdap_fn=rdap_fn, delay_seconds=delay_seconds)
    output_md.parent.mkdir(parents=True, exist_ok=True)
    output_md.write_text(render_age_study_md(_summarize_ages(phish, cache), _summarize_ages(benign, cache), limited), encoding="utf-8")
    return output_md


if __name__ == "__main__":
    out = run_age_study()
    print(f"Wrote age study to {out}")
