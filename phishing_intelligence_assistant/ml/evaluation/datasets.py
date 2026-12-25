"""Dataset loaders for offline evaluation baseline (plain Python, no network)."""
import csv
import random
from pathlib import Path

from apps.core.types import ParsedURL
from apps.url_analyzer.parser import InvalidURLError, parse_url

MAJESTIC_MIN_RANK = 50001
MAJESTIC_MAX_RANK = 100000


def load_excluded_domains(dataset_csv: Path) -> set[str]:
    """Load registered domains present in the processed training dataset."""
    if not dataset_csv.exists():
        return set()
    excluded: set[str] = set()
    with dataset_csv.open(encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            dom = (row.get("registered_domain") or "").strip().lower()
            if dom:
                excluded.add(dom)
    return excluded


def load_phishing_set(
    phishtrap_csv: Path,
    excluded: set[str],
    limit: int = 2000,
    seed: int = 42,
) -> list[ParsedURL]:
    """Load up to limit phishing URLs from Phishing.Database, one per registered domain."""
    by_domain: dict[str, ParsedURL] = {}
    with phishtrap_csv.open(encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            if row.get("source") != "phishing_database" or str(row.get("label")) != "1":
                continue
            raw_url = (row.get("url") or "").strip()
            if not raw_url:
                continue
            try:
                parsed = parse_url(raw_url)
            except InvalidURLError:
                continue
            dom = parsed.registered_domain.lower()
            if dom and dom not in excluded and dom not in by_domain:
                by_domain[dom] = parsed
    items = [by_domain[k] for k in sorted(by_domain)]
    rng = random.Random(seed)
    return rng.sample(items, min(limit, len(items)))


def load_benign_set(
    majestic_csv: Path,
    excluded: set[str],
    limit: int = 3000,
    seed: int = 42,
) -> list[ParsedURL]:
    """Load up to limit random domains from Majestic rank 50,001-100,000 as https://domain/."""
    by_domain: dict[str, ParsedURL] = {}
    with majestic_csv.open(encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            try:
                rank = int(row.get("GlobalRank") or 0)
            except ValueError:
                continue
            if not (MAJESTIC_MIN_RANK <= rank <= MAJESTIC_MAX_RANK):
                continue
            domain = (row.get("Domain") or "").strip().lower()
            if not domain:
                continue
            try:
                parsed = parse_url(f"https://{domain}/")
            except InvalidURLError:
                continue
            reg = parsed.registered_domain.lower()
            if reg and reg not in excluded and reg not in by_domain:
                by_domain[reg] = parsed
    items = [by_domain[k] for k in sorted(by_domain)]
    rng = random.Random(seed)
    return rng.sample(items, min(limit, len(items)))


def load_hard_benign_set(path: Path) -> list[ParsedURL]:
    """Load legitimate URLs with paths from a line-delimited text file."""
    items: list[ParsedURL] = []
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            raw = line.strip()
            if not raw or raw.startswith("#"):
                continue
            items.append(parse_url(raw))
    return items
