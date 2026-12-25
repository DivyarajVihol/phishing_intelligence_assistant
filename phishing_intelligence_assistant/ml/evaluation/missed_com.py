"""Offline analysis of missed .com phishing URLs (first half only)."""
import random
import re
from collections import Counter
from pathlib import Path

import tldextract

from apps.core.types import ParsedURL
from apps.url_analyzer.brand import _edit_distance
from apps.url_analyzer.constants import BRAND_DOMAINS
from apps.url_analyzer.defang import defang_url
from ml.evaluation.datasets import load_excluded_domains, load_phishing_set
from ml.evaluation.pipeline import evaluate_url
from ml.evaluation.run import DEFAULT_DATASET_CSV, DEFAULT_PHISHTRAP_CSV

BASE_DIR = Path(__file__).resolve().parents[2]
OUTPUT_MD = BASE_DIR / "docs" / "MISSED_COM.md"
_PRIVATE_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True)

_EXTRA_BRANDS = (
    "metamask", "coinbase", "binance", "blockchain", "trustwallet", "exodus", "ledger",
    "steam", "roblox", "discord", "telegram", "tiktok", "twitter", "snapchat", "spotify",
    "disney", "venmo", "cashapp", "wellsfargo", "bankofamerica", "citibank", "capitalone",
    "hsbc", "barclays", "santander", "usps", "ups", "royalmail", "ebay", "walmart",
    "target", "bestbuy", "costco", "alibaba", "aliexpress", "shein", "nike", "office365",
    "onedrive", "sharepoint", "gmail", "youtube", "docusign", "zoom", "slack", "salesforce",
    "intuit", "turbotax", "quickbooks", "visa", "mastercard", "proton", "cpanel", "webmail",
    "roundcube", "zimbra", "godaddy", "namecheap", "cloudflare", "gitlab", "samsung",
    "sony", "airbnb", "booking", "expedia", "uber", "doordash", "stripe", "shopify",
    "mercadolibre", "nubank", "garena", "att", "verizon", "tmobile", "vodafone", "orange",
)
WELL_KNOWN_BRANDS = tuple(dict.fromkeys([d.split(".")[0] for d in BRAND_DOMAINS] + list(_EXTRA_BRANDS)))
SITE_BUILDER_DOMAINS = frozenset({
    "wixsite.com", "weebly.com", "blogspot.com", "wordpress.com", "firebaseapp.com",
    "herokuapp.com", "vercel.app", "netlify.app", "github.io", "pages.dev",
    "000webhostapp.com", "webflow.io", "square.site", "godaddysites.com", "glitch.me",
    "replit.app", "azurewebsites.net", "appspot.com", "myshopify.com", "duckdns.org",
    "web.app", "workers.dev", "r2.dev", "sites.google.com", "weeblysite.com",
})
_TOKEN_RE = re.compile(r"[a-z0-9]{3,}")
_ALPHA_WORD_RE = re.compile(r"[a-z]{3,}")


def _is_shared_or_builder(p: ParsedURL) -> bool:
    """Return True if URL uses a private-PSL shared host or known site-builder domain."""
    if _PRIVATE_EXTRACTOR(p.hostname).suffix != p.suffix:
        return True
    reg = p.registered_domain.lower()
    return reg in SITE_BUILDER_DOMAINS or any(p.hostname.lower().endswith(f".{d}") for d in SITE_BUILDER_DOMAINS)


def _matched_brands(p: ParsedURL) -> list[str]:
    """Find well-known brand names contained in or within edit-distance 1 of URL tokens."""
    text = f"{p.hostname} {p.path} {p.query}".lower()
    tokens = set(_TOKEN_RE.findall(text))
    hits: list[str] = []
    for brand in WELL_KNOWN_BRANDS:
        if len(brand) >= 4 and brand in text:
            hits.append(brand)
        elif len(brand) >= 6 and any(abs(len(t) - len(brand)) <= 1 and _edit_distance(t, brand) == 1 for t in tokens):
            hits.append(brand)
    return hits


def _pattern_counts(urls: list[ParsedURL]) -> dict[str, int]:
    """Count structural URL patterns in the remaining (non-brand, non-shared) URLs."""
    return {
        "has_path": sum(1 for p in urls if p.path and p.path != "/"),
        "bare_domain": sum(1 for p in urls if not p.path or p.path == "/"),
        "has_hyphen_in_domain": sum(1 for p in urls if "-" in p.registered_domain),
        "has_digits_in_domain": sum(1 for p in urls if any(c.isdigit() for c in p.registered_domain)),
        "has_subdomain": sum(1 for p in urls if bool(p.subdomain)),
        "https_scheme": sum(1 for p in urls if p.scheme == "https"),
        "http_scheme": sum(1 for p in urls if p.scheme == "http"),
    }


def analyze_missed_com(missed_urls: list[ParsedURL], seed: int = 42) -> dict:
    """Split missed .com URLs into halves and analyze only the first half."""
    ordered = sorted(missed_urls, key=lambda p: p.original)
    random.Random(seed).shuffle(ordered)
    mid = len(ordered) // 2
    first_half = ordered[:mid]
    brand_counter: Counter[str] = Counter()
    brand_urls = 0
    shared_urls = 0
    rest: list[ParsedURL] = []
    for p in first_half:
        is_shared = _is_shared_or_builder(p)
        brands = _matched_brands(p)
        if is_shared:
            shared_urls += 1
        if brands:
            brand_urls += 1
            for b in brands:
                brand_counter[b] += 1
        if not is_shared and not brands:
            rest.append(p)
    words = Counter(w for p in rest for w in _ALPHA_WORD_RE.findall(f"{p.hostname} {p.path}"))
    return {
        "total_missed_com": len(ordered),
        "first_half_count": len(first_half),
        "second_half_count": len(ordered) - len(first_half),
        "brand_urls": brand_urls,
        "shared_urls": shared_urls,
        "rest_count": len(rest),
        "top_brands": brand_counter.most_common(20),
        "top_words": words.most_common(20),
        "patterns": _pattern_counts(rest),
        "examples": [defang_url(p.original) for p in first_half[:15]],
    }


def render_missed_com_md(stats: dict) -> str:
    """Render docs/MISSED_COM.md from first-half analysis stats."""
    lines = [
        "# Missed `.com` Phishing Analysis (First Half Only)", "",
        f"- **Total missed `.com` (`No indicators found`)**: {stats['total_missed_com']}",
        f"- **First half analyzed (seed 42)**: {stats['first_half_count']}",
        f"- **Second half held out (unused)**: {stats['second_half_count']}", "",
        "## Summary Breakdown (First Half)", "",
        f"- **Contain or closely resemble a well-known brand (domain/subdomain/path)**: {stats['brand_urls']} / {stats['first_half_count']} ({stats['brand_urls'] / max(stats['first_half_count'], 1) * 100:.1f}%)",
        f"- **On shared-hosting or site-builder domains**: {stats['shared_urls']} / {stats['first_half_count']} ({stats['shared_urls'] / max(stats['first_half_count'], 1) * 100:.1f}%)",
        f"- **Remaining (neither brand nor shared-hosting)**: {stats['rest_count']} / {stats['first_half_count']} ({stats['rest_count'] / max(stats['first_half_count'], 1) * 100:.1f}%)",
        "", "## Top 20 Brand Names Matched", "", "| # | Brand | Count |", "|---:|---|---:|",
    ]
    for i, (b, c) in enumerate(stats["top_brands"], 1):
        lines.append(f"| {i} | `{b}` | {c} |")
    lines.extend(["", "## Remaining URLs: Patterns & Top 20 Words", "", "| Pattern | Count |", "|---|---:|"])
    for k, v in stats["patterns"].items():
        lines.append(f"| `{k}` | {v} |")
    lines.extend(["", "| # | Word | Count |", "|---:|---|---:|"])
    for i, (w, c) in enumerate(stats["top_words"], 1):
        lines.append(f"| {i} | `{w}` | {c} |")
    lines.extend(["", "## 15 Defanged Examples (First Half)", "", "| # | Defanged URL |", "|---:|---|"])
    for i, ex in enumerate(stats["examples"], 1):
        lines.append(f"| {i} | `{ex}` |")
    return "\n".join(lines) + "\n"


def main() -> None:
    """Run missed .com first-half analysis and write docs/MISSED_COM.md."""
    excluded = load_excluded_domains(DEFAULT_DATASET_CSV)
    phish_urls = load_phishing_set(DEFAULT_PHISHTRAP_CSV, excluded, limit=2000, seed=42)
    missed_com = [u for u in phish_urls if u.suffix.lower() == "com" and evaluate_url(u).verdict_key == "no_indicators"]
    stats = analyze_missed_com(missed_com, seed=42)
    OUTPUT_MD.write_text(render_missed_com_md(stats), encoding="utf-8")
    print(f"Wrote {OUTPUT_MD} (first_half={stats['first_half_count']}, held_out={stats['second_half_count']})")


if __name__ == "__main__":
    main()
