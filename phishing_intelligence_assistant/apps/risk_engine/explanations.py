"""Human-readable titles and 'Why it matters' explanations per check (plain Python)."""

GENERIC_WHY_IT_MATTERS = (
    "This signal is one indicator among several. Review it alongside the other findings rather than treating it as proof."
)

CHECK_TITLES: dict[str, str] = {
    "intel.phishtank": "PhishTank match",
    "intel.urlhaus": "URLhaus malware match",
    "lexical.url_length": "Long URL",
    "lexical.subdomain_count": "Many subdomains",
    "lexical.ip_host": "IP address host",
    "lexical.suspicious_keywords": "Suspicious keywords in URL",
    "lexical.at_symbol": "'@' symbol in URL",
    "lexical.https_scheme": "No HTTPS encryption",
    "obfuscation.percent_encoding": "Percent-encoded characters",
    "obfuscation.userinfo_deception": "Userinfo deception ('@' host mismatch)",
    "obfuscation.repeated_separators": "Repeated separators",
    "obfuscation.non_ascii_punycode": "Non-ASCII or punycode hostname",
    "obfuscation.excessive_subdomains": "Excessive subdomain nesting",
    "obfuscation.brand_mismatch": "Brand name outside registered domain",
    "brand.similarity": "Look-alike brand domain",
    "dns.records": "DNS records",
    "rdap.domain_age": "Domain registration age",
    "redirect.chain": "HTTP redirect chain",
    "redirect.blocked": "Blocked redirect target",
    "ml.prediction": "ML domain model",
}

WHY_IT_MATTERS: dict[str, str] = {
    "intel.phishtank": "PhishTank lists community-verified phishing URLs, though entries can lag or occasionally be disputed.",
    "intel.urlhaus": "URLhaus tracks malware distribution URLs; this indicates malware risk rather than a phishing label.",
    "lexical.url_length": "Very long URLs are sometimes used to hide the real destination or embed tracking tokens.",
    "lexical.subdomain_count": "Attackers often stack subdomains to mimic legitimate services while keeping control of the parent domain.",
    "lexical.ip_host": "Legitimate public websites rarely ask users to sign in via a raw IP address instead of a domain name.",
    "lexical.suspicious_keywords": "Words like login, verify, or account are common in phishing links, though honest sites use them too.",
    "lexical.at_symbol": "Text before '@' can look like a trusted site, but the browser actually goes to the address after it.",
    "lexical.https_scheme": "Plain HTTP does not encrypt what you send. Real login pages normally use HTTPS, but HTTPS alone does not make a site trustworthy.",
    "obfuscation.percent_encoding": "Heavy percent-encoding can disguise keywords or paths from casual inspection.",
    "obfuscation.userinfo_deception": "A trusted domain before '@' can trick readers into thinking the link goes somewhere else.",
    "obfuscation.repeated_separators": "Repeated slashes or hyphens are sometimes used to confuse URL parsers or mimic real paths.",
    "obfuscation.non_ascii_punycode": "Look-alike Unicode characters (IDN homographs) can mimic well-known domains, though legitimate non-English domains also use IDN.",
    "obfuscation.excessive_subdomains": "Deeply nested subdomains can push the real registered domain out of view on small screens.",
    "obfuscation.brand_mismatch": "Placing a known brand name in a subdomain or path while registering a different domain is a common impersonation pattern.",
    "brand.similarity": "A domain spelled very similarly to a known brand may be a typosquatting attempt.",
    "dns.records": "The site may be offline, taken down, or not yet set up. This is a warning, not proof.",
    "rdap.domain_age": "Phishing often uses newly or recently registered domains, though many honest sites are young too.",
    "redirect.chain": "Multiple or cross-domain redirects can hide the final landing page from initial inspection.",
    "redirect.blocked": "The redirect target resolved to a restricted or non-public address, so it was not followed.",
    "ml.prediction": "The domain model compares character patterns against known phishing and benign domains; it can make mistakes and only sees the domain.",
}


def get_check_title(check_name: str, status: str = "flagged") -> str:
    """Return a concise human-readable title for a check name and status."""
    if check_name == "dns.records" and status == "flagged":
        return "No address records"
    return CHECK_TITLES.get(check_name, check_name)


def get_why_it_matters(check_name: str) -> str:
    """Return the 'Why it matters' explanation for a check, with a generic fallback."""
    return WHY_IT_MATTERS.get(check_name, GENERIC_WHY_IT_MATTERS)
