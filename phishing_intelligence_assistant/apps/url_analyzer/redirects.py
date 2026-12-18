"""Controlled HTTP redirect chain checker (plain Python, no Django)."""
import logging
import socket
import time
from typing import Optional
from urllib.parse import urljoin, urlsplit

import requests
import tldextract

from apps.core.types import Finding, ParsedURL
from apps.url_analyzer.constants import (
    DEFAULT_MAX_URL_LENGTH,
    REDIRECT_LONG_CHAIN_THRESHOLD,
    REDIRECT_MAX_HOPS,
    REDIRECT_STATUS_CODES,
    REDIRECT_TOTAL_BUDGET_SECONDS,
)
from apps.url_analyzer.defang import defang_url
from apps.url_analyzer.redirect_fetch import fetch_hop_headers
from apps.url_analyzer.redirect_guard import BlockedTargetError, validate_target

logger = logging.getLogger(__name__)
_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())


def _unavailable_finding(explanation: str, error: str, hops: list[dict]) -> list[Finding]:
    """Build an unavailable redirect.chain Finding without secrets or headers."""
    return [Finding(
        check_name="redirect.chain",
        category="enrichment",
        status="unavailable",
        severity="info",
        explanation=explanation,
        evidence={"hops": hops, "error": error},
        source="redirect",
    )]


def _blocked_finding(blocked_url: str, reason: str, hops: list[dict]) -> list[Finding]:
    """Build a redirect.blocked Finding (not_run on first target, flagged/medium on later hop)."""
    evidence = {"hops": hops, "blocked_url": defang_url(blocked_url), "blocked_reason": reason}
    if not hops:
        return [Finding(
            check_name="redirect.blocked",
            category="enrichment",
            status="not_run",
            severity="info",
            explanation=f"Redirect check skipped: the submitted address is not a public host ({reason}).",
            evidence=evidence,
            source="redirect",
        )]
    return [Finding(
        check_name="redirect.blocked",
        category="enrichment",
        status="flagged",
        severity="medium",
        explanation=f"Redirect check blocked target ({reason}).",
        evidence=evidence,
        source="redirect",
    )]


def _registered_domain(url: str) -> str:
    """Extract registered domain for cross-domain redirect comparison."""
    host = (urlsplit(url).hostname or "").lower().rstrip(".")
    ext = _EXTRACTOR(host)
    if ext.top_domain_under_public_suffix:
        return ext.top_domain_under_public_suffix.lower()
    parts = [p for p in host.split(".") if p]
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def _resolve_next_url(current_url: str, raw_location: str) -> str:
    """Validate and resolve a redirect Location header against current_url."""
    if not raw_location or len(raw_location) > DEFAULT_MAX_URL_LENGTH:
        raise ValueError("Malformed redirect Location header")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_location):
        raise ValueError("Control characters in redirect Location header")
    next_url = urljoin(current_url, raw_location)
    if len(next_url) > DEFAULT_MAX_URL_LENGTH:
        raise ValueError("Resolved redirect URL exceeds maximum length")
    urlsplit(next_url)
    return next_url


def _summarize_chain(hops: list[dict], cross_domain: bool, final_status: int) -> list[Finding]:
    """Build the final redirect.chain Finding from observed hops."""
    hop_count = len(hops)
    evidence = {"hops": hops, "hop_count": hop_count, "final_status": final_status, "cross_domain": cross_domain}
    if hop_count == 0:
        return [Finding(
            check_name="redirect.chain", category="enrichment", status="clear", severity="info",
            explanation="No redirects observed (single-host response).", evidence=evidence, source="redirect",
        )]
    if hop_count > REDIRECT_LONG_CHAIN_THRESHOLD:
        return [Finding(
            check_name="redirect.chain", category="enrichment", status="flagged", severity="medium",
            explanation=f"Long redirect chain observed ({hop_count} hops).", evidence=evidence, source="redirect",
        )]
    if cross_domain:
        return [Finding(
            check_name="redirect.chain", category="enrichment", status="flagged", severity="low",
            explanation=f"Redirected to a different registered domain ({hop_count} hop{'s' if hop_count != 1 else ''}).",
            evidence=evidence, source="redirect",
        )]
    return [Finding(
        check_name="redirect.chain", category="enrichment", status="clear", severity="info",
        explanation=f"Same-domain redirect observed ({hop_count} hop{'s' if hop_count != 1 else ''}).",
        evidence=evidence, source="redirect",
    )]


def _map_exception(exc: Exception, hops: list[dict]) -> list[Finding]:
    """Map network, TLS, DNS, or protocol exceptions to unavailable findings."""
    if isinstance(exc, (requests.Timeout, socket.timeout)):
        return _unavailable_finding("Redirect check timed out.", "Request timed out", hops)
    if isinstance(exc, requests.exceptions.SSLError):
        return _unavailable_finding("Redirect check failed due to a TLS error.", "TLS verification error", hops)
    if isinstance(exc, socket.gaierror):
        return _unavailable_finding("Redirect check failed: DNS resolution unavailable.", "DNS resolution failed", hops)
    if isinstance(exc, ValueError):
        return _unavailable_finding(f"Redirect check stopped: {exc}.", str(exc), hops)
    logger.warning("Redirect check failed: %s", type(exc).__name__)
    return _unavailable_finding("Redirect check was unavailable due to a network error.", "Network error", hops)


def _step_hop(
    current_url: str, hop_timeout: float, hops: list[dict]
) -> tuple[Optional[str], int, Optional[list[Finding]]]:
    """Validate and fetch one hop; return (next_url, status_code, terminal_findings)."""
    try:
        target = validate_target(current_url)
    except BlockedTargetError as exc:
        return None, 0, _blocked_finding(current_url, exc.reason, hops)
    except Exception as exc:
        return None, 0, _map_exception(exc, hops)
    try:
        status_code, location = fetch_hop_headers(target, timeout=hop_timeout)
    except Exception as exc:
        return None, 0, _map_exception(exc, hops)
    if status_code not in REDIRECT_STATUS_CODES or not location:
        return None, status_code, None
    if len(hops) >= REDIRECT_MAX_HOPS:
        return None, status_code, _unavailable_finding(
            f"Redirect check stopped: exceeded maximum of {REDIRECT_MAX_HOPS} redirects.",
            "Too many redirects",
            hops,
        )
    try:
        next_url = _resolve_next_url(current_url, location)
    except ValueError as exc:
        return None, status_code, _map_exception(exc, hops)
    hops.append({"source": defang_url(current_url), "destination": defang_url(next_url), "status_code": status_code})
    return next_url, status_code, None


def check_redirects(parsed: ParsedURL, timeout: float = 5.0) -> list[Finding]:
    """Follow up to 5 HTTP redirects safely with SSRF and DNS-rebinding guards."""
    current_url = parsed.normalized
    origin_domain = parsed.registered_domain.lower()
    hops: list[dict] = []
    cross_domain = False
    deadline = time.monotonic() + REDIRECT_TOTAL_BUDGET_SECONDS
    for _ in range(REDIRECT_MAX_HOPS + 1):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return _unavailable_finding("Redirect check timed out.", "Request timed out", hops)
        next_url, status_code, terminal = _step_hop(current_url, min(timeout, remaining), hops)
        if terminal is not None:
            return terminal
        if next_url is None:
            return _summarize_chain(hops, cross_domain, status_code)
        if _registered_domain(next_url) != origin_domain:
            cross_domain = True
        current_url = next_url
    return _unavailable_finding("Redirect check exceeded maximum hops.", "Too many redirects", hops)
