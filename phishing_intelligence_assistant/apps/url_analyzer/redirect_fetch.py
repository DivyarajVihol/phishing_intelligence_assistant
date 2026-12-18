"""Pinned-IP HTTP fetcher for controlled redirect checks (plain Python, no Django)."""
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import requests
from requests.adapters import HTTPAdapter

from apps.url_analyzer.constants import REDIRECT_USER_AGENT
from apps.url_analyzer.redirect_guard import ValidatedTarget

_HEAD_REFUSED_CODES = (405, 501)


class _PinnedIPAdapter(HTTPAdapter):
    """HTTPAdapter that pins TLS SNI and certificate checks to the original hostname."""

    def __init__(self, hostname: str) -> None:
        self._hostname = hostname
        super().__init__()

    def build_connection_pool_key_attributes(
        self, request: requests.PreparedRequest, verify: Any, cert: Any = None
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Attach server_hostname and assert_hostname for HTTPS connections."""
        host_params, pool_kwargs = super().build_connection_pool_key_attributes(
            request, verify, cert
        )
        if host_params.get("scheme") == "https":
            pool_kwargs["server_hostname"] = self._hostname
            pool_kwargs["assert_hostname"] = self._hostname
        return host_params, pool_kwargs


def _build_pinned_url(target: ValidatedTarget) -> str:
    """Replace URL host with the validated pinned IP (bracketed for IPv6)."""
    parts = urlsplit(target.url)
    ip_host = f"[{target.pinned_ip}]" if ":" in target.pinned_ip else target.pinned_ip
    default_port = 443 if target.scheme == "https" else 80
    netloc = ip_host if target.port == default_port else f"{ip_host}:{target.port}"
    return urlunsplit((target.scheme, netloc, parts.path or "/", parts.query, ""))


def _send_once(
    session: requests.Session,
    method: str,
    pinned_url: str,
    host_header: str,
    timeout: float,
) -> tuple[int, str]:
    """Send a single non-redirecting, streaming request without reading the body."""
    headers = {"Host": host_header, "User-Agent": REDIRECT_USER_AGENT}
    resp = session.request(
        method=method,
        url=pinned_url,
        headers=headers,
        timeout=timeout,
        allow_redirects=False,
        stream=True,
        verify=True,
    )
    try:
        status_code = int(resp.status_code)
        raw_loc = resp.headers.get("Location") or resp.headers.get("location") or ""
        return status_code, str(raw_loc).strip()
    finally:
        resp.close()


def fetch_hop_headers(target: ValidatedTarget, timeout: float = 5.0) -> tuple[int, str]:
    """Fetch status and Location header using pinned IP, HEAD first then GET fallback."""
    pinned_url = _build_pinned_url(target)
    default_port = 443 if target.scheme == "https" else 80
    host_header = target.hostname if target.port == default_port else f"{target.hostname}:{target.port}"
    session = requests.Session()
    session.trust_env = False
    adapter = _PinnedIPAdapter(target.hostname)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    try:
        status_code, location = _send_once(session, "HEAD", pinned_url, host_header, timeout)
        if status_code in _HEAD_REFUSED_CODES:
            status_code, location = _send_once(session, "GET", pinned_url, host_header, timeout)
        return status_code, location
    finally:
        session.close()
