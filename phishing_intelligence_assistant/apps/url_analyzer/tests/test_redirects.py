"""Unit and security tests for controlled redirect checker (all network and DNS mocked)."""
import socket
import unittest
from unittest.mock import MagicMock, PropertyMock, patch

import requests

from apps.core.types import ParsedURL
from apps.url_analyzer.parser import parse_url
from apps.url_analyzer.redirects import check_redirects


def _raw_parsed(url: str, scheme: str = "http", hostname: str = "example.com", port: int | None = None) -> ParsedURL:
    """Build a ParsedURL directly for testing blocked schemes/hosts that parse_url rejects."""
    return ParsedURL(
        original=url, normalized=url, scheme=scheme, scheme_assumed=False,
        hostname=hostname, subdomain="", registered_domain=hostname, suffix="",
        port=port, userinfo="", path="/", query="", fragment="", is_ip_host=False,
    )


def _dns_records(*ips: str) -> list[tuple]:
    """Build socket.getaddrinfo-style 5-tuple records for mocked DNS."""
    records = []
    for ip in ips:
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        sockaddr = (ip, 0, 0, 0) if family == socket.AF_INET6 else (ip, 0)
        records.append((family, socket.SOCK_STREAM, 6, "", sockaddr))
    return records


def _mock_response(status_code: int, location: str = "") -> MagicMock:
    """Create a mocked requests.Response that forbids .content/.text/.json access."""
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = {"Location": location} if location else {}
    type(resp).content = PropertyMock(side_effect=AssertionError("response .content must never be read"))
    type(resp).text = PropertyMock(side_effect=AssertionError("response .text must never be read"))
    resp.json.side_effect = AssertionError("response .json must never be read")
    return resp


class TestRedirectBlocking(unittest.TestCase):
    """Verify SSRF, private IP, scheme, and port blocking."""

    @patch("apps.url_analyzer.redirect_fetch.requests.Session.request")
    @patch("apps.url_analyzer.redirect_guard.socket.getaddrinfo")
    def test_blocks_private_and_special_ip_literals_and_localhost(self, mock_dns: MagicMock, mock_req: MagicMock) -> None:
        """Assert 127.0.0.1, localhost, 10.x, 192.168.x, 169.254.169.254, ::1, ::ffff:127.0.0.1 are blocked."""
        blocked_urls = [
            "http://127.0.0.1/login",
            "http://localhost/admin",
            "http://10.0.0.5/internal",
            "http://192.168.1.10/router",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]/local",
            "http://[::ffff:127.0.0.1]/mapped",
        ]
        for url in blocked_urls:
            with self.subTest(url=url):
                findings = check_redirects(parse_url(url))
                self.assertEqual(len(findings), 1)
                self.assertEqual(findings[0].check_name, "redirect.blocked")
                self.assertEqual(findings[0].status, "not_run")
                self.assertEqual(findings[0].severity, "info")
        mock_dns.assert_not_called()
        mock_req.assert_not_called()

    @patch("apps.url_analyzer.redirect_fetch.requests.Session.request")
    @patch("apps.url_analyzer.redirect_guard.socket.getaddrinfo")
    def test_blocks_hostname_resolving_to_private_ip(self, mock_dns: MagicMock, mock_req: MagicMock) -> None:
        """Assert hostname resolving to a private IP is blocked as not_run on first target."""
        mock_dns.return_value = _dns_records("10.20.30.40")
        findings = check_redirects(parse_url("https://internal.example.com/"))
        self.assertEqual(findings[0].check_name, "redirect.blocked")
        self.assertEqual(findings[0].status, "not_run")
        self.assertEqual(findings[0].severity, "info")
        mock_req.assert_not_called()

    @patch("apps.url_analyzer.redirect_fetch.requests.Session.request")
    @patch("apps.url_analyzer.redirect_guard.socket.getaddrinfo")
    def test_blocks_hostname_with_one_public_and_one_private_record(self, mock_dns: MagicMock, mock_req: MagicMock) -> None:
        """Assert mixed public + private DNS records block first target as not_run."""
        mock_dns.return_value = _dns_records("93.184.216.34", "192.168.1.50")
        findings = check_redirects(parse_url("https://dual-dns.example.com/"))
        self.assertEqual(findings[0].check_name, "redirect.blocked")
        self.assertEqual(findings[0].status, "not_run")
        self.assertEqual(findings[0].severity, "info")
        mock_req.assert_not_called()

    @patch("apps.url_analyzer.redirect_fetch.requests.Session.request")
    @patch("apps.url_analyzer.redirect_guard.socket.getaddrinfo")
    def test_blocks_redirect_hop_to_private_ip(self, mock_dns: MagicMock, mock_req: MagicMock) -> None:
        """Assert a redirect hop to a private IP is flagged medium and hops are recorded."""
        mock_dns.return_value = _dns_records("93.184.216.34")
        mock_req.return_value = _mock_response(302, "http://127.0.0.1/secret")
        findings = check_redirects(parse_url("https://public.example.com/go"))
        self.assertEqual(findings[0].check_name, "redirect.blocked")
        self.assertEqual(findings[0].status, "flagged")
        self.assertEqual(findings[0].severity, "medium")
        self.assertEqual(len(findings[0].evidence["hops"]), 1)
        self.assertEqual(findings[0].evidence["hops"][0]["destination"], "hxxp://127[.]0[.]0[.]1/secret")
        self.assertEqual(mock_req.call_count, 1)

    @patch("apps.url_analyzer.redirect_fetch.requests.Session.request")
    def test_blocks_disallowed_schemes_and_custom_port(self, mock_req: MagicMock) -> None:
        """Assert file://, ftp://, gopher://, and port 8080 are blocked as not_run on first target."""
        cases = [
            _raw_parsed("file:///etc/passwd", scheme="file", hostname=""),
            _raw_parsed("ftp://example.com/a", scheme="ftp", hostname="example.com"),
            _raw_parsed("gopher://example.com/1", scheme="gopher", hostname="example.com"),
            parse_url("http://example.com:8080/login"),
        ]
        for parsed in cases:
            with self.subTest(url=parsed.normalized):
                findings = check_redirects(parsed)
                self.assertEqual(findings[0].check_name, "redirect.blocked")
                self.assertEqual(findings[0].status, "not_run")
                self.assertEqual(findings[0].severity, "info")
        mock_req.assert_not_called()


class TestRedirectBehavior(unittest.TestCase):
    """Verify hop limits, relative Location, pinning, no-body-read, and error handling."""

    @patch("apps.url_analyzer.redirect_fetch.requests.Session.request")
    @patch("apps.url_analyzer.redirect_guard.socket.getaddrinfo")
    def test_single_host_no_redirect_is_clear_info(self, mock_dns: MagicMock, mock_req: MagicMock) -> None:
        """Assert single-host 200 response returns clear info finding with no body read."""
        mock_dns.return_value = _dns_records("93.184.216.34")
        resp = _mock_response(200)
        mock_req.return_value = resp
        findings = check_redirects(parse_url("https://example.com/"))
        self.assertEqual(findings[0].check_name, "redirect.chain")
        self.assertEqual(findings[0].status, "clear")
        self.assertEqual(findings[0].severity, "info")
        resp.close.assert_called_once()

    @patch("apps.url_analyzer.redirect_fetch.requests.Session.request")
    @patch("apps.url_analyzer.redirect_guard.socket.getaddrinfo")
    def test_pinned_ip_used_and_second_dns_answer_ignored(self, mock_dns: MagicMock, mock_req: MagicMock) -> None:
        """Assert request connects to first validated IP and sends original Host header."""
        mock_dns.return_value = _dns_records("93.184.216.34", "93.184.216.35")
        mock_req.return_value = _mock_response(200)
        check_redirects(parse_url("https://example.com/path"))
        mock_dns.assert_called_once_with("example.com", 443)
        _, kwargs = mock_req.call_args
        self.assertEqual(kwargs["url"], "https://93.184.216.34/path")
        self.assertEqual(kwargs["headers"]["Host"], "example.com")
        self.assertFalse(kwargs["allow_redirects"])
        self.assertTrue(kwargs["stream"])
        self.assertTrue(kwargs["verify"])

    @patch("apps.url_analyzer.redirect_fetch.requests.Session.request")
    @patch("apps.url_analyzer.redirect_guard.socket.getaddrinfo")
    def test_relative_location_resolved_and_cross_domain_is_low(self, mock_dns: MagicMock, mock_req: MagicMock) -> None:
        """Assert relative Location resolves against current URL and cross-domain hop is low."""
        mock_dns.return_value = _dns_records("93.184.216.34")
        mock_req.side_effect = [
            _mock_response(302, "/step2"),
            _mock_response(301, "https://other-domain.org/final"),
            _mock_response(200),
        ]
        findings = check_redirects(parse_url("https://example.com/start"))
        self.assertEqual(findings[0].status, "flagged")
        self.assertEqual(findings[0].severity, "low")
        hops = findings[0].evidence["hops"]
        self.assertEqual(len(hops), 2)
        self.assertEqual(hops[0]["destination"], "hxxps://example[.]com/step2")
        self.assertEqual(hops[1]["destination"], "hxxps://other-domain[.]org/final")

    @patch("apps.url_analyzer.redirect_fetch.requests.Session.request")
    @patch("apps.url_analyzer.redirect_guard.socket.getaddrinfo")
    def test_max_5_hops_enforced(self, mock_dns: MagicMock, mock_req: MagicMock) -> None:
        """Assert 5 hops succeed as medium and 6th redirect becomes unavailable."""
        mock_dns.return_value = _dns_records("93.184.216.34")
        mock_req.side_effect = [_mock_response(302, f"/h{i}") for i in range(1, 6)] + [_mock_response(200)]
        ok_findings = check_redirects(parse_url("https://example.com/h0"))
        self.assertEqual(ok_findings[0].status, "flagged")
        self.assertEqual(ok_findings[0].severity, "medium")
        self.assertEqual(len(ok_findings[0].evidence["hops"]), 5)

        mock_req.side_effect = [_mock_response(302, f"/h{i}") for i in range(1, 7)]
        over_findings = check_redirects(parse_url("https://example.com/h0"))
        self.assertEqual(over_findings[0].check_name, "redirect.chain")
        self.assertEqual(over_findings[0].status, "unavailable")

    @patch("apps.url_analyzer.redirect_fetch.requests.Session.request")
    @patch("apps.url_analyzer.redirect_guard.socket.getaddrinfo")
    def test_timeout_and_head_refused_fallback(self, mock_dns: MagicMock, mock_req: MagicMock) -> None:
        """Assert timeout returns unavailable and HEAD 405 falls back to streaming GET."""
        mock_dns.return_value = _dns_records("93.184.216.34")
        mock_req.side_effect = requests.Timeout("timed out")
        timeout_findings = check_redirects(parse_url("https://example.com/"))
        self.assertEqual(timeout_findings[0].status, "unavailable")

        mock_req.reset_mock()
        head_resp = _mock_response(405)
        get_resp = _mock_response(200)
        mock_req.side_effect = [head_resp, get_resp]
        fallback_findings = check_redirects(parse_url("https://example.com/"))
        self.assertEqual(fallback_findings[0].status, "clear")
        self.assertEqual(mock_req.call_args_list[0].kwargs["method"], "HEAD")
        self.assertEqual(mock_req.call_args_list[1].kwargs["method"], "GET")
        head_resp.close.assert_called_once()
        get_resp.close.assert_called_once()

    def test_pinned_ip_adapter_sets_tls_hostname_only_for_https(self) -> None:
        """Assert _PinnedIPAdapter sets server_hostname and assert_hostname for https only."""
        from apps.url_analyzer.redirect_fetch import _PinnedIPAdapter

        adapter = _PinnedIPAdapter("example.com")
        https_req = requests.Request("HEAD", "https://93.184.216.34/").prepare()
        _, https_kwargs = adapter.build_connection_pool_key_attributes(https_req, verify=True)
        self.assertEqual(https_kwargs["server_hostname"], "example.com")
        self.assertEqual(https_kwargs["assert_hostname"], "example.com")

        http_req = requests.Request("HEAD", "http://93.184.216.34/").prepare()
        _, http_kwargs = adapter.build_connection_pool_key_attributes(http_req, verify=True)
        self.assertNotIn("server_hostname", http_kwargs)
        self.assertNotIn("assert_hostname", http_kwargs)

    @patch("apps.url_analyzer.redirect_fetch.requests.Session.request")
    @patch("apps.url_analyzer.redirect_guard.socket.getaddrinfo", side_effect=socket.gaierror("DNS failed"))
    def test_dns_gaierror_becomes_unavailable(self, mock_dns: MagicMock, mock_req: MagicMock) -> None:
        """Assert socket.gaierror from getaddrinfo returns unavailable redirect.chain finding."""
        findings = check_redirects(parse_url("https://nonexistent.example.com/"))
        self.assertEqual(findings[0].check_name, "redirect.chain")
        self.assertEqual(findings[0].status, "unavailable")
        mock_req.assert_not_called()

    @patch("apps.url_analyzer.redirect_fetch.requests.Session.request")
    @patch("apps.url_analyzer.redirect_guard.socket.getaddrinfo")
    def test_ssl_error_becomes_unavailable(self, mock_dns: MagicMock, mock_req: MagicMock) -> None:
        """Assert requests.exceptions.SSLError returns unavailable redirect.chain finding."""
        mock_dns.return_value = _dns_records("93.184.216.34")
        mock_req.side_effect = requests.exceptions.SSLError("bad cert")
        findings = check_redirects(parse_url("https://example.com/"))
        self.assertEqual(findings[0].check_name, "redirect.chain")
        self.assertEqual(findings[0].status, "unavailable")

    @patch("apps.url_analyzer.redirect_fetch.requests.Session.request")
    @patch("apps.url_analyzer.redirect_guard.socket.getaddrinfo")
    def test_malformed_location_becomes_unavailable(self, mock_dns: MagicMock, mock_req: MagicMock) -> None:
        """Assert control chars or oversized Location header returns unavailable finding."""
        from apps.url_analyzer.constants import DEFAULT_MAX_URL_LENGTH

        mock_dns.return_value = _dns_records("93.184.216.34")
        for bad_loc in ("/bad\nheader", "https://example.com/" + ("a" * DEFAULT_MAX_URL_LENGTH)):
            with self.subTest(bad_loc=bad_loc[:30]):
                mock_req.return_value = _mock_response(302, bad_loc)
                findings = check_redirects(parse_url("https://example.com/"))
                self.assertEqual(findings[0].check_name, "redirect.chain")
                self.assertEqual(findings[0].status, "unavailable")

    @patch("apps.url_analyzer.redirects.time.monotonic", side_effect=[0.0, 1.0, 12.0])
    @patch("apps.url_analyzer.redirect_fetch.requests.Session.request")
    @patch("apps.url_analyzer.redirect_guard.socket.getaddrinfo")
    def test_total_budget_exceeded_stops_without_further_requests(
        self, mock_dns: MagicMock, mock_req: MagicMock, mock_mono: MagicMock
    ) -> None:
        """Assert exceeding REDIRECT_TOTAL_BUDGET_SECONDS returns unavailable and stops."""
        mock_dns.return_value = _dns_records("93.184.216.34")
        mock_req.return_value = _mock_response(302, "/next")
        findings = check_redirects(parse_url("https://example.com/start"))
        self.assertEqual(findings[0].check_name, "redirect.chain")
        self.assertEqual(findings[0].status, "unavailable")
        self.assertEqual(mock_req.call_count, 1)

    @patch("apps.url_analyzer.redirect_fetch.requests.Session")
    @patch("apps.url_analyzer.redirect_guard.socket.getaddrinfo")
    def test_session_disables_trust_env(self, mock_dns: MagicMock, mock_session_cls: MagicMock) -> None:
        """Assert Session created by fetch_hop_headers sets trust_env = False."""
        mock_dns.return_value = _dns_records("93.184.216.34")
        session_inst = mock_session_cls.return_value
        session_inst.request.return_value = _mock_response(200)
        findings = check_redirects(parse_url("https://example.com/"))
        self.assertEqual(findings[0].status, "clear")
        self.assertIs(session_inst.trust_env, False)
        session_inst.close.assert_called_once()
