"""Basic tests for ReconMaster. Run with: python -m unittest -v"""

import socket
import unittest
from unittest import mock

import requests

from recon_master import ReconMaster, parse_ports


class ParsePortsTests(unittest.TestCase):
    def test_single_port(self):
        self.assertEqual(parse_ports("443"), [443])

    def test_port_range(self):
        self.assertEqual(parse_ports("80-83"), [80, 81, 82, 83])

    def test_rejects_zero(self):
        with self.assertRaises(ValueError):
            parse_ports("0")

    def test_rejects_too_high(self):
        with self.assertRaises(ValueError):
            parse_ports("70000")

    def test_rejects_reversed_range(self):
        with self.assertRaises(ValueError):
            parse_ports("100-10")


class TargetTypeTests(unittest.TestCase):
    def test_detects_ipv4(self):
        self.assertTrue(ReconMaster("1.1.1.1")._is_ip_target())

    def test_detects_ipv6(self):
        self.assertTrue(ReconMaster("::1")._is_ip_target())

    def test_domain_is_not_ip(self):
        self.assertFalse(ReconMaster("example.com")._is_ip_target())

    def test_target_trailing_dot_stripped(self):
        self.assertEqual(ReconMaster("example.com.").target, "example.com")


class HeaderCandidateTests(unittest.TestCase):
    def test_falls_back_to_bare_host(self):
        recon = ReconMaster("example.com")
        self.assertEqual(
            recon._header_candidate_urls(),
            ["https://example.com", "http://example.com"],
        )

    def test_includes_non_standard_open_port(self):
        recon = ReconMaster("example.com")
        recon.results['open_ports'] = [{'port': 8099, 'service': 'unknown'}]
        urls = recon._header_candidate_urls()
        self.assertIn("https://example.com:8099", urls)
        self.assertIn("http://example.com:8099", urls)

    def test_ipv6_host_is_bracketed(self):
        recon = ReconMaster("::1")
        self.assertEqual(
            recon._header_candidate_urls(),
            ["https://[::1]", "http://[::1]"],
        )


class VulnerabilityTests(unittest.TestCase):
    def test_flags_sensitive_port(self):
        recon = ReconMaster("example.com")
        recon.results['open_ports'] = [{'port': 23, 'service': 'telnet'}]
        recon.check_vulnerabilities()
        types = [item['type'] for item in recon.results['vulnerabilities']]
        self.assertIn('Potentially Sensitive Service Exposed', types)

    def test_no_issue_for_common_web_port(self):
        recon = ReconMaster("example.com")
        recon.results['open_ports'] = [{'port': 443, 'service': 'https'}]
        recon.check_vulnerabilities()
        self.assertEqual(recon.results['vulnerabilities'], [])


class HeaderCheckTests(unittest.TestCase):
    def _response(self, headers):
        response = requests.Response()
        response.status_code = 200
        response.url = "https://example.com/"
        response.headers.update(headers)
        return response

    def test_lowercase_header_names_count_as_present(self):
        recon = ReconMaster("example.com")
        headers = {
            'content-security-policy': "default-src 'self'",
            'x-frame-options': 'DENY',
            'x-content-type-options': 'nosniff',
            'strict-transport-security': 'max-age=31536000',
            'referrer-policy': 'no-referrer',
        }
        with mock.patch.object(requests.Session, 'get', return_value=self._response(headers)):
            recon.check_headers()
        self.assertEqual(recon.results['vulnerabilities'], [])

    def test_missing_header_is_reported(self):
        recon = ReconMaster("example.com")
        with mock.patch.object(requests.Session, 'get', return_value=self._response({'x-frame-options': 'DENY'})):
            recon.check_headers()
        details = recon.results['vulnerabilities'][0]['details']
        self.assertIn('Content-Security-Policy', details)
        self.assertNotIn('X-Frame-Options', details)


class PortScanTests(unittest.TestCase):
    def _scan_listener(self, family, address):
        try:
            server = socket.socket(family, socket.SOCK_STREAM)
            server.bind((address, 0))
        except OSError:
            self.skipTest(f"{address} is not available on this machine")
        with server:
            server.listen()
            port = server.getsockname()[1]
            recon = ReconMaster(address, ports=[port], threads=1, timeout=1.0)
            recon.scan_ports()
        return port, [item['port'] for item in recon.results['open_ports']]

    def test_finds_open_port_on_ipv4(self):
        port, found = self._scan_listener(socket.AF_INET, "127.0.0.1")
        self.assertEqual(found, [port])

    def test_finds_open_port_on_ipv6(self):
        port, found = self._scan_listener(socket.AF_INET6, "::1")
        self.assertEqual(found, [port])


if __name__ == "__main__":
    unittest.main()
