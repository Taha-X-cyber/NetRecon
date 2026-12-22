import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from netrecon.cli import main as cli_main
from netrecon.ports import parse_ports
from netrecon.reporter import build_report, save_report
from netrecon.scanner import grab_banner, scan_one
from netrecon.subdomains import enumerate_subdomains
from netrecon.targets import normalize_target
from netrecon.tls_inspector import inspect_certificate
from netrecon.web_analyzer import _format_url_host, inspect_web_target


class NetReconCoreTests(unittest.TestCase):
    def test_normalize_domain_and_url(self):
        self.assertEqual(normalize_target("https://example.com"), "example.com")

    def test_normalize_ipv4(self):
        self.assertEqual(normalize_target("127.0.0.1"), "127.0.0.1")

    def test_normalize_ipv6_variants(self):
        self.assertEqual(normalize_target("::1"), "::1")
        self.assertEqual(normalize_target("[::1]"), "::1")
        ipv6_url = "http://" + "[" + "2001:db8::1" + "]" + ":8080/test"
        self.assertEqual(normalize_target(ipv6_url), "2001:db8::1")
    def test_reject_empty_target(self):
        with self.assertRaises(ValueError):
            normalize_target(" ")

    def test_parse_ports(self):
        self.assertEqual(parse_ports("80,443,8000-8002"), [80, 443, 8000, 8001, 8002])

    def test_reject_bad_port(self):
        with self.assertRaises(Exception):
            parse_ports("0,80")

    def test_web_format_url_host_ipv6(self):
        self.assertEqual(_format_url_host("::1"), "[::1]")
        self.assertEqual(_format_url_host("[::1]"), "[::1]")
        self.assertEqual(_format_url_host("127.0.0.1"), "127.0.0.1")
        self.assertEqual(_format_url_host("example.com"), "example.com")

    @patch("netrecon.web_analyzer._request")
    def test_web_analyzer_skips_public_files_when_unreachable(self, mock_request):
        mock_request.return_value = {
            "ok": False,
            "status": None,
            "final_url": "http://[::1]/",
            "headers": {},
            "body": "",
            "error": "Connection refused",
        }
        result = inspect_web_target("::1", timeout=1.0)
        self.assertEqual(result["requested_url"], "http://[::1]/")
        self.assertEqual(mock_request.call_count, 2)
        self.assertFalse(result["public_files"]["/robots.txt"]["available"])

    @patch("netrecon.tls_inspector.socket.create_connection", side_effect=OSError("refused"))
    def test_tls_inspector_error_schema(self, _mock_conn):
        result = inspect_certificate("example.com", timeout=1.0)
        self.assertFalse(result["checked"])
        self.assertIn("tls_version", result)
        self.assertIn("cipher", result)
        self.assertIsNone(result["tls_version"])
        self.assertIsNone(result["cipher"])

    @patch("netrecon.scanner.socket.socket")
    def test_scan_one_ipv6_open(self, mock_socket_cls):
        mock_sock = MagicMock()
        mock_sock.connect_ex.return_value = 0
        mock_socket_cls.return_value.__enter__.return_value = mock_sock

        res = scan_one("::1", 80, timeout=1.0)
        self.assertEqual(res["state"], "open")
        mock_socket_cls.assert_called_with(socket.AF_INET6, socket.SOCK_STREAM)
        mock_sock.connect_ex.assert_called_with(("::1", 80, 0, 0))

    @patch("netrecon.scanner.socket.socket")
    def test_grab_banner_ipv6_brackets_host_header(self, mock_socket_cls):
        mock_sock = MagicMock()
        mock_sock.recv.return_value = b"HTTP/1.0 200 OK\r\nServer: Test\r\n\r\n"
        mock_socket_cls.return_value = mock_sock

        banner = grab_banner("::1", 80, timeout=1.0)
        self.assertIn("200 OK", banner)
        sent_payload = mock_sock.sendall.call_args[0][0].decode("ascii")
        self.assertIn("Host: [::1]\r\n", sent_payload)

    @patch("netrecon.subdomains._resolve")
    def test_subdomain_wildcard_detection(self, mock_resolve):
        def fake_resolve(name: str):
            if name.startswith("nr-"):
                return ["93.184.216.34"]
            if name == "www." + "example" + ".com":
                return ["93.184.216.34"]
            return []

        mock_resolve.side_effect = fake_resolve
        with tempfile.TemporaryDirectory() as temp:
            wl = Path(temp) / "subs.txt"
            wl.write_text("www\nmail\n", encoding="utf-8")
            data = enumerate_subdomains("example.com", wl, workers=2)
            self.assertTrue(data["wildcard_dns_detected"])
            self.assertEqual(len(data["discovered"]), 1)
            self.assertTrue(data["discovered"][0]["possible_wildcard_match"])

    @patch("netrecon.cli.enumerate_subdomains")
    @patch("netrecon.cli.inspect_certificate")
    def test_cli_skips_subdomains_and_tls_for_ipv6(self, mock_tls, mock_subs):
        with tempfile.TemporaryDirectory() as temp:
            out_file = Path(temp) / "out.json"
            exit_code = cli_main([
                "::1",
                "--no-port-scan",
                "--no-web",
                "--subdomains",
                "-o",
                str(out_file),
            ])
            self.assertEqual(exit_code, 0)
            mock_subs.assert_not_called()
            mock_tls.assert_not_called()

    def test_report_and_save(self):
        report = build_report(
            "localhost", ["127.0.0.1"],
            [{"state": "open"}, {"state": "closed"}],
            1.0, 5
        )
        self.assertEqual(report["summary"]["open"], 1)
        with tempfile.TemporaryDirectory() as temp:
            output = save_report(report, Path(temp) / "nested" / "report.json")
            self.assertTrue(output.is_file())


if __name__ == "__main__":
    unittest.main()
