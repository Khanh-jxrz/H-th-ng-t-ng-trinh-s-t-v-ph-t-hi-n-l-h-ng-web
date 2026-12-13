"""
Test giả lập (mock) Ollama, Nmap, Nuclei và HTTP để kiểm tra logic xử lý
của ai_common, ai_enricher, ai_probe mà không cần môi trường lab thật.
Chạy bằng: python3 -m pytest tests/ -v  (hoặc python3 tests/test_pipeline_logic.py)
"""
import json
import os
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import ai_common  # noqa: E402
import ai_enricher  # noqa: E402
import ai_probe  # noqa: E402
from nmap_runner import ServiceInfo, parse_nmap_xml  # noqa: E402
from pipeline import build_http_urls, load_endpoints  # noqa: E402


SAMPLE_NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="127.0.0.1" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="8081">
        <state state="open"/>
        <service name="http" product="Apache httpd" version="2.4.49"/>
        <script id="banner" output="Apache/2.4.49 (Unix)"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


class TestAiCommon(unittest.TestCase):
    def test_extract_json_plain(self):
        self.assertEqual(ai_common._extract_json('{"a": 1}'), {"a": 1})

    def test_extract_json_with_fence(self):
        text = '```json\n{"a": 1}\n```'
        self.assertEqual(ai_common._extract_json(text), {"a": 1})

    def test_extract_json_embedded_in_text(self):
        text = 'Here is the result: {"a": 1} Thanks.'
        self.assertEqual(ai_common._extract_json(text), {"a": 1})

    def test_extract_json_invalid_returns_none(self):
        self.assertIsNone(ai_common._extract_json("not json at all"))

    @patch("ai_common.requests.post")
    def test_call_ollama_json_retries_on_bad_format_then_succeeds(self, mock_post):
        ai_common.STATS.reset()
        bad_resp = MagicMock()
        bad_resp.raise_for_status.return_value = None
        bad_resp.json.return_value = {"response": "khong phai json"}

        good_resp = MagicMock()
        good_resp.raise_for_status.return_value = None
        good_resp.json.return_value = {"response": '{"vendor": "Apache"}'}

        mock_post.side_effect = [bad_resp, good_resp]
        result = ai_common.call_ollama_json("prompt", retries=3)

        self.assertEqual(result, {"vendor": "Apache"})
        self.assertEqual(ai_common.STATS.total_calls, 2)
        self.assertEqual(ai_common.STATS.failed_json_parses, 1)

    @patch("ai_common.requests.post")
    def test_call_ollama_json_all_fail_returns_none(self, mock_post):
        ai_common.STATS.reset()
        bad_resp = MagicMock()
        bad_resp.raise_for_status.return_value = None
        bad_resp.json.return_value = {"response": "khong phai json"}
        mock_post.return_value = bad_resp

        result = ai_common.call_ollama_json("prompt", retries=2)
        self.assertIsNone(result)
        self.assertEqual(ai_common.STATS.total_calls, 2)
        self.assertEqual(ai_common.STATS.failed_json_parses, 2)


class TestNmapRunner(unittest.TestCase):
    def test_parse_nmap_xml(self):
        path = "/tmp/_test_nmap.xml"
        with open(path, "w", encoding="utf-8") as f:
            f.write(SAMPLE_NMAP_XML)
        services = parse_nmap_xml(path)
        os.remove(path)

        self.assertEqual(len(services), 1)
        svc = services[0]
        self.assertEqual(svc.host, "127.0.0.1")
        self.assertEqual(svc.port, 8081)
        self.assertEqual(svc.product, "Apache httpd")
        self.assertEqual(svc.version, "2.4.49")
        self.assertEqual(svc.banner, "Apache/2.4.49 (Unix)")


class TestAiEnricher(unittest.TestCase):
    @patch("ai_enricher.call_ollama_json")
    def test_enrich_service_success(self, mock_call):
        mock_call.return_value = {
            "vendor": "Apache Software Foundation",
            "product": "Apache HTTP Server",
            "version": "2.4.49",
            "cve_suggestions": [
                {"cve_id": "CVE-2021-41773", "confidence": "high", "reason": "Khớp phiên bản"}
            ],
            "notes": "",
        }
        service = {"host": "127.0.0.1", "port": 8081, "service": "http",
                   "product": "Apache httpd", "version": "2.4.49",
                   "banner": "Apache/2.4.49 (Unix)"}
        result = ai_enricher.enrich_service(service)

        self.assertEqual(result.vendor, "Apache Software Foundation")
        self.assertEqual(len(result.cve_suggestions), 1)
        self.assertEqual(result.cve_suggestions[0]["cve_id"], "CVE-2021-41773")

    @patch("ai_enricher.call_ollama_json")
    def test_enrich_service_no_valid_json(self, mock_call):
        mock_call.return_value = None
        result = ai_enricher.enrich_service({"host": "127.0.0.1", "port": 8081})
        self.assertIn("Không nhận được phản hồi JSON hợp lệ", result.notes)


class TestAiProbe(unittest.TestCase):
    @patch("ai_probe.call_ollama_json")
    def test_select_payload_uses_ai_choice(self, mock_call):
        mock_call.return_value = {"payload": "' OR '1'='1' -- ", "reason": "test"}
        choice = ai_probe.select_payload("http://x/sqli", "id")
        self.assertEqual(choice["payload"], "' OR '1'='1' -- ")

    @patch("ai_probe.call_ollama_json")
    def test_select_payload_fallback_when_ai_invalid(self, mock_call):
        mock_call.return_value = None
        choice = ai_probe.select_payload("http://x/sqli", "id")
        self.assertEqual(choice["payload"], ai_probe.CANDIDATE_PAYLOADS[0])
        self.assertIn("fallback", choice["reason"])

    @patch("ai_probe.call_ollama_json")
    def test_evaluate_response_ai_says_vulnerable(self, mock_call):
        mock_call.return_value = {"verdict": "vulnerable", "reason": "SQL error leaked"}
        resp = MagicMock()
        resp.text = "You have an error in your SQL syntax"
        resp.status_code = 200
        evaluation = ai_probe.evaluate_response("' OR '1'='1", resp)
        self.assertEqual(evaluation["verdict"], "vulnerable")

    @patch("ai_probe.call_ollama_json")
    def test_evaluate_response_fallback_detects_sql_error(self, mock_call):
        mock_call.return_value = None
        resp = MagicMock()
        resp.text = "Warning: mysql_fetch_array() expects parameter 1"
        resp.status_code = 200
        evaluation = ai_probe.evaluate_response("' OR '1'='1", resp)
        self.assertEqual(evaluation["verdict"], "vulnerable")
        self.assertIn("fallback", evaluation["reason"])

    @patch("ai_probe.send_payload")
    @patch("ai_probe.select_payload")
    @patch("ai_probe.call_ollama_json")
    def test_probe_endpoint_end_to_end_mocked(self, mock_call, mock_select, mock_send):
        mock_select.return_value = {"payload": "' OR '1'='1", "reason": "chosen"}
        mock_call.return_value = {"verdict": "vulnerable", "reason": "error leaked"}
        fake_resp = MagicMock()
        fake_resp.status_code = 200
        fake_resp.text = "some sql error"
        mock_send.return_value = fake_resp

        import requests
        session = requests.Session()
        result = ai_probe.probe_endpoint(session, "http://x/sqli", "id")

        self.assertEqual(result.verdict, "vulnerable")
        self.assertEqual(result.payload, "' OR '1'='1")
        self.assertEqual(result.http_status, 200)


class TestPipelineHelpers(unittest.TestCase):
    def test_build_http_urls_uses_domain_not_ip(self):
        services = [
            ServiceInfo(host="127.0.0.1", port=8080, protocol="tcp", state="open",
                        service="http", product="Apache", version="2.4", banner=""),
            ServiceInfo(host="127.0.0.1", port=8081, protocol="tcp", state="open",
                        service="http", product="Apache", version="2.4.49", banner=""),
            ServiceInfo(host="127.0.0.1", port=22, protocol="tcp", state="open",
                        service="ssh", product="OpenSSH", version="8.9", banner=""),
        ]
        urls = build_http_urls("labchualohong.lab", services)
        self.assertEqual(urls, [
            "http://labchualohong.lab:8080",
            "http://labchualohong.lab:8081",
        ])

    def test_load_endpoints_builds_url_from_domain_and_port(self):
        path = "/tmp/_test_endpoints.json"
        with open(path, "w", encoding="utf-8") as f:
            json.dump([{
                "port": 8080, "path": "/vulnerabilities/sqli/", "parameter": "id",
                "extra_params": {"Submit": "Submit"}, "dvwa_login": True,
            }], f)

        endpoints = load_endpoints(path, "labchualohong.lab")
        os.remove(path)

        self.assertEqual(len(endpoints), 1)
        self.assertEqual(endpoints[0]["url"],
                         "http://labchualohong.lab:8080/vulnerabilities/sqli/")
        self.assertEqual(endpoints[0]["dvwa_base"], "http://labchualohong.lab:8080")
        self.assertTrue(endpoints[0]["dvwa_login"])

    def test_load_endpoints_missing_file_returns_empty(self):
        self.assertEqual(load_endpoints("/tmp/_no_such_file.json", "x.lab"), [])
        self.assertEqual(load_endpoints(None, "x.lab"), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
