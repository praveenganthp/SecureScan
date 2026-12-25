import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse

from app.models.enums import Confidence, Severity, ValidationStatus
from app.scanners.interfaces.base import ScanContextData
from app.scanners.zap.adapter import ZapScannerAdapter


class _ZapMockHandler(BaseHTTPRequestHandler):
    recorded_paths = []
    api_keys_seen = []

    def log_message(self, format, *args):
        return

    def do_GET(self):
        parsed = urlparse(self.path)
        _ZapMockHandler.recorded_paths.append(parsed.path)
        _ZapMockHandler.api_keys_seen.append(self.headers.get("X-ZAP-API-Key"))

        payload = {}
        if parsed.path == "/JSON/core/view/version/":
            payload = {"version": "2.15.0"}
        elif parsed.path == "/JSON/context/action/newContext/":
            payload = {"contextId": "1"}
        elif parsed.path in ("/JSON/spider/action/scan/", "/JSON/ascan/action/scan/"):
            payload = {"scan": "1"}
        elif parsed.path in ("/JSON/spider/view/status/", "/JSON/ascan/view/status/"):
            payload = {"status": "100"}
        elif parsed.path == "/JSON/pscan/view/recordsToScan/":
            payload = {"recordsToScan": "0"}
        elif parsed.path == "/JSON/core/view/alerts/":
            payload = {
                "alerts": [
                    {
                        "alert": "SQL Injection - SQLite",
                        "risk": "3",
                        "confidence": "2",
                        "cweid": "89",
                        "url": "http://127.0.0.1:9999/search?q=1",
                        "method": "GET",
                        "param": "q",
                        "description": "Possible SQL injection detected by ZAP active scanner",
                        "solution": "Use parameterized queries",
                        "evidence": "SQLite syntax error",
                        "reference": "https://owasp.org/www-community/attacks/SQL_Injection",
                    }
                ]
            }
        body = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def test_zap_adapter_protocol_and_offline_handling():
    _ZapMockHandler.recorded_paths.clear()
    _ZapMockHandler.api_keys_seen.clear()

    server = HTTPServer(("127.0.0.1", 0), _ZapMockHandler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()

    try:
        adapter = ZapScannerAdapter(base_url=f"http://127.0.0.1:{port}", api_key="test-zap-key")
        ctx = ScanContextData(
            scan_id="11111111-1111-1111-1111-111111111111",
            target_url="http://127.0.0.1:9999/",
            approved_domains=["127.0.0.1"],
            include_patterns=[],
            exclude_patterns=["*/logout*"],
            approved_api_paths=[],
            max_crawl_depth=2,
            max_pages=20,
            rate_limit_rps=5.0,
            duration_limit_seconds=60,
            allow_active_scanning=True,
            scan_profile="standard",
            allow_local_targets=True,
            session_headers={"Authorization": "Bearer secret-tok"},
        )
        res = adapter.run(ctx)
        assert res.scanner_version == "2.15.0"
        assert len(res.findings) == 1
        f = res.findings[0]
        assert f.title == "SQL Injection - SQLite"
        assert f.severity == Severity.HIGH
        assert f.confidence == Confidence.MEDIUM
        assert f.cwe_id == "CWE-89"
        assert f.validation_status if hasattr(f, "validation_status") else f.suggested_status == ValidationStatus.POTENTIAL
        assert "/JSON/replacer/action/addRule/" in _ZapMockHandler.recorded_paths
        assert "/JSON/replacer/action/removeRule/" in _ZapMockHandler.recorded_paths
        assert "/JSON/ascan/action/scan/" in _ZapMockHandler.recorded_paths
        assert all(k == "test-zap-key" for k in _ZapMockHandler.api_keys_seen)
    finally:
        server.shutdown()
        server.server_close()

    # Offline ZAP must explicitly record limitation instead of fabricating alerts
    offline_adapter = ZapScannerAdapter(base_url="http://127.0.0.1:19999", api_key="")
    off_res = offline_adapter.run(ctx)
    assert off_res.findings == []
    assert len(off_res.limitations) == 1
    assert "not reachable" in off_res.limitations[0].reason
