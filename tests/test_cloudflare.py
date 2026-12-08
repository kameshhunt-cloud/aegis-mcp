import json
import unittest
from unittest.mock import MagicMock

from tools.cloudflare.api import (
    cloudflare_call,
    cloudflare_docs,
    cloudflare_execute,
    cloudflare_search,
    cloudflare_whoami,
)
from tools.cloudflare.client import CloudflareMcpClient, CloudflareMcpError


def _response(payload: dict | str, content_type: str = "application/json", status: int = 200) -> MagicMock:
    response = MagicMock()
    response.status_code = status
    response.headers = {"Content-Type": content_type}
    response.content = b"x"
    response.reason = "OK"
    if isinstance(payload, str):
        response.text = payload
        response.json.side_effect = ValueError("not json")
    else:
        response.text = json.dumps(payload)
        response.json.return_value = payload
    return response


def _session_for(*responses: MagicMock) -> MagicMock:
    queued = list(responses)
    session = MagicMock()
    session.post.side_effect = queued
    return session


def _accepted() -> MagicMock:
    response = _response("", status=202)
    response.content = b""
    return response


def _ok(request_id: int, result: dict, session_id: str = "") -> MagicMock:
    response = _response({"jsonrpc": "2.0", "id": request_id, "result": result})
    if session_id:
        response.headers["Mcp-Session-Id"] = session_id
    return response


class TestCloudflareMcpClient(unittest.TestCase):
    def test_initialize_then_call_tool(self) -> None:
        session = _session_for(
            _ok(1, {"protocolVersion": "2025-06-18"}, session_id="sess-1"),
            _accepted(),
            _ok(2, {"content": [{"type": "text", "text": "user:abc"}]}),
        )
        client = CloudflareMcpClient("cf-token", endpoint="https://mcp.example/mcp", http=session)
        result = client.call_tool("whoami", {})

        self.assertEqual(result["tool"], "whoami")
        self.assertEqual(result["text"], "user:abc")
        self.assertEqual(session.post.call_count, 3)
        tool_call = session.post.call_args_list[2]
        self.assertEqual(tool_call.kwargs["headers"]["Authorization"], "Bearer cf-token")
        self.assertEqual(tool_call.kwargs["headers"]["Mcp-Session-Id"], "sess-1")
        self.assertEqual(tool_call.kwargs["json"]["method"], "tools/call")
        self.assertNotIn("cf-token", json.dumps(result))

    def test_reads_sse_result(self) -> None:
        sse = "\n".join(
            [
                "event: message",
                'data: {"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}',
                "",
                ": keep-alive",
                "",
                "event: message",
                'data: {"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"docs hit"}]}}',
                "",
            ]
        )
        session = _session_for(
            _response('data: {"jsonrpc":"2.0","id":1,"result":{}}\n\n', "text/event-stream"),
            _accepted(),
            _response(sse, "text/event-stream"),
        )
        client = CloudflareMcpClient("cf-token", http=session)
        result = client.call_tool("docs", {"query": "waf"})
        self.assertEqual(result["text"], "docs hit")

    def test_tool_error_raises(self) -> None:
        session = _session_for(
            _ok(1, {}),
            _accepted(),
            _ok(2, {"isError": True, "content": [{"type": "text", "text": "denied"}]}),
        )
        client = CloudflareMcpClient("cf-token", http=session)
        with self.assertRaises(CloudflareMcpError) as caught:
            client.call_tool("execute", {"code": "async () => 1"})
        self.assertIn("denied", str(caught.exception))

    def test_http_error_hides_token(self) -> None:
        denied = _response({"error": "bad cf-token"}, status=401)
        session = _session_for(denied)
        client = CloudflareMcpClient("cf-token", http=session)
        with self.assertRaises(CloudflareMcpError) as caught:
            client.call_tool("whoami")
        self.assertNotIn("cf-token", str(caught.exception))
        self.assertIn("401", str(caught.exception))

    def test_missing_token_raises(self) -> None:
        with unittest.mock.patch.dict("os.environ", {}, clear=True):
            with self.assertRaises(CloudflareMcpError):
                CloudflareMcpClient("  ")

    def test_token_from_env_fallback(self) -> None:
        with unittest.mock.patch.dict("os.environ", {"CLOUDFLARE_API_TOKEN": "env-token"}):
            client = CloudflareMcpClient("")
            self.assertEqual(client.api_token, "env-token")


class TestCloudflareTools(unittest.TestCase):
    def _client_session(self, text: str, structured: dict | None = None) -> MagicMock:
        result: dict = {"content": [{"type": "text", "text": text}]}
        if structured is not None:
            result["structuredContent"] = structured
        return _session_for(
            _ok(1, {}),
            _accepted(),
            _ok(2, result),
        )

    def test_execute_sends_account_and_code(self) -> None:
        session = self._client_session('{"success":true}')
        cloudflare_execute(
            "async () => cloudflare.request({method:'GET', path:'/zones'})",
            "cf-token",
            account_id="acct-1",
            truncate=False,
            http=session,
        )
        arguments = session.post.call_args_list[2].kwargs["json"]["params"]["arguments"]
        self.assertEqual(arguments["account_id"], "acct-1")
        self.assertFalse(arguments["truncate"])
        self.assertIn("cloudflare.request", arguments["code"])

    def test_search_omits_empty_options(self) -> None:
        session = self._client_session("[]")
        cloudflare_search("async () => Object.keys(spec.paths)", "cf-token", http=session)
        arguments = session.post.call_args_list[2].kwargs["json"]["params"]["arguments"]
        self.assertEqual(set(arguments), {"code"})

    def test_docs_requires_query(self) -> None:
        with self.assertRaises(CloudflareMcpError):
            cloudflare_docs("  ", "cf-token")

    def test_call_parses_arguments(self) -> None:
        session = self._client_session("ok", {"results": []})
        result = cloudflare_call("docs", '{"query":"waf rules"}', "cf-token", http=session)
        params = session.post.call_args_list[2].kwargs["json"]["params"]
        self.assertEqual(params["name"], "docs")
        self.assertEqual(params["arguments"], {"query": "waf rules"})
        self.assertEqual(result["structured"], {"results": []})

    def test_call_rejects_non_object_arguments(self) -> None:
        with self.assertRaises(CloudflareMcpError):
            cloudflare_call("docs", "[]", "cf-token")

    def test_whoami(self) -> None:
        session = self._client_session('{"id":"account:1"}')
        result = cloudflare_whoami("cf-token", endpoint="https://mcp.example/mcp", http=session)
        self.assertEqual(session.post.call_args_list[0].args[0], "https://mcp.example/mcp")
        self.assertIn("account:1", result["text"])

    @unittest.mock.patch("tools.cloudflare.report.fetch_zone_report_data")
    @unittest.mock.patch("tools.cloudflare.report.render_html_report")
    def test_generate_report(self, mock_render: MagicMock, mock_fetch: MagicMock) -> None:
        import tempfile
        import os
        from tools.cloudflare.api import cloudflare_generate_report

        mock_fetch.return_value = {
            "zone_name": "example.com",
            "zone_id": "z1",
            "date_start": "2026-10-01",
            "date_end": "2026-10-31",
            "summary": {"total_requests": 100},
        }
        mock_render.return_value = "<html>test</html>"
        with tempfile.TemporaryDirectory() as tmpdir:
            pdf_path = os.path.join(tmpdir, "test.pdf")
            html_path = os.path.join(tmpdir, "test.html")
            res = cloudflare_generate_report("example.com", days=30, output_pdf=pdf_path, output_html=html_path, api_token="cf-token")
            self.assertEqual(res["zone_name"], "example.com")
            self.assertTrue(os.path.isfile(html_path))


class TestCloudflareAnalyticsAndRenderer(unittest.TestCase):
    def test_compute_aggregated_metrics_excludes_unknown_and_uses_adaptive_denominator(self) -> None:
        from tools.cloudflare.analytics import _compute_aggregated_metrics

        daily_groups = [
            {
                "dimensions": {"date": "2026-11-12"},
                "sum": {
                    "requests": 1000,
                    "bytes": 2_000_000,
                    "cachedBytes": 500_000,
                    "cachedRequests": 100,
                    "pageViews": 200,
                    "threats": 50,
                },
                "uniq": {"uniques": 40},
            }
        ]
        period_total = {
            "sum": {
                "requests": 1000,
                "bytes": 2_000_000,
                "cachedBytes": 500_000,
                "cachedRequests": 100,
                "pageViews": 200,
                "threats": 50,
            },
            "uniq": {"uniques": 40},
        }
        # Adaptive dataset has 2000 sampled count (different from 1000 unsampled)
        adaptive_data = {
            "overviewTotals": [{"count": 2000, "sum": {"edgeResponseBytes": 2_000_000, "visits": 150}}],
            "visitsDaily": [{"dimensions": {"date": "2026-11-12"}, "sum": {"visits": 150}}],
            "quantiles": [{"quantiles": {"edgeTimeToFirstByteMsP95": 42, "originResponseDurationMsP95": 120}}],
            "statusCodes": [
                {"count": 100, "dimensions": {"edgeResponseStatus": 403}},
                {"count": 20, "dimensions": {"edgeResponseStatus": 500}},
            ],
            "securityActions": [
                {"count": 300, "dimensions": {"securityAction": "block"}},
                {"count": 1500, "dimensions": {"securityAction": "unknown"}},
                {"count": 150, "dimensions": {"securityAction": "log"}},
                {"count": 50, "dimensions": {"securityAction": "skip"}},
            ],
            "securitySources": [
                {"count": 300, "dimensions": {"securitySource": "firewallManaged"}},
                {"count": 1500, "dimensions": {"securitySource": "unknown"}},
            ],
            "wafScoreClasses": [
                {"count": 200, "dimensions": {"wafAttackScoreClass": "attack"}},
                {"count": 1800, "dimensions": {"wafAttackScoreClass": "clean"}},
            ],
            "cacheBreakdown": [
                {"count": 200, "dimensions": {"cacheStatus": "hit"}},
                {"count": 1800, "dimensions": {"cacheStatus": "dynamic"}},
            ],
            "topCountries": [{"count": 1000, "dimensions": {"clientCountryName": "SG"}}],
            "topHosts": [{"count": 1000, "dimensions": {"clientRequestHTTPHost": "example.com"}}],
        }

        res = _compute_aggregated_metrics(
            zone_id="z1",
            zone_name="example.com",
            date_start="2026-11-12",
            date_end="2026-11-12",
            days=1,
            daily_groups=daily_groups,
            adaptive_data=adaptive_data,
            dns_data={},
            min_tls="1.2",
            tls13="on",
            certificates=[],
            ssl_mode="Full",
            automatic_https="Disabled",
            period_total=period_total,
            attack_types_ts=[
                {"count": 300, "dimensions": {"date": "2026-11-12", "securitySource": "firewallManaged"}},
                {"count": 1500, "dimensions": {"date": "2026-11-12", "securitySource": "unknown"}},
            ],
        )

        s = res["summary"]
        # Denominator for adaptive metrics must be adaptive_total (2000), not total_requests (1000)
        self.assertEqual(s["adaptive_total"], 2000)
        self.assertEqual(s["rate_4xx"], 5.0)
        self.assertEqual(s["rate_5xx"], 1.0)
        self.assertEqual(s["bot_traffic_pct"], 10.0)
        self.assertEqual(s["waf_allowed_requests"], 1550)  # unknown (1500) + skip (50)
        self.assertEqual(s["ssl_mode"], "Full")
        self.assertEqual(s["automatic_https"], "Disabled")

        # SI MB units (2,000,000 / 1000^2 = 2.0)
        self.assertEqual(res["series"]["bytes_mb"], [2.0])
        self.assertEqual(res["series"]["visits"], [150])

        # 'unknown' security source must be excluded from breakdowns & series
        attack_types = [a["type"] for a in res["breakdowns"]["top_attack_types"]]
        self.assertEqual(attack_types, ["Cloudflare Managed Rulesets (CVE & OWASP)"])
        self.assertNotIn("Threat Intel", res["series"]["attack_types_series"])

    def test_compute_aggregated_metrics_no_synthetic_attack_fallback(self) -> None:
        from tools.cloudflare.analytics import _compute_aggregated_metrics

        res = _compute_aggregated_metrics(
            zone_id="z1",
            zone_name="example.com",
            date_start="2026-11-12",
            date_end="2026-11-12",
            days=1,
            daily_groups=[],
            adaptive_data={"securityActions": [{"count": 100, "dimensions": {"securityAction": "block"}}]},
            dns_data={},
            min_tls="1.2",
            tls13="on",
            certificates=[],
            period_total={"sum": {"requests": 1000, "bytes": 0, "cachedBytes": 0, "cachedRequests": 0, "pageViews": 0, "threats": 0}, "uniq": {"uniques": 0}},
        )
        self.assertEqual(res["breakdowns"]["top_attack_types"], [])

    def test_renderer_uses_dynamic_ssl_and_adaptive_denominator(self) -> None:
        from tools.cloudflare.renderer import render_html_report

        data = {
            "zone_id": "z1",
            "zone_name": "example.com",
            "date_start": "2026-11-12",
            "date_end": "2026-11-12",
            "days": 1,
            "timezone": "SGT (UTC+8)",
            "summary": {
                "total_requests": 1000,
                "adaptive_total": 2000,
                "api_requests": 800,
                "page_views": 200,
                "total_visits": 150,
                "distinct_visitors": 40,
                "data_transfer_gb": 1.0,
                "data_transfer_rounded": "1 GB",
                "data_cached_gb": 0.2,
                "data_cached_mb": 200,
                "data_cached_str": "200 MB",
                "percent_cached_bytes": 20.0,
                "cache_hit_ratio": 10.0,
                "cache_hit_ratio_eligible": 25.0,
                "waf_blocked_requests": 300,
                "waf_challenged_requests": 0,
                "waf_allowed_requests": 1550,
                "waf_logged_requests": 150,
                "bot_traffic_pct": 10.0,
                "rate_4xx": 5.0,
                "rate_5xx": 1.0,
                "p95_edge_ms": 42,
                "p95_origin_ms": 120,
                "total_dns_queries": 100,
                "count_noerror": 90,
                "count_nxdomain": 10,
                "nxdomain_rate": 10.0,
                "min_tls_version": "1.2",
                "tls_1_3": "on",
                "ssl_mode": "Flexible",
                "automatic_https": "Disabled",
                "certificates": [],
            },
            "series": {
                "dates": ["2026-11-12"],
                "requests": [1000],
                "bytes_mb": [1000.0],
                "cached_bytes_mb": [200.0],
                "cache_pct": [10.0],
                "uniques": [40],
                "visits": [150],
                "pageviews": [200],
                "waf_actions_dates": [],
                "waf_action_series": {},
                "attack_types_dates": [],
                "attack_types_series": {},
                "bot_dates": [],
                "bot_series": {},
                "dns_codes_dates": [],
                "dns_codes_series": {},
                "dns_types_dates": [],
                "dns_types_series": {},
            },
            "breakdowns": {
                "top_countries": [{"country": "SG", "count": 1000}],
                "top_hosts": [{"host": "example.com", "count": 1000}],
                "top_attacked_paths": [],
                "top_attacking_ips": [],
                "top_attack_types": [],
                "dns_by_type": [],
                "dns_by_name": [],
                "ssl_protocols": [],
            },
        }
        html = render_html_report(data)
        self.assertIn("Flexible", html)
        self.assertIn("Disabled", html)
        self.assertIn("REVISION HISTORY", html)
        self.assertIn("TABLE OF CONTENTS", html)
        self.assertIn("Blocked Requests by Country", html)
        self.assertIn("Edge TTFB Percentiles", html)
        self.assertIn("Requests by Status Code", html)
        self.assertIn("Requests by Cache Status", html)
        self.assertIn("1k", html)


if __name__ == "__main__":
    unittest.main()
