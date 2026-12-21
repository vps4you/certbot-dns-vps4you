"""Unit tests for VPS4YouClient using a local mock API v2 HTTP server."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
import unittest
from urllib import parse as urllib_parse

from certbot_dns_vps4you.client import (
    MAX_RETRY_DELAY,
    MAX_TTL,
    MIN_TTL,
    VPS4YouClient,
    VPS4YouClientError,
    _parse_retry_after,
    clamp_ttl,
    normalize_dns_name,
    resolve_record_fqdn,
)


class _MockState:
    def __init__(self, token: str, domains: list[dict]) -> None:
        self.lock = threading.Lock()
        self.token = token
        self.domains = domains
        self.records: dict[int, list[dict]] = {}
        self.next_id = 100
        self.rate_limit_once = False
        self.bad_gateway_once = False
        self.quote_txt = False
        self.domains_hits = 0
        self.redirect_target: str | None = None


def _make_handler(state: _MockState):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def _send_json(self, status: int, body: dict) -> None:
            raw = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _check_auth(self) -> bool:
            if self.headers.get("Authorization") != f"Bearer {state.token}":
                self._send_json(
                    401,
                    {
                        "error": {"code": "unauthorized", "message": "Invalid bearer token"},
                        "request_id": "req-unauth",
                    },
                )
                return False
            return True

        def do_GET(self) -> None:  # noqa: N802
            if state.redirect_target:
                self.send_response(302)
                self.send_header("Location", state.redirect_target)
                self.end_headers()
                return
            if not self._check_auth():
                return

            parsed = urllib_parse.urlsplit(self.path)
            qs = urllib_parse.parse_qs(parsed.query)
            page = int(qs.get("page", ["1"])[0])
            path = parsed.path.removeprefix("/api/v2/")

            if path == "domains":
                with state.lock:
                    state.domains_hits += 1
                    if state.rate_limit_once:
                        state.rate_limit_once = False
                        raw = json.dumps(
                            {
                                "error": {"code": "rate_limited", "message": "Too many requests"},
                                "request_id": "req-429",
                            }
                        ).encode("utf-8")
                        self.send_response(429)
                        self.send_header("Retry-After", "0")
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(raw)))
                        self.end_headers()
                        self.wfile.write(raw)
                        return
                    if state.bad_gateway_once:
                        state.bad_gateway_once = False
                        self.send_response(502)
                        self.end_headers()
                        self.wfile.write(b"bad gateway")
                        return
                    per_page = 1
                    total = len(state.domains)
                    total_pages = max(1, total)
                    slice_data = state.domains[(page - 1) * per_page : page * per_page]
                self._send_json(
                    200,
                    {
                        "data": slice_data,
                        "meta": {"page": page, "per_page": per_page, "total": total, "total_pages": total_pages},
                    },
                )
                return

            if path.startswith("domains/") and path.endswith("/dns"):
                dom_id = int(path.split("/")[1])
                with state.lock:
                    all_recs = list(state.records.get(dom_id, []))
                per_page = 1
                total = len(all_recs)
                total_pages = max(1, total)
                slice_data = all_recs[(page - 1) * per_page : page * per_page]
                self._send_json(
                    200,
                    {
                        "data": slice_data,
                        "meta": {"page": page, "per_page": per_page, "total": total, "total_pages": total_pages},
                    },
                )
                return

            self._send_json(404, {"error": {"code": "not_found", "message": "Not found"}, "request_id": "req-404"})

        def do_POST(self) -> None:  # noqa: N802
            if not self._check_auth():
                return
            parsed = urllib_parse.urlsplit(self.path)
            path = parsed.path.removeprefix("/api/v2/")
            if path.startswith("domains/") and path.endswith("/dns"):
                dom_id = int(path.split("/")[1])
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                with state.lock:
                    state.next_id += 1
                    rec_id = state.next_id
                    name = body["name"]
                    if not name.endswith("."):
                        name += "."
                    data = body["data"]
                    if state.quote_txt and body["type"] == "TXT":
                        data = f'"{data}"'
                    rec = {
                        "id": rec_id,
                        "name": name,
                        "type": body["type"],
                        "ttl": clamp_ttl(body.get("ttl", 120)),
                        "data": data,
                    }
                    state.records.setdefault(dom_id, []).append(rec)
                self._send_json(201, {"data": rec})
                return
            self._send_json(404, {"error": {"code": "not_found", "message": "Not found"}, "request_id": "req-404"})

        def do_DELETE(self) -> None:  # noqa: N802
            if not self._check_auth():
                return
            parsed = urllib_parse.urlsplit(self.path)
            path = parsed.path.removeprefix("/api/v2/")
            if path.startswith("domains/") and "/dns/" in path:
                parts = path.split("/")
                dom_id = int(parts[1])
                rec_id = int(parts[3])
                with state.lock:
                    existing = state.records.get(dom_id, [])
                    remaining = [r for r in existing if r["id"] != rec_id]
                    found = len(remaining) != len(existing)
                    state.records[dom_id] = remaining
                if not found:
                    self._send_json(404, {"error": {"code": "dns_record_not_found", "message": "Not found"}, "request_id": "req-404"})
                    return
                self.send_response(204)
                self.end_headers()
                return
            self._send_json(404, {"error": {"code": "not_found", "message": "Not found"}, "request_id": "req-404"})

    return Handler


class TestVPS4YouClient(unittest.TestCase):
    def setUp(self) -> None:
        self.token = "v4y_live_testsecret"
        self.state = _MockState(
            self.token,
            [
                {"id": 1, "domain": "other.hu", "status_code": 3},
                {"id": 2, "domain": "example.hu", "status_code": 4},
                {"id": 3, "domain": "example.hu", "status_code": 3},
                {"id": 4, "domain": "sub.example.hu", "status_code": 3},
            ],
        )
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(self.state))
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.api_url = f"http://127.0.0.1:{self.port}/api/v2"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def test_normalization_and_ttl_clamp(self) -> None:
        self.assertEqual(normalize_dns_name("  _acme-challenge.Example.HU. "), "_acme-challenge.example.hu")
        self.assertEqual(resolve_record_fqdn("_acme-challenge", "example.hu"), "_acme-challenge.example.hu")
        self.assertEqual(resolve_record_fqdn("@", "example.hu"), "example.hu")
        self.assertEqual(resolve_record_fqdn("_acme-challenge.example.hu.", "example.hu"), "_acme-challenge.example.hu")
        self.assertEqual(clamp_ttl(10), MIN_TTL)
        self.assertEqual(clamp_ttl(999999), MAX_TTL)

    def test_rejects_remote_http_url(self) -> None:
        with self.assertRaises(VPS4YouClientError):
            VPS4YouClient(self.token, "http://api.example.com/api/v2")

    def test_longest_suffix_and_add_del_concurrent_values(self) -> None:
        client = VPS4YouClient(self.token, self.api_url)
        rec_a = client.add_txt_record("sub.example.hu", "_acme-challenge.sub.example.hu", "val-apex", ttl=10)
        rec_b = client.add_txt_record("*.sub.example.hu", "_acme-challenge.sub.example.hu.", "val-wild", ttl=180)
        self.assertEqual(rec_a["ttl"], MIN_TTL)
        self.assertEqual(rec_a["name"], "_acme-challenge.sub.example.hu")
        self.assertEqual(len(self.state.records[4]), 2)
        self.assertNotEqual(rec_a["id"], rec_b["id"])

        self.assertTrue(client.del_txt_record("sub.example.hu", "_acme-challenge.sub.example.hu", "val-apex"))
        self.assertEqual(len(self.state.records[4]), 1)
        self.assertEqual(self.state.records[4][0]["data"], "val-wild")

        # Fallback deletion via a fresh client instance without in-memory record cache.
        fresh = VPS4YouClient(self.token, self.api_url)
        self.assertTrue(fresh.del_txt_record("sub.example.hu", "_acme-challenge.sub.example.hu", "val-wild"))
        self.assertEqual(len(self.state.records[4]), 0)

    def test_fallback_handles_quoted_txt_and_relative_name(self) -> None:
        self.state.records[3] = [
            {"id": 10, "name": "_acme-challenge.example.hu", "type": "TXT", "ttl": 120, "data": '"keep"'},
            {"id": 11, "name": "_acme-challenge", "type": "TXT", "ttl": 120, "data": '"remove"'},
        ]
        client = VPS4YouClient(self.token, self.api_url)
        self.assertTrue(client.del_txt_record("example.hu", "_acme-challenge.example.hu.", "remove"))
        self.assertEqual([r["id"] for r in self.state.records[3]], [10])

    def test_retry_on_429_and_502(self) -> None:
        self.state.rate_limit_once = True
        self.state.bad_gateway_once = True
        client = VPS4YouClient(self.token, self.api_url)
        domains = client.list_domains()
        self.assertEqual(len(domains), 4)
        self.assertGreaterEqual(self.state.domains_hits, 6)

    def test_blocks_cross_origin_redirect(self) -> None:
        other_leaked = {"auth": None}

        class OtherHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                other_leaked["auth"] = self.headers.get("Authorization")
                self.send_response(200)
                self.end_headers()

        other = ThreadingHTTPServer(("127.0.0.1", 0), OtherHandler)
        other_thread = threading.Thread(target=other.serve_forever, daemon=True)
        other_thread.start()
        try:
            self.state.redirect_target = f"http://127.0.0.1:{other.server_address[1]}/steal"
            client = VPS4YouClient(self.token, self.api_url)
            with self.assertRaises(VPS4YouClientError):
                client.list_domains()
            self.assertIsNone(other_leaked["auth"])
        finally:
            other.shutdown()
            other.server_close()

    def test_error_does_not_leak_token(self) -> None:
        bad_client = VPS4YouClient("v4y_live_wrong_secret", self.api_url)
        with self.assertRaises(VPS4YouClientError) as ctx:
            bad_client.list_domains()
        self.assertEqual(ctx.exception.status_code, 401)
        self.assertNotIn("v4y_live_wrong_secret", str(ctx.exception))

    def test_idn_and_inactive_subdomain_zone_lookup(self) -> None:
        self.assertEqual(normalize_dns_name("_acme-challenge.árvíz.hu."), "_acme-challenge.xn--rvz-dla6d.hu")
        self.assertEqual(normalize_dns_name("münchen.de"), "xn--mnchen-3ya.de")
        with self.state.lock:
            self.state.domains.append({"id": 5, "domain": "suspended.example.hu", "status_code": 4})
            self.state.domains.append({"id": 6, "domain": "árvíz.hu", "status_code": 3})
        client = VPS4YouClient(self.token, self.api_url)
        zone = client.find_zone("_acme-challenge.suspended.example.hu.")
        self.assertEqual(zone["id"], 3)
        idn_zone = client.find_zone("_acme-challenge.xn--rvz-dla6d.hu.")
        self.assertEqual(idn_zone["id"], 6)
        self.assertEqual(idn_zone["domain"], "xn--rvz-dla6d.hu")

    def test_delegated_acme_challenge_child_zone(self) -> None:
        with self.state.lock:
            self.state.domains.append(
                {"id": 7, "domain": "_acme-challenge.app.example.hu", "status_code": 3}
            )
        client = VPS4YouClient(self.token, self.api_url)
        rec = client.add_txt_record(
            "app.example.hu", "_acme-challenge.app.example.hu", "delegated-val", ttl=120
        )
        self.assertEqual(len(self.state.records.get(7, [])), 1)
        self.assertEqual(len(self.state.records.get(3, [])), 0)
        self.assertEqual(rec["data"], "delegated-val")

        # Fallback delete from a fresh client without in-memory record cache must also use the child zone.
        fresh = VPS4YouClient(self.token, self.api_url)
        self.assertTrue(
            fresh.del_txt_record("app.example.hu", "_acme-challenge.app.example.hu", "delegated-val")
        )
        self.assertEqual(len(self.state.records.get(7, [])), 0)

    def test_validation_and_redaction_edge_cases(self) -> None:
        with self.assertRaises(VPS4YouClientError):
            VPS4YouClient("v4y_live_\x00bad", self.api_url)
        with self.assertRaises(VPS4YouClientError):
            VPS4YouClient(self.token, "https://vps4you.hu:badport/api/v2")
        with self.assertRaises(VPS4YouClientError):
            VPS4YouClient(self.token, "https://vps4you.hu/api/v2\n")

        client = VPS4YouClient("v4y_live_boundary_secret_123456", self.api_url)
        raw = ("x" * 245 + "v4y_live_boundary_secret_123456 tail").encode("utf-8")
        err = client._parse_api_error(500, raw, "err")
        self.assertNotIn("v4y_live_boundary", str(err))

        bearer_err = client._parse_api_error(500, b"proxy echoed Bearer other_secret_xyz", "err")
        self.assertNotIn("other_secret_xyz", str(bearer_err))

        self.assertEqual(_parse_retry_after("inf", 0), 0.5)
        self.assertEqual(_parse_retry_after("nan", 0), 0.5)
        self.assertEqual(_parse_retry_after("999999", 0), MAX_RETRY_DELAY)


if __name__ == "__main__":
    unittest.main()
