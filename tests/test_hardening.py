"""审计修复回归测试：HTTP 加固、静态缓存、事务边界、游标与解析健壮性。"""

from __future__ import annotations

import gzip
import http.client
import json
import os
import socket
import tempfile
import threading
import time
import unittest
import zipfile
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

from vulnalert import api, db, merge, server
from vulnalert.config import Config
from vulnalert.http_client import HttpClient, HttpError
from vulnalert.sources import github as github_module
from vulnalert.sources import osv as osv_module
from vulnalert.sources.cnnvd import _parse_cnnvd_time
from vulnalert.sources.nvd import NvdSource

TESTS_TMP = os.path.join(tempfile.gettempdir(), "vulnalert-hardening-tests")


class _FakeUrlResponse:
    def __init__(self, payload: bytes):
        self._payload = payload
        self._pos = 0

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            data = self._payload[self._pos:]
            self._pos = len(self._payload)
            return data
        data = self._payload[self._pos:self._pos + size]
        self._pos += len(data)
        return data


class HttpServerHardeningTest(unittest.TestCase):
    def setUp(self):
        os.makedirs(TESTS_TMP, exist_ok=True)
        self._tmp = tempfile.TemporaryDirectory(dir=TESTS_TMP)
        self.db_path = os.path.join(self._tmp.name, "vulns.db")
        self.web_dir = os.path.join(self._tmp.name, "web")
        os.makedirs(self.web_dir, exist_ok=True)
        with open(os.path.join(self.web_dir, "index.html"), "w", encoding="utf-8") as fh:
            fh.write("<!doctype html><html><body>index</body></html>")
        self.js_body = b"console.log('vuln alert');\n" * 80
        with open(os.path.join(self.web_dir, "app.js"), "wb") as fh:
            fh.write(self.js_body)
        conn = db.connect(self.db_path)
        try:
            db.init_db(conn)
        finally:
            conn.close()
        self.config = Config()
        self.config.db_path = self.db_path
        self.config.rate_limit_enabled = False
        self.config.sync_enabled = False
        self.httpd = None
        self.thread = None
        self._servers: list[tuple[ThreadingHTTPServer, threading.Thread]] = []

    def tearDown(self):
        for httpd, thread in self._servers:
            httpd.shutdown()
            httpd.server_close()
            thread.join(timeout=5)
        self._tmp.cleanup()
        try:
            os.rmdir(TESTS_TMP)
        except OSError:
            pass

    def _start_server(self, config=None):
        handler = server.make_handler(config or self.config, self.db_path, web_dir=self.web_dir)
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        thread = threading.Thread(
            target=httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        )
        thread.start()
        self._servers.append((httpd, thread))
        return httpd.server_address[1]

    def _request(self, path, *, port, method="GET", headers=None, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            data = resp.read()
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, data
        finally:
            conn.close()

    def _raw(self, payload: bytes, port: int) -> bytes:
        with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
            sock.sendall(payload)
            sock.shutdown(socket.SHUT_WR)
            chunks = []
            while True:
                data = sock.recv(65536)
                if not data:
                    break
                chunks.append(data)
        return b"".join(chunks)

    def test_handler_has_connection_timeout(self):
        handler = server.make_handler(self.config, self.db_path, web_dir=self.web_dir)
        self.assertIsInstance(handler.timeout, (int, float))
        self.assertGreater(handler.timeout, 0)
        self.assertLessEqual(handler.timeout, 60)

    def test_get_with_body_is_rejected_and_closes(self):
        port = self._start_server()
        status, hdrs, data = self._request(
            "/api/stats",
            port=port,
            headers={"Content-Length": "5"},
            body=b"hello",
        )
        self.assertEqual(status, 400)
        self.assertEqual(hdrs.get("connection"), "close")
        self.assertIn(b"invalid request body", data)
        self.assertIn("content-security-policy", hdrs)

    def test_get_with_transfer_encoding_rejected(self):
        port = self._start_server()
        raw = (
            b"GET /api/stats HTTP/1.1\r\nHost: localhost\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        )
        response = self._raw(raw, port)
        self.assertTrue(response.startswith(b"HTTP/1.1 400"), response[:80])
        self.assertIn(b"invalid request body", response)

    def test_get_with_conflicting_content_lengths_rejected(self):
        port = self._start_server()
        raw = (
            b"GET /api/stats HTTP/1.1\r\nHost: localhost\r\n"
            b"Content-Length: 0\r\nContent-Length: 3\r\n\r\nabc"
        )
        response = self._raw(raw, port)
        self.assertTrue(response.startswith(b"HTTP/1.1 400"), response[:80])

    def test_get_with_zero_content_length_allowed(self):
        port = self._start_server()
        status, _hdrs, _data = self._request(
            "/api/stats", port=port, headers={"Content-Length": "0"}
        )
        self.assertEqual(status, 200)

    def test_standard_library_errors_have_security_headers(self):
        port = self._start_server()
        response = self._raw(
            b"BREW /api/stats HTTP/1.1\r\nHost: localhost\r\n\r\n", port
        )
        self.assertTrue(response.startswith(b"HTTP/1.1 501"), response[:80])
        lowered = response.lower()
        self.assertIn(b"content-security-policy:", lowered)
        self.assertIn(b"x-content-type-options: nosniff", lowered)
        self.assertIn(b"connection: close", lowered)
        body = response.split(b"\r\n\r\n", 1)[1]
        self.assertIn("error", json.loads(body.decode("utf-8")))

    def test_static_etag_and_not_modified(self):
        port = self._start_server()
        status, hdrs, body = self._request("/app.js", port=port)
        self.assertEqual(status, 200)
        self.assertEqual(body, self.js_body)
        etag = hdrs.get("etag")
        self.assertTrue(etag and etag.startswith('"') and etag.endswith('"'))
        self.assertIn("public", hdrs.get("cache-control", ""))
        self.assertEqual(hdrs.get("vary"), "Accept-Encoding")

        status, hdrs2, body2 = self._request(
            "/app.js", port=port, headers={"If-None-Match": etag}
        )
        self.assertEqual(status, 304)
        self.assertEqual(body2, b"")
        self.assertEqual(hdrs2.get("etag"), etag)
        self.assertIn("content-security-policy", hdrs2)

        # 文件变更后 ETag 必须变化。
        new_body = b"console.log('changed');\n"
        path = os.path.join(self.web_dir, "app.js")
        with open(path, "wb") as fh:
            fh.write(new_body)
        st = os.stat(path)
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000))
        status, hdrs3, body3 = self._request(
            "/app.js", port=port, headers={"If-None-Match": etag}
        )
        self.assertEqual(status, 200)
        self.assertEqual(body3, new_body)
        self.assertNotEqual(hdrs3.get("etag"), etag)

    def test_static_gzip_negotiation(self):
        port = self._start_server()
        status, hdrs, body = self._request(
            "/app.js", port=port, headers={"Accept-Encoding": "gzip"}
        )
        self.assertEqual(status, 200)
        self.assertEqual(hdrs.get("content-encoding"), "gzip")
        self.assertEqual(gzip.decompress(body), self.js_body)
        gz_etag = hdrs.get("etag")
        self.assertTrue(gz_etag)

        status, hdrs2, body2 = self._request(
            "/app.js",
            port=port,
            headers={"Accept-Encoding": "gzip", "If-None-Match": gz_etag},
        )
        self.assertEqual(status, 304)
        self.assertEqual(body2, b"")

        status, hdrs3, body3 = self._request(
            "/app.js", port=port, headers={"Accept-Encoding": "gzip;q=0"}
        )
        self.assertEqual(status, 200)
        self.assertIsNone(hdrs3.get("content-encoding"))
        self.assertEqual(body3, self.js_body)

    def test_client_ip_rejects_invalid_or_huge_forwarded_values(self):
        self.assertEqual(
            server.client_ip(("127.0.0.1", 1), {"X-Forwarded-For": "not-an-ip"}),
            "127.0.0.1",
        )
        self.assertEqual(
            server.client_ip(("127.0.0.1", 1), {"X-Forwarded-For": "9" * 200}),
            "127.0.0.1",
        )
        self.assertEqual(
            server.client_ip(
                ("127.0.0.1", 1), {"X-Forwarded-For": "2001:0db8::0001"}
            ),
            "2001:db8::1",
        )

    def test_huge_integer_params_return_controlled_400(self):
        port = self._start_server()
        huge = "9" * 5000
        status, _hdrs, data = self._request(
            f"/api/vulnerabilities?page={huge}", port=port
        )
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(data)["error"], "invalid page")
        status, _hdrs, data = self._request(
            f"/api/vulnerabilities?page_size={huge}", port=port
        )
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(data)["error"], "invalid page_size")

    def test_control_chars_in_q_rejected(self):
        port = self._start_server()
        status, _hdrs, data = self._request(
            "/api/vulnerabilities?q=a%00b", port=port
        )
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(data)["error"], "invalid q")

    def test_mitre_negative_cache_over_http(self):
        port = self._start_server()
        with patch.object(api, "fetch_mitre_record", return_value=None) as fetch:
            for _ in range(2):
                status, _hdrs, _data = self._request(
                    "/api/vulnerabilities/CVE-2099-0001", port=port
                )
                self.assertEqual(status, 404)
            fetch.assert_called_once()

    def test_mitre_error_is_short_cached(self):
        port = self._start_server()
        with patch.object(
            api, "fetch_mitre_record", side_effect=RuntimeError("boom")
        ) as fetch:
            for _ in range(2):
                status, _hdrs, _data = self._request(
                    "/api/vulnerabilities/CVE-2099-0002", port=port
                )
                self.assertEqual(status, 404)
            fetch.assert_called_once()


class NegativeCacheTest(unittest.TestCase):
    def test_ttl_and_bounded_eviction(self):
        cache = api.NegativeCache(max_entries=2)
        cache.add("a", 60)
        self.assertTrue(cache.is_cached("a"))
        cache.discard("a")
        self.assertFalse(cache.is_cached("a"))

        cache.add("a", 60)
        cache.add("b", 60)
        cache.add("c", 60)
        self.assertEqual(len(cache._entries), 2)
        self.assertFalse(cache.is_cached("a"))
        self.assertTrue(cache.is_cached("b"))
        self.assertTrue(cache.is_cached("c"))

        cache.add("short", 0.01)
        self.assertTrue(cache.is_cached("short"))
        time.sleep(0.03)
        self.assertFalse(cache.is_cached("short"))


class ApiListEdgeTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.conn = db.connect(os.path.join(self._tmp.name, "v.db"))
        db.init_db(self.conn)
        merge.store_record(
            self.conn,
            merge.make_record(
                uid="CVE-2024-0001",
                title="alpha",
                source="nvd",
                published_at="2024-01-01T00:00:00Z",
            ),
        )

    def tearDown(self):
        self.conn.close()
        self._tmp.cleanup()

    def test_page_beyond_total_returns_empty(self):
        data = api.list_vulns(
            self.conn, {"page": ["1000000"], "page_size": ["100"]}
        )
        self.assertEqual(data["total"], 1)
        self.assertEqual(data["items"], [])
        self.assertEqual(data["total_pages"], 1)

    def test_huge_page_rejected_without_int_limit_message(self):
        with self.assertRaises(ValueError) as ctx:
            api.list_vulns(self.conn, {"page": ["9" * 5000]})
        self.assertEqual(str(ctx.exception), "invalid page")

    def test_year_filter_keeps_date_only_raw_values(self):
        self.conn.execute(
            "INSERT INTO vulnerabilities (uid, title, published_at) VALUES (?, ?, ?)",
            ("RAW-1", "raw", "2024-01-01"),
        )
        self.conn.commit()
        data = api.list_vulns(self.conn, {"year": ["2024"]})
        uids = {item["uid"] for item in data["items"]}
        self.assertEqual(uids, {"CVE-2024-0001", "RAW-1"})
        self.assertEqual(
            api.list_vulns(self.conn, {"year": ["2025"]})["total"], 0
        )


class TransactionBoundaryTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.conn = db.connect(os.path.join(self._tmp.name, "v.db"))
        db.init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self._tmp.cleanup()

    def test_store_record_inside_outer_transaction_does_not_commit(self):
        merge.store_record(
            self.conn, merge.make_record(uid="CVE-2024-0001", title="first")
        )
        self.conn.execute("BEGIN")
        self.conn.execute("INSERT INTO sync_state (source) VALUES ('outer')")
        merge.store_record(
            self.conn, merge.make_record(uid="CVE-2024-0002", title="second")
        )
        self.assertTrue(self.conn.in_transaction)
        self.conn.rollback()
        rows = [
            row["uid"]
            for row in self.conn.execute("SELECT uid FROM vulnerabilities ORDER BY uid")
        ]
        self.assertEqual(rows, ["CVE-2024-0001"])
        self.assertIsNone(
            self.conn.execute(
                "SELECT 1 FROM sync_state WHERE source = 'outer'"
            ).fetchone()
        )

    def test_store_records_failure_rolls_back_only_savepoint(self):
        original = merge._store_record_tx
        calls = {"n": 0}

        def flaky(conn, incoming):
            calls["n"] += 1
            if calls["n"] == 2:
                raise RuntimeError("boom")
            return original(conn, incoming)

        self.conn.execute("BEGIN")
        self.conn.execute("INSERT INTO sync_state (source) VALUES ('keep')")
        with patch.object(merge, "_store_record_tx", side_effect=flaky):
            with self.assertRaises(RuntimeError):
                merge.store_records(
                    self.conn,
                    [
                        merge.make_record(uid="CVE-2024-0010", title="a"),
                        merge.make_record(uid="CVE-2024-0011", title="b"),
                    ],
                )
        self.assertTrue(self.conn.in_transaction)
        self.conn.commit()
        self.assertIsNotNone(
            self.conn.execute(
                "SELECT 1 FROM sync_state WHERE source = 'keep'"
            ).fetchone()
        )
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM vulnerabilities").fetchone()[0],
            0,
        )


class MergeEdgeTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.conn = db.connect(os.path.join(self._tmp.name, "v.db"))
        db.init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self._tmp.cleanup()

    def test_sourceless_incoming_does_not_overwrite_owned_field(self):
        existing = merge.make_record(
            uid="CVE-2024-0001", title="owned", source="nvd"
        )
        incoming = merge.make_record(uid="CVE-2024-0001", title="anonymous")
        self.assertEqual(merge.merge_records(existing, incoming)["title"], "owned")

    def test_canonical_upgrade_also_loads_alias_linked_rows(self):
        self.conn.execute(
            "INSERT INTO vulnerabilities (uid, cve_id, title, source) VALUES (?, ?, ?, ?)",
            ("GHSA-1111", "CVE-2024-7777", "legacy one", "github"),
        )
        self.conn.execute(
            "INSERT INTO vulnerabilities (uid, title, source) VALUES (?, ?, ?)",
            ("GHSA-2222", "legacy two", "github"),
        )
        self.conn.execute(
            "INSERT INTO vuln_aliases (alias, canonical_uid) VALUES (?, ?)",
            ("GHSA-2222", "CVE-2024-7777"),
        )
        self.conn.commit()
        uid = merge.store_record(
            self.conn,
            merge.make_record(uid="GHSA-1111", title="incoming", source="github"),
        )
        self.assertEqual(uid, "CVE-2024-7777")
        rows = [
            row["uid"]
            for row in self.conn.execute("SELECT uid FROM vulnerabilities")
        ]
        self.assertEqual(rows, ["CVE-2024-7777"])
        aliases = {
            row["alias"]
            for row in self.conn.execute(
                "SELECT alias FROM vuln_aliases WHERE canonical_uid = ?",
                ("CVE-2024-7777",),
            )
        }
        self.assertEqual(aliases, {"GHSA-1111", "GHSA-2222"})


class NvdCursorTest(unittest.TestCase):
    @staticmethod
    def _item(cve_id, modified):
        return {
            "cve": {
                "id": cve_id,
                "published": "2024-01-01T00:00:00.000",
                "lastModified": modified,
                "descriptions": [{"lang": "en", "value": "Vuln."}],
            }
        }

    def _sync(self, pages, cursor, page_limit=1):
        calls = []

        class FakeClient:
            def get_json(self, url, headers=None, timeout=None):
                calls.append(url)
                return pages.pop(0)

        batches = []
        with patch(
            "vulnalert.sources.nvd.HttpClient", return_value=FakeClient()
        ), patch("vulnalert.sources.nvd.time.sleep"):
            new_cursor = NvdSource().sync(
                Config(), batches.append, cursor, page_limit=page_limit
            )
        return new_cursor, calls

    def test_future_cursor_is_clamped(self):
        now = datetime.now(timezone.utc)
        future = (now + timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
        cursor, calls = self._sync(
            [{"totalResults": 0, "vulnerabilities": []}], future
        )
        query = parse_qs(urlparse(calls[0]).query)
        end = datetime.fromisoformat(
            query["lastModEndDate"][0].replace("Z", "+00:00")
        )
        self.assertLessEqual(end, datetime.now(timezone.utc) + timedelta(seconds=5))
        parsed_cursor = datetime.fromisoformat(cursor.replace("Z", "+00:00"))
        self.assertLess(parsed_cursor, now + timedelta(seconds=5))

    def test_unparseable_cursor_is_replaced_by_max_modified(self):
        cursor, calls = self._sync(
            [
                {
                    "totalResults": 1,
                    "vulnerabilities": [
                        self._item("CVE-2024-0001", "2024-04-12T10:20:30.000")
                    ],
                }
            ],
            "not-a-cursor",
            page_limit=1,
        )
        self.assertEqual(cursor, "2024-04-12T10:20:30Z")
        self.assertEqual(len(calls), 1)


class ParserRobustnessTest(unittest.TestCase):
    def test_cnnvd_single_digit_date_time(self):
        self.assertEqual(
            _parse_cnnvd_time("2024/5/1 8:03"),
            ("2024-05-01T00:03:00Z", "second"),
        )
        self.assertEqual(
            _parse_cnnvd_time("2024-5-1"),
            ("2024-05-01T00:00:00Z", "date"),
        )
        self.assertEqual(_parse_cnnvd_time("bad"), (None, "unknown"))

    def test_non_finite_scores_rejected(self):
        self.assertIsNone(github_module._to_score(float("nan")))
        self.assertIsNone(github_module._to_score(float("inf")))
        self.assertIsNone(osv_module._to_score(float("nan")))

    def test_osv_oversized_zip_entry_skipped(self):
        buf = os.path.join(tempfile.gettempdir(), "vulnalert-osv-test.zip")
        try:
            with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("big.json", json.dumps({"id": "OSV-BIG", "summary": "x" * 100}))
                zf.writestr("small.json", json.dumps({"id": "OSV-1"}))
            with open(buf, "rb") as fh:
                payload = fh.read()
        finally:
            if os.path.exists(buf):
                os.remove(buf)

        class FakeClient:
            def download(self, url, dest):
                with open(dest, "wb") as fh:
                    fh.write(payload)

        records = []
        source = osv_module.OsvSource()
        with patch.object(osv_module, "MAX_ENTRY_BYTES", 20):
            source._sync_ecosystem(FakeClient(), "PyPI", records.extend)
        self.assertEqual([rec["uid"] for rec in records], ["OSV-1"])

    def test_http_client_rejects_oversized_response_without_retry(self):
        client = HttpClient(Config())
        client.MAX_RESPONSE_BYTES = 10
        with patch(
            "vulnalert.http_client.urllib.request.urlopen",
            return_value=_FakeUrlResponse(b"x" * 11),
        ) as urlopen:
            with self.assertRaises(HttpError) as ctx:
                client.get_json("https://example.test/")
        self.assertEqual(urlopen.call_count, 1)
        self.assertIn("exceeds", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
