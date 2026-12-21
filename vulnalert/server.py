"""线程安全 HTTP 服务：REST API 路由、静态文件、安全响应头与每 IP 限流。"""

from __future__ import annotations

import gzip
import http
import ipaddress
import json
import logging
import os
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from . import api, db
from .config import project_root

logger = logging.getLogger(__name__)

CSP_HEADER = (
    "default-src 'self'; img-src 'self' data:; "
    "style-src 'self'; script-src 'self'"
)

SECURITY_HEADERS = (
    ("Content-Security-Policy", CSP_HEADER),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("X-Frame-Options", "SAMEORIGIN"),
)

# 仅白名单静态文件可被读取；未列出的路径一律 404 JSON。
STATIC_ROUTES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "application/javascript; charset=utf-8"),
    "/favicon.ico": ("favicon.ico", "image/x-icon"),
}

_LOOPBACK_ADDRESSES = ("127.0.0.1", "::1")


class RateLimiter:
    """滑动窗口限流器（线程安全，内存有界）。

    在 ``window`` 秒内同一 IP 最多允许 ``limit`` 次请求。过期时间戳按
    ``sweep_interval``（默认等于 ``window``）定期跨所有 IP 统一清理，而不是
    每次请求重建字典；条目数超过 ``max_entries`` 时拒绝新 IP，避免轮换
    IPv6 等场景下的内存无界增长。
    """

    DEFAULT_MAX_ENTRIES = 100_000

    def __init__(
        self,
        limit: int = 120,
        window: float = 60.0,
        sweep_interval: float | None = None,
        max_entries: int = DEFAULT_MAX_ENTRIES,
    ):
        self.limit = int(limit)
        self.window = float(window)
        self.sweep_interval = (
            float(sweep_interval)
            if sweep_interval is not None
            else max(self.window, 0.001)
        )
        self.max_entries = int(max_entries)
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()
        self._last_sweep = time.monotonic()

    def __len__(self) -> int:
        with self._lock:
            return len(self._hits)

    def _sweep(self, now: float) -> None:
        """原地清理所有 IP 桶中的过期时间戳，并删除清空后的键。"""
        cutoff = now - self.window
        stale: list[str] = []
        for key, bucket in self._hits.items():
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if not bucket:
                stale.append(key)
        for key in stale:
            del self._hits[key]

    def _maybe_sweep(self, now: float) -> None:
        elapsed = now - self._last_sweep
        if elapsed >= self.sweep_interval:
            self._sweep(now)
            self._last_sweep = now
        elif (
            len(self._hits) >= self.max_entries
            and elapsed >= min(self.sweep_interval, 1.0)
        ):
            # 达到内存上限时也触发清理，但最多每秒一次，避免每个请求 O(n)。
            self._sweep(now)
            self._last_sweep = now

    def allow(self, ip: str) -> bool:
        key = ip or ""
        now = time.monotonic()
        cutoff = now - self.window
        with self._lock:
            self._maybe_sweep(now)
            bucket = self._hits.get(key)
            if bucket is None:
                if len(self._hits) >= self.max_entries:
                    return False
                bucket = deque()
                self._hits[key] = bucket
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self.limit:
                return False
            bucket.append(now)
            return True


def _normalize_ip(value: str) -> str | None:
    """校验并规范化 IP 文本；非法或过长（防止恶意键撑爆限流表）返回 ``None``。"""
    text = value.strip()
    if len(text) > 64:
        return None
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1].strip()
    if not text:
        return None
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def client_ip(client_address: Any, headers: Any) -> str:
    """解析客户端 IP：仅本机回环连接才信任 ``X-Forwarded-For`` 首个值。"""
    direct = str(client_address[0]) if client_address else ""
    if direct in _LOOPBACK_ADDRESSES and headers is not None:
        forwarded = None
        try:
            forwarded = headers.get("X-Forwarded-For")
        except AttributeError:
            forwarded = None
        if forwarded is None and isinstance(headers, dict):
            for key, value in headers.items():
                if str(key).lower() == "x-forwarded-for":
                    forwarded = value
                    break
        if forwarded:
            first = str(forwarded).split(",")[0].strip()
            normalized = _normalize_ip(first)
            if normalized:
                return normalized
    return direct


def _has_traversal(*candidates: str) -> bool:
    for candidate in candidates:
        if not candidate:
            continue
        if "\\" in candidate or "\x00" in candidate:
            return True
        for segment in candidate.split("/"):
            if segment == "..":
                return True
    return False


def make_handler(config: Any, db_path: str, web_dir: str | None = None):
    """构建绑定配置与数据库路径的 ``BaseHTTPRequestHandler`` 子类。

    ``web_dir`` 缺省为项目根目录下的 ``web/``。
    """
    if web_dir is None:
        web_dir = os.path.join(project_root(), "web")
    web_root = os.path.realpath(web_dir)
    # 静态资源按 (mtime_ns, size) 缓存在内存中；文件变更时自动失效。
    static_cache: dict[str, list[Any]] = {}
    static_cache_lock = threading.Lock()
    mitre_negative = api.NegativeCache()

    class VulnAlertHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "VulnAlert/1.0"
        sys_version = ""
        # 防止慢连接/慢请求头长期占用线程（Slowloris）。
        timeout = 30
        limiter = RateLimiter()

        # ---- 基础响应 ----

        def log_message(self, fmt, *args):  # noqa: A003 - 标准库签名
            logger.debug("%s - %s", self.address_string(), fmt % args)

        def send_error(self, code, message=None, explain=None):  # noqa: N802
            """标准库层的错误（414/501/400 等）也统一为带安全头的 JSON。"""
            self.close_connection = True
            try:
                status = int(code)
            except (TypeError, ValueError):
                status = 500
            if not message:
                try:
                    message = http.HTTPStatus(status).phrase
                except ValueError:
                    message = "error"
            text = "".join(
                ch for ch in str(message) if ch >= " " or ch == "\t"
            )[:200]
            try:
                self._send_json(
                    status,
                    {"error": text or "error"},
                    extra_headers=[("Connection", "close")],
                )
            except Exception:  # pragma: no cover - 连接已断开时忽略
                pass

        def _send_bytes(
            self,
            status: int,
            body: bytes,
            content_type: str,
            *,
            head_only: bool = False,
            extra_headers: list[tuple[str, str]] | None = None,
        ) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            for key, value in SECURITY_HEADERS:
                self.send_header(key, value)
            for key, value in extra_headers or ():
                self.send_header(key, value)
            self.end_headers()
            if not head_only and body:
                try:
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError, TimeoutError):
                    pass

        def _send_not_modified(
            self,
            etag: str,
            cache_control: str,
            *,
            vary_encoding: bool = True,
        ) -> None:
            self.send_response(304)
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", cache_control)
            if vary_encoding:
                self.send_header("Vary", "Accept-Encoding")
            for key, value in SECURITY_HEADERS:
                self.send_header(key, value)
            self.end_headers()

        def _send_json(
            self,
            status: int,
            payload: Any,
            *,
            head_only: bool = False,
            extra_headers: list[tuple[str, str]] | None = None,
        ) -> None:
            body = json.dumps(
                payload, ensure_ascii=False, separators=(",", ":")
            ).encode("utf-8")
            headers = [("Cache-Control", "no-store")]
            headers.extend(extra_headers or ())
            self._send_bytes(
                status,
                body,
                "application/json; charset=utf-8",
                head_only=head_only,
                extra_headers=headers,
            )

        def _method_not_allowed(self) -> None:
            self.close_connection = True
            self._send_json(
                405,
                {"error": "method not allowed"},
                extra_headers=[("Allow", "GET, HEAD"), ("Connection", "close")],
            )

        # ---- 路由入口 ----

        def do_GET(self):  # noqa: N802 - 标准库命名
            self._handle_request()

        def do_HEAD(self):  # noqa: N802
            self._handle_request(head_only=True)

        def do_POST(self):  # noqa: N802
            self._method_not_allowed()

        def do_PUT(self):  # noqa: N802
            self._method_not_allowed()

        def do_PATCH(self):  # noqa: N802
            self._method_not_allowed()

        def do_DELETE(self):  # noqa: N802
            self._method_not_allowed()

        def do_OPTIONS(self):  # noqa: N802
            self._method_not_allowed()

        def _reject_unexpected_body(self, *, head_only: bool = False) -> bool:
            """GET/HEAD 不应携带请求体；拒绝可避免 keep-alive 请求走私/错位。"""
            encodings = self.headers.get_all("Transfer-Encoding") or []
            lengths = self.headers.get_all("Content-Length") or []
            bad = False
            if any(str(value).strip() for value in encodings):
                bad = True
            if lengths:
                values = {str(value).strip() for value in lengths}
                if len(values) != 1:
                    bad = True
                else:
                    raw = next(iter(values))
                    try:
                        if int(raw) != 0 or raw.startswith(("+", "-")):
                            bad = True
                    except ValueError:
                        bad = True
            if not bad:
                return False
            self.close_connection = True
            self._send_json(
                400,
                {"error": "invalid request body"},
                head_only=head_only,
                extra_headers=[("Connection", "close")],
            )
            return True

        def _handle_request(self, *, head_only: bool = False) -> None:
            if self._reject_unexpected_body(head_only=head_only):
                return
            raw_path = urlsplit(self.path).path or "/"
            decoded_path = unquote(raw_path)
            if _has_traversal(raw_path, decoded_path, unquote(decoded_path)):
                self._send_json(
                    400, {"error": "invalid path"}, head_only=head_only
                )
                return
            if decoded_path.startswith("/api/"):
                if config.rate_limit_enabled:
                    ip = client_ip(self.client_address, self.headers)
                    if not self.limiter.allow(ip):
                        self._send_json(
                            429,
                            {"error": "rate limit exceeded"},
                            head_only=head_only,
                            extra_headers=[("Retry-After", "60")],
                        )
                        return
                self._handle_api(decoded_path, head_only=head_only)
                return
            self._handle_static(decoded_path, head_only=head_only)

        # ---- API ----

        def _handle_health(self, *, head_only: bool = False) -> None:
            db_ok = False
            sources_ok = False
            conn = None
            try:
                conn = db.connect(db_path)
                conn.execute("SELECT 1").fetchone()
                db_ok = True
                row = conn.execute(
                    "SELECT 1 FROM sync_state WHERE last_error IS NOT NULL "
                    "AND TRIM(last_error) != '' LIMIT 1"
                ).fetchone()
                sources_ok = row is None
            except Exception:
                logger.exception("health check failed")
                db_ok = False
                sources_ok = False
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
            if db_ok:
                self._send_json(
                    200,
                    {"status": "ok", "db_ok": True, "sources_ok": sources_ok},
                    head_only=head_only,
                )
            else:
                self._send_json(
                    503,
                    {"status": "error", "db_ok": False, "sources_ok": False},
                    head_only=head_only,
                )

        def _handle_api(self, path: str, *, head_only: bool = False) -> None:
            if path == "/api/health":
                self._handle_health(head_only=head_only)
                return

            query = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
            conn = None
            try:
                conn = db.connect(db_path)
                if path == "/api/stats":
                    payload = api.get_stats(conn)
                elif path == "/api/sources":
                    payload = api.get_sources(conn)
                elif path == "/api/vulnerabilities":
                    payload = api.list_vulns(conn, query)
                elif path.startswith("/api/vulnerabilities/"):
                    uid = path[len("/api/vulnerabilities/"):]
                    if not uid or "/" in uid or "\\" in uid or uid in (".", ".."):
                        raise ValueError("invalid uid")
                    detail = api.get_detail(
                        conn, config, uid, negative_cache=mitre_negative
                    )
                    if detail is None:
                        self._send_json(
                            404, {"error": "not found"}, head_only=head_only
                        )
                        return
                    payload = detail
                else:
                    self._send_json(
                        404, {"error": "not found"}, head_only=head_only
                    )
                    return
                self._send_json(200, payload, head_only=head_only)
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)}, head_only=head_only)
            except Exception:
                logger.exception("API request failed: %s", path)
                self._send_json(
                    500,
                    {"error": "internal server error"},
                    head_only=head_only,
                )
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass

        # ---- 静态文件 ----

        def _accepts_gzip(self) -> bool:
            header = self.headers.get("Accept-Encoding")
            if not header:
                return False
            for part in str(header).split(","):
                token, _, params = part.partition(";")
                if token.strip().lower() != "gzip":
                    continue
                q = params.strip().lower()
                if q.startswith("q="):
                    try:
                        if float(q[2:]) <= 0.0:
                            return False
                    except ValueError:
                        pass
                return True
            return False

        @staticmethod
        def _etag_matches(header: str | None, etag: str) -> bool:
            if not header:
                return False
            for candidate in str(header).split(","):
                value = candidate.strip()
                if value == "*":
                    return True
                if value.startswith(("W/", "w/")):
                    value = value[2:].strip()
                if value == etag:
                    return True
            return False

        def _load_static(self, target: str) -> tuple[bytes, str] | None:
            try:
                st = os.stat(target)
            except OSError:
                return None
            key = (st.st_mtime_ns, st.st_size)
            with static_cache_lock:
                cached = static_cache.get(target)
                if cached is not None and cached[0] == key:
                    return cached[1], cached[2]
            try:
                with open(target, "rb") as fh:
                    body = fh.read()
            except OSError:
                return None
            etag = f'"{st.st_mtime_ns:x}-{st.st_size:x}"'
            with static_cache_lock:
                if len(static_cache) >= 64:
                    static_cache.clear()
                static_cache[target] = [key, body, etag, None]
            return body, etag

        def _handle_static(self, path: str, *, head_only: bool = False) -> None:
            route = STATIC_ROUTES.get(path)
            if route is None:
                self._send_json(404, {"error": "not found"}, head_only=head_only)
                return
            filename, content_type = route
            target = os.path.realpath(os.path.join(web_root, filename))
            if not (target == web_root or target.startswith(web_root + os.sep)):
                self._send_json(404, {"error": "not found"}, head_only=head_only)
                return
            loaded = self._load_static(target)
            if loaded is None:
                self._send_json(404, {"error": "not found"}, head_only=head_only)
                return
            body, base_etag = loaded
            compressible = content_type.startswith(
                ("text/", "application/javascript", "application/json", "image/svg")
            )
            use_gzip = compressible and self._accepts_gzip()
            etag = base_etag
            headers: list[tuple[str, str]] = []
            if use_gzip:
                with static_cache_lock:
                    cached = static_cache.get(target)
                    gz_body = cached[3] if cached is not None else None
                if gz_body is None:
                    gz_body = gzip.compress(body, compresslevel=6)
                    with static_cache_lock:
                        cached = static_cache.get(target)
                        if cached is not None and cached[2] == base_etag:
                            cached[3] = gz_body
                body = gz_body
                etag = base_etag[:-1] + '-gz"'
                headers.append(("Content-Encoding", "gzip"))
            headers.append(("Vary", "Accept-Encoding"))
            cache_control = (
                "public, max-age=300"
                if content_type.startswith("text/html")
                else "public, max-age=3600"
            )
            headers.append(("Cache-Control", cache_control))
            headers.append(("ETag", etag))
            if self._etag_matches(self.headers.get("If-None-Match"), etag):
                self._send_not_modified(etag, cache_control)
                return
            self._send_bytes(
                200,
                body,
                content_type,
                head_only=head_only,
                extra_headers=headers,
            )

    return VulnAlertHandler
