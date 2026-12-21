"""极简 HTTP 客户端：仅标准库 urllib，带 UA、超时与指数退避重试。"""

from __future__ import annotations

import http.client
import json
import os
import time
import urllib.error
import urllib.request
from typing import Any

DEFAULT_TIMEOUT = 20
DEFAULT_USER_AGENT = "VulnAlert/1.0 (security advisory aggregator)"
ERROR_BODY_LIMIT = 500


class HttpError(Exception):
    """HTTP 请求失败：网络错误、非 2xx 状态或响应解析失败。"""

    def __init__(
        self,
        message: str,
        *,
        status: int | None = None,
        url: str | None = None,
        body: str | None = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.url = url
        self.body = body


def _is_transient(status: int | None) -> bool:
    if status is None:
        return True
    return status == 429 or 500 <= status <= 599


class HttpClient:
    """基于 urllib 的 GET 客户端；失败时最多重试 ``MAX_RETRIES`` 次。

    重试间隔按 ``BACKOFF_BASE * 2**attempt`` 指数增长（1s、2s、4s），
    若响应带数值型 ``Retry-After`` 则优先使用（上限 60s）。
    """

    MAX_RETRIES = 3
    BACKOFF_BASE = 1.0
    RETRY_AFTER_CAP = 60.0
    CHUNK_SIZE = 64 * 1024
    # 单次 JSON/文本响应上限，防止异常或恶意上游把进程内存打爆。
    MAX_RESPONSE_BYTES = 64 * 1024 * 1024

    def __init__(self, config: Any) -> None:
        self.config = config
        user_agent = getattr(config, "user_agent", None)
        self.user_agent = str(user_agent).strip() if user_agent else DEFAULT_USER_AGENT
        if not self.user_agent:
            self.user_agent = DEFAULT_USER_AGENT
        raw_timeout = getattr(config, "http_timeout", None)
        try:
            timeout = int(raw_timeout) if raw_timeout is not None else DEFAULT_TIMEOUT
        except (TypeError, ValueError):
            timeout = DEFAULT_TIMEOUT
        self.timeout = timeout if timeout > 0 else DEFAULT_TIMEOUT

    # ------------------------------------------------------------------
    # 公共接口
    # ------------------------------------------------------------------

    def get_json(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        timeout: int | float | None = None,
    ) -> dict | list:
        """GET 并解析 JSON；解析失败抛出 :class:`HttpError`。"""
        raw = self._fetch(url, headers=headers, timeout=timeout)
        text = self._decode(raw)
        try:
            return json.loads(text)
        except ValueError as exc:
            raise HttpError(f"invalid JSON from {url}: {exc}", url=url) from exc

    def get_text(self, url: str) -> str:
        """GET 并返回 UTF-8 文本。"""
        return self._decode(self._fetch(url))

    def download(self, url: str, dest_path: str) -> None:
        """流式下载到 ``dest_path``；先写 ``.part`` 临时文件，成功后原子替换。"""
        dest = os.fspath(dest_path)
        parent = os.path.dirname(os.path.abspath(dest))
        if parent:
            os.makedirs(parent, exist_ok=True)
        tmp_path = dest + ".part"
        last_error: HttpError | None = None

        for attempt in range(self.MAX_RETRIES + 1):
            try:
                req = self._build_request(url)
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    with open(tmp_path, "wb") as fh:
                        while True:
                            chunk = resp.read(self.CHUNK_SIZE)
                            if not chunk:
                                break
                            fh.write(chunk)
                os.replace(tmp_path, dest)
                return
            except urllib.error.HTTPError as exc:
                status = exc.code
                retry_after = self._retry_after(exc)
                body = self._read_error_excerpt(exc)
                self._close_quietly(exc)
                message = f"HTTP {status} for {url}"
                if body:
                    message = f"{message}: {body}"
                last_error = HttpError(
                    message, status=status, url=url, body=body
                )
                self._cleanup(tmp_path)
                if not _is_transient(status) or attempt >= self.MAX_RETRIES:
                    raise last_error from exc
                self._sleep_for(attempt, retry_after)
            except (
                urllib.error.URLError,
                TimeoutError,
                OSError,
                http.client.HTTPException,
            ) as exc:
                last_error = HttpError(
                    f"request failed for {url}: {exc}", url=url
                )
                self._cleanup(tmp_path)
                if attempt >= self.MAX_RETRIES:
                    raise last_error from exc
                self._sleep_for(attempt)

        self._cleanup(tmp_path)
        raise last_error or HttpError(f"request failed for {url}", url=url)

    # ------------------------------------------------------------------
    # 内部实现
    # ------------------------------------------------------------------

    def _build_request(
        self, url: str, headers: dict[str, str] | None = None
    ) -> urllib.request.Request:
        merged: dict[str, str] = {
            "User-Agent": self.user_agent,
            "Accept": "application/json, text/plain, */*",
        }
        if headers:
            for key, value in dict(headers).items():
                merged[str(key)] = str(value)
        return urllib.request.Request(url, headers=merged, method="GET")

    def _fetch(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        timeout: int | float | None = None,
    ) -> bytes:
        timeout_val = self.timeout if timeout is None else timeout
        last_error: HttpError | None = None

        for attempt in range(self.MAX_RETRIES + 1):
            try:
                req = self._build_request(url, headers)
                with urllib.request.urlopen(req, timeout=timeout_val) as resp:
                    return self._read_limited(resp, self.MAX_RESPONSE_BYTES, url)
            except urllib.error.HTTPError as exc:
                status = exc.code
                retry_after = self._retry_after(exc)
                body = self._read_error_excerpt(exc)
                self._close_quietly(exc)
                message = f"HTTP {status} for {url}"
                if body:
                    message = f"{message}: {body}"
                last_error = HttpError(
                    message, status=status, url=url, body=body
                )
                if not _is_transient(status) or attempt >= self.MAX_RETRIES:
                    raise last_error from exc
                self._sleep_for(attempt, retry_after)
            except (
                urllib.error.URLError,
                TimeoutError,
                OSError,
                http.client.HTTPException,
            ) as exc:
                last_error = HttpError(
                    f"request failed for {url}: {exc}", url=url
                )
                if attempt >= self.MAX_RETRIES:
                    raise last_error from exc
                self._sleep_for(attempt)

        raise last_error or HttpError(f"request failed for {url}", url=url)

    @staticmethod
    def _read_limited(resp: Any, limit: int, url: str) -> bytes:
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = resp.read(HttpClient.CHUNK_SIZE)
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise HttpError(
                    f"response from {url} exceeds {limit} bytes", url=url
                )
            chunks.append(chunk)
        return b"".join(chunks)

    @staticmethod
    def _decode(raw: bytes) -> str:
        try:
            return raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            return raw.decode("utf-8", errors="replace")

    def _sleep_for(self, attempt: int, retry_after: float | None = None) -> None:
        delay = self.BACKOFF_BASE * (2 ** attempt)
        if retry_after is not None:
            delay = max(0.0, min(retry_after, self.RETRY_AFTER_CAP))
        if delay > 0:
            time.sleep(delay)

    @staticmethod
    def _retry_after(exc: urllib.error.HTTPError) -> float | None:
        headers = getattr(exc, "headers", None)
        if headers is None:
            return None
        value = headers.get("Retry-After")
        if value is None:
            return None
        try:
            return float(str(value).strip())
        except (TypeError, ValueError):
            return None

    @staticmethod
    def _read_error_excerpt(
        exc: urllib.error.HTTPError, limit: int = ERROR_BODY_LIMIT
    ) -> str | None:
        """关闭错误响应前读取有界正文摘要（最多 ``limit`` 字符）。"""
        read = getattr(exc, "read", None)
        if not callable(read):
            return None
        try:
            raw = read(limit)
        except Exception:  # pragma: no cover - 读取失败不影响错误分类
            return None
        if isinstance(raw, bytes):
            text = raw.decode("utf-8", errors="replace")
        elif isinstance(raw, str):
            text = raw
        else:
            return None
        text = " ".join(text.split())
        if not text:
            return None
        return text[:limit]

    @staticmethod
    def _close_quietly(exc: BaseException) -> None:
        close = getattr(exc, "close", None)
        if callable(close):
            try:
                close()
            except Exception:  # pragma: no cover - 关闭失败不影响主流程
                pass

    @staticmethod
    def _cleanup(path: str) -> None:
        try:
            if os.path.exists(path):
                os.remove(path)
        except OSError:  # pragma: no cover - 清理失败不影响主流程
            pass
