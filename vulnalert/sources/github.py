"""GitHub Global Security Advisories 来源适配器。"""

from __future__ import annotations

import http.client
import json
import math
import re
import time
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlencode, urlsplit

from ..http_client import HttpClient, HttpError
from ..merge import make_record
from .base import BaseSource, RateLimited, SourceUnavailable, to_source_error

API_URL = "https://api.github.com/advisories"
DETAIL_URL = "https://github.com/advisories/"
PAGE_SIZE = 100
AFFECTED_LIMIT = 20
ERROR_BODY_LIMIT = 500

_CVE_RE = re.compile(r"^CVE-\d{4}-\d+$", re.IGNORECASE)
_DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_CVSS_VERSION_RE = re.compile(r"^CVSS:(\d+(?:\.\d+)?)", re.IGNORECASE)
_NEXT_LINK_RE = re.compile(r'<([^>]+)>\s*;\s*rel="?next"?', re.IGNORECASE)

# GitHub 使用 moderate 表示中危，映射到站点统一的 MEDIUM。
_SEVERITY_MAP = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "moderate": "MEDIUM",
    "medium": "MEDIUM",
    "low": "LOW",
    "none": "NONE",
    "unknown": "UNKNOWN",
}


def _text(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    return text or None


def _normalize_severity(value: Any) -> str | None:
    text = _text(value)
    if not text:
        return None
    return _SEVERITY_MAP.get(text.lower())


def _to_score(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(number) or number < 0.0 or number > 10.0:
        return None
    return number


def _vector_version(vector: str | None) -> str | None:
    if not vector:
        return None
    match = _CVSS_VERSION_RE.match(vector)
    return match.group(1) if match else None


def _parse_cvss(item: dict) -> dict[str, Any]:
    """从 cvss_severities（优先 v3/v4）或 cvss 字段提取 CVSS 信息。"""
    candidates: list[tuple[dict, str | None]] = []
    severities = item.get("cvss_severities")
    if isinstance(severities, dict):
        for key, fallback in (("cvss_v3", "3.1"), ("cvss_v4", "4.0")):
            entry = severities.get(key)
            if isinstance(entry, dict):
                candidates.append((entry, fallback))
    legacy = item.get("cvss")
    if isinstance(legacy, dict):
        candidates.append((legacy, None))

    for entry, fallback in candidates:
        score = _to_score(entry.get("score"))
        vector = _text(entry.get("vector_string") or entry.get("vector"))
        if vector is None and (score is None or score == 0.0):
            # GitHub 对未使用的 CVSS 版本返回 {"vector_string": null, "score": 0.0}
            continue
        if score is None and vector is None:
            continue
        return {
            "cvss_score": score,
            "cvss_vector": vector,
            "cvss_version": _vector_version(vector) or fallback,
        }
    return {}


def _parse_cwe(item: dict) -> list[str]:
    raw = item.get("cwes")
    out: list[str] = []
    if isinstance(raw, list):
        for entry in raw:
            if isinstance(entry, dict):
                value = _text(entry.get("cwe_id")) or _text(entry.get("id"))
            else:
                value = _text(entry)
            if value and value not in out:
                out.append(value)
    return out


def _parse_references(item: dict) -> list[dict[str, str]]:
    raw = item.get("references")
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    if isinstance(raw, list):
        for entry in raw:
            if isinstance(entry, str):
                url = _text(entry)
                title = ""
            elif isinstance(entry, dict):
                url = _text(entry.get("url"))
                title = _text(entry.get("title")) or _text(entry.get("type")) or ""
            else:
                continue
            if not url or url in seen:
                continue
            seen.add(url)
            out.append({"url": url, "title": title})
    return out


def _parse_affected(item: dict) -> str | None:
    vulnerabilities = item.get("vulnerabilities")
    if not isinstance(vulnerabilities, list):
        return None
    entries: list[str] = []
    seen: set[str] = set()
    for entry in vulnerabilities:
        if not isinstance(entry, dict):
            continue
        package = entry.get("package")
        if not isinstance(package, dict):
            continue
        ecosystem = _text(package.get("ecosystem"))
        name = _text(package.get("name"))
        if not ecosystem and not name:
            continue
        if ecosystem and name:
            label = f"{ecosystem}:{name}"
        else:
            label = name or ecosystem or ""
        version_range = _text(entry.get("vulnerable_version_range"))
        fixed_raw = entry.get("first_patched_version")
        if isinstance(fixed_raw, dict):
            fixed = _text(fixed_raw.get("identifier")) or _text(
                fixed_raw.get("version")
            )
        else:
            fixed = _text(fixed_raw)
        summary = label
        if version_range:
            summary = f"{summary} {version_range}" if summary else version_range
        if fixed:
            summary = f"{summary} (fixed in {fixed})" if summary else f"fixed in {fixed}"
        if summary and summary not in seen:
            seen.add(summary)
            entries.append(summary)
    if not entries:
        return None
    text = "\n".join(entries[:AFFECTED_LIMIT])
    if len(entries) > AFFECTED_LIMIT:
        text += "\n…"
    return text


def parse_github_advisories(data: list[dict]) -> list[dict]:
    """解析 GitHub Advisory API 列表响应；残缺条目跳过而不是抛异常。"""
    if not isinstance(data, list):
        return []
    records: list[dict] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        ghsa_id = _text(item.get("ghsa_id"))
        cve_raw = _text(item.get("cve_id"))
        identifiers = item.get("identifiers")
        if isinstance(identifiers, list):
            for ident in identifiers:
                if not isinstance(ident, dict):
                    continue
                kind = str(ident.get("type") or "").strip().upper()
                value = _text(ident.get("value"))
                if not value:
                    continue
                if kind == "GHSA" and not ghsa_id:
                    ghsa_id = value
                elif kind == "CVE" and not cve_raw:
                    cve_raw = value
        cve_id = cve_raw if cve_raw and _CVE_RE.match(cve_raw) else None
        if cve_id:
            cve_id = cve_id.upper()
        if not ghsa_id and not cve_id:
            continue
        uid = cve_id or ghsa_id
        url = _text(item.get("html_url"))
        if not url and ghsa_id:
            url = DETAIL_URL + ghsa_id
        aliases = [value for value in (ghsa_id, cve_id) if value]
        fields: dict[str, Any] = {
            "uid": uid,
            "cve_id": cve_id,
            "title": item.get("summary"),
            "description": item.get("description"),
            "severity": _normalize_severity(item.get("severity")),
            "cwe": _parse_cwe(item),
            "affected": _parse_affected(item),
            "references": _parse_references(item),
            "source": "github",
            "source_id": ghsa_id or cve_id,
            "url": url,
            "published_at": item.get("published_at"),
            "modified_at": item.get("updated_at"),
            "aliases": aliases,
        }
        fields.update(_parse_cvss(item))
        records.append(make_record(**fields))
    return records


# ---------------------------------------------------------------------------
# 带响应头的 HTTP 请求
# ---------------------------------------------------------------------------


def _read_error_excerpt(exc: urllib.error.HTTPError, limit: int = ERROR_BODY_LIMIT) -> str | None:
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


def _close_quietly(exc: BaseException) -> None:
    close = getattr(exc, "close", None)
    if callable(close):
        try:
            close()
        except Exception:  # pragma: no cover
            pass


def _sleep_for(client: HttpClient, attempt: int, retry_after: float | None = None) -> None:
    delay = float(getattr(client, "BACKOFF_BASE", 1.0)) * (2 ** attempt)
    if retry_after is not None:
        cap = float(getattr(client, "RETRY_AFTER_CAP", 60.0))
        delay = max(0.0, min(retry_after, cap))
    if delay > 0:
        time.sleep(delay)


def _request_json(
    client: HttpClient,
    url: str,
    headers: dict[str, str] | None = None,
) -> tuple[Any, dict[str, str]]:
    """GET JSON 并返回 ``(data, 小写响应头)``。

    :meth:`HttpClient.get_json` 不暴露响应头，而 GitHub 在未认证时需要读取
    ``X-RateLimit-Remaining``；这里沿用 HttpClient 的 UA/超时/重试语义完成
    请求并返回响应头。
    """
    request_headers = {"Accept": "application/vnd.github+json"}
    if headers:
        for key, value in headers.items():
            request_headers[str(key)] = str(value)
    attempts = int(getattr(client, "MAX_RETRIES", 3)) + 1
    last_error: HttpError | None = None

    for attempt in range(attempts):
        request = urllib.request.Request(
            url,
            headers={"User-Agent": client.user_agent, **request_headers},
            method="GET",
        )
        try:
            with urllib.request.urlopen(request, timeout=client.timeout) as resp:
                raw = resp.read()
                response_headers = {
                    str(key).lower(): str(value)
                    for key, value in resp.headers.items()
                }
        except urllib.error.HTTPError as exc:
            status = exc.code
            retry_after = _retry_after(exc)
            body = _read_error_excerpt(exc)
            _close_quietly(exc)
            message = f"HTTP {status} for {url}"
            if body:
                message = f"{message}: {body}"
            last_error = HttpError(message, status=status, url=url, body=body)
            transient = status == 429 or 500 <= status <= 599
            if not transient or attempt >= attempts - 1:
                raise to_source_error(last_error) from exc
            _sleep_for(client, attempt, retry_after)
        except (
            urllib.error.URLError,
            TimeoutError,
            OSError,
            http.client.HTTPException,
        ) as exc:
            last_error = HttpError(f"request failed for {url}: {exc}", url=url)
            if attempt >= attempts - 1:
                raise SourceUnavailable(str(last_error)) from exc
            _sleep_for(client, attempt)
        else:
            try:
                text = raw.decode("utf-8-sig")
            except UnicodeDecodeError:
                text = raw.decode("utf-8", errors="replace")
            try:
                data = json.loads(text)
            except ValueError as exc:
                raise SourceUnavailable(
                    f"invalid JSON from {url}: {exc}"
                ) from exc
            return data, response_headers

    raise SourceUnavailable(str(last_error or f"request failed for {url}"))


def _next_link(headers: dict[str, str]) -> str | None:
    link = headers.get("link")
    if not link:
        return None
    match = _NEXT_LINK_RE.search(link)
    if not match:
        return None
    return match.group(1).strip() or None


def _is_allowed_github_url(url: str) -> bool:
    """只允许跟随指向 GitHub API 的 HTTPS 分页链接，避免把 Token 发给第三方。"""
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError:
        return False
    if (
        parsed.scheme != "https"
        or parsed.username is not None
        or parsed.password is not None
    ):
        return False
    if (parsed.hostname or "").lower() != "api.github.com":
        return False
    if port not in (None, 443):
        return False
    return True


def _remaining_is_zero(headers: dict[str, str]) -> bool:
    raw = headers.get("x-ratelimit-remaining")
    if raw is None:
        return False
    try:
        return int(str(raw).strip()) <= 0
    except (TypeError, ValueError):
        return False


# 全量历史扫描的断点游标前缀：``full:YYYY-MM-DD`` 表示「从该 published 日期
# 继续向新扫描」。未认证时 60 请求/小时 = 6000 条/次，单次跑不完全部历史，
# 必须靠这个游标跨多次调度续跑，否则每次都会从第一页重来。
FULL_CURSOR_PREFIX = "full:"


def _date_only(value: Any) -> str | None:
    text = str(value).strip()[:10] if value is not None else ""
    return text if _DATE_ONLY_RE.match(text) else None


class GithubAdvisorySource(BaseSource):
    """GitHub Advisory 分页同步。

    - 增量（有普通游标）：按 ``updated>=日期`` 过滤，按 published 升序翻页，
      返回已见记录的最大 ``updated_at`` 日期；
    - 全量历史（``full=True``、无游标、或断点游标 ``full:YYYY-MM-DD``）：
      按 ``published`` 升序翻页；带断点游标时用 ``published=<日期>`` 续跑。
      正常跑完返回最大 ``updated_at`` 日期（之后转为增量）；未认证限流触发
      ``RateLimited`` 时，若本次已经成功落库过至少一页，则返回
      ``full:<当前最大 published 日期>`` 作为成功结果，让下一次调度接着跑。
    """

    name = "github"

    def __init__(self, page_limit: int | None = None) -> None:
        self.page_limit = page_limit

    def sync(
        self,
        config: Any,
        emit,
        cursor: str | None,
        full: bool = False,
        page_limit: int | None = None,
    ) -> str | None:
        limit = self.page_limit if page_limit is None else page_limit
        client = HttpClient(config)
        token = _text(getattr(config, "github_token", None))
        headers: dict[str, str] | None = None
        if token:
            headers = {"Authorization": f"Bearer {token}"}

        cursor_text = str(cursor).strip() if cursor is not None else ""
        resume_date: str | None = None
        if full:
            # 显式全量：忽略任何游标（包括 full: 断点），从头开始扫。
            full_scan = True
        elif cursor_text.lower().startswith(FULL_CURSOR_PREFIX):
            full_scan = True
            resume_date = _date_only(cursor_text[len(FULL_CURSOR_PREFIX):])
        elif cursor_text:
            full_scan = False
        else:
            full_scan = True

        incremental_date: str | None = None
        params: dict[str, str] = {
            "per_page": str(PAGE_SIZE),
            "sort": "published",
            "direction": "asc",
        }
        if full_scan:
            if resume_date:
                # GitHub API：published = 「该日期当天或之后发布」；不叠加 updated。
                params["published"] = resume_date
        else:
            incremental_date = _date_only(cursor_text)
            if incremental_date:
                # cursor 是最新 updated 的日期（YYYY-MM-DD）；包含当天以覆盖同日更新
                params["updated"] = f">={incremental_date}"
        url = f"{API_URL}?{urlencode(params)}"

        pages = 0
        page_number = 1
        seen_uids: set[str] = set()
        visited_urls: set[str] = {url}
        max_published: str | None = None
        max_modified: str | None = None

        try:
            while True:
                if limit is not None and pages >= limit:
                    break
                data, response_headers = _request_json(client, url, headers)
                pages += 1
                if not isinstance(data, list):
                    raise SourceUnavailable(
                        "GitHub advisories response is not a JSON array"
                    )
                records = parse_github_advisories(data)
                fresh: list[dict] = []
                for record in records:
                    key = record.get("uid") or record.get("source_id")
                    if key and key in seen_uids:
                        continue
                    if key:
                        seen_uids.add(key)
                    fresh.append(record)
                if fresh:
                    emit(fresh)
                for record in records:
                    published = _date_only(record.get("published_at"))
                    if published and (max_published is None or published > max_published):
                        max_published = published
                    modified = _date_only(record.get("modified_at"))
                    if modified and (max_modified is None or modified > max_modified):
                        max_modified = modified

                if not token and _remaining_is_zero(response_headers):
                    raise RateLimited(
                        "GitHub API rate limit exhausted (X-RateLimit-Remaining: 0)"
                    )

                next_url = _next_link(response_headers)
                if next_url:
                    if not _is_allowed_github_url(next_url):
                        raise SourceUnavailable(
                            "refusing untrusted GitHub pagination URL: %s" % next_url
                        )
                    if next_url in visited_urls:
                        # 自引用或循环的 Link 头：停止分页，避免无限循环
                        break
                    visited_urls.add(next_url)
                    url = next_url
                    continue
                if data and not fresh:
                    # 兼容忽略 page 参数的上游，避免无限循环
                    break
                if len(data) >= PAGE_SIZE:
                    page_number += 1
                    next_params = dict(params)
                    next_params["page"] = str(page_number)
                    next_url = f"{API_URL}?{urlencode(next_params)}"
                    if next_url in visited_urls:
                        break
                    visited_urls.add(next_url)
                    url = next_url
                    continue
                break
        except RateLimited:
            if full_scan and pages > 0 and max_published:
                # 限流发生在已成功落库至少一页之后：返回断点游标（成功结果），
                # sync_source 会持久化它，下一次调度从该日期继续。
                return f"{FULL_CURSOR_PREFIX}{max_published}"
            raise

        if full_scan:
            # 全量跑完（或翻页被 page_limit 截断）：返回最大 updated 日期，
            # 后续调度按 updated>=该日期 走增量。
            if max_modified:
                return max_modified
            return cursor
        if max_modified and (not incremental_date or max_modified > incremental_date):
            return max_modified
        return incremental_date or cursor
