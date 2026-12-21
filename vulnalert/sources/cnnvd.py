"""CNNVD（国家信息安全漏洞库）公开列表 best-effort 适配器。"""

from __future__ import annotations

import html
import json
import re
from typing import Any
from urllib.parse import quote

from ..http_client import HttpClient, HttpError
from ..merge import make_record
from ..timeutil import normalize_ts
from .base import BaseSource, SourceUnavailable, to_source_error

LIST_URL = (
    "https://www.cnnvd.org.cn/cnnvdweb/homePage/cnnvdVulList"
)
DETAIL_URL = "https://www.cnnvd.org.cn/frontend/detail?vulId={id}"
HOME_URL = "https://www.cnnvd.org.cn/"

_CHALLENGE_MARKERS = (
    "<html",
    "<!doctype",
    "window.screen",
    "国家信息安全漏洞库",
)
_TAG_RE = re.compile(r"<[^>]+>")
_CVE_RE = re.compile(r"^CVE-\d{4}-\d+$", re.IGNORECASE)
_CVE_SEARCH_RE = re.compile(r"CVE-\d{4}-\d+", re.IGNORECASE)
_CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)
_CN_TIME_RE = re.compile(
    r"^(\d{4})[-/](\d{1,2})[-/](\d{1,2})"
    r"(?:[ T](\d{1,2}):(\d{2})(?::(\d{2}))?)?$"
)

# 中文危害等级 / 前端 hazardLevel 数字编码 → 站点统一严重等级
_SEVERITY_MAP = {
    "超危": "CRITICAL",
    "高危": "HIGH",
    "中危": "MEDIUM",
    "低危": "LOW",
    "无危": "NONE",
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "moderate": "MEDIUM",
    "low": "LOW",
    "none": "NONE",
    "unknown": "UNKNOWN",
    "1": "CRITICAL",
    "2": "HIGH",
    "3": "MEDIUM",
    "4": "LOW",
}

_RECORD_KEYS = ("records", "list", "rows", "items", "vulList", "value", "result")
_WRAPPER_KEYS = (
    "code",
    "success",
    "data",
    "total",
    "records",
    "list",
    "rows",
    "items",
    "value",
    "result",
)


def _text(value: Any) -> str | None:
    if value is None or isinstance(value, (dict, list, tuple, set, bool)):
        return None
    text = str(value).strip()
    return text or None


def _html_to_text(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = html.unescape(value)
    text = _TAG_RE.sub(" ", text)
    text = " ".join(text.split())
    return text or None


def _normalize_severity(value: Any) -> str | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return _SEVERITY_MAP.get(str(int(value)))
    text = _text(value)
    if not text:
        return None
    mapped = _SEVERITY_MAP.get(text)
    if mapped:
        return mapped
    return _SEVERITY_MAP.get(text.lower())


def _normalize_cve(value: Any) -> str | None:
    text = _text(value)
    if not text:
        return None
    match = _CVE_SEARCH_RE.search(text)
    return match.group(0).upper() if match else None


def _parse_cnnvd_time(value: Any) -> tuple[str | None, str]:
    """把 CNNVD 时间归一化为 UTC；无时区的日期时间按北京时间（+08:00）处理。"""
    text = _text(value)
    if not text:
        return None, "unknown"
    match = _CN_TIME_RE.match(text)
    if match:
        year, month, day, hour, minute, second = match.groups()
        date_part = f"{int(year):04d}-{int(month):02d}-{int(day):02d}"
        if hour is None:
            candidate = date_part
        else:
            candidate = (
                f"{date_part}T{int(hour):02d}:{int(minute):02d}:"
                f"{int(second or 0):02d}+08:00"
            )
        return normalize_ts(candidate)
    return normalize_ts(text)


def _looks_like_challenge(text: str) -> bool:
    lowered = text.lower()
    return any(marker.lower() in lowered for marker in _CHALLENGE_MARKERS)


def _extract_items(data: dict) -> list:
    code = data.get("code")
    if code is not None and str(code).strip() not in ("200", "0"):
        message = _text(data.get("message")) or _text(data.get("msg")) or ""
        detail = f": {message}" if message else ""
        raise SourceUnavailable(f"CNNVD API error {code}{detail}")
    if data.get("success") is False:
        message = _text(data.get("message")) or _text(data.get("msg")) or ""
        detail = f": {message}" if message else ""
        raise SourceUnavailable(f"CNNVD API reported failure{detail}")

    payload = data.get("data") if "data" in data else None
    if isinstance(payload, list):
        return payload
    containers: list[dict] = []
    if isinstance(payload, dict):
        containers.append(payload)
    containers.append(data)
    for container in containers:
        for key in _RECORD_KEYS:
            value = container.get(key)
            if isinstance(value, list):
                return value
    if any(key in data for key in _WRAPPER_KEYS) or isinstance(payload, dict):
        return []
    raise SourceUnavailable("CNNVD response has unexpected shape")


def parse_cnnvd_page(data: dict) -> list[dict]:
    """解析 CNNVD 列表响应（dict / 列表 / JSON 文本）；挑战页或非预期内容抛异常。"""
    if isinstance(data, bytes):
        data = data.decode("utf-8", errors="replace")
    if isinstance(data, str):
        text = data.strip()
        if not text:
            raise SourceUnavailable("CNNVD returned an empty response")
        try:
            parsed = json.loads(text)
        except ValueError as exc:
            if _looks_like_challenge(text) or "<" in text:
                raise SourceUnavailable("CNNVD returned an HTML challenge page") from exc
            raise SourceUnavailable(
                f"CNNVD returned a non-JSON response: {exc}"
            ) from exc
        return parse_cnnvd_page(parsed)
    if isinstance(data, list):
        items = data
    elif isinstance(data, dict):
        items = _extract_items(data)
    else:
        raise SourceUnavailable("CNNVD response is not a JSON object")

    records: list[dict] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        internal_id = _text(item.get("id"))
        cnnvd_id = (
            _text(item.get("cnnvdId"))
            or _text(item.get("cnnvdCode"))
            or _text(item.get("cnnvd_id"))
        )
        cve_id = _normalize_cve(
            item.get("cveId")
            or item.get("cveCode")
            or item.get("cve_id")
            or item.get("cve")
        )
        if not cnnvd_id and not cve_id:
            continue
        uid = cve_id or cnnvd_id or ""
        title_zh = (
            _text(item.get("vulName"))
            or _text(item.get("vulTitle"))
            or _text(item.get("title"))
        )
        description_zh = _html_to_text(
            item.get("vulDesc")
            or item.get("vulDetail")
            or item.get("description")
        )
        severity = (
            _normalize_severity(item.get("vulLevel"))
            or _normalize_severity(item.get("hazardLevel"))
            or _normalize_severity(item.get("severity"))
        )
        published_at, precision = _parse_cnnvd_time(
            item.get("publishTime") or item.get("insertTime")
        )
        modified_at, _ = _parse_cnnvd_time(item.get("updateTime"))

        affected = None
        vendor = _text(item.get("vendorName"))
        product = _text(item.get("productName"))
        if vendor or product:
            affected = " ".join(part for part in (vendor, product) if part)

        cwe: list[str] = []
        raw_cwe = item.get("cweList") or item.get("cwe")
        if isinstance(raw_cwe, list):
            for entry in raw_cwe:
                text = _text(entry)
                if text:
                    for match in _CWE_RE.findall(text):
                        ident = match.upper()
                        if ident not in cwe:
                            cwe.append(ident)

        href_id = internal_id or cnnvd_id
        url = DETAIL_URL.format(id=quote(href_id, safe="")) if href_id else HOME_URL
        fields: dict[str, Any] = {
            "uid": uid,
            "cve_id": cve_id,
            "title_zh": title_zh,
            "description_zh": description_zh,
            "severity": severity,
            "cwe": cwe,
            "affected": affected,
            "source": "cnnvd",
            "source_id": cnnvd_id or cve_id,
            "url": url,
            "published_at": published_at,
            "published_precision": precision,
            "modified_at": modified_at,
            "aliases": [value for value in (cnnvd_id, cve_id) if value],
        }
        records.append(make_record(**fields))
    return records


class CnnvdSource(BaseSource):
    """CNNVD 公开列表接口 best-effort 同步；被拦截/挑战页时抛出 SourceUnavailable。"""

    name = "cnnvd"

    def sync(
        self,
        config: Any,
        emit,
        cursor: str | None,
        full: bool = False,
        page_limit: int | None = None,
    ) -> str | None:
        client = HttpClient(config)
        try:
            data = client.get_json(LIST_URL)
        except HttpError as exc:
            # 挑战页 HTML 会让 get_json 报 invalid JSON，统一归类为来源不可用
            raise to_source_error(exc) from exc
        records = parse_cnnvd_page(data)
        if records:
            emit(records)
        return None
