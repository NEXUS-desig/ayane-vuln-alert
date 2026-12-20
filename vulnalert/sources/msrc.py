"""Microsoft Security Response Center（MSRC）安全更新指南来源适配器。"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlencode

from ..http_client import HttpClient, HttpError
from ..merge import make_record
from .base import BaseSource, SourceUnavailable, to_source_error

API_URL = "https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability"
DETAIL_URL = "https://msrc.microsoft.com/update-guide/vulnerability/"
PAGE_SIZE = 100

_CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)
_CVSS_VERSION_RE = re.compile(r"^CVSS:(\d+(?:\.\d+)?)", re.IGNORECASE)

# MSRC 的严重等级映射到站点统一的 5 档
_SEVERITY_MAP = {
    "critical": "CRITICAL",
    "important": "HIGH",
    "moderate": "MEDIUM",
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


def _parse_cwe(item: dict) -> list[str]:
    raw = item.get("cweList")
    if not isinstance(raw, list):
        raw = item.get("cwe")
    out: list[str] = []
    if isinstance(raw, list):
        for entry in raw:
            if isinstance(entry, dict):
                entry = entry.get("id") or entry.get("value") or entry.get("name")
            text = _text(entry)
            if not text:
                continue
            for match in _CWE_RE.findall(text):
                ident = match.upper()
                if ident not in out:
                    out.append(ident)
    elif isinstance(raw, str):
        for match in _CWE_RE.findall(raw):
            ident = match.upper()
            if ident not in out:
                out.append(ident)
    return out


def _parse_cvss(item: dict) -> dict[str, Any]:
    vector = _text(item.get("vectorString"))
    version = None
    if vector:
        match = _CVSS_VERSION_RE.match(vector)
        if match:
            version = match.group(1)
    result: dict[str, Any] = {}
    if item.get("baseScore") is not None:
        result["cvss_score"] = item.get("baseScore")
    if vector:
        result["cvss_vector"] = vector
    if version:
        result["cvss_version"] = version
    elif vector is None and item.get("cvssVersion"):
        result["cvss_version"] = _text(item.get("cvssVersion"))
    return result


def _parse_references(item: dict) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    mitre_url = _text(item.get("mitreUrl"))
    if mitre_url:
        out.append({"url": mitre_url, "title": "MITRE"})
    return out


def parse_msrc_page(data: dict) -> list[dict]:
    """解析一页 MSRC vulnerability 响应；缺失字段填默认值，残缺条目不崩溃。"""
    if not isinstance(data, dict):
        return []
    value = data.get("value")
    if not isinstance(value, list):
        return []
    records: list[dict] = []
    for item in value:
        if not isinstance(item, dict):
            continue
        cve_id = _text(item.get("cveNumber"))
        if not cve_id:
            continue
        url = DETAIL_URL + cve_id
        severity = _normalize_severity(item.get("severity"))
        fields: dict[str, Any] = {
            "uid": cve_id,
            "cve_id": cve_id,
            "title": item.get("cveTitle"),
            "description": item.get("description"),
            "severity": severity,
            "cwe": _parse_cwe(item),
            "references": _parse_references(item),
            "source": "msrc",
            "source_id": cve_id,
            "url": url,
            "published_at": item.get("releaseDate"),
            "modified_at": item.get("latestRevisionDate"),
        }
        fields.update(_parse_cvss(item))
        records.append(make_record(**fields))
    return records


class MsrcSource(BaseSource):
    """MSRC 分页同步：``$top=100&$skip=`` 遍历 ``value`` 数组。"""

    name = "msrc"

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
        skip = 0
        pages = 0
        seen_pages: set[tuple[str, ...]] = set()
        seen_cves: set[str] = set()

        while True:
            if limit is not None and pages >= limit:
                break
            params = {"$top": PAGE_SIZE, "$skip": skip}
            url = f"{API_URL}?{urlencode(params)}"
            try:
                data = client.get_json(url)
            except HttpError as exc:
                raise to_source_error(exc) from exc
            pages += 1
            if not isinstance(data, dict):
                raise SourceUnavailable("MSRC response is not a JSON object")
            value = data.get("value")
            if not isinstance(value, list) or not value:
                break
            signature = tuple(
                str(item.get("cveNumber") or item.get("id") or "")
                if isinstance(item, dict)
                else ""
                for item in value
            )
            if signature in seen_pages:
                # 上游忽略 $skip 重复返回同一页时停止，避免无限循环
                break
            seen_pages.add(signature)

            records = parse_msrc_page(data)
            fresh: list[dict] = []
            for record in records:
                uid = record.get("uid")
                if uid and uid not in seen_cves:
                    seen_cves.add(uid)
                    fresh.append(record)
            if fresh:
                emit(fresh)
            elif records:
                # 整页全是已见过的 CVE（如上游忽略 $skip 只改顺序）时停止
                break
            count = len(value)
            if count < PAGE_SIZE:
                break
            skip += count
            total = data.get("@odata.count")
            if (
                isinstance(total, int)
                and not isinstance(total, bool)
                and total >= 0
                and skip >= total
            ):
                break
        return None
