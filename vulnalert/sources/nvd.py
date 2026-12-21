"""NVD CVE API 2.0 来源适配器。"""

from __future__ import annotations

import re
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Iterator
from urllib.parse import urlencode

from ..http_client import HttpClient, HttpError
from ..merge import SEVERITIES, make_record, severity_from_score
from .base import BaseSource, SourceUnavailable, to_source_error

API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DETAIL_URL = "https://nvd.nist.gov/vuln/detail/"
PAGE_SIZE = 2000
OVERLAP_SECONDS = 300
NO_KEY_DELAY = 6.5
KEY_DELAY = 0.6
CPE_LIMIT = 20

# 全量同步的时间窗（由新到旧；NVD 默认按 CVE 升序返回，最老的排最前，
# 所以必须用 pubStartDate/pubEndDate 分窗才能先拿到最新/KEV 相关条目）
FLOOR_TIME = datetime(1988, 1, 15, tzinfo=timezone.utc)
RECENT_PHASE_DAYS = 120  # 最近 120 天
RECENT_WINDOW_DAYS = 7  # 7 天一窗
MIDDLE_PHASE_DAYS = 360  # 再往前 240 天（120→360 天前）
MIDDLE_WINDOW_DAYS = 30  # 30 天一窗
HISTORY_WINDOW_DAYS = 120  # 更早历史 120 天一窗
# 增量查询的 lastMod 区间上限（NVD API 最多 120 天，留一天余量）。
INCREMENTAL_MAX_RANGE_DAYS = 119

_CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)

# (metrics 键, 缺失 version 字段时的回退版本)；按优先级排列
_CVSS_METRIC_KEYS = (
    ("cvssMetricV31", "3.1"),
    ("cvssMetricV30", "3.0"),
    ("cvssMetricV40", "4.0"),
    ("cvssMetricV2", "2.0"),
)


def _text(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    return text or None


def _pick_description(descriptions: Any) -> str | None:
    """从 descriptions 列表中选英文描述（无英文时回退第一条非空值），保留原文。"""
    if not isinstance(descriptions, list):
        return None
    fallback: str | None = None
    for item in descriptions:
        if not isinstance(item, dict):
            continue
        value = item.get("value")
        if not isinstance(value, str) or not value.strip():
            continue
        lang = str(item.get("lang") or "").strip().lower()
        if lang == "en" or lang.startswith("en-"):
            return value
        if fallback is None:
            fallback = value
    return fallback


def _derive_title(description: str | None) -> str | None:
    """NVD 不提供标题，取英文描述首句（最多 160 字符，超出加省略号）。"""
    if not description:
        return None
    text = " ".join(description.split())
    if not text:
        return None
    cut = text
    for index, char in enumerate(text):
        if char in ".!?" and (index + 1 == len(text) or text[index + 1] == " "):
            cut = text[: index + 1]
            break
    if len(cut) > 160:
        cut = cut[:159].rstrip() + "…"
    return cut


def _parse_cvss(metrics: Any) -> dict[str, Any]:
    result: dict[str, Any] = {
        "severity": None,
        "cvss_score": None,
        "cvss_vector": None,
        "cvss_version": None,
    }
    if not isinstance(metrics, dict):
        return result
    for key, fallback_version in _CVSS_METRIC_KEYS:
        entries = metrics.get(key)
        if not isinstance(entries, list):
            continue
        candidates = [entry for entry in entries if isinstance(entry, dict)]
        # Primary 优先于 Secondary
        candidates.sort(
            key=lambda entry: 0
            if str(entry.get("type") or "").strip().lower() == "primary"
            else 1
        )
        for entry in candidates:
            data = entry.get("cvssData")
            if not isinstance(data, dict):
                continue
            raw_score = data.get("baseScore")
            score: float | None = None
            if isinstance(raw_score, (int, float)) and not isinstance(raw_score, bool):
                score = float(raw_score)
            vector = _text(data.get("vectorString"))
            if score is None and vector is None:
                continue
            severity_raw = _text(data.get("baseSeverity")) or _text(
                entry.get("baseSeverity")
            )
            if score is not None:
                # 统一按站点 CVSS v3 分段（CVSS v2 的 HIGH 涵盖 7.0-10.0，会与分数不一致）
                severity: str | None = severity_from_score(score)
            else:
                severity = severity_raw.upper() if severity_raw else None
                if severity not in SEVERITIES:
                    severity = None
            result.update(
                severity=severity,
                cvss_score=score,
                cvss_vector=vector,
                cvss_version=_text(data.get("version")) or fallback_version,
            )
            return result
    return result


def _parse_cwe(weaknesses: Any) -> list[str]:
    out: list[str] = []
    if not isinstance(weaknesses, list):
        return out
    for weakness in weaknesses:
        if not isinstance(weakness, dict):
            continue
        descriptions = weakness.get("description")
        if not isinstance(descriptions, list):
            continue
        for desc in descriptions:
            if not isinstance(desc, dict):
                continue
            value = desc.get("value") or desc.get("description")
            if not isinstance(value, str):
                continue
            for match in _CWE_RE.findall(value):
                ident = match.upper()
                if ident not in out:
                    out.append(ident)
    return out


def _iter_cpe_matches(node: Any) -> Iterator[dict]:
    if not isinstance(node, dict):
        return
    cpe_matches = node.get("cpeMatch")
    if isinstance(cpe_matches, list):
        for match in cpe_matches:
            if isinstance(match, dict):
                yield match
    children = node.get("children")
    if isinstance(children, list):
        for child in children:
            yield from _iter_cpe_matches(child)


def _parse_affected(configurations: Any) -> str | None:
    """汇总受影响的 CPE 列表：仅 vulnerable=true，去重，最多 20 项，超出加 ``…``。"""
    if not isinstance(configurations, list):
        return None
    matches: list[str] = []
    seen: set[str] = set()
    for config in configurations:
        if not isinstance(config, dict):
            continue
        nodes = config.get("nodes")
        if not isinstance(nodes, list):
            continue
        for node in nodes:
            for match in _iter_cpe_matches(node):
                if not match.get("vulnerable"):
                    continue
                criteria = _text(match.get("criteria"))
                if criteria and criteria not in seen:
                    seen.add(criteria)
                    matches.append(criteria)
    if not matches:
        return None
    summary = "\n".join(matches[:CPE_LIMIT])
    if len(matches) > CPE_LIMIT:
        summary += "\n…"
    return summary


def _parse_references(references: Any) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    if not isinstance(references, list):
        return out
    for ref in references:
        if not isinstance(ref, dict):
            continue
        url = _text(ref.get("url"))
        if not url:
            continue
        tags = ref.get("tags")
        title = ""
        if isinstance(tags, list):
            title = ", ".join(
                tag.strip()
                for tag in tags
                if isinstance(tag, str) and tag.strip()
            )
        out.append({"url": url, "title": title})
    return out


def parse_nvd_page(data: dict) -> list[dict]:
    """解析一页 NVD API 2.0 响应；残缺/空条目会被跳过而非抛异常。"""
    if not isinstance(data, dict):
        return []
    vulnerabilities = data.get("vulnerabilities")
    if not isinstance(vulnerabilities, list):
        return []
    records: list[dict] = []
    for item in vulnerabilities:
        if not isinstance(item, dict):
            continue
        cve = item.get("cve")
        if not isinstance(cve, dict):
            continue
        cve_id = _text(cve.get("id"))
        if not cve_id:
            continue
        description = _pick_description(cve.get("descriptions"))
        fields: dict[str, Any] = {
            "uid": cve_id,
            "cve_id": cve_id,
            "title": _derive_title(description),
            "description": description,
            "source": "nvd",
            "source_id": cve_id,
            "url": DETAIL_URL + cve_id,
            "published_at": cve.get("published"),
            "modified_at": cve.get("lastModified"),
            "cwe": _parse_cwe(cve.get("weaknesses")),
            "affected": _parse_affected(cve.get("configurations")),
            "references": _parse_references(cve.get("references")),
        }
        fields.update(_parse_cvss(cve.get("metrics")))
        # NVD 响应内嵌的 CISA KEV 字段（若存在）
        if cve.get("cisaExploitAdd"):
            fields["in_kev"] = True
            fields["kev_date_added"] = cve.get("cisaExploitAdd")
            fields["kev_due_date"] = cve.get("cisaActionDue")
            fields["kev_action"] = _text(cve.get("cisaRequiredAction"))
        records.append(make_record(**fields))
    return records


def _parse_utc(value: str) -> datetime | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _format_nvd_time(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000+00:00")


def iter_full_sync_windows(now: datetime) -> Iterator[tuple[datetime, datetime]]:
    """全量同步的时间窗，由新到旧产出 ``(start, end)``（UTC，左闭右开语义）。

    - 最近 120 天：7 天一窗；
    - 120→360 天前：30 天一窗；
    - 360 天前直至 ``FLOOR_TIME``（1988-01-15）：120 天一窗，``end <= FLOOR_TIME``
      时停止。
    窗口首尾相接、严格向过去推进（``start < end``），因此不会死循环。
    """
    end = now.astimezone(timezone.utc)
    phases = (
        (
            end - timedelta(days=RECENT_PHASE_DAYS),
            timedelta(days=RECENT_WINDOW_DAYS),
        ),
        (
            end - timedelta(days=MIDDLE_PHASE_DAYS),
            timedelta(days=MIDDLE_WINDOW_DAYS),
        ),
    )
    for boundary, width in phases:
        while end > boundary:
            start = max(end - width, boundary)
            if start >= end:
                break
            yield start, end
            end = start
    history_width = timedelta(days=HISTORY_WINDOW_DAYS)
    while end > FLOOR_TIME:
        start = max(end - history_width, FLOOR_TIME)
        if start >= end:
            break
        yield start, end
        end = start


class NvdSource(BaseSource):
    """NVD 分页同步：全量（按时间窗由新到旧）或按 ``lastModStartDate/lastModEndDate`` 增量。"""

    name = "nvd"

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
        api_key = _text(getattr(config, "nvd_api_key", None))
        headers = {"apiKey": api_key} if api_key else None
        delay = KEY_DELAY if api_key else NO_KEY_DELAY

        base_params: dict[str, Any] = {"resultsPerPage": PAGE_SIZE}
        incremental = False
        effective_cursor = cursor
        if not full and cursor:
            cursor_dt = _parse_utc(cursor)
            if cursor_dt is not None:
                incremental = True
                end_dt = datetime.now(timezone.utc)
                if cursor_dt > end_dt:
                    # 游标来自未来（时钟回拨/手工写入）：夹到当前时刻，避免
                    # 查询未来时间窗被 NVD 拒绝后游标永久卡死。
                    cursor_dt = end_dt
                    effective_cursor = end_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
                start_dt = cursor_dt - timedelta(seconds=OVERLAP_SECONDS)
                if start_dt > end_dt:
                    end_dt = start_dt + timedelta(seconds=1)
                # NVD API 单次查询的 lastMod 区间上限是 120 天，超出返回 404；
                # 长时间没同步成功时把起点夹到合法窗口内（游标成功后仍会推进）。
                earliest_dt = end_dt - timedelta(days=INCREMENTAL_MAX_RANGE_DAYS)
                if start_dt < earliest_dt:
                    start_dt = earliest_dt
                base_params["lastModStartDate"] = _format_nvd_time(start_dt)
                base_params["lastModEndDate"] = _format_nvd_time(end_dt)

        def window_params() -> Iterator[dict[str, Any]]:
            if incremental:
                # 增量：单窗（cursor 之后的所有变更），沿用 startIndex 升序翻页
                yield dict(base_params)
                return
            for start_dt, end_dt in iter_full_sync_windows(datetime.now(timezone.utc)):
                params = dict(base_params)
                params["pubStartDate"] = _format_nvd_time(start_dt)
                params["pubEndDate"] = _format_nvd_time(end_dt)
                yield params

        pages = 0
        max_modified: str | None = None

        for window in window_params():
            start_index = 0
            while True:
                if limit is not None and pages >= limit:
                    break
                if pages > 0:
                    time.sleep(delay)
                params = dict(window)
                params["startIndex"] = start_index
                url = f"{API_URL}?{urlencode(params)}"
                try:
                    data = client.get_json(url, headers=headers)
                except HttpError as exc:
                    raise to_source_error(exc) from exc
                pages += 1
                if not isinstance(data, dict):
                    raise SourceUnavailable("NVD response is not a JSON object")
                raw_vulns = data.get("vulnerabilities")
                if not isinstance(raw_vulns, list) or not raw_vulns:
                    # 空窗/空页：结束当前窗口，继续更旧的窗口
                    break
                records = parse_nvd_page(data)
                if records:
                    emit(records)
                    for record in records:
                        modified = record.get("modified_at")
                        if modified and (
                            max_modified is None or modified > max_modified
                        ):
                            max_modified = modified
                start_index += len(raw_vulns)
                total = data.get("totalResults")
                if (
                    isinstance(total, int)
                    and not isinstance(total, bool)
                    and total >= 0
                ):
                    if start_index >= total:
                        break
                elif len(raw_vulns) < PAGE_SIZE:
                    break
            if limit is not None and pages >= limit:
                break

        if max_modified:
            if not effective_cursor:
                return max_modified
            cursor_dt = _parse_utc(effective_cursor)
            max_dt = _parse_utc(max_modified)
            if cursor_dt is None:
                # 旧游标不可解析：以本次抓到的最大 modified 替换。
                return max_modified
            if max_dt is not None and max_dt > cursor_dt:
                return max_modified
        return effective_cursor
