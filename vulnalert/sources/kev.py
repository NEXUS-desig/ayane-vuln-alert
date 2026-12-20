"""CISA KEV（已知被利用漏洞目录）来源适配器。"""

from __future__ import annotations

from typing import Any

from ..http_client import HttpClient, HttpError
from ..merge import make_record
from .base import BaseSource, SourceUnavailable, to_source_error

FEED_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
CATALOG_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"


def _text(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    return text or None


def parse_kev(data: dict) -> list[dict]:
    """解析 CISA KEV 整份 JSON；残缺条目跳过。"""
    if not isinstance(data, dict):
        return []
    items = data.get("vulnerabilities")
    if not isinstance(items, list):
        return []
    records: list[dict] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        cve_id = _text(item.get("cveID"))
        if not cve_id:
            continue
        parts = [
            part
            for part in (
                _text(item.get("vendorProject")),
                _text(item.get("product")),
                _text(item.get("vulnerabilityName")),
            )
            if part
        ]
        title = " ".join(parts) if parts else None
        ransomware = _text(item.get("knownRansomwareCampaignUse")) or ""
        fields: dict[str, Any] = {
            "uid": cve_id,
            "cve_id": cve_id,
            "title": title,
            "description": item.get("shortDescription"),
            "source": "cisa-kev",
            "source_id": cve_id,
            "url": CATALOG_URL,
            "published_at": item.get("dateAdded"),
            "published_precision": "date",
            "in_kev": True,
            "kev_date_added": item.get("dateAdded"),
            "kev_due_date": item.get("dueDate"),
            "kev_action": item.get("requiredAction"),
            "kev_ransomware": ransomware.lower() == "known",
            "cwe": item.get("cwes"),
        }
        records.append(make_record(**fields))
    return records


class KevSource(BaseSource):
    """CISA KEV 无增量窗口，每次下载整份 JSON 并一次性 emit 全部记录。"""

    name = "kev"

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
            data = client.get_json(FEED_URL)
        except HttpError as exc:
            raise to_source_error(exc) from exc
        if not isinstance(data, dict):
            raise SourceUnavailable("KEV feed is not a JSON object")
        records = parse_kev(data)
        if records:
            emit(records)
        return None
