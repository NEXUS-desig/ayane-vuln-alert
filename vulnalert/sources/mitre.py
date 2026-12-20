"""MITRE CVE Services（cveawg）单条 CVE 适配器。"""

from __future__ import annotations

import re
from typing import Any, Iterator
from urllib.parse import quote

from ..http_client import HttpClient, HttpError
from ..merge import SEVERITIES, make_record, severity_from_score
from .base import SourceUnavailable, to_source_error

API_BASE = "https://cveawg.mitre.org/api/cve/"
RECORD_URL = "https://www.cve.org/CVERecord?id="

_CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)

# (CNA metrics 键, 缺失 version 字段时的回退版本)；按优先级排列
_CVSS_KEYS = (
    ("cvssV3_1", "3.1"),
    ("cvssV3_0", "3.0"),
    ("cvssV4_0", "4.0"),
    ("cvssV2_0", "2.0"),
)


def _text(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    return text or None


def _iter_containers(containers: dict) -> Iterator[dict]:
    cna = containers.get("cna")
    if isinstance(cna, dict):
        yield cna
    adp = containers.get("adp")
    if isinstance(adp, list):
        for entry in adp:
            if isinstance(entry, dict):
                yield entry


def _pick_description(containers: dict) -> str | None:
    fallback: str | None = None
    for container in _iter_containers(containers):
        descriptions = container.get("descriptions")
        if not isinstance(descriptions, list):
            continue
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


def _parse_references(containers: dict) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for container in _iter_containers(containers):
        references = container.get("references")
        if not isinstance(references, list):
            continue
        for ref in references:
            if not isinstance(ref, dict):
                continue
            url = _text(ref.get("url"))
            if not url or url in seen:
                continue
            seen.add(url)
            title = _text(ref.get("name"))
            if not title:
                tags = ref.get("tags")
                if isinstance(tags, list):
                    title = ", ".join(
                        tag.strip()
                        for tag in tags
                        if isinstance(tag, str) and tag.strip()
                    )
            out.append({"url": url, "title": title or ""})
    return out


def _parse_cwe(containers: dict) -> list[str]:
    out: list[str] = []
    for container in _iter_containers(containers):
        problem_types = container.get("problemTypes")
        if not isinstance(problem_types, list):
            continue
        for problem_type in problem_types:
            if not isinstance(problem_type, dict):
                continue
            descriptions = problem_type.get("descriptions")
            if not isinstance(descriptions, list):
                continue
            for desc in descriptions:
                if not isinstance(desc, dict):
                    continue
                value = desc.get("description") or desc.get("value")
                if not isinstance(value, str):
                    continue
                for match in _CWE_RE.findall(value):
                    ident = match.upper()
                    if ident not in out:
                        out.append(ident)
    return out


def _parse_cvss(containers: dict) -> dict[str, Any]:
    result: dict[str, Any] = {
        "severity": None,
        "cvss_score": None,
        "cvss_vector": None,
        "cvss_version": None,
    }
    best: tuple[int, dict[str, Any]] | None = None
    for container in _iter_containers(containers):
        metrics = container.get("metrics")
        if not isinstance(metrics, list):
            continue
        for metric in metrics:
            if not isinstance(metric, dict):
                continue
            for key, fallback_version in _CVSS_KEYS:
                data = metric.get(key)
                if not isinstance(data, dict):
                    continue
                raw_score = data.get("baseScore")
                score: float | None = None
                if isinstance(raw_score, (int, float)) and not isinstance(
                    raw_score, bool
                ):
                    score = float(raw_score)
                vector = _text(data.get("vectorString"))
                if score is None and vector is None:
                    continue
                severity_raw = _text(data.get("baseSeverity"))
                if score is not None:
                    # 统一按站点 CVSS v3 分段（CVSS v2 的 HIGH 涵盖 7.0-10.0）
                    severity: str | None = severity_from_score(score)
                else:
                    severity = severity_raw.upper() if severity_raw else None
                    if severity not in SEVERITIES:
                        severity = None
                priority = [k for k, _ in _CVSS_KEYS].index(key)
                if best is None or priority < best[0]:
                    best = (
                        priority,
                        {
                            "severity": severity,
                            "cvss_score": score,
                            "cvss_vector": vector,
                            "cvss_version": _text(data.get("version"))
                            or fallback_version,
                        },
                    )
    if best is not None:
        result.update(best[1])
    return result


def parse_mitre(data: dict) -> dict:
    """把 CVE JSON 5.x 记录解析为统一记录字典；缺字段时返回缺省值。"""
    if not isinstance(data, dict):
        return make_record(source="mitre")
    metadata = data.get("cveMetadata")
    if not isinstance(metadata, dict):
        metadata = {}
    containers = data.get("containers")
    if not isinstance(containers, dict):
        containers = {}

    cve_id = _text(metadata.get("cveId"))
    description = _pick_description(containers)
    title: str | None = None
    cna = containers.get("cna")
    if isinstance(cna, dict):
        title = _text(cna.get("title"))
    if not title:
        title = _derive_title(description)

    fields: dict[str, Any] = {
        "uid": cve_id or "",
        "cve_id": cve_id,
        "title": title,
        "description": description,
        "source": "mitre",
        "source_id": cve_id,
        "url": RECORD_URL + cve_id if cve_id else None,
        "published_at": metadata.get("datePublished"),
        "modified_at": metadata.get("dateUpdated"),
        "references": _parse_references(containers),
        "cwe": _parse_cwe(containers),
    }
    fields.update(_parse_cvss(containers))
    return make_record(**fields)


def fetch_mitre_record(config: Any, cve_id: str) -> dict | None:
    """按 CVE 编号拉取并解析 MITRE 记录；404 返回 ``None``。"""
    ident = _text(cve_id)
    if not ident:
        return None
    ident = ident.upper()
    url = API_BASE + quote(ident, safe="")
    client = HttpClient(config)
    try:
        data = client.get_json(url)
    except HttpError as exc:
        if getattr(exc, "status", None) == 404:
            return None
        raise to_source_error(exc) from exc
    if not isinstance(data, dict):
        raise SourceUnavailable(f"MITRE response is not a JSON object for {ident}")
    record = parse_mitre(data)
    if not record.get("uid"):
        return None
    return record
