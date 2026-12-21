"""OSV（Open Source Vulnerabilities）按生态归档来源适配器。"""

from __future__ import annotations

import json
import logging
import math
import os
import re
import tempfile
import zipfile
from typing import Any
from urllib.parse import quote

from ..http_client import HttpClient, HttpError
from ..merge import make_record
from ..timeutil import normalize_ts
from .base import BaseSource, SourceError, SourceUnavailable, to_source_error

logger = logging.getLogger(__name__)

ARCHIVE_URL_TEMPLATE = (
    "https://osv-vulnerabilities.storage.googleapis.com/{ecosystem}/all.zip"
)
VULN_URL_TEMPLATE = "https://osv.dev/vulnerability/{id}"
BATCH_SIZE = 500
AFFECTED_LIMIT = 20
VERSION_PREVIEW = 10
# 单个归档条目的解压上限，防止 zip 炸弹/异常条目耗尽内存。
MAX_ENTRY_BYTES = 64 * 1024 * 1024

_CVE_RE = re.compile(r"^CVE-\d{4}-\d+$", re.IGNORECASE)
_CVSS_VERSION_RE = re.compile(r"^CVSS:(\d+(?:\.\d+)?)", re.IGNORECASE)
_CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)

# OSV/GHSA 的 database_specific.severity 包含 MODERATE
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


def _parse_cvss(data: dict) -> dict[str, Any]:
    """从 OSV ``severity`` 数组或 ``database_specific.cvss`` 提取 CVSS 信息。"""
    score: float | None = None
    vector: str | None = None
    version: str | None = None

    severities = data.get("severity")
    if isinstance(severities, list):
        for entry in severities:
            if not isinstance(entry, dict):
                continue
            raw = entry.get("score")
            if isinstance(raw, (int, float)) and not isinstance(raw, bool):
                if score is None:
                    score = _to_score(raw)
                continue
            text = _text(raw)
            if not text:
                continue
            numeric = _to_score(text)
            if numeric is not None:
                if score is None:
                    score = numeric
                continue
            if vector is None:
                vector = text
                match = _CVSS_VERSION_RE.match(text)
                if match:
                    version = match.group(1)
                else:
                    kind = str(entry.get("type") or "").upper()
                    if "V4" in kind:
                        version = "4.0"
                    elif "V3" in kind:
                        version = "3.1"
                    elif "V2" in kind:
                        version = "2.0"

    db_specific = data.get("database_specific")
    if isinstance(db_specific, dict):
        cvss = db_specific.get("cvss")
        if isinstance(cvss, dict):
            if score is None:
                score = _to_score(cvss.get("score"))
            if vector is None:
                vector = _text(cvss.get("vector_string") or cvss.get("vector"))
                if vector:
                    match = _CVSS_VERSION_RE.match(vector)
                    if match:
                        version = match.group(1)

    result: dict[str, Any] = {}
    if score is not None:
        result["cvss_score"] = score
    if vector:
        result["cvss_vector"] = vector
    if version:
        result["cvss_version"] = version
    return result


def _parse_cwe(data: dict) -> list[str]:
    out: list[str] = []
    db_specific = data.get("database_specific")
    if isinstance(db_specific, dict):
        ids = db_specific.get("cwe_ids")
        if isinstance(ids, list):
            for entry in ids:
                text = _text(entry)
                if text:
                    match = _CWE_RE.search(text)
                    ident = match.group(0).upper() if match else text
                    if ident not in out:
                        out.append(ident)
    affected = data.get("affected")
    if isinstance(affected, list):
        for entry in affected:
            if not isinstance(entry, dict):
                continue
            detail = entry.get("database_specific")
            if not isinstance(detail, dict):
                continue
            ids = detail.get("cwe_ids")
            if isinstance(ids, list):
                for item in ids:
                    text = _text(item)
                    if text:
                        match = _CWE_RE.search(text)
                        ident = match.group(0).upper() if match else text
                        if ident not in out:
                            out.append(ident)
    return out


def _parse_affected(affected: Any) -> str | None:
    if not isinstance(affected, list):
        return None
    entries: list[str] = []
    for item in affected:
        if not isinstance(item, dict):
            continue
        package = item.get("package")
        ecosystem = name = None
        if isinstance(package, dict):
            ecosystem = _text(package.get("ecosystem"))
            name = _text(package.get("name"))
        if ecosystem and name:
            label = f"{ecosystem}:{name}"
        else:
            label = name or ecosystem or ""

        parts: list[str] = []
        ranges = item.get("ranges")
        if isinstance(ranges, list):
            for rng in ranges:
                if not isinstance(rng, dict):
                    continue
                events = rng.get("events")
                if not isinstance(events, list):
                    continue
                tokens: list[str] = []
                for event in events:
                    if not isinstance(event, dict):
                        continue
                    for key in ("introduced", "fixed", "last_affected", "limit"):
                        value = _text(event.get(key))
                        if value:
                            tokens.append(f"{key} {value}")
                            break
                if tokens:
                    parts.append(", ".join(tokens))
        if not parts:
            versions = item.get("versions")
            if isinstance(versions, list):
                preview = [
                    v.strip()
                    for v in versions
                    if isinstance(v, str) and v.strip()
                ]
                if preview:
                    shown = ", ".join(preview[:VERSION_PREVIEW])
                    if len(preview) > VERSION_PREVIEW:
                        shown += ", …"
                    parts.append("versions: " + shown)

        summary = label
        if parts:
            detail = "; ".join(parts)
            summary = f"{summary} ({detail})" if summary else detail
        if summary and summary not in entries:
            entries.append(summary)
    if not entries:
        return None
    text = "\n".join(entries[:AFFECTED_LIMIT])
    if len(entries) > AFFECTED_LIMIT:
        text += "\n…"
    return text


def _parse_references(references: Any) -> list[dict[str, str]]:
    if not isinstance(references, list):
        return []
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for entry in references:
        if isinstance(entry, str):
            url = _text(entry)
            title = ""
        elif isinstance(entry, dict):
            url = _text(entry.get("url"))
            title = _text(entry.get("type")) or ""
        else:
            continue
        if not url or url in seen:
            continue
        seen.add(url)
        out.append({"url": url, "title": title})
    return out


def parse_osv_record(data: dict) -> dict:
    """把单条 OSV 记录解析为统一记录字典；缺字段返回缺省值。"""
    if not isinstance(data, dict):
        return make_record(source="osv")
    osv_id = _text(data.get("id"))
    raw_aliases = data.get("aliases")
    aliases_in: list[str] = []
    if isinstance(raw_aliases, list):
        for entry in raw_aliases:
            text = _text(entry)
            if text and text not in aliases_in:
                aliases_in.append(text)
    cve_id = None
    for alias in aliases_in:
        if _CVE_RE.match(alias):
            cve_id = alias.upper()
            break
    uid = cve_id or osv_id or ""

    db_specific = data.get("database_specific")
    severity = None
    if isinstance(db_specific, dict):
        severity = _normalize_severity(db_specific.get("severity"))

    published_at, precision = normalize_ts(data.get("published"))
    modified_at, _ = normalize_ts(data.get("modified"))

    fields: dict[str, Any] = {
        "uid": uid,
        "cve_id": cve_id,
        "title": data.get("summary"),
        "description": data.get("details"),
        "severity": severity,
        "cwe": _parse_cwe(data),
        "affected": _parse_affected(data.get("affected")),
        "references": _parse_references(data.get("references")),
        "source": "osv",
        "source_id": osv_id,
        "url": VULN_URL_TEMPLATE.format(id=osv_id) if osv_id else None,
        "published_at": published_at,
        "published_precision": precision,
        "modified_at": modified_at,
        "aliases": ([osv_id] if osv_id else []) + aliases_in,
    }
    fields.update(_parse_cvss(data))
    return make_record(**fields)


class OsvSource(BaseSource):
    """按配置的生态下载 OSV ``all.zip`` 归档并流式导入，每 500 条 emit 一次。"""

    name = "osv"

    def sync(
        self,
        config: Any,
        emit,
        cursor: str | None,
        full: bool = False,
        page_limit: int | None = None,
    ) -> str | None:
        raw_ecosystems = getattr(config, "osv_ecosystems", None) or []
        if isinstance(raw_ecosystems, str):
            raw_ecosystems = raw_ecosystems.split(",")
        ecosystems: list[str] = []
        for entry in raw_ecosystems:
            name = str(entry).strip()
            if name and name not in ecosystems:
                ecosystems.append(name)
        if not ecosystems:
            return None

        client = HttpClient(config)
        errors: list[SourceError] = []
        succeeded = 0
        for ecosystem in ecosystems:
            try:
                self._sync_ecosystem(client, ecosystem, emit)
                succeeded += 1
            except HttpError as exc:
                error = to_source_error(exc)
                errors.append(error)
                logger.warning("OSV 生态 %s 同步失败: %s", ecosystem, error)
            except SourceError as exc:
                errors.append(exc)
                logger.warning("OSV 生态 %s 同步失败: %s", ecosystem, exc)
            except (zipfile.BadZipFile, OSError, ValueError, RuntimeError) as exc:
                error = SourceUnavailable(f"OSV {ecosystem} 归档处理失败: {exc}")
                errors.append(error)
                logger.warning("OSV 生态 %s 同步失败: %s", ecosystem, error)
        if errors and succeeded == 0:
            raise errors[-1]
        return None

    def _sync_ecosystem(self, client: HttpClient, ecosystem: str, emit) -> None:
        url = ARCHIVE_URL_TEMPLATE.format(
            ecosystem=quote(ecosystem, safe=":")
        )
        fd, path = tempfile.mkstemp(prefix="osv-", suffix=".zip")
        os.close(fd)
        try:
            client.download(url, path)
            batch: list[dict] = []
            with zipfile.ZipFile(path) as archive:
                for info in archive.infolist():
                    if info.is_dir() or not info.filename.lower().endswith(".json"):
                        continue
                    try:
                        with archive.open(info) as fh:
                            raw = fh.read(MAX_ENTRY_BYTES + 1)
                        if len(raw) > MAX_ENTRY_BYTES:
                            raise ValueError(
                                f"entry exceeds {MAX_ENTRY_BYTES} bytes"
                            )
                        payload = json.loads(raw.decode("utf-8"))
                        record = parse_osv_record(payload)
                    except (ValueError, KeyError, OSError, RuntimeError, zipfile.BadZipFile) as exc:
                        logger.warning(
                            "OSV 跳过损坏条目 %s/%s: %s",
                            ecosystem,
                            info.filename,
                            exc,
                        )
                        continue
                    if not record.get("uid"):
                        continue
                    batch.append(record)
                    if len(batch) >= BATCH_SIZE:
                        emit(batch)
                        batch = []
            if batch:
                emit(batch)
        finally:
            try:
                if os.path.exists(path):
                    os.remove(path)
            except OSError:  # pragma: no cover - 清理失败不影响主流程
                pass
