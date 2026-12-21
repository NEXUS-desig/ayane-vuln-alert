"""REST API 业务逻辑：列表查询、详情（含 MITRE 懒加载）、统计与来源状态。"""

from __future__ import annotations

import json
import re
import sqlite3
import threading
import time
from datetime import datetime, timedelta
from typing import Any

from . import db
from .merge import SEVERITIES, get_record, store_record
from .sources.mitre import fetch_mitre_record
from .timeutil import BEIJING, ISO_UTC_FORMAT, UTC, to_beijing_text

_CVE_RE = re.compile(r"^CVE-\d{4}-\d+$", re.IGNORECASE)
_YEAR_RE = re.compile(r"^\d{4}$")
_INT_RE = re.compile(r"^[+-]?\d+$")
_DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

DEFAULT_SORT = "published_desc"
DEFAULT_PAGE_SIZE = 20
MAX_PAGE_SIZE = 100
MAX_Q_LEN = 200

# 白名单排序映射；所有排序都以 uid 作为稳定次序打破平局。
# SQLite 中 DESC 默认把 NULL 排在最后，因此可命中复合索引
# （idx_vulns_pub_uid / idx_vulns_updated_uid / idx_vulns_score_pub_uid）。
SORT_SQL = {
    "published_desc": "v.published_at DESC, v.uid ASC",
    "published_asc": "(v.published_at IS NULL) ASC, v.published_at ASC, v.uid ASC",
    "score_desc": "v.cvss_score DESC, v.published_at DESC, v.uid ASC",
    "updated_desc": "v.updated_at DESC, v.uid ASC",
}

# (ISO 字段, 北京时间文本字段)
_TIME_TEXT_FIELDS = (
    ("published_at", "published_at_text"),
    ("modified_at", "modified_at_text"),
    ("kev_date_added", "kev_date_added_text"),
    ("kev_due_date", "kev_due_date_text"),
    ("updated_at", "updated_at_text"),
)

# KEV 收录/期限字段按 CISA KEV 约定仅日期精度，文本固定为当日 00:00:00。
_DATE_ONLY_FIELDS = ("kev_date_added", "kev_due_date")


def _format_time_text(value: Any, *, date_precision: bool = False) -> str | None:
    """时间文本：秒级精度转北京时间；日期精度固定为 ``YYYY-MM-DD 00:00:00``。"""
    if isinstance(value, str):
        raw = value.strip()
        if date_precision or _DATE_ONLY_RE.match(raw):
            date_part = raw[:10]
            if _DATE_ONLY_RE.match(date_part):
                return date_part + " 00:00:00"
    return to_beijing_text(value)


def serialize_record(row: dict) -> dict:
    """复制记录并附加北京时间秒级文本字段；保留原 ISO 字段与精度。

    ``published_precision == "date"`` 时不做 +8 小时偏移，固定输出
    ``YYYY-MM-DD 00:00:00``；原始值为纯日期（日期精度）的时间字段同理。
    """
    data = dict(row) if isinstance(row, dict) else {}
    published_is_date = (
        str(data.get("published_precision") or "").strip().lower() == "date"
    )
    for iso_key, text_key in _TIME_TEXT_FIELDS:
        date_precision = iso_key in _DATE_ONLY_FIELDS or (
            iso_key == "published_at" and published_is_date
        )
        data[text_key] = _format_time_text(
            data.get(iso_key), date_precision=date_precision
        )
    return data


# ---------------------------------------------------------------------------
# 参数解析（全部做严格校验，非法抛出 ValueError）
# ---------------------------------------------------------------------------


def _first_value(params: dict[str, Any] | None, key: str) -> str | None:
    if not params or key not in params:
        return None
    value = params.get(key)
    if isinstance(value, (list, tuple)):
        if not value:
            return None
        value = value[0]
    if value is None:
        return None
    return str(value)


def _all_values(params: dict[str, Any] | None, key: str) -> list[str]:
    if not params or key not in params:
        return []
    value = params.get(key)
    if isinstance(value, (list, tuple)):
        return [str(item) for item in value if item is not None]
    if value is None:
        return []
    return [str(value)]


def _parse_list_params(params: dict[str, Any] | None) -> dict[str, Any]:
    q_raw = _first_value(params, "q")
    q = ""
    if q_raw is not None:
        if len(q_raw) > MAX_Q_LEN:
            raise ValueError("invalid q")
        if any(ord(ch) < 0x20 and ch not in "\t\n\r" for ch in q_raw):
            raise ValueError("invalid q")
        q = q_raw.strip()

    severities: list[str] = []
    for raw in _all_values(params, "severity"):
        for part in raw.split(","):
            name = part.strip().upper()
            if not name:
                continue
            if name not in SEVERITIES:
                raise ValueError("invalid severity")
            if name not in severities:
                severities.append(name)

    source_raw = _first_value(params, "source")
    source = source_raw.strip().lower() if source_raw and source_raw.strip() else None

    year_raw = _first_value(params, "year")
    year: str | None = None
    if year_raw is not None and year_raw.strip():
        year = year_raw.strip()
        if not _YEAR_RE.match(year):
            raise ValueError("invalid year")

    kev = False
    kev_raw = _first_value(params, "kev")
    if kev_raw is not None and kev_raw.strip():
        flag = kev_raw.strip().lower()
        if flag in ("1", "true", "yes"):
            kev = True
        elif flag in ("0", "false", "no"):
            kev = False
        else:
            raise ValueError("invalid kev")

    sort_raw = _first_value(params, "sort")
    sort = sort_raw.strip() if sort_raw else ""
    if not sort:
        sort = DEFAULT_SORT
    if sort not in SORT_SQL:
        raise ValueError("invalid sort")

    page_raw = _first_value(params, "page")
    if page_raw is None or not page_raw.strip():
        page = 1
    else:
        text = page_raw.strip()
        if len(text) > 18 or not _INT_RE.match(text):
            raise ValueError("invalid page")
        page = int(text)
        if page < 1 or page > 1_000_000_000:
            raise ValueError("invalid page")

    size_raw = _first_value(params, "page_size")
    if size_raw is None or not size_raw.strip():
        page_size = DEFAULT_PAGE_SIZE
    else:
        text = size_raw.strip()
        if len(text) > 18 or not _INT_RE.match(text):
            raise ValueError("invalid page_size")
        page_size = max(1, min(MAX_PAGE_SIZE, int(text)))

    return {
        "q": q,
        "severities": severities,
        "source": source,
        "year": year,
        "kev": kev,
        "sort": sort,
        "page": page,
        "page_size": page_size,
    }


def _build_fts_query(q: str) -> str:
    """把用户关键词转成安全的 FTS5 查询：逐词双引号包裹并转义内部引号。

    例如 ``CWE-79`` 会变成 ``"CWE-79"*``，避免 ``-`` 被当作 FTS5 列语法；
    末尾 ``*`` 提供前缀匹配（``CVE-2024-1`` 可命中 ``CVE-2024-1234``）。
    """
    parts: list[str] = []
    for token in q.split():
        escaped = token.replace('"', '""')
        parts.append(f'"{escaped}"*')
    return " ".join(parts)


def _passes_like_escape(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _json_list(raw: Any) -> list:
    if not isinstance(raw, str):
        return []
    text = raw.strip()
    if not text:
        return []
    try:
        parsed = json.loads(text)
    except (TypeError, ValueError):
        return []
    return parsed if isinstance(parsed, list) else []


def _serialize_row(row: Any) -> dict:
    data = dict(row)
    data["cwe"] = _json_list(data.get("cwe_json"))
    data["references"] = _json_list(data.get("references_json"))
    data["sources"] = _json_list(data.get("sources_json"))
    return serialize_record(data)


def list_vulns(conn: sqlite3.Connection, params: dict[str, list[str]]) -> dict:
    """按查询参数分页列出漏洞；非法参数抛出 ValueError（HTTP 400）。"""
    opts = _parse_list_params(params)

    clauses: list[str] = []
    where_params: list[Any] = []

    if opts["severities"]:
        placeholders = ", ".join("?" for _ in opts["severities"])
        clauses.append(f"COALESCE(v.severity, 'UNKNOWN') IN ({placeholders})")
        where_params.extend(opts["severities"])
    if opts["source"]:
        clauses.append(
            "EXISTS (SELECT 1 FROM vuln_source_refs r "
            "WHERE r.uid = v.uid AND r.source = ?)"
        )
        where_params.append(opts["source"])
    if opts["year"]:
        year = int(opts["year"])
        clauses.append("v.published_at >= ? AND v.published_at < ?")
        where_params.extend([f"{year:04d}-", f"{year + 1:04d}-"])
    if opts["kev"]:
        clauses.append("v.in_kev = 1")

    order_sql = SORT_SQL[opts["sort"]]
    page_size = opts["page_size"]
    offset = (opts["page"] - 1) * page_size

    def run(extra_clause: str | None = None, extra_params: tuple[Any, ...] = ()):
        where = list(clauses)
        sql_params = list(where_params)
        if extra_clause:
            where.append(extra_clause)
            sql_params.extend(extra_params)
        where_sql = (" WHERE " + " AND ".join(where)) if where else ""
        total = int(
            conn.execute(
                "SELECT COUNT(*) FROM vulnerabilities v" + where_sql, sql_params
            ).fetchone()[0]
        )
        if offset >= total:
            # 超大页码无需让 SQLite 扫描整个排序索引。
            return total, []
        rows = conn.execute(
            "SELECT v.* FROM vulnerabilities v"
            + where_sql
            + " ORDER BY "
            + order_sql
            + " LIMIT ? OFFSET ?",
            sql_params + [page_size, offset],
        ).fetchall()
        return total, rows

    if opts["q"]:
        fts_query = _build_fts_query(opts["q"])
        fts_clause = (
            "v.rowid IN (SELECT rowid FROM vulns_fts WHERE vulns_fts MATCH ?)"
        )
        try:
            if not fts_query:
                raise sqlite3.OperationalError("empty FTS query")
            total, rows = run(fts_clause, (fts_query,))
        except sqlite3.DatabaseError:
            # FTS5 不可用或查询语法异常时回退 LIKE，保证畸形关键词不会 500。
            pattern = "%" + _passes_like_escape(opts["q"]) + "%"
            like_clause = (
                "(v.cve_id LIKE ? ESCAPE '\\' OR v.title LIKE ? ESCAPE '\\' "
                "OR v.title_zh LIKE ? ESCAPE '\\' "
                "OR v.description LIKE ? ESCAPE '\\' "
                "OR v.description_zh LIKE ? ESCAPE '\\')"
            )
            total, rows = run(like_clause, (pattern,) * 5)
    else:
        total, rows = run()

    total_pages = (total + page_size - 1) // page_size if total > 0 else 0
    return {
        "items": [_serialize_row(row) for row in rows],
        "total": total,
        "page": opts["page"],
        "page_size": page_size,
        "total_pages": total_pages,
    }


class NegativeCache:
    """有界、带过期时间的负缓存（用于避免对不存在的 CVE 反复请求 MITRE）。"""

    def __init__(self, max_entries: int = 4096):
        self._max_entries = max(1, int(max_entries))
        self._entries: dict[str, float] = {}
        self._lock = threading.Lock()

    def is_cached(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            expires = self._entries.get(key)
            if expires is None:
                return False
            if now >= expires:
                self._entries.pop(key, None)
                return False
            return True

    def add(self, key: str, ttl: float) -> None:
        if ttl <= 0:
            return
        now = time.monotonic()
        with self._lock:
            if key not in self._entries and len(self._entries) >= self._max_entries:
                # 淘汰最早写入的条目（dict 保序）。
                self._entries.pop(next(iter(self._entries)), None)
            self._entries[key] = now + float(ttl)

    def discard(self, key: str) -> None:
        with self._lock:
            self._entries.pop(key, None)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()


_MITRE_MISS_TTL = 600.0
_MITRE_ERROR_TTL = 60.0


def get_detail(
    conn: sqlite3.Connection,
    config: Any,
    uid: str,
    *,
    negative_cache: NegativeCache | None = None,
) -> dict | None:
    """返回完整详情；未知 CVE 编号尝试从 MITRE 懒加载并入库。"""
    if not isinstance(uid, str):
        return None
    ident = uid.strip()
    if not ident:
        return None
    # CVE 编号大小写不敏感；已知本地库优先于 MITRE 懒加载。
    if _CVE_RE.match(ident):
        ident = ident.upper()

    canonical = db.resolve_uid(conn, ident)
    if not canonical and _CVE_RE.match(ident):
        if negative_cache is not None and negative_cache.is_cached(ident):
            return None
        try:
            incoming = fetch_mitre_record(config, ident)
        except Exception:
            incoming = None
            if negative_cache is not None:
                negative_cache.add(ident, _MITRE_ERROR_TTL)
        if incoming:
            try:
                store_record(conn, incoming)
            except Exception:
                try:
                    conn.rollback()
                except Exception:
                    pass
                return None
        elif negative_cache is not None:
            negative_cache.add(ident, _MITRE_MISS_TTL)
        canonical = db.resolve_uid(conn, ident)
        if canonical and negative_cache is not None:
            negative_cache.discard(ident)

    if not canonical:
        return None

    record = get_record(conn, canonical)
    if record is None:
        return None

    ref_rows = conn.execute(
        "SELECT source, source_id, url FROM vuln_source_refs "
        "WHERE uid = ? ORDER BY source",
        (canonical,),
    ).fetchall()
    if ref_rows:
        sources = [
            {
                "source": row["source"],
                "source_id": row["source_id"],
                "url": row["url"],
            }
            for row in ref_rows
        ]
    else:
        sources = [
            {
                "source": entry.get("source"),
                "source_id": entry.get("source_id"),
                "url": entry.get("url"),
            }
            for entry in (record.get("sources") or [])
            if isinstance(entry, dict)
        ]

    alias_rows = conn.execute(
        "SELECT alias FROM vuln_aliases WHERE canonical_uid = ? ORDER BY alias",
        (canonical,),
    ).fetchall()
    aliases = [row["alias"] for row in alias_rows]

    return {
        "vulnerability": serialize_record(record),
        "sources": sources,
        "aliases": aliases,
    }


def get_stats(conn: sqlite3.Connection) -> dict:
    """总数、等级分布、KEV 数、今日新增（北京时间自然日）、来源计数与同步状态。"""
    total = int(
        conn.execute("SELECT COUNT(*) FROM vulnerabilities").fetchone()[0]
    )

    severity_counts = {severity: 0 for severity in SEVERITIES}
    for row in conn.execute(
        "SELECT COALESCE(severity, 'UNKNOWN') AS severity, COUNT(*) AS count "
        "FROM vulnerabilities GROUP BY 1"
    ).fetchall():
        severity = str(row["severity"] or "UNKNOWN").upper()
        if severity not in severity_counts:
            severity = "UNKNOWN"
        severity_counts[severity] += int(row["count"])

    kev_count = int(
        conn.execute(
            "SELECT COUNT(*) FROM vulnerabilities WHERE in_kev = 1"
        ).fetchone()[0]
    )

    now_bj = datetime.now(BEIJING)
    start_bj = now_bj.replace(hour=0, minute=0, second=0, microsecond=0)
    end_bj = start_bj + timedelta(days=1)
    start_utc = start_bj.astimezone(UTC).strftime(ISO_UTC_FORMAT)
    end_utc = end_bj.astimezone(UTC).strftime(ISO_UTC_FORMAT)
    today_count = int(
        conn.execute(
            "SELECT COUNT(*) FROM vulnerabilities "
            "WHERE published_at IS NOT NULL AND published_at >= ? "
            "AND published_at < ?",
            (start_utc, end_utc),
        ).fetchone()[0]
    )

    source_rows = conn.execute(
        """
        SELECT source, COUNT(DISTINCT uid) AS count
        FROM vuln_source_refs
        GROUP BY source
        ORDER BY count DESC, source ASC
        """
    ).fetchall()
    sources = [
        {"source": row["source"], "count": int(row["count"])} for row in source_rows
    ]

    sync_rows = conn.execute(
        "SELECT source, last_success_at, last_error FROM sync_state ORDER BY source"
    ).fetchall()
    last_sync = [
        {
            "source": row["source"],
            "last_success_at": row["last_success_at"],
            "last_error": row["last_error"],
        }
        for row in sync_rows
    ]

    return {
        "total": total,
        "severity_counts": severity_counts,
        "kev_count": kev_count,
        "today_count": today_count,
        "sources": sources,
        "last_sync": last_sync,
    }


def get_sources(conn: sqlite3.Connection) -> list[dict]:
    """来源同步状态列表。"""
    rows = conn.execute(
        "SELECT source, last_success_at, last_error, item_count "
        "FROM sync_state ORDER BY source"
    ).fetchall()
    return [
        {
            "source": row["source"],
            "last_success_at": row["last_success_at"],
            "last_error": row["last_error"],
            "item_count": row["item_count"],
        }
        for row in rows
    ]
