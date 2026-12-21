"""漏洞记录归一化、合并去重与别名重键。

核心约定：
- 规范 ``uid``：已知 CVE 时用 ``CVE-YYYY-NNNN``，否则用来源 ID。
- 核心描述字段按来源权威度取值：NVD/MITRE > MSRC > GitHub > OSV > CNNVD > cisa-kev，
  并按字段记录归属（sources_json 每条来源的 ``fields``）：低权威来源只补空字段、
  刷新自己拥有的字段、覆盖更低权威的拥有者；中文标题/描述优先 CNNVD。
- KEV 字段只增不减；参考链接、别名、来源列表做并集去重。
- 跨源身份变化（如 ``GHSA-…`` 后来获得 CVE）时，旧行数据合并迁入 CVE 行并写入
  ``vuln_aliases``，旧链接继续可解析。
"""

from __future__ import annotations

import itertools
import json
import math
import re
import sqlite3
import threading
from contextlib import contextmanager
from typing import Any

from . import db
from .timeutil import normalize_ts, now_utc_iso

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNKNOWN")

# 进程内单写者锁（可重入）：串行化所有 store_record/store_records 事务，
# 避免 API 懒加载与后台同步线程并发写入时的 "database is locked"。
WRITE_LOCK = threading.RLock()
_SAVEPOINT_IDS = itertools.count(1)


@contextmanager
def _write_transaction(conn: sqlite3.Connection):
    """独占写事务：顶层调用 BEGIN IMMEDIATE/commit；已在事务内时用 SAVEPOINT。

    这样调用方自行开启的事务不会被意外提交或整段回滚。
    """
    if conn.in_transaction:
        name = f"vulnalert_sp_{next(_SAVEPOINT_IDS)}"
        conn.execute(f"SAVEPOINT {name}")
        try:
            yield
        except BaseException:
            try:
                conn.execute(f"ROLLBACK TO SAVEPOINT {name}")
                conn.execute(f"RELEASE SAVEPOINT {name}")
            except Exception:  # pragma: no cover - 回滚失败不再掩盖原始异常
                pass
            raise
        else:
            conn.execute(f"RELEASE SAVEPOINT {name}")
        return
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield
    except BaseException:
        try:
            conn.rollback()
        except Exception:  # pragma: no cover - 回滚失败不再掩盖原始异常
            pass
        raise
    else:
        conn.commit()


# 来源权威度：数值越大越权威。NVD 与 MITRE 同属一手源最高档。
SOURCE_PRIORITY = {
    "nvd": 100,
    "mitre": 100,
    "msrc": 80,
    "github": 60,
    "osv": 50,
    "cnnvd": 40,
    "cisa-kev": 10,
}

_CVE_RE = re.compile(r"^CVE-\d{4}-\d+$", re.IGNORECASE)

# 参与来源权威度竞争、并在 sources_json 中记录归属（fields）的描述性字段。
TRACKED_FIELDS = (
    "title",
    "title_zh",
    "description",
    "description_zh",
    "severity",
    "cvss_score",
    "cvss_vector",
    "cvss_version",
    "cwe",
    "affected",
)
ZH_FIELDS = ("title_zh", "description_zh")

_VULN_COLUMNS = (
    "uid",
    "cve_id",
    "title",
    "title_zh",
    "description",
    "description_zh",
    "severity",
    "cvss_score",
    "cvss_vector",
    "cvss_version",
    "cwe_json",
    "affected",
    "references_json",
    "source",
    "sources_json",
    "published_at",
    "published_precision",
    "modified_at",
    "in_kev",
    "kev_date_added",
    "kev_due_date",
    "kev_ransomware",
    "kev_action",
    "created_at",
    "updated_at",
)


# ---------------------------------------------------------------------------
# 基础归一化工具
# ---------------------------------------------------------------------------


def _clean_text(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        text = value.strip()
        return text or None
    if isinstance(value, (dict, list, tuple, set, bytes, bytearray)):
        return None
    try:
        text = str(value).strip()
    except Exception:  # pragma: no cover - 极端对象防御
        return None
    return text or None


def _is_cve(value: Any) -> bool:
    return isinstance(value, str) and bool(_CVE_RE.match(value.strip()))


def _clean_id(value: Any) -> str | None:
    text = _clean_text(value)
    if text is None:
        return None
    if _CVE_RE.match(text):
        return text.upper()
    return text


def _normalize_cve(value: Any) -> str | None:
    text = _clean_text(value)
    if text and _CVE_RE.match(text):
        return text.upper()
    return None


def _to_float(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(number) or number < 0.0 or number > 10.0:
        return None
    return number


def severity_from_score(score: float | None) -> str:
    """按 CVSS 分数映射严重等级；无效/缺失返回 ``UNKNOWN``。"""
    number = _to_float(score)
    if number is None:
        return "UNKNOWN"
    if number >= 9.0:
        return "CRITICAL"
    if number >= 7.0:
        return "HIGH"
    if number >= 4.0:
        return "MEDIUM"
    if number > 0.0:
        return "LOW"
    return "NONE"


def _to_flag(value: Any) -> int:
    if isinstance(value, bool):
        return 1 if value else 0
    if isinstance(value, (int, float)):
        return 1 if value else 0
    if isinstance(value, str):
        return 1 if value.strip().lower() in ("1", "true", "yes", "y", "known") else 0
    return 0


def _dedupe(values: list[Any]) -> list[Any]:
    out: list[Any] = []
    seen: set[Any] = set()
    for value in values:
        if value is None or value in seen:
            continue
        seen.add(value)
        out.append(value)
    return out


def _source_rank(source: Any) -> int:
    if not isinstance(source, str):
        return 0
    return SOURCE_PRIORITY.get(source.strip().lower(), 0)


def _normalize_source(value: Any) -> str | None:
    text = _clean_text(value)
    return text.lower() if text else None


def _normalize_cwe(value: Any) -> list[str]:
    if value is None:
        return []
    items: Any = value
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return []
        if text.startswith("["):
            try:
                parsed = json.loads(text)
            except (TypeError, ValueError):
                items = [text]
            else:
                items = parsed if isinstance(parsed, list) else [text]
        elif "," in text:
            items = text.split(",")
        else:
            items = [text]
    elif isinstance(value, dict):
        items = [value]
    elif isinstance(value, (tuple, set)):
        items = list(value)
    elif not isinstance(value, list):
        items = [value]

    out: list[str] = []
    for item in items:
        if isinstance(item, dict):
            item = item.get("id") or item.get("value") or item.get("name")
        text = _clean_text(item)
        if text:
            upper = text.upper()
            out.append(upper if upper.startswith("CWE-") else text)
    return _dedupe(out)


def _normalize_refs(value: Any) -> list[dict[str, str]]:
    if value is None:
        return []
    if isinstance(value, (str, dict)):
        items: list[Any] = [value]
    elif isinstance(value, (list, tuple, set)):
        items = list(value)
    else:
        return []

    out: list[dict[str, str]] = []
    index: dict[str, int] = {}
    for item in items:
        if isinstance(item, str):
            url = _clean_text(item)
            title = ""
        elif isinstance(item, dict):
            url = _clean_text(item.get("url") or item.get("link") or item.get("href"))
            title = _clean_text(item.get("title") or item.get("name")) or ""
        else:
            continue
        if not url:
            continue
        if url in index:
            current = out[index[url]]
            if not current["title"] and title:
                current["title"] = title
            continue
        index[url] = len(out)
        out.append({"url": url, "title": title})
    return out


def _merge_ref_lists(existing: list, incoming: list) -> list[dict[str, str]]:
    return _normalize_refs(list(existing or []) + list(incoming or []))


def _normalize_aliases(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        items: list[Any] = [value]
    elif isinstance(value, (tuple, set)):
        items = list(value)
    elif isinstance(value, list):
        items = value
    else:
        items = [value]
    out: list[str] = []
    for item in items:
        ident = _clean_id(item)
        if ident:
            out.append(ident)
    return _dedupe(out)


def _normalize_precision(raw: Any, published_at: str | None, parsed_precision: str) -> str:
    if published_at is None:
        return "unknown"
    if isinstance(raw, str) and raw.strip().lower() in ("second", "date"):
        return raw.strip().lower()
    if parsed_precision in ("second", "date"):
        return parsed_precision
    return "unknown"


def _clean_precision(value: Any) -> str:
    if isinstance(value, str) and value.strip().lower() in ("second", "date"):
        return value.strip().lower()
    return "unknown"


# ---------------------------------------------------------------------------
# 记录字典
# ---------------------------------------------------------------------------


def _as_fields(rec: Any) -> dict[str, Any]:
    """把可能残缺/非法的记录对象转成字符串键字典，供 make_record 使用。"""
    if not isinstance(rec, dict):
        return {}
    return {key: value for key, value in rec.items() if isinstance(key, str)}


def make_record(**fields: Any) -> dict:
    """把任意来源字段归一化为统一记录字典（缺省值明确，不抛异常）。"""
    source = _normalize_source(fields.get("source"))
    source_id = _clean_text(fields.get("source_id"))
    url = _clean_text(fields.get("url"))

    raw_uid = _clean_id(fields.get("uid"))
    cve_id = _normalize_cve(fields.get("cve_id"))
    aliases_in = _normalize_aliases(fields.get("aliases"))

    # 规范 uid 优先级：cve_id > CVE 形态的原始 uid > CVE 形态别名
    # > 非 CVE 原始 uid > 非 CVE 别名 > source_id。
    canonical: str | None = cve_id
    if not canonical and raw_uid and _is_cve(raw_uid):
        canonical = raw_uid.upper()
    if not canonical:
        for alias in aliases_in:
            if _is_cve(alias):
                canonical = alias.upper()
                break
    if not canonical:
        canonical = raw_uid
    if not canonical:
        for alias in aliases_in:
            if alias:
                canonical = alias
                break
    if not canonical:
        canonical = source_id
    canonical = _clean_id(canonical)

    all_ids: list[str] = []
    if raw_uid:
        all_ids.append(raw_uid)
    all_ids.extend(aliases_in)
    if cve_id:
        all_ids.append(cve_id)
    aliases_out: list[str] = []
    for ident in all_ids:
        cleaned = _clean_id(ident)
        if cleaned and cleaned != canonical and cleaned not in aliases_out:
            aliases_out.append(cleaned)

    # 若规范 uid 属于 CVE 形态（包括由 uid 推断），同步 cve_id；否则不允许残留 CVE 字段。
    if canonical and _is_cve(canonical):
        cve_id = canonical.upper()
    else:
        cve_id = None

    cvss_score = _to_float(fields.get("cvss_score"))
    severity_raw = _clean_text(fields.get("severity"))
    if severity_raw:
        severity = severity_raw.upper()
        if severity not in SEVERITIES:
            severity = "UNKNOWN"
    else:
        severity = severity_from_score(cvss_score)

    published_at, pub_precision = normalize_ts(fields.get("published_at"))
    published_precision = _normalize_precision(
        fields.get("published_precision"), published_at, pub_precision
    )
    modified_at, _ = normalize_ts(fields.get("modified_at"))
    kev_date_added, _ = normalize_ts(fields.get("kev_date_added"))
    kev_due_date, _ = normalize_ts(fields.get("kev_due_date"))
    kev_action = _clean_text(fields.get("kev_action"))
    kev_ransomware = _to_flag(fields.get("kev_ransomware"))
    in_kev = _to_flag(fields.get("in_kev"))
    if not in_kev and (
        source == "cisa-kev"
        or kev_date_added
        or kev_due_date
        or kev_action
        or kev_ransomware
    ):
        in_kev = 1

    return {
        "uid": canonical or "",
        "cve_id": cve_id,
        "title": _clean_text(fields.get("title")),
        "title_zh": _clean_text(fields.get("title_zh")),
        "description": _clean_text(fields.get("description")),
        "description_zh": _clean_text(fields.get("description_zh")),
        "severity": severity,
        "cvss_score": cvss_score,
        "cvss_vector": _clean_text(fields.get("cvss_vector")),
        "cvss_version": _clean_text(fields.get("cvss_version")),
        "cwe": _normalize_cwe(fields.get("cwe")),
        "affected": _clean_text(fields.get("affected")),
        "references": _normalize_refs(fields.get("references")),
        "source": source,
        "source_id": source_id,
        "url": url,
        "published_at": published_at,
        "published_precision": published_precision,
        "modified_at": modified_at,
        "in_kev": in_kev,
        "kev_date_added": kev_date_added,
        "kev_due_date": kev_due_date,
        "kev_ransomware": kev_ransomware,
        "kev_action": kev_action,
        "aliases": aliases_out,
    }


# ---------------------------------------------------------------------------
# 合并规则
# ---------------------------------------------------------------------------


def _is_empty(value: Any) -> bool:
    if value is None:
        return True
    if isinstance(value, str):
        return not value.strip()
    if isinstance(value, (list, tuple, dict, set)):
        return len(value) == 0
    return False


def _field_is_empty(field: str, value: Any) -> bool:
    """字段值是否为空；severity 的 UNKNOWN 视为空（可被其他来源补全）。"""
    if field == "severity":
        if _is_empty(value):
            return True
        return isinstance(value, str) and value.strip().upper() == "UNKNOWN"
    return _is_empty(value)


def _clone_field_value(value: Any) -> Any:
    return list(value) if isinstance(value, list) else value


def _values_equal(field: str, a: Any, b: Any) -> bool:
    if field == "cwe" and isinstance(a, list) and isinstance(b, list):
        return list(a) == list(b)
    if isinstance(a, bool) != isinstance(b, bool):
        return False
    return a == b


def _source_entry(source: Any, source_id: Any, url: Any) -> dict | None:
    src = _normalize_source(source)
    if not src:
        return None
    return {"source": src, "source_id": _clean_text(source_id), "url": _clean_text(url)}


def _sources_of(rec: Any) -> list[dict]:
    if not isinstance(rec, dict):
        return []
    out: list[dict] = []
    raw = rec.get("sources")
    if isinstance(raw, list):
        for entry in raw:
            if isinstance(entry, dict):
                out.append(entry)
    entry = _source_entry(rec.get("source"), rec.get("source_id"), rec.get("url"))
    if entry is not None:
        out.append(entry)
    return out


def _clean_fields_map(raw: Any) -> dict | None:
    """清洗 sources 条目中的字段归属表 ``{field: contributed_value}``。"""
    if not isinstance(raw, dict):
        return None
    out: dict[str, Any] = {}
    for key, value in raw.items():
        if key not in TRACKED_FIELDS:
            continue
        if _field_is_empty(key, value):
            continue
        out[key] = _clone_field_value(value)
    return out or None


def _merge_sources_flat(entries: list[dict]) -> list[dict]:
    out: list[dict] = []
    index: dict[str, int] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        src = _normalize_source(entry.get("source"))
        if not src:
            continue
        sid = _clean_text(entry.get("source_id"))
        url = _clean_text(entry.get("url"))
        fields_map = _clean_fields_map(entry.get("fields"))
        if src in index:
            current = out[index[src]]
            if sid:
                current["source_id"] = sid
            if url:
                current["url"] = url
            if fields_map:
                current_fields = current.get("fields")
                if not isinstance(current_fields, dict):
                    current_fields = {}
                current_fields.update(fields_map)
                current["fields"] = current_fields
        else:
            index[src] = len(out)
            new_entry: dict[str, Any] = {"source": src, "source_id": sid, "url": url}
            if fields_map:
                new_entry["fields"] = fields_map
            out.append(new_entry)
    return out


def _set_source_field(sources: list[dict], owner: str | None, field: str, value: Any) -> None:
    """在 sources 中记录某来源对该字段的最新贡献（用于后续判断字段归属）。"""
    if not owner or _field_is_empty(field, value):
        return
    target = None
    for entry in sources:
        if entry.get("source") == owner:
            target = entry
            break
    if target is None:
        target = {"source": owner, "source_id": None, "url": None}
        sources.append(target)
    fields_map = target.get("fields")
    if not isinstance(fields_map, dict):
        fields_map = {}
    fields_map[field] = _clone_field_value(value)
    target["fields"] = fields_map


def _pick_published(
    ex_ts: str | None,
    ex_prec: str,
    in_ts: str | None,
    in_prec: str,
) -> tuple[str | None, str]:
    """选择 published_at：精度优先于时间先后。

    控制器裁决（覆盖更早的「更早时间戳优先」规则）：
    - 只要一侧是秒级精度（``second``），无论另一侧仅日期的时间戳是否更早，
      都取秒级那一侧；
    - 两侧精度相同（second vs second、date vs date）时取更早的时间戳；
    - ``None`` 永远输给非空值。
    KEV 的 ``dateAdded`` 另有 ``kev_date_added`` 字段单独保存，不受影响。
    """
    if not ex_ts and not in_ts:
        return None, "unknown"
    if not ex_ts:
        return in_ts, _clean_precision(in_prec)
    if not in_ts:
        return ex_ts, _clean_precision(ex_prec)

    ex_norm = _clean_precision(ex_prec)
    in_norm = _clean_precision(in_prec)
    ex_second = ex_norm == "second"
    in_second = in_norm == "second"
    if ex_second != in_second:
        if in_second:
            return in_ts, "second"
        return ex_ts, "second"

    # 精度相同：更早的非空时间戳优先。
    if in_ts < ex_ts:
        return in_ts, in_norm
    if ex_ts < in_ts:
        return ex_ts, ex_norm
    # 时间戳完全相同时，取更明确的精度（second > date > unknown）。
    if ex_norm == "unknown" or in_norm == "unknown":
        for candidate in (in_norm, ex_norm):
            if candidate != "unknown":
                return ex_ts, candidate
        return ex_ts, "unknown"
    return ex_ts, ex_norm


def _identity_ids(rec: dict) -> list[str]:
    ids: list[str] = []
    for key in ("uid", "cve_id"):
        value = rec.get(key)
        if value:
            ids.append(value)
    for alias in rec.get("aliases") or []:
        if alias:
            ids.append(alias)
    return _dedupe(ids)


def merge_records(existing: dict | None, incoming: dict) -> dict:
    """合并同一漏洞的现有记录与来源新记录，返回归一化后的合并记录。"""
    inc = make_record(**_as_fields(incoming))
    if not existing:
        out = dict(inc)
        sources = _merge_sources_flat(_sources_of(incoming) + _sources_of(inc))
        for field in TRACKED_FIELDS:
            _set_source_field(sources, inc["source"], field, out[field])
        out["sources"] = sources
        return out

    ex = make_record(**_as_fields(existing))

    ex_rank = _source_rank(ex["source"])
    in_rank = _source_rank(inc["source"])
    in_src = inc["source"]

    ex_ids = _identity_ids(ex)
    in_ids = _identity_ids(inc)

    cve = inc["cve_id"] or ex["cve_id"]
    if not cve:
        for ident in in_ids + ex_ids:
            if _is_cve(ident):
                cve = ident.upper()
                break
    canonical = _clean_id(cve if cve else (ex["uid"] or inc["uid"])) or ""

    # --- 主来源与来源列表（保留各来源的 fields 归属表） ---
    ex_sources = _merge_sources_flat(_sources_of(existing))
    sources = _merge_sources_flat(ex_sources + _sources_of(incoming))
    if ex["source"] or inc["source"]:
        if inc["source"] and (not ex["source"] or in_rank >= ex_rank):
            source = inc["source"]
            source_id = inc["source_id"]
            url = inc["url"]
        else:
            source = ex["source"]
            source_id = ex["source_id"]
            url = ex["url"]
    else:
        source = None
        source_id = ex["source_id"] or inc["source_id"]
        url = ex["url"] or inc["url"]
    if source:
        for entry in sources:
            if entry["source"] == source:
                if not source_id:
                    source_id = entry.get("source_id")
                if not url:
                    url = entry.get("url")
                break

    # --- 核心描述字段：按字段归属与来源权威度逐字段合并 ---
    # 归属信息保存在 sources_json 的每来源 fields 表中：来源可刷新自己拥有
    # （当前值等于其上次贡献）的字段、补空字段、覆盖更低权威度的拥有者；
    # 更高权威度来源拥有的非空字段不会被覆盖。
    def owners_for(field: str, value: Any) -> list[str]:
        owners: list[str] = []
        for entry in ex_sources:
            fields_map = entry.get("fields")
            if (
                isinstance(fields_map, dict)
                and field in fields_map
                and _values_equal(field, fields_map[field], value)
            ):
                owners.append(entry["source"])
        owners = _dedupe(owners)
        if not owners and ex["source"]:
            # 旧数据无归属信息时，保守地归属于当前主来源。
            owners = [ex["source"]]
        owners.sort(key=_source_rank, reverse=True)
        return owners

    def merge_field(field: str, ex_value: Any, in_value: Any) -> tuple[Any, str | None]:
        ex_empty = _field_is_empty(field, ex_value)
        in_empty = _field_is_empty(field, in_value)
        if ex_empty:
            if not in_empty:
                return in_value, in_src
            return ex_value, None

        owners = owners_for(field, ex_value)
        kept_owner = owners[0] if owners else None
        if in_empty:
            return ex_value, kept_owner
        if not in_src:
            # 无来源归属的来值不覆盖已有非空字段。
            return ex_value, kept_owner

        in_field_rank = _source_rank(in_src)
        ex_field_rank = max((_source_rank(owner) for owner in owners), default=0)
        if field in ZH_FIELDS:
            if in_src == "cnnvd":
                return in_value, in_src
            if in_src and in_src in owners:
                return in_value, in_src
            if "cnnvd" in owners:
                return ex_value, "cnnvd"
        elif in_src and in_src in owners:
            return in_value, in_src
        if in_field_rank >= ex_field_rank:
            return in_value, in_src
        return ex_value, kept_owner

    field_values: dict[str, Any] = {}
    for field in TRACKED_FIELDS:
        value, owner = merge_field(field, ex[field], inc[field])
        field_values[field] = value
        if owner and not _field_is_empty(field, value):
            _set_source_field(sources, owner, field, value)

    # --- 时间 ---
    published_at, published_precision = _pick_published(
        ex["published_at"], ex["published_precision"],
        inc["published_at"], inc["published_precision"],
    )
    ex_mod = ex["modified_at"]
    in_mod = inc["modified_at"]
    if not ex_mod:
        modified_at = in_mod
    elif not in_mod:
        modified_at = ex_mod
    else:
        modified_at = in_mod if in_mod > ex_mod else ex_mod

    # --- KEV：只增不减，任一侧有即保留 ---
    in_kev = 1 if (ex["in_kev"] or inc["in_kev"]) else 0
    kev_ransomware = 1 if (ex["kev_ransomware"] or inc["kev_ransomware"]) else 0
    inc_is_kev = inc["source"] == "cisa-kev"

    def pick_kev(ex_value: Any, in_value: Any) -> Any:
        if inc_is_kev and not _is_empty(in_value):
            return in_value
        if not _is_empty(ex_value):
            return ex_value
        return in_value if not _is_empty(in_value) else ex_value

    kev_date_added = pick_kev(ex["kev_date_added"], inc["kev_date_added"])
    kev_due_date = pick_kev(ex["kev_due_date"], inc["kev_due_date"])
    kev_action = pick_kev(ex["kev_action"], inc["kev_action"])

    # --- 参考链接 / 别名并集 ---
    references = _merge_ref_lists(ex["references"], inc["references"])
    aliases = _dedupe(
        [ident for ident in (ex_ids + in_ids) if ident and ident != canonical]
    )

    merged: dict[str, Any] = {
        "uid": canonical,
        "cve_id": canonical if _is_cve(canonical) else None,
        "title": field_values["title"],
        "title_zh": field_values["title_zh"],
        "description": field_values["description"],
        "description_zh": field_values["description_zh"],
        "severity": field_values["severity"],
        "cvss_score": field_values["cvss_score"],
        "cvss_vector": field_values["cvss_vector"],
        "cvss_version": field_values["cvss_version"],
        "cwe": field_values["cwe"],
        "affected": field_values["affected"],
        "references": references,
        "source": source,
        "source_id": source_id,
        "url": url,
        "published_at": published_at,
        "published_precision": published_precision,
        "modified_at": modified_at,
        "in_kev": in_kev,
        "kev_date_added": kev_date_added,
        "kev_due_date": kev_due_date,
        "kev_ransomware": kev_ransomware,
        "kev_action": kev_action,
        "aliases": aliases,
    }
    final = make_record(**merged)
    final["sources"] = sources
    return final


# ---------------------------------------------------------------------------
# 数据库读写
# ---------------------------------------------------------------------------


def _load_json_list(raw: Any) -> list:
    if raw is None:
        return []
    if isinstance(raw, list):
        return list(raw)
    if isinstance(raw, tuple):
        return list(raw)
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


def _row_to_record(conn: sqlite3.Connection, row: Any) -> dict:
    data = dict(row)
    uid = data.get("uid")

    cwe = _load_json_list(data.get("cwe_json"))
    references = _load_json_list(data.get("references_json"))
    sources = _load_json_list(data.get("sources_json"))

    ref_rows = conn.execute(
        "SELECT source, source_id, url FROM vuln_source_refs WHERE uid = ?", (uid,)
    ).fetchall()
    ref_entries = [
        {"source": r["source"], "source_id": r["source_id"], "url": r["url"]}
        for r in ref_rows
    ]
    all_sources = _merge_sources_flat(list(sources) + ref_entries)
    primary_source = _normalize_source(data.get("source"))
    if not all_sources and primary_source:
        all_sources = [{"source": primary_source, "source_id": None, "url": None}]

    source_id = None
    url = None
    matched = False
    for entry in all_sources:
        if entry["source"] == primary_source:
            source_id = entry.get("source_id")
            url = entry.get("url")
            matched = True
            break
    if not matched and all_sources:
        source_id = all_sources[0].get("source_id")
        url = all_sources[0].get("url")

    alias_rows = conn.execute(
        "SELECT alias FROM vuln_aliases WHERE canonical_uid = ? ORDER BY alias", (uid,)
    ).fetchall()
    aliases = [_clean_id(r["alias"]) for r in alias_rows if r["alias"]]

    record = make_record(
        uid=uid,
        cve_id=data.get("cve_id"),
        title=data.get("title"),
        title_zh=data.get("title_zh"),
        description=data.get("description"),
        description_zh=data.get("description_zh"),
        severity=data.get("severity"),
        cvss_score=data.get("cvss_score"),
        cvss_vector=data.get("cvss_vector"),
        cvss_version=data.get("cvss_version"),
        cwe=cwe,
        affected=data.get("affected"),
        references=references,
        source=primary_source,
        source_id=source_id,
        url=url,
        published_at=data.get("published_at"),
        published_precision=data.get("published_precision"),
        modified_at=data.get("modified_at"),
        in_kev=data.get("in_kev"),
        kev_date_added=data.get("kev_date_added"),
        kev_due_date=data.get("kev_due_date"),
        kev_ransomware=data.get("kev_ransomware"),
        kev_action=data.get("kev_action"),
        aliases=aliases,
    )
    record["sources"] = all_sources
    record["created_at"] = data.get("created_at")
    record["updated_at"] = data.get("updated_at")
    return record


def get_record(conn: sqlite3.Connection, uid: str) -> dict | None:
    """按 uid（自动解析别名）读取记录并反序列化 JSON 列；不存在返回 None。"""
    canonical = db.resolve_uid(conn, uid)
    if not canonical:
        return None
    row = conn.execute(
        "SELECT * FROM vulnerabilities WHERE uid = ?", (canonical,)
    ).fetchone()
    if row is None:
        return None
    return _row_to_record(conn, row)


def _prepare_incoming(rec: dict | None) -> dict | None:
    """归一化来源记录；uid 缺失时回退到 ``source_id``，仍为空返回 ``None``。"""
    incoming = make_record(**_as_fields(rec))
    if not incoming["uid"] and incoming["source_id"]:
        incoming = make_record(**{**incoming, "uid": incoming["source_id"]})
    if not incoming["uid"]:
        return None
    return incoming


def store_record(conn: sqlite3.Connection, rec: dict | None) -> str:
    """写入/合并一条记录，返回最终规范 uid。"""
    incoming = _prepare_incoming(rec)
    if incoming is None:
        return ""
    with WRITE_LOCK:
        with _write_transaction(conn):
            return _store_record_tx(conn, incoming)


def store_records(conn: sqlite3.Connection, records: Any) -> list[str]:
    """批量写入/合并多条记录：整批一个事务，返回规范 uid 列表（去重、保持顺序）。

    归一化规则与 :func:`store_record` 完全一致（含 uid 回退到 ``source_id``、
    空 uid 跳过）。所有 ``_store_record_tx`` 调用跑在**同一个**事务里，结束时
    只提交一次；任意一条失败则整批回滚（不会留下半批数据）后重新抛出。
    """
    try:
        items = list(records or [])
    except TypeError:
        items = []

    incoming: list[dict] = []
    for rec in items:
        prepared = _prepare_incoming(rec)
        if prepared is not None:
            incoming.append(prepared)
    if not incoming:
        return []

    uids: list[str] = []
    with WRITE_LOCK:
        with _write_transaction(conn):
            for item in incoming:
                canonical = _store_record_tx(conn, item)
                if canonical and canonical not in uids:
                    uids.append(canonical)
    return uids


def _store_record_tx(conn: sqlite3.Connection, incoming: dict) -> str:
    ids = _dedupe(
        [incoming["uid"], incoming["cve_id"], *(incoming.get("aliases") or [])]
    )
    if not ids:
        return ""

    resolved: list[str] = []
    for ident in ids:
        target = db.resolve_uid(conn, ident)
        if target and target not in resolved:
            resolved.append(target)

    existing_rows: dict[str, Any] = {}

    def load_row(uid: Any) -> None:
        if uid and uid not in existing_rows:
            row = conn.execute(
                "SELECT * FROM vulnerabilities WHERE uid = ?", (uid,)
            ).fetchone()
            if row is not None:
                existing_rows[uid] = row

    def collect_aliases() -> list[str]:
        found: list[str] = []
        for key in _dedupe(list(existing_rows.keys()) + ids + resolved):
            for arow in conn.execute(
                "SELECT alias FROM vuln_aliases WHERE canonical_uid = ?", (key,)
            ).fetchall():
                alias = _clean_id(arow["alias"])
                if alias and alias not in found:
                    found.append(alias)
        return found

    for ident in ids + resolved:
        load_row(ident)
    prior_aliases = collect_aliases()

    # --- 确定规范 uid（CVE 优先） ---
    cve_candidates: list[str] = []
    if incoming["cve_id"]:
        cve_candidates.append(incoming["cve_id"])
    for ident in ids:
        if _is_cve(ident):
            cve_candidates.append(ident.upper())
    for target in resolved:
        if _is_cve(target):
            cve_candidates.append(target.upper())
    for row in existing_rows.values():
        row_cve = _normalize_cve(row["cve_id"])
        if row_cve:
            cve_candidates.append(row_cve)
        if _is_cve(row["uid"]):
            cve_candidates.append(row["uid"].upper())
    for alias in prior_aliases:
        if _is_cve(alias):
            cve_candidates.append(alias.upper())
    cve_candidates = _dedupe(cve_candidates)

    if cve_candidates:
        canonical = cve_candidates[0]
    elif resolved:
        canonical = resolved[0]
    else:
        canonical = incoming["uid"]
    canonical = _clean_id(canonical)
    if not canonical:
        return ""

    # --- 加载需要合并进规范行的所有旧行 ---
    load_row(canonical)
    if _is_cve(canonical):
        for row in conn.execute(
            "SELECT * FROM vulnerabilities WHERE cve_id = ?", (canonical,)
        ).fetchall():
            existing_rows.setdefault(row["uid"], row)
    for row in conn.execute(
        "SELECT v.* FROM vulnerabilities v JOIN vuln_aliases a ON a.alias = v.uid "
        "WHERE a.canonical_uid = ?",
        (canonical,),
    ).fetchall():
        existing_rows.setdefault(row["uid"], row)

    # 若额外加载的旧行带有更明确的 CVE，则升级规范 uid。
    if not _is_cve(canonical):
        for row in list(existing_rows.values()):
            row_cve = _normalize_cve(row["cve_id"])
            if row_cve:
                canonical = row_cve
                load_row(canonical)
                for extra in conn.execute(
                    "SELECT * FROM vulnerabilities WHERE cve_id = ?", (canonical,)
                ).fetchall():
                    existing_rows.setdefault(extra["uid"], extra)
                for extra in conn.execute(
                    "SELECT v.* FROM vulnerabilities v "
                    "JOIN vuln_aliases a ON a.alias = v.uid "
                    "WHERE a.canonical_uid = ?",
                    (canonical,),
                ).fetchall():
                    existing_rows.setdefault(extra["uid"], extra)
                break

    prior_aliases = _dedupe(prior_aliases + collect_aliases())

    # --- 合并所有旧行与本次新记录 ---
    canonical_row = existing_rows.get(canonical)
    other_rows = sorted(
        (row for key, row in existing_rows.items() if key != canonical),
        key=lambda r: r["uid"],
    )

    base: dict | None = None
    if canonical_row is not None:
        base = _row_to_record(conn, canonical_row)
    for row in other_rows:
        old_rec = _row_to_record(conn, row)
        base = merge_records(base, old_rec) if base is not None else old_rec

    merged = merge_records(base, incoming)

    # --- 来源列表：合并 sources_json 与 vuln_source_refs，防止旧来源丢失 ---
    db_refs: list[dict] = []
    for uid_key in existing_rows:
        for r in conn.execute(
            "SELECT source, source_id, url FROM vuln_source_refs WHERE uid = ?",
            (uid_key,),
        ).fetchall():
            db_refs.append(
                {"source": r["source"], "source_id": r["source_id"], "url": r["url"]}
            )
    sources = _merge_sources_flat(db_refs + list(merged.get("sources") or []))
    incoming_entry = _source_entry(
        incoming["source"], incoming["source_id"], incoming["url"]
    )
    if incoming_entry is not None:
        sources = _merge_sources_flat(sources + [incoming_entry])
    merged["sources"] = sources

    primary = merged.get("source")
    for entry in sources:
        if entry["source"] == primary:
            if not merged.get("source_id"):
                merged["source_id"] = entry.get("source_id")
            if not merged.get("url"):
                merged["url"] = entry.get("url")
            break

    # --- 别名全集：新记录 id、旧行 uid、旧行 cve、解析目标、历史别名 ---
    alias_candidates: list[Any] = []
    alias_candidates.extend(ids)
    alias_candidates.extend(resolved)
    alias_candidates.extend(existing_rows.keys())
    for row in existing_rows.values():
        alias_candidates.append(row["uid"])
        alias_candidates.append(row["cve_id"])
    alias_candidates.extend(prior_aliases)

    all_aliases: list[str] = []
    for value in alias_candidates:
        ident = _clean_id(value)
        if ident and ident != canonical and ident not in all_aliases:
            all_aliases.append(ident)

    merged["uid"] = canonical
    merged["cve_id"] = canonical if _is_cve(canonical) else None
    merged["aliases"] = all_aliases
    final_rec = make_record(**merged)
    final_rec["sources"] = sources

    # --- 时间戳 ---
    created_candidates = [
        _clean_text(row["created_at"])
        for row in existing_rows.values()
        if _clean_text(row["created_at"])
    ]
    created_at = min(created_candidates) if created_candidates else now_utc_iso()
    updated_at = now_utc_iso()

    # --- 写入别名表：清理自映射、重定向旧规范目标、写入全部别名 ---
    conn.execute("DELETE FROM vuln_aliases WHERE alias = ?", (canonical,))
    old_targets = [uid_key for uid_key in existing_rows if uid_key != canonical]
    for old_uid in old_targets:
        conn.execute(
            "UPDATE vuln_aliases SET canonical_uid = ? "
            "WHERE canonical_uid = ? AND alias != ?",
            (canonical, old_uid, canonical),
        )
    for target in resolved:
        if target and target != canonical:
            conn.execute(
                "UPDATE vuln_aliases SET canonical_uid = ? "
                "WHERE canonical_uid = ? AND alias != ?",
                (canonical, target, canonical),
            )
    for alias in all_aliases:
        conn.execute(
            "INSERT INTO vuln_aliases (alias, canonical_uid) VALUES (?, ?) "
            "ON CONFLICT(alias) DO UPDATE SET canonical_uid = excluded.canonical_uid",
            (alias, canonical),
        )

    # --- 写入来源引用表 ---
    conn.execute("DELETE FROM vuln_source_refs WHERE uid = ?", (canonical,))
    for old_uid in old_targets:
        conn.execute("DELETE FROM vuln_source_refs WHERE uid = ?", (old_uid,))
    for entry in sources:
        conn.execute(
            "INSERT INTO vuln_source_refs (uid, source, source_id, url) VALUES (?, ?, ?, ?)",
            (canonical, entry["source"], entry.get("source_id"), entry.get("url")),
        )

    # --- 删除被合并的旧行（FTS 触发器同步清理），再 upsert 规范行 ---
    for old_uid in old_targets:
        conn.execute("DELETE FROM vulnerabilities WHERE uid = ?", (old_uid,))

    params = (
        canonical,
        final_rec["cve_id"],
        final_rec["title"],
        final_rec["title_zh"],
        final_rec["description"],
        final_rec["description_zh"],
        final_rec["severity"],
        final_rec["cvss_score"],
        final_rec["cvss_vector"],
        final_rec["cvss_version"],
        json.dumps(final_rec["cwe"], ensure_ascii=False),
        final_rec["affected"],
        json.dumps(final_rec["references"], ensure_ascii=False),
        final_rec["source"],
        json.dumps(sources, ensure_ascii=False),
        final_rec["published_at"],
        final_rec["published_precision"],
        final_rec["modified_at"],
        1 if final_rec["in_kev"] else 0,
        final_rec["kev_date_added"],
        final_rec["kev_due_date"],
        1 if final_rec["kev_ransomware"] else 0,
        final_rec["kev_action"],
        created_at,
        updated_at,
    )
    placeholders = ", ".join("?" for _ in _VULN_COLUMNS)
    update_clause = ", ".join(
        f"{col} = excluded.{col}" for col in _VULN_COLUMNS if col != "uid"
    )
    conn.execute(
        f"INSERT INTO vulnerabilities ({', '.join(_VULN_COLUMNS)}) "
        f"VALUES ({placeholders}) ON CONFLICT(uid) DO UPDATE SET {update_clause}",
        params,
    )
    return canonical
