"""时间归一化与北京时间显示工具。"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

UTC = timezone.utc
BEIJING = timezone(timedelta(hours=8))

ISO_UTC_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
BEIJING_TEXT_FORMAT = "%Y-%m-%d %H:%M:%S"

_DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def normalize_ts(value: str | None) -> tuple[str | None, str]:
    """把来源时间字符串归一化为 UTC 秒级 ISO 字符串。

    返回 ``(iso_utc, precision)``；``precision`` 为 ``"second"``、``"date"``
    或 ``"unknown"``。无法解析时返回 ``(None, "unknown")``，不抛异常。
    """
    if not isinstance(value, str):
        return None, "unknown"
    raw = value.strip()
    if not raw:
        return None, "unknown"

    is_date_only = bool(_DATE_ONLY_RE.match(raw))
    candidate = raw
    if candidate.endswith(("Z", "z")):
        candidate = candidate[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        return None, "unknown"

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    else:
        parsed = parsed.astimezone(UTC)

    return parsed.strftime(ISO_UTC_FORMAT), ("date" if is_date_only else "second")


def to_beijing_text(value: str | None) -> str | None:
    """把 UTC 时间字符串转为北京时间 ``YYYY-MM-DD HH:MM:SS``。"""
    normalized, _ = normalize_ts(value)
    if normalized is None:
        return None
    parsed = datetime.strptime(normalized, ISO_UTC_FORMAT).replace(tzinfo=UTC)
    return parsed.astimezone(BEIJING).strftime(BEIJING_TEXT_FORMAT)


def now_utc_iso() -> str:
    """当前 UTC 时间，秒级 ISO 字符串。"""
    return datetime.now(UTC).strftime(ISO_UTC_FORMAT)
