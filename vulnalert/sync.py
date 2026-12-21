"""同步引擎、调度线程与命令行入口。

- :func:`sync_source` 运行单个来源：每页记录在模块级写锁保护下**整批**落库
  （``store_records(conn, batch)``，一层一个事务），异常统一捕获并写入
  ``sync_state.last_error``；
- :func:`sync_all` 顺序运行多个来源；
- :func:`start_scheduler` 启动守护线程，按 :data:`SCHEDULE` 周期检查到期来源；
  被 :attr:`Config.disabled_sources` 禁用的来源（默认 ``cnnvd``）不会被调度；
- ``python -m vulnalert.sync`` 供部署首轮导入与排障。
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import threading
from datetime import datetime, timezone
from typing import Any

from . import db
from .config import Config
from .merge import WRITE_LOCK as _WRITE_LOCK, store_records
from .sources import get_source_class
from .timeutil import now_utc_iso

logger = logging.getLogger(__name__)

# 各来源的增量同步周期（秒），由控制器决策固定。
SCHEDULE: dict[str, int] = {
    "nvd": 1800,
    "kev": 21600,
    "github": 21600,
    "msrc": 43200,
    "osv": 86400,
    "cnnvd": 21600,
}

DEFAULT_SCHEDULER_INTERVAL = 30.0

# 单写者锁：与 merge.store_record/store_records 共用同一把可重入锁，
# 串行化本进程内所有落库（含 API 懒加载）与 sync_state 更新，
# 配合每线程独立连接 + WAL + busy_timeout 避免 "database is locked"。

_STATE_COLUMNS = (
    "source",
    "cursor",
    "last_success_at",
    "last_attempt_at",
    "last_error",
    "item_count",
)


# ---------------------------------------------------------------------------
# 工具函数
# ---------------------------------------------------------------------------


def _format_error(exc: BaseException) -> str:
    message = str(exc).strip()
    name = type(exc).__name__
    return f"{name}: {message}" if message else name


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _parse_iso_utc(value: Any) -> datetime | None:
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
    else:
        parsed = parsed.astimezone(timezone.utc)
    return parsed


def _load_state(conn, source_name: str) -> dict[str, Any] | None:
    row = conn.execute(
        "SELECT source, cursor, last_success_at, last_attempt_at, "
        "last_error, item_count FROM sync_state WHERE source = ?",
        (source_name,),
    ).fetchone()
    if row is None:
        return None
    return {key: row[key] for key in _STATE_COLUMNS}


def _record_success(
    conn, source_name: str, cursor: str | None, item_count: int, attempted_at: str
) -> None:
    with _WRITE_LOCK:
        conn.execute(
            """
            INSERT INTO sync_state
                (source, cursor, last_success_at, last_attempt_at, last_error, item_count)
            VALUES (?, ?, ?, ?, NULL, ?)
            ON CONFLICT(source) DO UPDATE SET
                cursor = excluded.cursor,
                last_success_at = excluded.last_success_at,
                last_attempt_at = excluded.last_attempt_at,
                last_error = NULL,
                item_count = excluded.item_count
            """,
            (source_name, cursor, attempted_at, attempted_at, item_count),
        )
        conn.commit()


def _record_failure(conn, source_name: str, error_text: str, attempted_at: str) -> None:
    with _WRITE_LOCK:
        if conn.in_transaction:
            conn.rollback()
        conn.execute(
            """
            INSERT INTO sync_state
                (source, cursor, last_success_at, last_attempt_at, last_error, item_count)
            VALUES (?, NULL, NULL, ?, ?, 0)
            ON CONFLICT(source) DO UPDATE SET
                last_attempt_at = excluded.last_attempt_at,
                last_error = excluded.last_error
            """,
            (source_name, attempted_at, error_text),
        )
        conn.commit()


# ---------------------------------------------------------------------------
# 同步引擎
# ---------------------------------------------------------------------------


def sync_source(
    conn,
    source_name: str,
    config: Config,
    full: bool = False,
    source_obj: Any = None,
    page_limit: int | None = None,
) -> dict[str, Any]:
    """同步单个来源并返回 ``{"source","emitted","inserted","error","cursor"}``。

    - ``emitted``：来源通过 ``emit`` 提交的记录总数；
    - ``inserted``：本次同步成功写入（``store_record`` 返回规范 uid）的去重
      uid 数量；
    - 任何来源/网络/数据库异常均被捕获并返回错误字符串，不向上抛出；失败时
      仍更新 ``last_attempt_at`` 与 ``last_error``，保留此前的成功状态；
    - 成功时更新 ``cursor``、``last_success_at``、``item_count``（= ``emitted``）
      并清空 ``last_error``。
    """
    result: dict[str, Any] = {
        "source": source_name,
        "emitted": 0,
        "inserted": 0,
        "error": None,
        "cursor": None,
    }

    try:
        prior = _load_state(conn, source_name)
    except Exception as exc:
        result["error"] = _format_error(exc)
        logger.warning("sync %s failed to read state: %s", source_name, exc)
        return result

    prior_cursor = prior["cursor"] if prior else None
    result["cursor"] = prior_cursor

    emitted = 0
    stored_uids: set[str] = set()

    def emit(batch: Any) -> None:
        nonlocal emitted
        try:
            records = list(batch or [])
        except TypeError:
            records = []
        emitted += len(records)
        if not records:
            return
        with _WRITE_LOCK:
            # 整批一个事务：一次提交，失败整批回滚（异常继续向上抛，由
            # sync_source 统一记为失败并保留此前的成功状态）。
            for uid in store_records(conn, records):
                if uid:
                    stored_uids.add(uid)

    error_text: str | None = None
    new_cursor = prior_cursor
    try:
        source = (
            source_obj if source_obj is not None else get_source_class(source_name)()
        )
        new_cursor = source.sync(
            config,
            emit,
            prior_cursor,
            full=full,
            page_limit=page_limit,
        )
    except Exception as exc:
        error_text = _format_error(exc)
    finally:
        result["emitted"] = emitted
        result["inserted"] = len(stored_uids)

    # 以同步完成时刻作为 last_attempt_at，避免长耗时同步失败后立刻被再次调度。
    attempted_at = now_utc_iso()
    if error_text is None:
        try:
            _record_success(conn, source_name, new_cursor, emitted, attempted_at)
            result["cursor"] = new_cursor
        except Exception as exc:
            error_text = _format_error(exc)
            result["cursor"] = prior_cursor
    if error_text is not None:
        result["error"] = error_text
        logger.warning("sync %s failed: %s", source_name, error_text)
        try:
            _record_failure(conn, source_name, error_text, attempted_at)
        except Exception:
            logger.exception("failed to record sync failure for %s", source_name)
    return result


def sync_all(
    conn,
    config: Config,
    names: list[str] | None = None,
    full: bool = False,
) -> list[dict[str, Any]]:
    """顺序同步 ``names`` 指定的来源。

    ``names`` 缺省时按 :data:`SCHEDULE` 顺序运行**未被禁用**的来源；
    显式传入的来源名（即使是禁用来源）仍会被执行。
    """
    if names is None:
        selected = enabled_source_names(config)
    elif isinstance(names, str):
        selected = [names]
    else:
        selected = list(names)
    return [sync_source(conn, name, config, full=full) for name in selected]


def _disabled_set(disabled: Any) -> set[str]:
    if not disabled:
        return set()
    if isinstance(disabled, str):
        items: Any = [disabled]
    else:
        try:
            items = list(disabled)
        except TypeError:
            return set()
    out: set[str] = set()
    for item in items:
        name = str(item).strip().lower()
        if name:
            out.add(name)
    return out


def enabled_source_names(config: Any = None, disabled: Any = None) -> list[str]:
    """按 :data:`SCHEDULE` 顺序返回未被禁用的来源名。

    ``config`` 提供 :attr:`Config.disabled_sources`；显式传入 ``disabled``
    时优先使用它。
    """
    if disabled is None and config is not None:
        disabled = getattr(config, "disabled_sources", None)
    blocked = _disabled_set(disabled)
    return [name for name in SCHEDULE if name not in blocked]


# ---------------------------------------------------------------------------
# 调度线程
# ---------------------------------------------------------------------------


def due_source_names(
    conn, now: datetime | None = None, disabled: Any = None
) -> list[str]:
    """按 :data:`SCHEDULE` 顺序返回到期（含缺失状态）的来源名。

    ``disabled`` 给出要跳过的来源名集合（``None``/空表示不跳过任何来源）；
    :func:`run_due_sources` 会传入 ``config.disabled_sources``，因此调度器
    永远不会运行被禁用的来源（默认 ``cnnvd``）。
    """
    blocked = _disabled_set(disabled)
    rows = conn.execute(
        "SELECT source, last_attempt_at FROM sync_state"
    ).fetchall()
    states = {row["source"]: row["last_attempt_at"] for row in rows}
    if now is None:
        current = _utcnow()
    elif now.tzinfo is None:
        current = now.replace(tzinfo=timezone.utc)
    else:
        current = now.astimezone(timezone.utc)
    due: list[str] = []
    for name, interval in SCHEDULE.items():
        if name in blocked:
            continue
        last = states.get(name)
        if not last:
            due.append(name)
            continue
        parsed = _parse_iso_utc(last)
        if parsed is None or (current - parsed).total_seconds() >= interval:
            due.append(name)
    return due


def _run_scheduled_source(config: Config, source_name: str) -> dict[str, Any]:
    """为单次调度同步打开独立连接（不在线程间共享连接）。"""
    conn = db.connect(config.db_path)
    try:
        db.init_db(conn)
        return sync_source(conn, source_name, config)
    finally:
        conn.close()


def run_due_sources(
    config: Config,
    stop_event: threading.Event | None = None,
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    """检查到期来源并逐个同步；供调度循环与测试调用。

    被 ``config.disabled_sources`` 禁用的来源既不检查也不执行。
    """
    conn = db.connect(config.db_path)
    try:
        db.init_db(conn)
        due = due_source_names(
            conn, now=now, disabled=getattr(config, "disabled_sources", None)
        )
    finally:
        conn.close()

    results: list[dict[str, Any]] = []
    for name in due:
        if stop_event is not None and stop_event.is_set():
            break
        results.append(_run_scheduled_source(config, name))
    return results


def _scheduler_loop(
    config: Config, stop_event: threading.Event, interval: float
) -> None:
    while not stop_event.is_set():
        try:
            run_due_sources(config, stop_event=stop_event)
        except Exception:
            logger.exception("scheduler tick failed")
        if stop_event.wait(interval):
            break


def start_scheduler(
    config: Config,
    stop_event: threading.Event,
    interval: float = DEFAULT_SCHEDULER_INTERVAL,
) -> threading.Thread | None:
    """启动后台同步守护线程；禁用时返回 ``None``。"""
    if not getattr(config, "sync_enabled", True):
        return None
    if os.environ.get("SYNC_DISABLED") == "1":
        return None
    thread = threading.Thread(
        target=_scheduler_loop,
        args=(config, stop_event, interval),
        name="vulnalert-scheduler",
        daemon=True,
    )
    thread.start()
    return thread


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m vulnalert.sync",
        description="同步漏洞来源到本地 SQLite 数据库",
    )
    parser.add_argument(
        "--source",
        choices=["all", *SCHEDULE.keys()],
        default="all",
        help="来源名称（默认 all：全部未禁用来源；显式指定禁用来源仍会执行）",
    )
    parser.add_argument(
        "--full",
        action="store_true",
        help="执行全量同步（忽略增量游标）",
    )
    parser.add_argument(
        "--db",
        default=None,
        help="数据库路径（默认使用 Config.load() 的 db_path）",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    config = Config.load()
    if args.db:
        config.db_path = os.path.abspath(os.path.expanduser(args.db))
    if args.source == "all":
        # --source all 跳过被禁用的来源；显式 --source cnnvd 仍会执行。
        names = enabled_source_names(config)
    else:
        names = [args.source]

    conn = db.connect(config.db_path)
    try:
        db.init_db(conn)
        for name in names:
            result = sync_source(conn, name, config, full=args.full)
            print(json.dumps(result), flush=True)
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
