"""Task 8：真实来源冒烟测试。运行：``python tests/smoke_live.py``。

对每个来源做一次极小请求，验证真实连通性与样本条数，并打印一行摘要：

- NVD：1 页（``page_limit=1``，约 2000 条）；
- CISA KEV：整份 JSON 全量（期望 > 1000 条）；
- GitHub Advisory：1 页（适配器 per_page 固定 100，1 页 = 1 次请求，不烧配额）；
  未认证配额是 60 次/小时/IP，被限流时先重试两次，仍限流则记为信息性 WARN；
- MSRC：1 页（``page_limit=1``）；
- CNNVD：探测一次（被反爬拦截时报告 ``SourceUnavailable``，仅信息性，不算失败）；
- MITRE：按 CVE 拉取单条（CVE-2024-3094）；
- OSV：默认未配置生态时为 no-op，仅作信息性一行（不下载 3.4GB 归档）。

临时数据库建在 ``tests/tmp/`` 下，结束时无论成功失败都删除。退出码 0 表示
必需来源（NVD / KEV / GitHub / MSRC）连通且样本条数达标（被限流、CNNVD 被
拦截均属外部条件，不算失败）；出现其它错误（异常、响应格式错误、条数不足）
时为 1。
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from vulnalert import db  # noqa: E402
from vulnalert.config import Config  # noqa: E402
from vulnalert.sources.mitre import fetch_mitre_record  # noqa: E402
from vulnalert.sync import sync_source  # noqa: E402

TESTS_TMP = os.path.join(ROOT, "tests", "tmp")
MITRE_CVE = "CVE-2024-3094"
# NVD 单页 2000 条、KEV 整份 JSON 都可能慢于默认的 20s
SMOKE_HTTP_TIMEOUT = 60
# 未认证 GitHub 是 60 次/小时/IP：出口 IP 被限流时稍等重试即可换到新配额
RATE_LIMIT_RETRIES = 2
RATE_LIMIT_BACKOFF = 5.0

# (来源, page_limit, 最少期望条数, 是否必需)
SOURCE_PLAN = (
    ("nvd", 1, 1, True),
    ("kev", None, 1000, True),
    ("github", 1, 1, True),
    ("msrc", 1, 1, True),
    ("cnnvd", None, 0, False),
)


def _row(status: str, name: str, detail: str) -> None:
    print("%-7s %-7s %s" % (status, name, detail), flush=True)


def _elapsed(started: float) -> str:
    return "%.1fs" % (time.monotonic() - started)


def _run_planned_source(conn, config, name, page_limit, min_records, required):
    """跑一个来源并打印一行摘要；返回失败描述或 None。"""
    started = time.monotonic()
    attempts = 0
    while True:
        attempts += 1
        result = sync_source(conn, name, config, full=True, page_limit=page_limit)
        error = result.get("error") or ""
        if error.startswith("RateLimited") and attempts <= RATE_LIMIT_RETRIES:
            time.sleep(RATE_LIMIT_BACKOFF * attempts)
            continue
        break
    elapsed = _elapsed(started)
    emitted = int(result.get("emitted") or 0)
    inserted = int(result.get("inserted") or 0)
    detail = "records=%d stored=%d time=%s" % (emitted, inserted, elapsed)
    if result.get("cursor"):
        detail += " cursor=%s" % result["cursor"]
    if attempts > 1:
        detail += " (尝试 %d 次)" % attempts

    if not error:
        if emitted >= min_records:
            _row("[ OK ]", name, detail)
            return None
        detail += " 期望 >= %d 条" % min_records
        _row("[WARN]", name, detail)
        return "%s 条数不足（%d < %d）" % (name, emitted, min_records)

    # CNNVD 被挑战页/签名拦截是已知且可接受的，仅作信息性输出
    if name == "cnnvd" and error.startswith("SourceUnavailable"):
        _row("[BLOCK]", name, "%s (%s)" % (error, elapsed))
        return None
    # 未认证 GitHub 60 次/小时/IP：被限流说明连通正常，不算代码故障
    if error.startswith("RateLimited"):
        _row("[WARN]", name, "%s (%s)" % (error, elapsed))
        print(
            "        提示：%s 触发外部限流（连通性正常）；配置 NVD_API_KEY / "
            "GITHUB_TOKEN 可提高配额" % name
        )
        return None
    if not required:
        _row("[INFO]", name, "%s (%s)" % (error, elapsed))
        return None
    _row("[FAIL]", name, "%s (%s)" % (error, elapsed))
    return "%s 失败：%s" % (name, error)


def _run_mitre(config):
    """MITRE 单条拉取；信息性检查（OK / None / 错误）。"""
    started = time.monotonic()
    try:
        record = fetch_mitre_record(config, MITRE_CVE)
    except Exception as exc:  # noqa: BLE001 - 冒烟只报告，不因 MITRE 失败中断
        _row("[INFO]", "mitre", "%s: %s (%s)" % (
            type(exc).__name__, exc, _elapsed(started)))
        return "%s 拉取异常：%s" % (MITRE_CVE, exc)
    elapsed = _elapsed(started)
    if not record:
        _row("[INFO]", "mitre", "%s -> None（未找到） time=%s" % (MITRE_CVE, elapsed))
        return None
    title = (record.get("title") or "").strip()
    if len(title) > 60:
        title = title[:57] + "..."
    _row(
        "[ OK ]",
        "mitre",
        "%s uid=%s severity=%s published=%s time=%s title=%s"
        % (
            MITRE_CVE,
            record.get("uid"),
            record.get("severity"),
            record.get("published_at"),
            elapsed,
            title or "-",
        ),
    )
    return None


def _run_osv(conn, config):
    """OSV 默认不配置生态 -> 适配器直接返回；只确认它不联网、不报错。"""
    started = time.monotonic()
    result = sync_source(conn, "osv", config, full=True)
    elapsed = _elapsed(started)
    error = result.get("error")
    if error:
        _row("[INFO]", "osv", "%s (%s)" % (error, elapsed))
        return None
    _row(
        "[SKIP]",
        "osv",
        "osv_ecosystems 未配置，跳过（不下载 all.zip） records=%d time=%s"
        % (int(result.get("emitted") or 0), elapsed),
    )
    return None


def _print_db_summary(conn) -> None:
    total = conn.execute("SELECT COUNT(*) FROM vulnerabilities").fetchone()[0]
    kev = conn.execute(
        "SELECT COUNT(*) FROM vulnerabilities WHERE in_kev = 1"
    ).fetchone()[0]
    sources = conn.execute(
        "SELECT source, COUNT(*) AS n FROM vuln_source_refs "
        "GROUP BY source ORDER BY n DESC, source"
    ).fetchall()
    print("-" * 78)
    print("临时库汇总：total=%d kev_count=%d" % (total, kev))
    for row in sources:
        print("  来源 %-10s %d 条" % (row["source"], row["n"]))


def main() -> int:
    os.makedirs(TESTS_TMP, exist_ok=True)
    tmpdir = tempfile.mkdtemp(prefix="smoke-", dir=TESTS_TMP)
    db_path = os.path.join(tmpdir, "smoke.db")
    conn = None
    failures: list[str] = []
    try:
        # 读取真实配置（环境变量 / data/config.json 的可选 Token 会生效）
        config = Config.load(ROOT)
        config.db_path = db_path
        config.http_timeout = SMOKE_HTTP_TIMEOUT
        config.sync_enabled = False
        config.rate_limit_enabled = False

        conn = db.connect(db_path)
        db.init_db(conn)

        print("=" * 78)
        print("VulnAlert 真实源冒烟：db=%s timeout=%ss" % (db_path, config.http_timeout))
        print("NVD_API_KEY=%s GITHUB_TOKEN=%s" % (
            "有" if config.nvd_api_key else "无",
            "有" if config.github_token else "无",
        ))
        print("=" * 78)

        for name, page_limit, min_records, required in SOURCE_PLAN:
            failure = _run_planned_source(
                conn, config, name, page_limit, min_records, required
            )
            if failure:
                failures.append(failure)

        failure = _run_mitre(config)
        if failure:
            failures.append(failure)

        _run_osv(conn, config)
        _print_db_summary(conn)
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:  # noqa: BLE001 - 清理阶段不掩盖原异常
                pass
        shutil.rmtree(tmpdir, ignore_errors=True)
        try:
            os.rmdir(TESTS_TMP)  # 仅当目录已空
        except OSError:
            pass
        print("[cleanup] 临时库与目录已删除：%s" % tmpdir)

    print("=" * 78)
    if failures:
        print("冒烟结果：FAILED（%d 项）" % len(failures))
        for failure in failures:
            print("  - %s" % failure)
        return 1
    print("冒烟结果：OK（必需来源全部连通；CNNVD 被拦截属预期）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
