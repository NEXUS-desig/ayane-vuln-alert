"""SQLite 连接、表结构与 FTS5 全文检索维护。"""

from __future__ import annotations

import os
import sqlite3

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS vulnerabilities (
    uid TEXT PRIMARY KEY,
    cve_id TEXT,
    title TEXT,
    title_zh TEXT,
    description TEXT,
    description_zh TEXT,
    severity TEXT,
    cvss_score REAL,
    cvss_vector TEXT,
    cvss_version TEXT,
    cwe_json TEXT,
    affected TEXT,
    references_json TEXT,
    source TEXT,
    sources_json TEXT,
    published_at TEXT,
    published_precision TEXT,
    modified_at TEXT,
    in_kev INTEGER DEFAULT 0,
    kev_date_added TEXT,
    kev_due_date TEXT,
    kev_ransomware INTEGER DEFAULT 0,
    kev_action TEXT,
    created_at TEXT,
    updated_at TEXT
);

CREATE TABLE IF NOT EXISTS vuln_source_refs (
    uid TEXT,
    source TEXT,
    source_id TEXT,
    url TEXT,
    PRIMARY KEY (uid, source)
);

CREATE TABLE IF NOT EXISTS vuln_aliases (
    alias TEXT PRIMARY KEY,
    canonical_uid TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sync_state (
    source TEXT PRIMARY KEY,
    cursor TEXT,
    last_success_at TEXT,
    last_attempt_at TEXT,
    last_error TEXT,
    item_count INTEGER
);

CREATE INDEX IF NOT EXISTS idx_vulns_published_at ON vulnerabilities(published_at DESC);
CREATE INDEX IF NOT EXISTS idx_vulns_updated_at ON vulnerabilities(updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_vulns_cvss_score ON vulnerabilities(cvss_score DESC);
-- 复合索引：让列表默认排序 / 按更新时间 / 按分数排序完全走索引，避免全表排序。
CREATE INDEX IF NOT EXISTS idx_vulns_pub_uid ON vulnerabilities(published_at DESC, uid ASC);
CREATE INDEX IF NOT EXISTS idx_vulns_updated_uid ON vulnerabilities(updated_at DESC, uid ASC);
CREATE INDEX IF NOT EXISTS idx_vulns_score_pub_uid
    ON vulnerabilities(cvss_score DESC, published_at DESC, uid ASC);
CREATE INDEX IF NOT EXISTS idx_vulns_severity ON vulnerabilities(severity);
CREATE INDEX IF NOT EXISTS idx_vulns_in_kev ON vulnerabilities(in_kev);
CREATE INDEX IF NOT EXISTS idx_vulns_cve_id ON vulnerabilities(cve_id);
CREATE INDEX IF NOT EXISTS idx_source_refs_source ON vuln_source_refs(source);
CREATE INDEX IF NOT EXISTS idx_vuln_aliases_canonical ON vuln_aliases(canonical_uid);

CREATE VIRTUAL TABLE IF NOT EXISTS vulns_fts USING fts5(
    cve_id,
    title,
    title_zh,
    description,
    description_zh,
    cwe_text
);

CREATE TRIGGER IF NOT EXISTS vulns_fts_ai AFTER INSERT ON vulnerabilities BEGIN
    INSERT INTO vulns_fts (rowid, cve_id, title, title_zh, description, description_zh, cwe_text)
    VALUES (
        new.rowid,
        new.cve_id,
        new.title,
        new.title_zh,
        new.description,
        new.description_zh,
        COALESCE(new.cwe_json, '')
    );
END;

CREATE TRIGGER IF NOT EXISTS vulns_fts_ad AFTER DELETE ON vulnerabilities BEGIN
    DELETE FROM vulns_fts WHERE rowid = old.rowid;
END;

CREATE TRIGGER IF NOT EXISTS vulns_fts_au AFTER UPDATE ON vulnerabilities BEGIN
    DELETE FROM vulns_fts WHERE rowid = old.rowid;
    INSERT INTO vulns_fts (rowid, cve_id, title, title_zh, description, description_zh, cwe_text)
    VALUES (
        new.rowid,
        new.cve_id,
        new.title,
        new.title_zh,
        new.description,
        new.description_zh,
        COALESCE(new.cwe_json, '')
    );
END;
"""


def connect(db_path: str | os.PathLike[str]) -> sqlite3.Connection:
    """打开 SQLite 连接：自动建目录、Row 工厂、WAL、5 秒忙等待。"""
    path = os.fspath(db_path)
    if path != ":memory:" and not path.startswith("file:"):
        parent = os.path.dirname(os.path.abspath(path))
        if parent:
            os.makedirs(parent, exist_ok=True)

    conn = sqlite3.connect(path, timeout=5.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 5000")
    conn.execute("PRAGMA journal_mode = WAL")
    # WAL 下 NORMAL 已足够安全（断电最多丢最后一个未 checkpoint 的事务），
    # 同时避免每次提交都 fsync，显著提升批量写入吞吐。
    conn.execute("PRAGMA synchronous = NORMAL")
    # 让 INSERT OR REPLACE 删除旧行时也触发 AFTER DELETE 触发器，避免 FTS 残留。
    conn.execute("PRAGMA recursive_triggers = ON")
    return conn


def init_db(conn: sqlite3.Connection) -> None:
    """创建全部表、索引、FTS5 虚表与触发器（幂等）。"""
    conn.executescript(SCHEMA_SQL)
    conn.commit()


def rebuild_fts(conn: sqlite3.Connection) -> None:
    """按主表全量重建 FTS 索引。"""
    conn.execute("DELETE FROM vulns_fts")
    conn.execute(
        """
        INSERT INTO vulns_fts (rowid, cve_id, title, title_zh, description, description_zh, cwe_text)
        SELECT rowid, cve_id, title, title_zh, description, description_zh, COALESCE(cwe_json, '')
        FROM vulnerabilities
        """
    )
    conn.commit()


def resolve_uid(conn: sqlite3.Connection, uid: str | None) -> str | None:
    """把别名解析为规范 uid；未知 uid 返回 None。

    跟随 ``vuln_aliases`` 链（带环检测）。规范 uid 若在主表存在，或作为
    某个别名的 canonical_uid 存在，则返回自身。
    """
    if not uid:
        return None
    current = uid
    seen: set[str] = set()
    followed = False
    while True:
        if current in seen:
            return None
        seen.add(current)
        row = conn.execute(
            "SELECT canonical_uid FROM vuln_aliases WHERE alias = ?", (current,)
        ).fetchone()
        if row is None:
            break
        target = row[0]
        if not target or target == current:
            break
        followed = True
        current = target

    if followed:
        return current

    exists = conn.execute(
        "SELECT 1 FROM vulnerabilities WHERE uid = ? LIMIT 1", (current,)
    ).fetchone()
    if exists is not None:
        return current
    is_canonical = conn.execute(
        "SELECT 1 FROM vuln_aliases WHERE canonical_uid = ? LIMIT 1", (current,)
    ).fetchone()
    if is_canonical is not None:
        return current
    return None
