import os
import sqlite3
import tempfile
import unittest

from vulnalert import db

EXPECTED_VULN_COLUMNS = [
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
]


def _insert_vuln(conn, uid="CVE-2024-0001", title="OpenSSL buffer overflow", description="A bug in OpenSSL."):
    conn.execute(
        """
        INSERT INTO vulnerabilities
            (uid, cve_id, title, description, severity, source, published_at, published_precision)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (uid, uid, title, description, "HIGH", "nvd", "2024-04-12T00:00:00Z", "second"),
    )
    conn.commit()


class DbTestBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self._tmp.name, "vulns.db")
        self.conn = db.connect(self.db_path)
        db.init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self._tmp.cleanup()


class ConnectTest(unittest.TestCase):
    def test_connect_creates_parent_dirs_and_configures_connection(self):
        with tempfile.TemporaryDirectory() as tmp:
            nested = os.path.join(tmp, "a", "b", "vulns.db")
            conn = db.connect(nested)
            try:
                self.assertEqual(conn.row_factory, sqlite3.Row)
                self.assertEqual(conn.execute("PRAGMA journal_mode").fetchone()[0].lower(), "wal")
                self.assertEqual(conn.execute("PRAGMA busy_timeout").fetchone()[0], 5000)
            finally:
                conn.close()
            self.assertTrue(os.path.exists(nested))

    def test_connect_accepts_pathlike(self):
        with tempfile.TemporaryDirectory() as tmp:
            from pathlib import Path

            conn = db.connect(Path(tmp) / "sub" / "x.db")
            try:
                self.assertEqual(conn.row_factory, sqlite3.Row)
            finally:
                conn.close()


class SchemaTest(DbTestBase):
    def _objects(self, kind):
        rows = self.conn.execute("SELECT name FROM sqlite_master WHERE type = ?", (kind,)).fetchall()
        return {row["name"] for row in rows}

    def test_required_tables_exist(self):
        tables = self._objects("table")
        for name in ("vulnerabilities", "vuln_source_refs", "vuln_aliases", "sync_state", "vulns_fts"):
            self.assertIn(name, tables)

    def test_vulnerabilities_columns(self):
        cols = [row["name"] for row in self.conn.execute("PRAGMA table_info(vulnerabilities)")]
        for name in EXPECTED_VULN_COLUMNS:
            self.assertIn(name, cols)
        self.assertEqual(set(cols), set(EXPECTED_VULN_COLUMNS))

    def test_in_kev_defaults(self):
        self.conn.execute("INSERT INTO vulnerabilities (uid) VALUES ('CVE-2024-9999')")
        row = self.conn.execute("SELECT in_kev, kev_ransomware FROM vulnerabilities WHERE uid='CVE-2024-9999'").fetchone()
        self.assertEqual(row["in_kev"], 0)
        self.assertEqual(row["kev_ransomware"], 0)

    def test_helper_tables_columns(self):
        refs = [row["name"] for row in self.conn.execute("PRAGMA table_info(vuln_source_refs)")]
        self.assertEqual(refs, ["uid", "source", "source_id", "url"])
        sync = [row["name"] for row in self.conn.execute("PRAGMA table_info(sync_state)")]
        self.assertEqual(
            sync,
            ["source", "cursor", "last_success_at", "last_attempt_at", "last_error", "item_count"],
        )
        aliases = [row["name"] for row in self.conn.execute("PRAGMA table_info(vuln_aliases)")]
        self.assertEqual(aliases, ["alias", "canonical_uid"])

    def test_fts_columns(self):
        cols = [row["name"] for row in self.conn.execute("PRAGMA table_info(vulns_fts)")]
        self.assertEqual(cols, ["cve_id", "title", "title_zh", "description", "description_zh", "cwe_text"])

    def test_indexes_exist(self):
        indexed_columns = set()
        for idx in self.conn.execute("PRAGMA index_list(vulnerabilities)").fetchall():
            for info in self.conn.execute(f"PRAGMA index_info('{idx['name']}')").fetchall():
                indexed_columns.add(info["name"])
        for name in ("published_at", "severity", "in_kev", "cve_id"):
            self.assertIn(name, indexed_columns)

    def test_init_db_is_idempotent(self):
        _insert_vuln(self.conn)
        db.init_db(self.conn)
        rows = self.conn.execute("SELECT COUNT(*) FROM vulnerabilities").fetchone()
        self.assertEqual(rows[0], 1)
        self.assertEqual(len(self._fts_matches("openssl")), 1)

    def _fts_matches(self, term):
        return self.conn.execute(
            "SELECT rowid, cve_id, title FROM vulns_fts WHERE vulns_fts MATCH ?", (term,)
        ).fetchall()


class ResolveUidTest(DbTestBase):
    def test_alias_and_canonical(self):
        self.conn.execute(
            "INSERT INTO vuln_aliases (alias, canonical_uid) VALUES (?, ?)", ("GHSA-x", "CVE-2024-1")
        )
        self.conn.commit()
        self.assertEqual(db.resolve_uid(self.conn, "GHSA-x"), "CVE-2024-1")
        self.assertEqual(db.resolve_uid(self.conn, "CVE-2024-1"), "CVE-2024-1")
        self.assertIsNone(db.resolve_uid(self.conn, "CVE-9999-999"))

    def test_canonical_without_alias_resolves_to_itself(self):
        _insert_vuln(self.conn, uid="CVE-2024-0002")
        self.assertEqual(db.resolve_uid(self.conn, "CVE-2024-0002"), "CVE-2024-0002")

    def test_alias_chain_is_followed(self):
        self.conn.executemany(
            "INSERT INTO vuln_aliases (alias, canonical_uid) VALUES (?, ?)",
            [("GHSA-y", "GHSA-x"), ("GHSA-x", "CVE-2024-1")],
        )
        self.conn.commit()
        self.assertEqual(db.resolve_uid(self.conn, "GHSA-y"), "CVE-2024-1")

    def test_alias_cycle_does_not_hang(self):
        self.conn.executemany(
            "INSERT INTO vuln_aliases (alias, canonical_uid) VALUES (?, ?)",
            [("A", "B"), ("B", "A")],
        )
        self.conn.commit()
        self.assertIsNone(db.resolve_uid(self.conn, "A"))


class FtsTest(DbTestBase):
    def _matches(self, term):
        return self.conn.execute(
            "SELECT rowid, cve_id, title FROM vulns_fts WHERE vulns_fts MATCH ?", (term,)
        ).fetchall()

    def test_insert_is_searchable_and_delete_removes_it(self):
        _insert_vuln(self.conn, uid="CVE-2024-1000", title="OpenSSL buffer overflow")
        rows = self._matches("openssl")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["cve_id"], "CVE-2024-1000")
        rowid = rows[0]["rowid"]
        joined = self.conn.execute(
            "SELECT v.uid FROM vulnerabilities v JOIN vulns_fts f ON v.rowid = f.rowid WHERE f.rowid = ?",
            (rowid,),
        ).fetchone()
        self.assertEqual(joined["uid"], "CVE-2024-1000")

        self.conn.execute("DELETE FROM vulnerabilities WHERE uid = 'CVE-2024-1000'")
        self.conn.commit()
        self.assertEqual(len(self._matches("openssl")), 0)

    def test_update_replaces_fts_row(self):
        _insert_vuln(self.conn, uid="CVE-2024-1001", title="openssl bug", description="nothing")
        self.assertEqual(len(self._matches("openssl")), 1)
        self.conn.execute("UPDATE vulnerabilities SET title = 'zlib bug', description = 'zlib' WHERE uid = 'CVE-2024-1001'")
        self.conn.commit()
        self.assertEqual(len(self._matches("openssl")), 0)
        self.assertEqual(len(self._matches("zlib")), 1)

    def test_upsert_on_conflict_updates_fts(self):
        _insert_vuln(self.conn, uid="CVE-2024-1002", title="openssl bug", description="alpha")
        self.conn.execute(
            """
            INSERT INTO vulnerabilities (uid, cve_id, title, description, severity, source, published_at, published_precision)
            VALUES ('CVE-2024-1002', 'CVE-2024-1002', 'curl bug', 'beta', 'LOW', 'nvd', '2024-04-12T00:00:00Z', 'second')
            ON CONFLICT(uid) DO UPDATE SET title = excluded.title, description = excluded.description
            """
        )
        self.conn.commit()
        self.assertEqual(len(self._matches("openssl")), 0)
        self.assertEqual(len(self._matches("curl")), 1)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM vulnerabilities").fetchone()[0], 1)

    def test_replace_does_not_leave_stale_fts_rows(self):
        _insert_vuln(self.conn, uid="CVE-2024-1003", title="openssl bug", description="alpha")
        self.conn.execute(
            """
            INSERT OR REPLACE INTO vulnerabilities
                (uid, cve_id, title, description, severity, source, published_at, published_precision)
            VALUES ('CVE-2024-1003', 'CVE-2024-1003', 'nginx bug', 'gamma', 'LOW', 'nvd', '2024-04-12T00:00:00Z', 'second')
            """
        )
        self.conn.commit()
        self.assertEqual(len(self._matches("openssl")), 0)
        self.assertEqual(len(self._matches("nginx")), 1)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM vulns_fts").fetchone()[0], 1)

    def test_chinese_title_is_searchable(self):
        _insert_vuln(self.conn, uid="CVE-2024-1004", title="openssl bug")
        self.conn.execute("UPDATE vulnerabilities SET title_zh = '缓冲区溢出' WHERE uid = 'CVE-2024-1004'")
        self.conn.commit()
        self.assertEqual(len(self._matches("缓冲区溢出")), 1)

    def test_cwe_text_is_searchable(self):
        _insert_vuln(self.conn, uid="CVE-2024-1005", title="some bug")
        self.conn.execute(
            "UPDATE vulnerabilities SET cwe_json = '[\"CWE-79\"]' WHERE uid = 'CVE-2024-1005'"
        )
        self.conn.commit()
        self.assertEqual(len(self._matches('"CWE-79"')), 1)

    def test_rebuild_fts(self):
        _insert_vuln(self.conn, uid="CVE-2024-1006", title="OpenSSL bug")
        self.conn.execute("DELETE FROM vulns_fts")
        self.conn.commit()
        self.assertEqual(len(self._matches("openssl")), 0)
        db.rebuild_fts(self.conn)
        self.assertEqual(len(self._matches("openssl")), 1)


if __name__ == "__main__":
    unittest.main()
