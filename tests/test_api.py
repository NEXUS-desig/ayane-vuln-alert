"""Task 6: REST API (api.py), HTTP server (server.py) and app entrypoint tests."""

import dataclasses
import http.client
import json
import os
import shutil
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timedelta
from http.server import ThreadingHTTPServer
from unittest import mock
from urllib.parse import urlencode

import app as app_module
from vulnalert import api, db, merge, server, timeutil
from vulnalert.config import Config
from vulnalert.sources import mitre

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURES_DIR = os.path.join(PROJECT_ROOT, "tests", "fixtures")
TESTS_TMP = os.path.join(PROJECT_ROOT, "tests", "tmp")

EXPECTED_CSP = (
    "default-src 'self'; img-src 'self' data:; "
    "style-src 'self'; script-src 'self'"
)


def insert_dataset(conn):
    """Populate a small deterministic dataset through the real merge/store path."""
    merge.store_record(
        conn,
        {
            "uid": "CVE-2024-1234",
            "cve_id": "CVE-2024-1234",
            "title": "OpenSSL buffer overflow",
            "description": "A heap overflow in OpenSSL library",
            "severity": "HIGH",
            "cvss_score": 8.1,
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "cvss_version": "3.1",
            "cwe": ["CWE-79"],
            "affected": "OpenSSL 3.x",
            "references": [
                {"url": "https://example.com/advisory", "title": "Advisory"}
            ],
            "source": "nvd",
            "source_id": "CVE-2024-1234",
            "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-1234",
            "published_at": "2024-05-01T12:00:00Z",
            "modified_at": "2024-05-02T03:04:05Z",
            "aliases": ["GHSA-aaaa-bbbb"],
        },
    )
    merge.store_record(
        conn,
        {
            "uid": "CVE-2024-1234",
            "cve_id": "CVE-2024-1234",
            "source": "cisa-kev",
            "source_id": "CVE-2024-1234",
            "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            "in_kev": 1,
            "kev_date_added": "2024-05-03",
            "kev_due_date": "2024-05-24",
            "kev_action": "Apply mitigations",
        },
    )
    merge.store_record(
        conn,
        {
            "uid": "CVE-2024-0002",
            "cve_id": "CVE-2024-0002",
            "title": "Apache critical flaw",
            "description": "Critical remote code execution in Apache.",
            "severity": "CRITICAL",
            "cvss_score": 9.8,
            "source": "nvd",
            "source_id": "CVE-2024-0002",
            "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-0002",
            "published_at": "2024-01-10",
        },
    )
    merge.store_record(
        conn,
        {
            "uid": "CVE-2023-9999",
            "cve_id": "CVE-2023-9999",
            "title": "Old remote code execution",
            "description": "Legacy component issue.",
            "severity": "MEDIUM",
            "cvss_score": 5.0,
            "source": "github",
            "source_id": "GHSA-cccc-dddd",
            "url": "https://github.com/advisories/GHSA-cccc-dddd",
            "published_at": "2023-12-31T20:00:00Z",
        },
    )
    merge.store_record(
        conn,
        {
            "uid": "GHSA-zzzz-1111",
            "title": "OpenSSL denial of service",
            "description": "Denial of service in OpenSSL.",
            "severity": "LOW",
            "cvss_score": 3.1,
            "source": "github",
            "source_id": "GHSA-zzzz-1111",
            "url": "https://github.com/advisories/GHSA-zzzz-1111",
            "published_at": "2024-05-02T01:02:03Z",
        },
    )
    merge.store_record(
        conn,
        {
            "uid": "CVE-2024-5555",
            "cve_id": "CVE-2024-5555",
            "title": "Unknown severity issue",
            "description": "An issue with unknown impact.",
            "source": "mitre",
            "source_id": "CVE-2024-5555",
            "url": "https://www.cve.org/CVERecord?id=CVE-2024-5555",
            "published_at": "2024-06-01T00:00:00Z",
        },
    )
    merge.store_record(
        conn,
        {
            "uid": "CVE-2024-6666",
            "cve_id": "CVE-2024-6666",
            "title": "No date record",
            "description": "Record without publish date.",
            "severity": "LOW",
            "cvss_score": 2.0,
            "source": "osv",
            "source_id": "OSV-2024-6666",
        },
    )
    # 让 updated_desc 的排序有确定的第一名（其余记录为当前时间）。
    conn.execute(
        "UPDATE vulnerabilities SET updated_at = ? WHERE uid = ?",
        ("2099-12-31T23:59:59Z", "CVE-2023-9999"),
    )
    conn.commit()


class DbTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self._tmp.name, "vulns.db")
        self.conn = db.connect(self.db_path)
        db.init_db(self.conn)
        insert_dataset(self.conn)
        self.config = Config.load(self._tmp.name)
        self.config.db_path = self.db_path
        self.config.rate_limit_enabled = False
        self.config.sync_enabled = False

    def tearDown(self):
        self.conn.close()
        self._tmp.cleanup()


class SerializeRecordTest(unittest.TestCase):
    def test_adds_beijing_text_fields_and_preserves_iso(self):
        row = {
            "uid": "CVE-2024-0001",
            "published_at": "2024-05-01T12:00:00Z",
            "published_precision": "date",
            "modified_at": "2024-05-02T03:04:05Z",
            "kev_date_added": "2024-05-03T00:00:00Z",
            "kev_due_date": "2024-05-24T00:00:00Z",
            "updated_at": "2024-05-04T16:30:00Z",
        }
        out = api.serialize_record(row)
        self.assertEqual(out["published_at"], "2024-05-01T12:00:00Z")
        self.assertEqual(out["published_precision"], "date")
        # 日期精度（published_precision == "date"）不做 +8h 偏移。
        self.assertEqual(out["published_at_text"], "2024-05-01 00:00:00")
        self.assertEqual(out["modified_at_text"], "2024-05-02 11:04:05")
        # KEV 收录/期限为日期精度，固定 00:00:00。
        self.assertEqual(out["kev_date_added_text"], "2024-05-03 00:00:00")
        self.assertEqual(out["kev_due_date_text"], "2024-05-24 00:00:00")
        self.assertEqual(out["updated_at_text"], "2024-05-05 00:30:00")

    def test_date_precision_and_date_only_fields_use_midnight(self):
        out = api.serialize_record(
            {
                "uid": "CVE-2024-0002",
                "published_at": "2024-01-10T00:00:00Z",
                "published_precision": "date",
                "modified_at": "2024-01-11T12:00:00Z",
                "kev_date_added": "2024-01-12T00:00:00Z",
                "updated_at": "2024-01-13T00:00:00Z",
            }
        )
        self.assertEqual(out["published_at_text"], "2024-01-10 00:00:00")
        self.assertEqual(out["modified_at_text"], "2024-01-11 20:00:00")
        self.assertEqual(out["kev_date_added_text"], "2024-01-12 00:00:00")
        self.assertEqual(out["updated_at_text"], "2024-01-13 08:00:00")

    def test_raw_date_only_value_uses_midnight_for_any_field(self):
        out = api.serialize_record(
            {
                "uid": "CVE-2024-0003",
                "published_at": "2024-01-10",
                "published_precision": "second",
                "modified_at": "2024-01-11",
                "kev_date_added": "2024-01-12",
                "updated_at": "2024-01-13",
            }
        )
        self.assertEqual(out["published_at_text"], "2024-01-10 00:00:00")
        self.assertEqual(out["modified_at_text"], "2024-01-11 00:00:00")
        self.assertEqual(out["kev_date_added_text"], "2024-01-12 00:00:00")
        self.assertEqual(out["updated_at_text"], "2024-01-13 00:00:00")

    def test_null_and_missing_times_become_none(self):
        out = api.serialize_record(
            {
                "uid": "GHSA-x",
                "published_at": None,
                "modified_at": None,
                "kev_date_added": None,
                "updated_at": None,
            }
        )
        for key in (
            "published_at_text",
            "modified_at_text",
            "kev_date_added_text",
            "updated_at_text",
        ):
            self.assertIn(key, out)
            self.assertIsNone(out[key])

        empty = api.serialize_record({"uid": "GHSA-y"})
        for key in (
            "published_at_text",
            "modified_at_text",
            "kev_date_added_text",
            "updated_at_text",
        ):
            self.assertIsNone(empty[key])


class Log4ShellPublishedPrecisionTest(unittest.TestCase):
    """Log4Shell：KEV dateAdded（仅日期）不得覆盖 NVD 的秒级 published_at。"""

    def test_merged_record_keeps_nvd_seconds_and_formats_beijing(self):
        with tempfile.TemporaryDirectory() as tmp:
            conn = db.connect(os.path.join(tmp, "vulns.db"))
            try:
                db.init_db(conn)
                merge.store_record(
                    conn,
                    {
                        "uid": "CVE-2021-44228",
                        "cve_id": "CVE-2021-44228",
                        "source": "cisa-kev",
                        "source_id": "CVE-2021-44228",
                        "title": "Apache Log4j2 Remote Code Execution Vulnerability",
                        "description": "Apache Log4j2 JNDI features do not protect.",
                        "in_kev": True,
                        "kev_date_added": "2021-12-10",
                        "kev_due_date": "2021-12-24",
                        "published_at": "2021-12-10",
                        "published_precision": "date",
                    },
                )
                merge.store_record(
                    conn,
                    {
                        "uid": "CVE-2021-44228",
                        "cve_id": "CVE-2021-44228",
                        "source": "nvd",
                        "source_id": "CVE-2021-44228",
                        "title": "Apache Log4j2 JNDI features do not protect against attacker controlled LDAP",
                        "description": "Apache Log4j2 <=2.14.1 JNDI features ...",
                        "severity": "CRITICAL",
                        "cvss_score": 10.0,
                        "published_at": "2021-12-10T10:15:09Z",
                        "published_precision": "second",
                    },
                )
                rec = merge.get_record(conn, "CVE-2021-44228")
                self.assertEqual(rec["published_at"], "2021-12-10T10:15:09Z")
                self.assertEqual(rec["published_precision"], "second")
                out = api.serialize_record(rec)
                self.assertEqual(out["published_at_text"], "2021-12-10 18:15:09")
                # KEV 的收录日期仍单独保存为日期精度
                self.assertEqual(out["kev_date_added_text"], "2021-12-10 00:00:00")
                self.assertEqual(out["in_kev"], 1)
                # 过滤按真实 UTC 时间，而不是被 KEV 日期拉平到 00:00:00
                data = api.list_vulns(conn, {"q": "CVE-2021-44228"})
                self.assertEqual(data["items"][0]["published_at_text"], "2021-12-10 18:15:09")
            finally:
                conn.close()


class ListVulnsTest(DbTestCase):
    def _uids(self, params=None):
        data = api.list_vulns(self.conn, params or {})
        return [item["uid"] for item in data["items"]]

    def test_default_list_shape_and_sort(self):
        data = api.list_vulns(self.conn, {})
        self.assertEqual(data["total"], 6)
        self.assertEqual(data["page"], 1)
        self.assertEqual(data["page_size"], 20)
        self.assertEqual(data["total_pages"], 1)
        self.assertEqual(
            [item["uid"] for item in data["items"]],
            [
                "CVE-2024-5555",
                "GHSA-zzzz-1111",
                "CVE-2024-1234",
                "CVE-2024-0002",
                "CVE-2023-9999",
                "CVE-2024-6666",
            ],
        )
        first = data["items"][0]
        self.assertEqual(first["published_at_text"], "2024-06-01 08:00:00")
        self.assertIn("published_at", first)
        self.assertIn("published_precision", first)
        self.assertIn("sources", first)

    def test_published_asc_nulls_last(self):
        self.assertEqual(
            self._uids({"sort": ["published_asc"]}),
            [
                "CVE-2023-9999",
                "CVE-2024-0002",
                "CVE-2024-1234",
                "GHSA-zzzz-1111",
                "CVE-2024-5555",
                "CVE-2024-6666",
            ],
        )

    def test_score_desc_nulls_last(self):
        self.assertEqual(
            self._uids({"sort": ["score_desc"]}),
            [
                "CVE-2024-0002",
                "CVE-2024-1234",
                "CVE-2023-9999",
                "GHSA-zzzz-1111",
                "CVE-2024-6666",
                "CVE-2024-5555",
            ],
        )

    def test_updated_desc(self):
        uids = self._uids({"sort": ["updated_desc"]})
        self.assertEqual(uids[0], "CVE-2023-9999")
        self.assertEqual(len(uids), 6)

    def test_severity_multi_filter(self):
        data = api.list_vulns(self.conn, {"severity": ["HIGH,CRITICAL"]})
        self.assertEqual(data["total"], 2)
        self.assertEqual(
            {item["uid"] for item in data["items"]},
            {"CVE-2024-1234", "CVE-2024-0002"},
        )

    def test_kev_filter(self):
        self.assertEqual(self._uids({"kev": ["1"]}), ["CVE-2024-1234"])
        self.assertEqual(len(self._uids({"kev": ["0"]})), 6)

    def test_year_filter(self):
        data = api.list_vulns(self.conn, {"year": ["2024"]})
        self.assertEqual(data["total"], 4)
        self.assertEqual(
            {item["uid"] for item in data["items"]},
            {
                "CVE-2024-1234",
                "CVE-2024-0002",
                "GHSA-zzzz-1111",
                "CVE-2024-5555",
            },
        )

    def test_source_filter_uses_source_refs(self):
        self.assertEqual(
            self._uids({"source": ["cisa-kev"]}), ["CVE-2024-1234"]
        )
        github = api.list_vulns(self.conn, {"source": ["github"]})
        self.assertEqual(
            {item["uid"] for item in github["items"]},
            {"CVE-2023-9999", "GHSA-zzzz-1111"},
        )

    def test_source_filter_and_stats_ignore_rows_without_refs(self):
        # 直接写主表但不写 vuln_source_refs：不应出现在来源统计/筛选里。
        self.conn.execute(
            "INSERT INTO vulnerabilities (uid, cve_id, title, severity, source) "
            "VALUES (?, ?, ?, ?, ?)",
            ("CVE-2024-8888", "CVE-2024-8888", "manual row", "LOW", "manual"),
        )
        self.conn.commit()

        self.assertEqual(api.list_vulns(self.conn, {"source": ["manual"]})["total"], 0)
        cisa = api.list_vulns(self.conn, {"source": ["cisa-kev"]})
        self.assertEqual(cisa["total"], 1)
        self.assertEqual(cisa["items"][0]["uid"], "CVE-2024-1234")

        stats = api.get_stats(self.conn)
        count_map = {entry["source"]: entry["count"] for entry in stats["sources"]}
        self.assertNotIn("manual", count_map)
        self.assertEqual(
            count_map,
            {"nvd": 2, "github": 2, "cisa-kev": 1, "mitre": 1, "osv": 1},
        )

    def test_pagination(self):
        data = api.list_vulns(self.conn, {"page_size": ["2"], "page": ["2"]})
        self.assertEqual(data["total"], 6)
        self.assertEqual(data["page"], 2)
        self.assertEqual(data["page_size"], 2)
        self.assertEqual(data["total_pages"], 3)
        self.assertEqual(
            [item["uid"] for item in data["items"]],
            ["CVE-2024-1234", "CVE-2024-0002"],
        )
        page3 = api.list_vulns(self.conn, {"page_size": ["2"], "page": ["3"]})
        self.assertEqual(
            [item["uid"] for item in page3["items"]],
            ["CVE-2023-9999", "CVE-2024-6666"],
        )

    def test_page_size_clamped(self):
        big = api.list_vulns(self.conn, {"page_size": ["999"]})
        self.assertEqual(big["page_size"], 100)
        self.assertEqual(len(big["items"]), 6)
        small = api.list_vulns(self.conn, {"page_size": ["0"]})
        self.assertEqual(small["page_size"], 1)
        self.assertEqual(len(small["items"]), 1)
        self.assertEqual(small["total_pages"], 6)
        negative = api.list_vulns(self.conn, {"page_size": ["-5"]})
        self.assertEqual(negative["page_size"], 1)

    def test_q_exact_cve_and_openssl(self):
        cve = api.list_vulns(self.conn, {"q": ["CVE-2024-1"]})
        self.assertEqual(cve["total"], 1)
        self.assertEqual(cve["items"][0]["uid"], "CVE-2024-1234")

        exact = api.list_vulns(self.conn, {"q": ["CVE-2024-1234"]})
        self.assertEqual(exact["total"], 1)
        self.assertEqual(exact["items"][0]["uid"], "CVE-2024-1234")

        openssl = api.list_vulns(self.conn, {"q": ["openssl"]})
        self.assertEqual(openssl["total"], 2)
        self.assertEqual(
            {item["uid"] for item in openssl["items"]},
            {"CVE-2024-1234", "GHSA-zzzz-1111"},
        )

    def test_q_hyphenated_cwe_token(self):
        # Task 1 review: unquoted CWE-79 raised "no such column: 79".
        data = api.list_vulns(self.conn, {"q": ["CWE-79"]})
        self.assertEqual(data["total"], 1)
        self.assertEqual(data["items"][0]["uid"], "CVE-2024-1234")

    def test_malformed_q_never_raises(self):
        for q in ('"', "*** OR ( NEAR :", '""', "-", "foo:bar", "a" * 200):
            with self.subTest(q=q):
                data = api.list_vulns(self.conn, {"q": [q]})
                self.assertIn("items", data)
                self.assertIn("total", data)
        self.assertEqual(api.list_vulns(self.conn, {"q": [""]})["total"], 6)
        self.assertEqual(api.list_vulns(self.conn, {"q": ["   "]})["total"], 6)

    def test_q_too_long_raises(self):
        with self.assertRaises(ValueError):
            api.list_vulns(self.conn, {"q": ["x" * 201]})
        # 200 is the inclusive upper bound.
        data = api.list_vulns(self.conn, {"q": ["x" * 200]})
        self.assertEqual(data["total"], 0)

    def test_empty_filters_ignored(self):
        data = api.list_vulns(
            self.conn, {"q": [""], "severity": [""], "source": [""], "year": [""]}
        )
        self.assertEqual(data["total"], 6)

    def test_fts_missing_falls_back_to_like(self):
        self.conn.execute("DROP TABLE vulns_fts")
        self.conn.commit()
        data = api.list_vulns(self.conn, {"q": ["openssl"]})
        self.assertEqual(data["total"], 2)
        self.assertEqual(
            {item["uid"] for item in data["items"]},
            {"CVE-2024-1234", "GHSA-zzzz-1111"},
        )
        cve = api.list_vulns(self.conn, {"q": ["CVE-2024-1234"]})
        self.assertEqual(cve["total"], 1)

    def test_like_fallback_escapes_wildcards(self):
        merge.store_record(
            self.conn,
            {
                "uid": "CVE-2024-7777",
                "cve_id": "CVE-2024-7777",
                "title": "100% coverage_issue",
                "source": "nvd",
                "source_id": "CVE-2024-7777",
                "published_at": "2024-07-01T00:00:00Z",
            },
        )
        self.conn.execute("DROP TABLE vulns_fts")
        self.conn.commit()
        percent = api.list_vulns(self.conn, {"q": ["100%"]})
        self.assertEqual(percent["total"], 1)
        self.assertEqual(percent["items"][0]["uid"], "CVE-2024-7777")
        wildcard = api.list_vulns(self.conn, {"q": ["%"]})
        self.assertEqual(wildcard["total"], 1)
        underscore = api.list_vulns(self.conn, {"q": ["_"]})
        self.assertEqual(underscore["total"], 1)

    def test_invalid_params_raise_value_error(self):
        bad = [
            {"page": ["abc"]},
            {"page": ["0"]},
            {"page": ["-1"]},
            {"page": ["9" * 30]},
            {"page_size": ["abc"]},
            {"sort": ["evil;drop"]},
            {"sort": ["bogus"]},
            {"severity": ["BOGUS"]},
            {"severity": ["HIGH,NOPE"]},
            {"year": ["24"]},
            {"year": ["abcd"]},
            {"kev": ["maybe"]},
        ]
        for params in bad:
            with self.subTest(params=params):
                with self.assertRaises(ValueError):
                    api.list_vulns(self.conn, params)


class DetailStatsSourcesTest(DbTestCase):
    def test_detail_returns_full_structure(self):
        detail = api.get_detail(self.conn, self.config, "CVE-2024-1234")
        self.assertIsNotNone(detail)
        vuln = detail["vulnerability"]
        self.assertEqual(vuln["uid"], "CVE-2024-1234")
        self.assertEqual(vuln["source"], "nvd")
        self.assertEqual(vuln["severity"], "HIGH")
        self.assertEqual(vuln["cwe"], ["CWE-79"])
        self.assertEqual(
            vuln["published_at_text"], "2024-05-01 20:00:00"
        )
        self.assertEqual(vuln["modified_at_text"], "2024-05-02 11:04:05")
        self.assertEqual(vuln["kev_date_added_text"], "2024-05-03 00:00:00")
        self.assertRegex(
            vuln["updated_at_text"], r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$"
        )
        self.assertEqual(vuln["published_at"], "2024-05-01T12:00:00Z")
        self.assertIn("published_precision", vuln)
        self.assertTrue(vuln["in_kev"])

        sources = {entry["source"]: entry for entry in detail["sources"]}
        self.assertEqual(set(sources), {"nvd", "cisa-kev"})
        self.assertEqual(sources["nvd"]["source_id"], "CVE-2024-1234")
        self.assertEqual(
            sources["nvd"]["url"],
            "https://nvd.nist.gov/vuln/detail/CVE-2024-1234",
        )
        self.assertIn("GHSA-aaaa-bbbb", detail["aliases"])

    def test_detail_date_precision_record(self):
        detail = api.get_detail(self.conn, self.config, "CVE-2024-0002")
        vuln = detail["vulnerability"]
        self.assertEqual(vuln["published_at"], "2024-01-10T00:00:00Z")
        self.assertEqual(vuln["published_precision"], "date")
        # 日期精度不 +8h：固定 00:00:00。
        self.assertEqual(vuln["published_at_text"], "2024-01-10 00:00:00")

    def test_detail_alias_resolves_to_canonical(self):
        detail = api.get_detail(self.conn, self.config, "GHSA-aaaa-bbbb")
        self.assertIsNotNone(detail)
        self.assertEqual(detail["vulnerability"]["uid"], "CVE-2024-1234")

    def test_detail_missing_non_cve_returns_none(self):
        with mock.patch.object(api, "fetch_mitre_record") as fetch:
            self.assertIsNone(api.get_detail(self.conn, self.config, "NOSUCH-ID"))
            fetch.assert_not_called()
        self.assertIsNone(api.get_detail(self.conn, self.config, ""))
        self.assertIsNone(api.get_detail(self.conn, self.config, None))

    def test_detail_lowercase_cve_resolves_locally_without_fetch(self):
        with mock.patch.object(api, "fetch_mitre_record") as fetch:
            detail = api.get_detail(self.conn, self.config, "cve-2024-1234")
            fetch.assert_not_called()
        self.assertIsNotNone(detail)
        self.assertEqual(detail["vulnerability"]["uid"], "CVE-2024-1234")

    def test_detail_lazy_fetches_mitre_for_unknown_cve(self):
        with open(
            os.path.join(FIXTURES_DIR, "mitre_cve.json"), "r", encoding="utf-8"
        ) as fh:
            fixture = json.load(fh)
        record = mitre.parse_mitre(fixture)
        with mock.patch.object(
            api, "fetch_mitre_record", return_value=record
        ) as fetch:
            detail = api.get_detail(self.conn, self.config, "CVE-2024-3094")
        self.assertIsNotNone(detail)
        fetch.assert_called_once_with(self.config, "CVE-2024-3094")
        vuln = detail["vulnerability"]
        self.assertEqual(vuln["uid"], "CVE-2024-3094")
        self.assertEqual(vuln["severity"], "CRITICAL")
        self.assertEqual(vuln["published_at_text"], "2024-03-29 23:00:00")
        self.assertIn("mitre", [entry["source"] for entry in detail["sources"]])
        # Persisted: second lookup resolves from DB without fetching again.
        with mock.patch.object(api, "fetch_mitre_record") as fetch2:
            again = api.get_detail(self.conn, self.config, "CVE-2024-3094")
            fetch2.assert_not_called()
        self.assertEqual(again["vulnerability"]["uid"], "CVE-2024-3094")

    def test_detail_lazy_mitre_unavailable_or_failing(self):
        with mock.patch.object(api, "fetch_mitre_record", return_value=None):
            self.assertIsNone(
                api.get_detail(self.conn, self.config, "CVE-2099-99999")
            )
        with mock.patch.object(
            api, "fetch_mitre_record", side_effect=RuntimeError("network down")
        ):
            self.assertIsNone(
                api.get_detail(self.conn, self.config, "CVE-2099-99998")
            )

    def test_detail_store_failure_is_graceful(self):
        record = merge.make_record(
            uid="CVE-2099-11111", cve_id="CVE-2099-11111", source="mitre"
        )
        with mock.patch.object(api, "fetch_mitre_record", return_value=record):
            with mock.patch.object(
                api, "store_record", side_effect=RuntimeError("db locked")
            ):
                self.assertIsNone(
                    api.get_detail(self.conn, self.config, "CVE-2099-11111")
                )

    def test_stats_base(self):
        stats = api.get_stats(self.conn)
        self.assertEqual(stats["total"], 6)
        self.assertEqual(
            stats["severity_counts"],
            {
                "CRITICAL": 1,
                "HIGH": 1,
                "MEDIUM": 1,
                "LOW": 2,
                "NONE": 0,
                "UNKNOWN": 1,
            },
        )
        self.assertEqual(stats["kev_count"], 1)
        count_map = {entry["source"]: entry["count"] for entry in stats["sources"]}
        self.assertEqual(
            count_map,
            {"nvd": 2, "github": 2, "cisa-kev": 1, "mitre": 1, "osv": 1},
        )
        self.assertEqual(stats["last_sync"], [])

    def test_stats_today_count_uses_beijing_date(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "stats.db")
            conn = db.connect(path)
            try:
                db.init_db(conn)
                now_bj = datetime.now(timeutil.BEIJING)
                start_bj = now_bj.replace(
                    hour=0, minute=0, second=0, microsecond=0
                )
                end_bj = start_bj.replace(hour=23, minute=59, second=59)
                prev_bj = start_bj.replace(hour=12, minute=0, second=0).astimezone(
                    timeutil.UTC
                )
                start_utc = start_bj.astimezone(timeutil.UTC)
                end_utc = end_bj.astimezone(timeutil.UTC)
                # 今日（北京）内的两条：00:00:00 与 23:59:59。
                # 昨日（北京）12:00 一条。边界前 1 秒一条。
                stamps = [
                    ("CVE-2024-7001", start_utc),
                    ("CVE-2024-7002", end_utc),
                    ("CVE-2024-7003", prev_bj - timedelta(days=1)),
                ]
                for uid, ts in stamps:
                    merge.store_record(
                        conn,
                        {
                            "uid": uid,
                            "cve_id": uid,
                            "source": "nvd",
                            "source_id": uid,
                            "published_at": ts.strftime(timeutil.ISO_UTC_FORMAT),
                        },
                    )
                before_bj = start_bj - timedelta(seconds=1)
                merge.store_record(
                    conn,
                    {
                        "uid": "CVE-2024-7004",
                        "cve_id": "CVE-2024-7004",
                        "source": "nvd",
                        "source_id": "CVE-2024-7004",
                        "published_at": before_bj.astimezone(
                            timeutil.UTC
                        ).strftime(timeutil.ISO_UTC_FORMAT),
                    },
                )
                stats = api.get_stats(conn)
                self.assertEqual(stats["total"], 4)
                self.assertEqual(stats["today_count"], 2)
            finally:
                conn.close()

    def test_stats_last_sync_and_sources(self):
        self.conn.execute(
            "INSERT INTO sync_state (source, cursor, last_success_at, last_attempt_at, "
            "last_error, item_count) VALUES (?, ?, ?, ?, ?, ?)",
            ("nvd", "c1", "2024-06-01T00:00:00Z", "2024-06-01T00:05:00Z", None, 123),
        )
        self.conn.execute(
            "INSERT INTO sync_state (source, cursor, last_success_at, last_attempt_at, "
            "last_error, item_count) VALUES (?, ?, ?, ?, ?, ?)",
            (
                "kev",
                None,
                "2024-05-31T00:00:00Z",
                "2024-06-01T00:05:00Z",
                "timeout",
                0,
            ),
        )
        self.conn.commit()

        stats = api.get_stats(self.conn)
        last_sync = {entry["source"]: entry for entry in stats["last_sync"]}
        self.assertEqual(set(last_sync), {"nvd", "kev"})
        self.assertEqual(
            last_sync["nvd"],
            {
                "source": "nvd",
                "last_success_at": "2024-06-01T00:00:00Z",
                "last_error": None,
            },
        )
        self.assertEqual(last_sync["kev"]["last_error"], "timeout")

        sources = api.get_sources(self.conn)
        self.assertEqual([entry["source"] for entry in sources], ["kev", "nvd"])
        nvd = sources[1]
        self.assertEqual(
            set(nvd), {"source", "last_success_at", "last_error", "item_count"}
        )
        self.assertEqual(nvd["item_count"], 123)
        self.assertIsNone(nvd["last_error"])
        self.assertEqual(sources[0]["last_error"], "timeout")

    def test_get_sources_empty(self):
        self.assertEqual(api.get_sources(self.conn), [])


class ServerTestBase(DbTestCase):
    def setUp(self):
        super().setUp()
        os.makedirs(TESTS_TMP, exist_ok=True)
        self.web_dir = tempfile.mkdtemp(prefix="web-", dir=TESTS_TMP)
        with open(
            os.path.join(self.web_dir, "index.html"), "w", encoding="utf-8"
        ) as fh:
            fh.write("<!doctype html><html><body>test index</body></html>")
        with open(
            os.path.join(self.web_dir, "style.css"), "w", encoding="utf-8"
        ) as fh:
            fh.write("body { color: #111827; }")
        with open(
            os.path.join(self.web_dir, "app.js"), "w", encoding="utf-8"
        ) as fh:
            fh.write("console.log('ok');")
        self._extra = []
        self._base_httpd, self._base_thread = self._start_server(
            self.config, self.web_dir
        )
        self.port = self._base_httpd.server_address[1]

    def tearDown(self):
        self._stop_server(self._base_httpd, self._base_thread)
        for httpd, thread in self._extra:
            self._stop_server(httpd, thread)
        shutil.rmtree(self.web_dir, ignore_errors=True)
        try:
            os.rmdir(TESTS_TMP)
        except OSError:
            pass
        super().tearDown()

    def _start_server(self, config, web_dir, limiter=None):
        handler = server.make_handler(config, self.db_path, web_dir=web_dir)
        if limiter is not None:
            handler.limiter = limiter
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        thread = threading.Thread(
            target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        thread.start()
        return httpd, thread

    def _stop_server(self, httpd, thread):
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)

    def _request(self, path, headers=None, port=None):
        conn = http.client.HTTPConnection(
            "127.0.0.1", port or self.port, timeout=10
        )
        try:
            conn.request("GET", path, headers=headers or {})
            resp = conn.getresponse()
            body = resp.read()
            hdrs = {key.lower(): value for key, value in resp.getheaders()}
            return resp.status, hdrs, body
        finally:
            conn.close()

    def _request_json(self, path, headers=None, port=None):
        status, hdrs, body = self._request(path, headers=headers, port=port)
        try:
            data = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            data = None
        return status, hdrs, data

    def assert_security_headers(self, hdrs):
        self.assertEqual(hdrs.get("content-security-policy"), EXPECTED_CSP)
        self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
        self.assertEqual(hdrs.get("referrer-policy"), "no-referrer")
        self.assertEqual(hdrs.get("x-frame-options"), "SAMEORIGIN")


class HttpApiTest(ServerTestBase):
    def test_health_ok(self):
        status, hdrs, data = self._request_json("/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(data, {"status": "ok", "db_ok": True, "sources_ok": True})
        self.assertEqual(hdrs.get("content-type"), "application/json; charset=utf-8")
        self.assert_security_headers(hdrs)

    def test_health_sources_ok_false_on_sync_error(self):
        self.conn.execute(
            "INSERT INTO sync_state (source, last_error) VALUES (?, ?)",
            ("nvd", "boom"),
        )
        self.conn.commit()
        status, _hdrs, data = self._request_json("/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(data["status"], "ok")
        self.assertTrue(data["db_ok"])
        self.assertFalse(data["sources_ok"])

    def test_list_default_and_filters(self):
        status, hdrs, data = self._request_json("/api/vulnerabilities")
        self.assertEqual(status, 200)
        self.assertEqual(data["total"], 6)
        self.assertEqual(len(data["items"]), 6)
        self.assertEqual(data["page"], 1)
        self.assertEqual(data["page_size"], 20)
        self.assertEqual(data["total_pages"], 1)
        self.assert_security_headers(hdrs)

        query = urlencode(
            {"q": "openssl", "severity": "HIGH,LOW", "sort": "published_desc"}
        )
        status, _hdrs, data = self._request_json("/api/vulnerabilities?" + query)
        self.assertEqual(status, 200)
        self.assertEqual(data["total"], 2)
        self.assertEqual(
            {item["uid"] for item in data["items"]},
            {"CVE-2024-1234", "GHSA-zzzz-1111"},
        )

        status, _hdrs, data = self._request_json(
            "/api/vulnerabilities?page_size=2&page=2"
        )
        self.assertEqual(status, 200)
        self.assertEqual(data["page"], 2)
        self.assertEqual(data["total_pages"], 3)
        self.assertEqual(
            [item["uid"] for item in data["items"]],
            ["CVE-2024-1234", "CVE-2024-0002"],
        )

        status, _hdrs, data = self._request_json(
            "/api/vulnerabilities?"
            + urlencode({"severity": "CRITICAL", "kev": "1"})
        )
        self.assertEqual(status, 200)
        self.assertEqual(data["total"], 0)

    def test_list_invalid_params_return_400_json(self):
        cases = [
            "page=abc",
            "page=0",
            "page_size=abc",
            "sort=evil%3Bdrop",
            "severity=BOGUS",
            "year=abcd",
            "q=" + ("x" * 2000),
        ]
        for query in cases:
            with self.subTest(query=query[:40]):
                status, hdrs, data = self._request_json(
                    "/api/vulnerabilities?" + query
                )
                self.assertEqual(status, 400)
                self.assertEqual(
                    hdrs.get("content-type"),
                    "application/json; charset=utf-8",
                )
                self.assertIn("error", data)
                self.assert_security_headers(hdrs)
        status, _hdrs, data = self._request_json(
            "/api/vulnerabilities?q=" + ("x" * 201)
        )
        self.assertEqual(status, 400)
        self.assertEqual(data.get("error"), "invalid q")

    def test_list_malformed_q_returns_200(self):
        for raw_q in ('"', "*** OR ( NEAR :"):
            with self.subTest(raw_q=raw_q):
                status, _hdrs, data = self._request_json(
                    "/api/vulnerabilities?" + urlencode({"q": raw_q})
                )
                self.assertEqual(status, 200)
                self.assertIsInstance(data["items"], list)

    def test_detail_found_alias_and_missing(self):
        status, hdrs, data = self._request_json(
            "/api/vulnerabilities/CVE-2024-1234"
        )
        self.assertEqual(status, 200)
        self.assert_security_headers(hdrs)
        self.assertEqual(data["vulnerability"]["uid"], "CVE-2024-1234")
        self.assertEqual(
            data["vulnerability"]["published_at_text"], "2024-05-01 20:00:00"
        )
        self.assertIn("GHSA-aaaa-bbbb", data["aliases"])
        self.assertEqual(
            {entry["source"] for entry in data["sources"]},
            {"nvd", "cisa-kev"},
        )

        status, _hdrs, data = self._request_json(
            "/api/vulnerabilities/GHSA-aaaa-bbbb"
        )
        self.assertEqual(status, 200)
        self.assertEqual(data["vulnerability"]["uid"], "CVE-2024-1234")

        status, hdrs, data = self._request_json(
            "/api/vulnerabilities/NOSUCH-IDENT"
        )
        self.assertEqual(status, 404)
        self.assertIn("error", data)
        self.assert_security_headers(hdrs)

    def test_detail_lazy_mitre_over_http(self):
        with open(
            os.path.join(FIXTURES_DIR, "mitre_cve.json"), "r", encoding="utf-8"
        ) as fh:
            record = mitre.parse_mitre(json.load(fh))
        with mock.patch.object(
            api, "fetch_mitre_record", return_value=record
        ) as fetch:
            status, _hdrs, data = self._request_json(
                "/api/vulnerabilities/CVE-2024-3094"
            )
            self.assertEqual(status, 200)
            self.assertEqual(data["vulnerability"]["uid"], "CVE-2024-3094")
            self.assertEqual(
                data["vulnerability"]["published_at_text"],
                "2024-03-29 23:00:00",
            )
            status, _hdrs, _data = self._request_json(
                "/api/vulnerabilities/CVE-2024-3094"
            )
            self.assertEqual(status, 200)
        self.assertEqual(fetch.call_count, 1)

    def test_detail_lazy_mitre_not_found_404(self):
        with mock.patch.object(api, "fetch_mitre_record", return_value=None):
            status, _hdrs, data = self._request_json(
                "/api/vulnerabilities/CVE-2099-99999"
            )
        self.assertEqual(status, 404)
        self.assertIn("error", data)

    def test_stats_and_sources_endpoints(self):
        self.conn.execute(
            "INSERT INTO sync_state (source, last_success_at, last_error, item_count) "
            "VALUES (?, ?, ?, ?)",
            ("nvd", "2024-06-01T00:00:00Z", None, 42),
        )
        self.conn.execute(
            "INSERT INTO sync_state (source, last_success_at, last_error, item_count) "
            "VALUES (?, ?, ?, ?)",
            ("kev", None, "http 500", 0),
        )
        self.conn.commit()

        status, hdrs, stats = self._request_json("/api/stats")
        self.assertEqual(status, 200)
        self.assert_security_headers(hdrs)
        self.assertEqual(stats["total"], 6)
        self.assertEqual(stats["severity_counts"]["CRITICAL"], 1)
        self.assertEqual(stats["kev_count"], 1)
        self.assertIsInstance(stats["today_count"], int)
        self.assertIn("sources", stats)
        self.assertEqual(len(stats["last_sync"]), 2)

        status, hdrs, sources = self._request_json("/api/sources")
        self.assertEqual(status, 200)
        self.assert_security_headers(hdrs)
        self.assertEqual([entry["source"] for entry in sources], ["kev", "nvd"])
        self.assertEqual(sources[1]["item_count"], 42)

    def test_unknown_api_route_and_method(self):
        status, hdrs, data = self._request_json("/api/does-not-exist")
        self.assertEqual(status, 404)
        self.assertIn("error", data)
        self.assert_security_headers(hdrs)

        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request("POST", "/api/stats", body=b"{}")
            resp = conn.getresponse()
            body = resp.read()
            hdrs = {key.lower(): value for key, value in resp.getheaders()}
        finally:
            conn.close()
        self.assertEqual(resp.status, 405)
        self.assertIn("error", json.loads(body.decode("utf-8")))
        self.assert_security_headers(hdrs)

    def test_concurrent_list_requests(self):
        barrier = threading.Barrier(8)

        def worker(_index):
            barrier.wait(timeout=5)
            status, _hdrs, data = self._request_json(
                "/api/vulnerabilities?page_size=2&page=1"
            )
            return status, data

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(worker, range(8)))
        for status, data in results:
            self.assertEqual(status, 200)
            self.assertEqual(data["total"], 6)
            self.assertEqual(len(data["items"]), 2)

    def test_concurrent_reads_and_lazy_mitre_writes(self):
        new_ids = [f"CVE-2099-100{index}" for index in range(4)]
        fetched: list[str] = []
        fetched_lock = threading.Lock()

        def fake_fetch(config, cve_id):
            with fetched_lock:
                fetched.append(cve_id)
            time.sleep(0.02)
            return merge.make_record(
                uid=cve_id,
                cve_id=cve_id,
                title=f"Lazy {cve_id}",
                description="lazily loaded record",
                severity="HIGH",
                cvss_score=7.5,
                source="mitre",
                source_id=cve_id,
                url=f"https://www.cve.org/CVERecord?id={cve_id}",
                published_at="2024-01-01T00:00:00Z",
            )

        tasks = [
            ("detail", f"/api/vulnerabilities/{cve_id}") for cve_id in new_ids
        ]
        # 同一未知 CVE 的并发懒加载写（多个请求同时 fetch + merge 入库）。
        tasks.append(("detail", f"/api/vulnerabilities/{new_ids[0]}"))
        tasks.append(("detail", f"/api/vulnerabilities/{new_ids[0]}"))
        # 并发读：列表与已存在详情。
        tasks.append(("list", "/api/vulnerabilities?page_size=20&page=1"))
        tasks.append(("detail", "/api/vulnerabilities/CVE-2024-1234"))
        self.assertEqual(len(tasks), 8)
        barrier = threading.Barrier(len(tasks))

        def run_task(task):
            kind, path = task
            barrier.wait(timeout=10)
            status, _hdrs, data = self._request_json(path)
            return kind, path, status, data

        with mock.patch.object(
            api, "fetch_mitre_record", side_effect=fake_fetch
        ):
            with ThreadPoolExecutor(max_workers=len(tasks)) as pool:
                results = list(pool.map(run_task, tasks))

        for kind, path, status, data in results:
            self.assertEqual(
                status, 200, f"{kind} {path} returned {status}: {data}"
            )
            if kind == "detail":
                expected = path.rsplit("/", 1)[1]
                self.assertEqual(data["vulnerability"]["uid"], expected)
            else:
                self.assertGreaterEqual(data["total"], 6)
                self.assertIsInstance(data["items"], list)

        self.assertEqual(set(fetched), set(new_ids))
        for cve_id in new_ids:
            status, _hdrs, data = self._request_json(
                f"/api/vulnerabilities/{cve_id}"
            )
            self.assertEqual(status, 200)
            self.assertEqual(data["vulnerability"]["uid"], cve_id)
        status, _hdrs, data = self._request_json(
            "/api/vulnerabilities?page_size=1&page=1"
        )
        self.assertEqual(status, 200)
        self.assertEqual(data["total"], 6 + len(new_ids))


class StaticAndSecurityTest(ServerTestBase):
    def test_static_index_and_assets(self):
        status, hdrs, body = self._request("/")
        self.assertEqual(status, 200)
        self.assertEqual(hdrs.get("content-type"), "text/html; charset=utf-8")
        self.assertIn(b"test index", body)
        self.assert_security_headers(hdrs)

        status, hdrs, body = self._request("/index.html")
        self.assertEqual(status, 200)
        self.assertEqual(hdrs.get("content-type"), "text/html; charset=utf-8")

        status, hdrs, _body = self._request("/style.css")
        self.assertEqual(status, 200)
        self.assertTrue(hdrs.get("content-type", "").startswith("text/css"))
        self.assert_security_headers(hdrs)

        status, hdrs, _body = self._request("/app.js")
        self.assertEqual(status, 200)
        self.assertIn("javascript", hdrs.get("content-type", ""))
        self.assert_security_headers(hdrs)

        # 临时 web_dir 未放 favicon.ico：应按 JSON 404 返回。
        status, hdrs, data = self._request_json("/favicon.ico")
        self.assertEqual(status, 404)
        self.assertIn("error", data)
        self.assert_security_headers(hdrs)

    def test_string_and_missing_static_paths_do_not_leak(self):
        paths = [
            "/../app.py",
            "/..%2fapp.py",
            "/%2e%2e/app.py",
            "/..%2Fapp.py",
            "/..%5capp.py",
            "/web/../app.py",
            "/app.py",
            "/vulnalert/api.py",
            "/missing.js",
        ]
        for path in paths:
            with self.subTest(path=path):
                status, hdrs, body = self._request(path)
                self.assertIn(status, (400, 404))
                self.assert_security_headers(hdrs)
                self.assertNotIn(b"def ", body)
                self.assertNotIn(b"__main__", body)
                self.assertNotIn(b"ThreadingHTTPServer", body)

    def test_detail_uid_traversal_rejected(self):
        for path in (
            "/api/vulnerabilities/..%2f..%2fapp.py",
            "/api/vulnerabilities/%2e%2e",
            "/api/vulnerabilities/..%5capp.py",
        ):
            with self.subTest(path=path):
                status, hdrs, body = self._request(path)
                self.assertIn(status, (400, 404))
                self.assert_security_headers(hdrs)
                self.assertNotIn(b"__main__", body)

    def test_missing_web_dir_returns_404_json(self):
        config = dataclasses.replace(self.config, rate_limit_enabled=False)
        httpd, thread = self._start_server(
            config, os.path.join(self.web_dir, "does-not-exist")
        )
        self._extra.append((httpd, thread))
        port = httpd.server_address[1]
        status, hdrs, data = self._request_json("/", port=port)
        self.assertEqual(status, 404)
        self.assertIn("error", data)
        self.assert_security_headers(hdrs)


class RateLimitTest(ServerTestBase):
    def test_rate_limiter_unit(self):
        limiter = server.RateLimiter(limit=2, window=60)
        self.assertTrue(limiter.allow("1.2.3.4"))
        self.assertTrue(limiter.allow("1.2.3.4"))
        self.assertFalse(limiter.allow("1.2.3.4"))
        self.assertTrue(limiter.allow("5.6.7.8"))
        self.assertTrue(limiter.allow("5.6.7.8"))
        self.assertFalse(limiter.allow("5.6.7.8"))

    def test_rate_limiter_window_expires(self):
        limiter = server.RateLimiter(limit=1, window=0.05)
        self.assertTrue(limiter.allow("9.9.9.9"))
        self.assertFalse(limiter.allow("9.9.9.9"))
        time.sleep(0.1)
        self.assertTrue(limiter.allow("9.9.9.9"))

    def test_rate_limiter_sweeps_expired_buckets_for_all_ips(self):
        limiter = server.RateLimiter(limit=5, window=0.05)
        for index in range(50):
            self.assertTrue(limiter.allow(f"198.51.100.{index}"))
        self.assertEqual(len(limiter), 50)
        time.sleep(0.1)
        self.assertTrue(limiter.allow("203.0.113.1"))
        # 过期桶跨所有 IP 清理（而不是只清当前 IP / 每次请求重建字典）。
        self.assertEqual(len(limiter), 1)
        self.assertIn("203.0.113.1", limiter._hits)
        self.assertNotIn("198.51.100.0", limiter._hits)

    def test_rate_limiter_sweep_is_throttled_and_memory_bounded(self):
        limiter = server.RateLimiter(
            limit=5, window=60.0, sweep_interval=30.0, max_entries=3
        )
        self.assertTrue(limiter.allow("a"))
        self.assertTrue(limiter.allow("b"))
        self.assertTrue(limiter.allow("c"))
        self.assertEqual(len(limiter), 3)
        sweep_before = limiter._last_sweep
        # 达到上限后拒绝新 IP，且未到清理间隔不会每个请求都做全表扫描。
        self.assertFalse(limiter.allow("d"))
        self.assertEqual(len(limiter), 3)
        self.assertEqual(limiter._last_sweep, sweep_before)
        self.assertTrue(limiter.allow("a"))
        self.assertEqual(len(limiter), 3)

    def test_client_ip_rules(self):
        self.assertEqual(
            server.client_ip(("127.0.0.1", 1234), {"X-Forwarded-For": "9.9.9.9"}),
            "9.9.9.9",
        )
        self.assertEqual(
            server.client_ip(("::1", 1234), {"x-forwarded-for": "8.8.8.8, 10.0.0.1"}),
            "8.8.8.8",
        )
        self.assertEqual(
            server.client_ip(("127.0.0.1", 1234), {}), "127.0.0.1"
        )
        self.assertEqual(
            server.client_ip(
                ("203.0.113.5", 1234), {"X-Forwarded-For": "9.9.9.9"}
            ),
            "203.0.113.5",
        )
        self.assertEqual(
            server.client_ip(("::1", 1234), {"X-Forwarded-For": " 7.7.7.7 , 1.1.1.1"}),
            "7.7.7.7",
        )

    def test_http_429_when_enabled(self):
        config = dataclasses.replace(self.config, rate_limit_enabled=True)
        limiter = server.RateLimiter(limit=2, window=60)
        httpd, thread = self._start_server(config, self.web_dir, limiter=limiter)
        self._extra.append((httpd, thread))
        port = httpd.server_address[1]
        for _ in range(2):
            status, _hdrs, _data = self._request_json("/api/stats", port=port)
            self.assertEqual(status, 200)
        status, hdrs, data = self._request_json("/api/stats", port=port)
        self.assertEqual(status, 429)
        self.assertIn("error", data)
        self.assertEqual(hdrs.get("content-type"), "application/json; charset=utf-8")
        self.assert_security_headers(hdrs)
        # 静态资源不属于 API 限流范围。
        status, _hdrs, _body = self._request("/", port=port)
        self.assertEqual(status, 200)

    def test_http_xff_selects_client_for_loopback(self):
        config = dataclasses.replace(self.config, rate_limit_enabled=True)
        limiter = server.RateLimiter(limit=1, window=60)
        httpd, thread = self._start_server(config, self.web_dir, limiter=limiter)
        self._extra.append((httpd, thread))
        port = httpd.server_address[1]
        status, _hdrs, _data = self._request_json(
            "/api/health", headers={"X-Forwarded-For": "203.0.113.9, 10.0.0.1"}, port=port
        )
        self.assertEqual(status, 200)
        status, _hdrs, _data = self._request_json(
            "/api/health", headers={"X-Forwarded-For": "203.0.113.9"}, port=port
        )
        self.assertEqual(status, 429)
        status, _hdrs, _data = self._request_json(
            "/api/health", headers={"X-Forwarded-For": "203.0.113.10"}, port=port
        )
        self.assertEqual(status, 200)

    def test_disabled_rate_limit_does_not_reject(self):
        config = dataclasses.replace(self.config, rate_limit_enabled=False)
        limiter = server.RateLimiter(limit=1, window=60)
        httpd, thread = self._start_server(config, self.web_dir, limiter=limiter)
        self._extra.append((httpd, thread))
        port = httpd.server_address[1]
        for _ in range(3):
            status, _hdrs, _data = self._request_json("/api/stats", port=port)
            self.assertEqual(status, 200)
        self.assertTrue(limiter.allow("unused-ip"))


class AppMainTest(unittest.TestCase):
    def test_main_wires_config_db_and_server(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "nested", "vulns.db")
            config = Config(
                host="127.0.0.1",
                port=0,
                db_path=db_path,
                sync_enabled=False,
                rate_limit_enabled=False,
            )
            created = {}

            class FakeServer:
                def __init__(self, address, handler):
                    created["address"] = address
                    created["handler"] = handler
                    self.closed = False

                def serve_forever(self):
                    raise KeyboardInterrupt

                def server_close(self):
                    created["closed"] = True
                    self.closed = True

            with mock.patch.object(
                app_module.Config, "load", return_value=config
            ) as load, mock.patch.object(
                app_module, "ThreadingHTTPServer", FakeServer
            ), mock.patch.object(
                app_module,
                "make_handler",
                return_value=object(),
            ) as make_handler, mock.patch("sys.argv", ["app.py"]):
                app_module.main()

            load.assert_called_once_with()
            self.assertEqual(created["address"], ("127.0.0.1", 0))
            make_handler.assert_called_once()
            self.assertTrue(os.path.exists(db_path))
            self.assertTrue(created.get("closed"))
            conn = db.connect(db_path)
            try:
                tables = {
                    row[0]
                    for row in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    ).fetchall()
                }
            finally:
                conn.close()
            self.assertIn("vulnerabilities", tables)
            self.assertIn("sync_state", tables)

    def test_main_cli_flags_override_config_and_missing_sync_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "custom.db")
            config = Config(
                host="0.0.0.0",
                port=8100,
                db_path=os.path.join(tmp, "default.db"),
                sync_enabled=True,
                rate_limit_enabled=False,
            )
            created = {}

            class FakeServer:
                def __init__(self, address, handler):
                    created["address"] = address
                    created["handler"] = handler

                def serve_forever(self):
                    raise KeyboardInterrupt

                def server_close(self):
                    created["closed"] = True

            argv = [
                "app.py",
                "--host",
                "127.0.0.1",
                "--port",
                "9999",
                "--db",
                db_path,
            ]
            fake_sync = mock.MagicMock()
            fake_sync.start_scheduler.return_value = None
            with mock.patch.object(
                app_module.Config, "load", return_value=config
            ), mock.patch.object(
                app_module, "ThreadingHTTPServer", FakeServer
            ), mock.patch.object(
                app_module, "make_handler", return_value=object()
            ), mock.patch.dict(
                "sys.modules", {"vulnalert.sync": fake_sync}
            ), mock.patch("sys.argv", argv):
                app_module.main()

            self.assertEqual(created["address"], ("127.0.0.1", 9999))
            self.assertTrue(os.path.exists(db_path))
            fake_sync.start_scheduler.assert_called_once()
            args = fake_sync.start_scheduler.call_args.args
            self.assertIs(args[0], config)
            self.assertIsInstance(args[1], type(threading.Event()))
            event = args[1]
            self.assertTrue(event.is_set())

    def test_main_without_sync_module_still_starts(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "vulns.db")
            config = Config(
                host="127.0.0.1",
                port=0,
                db_path=db_path,
                sync_enabled=True,
                rate_limit_enabled=False,
            )
            created = {}

            class FakeServer:
                def __init__(self, address, handler):
                    created["address"] = address

                def serve_forever(self):
                    raise KeyboardInterrupt

                def server_close(self):
                    created["closed"] = True

            # 模拟 Task 5 尚未合入：vulnalert.sync 不存在。
            with mock.patch.object(
                app_module.Config, "load", return_value=config
            ), mock.patch.object(
                app_module, "ThreadingHTTPServer", FakeServer
            ), mock.patch.object(
                app_module, "make_handler", return_value=object()
            ), mock.patch.dict(
                "sys.modules", {"vulnalert.sync": None}
            ), mock.patch("sys.argv", ["app.py"]):
                app_module.main()

            self.assertEqual(created["address"], ("127.0.0.1", 0))
            self.assertTrue(created.get("closed"))


if __name__ == "__main__":
    unittest.main()
