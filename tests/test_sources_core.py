"""Task 3 测试：HttpClient、来源基类/注册表、NVD / CISA KEV / MITRE 适配器。"""

import io
import json
import os
import tempfile
import unittest
import urllib.error
from datetime import datetime, timedelta, timezone
from email.message import Message
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

from vulnalert import http_client
from vulnalert.config import Config
from vulnalert.http_client import HttpClient, HttpError
from vulnalert.sources import SOURCE_REGISTRY, SOURCE_SPECS, get_source_class
from vulnalert.sources.base import (
    BaseSource,
    RateLimited,
    SourceError,
    SourceUnavailable,
    to_source_error,
)
from vulnalert.sources.kev import KevSource, parse_kev
from vulnalert.sources.mitre import fetch_mitre_record, parse_mitre
from vulnalert.sources.nvd import (
    FLOOR_TIME,
    NvdSource,
    iter_full_sync_windows,
    parse_nvd_page,
)

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
KEV_FEED_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL_PREFIX = "https://services.nvd.nist.gov/rest/json/cves/2.0?"
MITRE_URL_PREFIX = "https://cveawg.mitre.org/api/cve/"


def load_fixture(name):
    with open(os.path.join(FIXTURES, name), "r", encoding="utf-8") as fh:
        return json.load(fh)


class _FakeResponse:
    """模拟 urlopen 返回的上下文管理器。"""

    def __init__(self, payload=b""):
        self._payload = payload
        self._pos = 0

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, size=-1):
        if size is None or size < 0:
            data = self._payload[self._pos:]
            self._pos = len(self._payload)
            return data
        data = self._payload[self._pos:self._pos + size]
        self._pos += len(data)
        return data


class _FakeJsonClient:
    """按顺序返回预设响应（或抛出预设异常）的假 HttpClient。"""

    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def get_json(self, url, headers=None, timeout=None):
        self.calls.append({"url": url, "headers": headers, "timeout": timeout})
        if not self.responses:
            raise AssertionError("unexpected extra HTTP request")
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def _nvd_item(cve_id, last_modified, published="2024-01-01T00:00:00.000"):
    return {
        "cve": {
            "id": cve_id,
            "published": published,
            "lastModified": last_modified,
            "descriptions": [{"lang": "en", "value": "Vulnerability %s." % cve_id}],
        }
    }


def _nvd_query(call):
    return parse_qs(urlparse(call["url"]).query)


def _parse_nvd_time_param(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


class NvdParseTest(unittest.TestCase):
    def setUp(self):
        self.records = parse_nvd_page(load_fixture("nvd_page.json"))
        self.by_uid = {rec["uid"]: rec for rec in self.records}

    def test_returns_valid_records_and_skips_broken_items(self):
        self.assertEqual(len(self.records), 2)
        self.assertEqual(set(self.by_uid), {"CVE-2024-3094", "CVE-2024-0002"})
        self.assertEqual(
            parse_nvd_page(
                {
                    "vulnerabilities": [
                        {},
                        {"cve": {}},
                        "not-a-dict",
                        {"cve": {"id": ""}},
                        {"cve": {"id": "CVE-2024-1111"}},
                    ]
                }
            )[0]["uid"],
            "CVE-2024-1111",
        )
        self.assertEqual(parse_nvd_page({"vulnerabilities": [{}, {"cve": {}}]}), [])
        self.assertEqual(parse_nvd_page({}), [])
        self.assertEqual(parse_nvd_page(None), [])

    def test_cve_2024_3094_full_fields(self):
        rec = self.by_uid["CVE-2024-3094"]
        self.assertEqual(rec["uid"], "CVE-2024-3094")
        self.assertEqual(rec["cve_id"], "CVE-2024-3094")
        self.assertEqual(rec["source"], "nvd")
        self.assertEqual(rec["source_id"], "CVE-2024-3094")
        self.assertEqual(
            rec["url"], "https://nvd.nist.gov/vuln/detail/CVE-2024-3094"
        )
        self.assertEqual(
            rec["title"],
            'A backdoor was introduced in the "xz" &amp; liblzma &lt; 5.6.1.',
        )
        # 选英文描述，引号与 HTML 实体保留原文
        self.assertEqual(
            rec["description"],
            'A backdoor was introduced in the "xz" &amp; liblzma &lt; 5.6.1. '
            "The malicious code could allow remote attackers to compromise SSH authentication.",
        )
        self.assertEqual(rec["severity"], "CRITICAL")
        self.assertEqual(rec["cvss_score"], 10.0)
        self.assertEqual(
            rec["cvss_vector"], "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
        )
        self.assertEqual(rec["cvss_version"], "3.1")
        self.assertEqual(rec["cwe"], ["CWE-506", "CWE-94"])
        self.assertEqual(
            rec["affected"],
            "cpe:2.3:a:tukaani:xz:5.6.0:*:*:*:*:*:*:*\n"
            "cpe:2.3:a:tukaani:xz:5.6.1:*:*:*:*:*:*:*",
        )
        self.assertNotIn("linux_kernel", rec["affected"])
        self.assertEqual(rec["published_at"], "2024-03-29T15:00:00Z")
        self.assertEqual(rec["published_precision"], "second")
        self.assertEqual(rec["modified_at"], "2024-04-12T10:20:30Z")
        self.assertEqual(rec["in_kev"], 0)
        self.assertEqual(rec["aliases"], [])
        self.assertEqual(
            [ref["url"] for ref in rec["references"]],
            [
                "https://www.openwall.com/lists/oss-security/2024/03/29/4",
                "https://tukaani.org/xz-backdoor/",
            ],
        )
        self.assertEqual(rec["references"][0]["title"], "Mailing List")

    def test_missing_metrics_gives_unknown_and_preserves_entities(self):
        rec = self.by_uid["CVE-2024-0002"]
        self.assertEqual(rec["severity"], "UNKNOWN")
        self.assertIsNone(rec["cvss_score"])
        self.assertIsNone(rec["cvss_vector"])
        self.assertIsNone(rec["cvss_version"])
        self.assertEqual(
            rec["description"],
            'An issue in "Widget" &amp; Co allows &lt;b&gt;test&lt;/b&gt;.',
        )
        self.assertEqual(rec["published_at"], "2024-01-05T08:09:10Z")
        self.assertEqual(rec["published_precision"], "second")
        self.assertEqual(rec["modified_at"], "2024-02-01T00:00:00Z")
        self.assertEqual(rec["cwe"], [])
        self.assertEqual(rec["references"], [])

    def test_cvss_v2_severity_follows_unified_score_bands(self):
        page = {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-1999-0095",
                        "published": "1999-01-01T00:00:00.000",
                        "lastModified": "2024-01-01T00:00:00.000",
                        "descriptions": [{"lang": "en", "value": "Legacy issue."}],
                        "metrics": {
                            "cvssMetricV2": [
                                {
                                    "source": "nvd@nist.gov",
                                    "type": "Primary",
                                    "cvssData": {
                                        "version": "2.0",
                                        "vectorString": "AV:N/AC:L/Au:N/C:C/I:C/A:C",
                                        "baseScore": 10.0,
                                    },
                                    "baseSeverity": "HIGH",
                                }
                            ]
                        },
                    }
                }
            ]
        }
        rec = parse_nvd_page(page)[0]
        self.assertEqual(rec["severity"], "CRITICAL")
        self.assertEqual(rec["cvss_score"], 10.0)
        self.assertEqual(rec["cvss_version"], "2.0")
        self.assertEqual(rec["cvss_vector"], "AV:N/AC:L/Au:N/C:C/I:C/A:C")

    def test_cpe_summary_capped_at_20_with_ellipsis(self):
        rec = self.by_uid["CVE-2024-0002"]
        lines = rec["affected"].splitlines()
        self.assertEqual(len(lines), 21)
        self.assertEqual(lines[0], "cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*")
        self.assertEqual(lines[19], "cpe:2.3:a:acme:widget:20.0:*:*:*:*:*:*:*")
        self.assertEqual(lines[20], "…")
        self.assertNotIn("widget:21.0", rec["affected"])
        self.assertNotIn("widget:22.0", rec["affected"])


class KevParseTest(unittest.TestCase):
    def test_parse_kev_maps_all_fields(self):
        records = parse_kev(load_fixture("kev_feed.json"))
        self.assertEqual(len(records), 2)
        first, second = records

        self.assertEqual(first["uid"], "CVE-2024-3094")
        self.assertEqual(first["cve_id"], "CVE-2024-3094")
        self.assertEqual(first["source"], "cisa-kev")
        self.assertEqual(first["source_id"], "CVE-2024-3094")
        self.assertEqual(first["in_kev"], 1)
        self.assertEqual(first["published_at"], "2024-04-12T00:00:00Z")
        self.assertEqual(first["published_precision"], "date")
        self.assertEqual(first["title"], "Tukaani XZ Utils XZ Utils Backdoor")
        self.assertEqual(
            first["description"],
            "XZ Utils contains a backdoor in the liblzma library that may allow "
            "a malicious actor to gain unauthorized access.",
        )
        self.assertEqual(
            first["kev_action"],
            "Apply mitigations per vendor instructions or discontinue use of the "
            "product if mitigations are unavailable.",
        )
        self.assertEqual(first["kev_date_added"], "2024-04-12T00:00:00Z")
        self.assertEqual(first["kev_due_date"], "2024-04-29T00:00:00Z")
        self.assertEqual(first["kev_ransomware"], 0)
        self.assertEqual(first["severity"], "UNKNOWN")
        self.assertEqual(first["cwe"], ["CWE-506"])

        self.assertEqual(second["uid"], "CVE-2023-4863")
        self.assertEqual(second["kev_ransomware"], 1)
        self.assertEqual(second["published_at"], "2023-09-12T00:00:00Z")
        self.assertEqual(second["published_precision"], "date")
        self.assertEqual(second["title"], "Google Chrome Heap buffer overflow in libwebp")

    def test_parse_kev_defensive(self):
        self.assertEqual(parse_kev({"vulnerabilities": [{}, {"cveID": ""}]}), [])
        self.assertEqual(parse_kev({}), [])
        self.assertEqual(parse_kev(None), [])


class MitreParseTest(unittest.TestCase):
    def test_parse_mitre_extracts_fields(self):
        rec = parse_mitre(load_fixture("mitre_cve.json"))
        self.assertEqual(rec["uid"], "CVE-2024-3094")
        self.assertEqual(rec["cve_id"], "CVE-2024-3094")
        self.assertEqual(rec["source"], "mitre")
        self.assertEqual(rec["source_id"], "CVE-2024-3094")
        self.assertEqual(
            rec["url"], "https://www.cve.org/CVERecord?id=CVE-2024-3094"
        )
        self.assertEqual(
            rec["description"],
            'A backdoor was introduced in the "xz" &amp; liblzma packages.',
        )
        self.assertEqual(
            rec["title"],
            'A backdoor was introduced in the "xz" &amp; liblzma packages.',
        )
        self.assertEqual(rec["severity"], "CRITICAL")
        self.assertEqual(rec["cvss_score"], 10.0)
        self.assertEqual(
            rec["cvss_vector"], "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
        )
        self.assertEqual(rec["cvss_version"], "3.1")
        self.assertEqual(rec["cwe"], ["CWE-506"])
        self.assertEqual(rec["published_at"], "2024-03-29T15:00:00Z")
        self.assertEqual(rec["published_precision"], "second")
        self.assertEqual(rec["modified_at"], "2024-04-12T10:20:30Z")
        self.assertEqual(
            [ref["url"] for ref in rec["references"]],
            [
                "https://www.openwall.com/lists/oss-security/2024/03/29/4",
                "https://tukaani.org/xz-backdoor/",
            ],
        )
        self.assertEqual(rec["references"][0]["title"], "oss-security")

    def test_parse_mitre_cvss_v2_uses_unified_severity(self):
        data = {
            "cveMetadata": {
                "cveId": "CVE-2020-0001",
                "datePublished": "2020-01-01T00:00:00Z",
            },
            "containers": {
                "cna": {
                    "descriptions": [{"lang": "en", "value": "Legacy issue."}],
                    "metrics": [
                        {
                            "cvssV2_0": {
                                "version": "2.0",
                                "vectorString": "AV:N/AC:L/Au:N/C:C/I:C/A:C",
                                "baseScore": 10.0,
                                "baseSeverity": "HIGH",
                            }
                        }
                    ],
                }
            },
        }
        rec = parse_mitre(data)
        self.assertEqual(rec["severity"], "CRITICAL")
        self.assertEqual(rec["cvss_score"], 10.0)
        self.assertEqual(rec["cvss_version"], "2.0")

    def test_parse_mitre_missing_metrics_and_empty_input(self):
        rec = parse_mitre(
            {
                "cveMetadata": {
                    "cveId": "CVE-2024-9999",
                    "datePublished": "2024-05-01T00:00:00Z",
                },
                "containers": {
                    "cna": {
                        "descriptions": [
                            {"lang": "en", "value": "Test vulnerability."}
                        ]
                    }
                },
            }
        )
        self.assertEqual(rec["uid"], "CVE-2024-9999")
        self.assertEqual(rec["severity"], "UNKNOWN")
        self.assertIsNone(rec["cvss_score"])
        self.assertEqual(rec["cwe"], [])
        self.assertEqual(rec["references"], [])
        self.assertEqual(rec["title"], "Test vulnerability.")

        empty = parse_mitre({})
        self.assertEqual(empty["uid"], "")
        self.assertEqual(empty["severity"], "UNKNOWN")
        self.assertIsNone(empty["description"])


class RegistryAndBaseTest(unittest.TestCase):
    def test_source_specs_cover_all_sync_sources(self):
        self.assertEqual(
            set(SOURCE_SPECS), {"nvd", "kev", "github", "msrc", "osv", "cnnvd"}
        )
        self.assertEqual(
            SOURCE_SPECS["nvd"], ("vulnalert.sources.nvd", "NvdSource")
        )
        self.assertEqual(
            SOURCE_SPECS["kev"], ("vulnalert.sources.kev", "KevSource")
        )
        self.assertEqual(
            SOURCE_SPECS["github"],
            ("vulnalert.sources.github", "GithubAdvisorySource"),
        )
        self.assertEqual(
            SOURCE_SPECS["msrc"], ("vulnalert.sources.msrc", "MsrcSource")
        )
        self.assertEqual(
            SOURCE_SPECS["osv"], ("vulnalert.sources.osv", "OsvSource")
        )
        self.assertEqual(
            SOURCE_SPECS["cnnvd"], ("vulnalert.sources.cnnvd", "CnnvdSource")
        )

    def test_lazy_registry_resolves_only_requested_source(self):
        self.assertEqual(len(SOURCE_REGISTRY), 6)
        self.assertIn("nvd", SOURCE_REGISTRY)
        self.assertNotIn("mitre", SOURCE_REGISTRY)
        self.assertEqual(
            list(SOURCE_REGISTRY),
            ["nvd", "kev", "github", "msrc", "osv", "cnnvd"],
        )
        self.assertIs(SOURCE_REGISTRY["nvd"], NvdSource)
        self.assertIs(SOURCE_REGISTRY["kev"], KevSource)
        self.assertIs(get_source_class("nvd"), NvdSource)
        self.assertIs(get_source_class("kev"), KevSource)
        self.assertTrue(issubclass(SOURCE_REGISTRY["kev"], BaseSource))
        with self.assertRaises(KeyError):
            get_source_class("missing")
        with self.assertRaises(KeyError):
            _ = SOURCE_REGISTRY["mitre"]

    def test_base_source_and_exceptions(self):
        self.assertEqual(NvdSource.name, "nvd")
        self.assertEqual(KevSource.name, "kev")
        self.assertTrue(issubclass(NvdSource, BaseSource))
        self.assertTrue(issubclass(KevSource, BaseSource))
        self.assertTrue(issubclass(RateLimited, SourceError))
        self.assertTrue(issubclass(SourceUnavailable, SourceError))
        with self.assertRaises(NotImplementedError):
            BaseSource().sync(Config(), lambda batch: None, None)


class NvdSyncTest(unittest.TestCase):
    def setUp(self):
        self.pages = [
            {
                "totalResults": 3,
                "vulnerabilities": [
                    _nvd_item("CVE-2024-0001", "2024-04-12T10:20:30.000"),
                    _nvd_item("CVE-2024-0002", "2024-04-11T00:00:00.000"),
                ],
            },
            {
                "totalResults": 3,
                "vulnerabilities": [
                    _nvd_item("CVE-2024-0003", "2024-04-13T08:00:00.000"),
                ],
            },
        ]

    def _run_sync(
        self, pages, cursor=None, full=False, page_limit=None, config=None, source=None
    ):
        fake = _FakeJsonClient(pages)
        batches = []
        source = source or NvdSource()
        with patch(
            "vulnalert.sources.nvd.HttpClient", return_value=fake
        ), patch("vulnalert.sources.nvd.time.sleep") as sleep_mock:
            new_cursor = source.sync(
                config or Config(),
                batches.append,
                cursor,
                full=full,
                page_limit=page_limit,
            )
        return new_cursor, batches, fake.calls, sleep_mock

    def _windows(self, calls):
        """每个请求对应的 (pubStartDate, pubEndDate)。"""
        out = []
        for call in calls:
            query = _nvd_query(call)
            out.append(
                (
                    _parse_nvd_time_param(query["pubStartDate"][0]),
                    _parse_nvd_time_param(query["pubEndDate"][0]),
                )
            )
        return out

    def test_full_sync_paginates_within_window_and_returns_max_modified(self):
        cursor, batches, calls, sleep_mock = self._run_sync(
            self.pages, full=True, page_limit=2
        )
        self.assertEqual([len(batch) for batch in batches], [2, 1])
        self.assertEqual(
            [[rec["uid"] for rec in batch] for batch in batches],
            [["CVE-2024-0001", "CVE-2024-0002"], ["CVE-2024-0003"]],
        )
        self.assertEqual(cursor, "2024-04-13T08:00:00Z")
        self.assertEqual(len(calls), 2)
        for call in calls:
            self.assertTrue(call["url"].startswith(NVD_URL_PREFIX))
            query = _nvd_query(call)
            self.assertEqual(query["resultsPerPage"], ["2000"])
            self.assertNotIn("lastModStartDate", query)
            self.assertNotIn("lastModEndDate", query)
            self.assertIsNone(call["headers"])
        starts = [_nvd_query(call)["startIndex"][0] for call in calls]
        self.assertEqual(starts, ["0", "2"])
        # 同一窗口内翻页：两次请求的时间窗相同
        windows = self._windows(calls)
        self.assertEqual(windows[0], windows[1])
        # 无 API key：请求间 sleep 6.5s，首请求前不 sleep
        self.assertEqual(sleep_mock.call_count, 1)
        self.assertEqual(sleep_mock.call_args.args[0], 6.5)

    def test_full_sync_first_request_is_newest_seven_day_window(self):
        before = datetime.now(timezone.utc)
        cursor, batches, calls, sleep_mock = self._run_sync(
            self.pages[:1], full=True, page_limit=1
        )
        after = datetime.now(timezone.utc)
        self.assertEqual(len(calls), 1)
        query = _nvd_query(calls[0])
        self.assertEqual(query["resultsPerPage"], ["2000"])
        self.assertEqual(query["startIndex"], ["0"])
        self.assertNotIn("lastModStartDate", query)
        start, end = self._windows(calls)[0]
        # 窗口末端 ≈ 现在（不早于调用前，也不晚于调用后 + 容差）
        self.assertGreaterEqual(end, before - timedelta(seconds=1))
        self.assertLessEqual(end, after + timedelta(seconds=1))
        # 最新窗口宽度恰好 7 天
        self.assertEqual(end - start, timedelta(days=7))
        # 只有最新窗口的第一页
        self.assertEqual([len(batch) for batch in batches], [2])
        self.assertEqual(cursor, "2024-04-12T10:20:30Z")
        self.assertEqual(sleep_mock.call_count, 0)

    def test_full_sync_walks_windows_backwards(self):
        pages = [
            {
                "totalResults": 1,
                "vulnerabilities": [
                    _nvd_item("CVE-2024-0001", "2024-04-12T10:20:30.000")
                ],
            },
            {
                "totalResults": 1,
                "vulnerabilities": [
                    _nvd_item("CVE-2024-0002", "2024-04-12T10:21:00.000")
                ],
            },
            {
                "totalResults": 1,
                "vulnerabilities": [
                    _nvd_item("CVE-2024-0003", "2024-04-12T10:22:00.000")
                ],
            },
        ]
        cursor, batches, calls, sleep_mock = self._run_sync(
            pages, full=True, page_limit=3
        )
        self.assertEqual(len(calls), 3)
        self.assertEqual(len(batches), 3)
        windows = self._windows(calls)
        for (_, prev_end), (next_start, next_end) in zip(windows, windows[1:]):
            self.assertEqual(next_end, prev_end - timedelta(days=7))
            self.assertEqual(next_start, next_end - timedelta(days=7))
        self.assertEqual(
            [_nvd_query(call)["startIndex"][0] for call in calls],
            ["0", "0", "0"],
        )
        # 跨窗口同样要 sleep（全局节流）
        self.assertEqual(sleep_mock.call_count, 2)
        self.assertEqual(
            [call.args[0] for call in sleep_mock.call_args_list], [6.5, 6.5]
        )
        self.assertEqual(cursor, "2024-04-12T10:22:00Z")

    def test_iter_full_sync_windows_phase_widths(self):
        now = datetime(2026, 12, 19, 12, 0, 0, tzinfo=timezone.utc)
        windows = list(iter_full_sync_windows(now))
        self.assertEqual(windows[0], (now - timedelta(days=7), now))
        # 严格向过去、首尾相接
        for (prev_start, prev_end), (start, end) in zip(windows, windows[1:]):
            self.assertEqual(end, prev_start)
            self.assertLess(start, end)
            self.assertLess(end, prev_end)
        seen = set()
        for start, end in windows:
            span = end - start
            age = now - end
            if age < timedelta(days=120):
                # 最近 120 天：7 天一窗（贴着 120 天边界的最后一窗会被裁短）
                self.assertLessEqual(span, timedelta(days=7))
                seen.add("recent")
            elif age < timedelta(days=360):
                self.assertLessEqual(span, timedelta(days=30))
                seen.add("middle")
            else:
                self.assertLessEqual(span, timedelta(days=120))
                if start > FLOOR_TIME:
                    self.assertEqual(span, timedelta(days=120))
                seen.add("history")
        self.assertEqual(seen, {"recent", "middle", "history"})
        spans = [end - start for start, end in windows]
        self.assertIn(timedelta(days=7), spans)
        self.assertIn(timedelta(days=30), spans)
        self.assertIn(timedelta(days=120), spans)
        # 最旧窗口正好停在 1988-01-15 的地板，且不会越过
        self.assertEqual(windows[-1][0], FLOOR_TIME)
        self.assertGreater(windows[-1][1], FLOOR_TIME)
        self.assertLessEqual(windows[-1][1] - FLOOR_TIME, timedelta(days=120))

    def test_full_sync_window_loop_stops_at_floor(self):
        pages = [{"totalResults": 0, "vulnerabilities": []} for _ in range(400)]
        cursor, batches, calls, sleep_mock = self._run_sync(pages, full=True)
        self.assertEqual(batches, [])
        self.assertIsNone(cursor)
        self.assertGreater(len(calls), 100)
        windows = self._windows(calls)
        for start, end in windows:
            self.assertGreaterEqual(start, FLOOR_TIME)
            self.assertGreater(end, FLOOR_TIME)
            self.assertLess(start, end)
            self.assertLessEqual(end - start, timedelta(days=120))
        # 没有越过地板的请求：最旧那次请求的起点就是地板
        self.assertEqual(min(start for start, _ in windows), FLOOR_TIME)
        # 窗口首尾相接（每个请求都是下一个更旧的窗口）
        for (prev_start, _), (start, end) in zip(windows, windows[1:]):
            self.assertEqual(end, prev_start)
            self.assertLess(start, end)
        self.assertEqual(sleep_mock.call_count, len(calls) - 1)

    def test_empty_window_moves_to_next_window(self):
        for empty in (
            {"totalResults": 0, "vulnerabilities": []},
            {"totalResults": 9, "vulnerabilities": []},
        ):
            pages = [
                dict(empty),
                {
                    "totalResults": 1,
                    "vulnerabilities": [
                        _nvd_item("CVE-2024-0001", "2024-04-12T10:20:30.000")
                    ],
                },
            ]
            cursor, batches, calls, _ = self._run_sync(
                pages, full=True, page_limit=2
            )
            self.assertEqual(len(calls), 2)
            self.assertEqual(
                [[rec["uid"] for rec in batch] for batch in batches],
                [["CVE-2024-0001"]],
            )
            self.assertEqual(cursor, "2024-04-12T10:20:30Z")
            windows = self._windows(calls)
            self.assertEqual(windows[1][1], windows[0][0])

    def test_start_index_resets_per_window_and_counts_across_windows(self):
        pages = [
            {
                "totalResults": 3,
                "vulnerabilities": [
                    _nvd_item("CVE-2024-0001", "2024-04-12T10:20:30.000"),
                    _nvd_item("CVE-2024-0002", "2024-04-11T00:00:00.000"),
                ],
            },
            {
                "totalResults": 3,
                "vulnerabilities": [
                    _nvd_item("CVE-2024-0003", "2024-04-13T08:00:00.000"),
                ],
            },
            {
                "totalResults": 1,
                "vulnerabilities": [
                    _nvd_item("CVE-2024-0004", "2024-04-14T09:00:00.000"),
                ],
            },
        ]
        cursor, batches, calls, _ = self._run_sync(pages, full=True, page_limit=3)
        self.assertEqual(
            [_nvd_query(call)["startIndex"][0] for call in calls], ["0", "2", "0"]
        )
        windows = self._windows(calls)
        # 前两次同窗（startIndex 累加），第三次进入更旧的窗口并重置为 0
        self.assertEqual(windows[0], windows[1])
        self.assertEqual(windows[2][1], windows[0][0])
        self.assertEqual(len(batches), 3)
        self.assertEqual(cursor, "2024-04-14T09:00:00Z")

    def test_page_limit_stops_after_one_page(self):
        cursor, batches, calls, sleep_mock = self._run_sync(
            self.pages, full=True, page_limit=1
        )
        self.assertEqual(len(batches), 1)
        self.assertEqual(len(batches[0]), 2)
        self.assertEqual(cursor, "2024-04-12T10:20:30Z")
        self.assertEqual(len(calls), 1)
        self.assertEqual(sleep_mock.call_count, 0)

    def test_constructor_page_limit_is_honored(self):
        cursor, batches, calls, _ = self._run_sync(
            self.pages, full=True, source=NvdSource(page_limit=1)
        )
        self.assertEqual(len(calls), 1)
        self.assertEqual(len(batches), 1)
        self.assertEqual(cursor, "2024-04-12T10:20:30Z")

    def test_incremental_uses_overlap_window(self):
        now = datetime.now(timezone.utc)
        cursor_dt = now - timedelta(days=3)
        cursor_text = cursor_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        modified_dt = now - timedelta(days=1)
        modified_text = modified_dt.strftime("%Y-%m-%dT%H:%M:%S.000")
        pages = [
            {
                "totalResults": 1,
                "vulnerabilities": [_nvd_item("CVE-2024-0004", modified_text)],
            }
        ]
        cursor, batches, calls, _ = self._run_sync(pages, cursor=cursor_text)
        self.assertEqual(
            cursor, modified_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        )
        self.assertEqual(len(calls), 1)
        self.assertEqual(len(batches[0]), 1)
        query = _nvd_query(calls[0])
        expected_start = (cursor_dt - timedelta(seconds=300)).strftime(
            "%Y-%m-%dT%H:%M:%S.000+00:00"
        )
        self.assertEqual(query["lastModStartDate"], [expected_start])
        self.assertIn("lastModEndDate", query)
        self.assertTrue(query["lastModEndDate"][0].endswith("+00:00"))
        # 增量模式不使用 pubStartDate/pubEndDate 时间窗
        self.assertNotIn("pubStartDate", query)
        self.assertNotIn("pubEndDate", query)

    def test_incremental_clamps_stale_cursor_into_legal_120_day_range(self):
        # 上一次成功同步在 200 天前：NVD 的 lastMod 区间最多 120 天，不夹紧会 404。
        now = datetime.now(timezone.utc)
        stale_dt = now - timedelta(days=200)
        stale_cursor = stale_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        modified_dt = now - timedelta(days=1)
        modified_text = modified_dt.strftime("%Y-%m-%dT%H:%M:%S.000")
        cursor, batches, calls, _ = self._run_sync(
            [{"totalResults": 1, "vulnerabilities": [_nvd_item("CVE-2024-0005", modified_text)]}],
            cursor=stale_cursor,
        )
        self.assertEqual(len(calls), 1)
        query = _nvd_query(calls[0])
        start = _parse_nvd_time_param(query["lastModStartDate"][0])
        end = _parse_nvd_time_param(query["lastModEndDate"][0])
        span = end - start
        self.assertLessEqual(span, timedelta(days=120))
        self.assertGreaterEqual(span, timedelta(days=119) - timedelta(seconds=1))
        self.assertGreater(start, stale_dt)
        # 游标在成功后仍然推进（超过旧游标）。
        self.assertEqual(cursor, modified_dt.strftime("%Y-%m-%dT%H:%M:%SZ"))
        self.assertEqual([len(batch) for batch in batches], [1])

    def test_incremental_without_new_records_keeps_cursor(self):
        pages = [{"totalResults": 0, "vulnerabilities": []}]
        cursor, batches, calls, _ = self._run_sync(
            pages, cursor="2024-04-12T10:20:30Z"
        )
        self.assertEqual(cursor, "2024-04-12T10:20:30Z")
        self.assertEqual(batches, [])
        self.assertEqual(len(calls), 1)

    def test_unusable_cursor_falls_back_to_newest_first_windows(self):
        cursor, batches, calls, _ = self._run_sync(
            self.pages[:1], cursor="not-a-date", full=False, page_limit=1
        )
        self.assertEqual(len(calls), 1)
        query = _nvd_query(calls[0])
        self.assertIn("pubStartDate", query)
        self.assertIn("pubEndDate", query)
        self.assertNotIn("lastModStartDate", query)
        self.assertNotIn("lastModEndDate", query)
        self.assertEqual([len(batch) for batch in batches], [2])

    def test_full_sync_without_cursor_uses_pub_date_windows(self):
        cursor, batches, calls, _ = self._run_sync(
            self.pages[:1], cursor=None, full=False, page_limit=1
        )
        query = _nvd_query(calls[0])
        self.assertIn("pubStartDate", query)
        self.assertNotIn("lastModStartDate", query)
        self.assertEqual(cursor, "2024-04-12T10:20:30Z")

    def test_api_key_header_and_faster_delay(self):
        pages = [
            {
                "totalResults": 2,
                "vulnerabilities": [
                    _nvd_item("CVE-2024-0001", "2024-04-12T10:20:30.000")
                ],
            },
            {
                "totalResults": 2,
                "vulnerabilities": [
                    _nvd_item("CVE-2024-0002", "2024-04-12T10:21:00.000")
                ],
            },
        ]
        cursor, batches, calls, sleep_mock = self._run_sync(
            pages, full=True, page_limit=2, config=Config(nvd_api_key="secret")
        )
        self.assertEqual(calls[0]["headers"], {"apiKey": "secret"})
        self.assertEqual(len(batches), 2)
        self.assertEqual(sleep_mock.call_count, 1)
        self.assertEqual(sleep_mock.call_args.args[0], 0.6)
        self.assertEqual(cursor, "2024-04-12T10:21:00Z")

    def test_non_dict_response_raises_source_unavailable(self):
        with self.assertRaises(SourceUnavailable):
            self._run_sync(["not a json object"], full=True)

    def test_http_errors_are_mapped_to_source_errors(self):
        with self.assertRaises(RateLimited):
            self._run_sync(
                [HttpError("rate limited", status=429)], full=True
            )
        with self.assertRaises(SourceUnavailable):
            self._run_sync(
                [HttpError("server error", status=503)], full=True
            )

    def test_403_rate_limit_response_maps_to_rate_limited(self):
        body = "Request rate exceeded. Please wait before retrying."
        error = HttpError(
            "HTTP 403 for %s" % NVD_URL_PREFIX,
            status=403,
            url=NVD_URL_PREFIX,
            body=body,
        )
        with self.assertRaises(RateLimited):
            self._run_sync([error], full=True)

    def test_403_non_rate_response_stays_unavailable(self):
        error = HttpError(
            "HTTP 403 for %s" % NVD_URL_PREFIX,
            status=403,
            url=NVD_URL_PREFIX,
            body="Forbidden: invalid API key",
        )
        with self.assertRaises(SourceUnavailable):
            self._run_sync([error], full=True)


class KevSyncTest(unittest.TestCase):
    def test_sync_emits_all_records(self):
        fake = _FakeJsonClient([load_fixture("kev_feed.json")])
        batches = []
        with patch("vulnalert.sources.kev.HttpClient", return_value=fake):
            cursor = KevSource().sync(Config(), batches.append, None)
        self.assertIsNone(cursor)
        self.assertEqual(len(batches), 1)
        self.assertEqual(
            [rec["uid"] for rec in batches[0]],
            ["CVE-2024-3094", "CVE-2023-4863"],
        )
        self.assertTrue(all(rec["in_kev"] == 1 for rec in batches[0]))
        self.assertEqual(len(fake.calls), 1)
        self.assertEqual(fake.calls[0]["url"], KEV_FEED_URL)

    def test_sync_maps_http_error_to_source_error(self):
        fake = _FakeJsonClient([HttpError("upstream down", status=503)])
        with patch("vulnalert.sources.kev.HttpClient", return_value=fake):
            with self.assertRaises(SourceUnavailable):
                KevSource().sync(Config(), lambda batch: None, None)


class MitreFetchTest(unittest.TestCase):
    def test_fetch_returns_parsed_record(self):
        fake = _FakeJsonClient([load_fixture("mitre_cve.json")])
        with patch("vulnalert.sources.mitre.HttpClient", return_value=fake):
            rec = fetch_mitre_record(Config(), "CVE-2024-3094")
        self.assertEqual(rec["uid"], "CVE-2024-3094")
        self.assertEqual(rec["source"], "mitre")
        self.assertEqual(len(fake.calls), 1)
        self.assertEqual(
            fake.calls[0]["url"], MITRE_URL_PREFIX + "CVE-2024-3094"
        )

    def test_fetch_lowercase_id_is_uppercased(self):
        fake = _FakeJsonClient([load_fixture("mitre_cve.json")])
        with patch("vulnalert.sources.mitre.HttpClient", return_value=fake):
            rec = fetch_mitre_record(Config(), "cve-2024-3094")
        self.assertEqual(rec["uid"], "CVE-2024-3094")
        self.assertEqual(
            fake.calls[0]["url"], MITRE_URL_PREFIX + "CVE-2024-3094"
        )

    def test_fetch_404_returns_none(self):
        fake = _FakeJsonClient([HttpError("not found", status=404)])
        with patch("vulnalert.sources.mitre.HttpClient", return_value=fake):
            rec = fetch_mitre_record(Config(), "CVE-2099-0001")
        self.assertIsNone(rec)

    def test_fetch_other_error_raises_source_error(self):
        fake = _FakeJsonClient([HttpError("bad gateway", status=502)])
        with patch("vulnalert.sources.mitre.HttpClient", return_value=fake):
            with self.assertRaises(SourceUnavailable):
                fetch_mitre_record(Config(), "CVE-2024-3094")


class HttpClientTest(unittest.TestCase):
    def test_get_json_sends_user_agent_and_parses(self):
        captured = []

        def fake_urlopen(req, timeout=None):
            captured.append((req, timeout))
            return _FakeResponse(b'{"ok": true, "items": [1, 2]}')

        config = Config(user_agent="TestUA/2.0", http_timeout=7)
        with patch(
            "vulnalert.http_client.urllib.request.urlopen",
            side_effect=fake_urlopen,
        ), patch("vulnalert.http_client.time.sleep") as sleep_mock:
            data = HttpClient(config).get_json(
                "https://example.test/api", headers={"X-Test": "1"}
            )
        self.assertEqual(data, {"ok": True, "items": [1, 2]})
        req, timeout = captured[0]
        self.assertEqual(timeout, 7)
        headers = {key.lower(): value for key, value in req.header_items()}
        self.assertEqual(headers["user-agent"], "TestUA/2.0")
        self.assertEqual(headers["x-test"], "1")
        self.assertEqual(req.full_url, "https://example.test/api")
        self.assertEqual(req.get_method(), "GET")
        sleep_mock.assert_not_called()

    def test_custom_timeout_argument_overrides_config(self):
        captured = []

        def fake_urlopen(req, timeout=None):
            captured.append(timeout)
            return _FakeResponse(b"{}")

        with patch(
            "vulnalert.http_client.urllib.request.urlopen",
            side_effect=fake_urlopen,
        ):
            HttpClient(Config(http_timeout=20)).get_json(
                "https://example.test/", timeout=3
            )
        self.assertEqual(captured, [3])

    def test_retries_with_exponential_backoff_then_succeeds(self):
        attempts = {"n": 0}

        def fake_urlopen(req, timeout=None):
            attempts["n"] += 1
            if attempts["n"] <= 3:
                raise urllib.error.URLError("temporary failure")
            return _FakeResponse(b'["ok"]')

        with patch(
            "vulnalert.http_client.urllib.request.urlopen",
            side_effect=fake_urlopen,
        ), patch("vulnalert.http_client.time.sleep") as sleep_mock:
            data = HttpClient(Config()).get_json("https://example.test/")
        self.assertEqual(data, ["ok"])
        self.assertEqual(attempts["n"], 4)
        self.assertEqual(
            [call.args[0] for call in sleep_mock.call_args_list],
            [1.0, 2.0, 4.0],
        )

    def test_gives_up_after_three_retries(self):
        def fake_urlopen(req, timeout=None):
            raise urllib.error.URLError("down")

        with patch(
            "vulnalert.http_client.urllib.request.urlopen",
            side_effect=fake_urlopen,
        ) as mock_open, patch(
            "vulnalert.http_client.time.sleep"
        ) as sleep_mock:
            with self.assertRaises(HttpError):
                HttpClient(Config()).get_text("https://example.test/")
        self.assertEqual(mock_open.call_count, 4)
        self.assertEqual(sleep_mock.call_count, 3)

    def test_404_is_not_retried(self):
        def fake_urlopen(req, timeout=None):
            raise urllib.error.HTTPError(
                "https://example.test/x", 404, "Not Found", Message(), io.BytesIO(b"")
            )

        with patch(
            "vulnalert.http_client.urllib.request.urlopen",
            side_effect=fake_urlopen,
        ) as mock_open, patch(
            "vulnalert.http_client.time.sleep"
        ) as sleep_mock:
            with self.assertRaises(HttpError) as ctx:
                HttpClient(Config()).get_json("https://example.test/x")
        self.assertEqual(ctx.exception.status, 404)
        self.assertEqual(mock_open.call_count, 1)
        sleep_mock.assert_not_called()

    def test_403_rate_limit_body_is_captured_and_maps_to_rate_limited(self):
        payload = ("Request rate exceeded " + "x" * 1000).encode("utf-8")

        def fake_urlopen(req, timeout=None):
            raise urllib.error.HTTPError(
                "https://services.nvd.nist.gov/rest/json/cves/2.0",
                403,
                "Forbidden",
                Message(),
                io.BytesIO(payload),
            )

        with patch(
            "vulnalert.http_client.urllib.request.urlopen",
            side_effect=fake_urlopen,
        ) as mock_open, patch(
            "vulnalert.http_client.time.sleep"
        ) as sleep_mock:
            with self.assertRaises(HttpError) as ctx:
                HttpClient(Config()).get_json(
                    "https://services.nvd.nist.gov/rest/json/cves/2.0"
                )
        error = ctx.exception
        self.assertEqual(error.status, 403)
        self.assertTrue(error.body.startswith("Request rate exceeded"))
        self.assertLessEqual(len(error.body), http_client.ERROR_BODY_LIMIT)
        self.assertIn("Request rate exceeded", str(error))
        self.assertIsInstance(to_source_error(error), RateLimited)
        self.assertEqual(mock_open.call_count, 1)
        sleep_mock.assert_not_called()

    def test_403_non_rate_body_is_classified_unavailable(self):
        def fake_urlopen(req, timeout=None):
            raise urllib.error.HTTPError(
                "https://example.test/x",
                403,
                "Forbidden",
                Message(),
                io.BytesIO(b"Forbidden: invalid API key"),
            )

        with patch(
            "vulnalert.http_client.urllib.request.urlopen",
            side_effect=fake_urlopen,
        ), patch("vulnalert.http_client.time.sleep"):
            with self.assertRaises(HttpError) as ctx:
                HttpClient(Config()).get_json("https://example.test/x")
        self.assertEqual(ctx.exception.status, 403)
        self.assertEqual(ctx.exception.body, "Forbidden: invalid API key")
        self.assertIsInstance(
            to_source_error(ctx.exception), SourceUnavailable
        )

    def test_429_is_retried(self):
        calls = {"n": 0}

        def fake_urlopen(req, timeout=None):
            calls["n"] += 1
            if calls["n"] == 1:
                raise urllib.error.HTTPError(
                    "https://example.test/x",
                    429,
                    "Too Many Requests",
                    Message(),
                    io.BytesIO(b""),
                )
            return _FakeResponse(b"{}")

        with patch(
            "vulnalert.http_client.urllib.request.urlopen",
            side_effect=fake_urlopen,
        ), patch("vulnalert.http_client.time.sleep"):
            data = HttpClient(Config()).get_json("https://example.test/x")
        self.assertEqual(data, {})
        self.assertEqual(calls["n"], 2)

    def test_invalid_json_raises_http_error(self):
        with patch(
            "vulnalert.http_client.urllib.request.urlopen",
            return_value=_FakeResponse(b"<html>not json</html>"),
        ):
            with self.assertRaises(HttpError):
                HttpClient(Config()).get_json("https://example.test/")

    def test_get_text_decodes_utf8(self):
        with patch(
            "vulnalert.http_client.urllib.request.urlopen",
            return_value=_FakeResponse("漏洞警告".encode("utf-8")),
        ):
            text = HttpClient(Config()).get_text("https://example.test/")
        self.assertEqual(text, "漏洞警告")

    def test_download_writes_file_and_cleans_partial(self):
        payload = b"abc" * 1000
        with tempfile.TemporaryDirectory() as tmp:
            dest = os.path.join(tmp, "sub", "feed.json")
            with patch(
                "vulnalert.http_client.urllib.request.urlopen",
                return_value=_FakeResponse(payload),
            ):
                HttpClient(Config()).download(
                    "https://example.test/feed.json", dest
                )
            self.assertTrue(os.path.isfile(dest))
            with open(dest, "rb") as fh:
                self.assertEqual(fh.read(), payload)
            self.assertFalse(os.path.exists(dest + ".part"))

            attempts = {"n": 0}

            def flaky(req, timeout=None):
                attempts["n"] += 1
                if attempts["n"] == 1:
                    raise urllib.error.URLError("reset")
                return _FakeResponse(b"new")

            dest2 = os.path.join(tmp, "feed2.json")
            with patch(
                "vulnalert.http_client.urllib.request.urlopen",
                side_effect=flaky,
            ), patch("vulnalert.http_client.time.sleep"):
                HttpClient(Config()).download(
                    "https://example.test/feed2.json", dest2
                )
            with open(dest2, "rb") as fh:
                self.assertEqual(fh.read(), b"new")
            self.assertFalse(os.path.exists(dest2 + ".part"))


if __name__ == "__main__":
    unittest.main()
