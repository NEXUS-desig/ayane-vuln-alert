"""Task 4 测试：GitHub Advisory、MSRC、OSV、CNNVD 来源适配器。"""

import io
import json
import os
import tempfile
import unittest
import urllib.error
import zipfile
from email.message import Message
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

from vulnalert.config import Config
from vulnalert.http_client import HttpClient, HttpError
from vulnalert.sources import SOURCE_REGISTRY
from vulnalert.sources.base import (
    BaseSource,
    RateLimited,
    SourceUnavailable,
)
from vulnalert.sources.cnnvd import (
    CnnvdSource,
    LIST_URL as CNNVD_LIST_URL,
    parse_cnnvd_page,
)
from vulnalert.sources.github import (
    GithubAdvisorySource,
    parse_github_advisories,
)
from vulnalert.sources.msrc import MsrcSource, parse_msrc_page
from vulnalert.sources.osv import OsvSource, parse_osv_record

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
OSV_PYPI_URL = "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip"


def load_fixture(name):
    with open(os.path.join(FIXTURES, name), "r", encoding="utf-8") as fh:
        return json.load(fh)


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


class _FakeUrlResponse:
    def __init__(self, payload, headers=None):
        self._payload = payload
        self.headers = headers or {}

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, size=-1):
        return self._payload


class GithubParseTest(unittest.TestCase):
    def setUp(self):
        self.records = parse_github_advisories(
            load_fixture("github_advisories.json")
        )
        self.assertEqual(len(self.records), 2)
        self.first = self.records[0]
        self.second = self.records[1]

    def test_with_cve_uses_cve_uid_and_keeps_ghsa_alias(self):
        rec = self.first
        self.assertEqual(rec["uid"], "CVE-2024-1234")
        self.assertEqual(rec["cve_id"], "CVE-2024-1234")
        self.assertEqual(rec["aliases"], ["GHSA-aaaa-bbbb-cccc"])
        self.assertEqual(rec["source"], "github")
        self.assertEqual(rec["source_id"], "GHSA-aaaa-bbbb-cccc")
        self.assertEqual(
            rec["url"], "https://github.com/advisories/GHSA-aaaa-bbbb-cccc"
        )
        self.assertEqual(rec["title"], "Moderate issue in ExamplePackage")
        self.assertEqual(
            rec["description"], "An issue in ExamplePackage allows crafted input."
        )
        # GitHub 的 moderate 映射为站点统一的 MEDIUM
        self.assertEqual(rec["severity"], "MEDIUM")
        self.assertEqual(rec["cvss_score"], 5.4)
        self.assertEqual(
            rec["cvss_vector"],
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
        )
        self.assertEqual(rec["cvss_version"], "3.1")
        self.assertEqual(rec["cwe"], ["CWE-79"])
        self.assertEqual(rec["published_at"], "2024-03-01T10:00:00Z")
        self.assertEqual(rec["published_precision"], "second")
        self.assertEqual(rec["modified_at"], "2024-04-02T12:30:00Z")

    def test_affected_summary_contains_package_names_and_ranges(self):
        affected = self.first["affected"]
        self.assertIn("pip:examplepkg", affected)
        self.assertIn("< 1.2.3", affected)
        self.assertIn("npm:example-js", affected)
        self.assertIn(">= 2.0.0, < 2.0.5", affected)
        self.assertIn("1.2.3", affected)
        self.assertIn("2.0.5", affected)

    def test_references_accept_dict_and_string_entries(self):
        refs = self.first["references"]
        self.assertEqual(
            [ref["url"] for ref in refs],
            [
                "https://example.test/advisory/1234",
                "https://example.test/bug/1234",
            ],
        )
        self.assertEqual(refs[0]["title"], "WEB")
        self.assertEqual(refs[1]["title"], "")

    def test_without_cve_uses_ghsa_uid(self):
        rec = self.second
        self.assertEqual(rec["uid"], "GHSA-dddd-eeee-ffff")
        self.assertIsNone(rec["cve_id"])
        self.assertEqual(rec["aliases"], [])
        self.assertEqual(rec["source_id"], "GHSA-dddd-eeee-ffff")
        self.assertEqual(rec["severity"], "HIGH")
        self.assertEqual(rec["cvss_score"], 7.5)
        self.assertIn("rubygems:other-gem", rec["affected"])
        self.assertEqual(rec["references"], [])

    def test_parse_is_defensive(self):
        self.assertEqual(parse_github_advisories(None), [])
        self.assertEqual(parse_github_advisories({}), [])
        self.assertEqual(
            parse_github_advisories(
                [None, "x", {}, {"ghsa_id": ""}, {"summary": "no id"}]
            ),
            [],
        )
        rec = parse_github_advisories([{"cve_id": "CVE-2024-0001"}])[0]
        self.assertEqual(rec["uid"], "CVE-2024-0001")
        self.assertEqual(rec["source_id"], "CVE-2024-0001")

    def test_identifiers_fill_missing_ids(self):
        rec = parse_github_advisories(
            [
                {
                    "summary": "Identifiers only",
                    "identifiers": [
                        {"type": "GHSA", "value": "GHSA-xxxx-yyyy-zzzz"},
                        {"type": "CVE", "value": "CVE-2024-7777"},
                    ],
                }
            ]
        )[0]
        self.assertEqual(rec["uid"], "CVE-2024-7777")
        self.assertEqual(rec["aliases"], ["GHSA-xxxx-yyyy-zzzz"])


class GithubSyncTest(unittest.TestCase):
    def _run_sync(
        self,
        responses,
        cursor=None,
        full=False,
        page_limit=None,
        config=None,
        source=None,
    ):
        calls = []

        def fake_fetch(client, url, headers=None):
            calls.append({"url": url, "headers": headers})
            if not responses:
                raise AssertionError("unexpected extra HTTP request")
            item = responses.pop(0)
            if isinstance(item, Exception):
                raise item
            return item

        batches = []
        source = source or GithubAdvisorySource()
        with patch(
            "vulnalert.sources.github._request_json", side_effect=fake_fetch
        ):
            new_cursor = source.sync(
                config or Config(),
                batches.append,
                cursor,
                full=full,
                page_limit=page_limit,
            )
        return new_cursor, batches, calls

    def test_full_sync_paginates_follows_link_and_returns_cursor(self):
        fixture = load_fixture("github_advisories.json")
        page1 = ([fixture[0]], {"link": '<https://api.github.com/advisories?after=NEXT>; rel="next"'})
        page2 = ([fixture[1]], {})
        cursor, batches, calls = self._run_sync([page1, page2], full=True)
        self.assertEqual([len(batch) for batch in batches], [1, 1])
        self.assertEqual(
            [batch[0]["uid"] for batch in batches],
            ["CVE-2024-1234", "GHSA-dddd-eeee-ffff"],
        )
        # 最新 updated 日期
        self.assertEqual(cursor, "2024-05-03")
        self.assertEqual(len(calls), 2)
        query = parse_qs(urlparse(calls[0]["url"]).query)
        self.assertEqual(query["per_page"], ["100"])
        self.assertEqual(query["sort"], ["published"])
        self.assertEqual(query["direction"], ["asc"])
        self.assertNotIn("updated", query)
        self.assertEqual(calls[1]["url"], "https://api.github.com/advisories?after=NEXT")
        self.assertIsNone(calls[0]["headers"])

    def test_incremental_adds_updated_filter_and_keeps_cursor(self):
        cursor, batches, calls = self._run_sync(
            [([], {})], cursor="2024-05-03", full=False
        )
        self.assertEqual(cursor, "2024-05-03")
        self.assertEqual(batches, [])
        self.assertEqual(len(calls), 1)
        query = parse_qs(urlparse(calls[0]["url"]).query)
        self.assertEqual(query["updated"], [">=2024-05-03"])

    def test_full_ignores_cursor(self):
        _, _, calls = self._run_sync([([], {})], cursor="2024-05-03", full=True)
        query = parse_qs(urlparse(calls[0]["url"]).query)
        self.assertNotIn("updated", query)

    def test_token_sets_bearer_authorization_header(self):
        _, _, calls = self._run_sync(
            [([], {})], config=Config(github_token="ghp_secret")
        )
        self.assertEqual(
            calls[0]["headers"], {"Authorization": "Bearer ghp_secret"}
        )

    def test_remaining_zero_without_token_returns_resume_cursor(self):
        """未认证且 X-RateLimit-Remaining: 0：已成功落库一页 → 断点游标而非异常。"""
        fixture = load_fixture("github_advisories.json")
        cursor, batches, _ = self._run_sync(
            [(fixture, {"x-ratelimit-remaining": "0"})]
        )
        self.assertEqual(cursor, "full:2024-05-01")
        self.assertEqual([len(batch) for batch in batches], [2])

    def test_rate_limited_after_first_page_returns_full_resume_cursor(self):
        """未认证限流发生在成功落库一页之后：不抛异常，返回 full:YYYY-MM-DD 断点。"""
        fixture = load_fixture("github_advisories.json")
        page1 = ([fixture[0]], {"x-ratelimit-remaining": "0"})
        cursor, batches, calls = self._run_sync([page1], full=True)
        self.assertEqual(cursor, "full:2024-03-01")
        self.assertEqual([len(batch) for batch in batches], [1])
        self.assertEqual(batches[0][0]["uid"], "CVE-2024-1234")
        self.assertEqual(len(calls), 1)

    def test_rate_limited_after_page_in_resumed_full_scan_advances_cursor(self):
        fixture = load_fixture("github_advisories.json")
        cursor, batches, calls = self._run_sync(
            [([fixture[1]], {"x-ratelimit-remaining": "0"})],
            cursor="full:2023-12-01",
        )
        self.assertEqual(cursor, "full:2024-05-01")
        self.assertEqual(len(batches), 1)
        query = parse_qs(urlparse(calls[0]["url"]).query)
        self.assertEqual(query["published"], ["2023-12-01"])
        self.assertNotIn("updated", query)

    def test_rate_limited_before_any_page_still_raises(self):
        """第一页都还没成功：没有可用的断点，仍按失败处理。"""
        with self.assertRaises(RateLimited):
            self._run_sync([RateLimited("403 rate limit exceeded")], full=True)

    def test_full_resume_cursor_uses_published_filter_without_updated(self):
        fixture = load_fixture("github_advisories.json")
        cursor, batches, calls = self._run_sync(
            [([fixture[1]], {})], cursor="full:2024-01-15"
        )
        query = parse_qs(urlparse(calls[0]["url"]).query)
        self.assertEqual(query["published"], ["2024-01-15"])
        self.assertNotIn("updated", query)
        self.assertEqual(query["sort"], ["published"])
        self.assertEqual(query["direction"], ["asc"])
        # 全量跑完后转为普通增量游标（最大 updated 日期）
        self.assertEqual(cursor, "2024-05-03")
        self.assertEqual(len(batches), 1)

    def test_explicit_full_ignores_full_resume_cursor(self):
        fixture = load_fixture("github_advisories.json")
        cursor, _, calls = self._run_sync(
            [([fixture[1]], {})], cursor="full:2024-01-15", full=True
        )
        query = parse_qs(urlparse(calls[0]["url"]).query)
        self.assertNotIn("published", query)
        self.assertNotIn("updated", query)
        self.assertEqual(cursor, "2024-05-03")

    def test_full_resume_cursor_without_records_keeps_resume_cursor(self):
        cursor, batches, _ = self._run_sync([([], {})], cursor="full:2024-01-15")
        self.assertEqual(batches, [])
        self.assertEqual(cursor, "full:2024-01-15")

    def test_full_resume_cursor_tracks_max_published_across_pages(self):
        fixture = load_fixture("github_advisories.json")
        link = {"link": '<https://api.github.com/advisories?after=NEXT>; rel="next"'}
        cursor, batches, calls = self._run_sync(
            [([fixture[0]], link), ([fixture[1]], {"x-ratelimit-remaining": "0"})],
            cursor="full:2024-01-15",
        )
        self.assertEqual(len(calls), 2)
        self.assertEqual([len(batch) for batch in batches], [1, 1])
        self.assertEqual(cursor, "full:2024-05-01")

    def test_remaining_zero_with_token_does_not_raise(self):
        cursor, batches, _ = self._run_sync(
            [([], {"x-ratelimit-remaining": "0"})],
            config=Config(github_token="ghp_secret"),
        )
        self.assertEqual(batches, [])
        self.assertIsNone(cursor)

    def test_page_limit_stops_after_one_page(self):
        fixture = load_fixture("github_advisories.json")
        link = {"link": '<https://api.github.com/advisories?after=NEXT>; rel="next"'}
        cursor, batches, calls = self._run_sync(
            [([fixture[0]], link)], page_limit=1
        )
        self.assertEqual(len(calls), 1)
        self.assertEqual(len(batches), 1)
        self.assertEqual(cursor, "2024-04-02")

    def test_constructor_page_limit_is_honored(self):
        fixture = load_fixture("github_advisories.json")
        link = {"link": '<https://api.github.com/advisories?after=NEXT>; rel="next"'}
        _, batches, calls = self._run_sync(
            [([fixture[0]], link)], source=GithubAdvisorySource(page_limit=1)
        )
        self.assertEqual(len(calls), 1)
        self.assertEqual(len(batches), 1)

    def test_page_fallback_when_no_link_header(self):
        # 模拟不带 Link 响应头但返回整页的分页实现
        items = [
            {"ghsa_id": f"GHSA-test-{i:04d}", "updated_at": "2024-01-01T00:00:00Z"}
            for i in range(100)
        ]
        second = [{"ghsa_id": "GHSA-test-0100", "updated_at": "2024-01-02T00:00:00Z"}]
        cursor, batches, calls = self._run_sync([(items, {}), (second, {})])
        self.assertEqual(len(calls), 2)
        self.assertEqual(len(batches), 2)
        self.assertEqual(cursor, "2024-01-02")
        query = parse_qs(urlparse(calls[1]["url"]).query)
        self.assertEqual(query["page"], ["2"])

    def test_sync_merges_duplicate_uids_and_stops_on_repeat_page(self):
        fixture = load_fixture("github_advisories.json")
        link = {"link": '<https://api.github.com/advisories?after=NEXT>; rel="next"'}
        cursor, batches, calls = self._run_sync(
            [([fixture[0]], link), ([fixture[0]], {})]
        )
        self.assertEqual(len(calls), 2)
        self.assertEqual([len(batch) for batch in batches], [1])
        self.assertEqual(cursor, "2024-04-02")

    def test_repeated_next_link_stops_without_looping(self):
        fixture = load_fixture("github_advisories.json")
        next_url = "https://api.github.com/advisories?after=REPEAT"
        link = {"link": '<%s>; rel="next"' % next_url}
        cursor, batches, calls = self._run_sync(
            [([fixture[0]], link), ([fixture[1]], link)]
        )
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[1]["url"], next_url)
        self.assertEqual([len(batch) for batch in batches], [1, 1])
        self.assertEqual(cursor, "2024-05-03")

    def test_self_referencing_next_link_stops_without_looping(self):
        fixture = load_fixture("github_advisories.json")
        initial = (
            "https://api.github.com/advisories"
            "?per_page=100&sort=published&direction=asc"
        )
        link = {"link": '<%s>; rel="next"' % initial}
        cursor, batches, calls = self._run_sync([([fixture[0]], link)])
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["url"], initial)
        self.assertEqual(len(batches), 1)
        self.assertEqual(cursor, "2024-04-02")

    def test_untrusted_next_link_rejected_without_sending_token(self):
        fixture = load_fixture("github_advisories.json")
        bad_urls = [
            "https://evil.example/advisories?after=NEXT",
            "http://api.github.com/advisories?after=NEXT",
            "https://api.github.com.evil.example/advisories?after=NEXT",
            "https://api.github.com@evil.example/advisories?after=NEXT",
            "https://api.github.com:8443/advisories?after=NEXT",
        ]
        for bad_url in bad_urls:
            with self.subTest(bad_url=bad_url):
                calls = []

                def fake_fetch(client, url, headers=None):
                    calls.append({"url": url, "headers": headers})
                    return (
                        [fixture[0]],
                        {"link": '<%s>; rel="next"' % bad_url},
                    )

                with patch(
                    "vulnalert.sources.github._request_json",
                    side_effect=fake_fetch,
                ):
                    with self.assertRaises(SourceUnavailable):
                        GithubAdvisorySource().sync(
                            Config(github_token="ghp_secret"),
                            lambda batch: None,
                            None,
                        )
                self.assertEqual(len(calls), 1)
                self.assertEqual(
                    urlparse(calls[0]["url"]).hostname, "api.github.com"
                )
                self.assertEqual(
                    calls[0]["headers"],
                    {"Authorization": "Bearer ghp_secret"},
                )
                self.assertNotIn(bad_url, [call["url"] for call in calls])

    def test_http_error_response_shape_raises_unavailable(self):
        with self.assertRaises(SourceUnavailable):
            self._run_sync([({"message": "bad"}, {})])

    def test_fetch_helper_reads_headers_and_maps_http_errors(self):
        from vulnalert.sources.github import _request_json

        payload = b'[{"ghsa_id": "GHSA-1"}]'
        response = _FakeUrlResponse(
            payload,
            headers={
                "X-RateLimit-Remaining": "42",
                "Link": '<https://api.github.com/advisories?after=X>; rel="next"',
            },
        )
        with patch(
            "vulnalert.sources.github.urllib.request.urlopen",
            return_value=response,
        ):
            data, headers = _request_json(
                HttpClient(Config()), "https://api.github.com/advisories"
            )
        self.assertEqual(data, [{"ghsa_id": "GHSA-1"}])
        self.assertEqual(headers["x-ratelimit-remaining"], "42")
        self.assertIn("rel=\"next\"", headers["link"])

        error_429 = urllib.error.HTTPError(
            "https://api.github.com/advisories",
            429,
            "Too Many Requests",
            Message(),
            io.BytesIO(b""),
        )
        with patch(
            "vulnalert.sources.github.urllib.request.urlopen",
            side_effect=error_429,
        ), patch("vulnalert.sources.github.time.sleep"):
            with self.assertRaises(RateLimited):
                _request_json(HttpClient(Config()), "https://api.github.com/advisories")

        error_403 = urllib.error.HTTPError(
            "https://api.github.com/advisories",
            403,
            "Forbidden",
            Message(),
            io.BytesIO(b"API rate limit exceeded for 1.2.3.4"),
        )
        with patch(
            "vulnalert.sources.github.urllib.request.urlopen",
            side_effect=error_403,
        ):
            with self.assertRaises(RateLimited):
                _request_json(HttpClient(Config()), "https://api.github.com/advisories")

        error_503 = urllib.error.HTTPError(
            "https://api.github.com/advisories",
            503,
            "Service Unavailable",
            Message(),
            io.BytesIO(b""),
        )
        with patch(
            "vulnalert.sources.github.urllib.request.urlopen",
            side_effect=error_503,
        ), patch("vulnalert.sources.github.time.sleep"):
            with self.assertRaises(SourceUnavailable):
                _request_json(HttpClient(Config()), "https://api.github.com/advisories")

    def test_network_error_retry_does_not_typeerror(self):
        # 回归：网络异常重试路径曾调用 _sleep_for(client, attempt) 少传 retry_after，
        # 导致 GitHub 同步每次网络抖动都 TypeError 失败。
        from vulnalert.sources.github import _request_json

        payload = b'[{"ghsa_id": "GHSA-1"}]'
        response = _FakeUrlResponse(payload)
        with patch(
            "vulnalert.sources.github.urllib.request.urlopen",
            side_effect=[urllib.error.URLError("boom"), response],
        ), patch("vulnalert.sources.github.time.sleep"):
            data, headers = _request_json(
                HttpClient(Config()), "https://api.github.com/advisories"
            )
        self.assertEqual(data, [{"ghsa_id": "GHSA-1"}])
        self.assertEqual(headers, {})


class MsrcParseTest(unittest.TestCase):
    def setUp(self):
        self.records = parse_msrc_page(load_fixture("msrc_page.json"))
        self.by_uid = {rec["uid"]: rec for rec in self.records}

    def test_parses_value_array_and_maps_fields(self):
        self.assertEqual(len(self.records), 3)
        self.assertEqual(
            set(self.by_uid), {"CVE-2024-21412", "CVE-2024-99999", "CVE-2024-0007"}
        )
        rec = self.by_uid["CVE-2024-21412"]
        self.assertEqual(rec["uid"], "CVE-2024-21412")
        self.assertEqual(rec["cve_id"], "CVE-2024-21412")
        self.assertEqual(rec["source"], "msrc")
        self.assertEqual(rec["source_id"], "CVE-2024-21412")
        self.assertEqual(
            rec["url"],
            "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-21412",
        )
        self.assertEqual(
            rec["title"],
            "Internet Shortcut Files Security Feature Bypass Vulnerability",
        )
        self.assertEqual(rec["severity"], "HIGH")
        self.assertEqual(rec["cvss_score"], 8.1)
        self.assertEqual(
            rec["cvss_vector"],
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
        )
        self.assertEqual(rec["cvss_version"], "3.1")
        self.assertEqual(rec["cwe"], ["CWE-693"])
        self.assertEqual(rec["published_at"], "2024-02-13T08:00:00Z")
        self.assertEqual(rec["published_precision"], "second")
        self.assertEqual(rec["modified_at"], "2024-02-15T08:00:00Z")
        self.assertEqual(
            [ref["url"] for ref in rec["references"]],
            ["https://www.cve.org/CVERecord?id=CVE-2024-21412"],
        )

    def test_moderate_maps_to_medium(self):
        rec = self.by_uid["CVE-2024-99999"]
        self.assertEqual(rec["severity"], "MEDIUM")
        self.assertEqual(rec["cvss_score"], 5.5)
        self.assertEqual(rec["published_at"], "2024-03-12T07:00:00Z")
        self.assertEqual(rec["cwe"], [])
        self.assertEqual(rec["references"], [])

    def test_missing_fields_do_not_crash(self):
        rec = self.by_uid["CVE-2024-0007"]
        self.assertEqual(rec["uid"], "CVE-2024-0007")
        self.assertIsNone(rec["title"])
        self.assertEqual(rec["severity"], "UNKNOWN")
        self.assertIsNone(rec["cvss_score"])
        self.assertIsNone(rec["published_at"])
        self.assertEqual(rec["cwe"], [])
        self.assertEqual(rec["references"], [])

    def test_parse_is_defensive(self):
        self.assertEqual(parse_msrc_page(None), [])
        self.assertEqual(parse_msrc_page({}), [])
        self.assertEqual(parse_msrc_page({"value": "no"}), [])
        self.assertEqual(parse_msrc_page({"value": [None, {}, "x"]}), [])
        rec = parse_msrc_page(
            {"value": [{"cveNumber": "CVE-2024-3333", "severity": "weird"}]}
        )[0]
        self.assertEqual(rec["severity"], "UNKNOWN")


class MsrcSyncTest(unittest.TestCase):
    def _msrc_item(self, index, offset=0):
        return {
            "cveNumber": "CVE-2024-%04d" % (offset + index),
            "cveTitle": "Title %d" % (offset + index),
            "releaseDate": "2024-01-01T00:00:00-08:00",
            "severity": "Important",
            "baseScore": "8.0",
            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
        }

    def test_sync_paginates_with_top_and_skip(self):
        page1 = {
            "@odata.count": 101,
            "value": [self._msrc_item(i) for i in range(100)],
        }
        page2 = {"@odata.count": 101, "value": [self._msrc_item(0, 100)]}
        fake = _FakeJsonClient([page1, page2])
        batches = []
        with patch("vulnalert.sources.msrc.HttpClient", return_value=fake):
            cursor = MsrcSource().sync(Config(), batches.append, None)
        self.assertIsNone(cursor)
        self.assertEqual([len(batch) for batch in batches], [100, 1])
        self.assertEqual(batches[1][0]["uid"], "CVE-2024-0100")
        self.assertEqual(len(fake.calls), 2)
        first_query = parse_qs(urlparse(fake.calls[0]["url"]).query)
        self.assertEqual(first_query["$top"], ["100"])
        self.assertEqual(first_query["$skip"], ["0"])
        second_query = parse_qs(urlparse(fake.calls[1]["url"]).query)
        self.assertEqual(second_query["$top"], ["100"])
        self.assertEqual(second_query["$skip"], ["100"])

    def test_page_limit_one_only_fetches_first_page(self):
        page1 = {
            "@odata.count": 200,
            "value": [self._msrc_item(i) for i in range(100)],
        }
        fake = _FakeJsonClient([page1])
        batches = []
        with patch("vulnalert.sources.msrc.HttpClient", return_value=fake):
            MsrcSource().sync(Config(), batches.append, None, page_limit=1)
        self.assertEqual(len(fake.calls), 1)
        self.assertEqual(len(batches), 1)
        self.assertEqual(len(batches[0]), 100)

    def test_constructor_page_limit_is_honored(self):
        page1 = {
            "@odata.count": 200,
            "value": [self._msrc_item(i) for i in range(100)],
        }
        fake = _FakeJsonClient([page1])
        batches = []
        with patch("vulnalert.sources.msrc.HttpClient", return_value=fake):
            MsrcSource(page_limit=1).sync(Config(), batches.append, None)
        self.assertEqual(len(fake.calls), 1)
        self.assertEqual(len(batches), 1)

    def test_short_page_stops(self):
        fake = _FakeJsonClient([load_fixture("msrc_page.json")])
        batches = []
        with patch("vulnalert.sources.msrc.HttpClient", return_value=fake):
            MsrcSource().sync(Config(), batches.append, None)
        self.assertEqual(len(fake.calls), 1)
        self.assertEqual(len(batches), 1)
        self.assertEqual(len(batches[0]), 3)

    def test_repeated_identical_page_stops_without_looping(self):
        page = {"value": [self._msrc_item(i) for i in range(100)]}
        fake = _FakeJsonClient([page, page])
        batches = []
        with patch("vulnalert.sources.msrc.HttpClient", return_value=fake):
            cursor = MsrcSource().sync(Config(), batches.append, None)
        self.assertIsNone(cursor)
        self.assertEqual(len(fake.calls), 2)
        self.assertEqual([len(batch) for batch in batches], [100])

    def test_page_with_only_seen_cves_stops_without_looping(self):
        items = [self._msrc_item(i) for i in range(100)]
        fake = _FakeJsonClient(
            [{"value": items}, {"value": list(reversed(items))}]
        )
        batches = []
        with patch("vulnalert.sources.msrc.HttpClient", return_value=fake):
            cursor = MsrcSource().sync(Config(), batches.append, None)
        self.assertIsNone(cursor)
        self.assertEqual(len(fake.calls), 2)
        self.assertEqual([len(batch) for batch in batches], [100])

    def test_http_errors_map_to_source_errors(self):
        with patch(
            "vulnalert.sources.msrc.HttpClient",
            return_value=_FakeJsonClient([HttpError("rate", status=429)]),
        ):
            with self.assertRaises(RateLimited):
                MsrcSource().sync(Config(), lambda batch: None, None)
        with patch(
            "vulnalert.sources.msrc.HttpClient",
            return_value=_FakeJsonClient([HttpError("down", status=503)]),
        ):
            with self.assertRaises(SourceUnavailable):
                MsrcSource().sync(Config(), lambda batch: None, None)
        with patch(
            "vulnalert.sources.msrc.HttpClient",
            return_value=_FakeJsonClient([["not", "dict"]]),
        ):
            with self.assertRaises(SourceUnavailable):
                MsrcSource().sync(Config(), lambda batch: None, None)


class OsvParseTest(unittest.TestCase):
    def test_parse_osv_record_with_cve_alias(self):
        rec = parse_osv_record(load_fixture("osv_sample.json"))
        self.assertEqual(rec["uid"], "CVE-2024-5678")
        self.assertEqual(rec["cve_id"], "CVE-2024-5678")
        self.assertEqual(
            rec["aliases"], ["GHSA-1111-2222-3333", "PYSEC-2024-1"]
        )
        self.assertEqual(rec["source"], "osv")
        self.assertEqual(rec["source_id"], "GHSA-1111-2222-3333")
        self.assertEqual(
            rec["url"],
            "https://osv.dev/vulnerability/GHSA-1111-2222-3333",
        )
        self.assertEqual(rec["title"], "Test OSV vulnerability")
        self.assertEqual(
            rec["description"], "A detailed description of the vulnerability."
        )
        self.assertEqual(rec["severity"], "MEDIUM")
        self.assertIsNone(rec["cvss_score"])
        self.assertEqual(
            rec["cvss_vector"],
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        )
        self.assertEqual(rec["cvss_version"], "3.1")
        self.assertEqual(rec["cwe"], ["CWE-79", "CWE-89"])
        self.assertEqual(rec["published_at"], "2024-01-15T10:00:00Z")
        self.assertEqual(rec["published_precision"], "second")
        self.assertEqual(rec["modified_at"], "2024-02-16T08:16:32Z")
        self.assertIn("PyPI:demo-pkg", rec["affected"])
        self.assertIn("fixed 1.4.2", rec["affected"])
        self.assertEqual(
            [ref["url"] for ref in rec["references"]],
            [
                "https://example.test/osv/GHSA-1111-2222-3333",
                "https://example.test/advisory",
            ],
        )

    def test_without_cve_uses_osv_id(self):
        rec = parse_osv_record(
            {
                "id": "OSV-2024-1",
                "aliases": ["GHSA-xxxx-yyyy-zzzz"],
                "summary": "No CVE here",
                "published": "2024-06-01T00:00:00Z",
                "database_specific": {"severity": "HIGH"},
            }
        )
        self.assertEqual(rec["uid"], "OSV-2024-1")
        self.assertIsNone(rec["cve_id"])
        self.assertEqual(rec["aliases"], ["GHSA-xxxx-yyyy-zzzz"])
        self.assertEqual(rec["severity"], "HIGH")

    def test_parse_osv_is_defensive(self):
        rec = parse_osv_record({})
        self.assertEqual(rec["uid"], "")
        self.assertEqual(rec["source"], "osv")
        self.assertEqual(rec["severity"], "UNKNOWN")
        self.assertEqual(parse_osv_record(None)["uid"], "")
        rec = parse_osv_record(
            {
                "id": "OSV-2024-2",
                "aliases": [None, 123, "CVE-2024-9999"],
                "affected": [None, {}, {"package": {"name": "foo"}}],
                "references": [None, "https://example.test/ref"],
            }
        )
        self.assertEqual(rec["uid"], "CVE-2024-9999")
        self.assertIn("foo", rec["affected"])
        self.assertEqual(
            [ref["url"] for ref in rec["references"]],
            ["https://example.test/ref"],
        )


def _zip_bytes(entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, payload in entries.items():
            data = payload if isinstance(payload, str) else json.dumps(payload)
            zf.writestr(name, data)
    return buf.getvalue()


class _FakeOsvClient:
    def __init__(self, files):
        self.files = files
        self.calls = []
        self.destinations = []

    def download(self, url, dest_path):
        self.calls.append(url)
        self.destinations.append(dest_path)
        value = self.files.get(url)
        if value is None:
            raise HttpError("HTTP 404 for %s" % url, status=404, url=url)
        if isinstance(value, Exception):
            raise value
        with open(dest_path, "wb") as fh:
            fh.write(value)


class OsvSyncTest(unittest.TestCase):
    def test_empty_ecosystems_makes_no_requests(self):
        batches = []
        with patch(
            "vulnalert.sources.osv.HttpClient",
            side_effect=AssertionError("HttpClient must not be constructed"),
        ):
            cursor = OsvSource().sync(Config(), batches.append, None)
        self.assertIsNone(cursor)
        self.assertEqual(batches, [])

    def test_sync_emits_batches_and_deletes_temp_file(self):
        sample = load_fixture("osv_sample.json")
        second = {
            "id": "OSV-2024-42",
            "summary": "Second issue",
            "modified": "2024-06-02T00:00:00Z",
        }
        fake = _FakeOsvClient(
            {OSV_PYPI_URL: _zip_bytes({"a.json": sample, "b.json": second})}
        )
        batches = []
        created = []
        with tempfile.TemporaryDirectory() as tmp:
            def fake_mkstemp(*args, **kwargs):
                path = os.path.join(tmp, "osv-%d.zip" % len(created))
                fd = os.open(path, os.O_CREAT | os.O_RDWR)
                created.append(path)
                return fd, path

            with patch(
                "vulnalert.sources.osv.HttpClient", return_value=fake
            ), patch(
                "vulnalert.sources.osv.tempfile.mkstemp",
                side_effect=fake_mkstemp,
            ):
                cursor = OsvSource().sync(
                    Config(osv_ecosystems=["PyPI"]), batches.append, None
                )
            self.assertIsNone(cursor)
            self.assertEqual(fake.calls, [OSV_PYPI_URL])
            self.assertEqual(len(batches), 1)
            self.assertEqual(
                [rec["uid"] for rec in batches[0]],
                ["CVE-2024-5678", "OSV-2024-42"],
            )
            self.assertEqual(len(created), 1)
            self.assertEqual(fake.destinations, created)
            self.assertFalse(os.path.exists(created[0]))

    def test_emits_in_batches_of_500(self):
        entries = {
            "v%04d.json" % i: {
                "id": "OSV-2024-%04d" % i,
                "modified": "2024-01-01T00:00:00Z",
            }
            for i in range(501)
        }
        fake = _FakeOsvClient({OSV_PYPI_URL: _zip_bytes(entries)})
        batches = []
        with tempfile.TemporaryDirectory() as tmp:
            def fake_mkstemp(*args, **kwargs):
                path = os.path.join(tmp, "osv-batch.zip")
                fd = os.open(path, os.O_CREAT | os.O_RDWR)
                return fd, path

            with patch(
                "vulnalert.sources.osv.HttpClient", return_value=fake
            ), patch(
                "vulnalert.sources.osv.tempfile.mkstemp",
                side_effect=fake_mkstemp,
            ):
                OsvSource().sync(
                    Config(osv_ecosystems=["PyPI"]), batches.append, None
                )
            self.assertEqual([len(batch) for batch in batches], [500, 1])
            self.assertFalse(os.path.exists(os.path.join(tmp, "osv-batch.zip")))

    def test_skips_non_json_and_broken_entries(self):
        good = {"id": "OSV-2024-7", "summary": "ok"}
        fake = _FakeOsvClient(
            {
                OSV_PYPI_URL: _zip_bytes(
                    {
                        "README.txt": "not json",
                        "bad.json": "{not json",
                        "good.json": good,
                    }
                )
            }
        )
        batches = []
        with tempfile.TemporaryDirectory() as tmp:
            def fake_mkstemp(*args, **kwargs):
                path = os.path.join(tmp, "osv-skip.zip")
                fd = os.open(path, os.O_CREAT | os.O_RDWR)
                return fd, path

            with patch(
                "vulnalert.sources.osv.HttpClient", return_value=fake
            ), patch(
                "vulnalert.sources.osv.tempfile.mkstemp",
                side_effect=fake_mkstemp,
            ):
                OsvSource().sync(
                    Config(osv_ecosystems=["PyPI"]), batches.append, None
                )
        self.assertEqual(
            [[rec["uid"] for rec in batch] for batch in batches],
            [["OSV-2024-7"]],
        )

    def test_one_ecosystem_failure_continues_to_next(self):
        broken_url = "https://osv-vulnerabilities.storage.googleapis.com/Broken/all.zip"
        fake = _FakeOsvClient(
            {
                broken_url: HttpError("upstream down", status=503),
                OSV_PYPI_URL: _zip_bytes(
                    {"a.json": {"id": "OSV-2024-1", "summary": "ok"}}
                ),
            }
        )
        batches = []
        with tempfile.TemporaryDirectory() as tmp:
            def fake_mkstemp(*args, **kwargs):
                path = os.path.join(tmp, "osv-%d.zip" % len(batches))
                fd = os.open(path, os.O_CREAT | os.O_RDWR)
                return fd, path

            with patch(
                "vulnalert.sources.osv.HttpClient", return_value=fake
            ), patch(
                "vulnalert.sources.osv.tempfile.mkstemp",
                side_effect=fake_mkstemp,
            ):
                cursor = OsvSource().sync(
                    Config(osv_ecosystems=["Broken", "PyPI"]),
                    batches.append,
                    None,
                )
            self.assertIsNone(cursor)
            self.assertEqual(fake.calls, [broken_url, OSV_PYPI_URL])
            self.assertEqual(
                [rec["uid"] for batch in batches for rec in batch],
                ["OSV-2024-1"],
            )
            self.assertEqual(
                [name for name in os.listdir(tmp) if name.endswith(".zip")], []
            )

    def test_all_ecosystems_failing_raises_mapped_error(self):
        broken_url = "https://osv-vulnerabilities.storage.googleapis.com/Broken/all.zip"
        for error, expected in (
            (HttpError("rate", status=429), RateLimited),
            (HttpError("down", status=503), SourceUnavailable),
        ):
            fake = _FakeOsvClient({broken_url: error})
            with tempfile.TemporaryDirectory() as tmp:
                def fake_mkstemp(*args, **kwargs):
                    path = os.path.join(tmp, "osv-fail.zip")
                    fd = os.open(path, os.O_CREAT | os.O_RDWR)
                    return fd, path

                with patch(
                    "vulnalert.sources.osv.HttpClient", return_value=fake
                ), patch(
                    "vulnalert.sources.osv.tempfile.mkstemp",
                    side_effect=fake_mkstemp,
                ):
                    with self.assertRaises(expected):
                        OsvSource().sync(
                            Config(osv_ecosystems=["Broken"]),
                            lambda batch: None,
                            None,
                        )
                self.assertFalse(os.path.exists(os.path.join(tmp, "osv-fail.zip")))

    def test_invalid_zip_raises_unavailable_and_cleans_temp(self):
        fake = _FakeOsvClient({OSV_PYPI_URL: b"not a zip"})
        with tempfile.TemporaryDirectory() as tmp:
            def fake_mkstemp(*args, **kwargs):
                path = os.path.join(tmp, "osv-badzip.zip")
                fd = os.open(path, os.O_CREAT | os.O_RDWR)
                return fd, path

            with patch(
                "vulnalert.sources.osv.HttpClient", return_value=fake
            ), patch(
                "vulnalert.sources.osv.tempfile.mkstemp",
                side_effect=fake_mkstemp,
            ):
                with self.assertRaises(SourceUnavailable):
                    OsvSource().sync(
                        Config(osv_ecosystems=["PyPI"]),
                        lambda batch: None,
                        None,
                    )
            self.assertFalse(os.path.exists(os.path.join(tmp, "osv-badzip.zip")))


class CnnvdParseTest(unittest.TestCase):
    def setUp(self):
        self.records = parse_cnnvd_page(load_fixture("cnnvd_page.json"))
        self.assertEqual(len(self.records), 2)
        self.first, self.second = self.records

    def test_maps_chinese_title_description_and_cve(self):
        rec = self.first
        self.assertEqual(rec["uid"], "CVE-2024-1234")
        self.assertEqual(rec["cve_id"], "CVE-2024-1234")
        self.assertEqual(rec["aliases"], ["CNNVD-202403-1234"])
        self.assertEqual(rec["source"], "cnnvd")
        self.assertEqual(rec["source_id"], "CNNVD-202403-1234")
        self.assertEqual(rec["title_zh"], "Apache Example 远程代码执行漏洞")
        self.assertEqual(
            rec["description_zh"],
            "Apache Example 存在远程代码执行漏洞，攻击者可利用该漏洞执行任意代码。",
        )
        self.assertIsNone(rec["title"])
        self.assertEqual(rec["severity"], "CRITICAL")
        self.assertEqual(rec["affected"], "Apache Example")
        self.assertEqual(rec["url"], "https://www.cnnvd.org.cn/frontend/detail?vulId=c1")
        # CNNVD 的发布时间为北京时间，归一化为 UTC
        self.assertEqual(rec["published_at"], "2024-03-29T07:00:00Z")
        self.assertEqual(rec["published_precision"], "second")
        self.assertEqual(rec["modified_at"], "2024-04-12T02:20:30Z")

    def test_record_without_cve_uses_cnnvd_id(self):
        rec = self.second
        self.assertEqual(rec["uid"], "CNNVD-202403-5678")
        self.assertIsNone(rec["cve_id"])
        self.assertEqual(rec["aliases"], [])
        self.assertEqual(rec["title_zh"], "某产品信息泄露漏洞")
        self.assertEqual(
            rec["description_zh"], "某产品存在信息泄露漏洞，可能导致敏感信息泄露。"
        )
        self.assertEqual(rec["severity"], "MEDIUM")
        self.assertEqual(rec["published_at"], "2024-03-30T00:00:00Z")
        self.assertEqual(rec["published_precision"], "date")

    def test_html_challenge_raises_source_unavailable(self):
        challenge = (
            "<!DOCTYPE html><html><head><meta charset=utf-8>"
            "<title>国家信息安全漏洞库</title></head>"
            "<body><div id=app></div>"
            "<script>if (window.screen.width < 1024) {}</script>"
            "</body></html>"
        )
        with self.assertRaises(SourceUnavailable):
            parse_cnnvd_page(challenge)
        with self.assertRaises(SourceUnavailable):
            parse_cnnvd_page("")

    def test_error_json_raises_source_unavailable(self):
        error = {
            "code": 5111,
            "success": False,
            "message": "缺少必要的签名校验参数！",
            "data": None,
        }
        with self.assertRaises(SourceUnavailable) as ctx:
            parse_cnnvd_page(error)
        self.assertIn("5111", str(ctx.exception))
        with self.assertRaises(SourceUnavailable):
            parse_cnnvd_page({"message": "非法访问", "code": 4030})

    def test_unexpected_shape_raises_source_unavailable(self):
        for bad in (None, 42, {"foo": "bar"}, {"unexpected": []}):
            with self.assertRaises(SourceUnavailable):
                parse_cnnvd_page(bad)

    def test_accepts_json_text_and_list_wrappers(self):
        fixture = load_fixture("cnnvd_page.json")
        text_records = parse_cnnvd_page(json.dumps(fixture, ensure_ascii=False))
        self.assertEqual(
            [rec["uid"] for rec in text_records],
            ["CVE-2024-1234", "CNNVD-202403-5678"],
        )
        list_records = parse_cnnvd_page(
            fixture["data"]["records"]
        )
        self.assertEqual(len(list_records), 2)
        empty = parse_cnnvd_page({"code": 200, "data": {"records": []}})
        self.assertEqual(empty, [])

    def test_skips_broken_items(self):
        records = parse_cnnvd_page(
            {
                "code": 200,
                "data": {
                    "records": [
                        None,
                        "x",
                        {},
                        {"cnnvdId": "CNNVD-202401-0001"},
                    ]
                },
            }
        )
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["uid"], "CNNVD-202401-0001")
        self.assertIsNone(records[0]["title_zh"])


class CnnvdSyncTest(unittest.TestCase):
    def test_sync_emits_parsed_records(self):
        fake = _FakeJsonClient([load_fixture("cnnvd_page.json")])
        batches = []
        with patch("vulnalert.sources.cnnvd.HttpClient", return_value=fake):
            cursor = CnnvdSource().sync(Config(), batches.append, None)
        self.assertIsNone(cursor)
        self.assertEqual(len(fake.calls), 1)
        self.assertEqual(fake.calls[0]["url"], CNNVD_LIST_URL)
        self.assertEqual(len(batches), 1)
        self.assertEqual(
            [rec["uid"] for rec in batches[0]],
            ["CVE-2024-1234", "CNNVD-202403-5678"],
        )
        self.assertEqual(
            batches[0][0]["title_zh"], "Apache Example 远程代码执行漏洞"
        )

    def test_error_json_raises_source_unavailable(self):
        fake = _FakeJsonClient(
            [
                {
                    "code": 5111,
                    "success": False,
                    "message": "缺少必要的签名校验参数！",
                    "data": None,
                }
            ]
        )
        with patch("vulnalert.sources.cnnvd.HttpClient", return_value=fake):
            with self.assertRaises(SourceUnavailable):
                CnnvdSource().sync(Config(), lambda batch: None, None)

    def test_challenge_html_or_invalid_json_maps_to_unavailable(self):
        # HttpClient.get_json 对 HTML 挑战页会抛出 invalid JSON 的 HttpError
        fake = _FakeJsonClient(
            [HttpError("invalid JSON from https://www.cnnvd.org.cn/：<html>")]
        )
        with patch("vulnalert.sources.cnnvd.HttpClient", return_value=fake):
            with self.assertRaises(SourceUnavailable):
                CnnvdSource().sync(Config(), lambda batch: None, None)
        # 若直接返回 HTML 字符串，也应按 challenge 处理
        fake = _FakeJsonClient(["<!DOCTYPE html><html><title>国家信息安全漏洞库</title></html>"])
        with patch("vulnalert.sources.cnnvd.HttpClient", return_value=fake):
            with self.assertRaises(SourceUnavailable):
                CnnvdSource().sync(Config(), lambda batch: None, None)

    def test_unexpected_response_raises_source_unavailable(self):
        fake = _FakeJsonClient([{"hello": "world"}])
        with patch("vulnalert.sources.cnnvd.HttpClient", return_value=fake):
            with self.assertRaises(SourceUnavailable):
                CnnvdSource().sync(Config(), lambda batch: None, None)


class ExtendedRegistryTest(unittest.TestCase):
    def test_registry_resolves_all_extended_sources(self):
        self.assertIs(SOURCE_REGISTRY["github"], GithubAdvisorySource)
        self.assertIs(SOURCE_REGISTRY["msrc"], MsrcSource)
        self.assertIs(SOURCE_REGISTRY["osv"], OsvSource)
        self.assertIs(SOURCE_REGISTRY["cnnvd"], CnnvdSource)
        self.assertEqual(GithubAdvisorySource.name, "github")
        self.assertEqual(MsrcSource.name, "msrc")
        self.assertEqual(OsvSource.name, "osv")
        self.assertEqual(CnnvdSource.name, "cnnvd")
        for cls in (GithubAdvisorySource, MsrcSource, OsvSource, CnnvdSource):
            self.assertTrue(issubclass(cls, BaseSource))


if __name__ == "__main__":
    unittest.main()
