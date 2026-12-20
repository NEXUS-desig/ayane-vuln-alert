"""Task 8：端到端集成测试——临时目录建库 → 多源记录落库 → 真实 HTTP 服务验证。

覆盖（对应 spec §5.7 的集成样本清单）：多源合并、KEV 覆盖（KEV 先到 / 后到
两种顺序）、仅日期精度、中文标题/描述（CNNVD 样本，含中文关键词 FTS 搜索），
以及北京时间秒级文本、别名解析、统计、400/404、限流、并发混合读取、服务关闭
与临时目录清理。

样本记录与来源适配器的输出同形（``make_record`` 之前的字段集），解析层面
的保真由 ``tests/test_sources_core.py`` / ``tests/test_sources_ext.py`` 覆盖。
"""

from __future__ import annotations

import http.client
import json
import os
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from http.server import ThreadingHTTPServer
from urllib.parse import quote

from vulnalert import api, db, merge, server
from vulnalert.config import Config

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEB_DIR = os.path.join(PROJECT_ROOT, "web")

# NVD + KEV + GitHub 三源同 CVE 的样本（另由 CNNVD 补充中文标题/描述）
CANONICAL = "CVE-2024-1234"
GHSA_ALIAS = "GHSA-aaaa-bbbb-cccc"
CNNVD_ID = "CNNVD-202405-1234"
# 只有 NVD 的样本
NVD_ONLY = "CVE-2024-2000"
# 只有 KEV 的样本（仅日期精度）
KEV_ONLY = "CVE-2019-1100"
# 只有 GitHub 且永远没有 CVE 的样本
GHSA_STANDALONE = "GHSA-zzzz-1111"
# 先以 GHSA 入库、随后补充 CVE 的样本（行升级 + 别名）
GHSA_UPGRADED = "GHSA-dddd-eeee-ffff"
UPGRADED_CVE = "CVE-2023-7777"

NVD_1234_URL = "https://nvd.nist.gov/vuln/detail/CVE-2024-1234"
GHSA_1234_URL = "https://github.com/advisories/GHSA-aaaa-bbbb-cccc"

# 中文标题/描述（CNNVD 样式：产品名 + 中文漏洞名，FTS5 unicode61 按空格分词）
TITLE_ZH = "OpenSSL TLS 握手缓冲区溢出漏洞"
DESCRIPTION_ZH = (
    "OpenSSL 的 TLS 握手处理存在堆缓冲区溢出。"
    "远程攻击者可利用该漏洞执行任意代码。"
)
# 两种落库顺序：KEV 先到 / 后到（CNNVD 与 KEV 分居两端，同时验证中文合并顺序无关）
KEV_FIRST_ORDER = ("kev", "nvd", "github", "cnnvd")
KEV_LAST_ORDER = ("cnnvd", "nvd", "github", "kev")


# ---------------------------------------------------------------------------
# 样本：与各来源适配器 parse_* 的输出同形
# ---------------------------------------------------------------------------


def nvd_records():
    """NVD 输出：CVE-2024-1234（多源合并主体）+ CVE-2024-2000（仅 NVD）。"""
    return [
        {
            "uid": CANONICAL,
            "cve_id": CANONICAL,
            "title": "OpenSSL buffer overflow in TLS handshake",
            "description": (
                "A heap buffer overflow in the OpenSSL TLS handshake handler "
                "allows remote code execution."
            ),
            "severity": "HIGH",
            "cvss_score": 8.1,
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "cvss_version": "3.1",
            "cwe": ["CWE-787"],
            "affected": "OpenSSL 3.0 - 3.0.14",
            "references": [
                {"url": NVD_1234_URL, "title": "NVD detail"},
                {
                    "url": "https://www.openwall.com/lists/oss-security/2024/05/01/1",
                    "title": "Mailing list",
                },
            ],
            "source": "nvd",
            "source_id": CANONICAL,
            "url": NVD_1234_URL,
            "published_at": "2024-05-01T12:00:00Z",
            "modified_at": "2024-05-02T03:04:05Z",
        },
        {
            "uid": NVD_ONLY,
            "cve_id": NVD_ONLY,
            "title": "Apache critical remote code execution",
            "description": "Unauthenticated remote code execution in Apache httpd.",
            "severity": "CRITICAL",
            "cvss_score": 9.8,
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "cvss_version": "3.1",
            "cwe": ["CWE-94"],
            "source": "nvd",
            "source_id": NVD_ONLY,
            "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-2000",
            "published_at": "2024-06-01T00:00:00Z",
        },
    ]


def kev_records():
    """CISA KEV 输出：仅日期精度（dateAdded 补 00:00:00 并标注 date）。"""
    return [
        {
            "uid": CANONICAL,
            "cve_id": CANONICAL,
            "title": "OpenSSL OpenSSL buffer overflow in TLS handshake",
            "description": "Known exploited OpenSSL TLS handshake buffer overflow.",
            "source": "cisa-kev",
            "source_id": CANONICAL,
            "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            "published_at": "2024-05-03",
            "published_precision": "date",
            "in_kev": True,
            "kev_date_added": "2024-05-03",
            "kev_due_date": "2024-05-24",
            "kev_action": "Apply the mitigations listed in the vendor advisory.",
            "kev_ransomware": True,
            "cwe": ["CWE-787"],
        },
        {
            "uid": KEV_ONLY,
            "cve_id": KEV_ONLY,
            "title": "Microsoft Office memory corruption",
            "description": "Memory corruption in Microsoft Office is exploited.",
            "source": "cisa-kev",
            "source_id": KEV_ONLY,
            "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            "published_at": "2019-06-01",
            "published_precision": "date",
            "in_kev": True,
            "kev_date_added": "2019-06-01",
            "kev_due_date": "2019-06-29",
            "kev_action": "Apply updates per vendor instructions.",
            "kev_ransomware": False,
        },
    ]


def github_records():
    """GitHub Advisory 输出：含 CVE 的公告、GHSA 升级、纯 GHSA 公告。"""
    return [
        # 1) GHSA 先独立入库（无 CVE）
        {
            "uid": GHSA_UPGRADED,
            "title": "Token leak in example-auth",
            "description": "Long-lived tokens leaked in example-auth logs.",
            "severity": "MEDIUM",
            "cvss_score": 5.3,
            "source": "github",
            "source_id": GHSA_UPGRADED,
            "url": "https://github.com/advisories/" + GHSA_UPGRADED,
            "published_at": "2024-01-15T00:00:00Z",
        },
        # 2) 同一公告后来带上了 CVE：旧行并入 CVE 行，GHSA 变别名
        {
            "uid": UPGRADED_CVE,
            "cve_id": UPGRADED_CVE,
            "title": "Token leak in example-auth",
            "description": "Long-lived tokens leaked in example-auth logs.",
            "severity": "MEDIUM",
            "cvss_score": 5.3,
            "aliases": [GHSA_UPGRADED],
            "source": "github",
            "source_id": GHSA_UPGRADED,
            "url": "https://github.com/advisories/" + GHSA_UPGRADED,
            "published_at": "2024-01-15T00:00:00Z",
            "modified_at": "2024-02-01T00:00:00Z",
        },
        # 3) 多源合并主体：GHSA 公告关联到 CVE-2024-1234
        {
            "uid": CANONICAL,
            "cve_id": CANONICAL,
            "title": "OpenSSL TLS handshake overflow (GHSA-aaaa-bbbb-cccc)",
            "description": "GitHub advisory: a crafted ClientHello crashes OpenSSL.",
            "severity": "CRITICAL",
            "cvss_score": 9.8,
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
            "cvss_version": "3.1",
            "cwe": ["CWE-787"],
            "affected": "pip: openssl-python < 2.0.1",
            "references": [{"url": GHSA_1234_URL, "title": ""}],
            "aliases": [GHSA_ALIAS],
            "source": "github",
            "source_id": GHSA_ALIAS,
            "url": GHSA_1234_URL,
            "published_at": "2024-05-02T09:30:00Z",
            "modified_at": "2024-05-04T06:00:00Z",
        },
        # 4) 纯 GHSA（无 CVE），永远独立成行
        {
            "uid": GHSA_STANDALONE,
            "title": "Denial of service in example library",
            "description": "A malformed request crashes the example library.",
            "severity": "LOW",
            "cvss_score": 3.1,
            "source": "github",
            "source_id": GHSA_STANDALONE,
            "url": "https://github.com/advisories/" + GHSA_STANDALONE,
            "published_at": "2024-05-02T01:02:03Z",
        },
    ]


def cnnvd_records():
    """CNNVD 输出：同一 CVE 的中文标题/描述（补充中文内容，不改英文主字段）。"""
    return [
        {
            "uid": CANONICAL,
            "cve_id": CANONICAL,
            "title_zh": TITLE_ZH,
            "description_zh": DESCRIPTION_ZH,
            "severity": "HIGH",
            "cwe": ["CWE-787"],
            "affected": "OpenSSL TLS",
            "source": "cnnvd",
            "source_id": CNNVD_ID,
            "url": "https://www.cnnvd.org.cn/frontend/detail?vulId=" + CNNVD_ID,
            "published_at": "2024-05-02T00:30:00Z",
            "published_precision": "second",
            "modified_at": "2024-05-02T02:00:00Z",
            "aliases": [CNNVD_ID, CANONICAL],
        },
    ]


BUILDERS = {
    "nvd": nvd_records,
    "kev": kev_records,
    "github": github_records,
    "cnnvd": cnnvd_records,
}

# 期望的列表顺序（published_desc）
EXPECTED_ORDER = [NVD_ONLY, GHSA_STANDALONE, CANONICAL, UPGRADED_CVE, KEV_ONLY]
EXPECTED_TOTAL = 5
EXPECTED_KEV_COUNT = 2


def seed(conn, order):
    """按给定来源顺序把样本落库（每个来源内保持固定次序）。"""
    for name in order:
        for record in BUILDERS[name]():
            merge.store_record(conn, record)


def seed_sync_state(conn):
    """写入一条成功的同步状态，供 /api/sources 与 stats.last_sync 断言。"""
    conn.execute(
        "INSERT INTO sync_state "
        "(source, cursor, last_success_at, last_attempt_at, last_error, item_count) "
        "VALUES (?, ?, ?, ?, NULL, ?)",
        ("nvd", "2024-06-01T00:00:00Z", "2024-06-01T00:00:00Z",
         "2024-06-01T00:00:00Z", 2),
    )
    conn.commit()


# ---------------------------------------------------------------------------
# 集成测试主体：临时库 + 真实 ThreadingHTTPServer
# ---------------------------------------------------------------------------


class IntegrationFlows:
    """被两个顺序子类共享的集成流程（mixin，本身不是 TestCase）。"""

    ORDER: tuple[str, ...] = ()

    def setUp(self):
        self._stopped = False
        self._tmp_cleaned = False
        self._tmp = tempfile.TemporaryDirectory(prefix="vulnalert-it-")
        # 放在子目录里，顺带验证 db.connect 会自建父目录
        self.db_path = os.path.join(self._tmp.name, "data", "vulns.db")
        self.conn = db.connect(self.db_path)
        db.init_db(self.conn)
        seed(self.conn, self.ORDER)
        seed_sync_state(self.conn)

        self.config = Config(db_path=self.db_path)
        self.config.rate_limit_enabled = False
        self.config.sync_enabled = False

        handler = server.make_handler(self.config, self.db_path, web_dir=WEB_DIR)
        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.port = self._httpd.server_address[1]
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self._thread.start()

    def tearDown(self):
        self._stop_server()
        if self.conn is not None:
            self.conn.close()
            self.conn = None
        self._cleanup_tempdir()

    # ---- 基础设施 ----

    def _stop_server(self):
        if self._stopped:
            return not self._thread.is_alive()
        self._stopped = True
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=5)
        return not self._thread.is_alive()

    def _cleanup_tempdir(self):
        if self._tmp_cleaned:
            return
        self._tmp_cleaned = True
        self._tmp.cleanup()

    def _request(self, path, method="GET", headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request(method, path, headers=headers or {})
            resp = conn.getresponse()
            body = resp.read()
            hdrs = {key.lower(): value for key, value in resp.getheaders()}
            return resp.status, hdrs, body
        finally:
            conn.close()

    def _json(self, path, expected_status=200):
        status, hdrs, body = self._request(path)
        self.assertEqual(
            status,
            expected_status,
            "%s -> HTTP %s: %r" % (path, status, body[:200]),
        )
        try:
            data = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            self.fail("%s 返回的不是 JSON: %r" % (path, body[:200]))
        return data, hdrs

    def _list(self, query=""):
        data, _ = self._json("/api/vulnerabilities" + query)
        return data

    def _detail(self, uid):
        data, _ = self._json("/api/vulnerabilities/" + quote(uid, safe=""))
        return data

    # ---- 列表 / 搜索 / 合并 ----

    def test_list_search_returns_single_merged_record(self):
        data = self._list("?q=" + CANONICAL)
        self.assertEqual(data["total"], 1)
        self.assertEqual(data["total_pages"], 1)
        self.assertEqual(data["page"], 1)
        self.assertEqual(data["page_size"], 20)
        self.assertEqual(len(data["items"]), 1)
        item = data["items"][0]
        self.assertEqual(item["uid"], CANONICAL)
        self.assertEqual(item["cve_id"], CANONICAL)
        # 核心描述字段来自更高权威来源 NVD，而不是 GitHub / KEV
        self.assertEqual(item["title"], "OpenSSL buffer overflow in TLS handshake")
        self.assertIn("heap buffer overflow", item["description"])
        self.assertEqual(item["severity"], "HIGH")
        self.assertEqual(item["cvss_score"], 8.1)
        self.assertEqual(item["cvss_version"], "3.1")
        self.assertEqual(item["cwe"], ["CWE-787"])
        self.assertEqual(item["affected"], "OpenSSL 3.0 - 3.0.14")
        self.assertEqual(item["source"], "nvd")
        # 中文由 CNNVD 补充；英文主字段仍为 NVD 原文，互不覆盖
        self.assertEqual(item["title_zh"], TITLE_ZH)
        self.assertEqual(item["description_zh"], DESCRIPTION_ZH)
        self.assertEqual(item["description"], (
            "A heap buffer overflow in the OpenSSL TLS handshake handler "
            "allows remote code execution."
        ))

    def test_chinese_fields_merge_and_search_via_fts(self):
        """spec §5.7：中文标题/描述样本可被合并、原样返回，并能用中文关键词 FTS 搜到。"""
        # 列表与详情都返回合并后的中文字段（CNNVD 补齐，英文保持 NVD）
        detail = self._detail(CANONICAL)["vulnerability"]
        self.assertEqual(detail["title_zh"], TITLE_ZH)
        self.assertEqual(detail["description_zh"], DESCRIPTION_ZH)
        self.assertEqual(detail["title"], "OpenSSL buffer overflow in TLS handshake")
        # CNNVD 的 severity/affected 权威度低于 NVD，不覆盖英文主字段
        self.assertEqual(detail["severity"], "HIGH")
        self.assertEqual(detail["affected"], "OpenSSL 3.0 - 3.0.14")

        # 中文关键词经 FTS 命中：标题前缀、标题整词、描述前缀、描述整词
        for keyword in ("握手缓冲区溢出", TITLE_ZH, "远程攻击者", "握手处理"):
            data = self._list("?q=" + quote(keyword, safe=""))
            self.assertEqual(data["total"], 1, keyword)
            self.assertEqual(data["items"][0]["uid"], CANONICAL, keyword)
            self.assertEqual(data["items"][0]["title_zh"], TITLE_ZH, keyword)
        # 不存在的关键词返回 0（而非 500 或退化成全量）
        self.assertEqual(self._list("?q=" + quote("不存在的漏洞"))["total"], 0)
        # 中文关键词与其它筛选条件可叠加
        self.assertEqual(
            self._list("?q=" + quote("远程攻击者") + "&kev=1")["total"], 1
        )
        self.assertEqual(
            self._list("?q=" + quote("远程攻击者") + "&source=cnnvd")["total"], 1
        )
        # 仅日期 / 其它记录没有中文内容，不应被中文查询命中
        self.assertIsNone(self._detail(KEV_ONLY)["vulnerability"]["title_zh"])

    def test_search_by_keyword_and_title(self):
        for query in ("?q=openssl", "?q=TLS+handshake", "?q=handshake"):
            data = self._list(query)
            self.assertEqual(data["total"], 1, query)
            self.assertEqual(data["items"][0]["uid"], CANONICAL, query)
        # 不存在的关键词
        self.assertEqual(self._list("?q=zzzz-no-such-vuln")["total"], 0)

    def test_kev_flag_and_kev_fields_present(self):
        item = self._list("?q=" + CANONICAL)["items"][0]
        self.assertEqual(item["in_kev"], 1)
        self.assertEqual(item["kev_date_added"], "2024-05-03T00:00:00Z")
        self.assertEqual(item["kev_date_added_text"], "2024-05-03 00:00:00")
        self.assertEqual(item["kev_due_date"], "2024-05-24T00:00:00Z")
        self.assertEqual(item["kev_due_date_text"], "2024-05-24 00:00:00")
        self.assertEqual(
            item["kev_action"],
            "Apply the mitigations listed in the vendor advisory.",
        )
        self.assertEqual(item["kev_ransomware"], 1)

        # 仅 KEV（KEV 先到 / KEV 后到都一样）也有 KEV 标记
        only = self._detail(KEV_ONLY)["vulnerability"]
        self.assertEqual(only["in_kev"], 1)
        self.assertEqual(only["kev_due_date_text"], "2019-06-29 00:00:00")

    def test_published_time_text_is_beijing_seconds(self):
        item = self._list("?q=" + CANONICAL)["items"][0]
        self.assertEqual(item["published_at"], "2024-05-01T12:00:00Z")
        self.assertEqual(item["published_precision"], "second")
        self.assertEqual(item["published_at_text"], "2024-05-01 20:00:00")
        # 更新时间取最新：GitHub 的 2024-05-04T06:00:00Z
        self.assertEqual(item["modified_at"], "2024-05-04T06:00:00Z")
        self.assertEqual(item["modified_at_text"], "2024-05-04 14:00:00")

        nvd_only = self._list("?q=" + NVD_ONLY)["items"][0]
        self.assertEqual(nvd_only["published_at_text"], "2024-06-01 08:00:00")

        # 纯 GHSA 行没有 CVE，标识不进 FTS 索引，只能按 uid 取详情
        ghsa = self._detail(GHSA_STANDALONE)["vulnerability"]
        self.assertEqual(ghsa["published_at_text"], "2024-05-02 09:02:03")
        self.assertEqual(ghsa["published_precision"], "second")

    def test_date_precision_keeps_midnight(self):
        item = self._detail(KEV_ONLY)["vulnerability"]
        self.assertEqual(item["published_at"], "2019-06-01T00:00:00Z")
        self.assertEqual(item["published_precision"], "date")
        # 仅日期精度不做 +8 小时偏移，固定 00:00:00
        self.assertEqual(item["published_at_text"], "2019-06-01 00:00:00")
        # KEV 只提供日期：即使三源合并记录里 published 是秒级，KEV 字段仍是日期精度
        merged = self._detail(CANONICAL)["vulnerability"]
        self.assertEqual(merged["kev_date_added_text"], "2024-05-03 00:00:00")

    def test_merged_record_collects_all_sources(self):
        item = self._list("?q=" + CANONICAL)["items"][0]
        self.assertEqual(
            sorted(entry["source"] for entry in item["sources"]),
            ["cisa-kev", "cnnvd", "github", "nvd"],
        )
        github_entry = [
            entry for entry in item["sources"] if entry["source"] == "github"
        ][0]
        self.assertEqual(github_entry["source_id"], GHSA_ALIAS)
        self.assertEqual(github_entry["url"], GHSA_1234_URL)
        cnnvd_entry = [
            entry for entry in item["sources"] if entry["source"] == "cnnvd"
        ][0]
        self.assertEqual(cnnvd_entry["source_id"], CNNVD_ID)
        # 参考链接做并集
        urls = {ref["url"] for ref in item["references"]}
        self.assertEqual(
            urls,
            {
                NVD_1234_URL,
                "https://www.openwall.com/lists/oss-security/2024/05/01/1",
                GHSA_1234_URL,
            },
        )

    def test_github_only_row_upgrades_to_cve_and_keeps_alias(self):
        counts = self.conn.execute(
            "SELECT uid FROM vulnerabilities WHERE uid IN (?, ?)",
            (GHSA_UPGRADED, UPGRADED_CVE),
        ).fetchall()
        self.assertEqual([row["uid"] for row in counts], [UPGRADED_CVE])
        data = self._list("?q=" + UPGRADED_CVE)
        self.assertEqual(data["total"], 1)
        self.assertEqual(data["items"][0]["uid"], UPGRADED_CVE)

        detail = self._detail(GHSA_UPGRADED)
        self.assertEqual(detail["vulnerability"]["uid"], UPGRADED_CVE)
        self.assertEqual(detail["aliases"], [GHSA_UPGRADED])

    # ---- 筛选 / 排序 / 分页 ----

    def test_filters_and_sorting(self):
        self.assertEqual(
            [item["uid"] for item in self._list("")["items"]], EXPECTED_ORDER
        )

        kev = self._list("?kev=1")
        self.assertEqual(kev["total"], EXPECTED_KEV_COUNT)
        self.assertEqual(
            sorted(item["uid"] for item in kev["items"]),
            sorted([CANONICAL, KEV_ONLY]),
        )

        self.assertEqual(self._list("?kev=0")["total"], EXPECTED_TOTAL)
        self.assertEqual(self._list("?source=cisa-kev")["total"], 2)
        self.assertEqual(self._list("?source=nvd")["total"], 2)
        self.assertEqual(self._list("?source=github")["total"], 3)
        self.assertEqual(self._list("?source=cnnvd")["total"], 1)

        single = self._list("?severity=HIGH")
        self.assertEqual([item["uid"] for item in single["items"]], [CANONICAL])
        multi = self._list("?severity=CRITICAL,LOW")
        self.assertEqual(
            sorted(item["uid"] for item in multi["items"]),
            sorted([NVD_ONLY, GHSA_STANDALONE]),
        )

        self.assertEqual(self._list("?year=2024")["total"], 4)
        self.assertEqual(
            [item["uid"] for item in self._list("?year=2019")["items"]], [KEV_ONLY]
        )

        asc = [item["uid"] for item in self._list("?sort=published_asc")["items"]]
        self.assertEqual(asc, list(reversed(EXPECTED_ORDER)))
        by_score = [item["uid"] for item in self._list("?sort=score_desc")["items"]]
        self.assertEqual(by_score[0], NVD_ONLY)
        self.assertEqual(by_score[-1], KEV_ONLY)

    def test_pagination_and_page_size_clamp(self):
        page1 = self._list("?page_size=2&page=1")
        self.assertEqual(page1["total"], EXPECTED_TOTAL)
        self.assertEqual(page1["page_size"], 2)
        self.assertEqual(page1["total_pages"], 3)
        page3 = self._list("?page_size=2&page=3")
        self.assertEqual(
            [item["uid"] for item in page3["items"]], EXPECTED_ORDER[4:]
        )
        beyond = self._list("?page_size=2&page=9")
        self.assertEqual(beyond["items"], [])
        self.assertEqual(beyond["total"], EXPECTED_TOTAL)

        clamped = self._list("?page_size=500")
        self.assertEqual(clamped["page_size"], 100)
        self.assertEqual(clamped["total"], EXPECTED_TOTAL)

    # ---- 详情 / 别名 ----

    def test_detail_works_with_sources_and_aliases(self):
        detail = self._detail(CANONICAL)
        vuln = detail["vulnerability"]
        self.assertEqual(vuln["uid"], CANONICAL)
        self.assertEqual(vuln["in_kev"], 1)
        self.assertEqual(vuln["published_at_text"], "2024-05-01 20:00:00")
        self.assertEqual(vuln["title_zh"], TITLE_ZH)
        self.assertEqual(detail["aliases"], [CNNVD_ID, GHSA_ALIAS])
        self.assertEqual(
            [entry["source"] for entry in detail["sources"]],
            ["cisa-kev", "cnnvd", "github", "nvd"],
        )
        github_entry = [
            entry for entry in detail["sources"] if entry["source"] == "github"
        ][0]
        self.assertEqual(github_entry["source_id"], GHSA_ALIAS)
        self.assertEqual(github_entry["url"], GHSA_1234_URL)
        cnnvd_entry = [
            entry for entry in detail["sources"] if entry["source"] == "cnnvd"
        ][0]
        self.assertEqual(cnnvd_entry["source_id"], CNNVD_ID)

    def test_alias_uid_resolves_to_canonical(self):
        via_alias = self._detail(GHSA_ALIAS)
        via_canonical = self._detail(CANONICAL)
        self.assertEqual(via_alias["vulnerability"]["uid"], CANONICAL)
        self.assertEqual(
            via_alias["vulnerability"], via_canonical["vulnerability"]
        )
        # 别名不是独立的行：列表里仍是 5 条
        self.assertEqual(self._list("")["total"], EXPECTED_TOTAL)
        # CNNVD 编号别名同样解析到规范 CVE 行（中文内容随规范行返回）
        via_cnnvd = self._detail(CNNVD_ID)
        self.assertEqual(via_cnnvd["vulnerability"]["uid"], CANONICAL)
        self.assertEqual(via_cnnvd["vulnerability"]["title_zh"], TITLE_ZH)
        # 升级场景的别名同样可用
        self.assertEqual(
            self._detail(GHSA_UPGRADED)["vulnerability"]["uid"], UPGRADED_CVE
        )

    def test_cve_uid_lookup_is_case_insensitive(self):
        detail = self._detail(CANONICAL.lower())
        self.assertEqual(detail["vulnerability"]["uid"], CANONICAL)

    # ---- 统计 / 来源 ----

    def test_stats_are_correct(self):
        stats, _ = self._json("/api/stats")
        self.assertEqual(stats["total"], EXPECTED_TOTAL)
        self.assertEqual(stats["kev_count"], EXPECTED_KEV_COUNT)
        self.assertEqual(
            stats["severity_counts"],
            {
                "CRITICAL": 1,
                "HIGH": 1,
                "MEDIUM": 1,
                "LOW": 1,
                "NONE": 0,
                "UNKNOWN": 1,
            },
        )
        self.assertEqual(sum(stats["severity_counts"].values()), EXPECTED_TOTAL)
        # 样本发布时间都在 2024 年，今天新增应为 0
        self.assertEqual(stats["today_count"], 0)
        self.assertEqual(
            {entry["source"]: entry["count"] for entry in stats["sources"]},
            {"cisa-kev": 2, "cnnvd": 1, "github": 3, "nvd": 2},
        )
        counts = [entry["count"] for entry in stats["sources"]]
        self.assertEqual(counts, sorted(counts, reverse=True))
        self.assertEqual(
            stats["last_sync"],
            [
                {
                    "source": "nvd",
                    "last_success_at": "2024-06-01T00:00:00Z",
                    "last_error": None,
                }
            ],
        )

    def test_sources_endpoint_lists_sync_state(self):
        data, _ = self._json("/api/sources")
        self.assertEqual(
            data,
            [
                {
                    "source": "nvd",
                    "last_success_at": "2024-06-01T00:00:00Z",
                    "last_error": None,
                    "item_count": 2,
                }
            ],
        )

    def test_health_is_ok(self):
        data, hdrs = self._json("/api/health")
        self.assertEqual(data, {"status": "ok", "db_ok": True, "sources_ok": True})
        self.assertEqual(hdrs.get("cache-control"), "no-store")

    # ---- 400 / 404 ----

    def test_invalid_query_parameters_return_400(self):
        for query in (
            "?sort=bogus",
            "?severity=SUPERHIGH",
            "?severity=HIGH,NOPE",
            "?page=0",
            "?page=-3",
            "?page=abc",
            "?page_size=abc",
            "?year=24",
            "?year=abcd",
            "?kev=maybe",
            "?q=" + "a" * 201,
        ):
            data, _ = self._json("/api/vulnerabilities" + query, expected_status=400)
            self.assertIn("error", data, query)

    def test_unknown_resources_return_404(self):
        # 非 CVE 形态的未知 uid 不会触发 MITRE 懒加载（测试不联网）
        for path in (
            "/api/vulnerabilities/GHSA-0000-0000-0000",
            "/api/vulnerabilities/UNKNOWN-UID",
            "/api/nope",
        ):
            data, _ = self._json(path, expected_status=404)
            self.assertEqual(data, {"error": "not found"}, path)

        # 未知静态路径与不支持的套件
        data, _ = self._json("/missing.js", expected_status=404)
        self.assertEqual(data, {"error": "not found"})

    def test_empty_uid_and_traversal_return_400(self):
        data, _ = self._json("/api/vulnerabilities/", expected_status=400)
        self.assertEqual(data["error"], "invalid uid")
        status, _, body = self._request("/api/../etc/passwd")
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(body.decode("utf-8"))["error"], "invalid path")

    def test_unsupported_method_returns_405(self):
        status, hdrs, body = self._request("/api/stats", method="POST")
        self.assertEqual(status, 405)
        self.assertEqual(hdrs.get("allow"), "GET, HEAD")
        payload = json.loads(body.decode("utf-8"))
        self.assertEqual(payload["error"], "method not allowed")

    # ---- 静态文件 / 安全头 ----

    def test_static_assets_and_security_headers(self):
        for path, needle in (
            ("/", b"<html"),
            ("/index.html", b"<html"),
            ("/style.css", b"--"),
            ("/app.js", b"function"),
        ):
            status, hdrs, body = self._request(path)
            self.assertEqual(status, 200, path)
            self.assertIn(needle, body, path)
            self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
            self.assertEqual(hdrs.get("x-frame-options"), "SAMEORIGIN")
            self.assertIn("default-src 'self'", hdrs.get("content-security-policy", ""))

        status, hdrs, body = self._request("/api/stats", method="HEAD")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"")
        self.assertIn("content-length", hdrs)

    # ---- 并发混合读取 ----

    def test_mixed_concurrent_reads_stay_consistent(self):
        paths = [
            "/api/health",
            "/api/stats",
            "/api/sources",
            "/api/vulnerabilities",
            "/api/vulnerabilities?q=" + CANONICAL,
            "/api/vulnerabilities?kev=1&sort=published_asc",
            "/api/vulnerabilities/" + CANONICAL,
            "/api/vulnerabilities/" + GHSA_ALIAS,
            "/",
        ]

        def fetch(path):
            return path, self._request(path)

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(fetch, paths * 4))

        self.assertEqual(len(results), len(paths) * 4)
        for path, (status, hdrs, body) in results:
            self.assertEqual(status, 200, path)
            if path.startswith("/api/vulnerabilities"):
                payload = json.loads(body.decode("utf-8"))
                if "items" in payload:
                    self.assertLessEqual(payload["total"], EXPECTED_TOTAL, path)
                    if payload["total"] == 1:
                        self.assertEqual(payload["items"][0]["uid"], CANONICAL, path)
                else:
                    self.assertEqual(
                        payload["vulnerability"]["uid"], CANONICAL, path
                    )
            elif path == "/api/stats":
                self.assertEqual(json.loads(body)["total"], EXPECTED_TOTAL)

    # ---- 关闭与清理 ----

    def test_server_stops_cleanly_and_temp_dir_is_removed(self):
        status, _, _ = self._request("/api/health")
        self.assertEqual(status, 200)

        self.assertTrue(self._stop_server(), "serve_forever 线程未退出")
        self.assertFalse(self._thread.is_alive())
        with self.assertRaises(OSError):
            self._request("/api/health")

        self.conn.close()
        self.conn = None
        tmp_name = self._tmp.name
        self._cleanup_tempdir()
        self.assertFalse(os.path.exists(tmp_name), "临时目录未删除")


class KevFirstOrderIntegrationTest(IntegrationFlows, unittest.TestCase):
    """KEV 记录先落库，再落 NVD 与 GitHub。"""

    ORDER = KEV_FIRST_ORDER


class KevLastOrderIntegrationTest(IntegrationFlows, unittest.TestCase):
    """NVD、GitHub 先落库，KEV 最后到。"""

    ORDER = KEV_LAST_ORDER


# ---------------------------------------------------------------------------
# 顺序无关性 + HTTP 限流
# ---------------------------------------------------------------------------


class KevOrderParityTest(unittest.TestCase):
    """KEV 先到与后到必须得到一致的合并结果（含别名、来源引用与统计）。

    唯一与落库顺序相关的差异是 sources_json 里各来源条目的排列顺序，以及
    早期合并留下的 fields 归属记录（值已被更高权威来源取代，比较归属时
    因取值不相等而失效，不影响字段取值与任何 API 语义）。比较时把
    sources 归一化为按 source 排序的 (source, source_id, url) 三元组。
    """

    def _build(self, order):
        tmp = tempfile.TemporaryDirectory(prefix="vulnalert-parity-")
        self.addCleanup(tmp.cleanup)
        db_path = os.path.join(tmp.name, "vulns.db")
        conn = db.connect(db_path)
        self.addCleanup(conn.close)
        db.init_db(conn)
        seed(conn, order)
        return conn

    @staticmethod
    def _comparable(record):
        data = dict(record)
        for field in ("created_at", "updated_at"):
            data.pop(field, None)
        data["sources"] = sorted(
            (
                {
                    "source": entry.get("source"),
                    "source_id": entry.get("source_id"),
                    "url": entry.get("url"),
                }
                for entry in (data.get("sources") or [])
            ),
            key=lambda entry: entry["source"] or "",
        )
        return data

    def test_kev_first_and_kev_last_produce_identical_records(self):
        conn_a = self._build(KEV_FIRST_ORDER)
        conn_b = self._build(KEV_LAST_ORDER)

        uids_a = [
            row["uid"]
            for row in conn_a.execute(
                "SELECT uid FROM vulnerabilities ORDER BY uid"
            ).fetchall()
        ]
        uids_b = [
            row["uid"]
            for row in conn_b.execute(
                "SELECT uid FROM vulnerabilities ORDER BY uid"
            ).fetchall()
        ]
        self.assertEqual(uids_a, uids_b)
        self.assertEqual(len(uids_a), EXPECTED_TOTAL)

        for uid in uids_a:
            rec_a = self._comparable(merge.get_record(conn_a, uid))
            rec_b = self._comparable(merge.get_record(conn_b, uid))
            self.assertEqual(rec_a, rec_b, uid)

        for table in ("vuln_aliases", "vuln_source_refs"):
            rows_a = sorted(
                tuple(row) for row in conn_a.execute("SELECT * FROM " + table)
            )
            rows_b = sorted(
                tuple(row) for row in conn_b.execute("SELECT * FROM " + table)
            )
            self.assertEqual(rows_a, rows_b, table)

        stats_a = api.get_stats(conn_a)
        stats_b = api.get_stats(conn_b)
        self.assertEqual(stats_a, stats_b)
        self.assertEqual(stats_a["total"], EXPECTED_TOTAL)
        self.assertEqual(stats_a["kev_count"], EXPECTED_KEV_COUNT)


class RateLimitOverHttpTest(unittest.TestCase):
    """真实 HTTP 下的每 IP 限流：超过阈值返回 429，静态资源不受限。"""

    LIMIT = 5

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="vulnalert-rl-")
        self.addCleanup(self._tmp.cleanup)
        self.db_path = os.path.join(self._tmp.name, "data", "vulns.db")
        conn = db.connect(self.db_path)
        db.init_db(conn)
        seed(conn, KEV_LAST_ORDER)
        conn.close()

        config = Config(db_path=self.db_path)
        config.rate_limit_enabled = True
        config.sync_enabled = False
        handler = server.make_handler(config, self.db_path, web_dir=WEB_DIR)
        handler.limiter = server.RateLimiter(limit=self.LIMIT, window=60)
        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.port = self._httpd.server_address[1]
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self._thread.start()

    def tearDown(self):
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=5)

    def _get(self, path):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request("GET", path)
            resp = conn.getresponse()
            body = resp.read()
            hdrs = {key.lower(): value for key, value in resp.getheaders()}
            return resp.status, hdrs, body
        finally:
            conn.close()

    def test_rate_limit_blocks_api_after_limit_but_not_static(self):
        for index in range(self.LIMIT):
            status, _, _ = self._get("/api/stats")
            self.assertEqual(status, 200, "request #%d" % (index + 1))

        status, hdrs, body = self._get("/api/stats")
        self.assertEqual(status, 429)
        self.assertEqual(hdrs.get("retry-after"), "60")
        payload = json.loads(body.decode("utf-8"))
        self.assertEqual(payload["error"], "rate limit exceeded")

        # 静态资源不占用 API 配额，仍可访问
        status, _, _ = self._get("/")
        self.assertEqual(status, 200)

        # X-Forwarded-For 从回环地址过来时按转发 IP 分桶 → 新 IP 仍有配额
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request(
                "GET", "/api/stats", headers={"X-Forwarded-For": "203.0.113.9"}
            )
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 200)
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
