import json
import os
import tempfile
import unittest
from unittest.mock import patch

from vulnalert import db, merge

RECORD_KEYS = {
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
    "cwe",
    "affected",
    "references",
    "source",
    "source_id",
    "url",
    "published_at",
    "published_precision",
    "modified_at",
    "in_kev",
    "kev_date_added",
    "kev_due_date",
    "kev_ransomware",
    "kev_action",
    "aliases",
}


class SeverityTest(unittest.TestCase):
    def test_severities_constant(self):
        self.assertEqual(
            merge.SEVERITIES,
            ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNKNOWN"),
        )

    def test_thresholds(self):
        cases = [
            (10.0, "CRITICAL"),
            (9.1, "CRITICAL"),
            (9.0, "CRITICAL"),
            (8.9, "HIGH"),
            (7.0, "HIGH"),
            (6.9, "MEDIUM"),
            (4.0, "MEDIUM"),
            (3.9, "LOW"),
            (0.1, "LOW"),
            (0.0, "NONE"),
            (None, "UNKNOWN"),
            (-1, "UNKNOWN"),
            (11.0, "UNKNOWN"),
            ("abc", "UNKNOWN"),
            (float("nan"), "UNKNOWN"),
            ("7.5", "HIGH"),
        ]
        for score, expected in cases:
            with self.subTest(score=score):
                self.assertEqual(merge.severity_from_score(score), expected)


class MakeRecordTest(unittest.TestCase):
    def test_defaults_are_explicit(self):
        rec = merge.make_record(uid="GHSA-aaaa")
        self.assertEqual(set(rec.keys()), RECORD_KEYS)
        self.assertEqual(rec["uid"], "GHSA-aaaa")
        self.assertIsNone(rec["cve_id"])
        self.assertIsNone(rec["title"])
        self.assertIsNone(rec["title_zh"])
        self.assertIsNone(rec["description"])
        self.assertIsNone(rec["description_zh"])
        self.assertEqual(rec["severity"], "UNKNOWN")
        self.assertIsNone(rec["cvss_score"])
        self.assertIsNone(rec["cvss_vector"])
        self.assertIsNone(rec["cvss_version"])
        self.assertEqual(rec["cwe"], [])
        self.assertIsNone(rec["affected"])
        self.assertEqual(rec["references"], [])
        self.assertIsNone(rec["source"])
        self.assertIsNone(rec["source_id"])
        self.assertIsNone(rec["url"])
        self.assertIsNone(rec["published_at"])
        self.assertEqual(rec["published_precision"], "unknown")
        self.assertIsNone(rec["modified_at"])
        self.assertEqual(rec["in_kev"], 0)
        self.assertIsNone(rec["kev_date_added"])
        self.assertIsNone(rec["kev_due_date"])
        self.assertEqual(rec["kev_ransomware"], 0)
        self.assertIsNone(rec["kev_action"])
        self.assertEqual(rec["aliases"], [])

    def test_severity_and_cvss_normalization(self):
        rec = merge.make_record(uid="X", severity="high", cvss_score="7.4")
        self.assertEqual(rec["severity"], "HIGH")
        self.assertEqual(rec["cvss_score"], 7.4)

        rec = merge.make_record(uid="X", severity="bogus", cvss_score="not-a-number")
        self.assertEqual(rec["severity"], "UNKNOWN")
        self.assertIsNone(rec["cvss_score"])

        rec = merge.make_record(uid="X", severity="Critical", cvss_score=99)
        self.assertEqual(rec["severity"], "CRITICAL")
        self.assertIsNone(rec["cvss_score"])

        # Severity omitted but a valid score is present: derive from score.
        self.assertEqual(merge.make_record(uid="X", cvss_score=9.1)["severity"], "CRITICAL")

    def test_cve_canonicalization_and_aliases(self):
        rec = merge.make_record(uid="GHSA-aaaa", cve_id="cve-2024-1000", source="github")
        self.assertEqual(rec["uid"], "CVE-2024-1000")
        self.assertEqual(rec["cve_id"], "CVE-2024-1000")
        self.assertEqual(rec["aliases"], ["GHSA-aaaa"])

        rec = merge.make_record(uid="GHSA-bbbb", aliases=["CVE-2024-1000", "GHSA-bbbb"], source="github")
        self.assertEqual(rec["uid"], "CVE-2024-1000")
        self.assertEqual(rec["cve_id"], "CVE-2024-1000")
        self.assertIn("GHSA-bbbb", rec["aliases"])
        self.assertNotIn("CVE-2024-1000", rec["aliases"])

        # A CVE-shaped uid implies cve_id.
        rec = merge.make_record(uid="CVE-2024-2000", source="nvd")
        self.assertEqual(rec["cve_id"], "CVE-2024-2000")

        # A non-CVE value in cve_id is not promoted to canonical uid.
        rec = merge.make_record(uid="GHSA-cccc", cve_id="not-a-cve", source="github")
        self.assertEqual(rec["uid"], "GHSA-cccc")
        self.assertIsNone(rec["cve_id"])

    def test_canonical_precedence_cve_id_then_cve_uid_then_cve_alias(self):
        # cve_id wins over everything.
        rec = merge.make_record(
            uid="CVE-2024-1", cve_id="CVE-2024-3", aliases=["CVE-2024-2"]
        )
        self.assertEqual(rec["uid"], "CVE-2024-3")
        self.assertEqual(rec["cve_id"], "CVE-2024-3")
        self.assertIn("CVE-2024-1", rec["aliases"])
        self.assertIn("CVE-2024-2", rec["aliases"])

        # CVE-shaped raw uid outranks a CVE-shaped alias (must not re-key).
        rec = merge.make_record(uid="CVE-2024-1", aliases=["CVE-2024-2"])
        self.assertEqual(rec["uid"], "CVE-2024-1")
        self.assertEqual(rec["cve_id"], "CVE-2024-1")
        self.assertEqual(rec["aliases"], ["CVE-2024-2"])

        rec = merge.make_record(uid="cve-2024-1", aliases=["CVE-2024-2"])
        self.assertEqual(rec["uid"], "CVE-2024-1")
        self.assertEqual(rec["aliases"], ["CVE-2024-2"])

        # CVE alias promotes a non-CVE uid.
        rec = merge.make_record(uid="GHSA-aaaa", aliases=["CVE-2024-2"])
        self.assertEqual(rec["uid"], "CVE-2024-2")
        self.assertEqual(rec["cve_id"], "CVE-2024-2")
        self.assertEqual(rec["aliases"], ["GHSA-aaaa"])

        # With cve_id present, a non-CVE raw uid and other CVEs are aliases.
        rec = merge.make_record(
            uid="GHSA-aaaa", cve_id="CVE-2024-3", aliases=["CVE-2024-2"]
        )
        self.assertEqual(rec["uid"], "CVE-2024-3")
        self.assertEqual(set(rec["aliases"]), {"GHSA-aaaa", "CVE-2024-2"})

        # Non-CVE raw uid outranks a non-CVE alias.
        rec = merge.make_record(uid="GHSA-aaaa", aliases=["GHSA-bbbb"])
        self.assertEqual(rec["uid"], "GHSA-aaaa")
        self.assertEqual(rec["aliases"], ["GHSA-bbbb"])

    def test_lists_deduplicated_and_text_normalized(self):
        rec = merge.make_record(
            uid="CVE-2024-1",
            title="  A title  ",
            cwe=["CWE-79", "CWE-79", "cwe-89"],
            references=[
                {"url": "https://a.example/1", "title": "First"},
                {"url": "https://a.example/1", "title": "Duplicate"},
                {"url": "https://a.example/1", "title": "Second title"},
                {"url": "https://b.example/2"},
                "https://c.example/3",
            ],
            aliases=["GHSA-1", "GHSA-1", "CVE-2024-2", ""],
            source="GitHub",
        )
        self.assertEqual(rec["title"], "A title")
        self.assertEqual(rec["cwe"], ["CWE-79", "CWE-89"])
        self.assertEqual(
            [r["url"] for r in rec["references"]],
            ["https://a.example/1", "https://b.example/2", "https://c.example/3"],
        )
        self.assertEqual(rec["references"][0]["title"], "First")
        self.assertEqual(rec["references"][1]["title"], "")
        # CVE-shaped raw uid keeps canonical; other CVEs and GHSA ids are aliases.
        self.assertEqual(rec["uid"], "CVE-2024-1")
        self.assertEqual(rec["cve_id"], "CVE-2024-1")
        self.assertIn("GHSA-1", rec["aliases"])
        self.assertIn("CVE-2024-2", rec["aliases"])
        self.assertEqual(rec["source"], "github")

    def test_time_normalization(self):
        rec = merge.make_record(
            uid="CVE-2024-1",
            published_at="2024-04-12",
            modified_at="2024-04-12T08:30:00+08:00",
            kev_date_added="2024-04-12",
            kev_due_date="2024-05-03T00:00:00Z",
        )
        self.assertEqual(rec["published_at"], "2024-04-12T00:00:00Z")
        self.assertEqual(rec["published_precision"], "date")
        self.assertEqual(rec["modified_at"], "2024-04-12T00:30:00Z")
        self.assertEqual(rec["kev_date_added"], "2024-04-12T00:00:00Z")
        self.assertEqual(rec["kev_due_date"], "2024-05-03T00:00:00Z")

        # Explicit date-only precision wins over the timestamp shape.
        rec = merge.make_record(
            uid="CVE-2024-1",
            published_at="2024-04-12T00:00:00Z",
            published_precision="date",
        )
        self.assertEqual(rec["published_at"], "2024-04-12T00:00:00Z")
        self.assertEqual(rec["published_precision"], "date")

        rec = merge.make_record(
            uid="CVE-2024-1",
            published_at="2024-04-12T12:34:56Z",
            published_precision="date",
        )
        self.assertEqual(rec["published_precision"], "date")

    def test_kev_flag_and_ransomware_normalization(self):
        rec = merge.make_record(
            uid="CVE-2024-1",
            source="cisa-kev",
            kev_ransomware="Known",
        )
        self.assertEqual(rec["in_kev"], 1)
        self.assertEqual(rec["kev_ransomware"], 1)

        rec = merge.make_record(uid="CVE-2024-1", in_kev="true", kev_ransomware=False)
        self.assertEqual(rec["in_kev"], 1)
        self.assertEqual(rec["kev_ransomware"], 0)


class MergeRecordsTest(unittest.TestCase):
    def test_none_existing_returns_normalized_incoming(self):
        incoming = merge.make_record(
            uid="CVE-2024-1", title="T", description="D", source="nvd", source_id="CVE-2024-1",
            url="https://nvd.example/CVE-2024-1",
        )
        merged = merge.merge_records(None, incoming)
        self.assertEqual(merged["uid"], "CVE-2024-1")
        self.assertEqual(merged["title"], "T")
        self.assertEqual(merged["sources"], [
            {
                "source": "nvd",
                "source_id": "CVE-2024-1",
                "url": "https://nvd.example/CVE-2024-1",
                "fields": {"title": "T", "description": "D"},
            }
        ])

    def test_authority_ranking_core_fields(self):
        existing = merge.make_record(
            uid="CVE-2024-1",
            title="github title",
            description="github description",
            severity="LOW",
            cvss_score=2.0,
            source="github",
            source_id="GHSA-1",
        )
        incoming = merge.make_record(
            uid="CVE-2024-1",
            title="nvd title",
            description="nvd description",
            severity="CRITICAL",
            cvss_score=9.8,
            cvss_vector="CVSS:3.1/AV:N",
            source="nvd",
            source_id="CVE-2024-1",
        )
        merged = merge.merge_records(existing, incoming)
        self.assertEqual(merged["title"], "nvd title")
        self.assertEqual(merged["description"], "nvd description")
        self.assertEqual(merged["severity"], "CRITICAL")
        self.assertEqual(merged["cvss_score"], 9.8)
        self.assertEqual(merged["cvss_vector"], "CVSS:3.1/AV:N")
        self.assertEqual(merged["source"], "nvd")
        self.assertEqual(merged["source_id"], "CVE-2024-1")

        # Lower authority cannot overwrite, but fills empty fields.
        existing2 = merge.make_record(
            uid="CVE-2024-1",
            title="nvd title",
            description="nvd description",
            severity="CRITICAL",
            cvss_score=9.8,
            affected=None,
            source="nvd",
        )
        incoming2 = merge.make_record(
            uid="CVE-2024-1",
            title="github title",
            description="github description",
            severity="LOW",
            cvss_score=1.0,
            affected="package x",
            source="github",
        )
        merged2 = merge.merge_records(existing2, incoming2)
        self.assertEqual(merged2["title"], "nvd title")
        self.assertEqual(merged2["description"], "nvd description")
        self.assertEqual(merged2["severity"], "CRITICAL")
        self.assertEqual(merged2["cvss_score"], 9.8)
        self.assertEqual(merged2["affected"], "package x")
        self.assertEqual(merged2["source"], "nvd")

    def test_priority_tiers(self):
        # NVD/MITRE > MSRC > GitHub > OSV > CNNVD > cisa-kev
        pairs = [
            ("msrc", "github"),
            ("github", "osv"),
            ("osv", "cnnvd"),
            ("cnnvd", "cisa-kev"),
        ]
        for higher, lower in pairs:
            with self.subTest(higher=higher, lower=lower):
                existing = merge.make_record(uid="CVE-2024-1", description="low", source=lower)
                incoming = merge.make_record(uid="CVE-2024-1", description="high", source=higher)
                self.assertEqual(merge.merge_records(existing, incoming)["description"], "high")
                self.assertEqual(merge.merge_records(incoming, existing)["description"], "high")
        for top in ("nvd", "mitre"):
            with self.subTest(top=top):
                existing = merge.make_record(uid="CVE-2024-1", description="low", source="msrc")
                incoming = merge.make_record(uid="CVE-2024-1", description="high", source=top)
                self.assertEqual(merge.merge_records(existing, incoming)["description"], "high")
                self.assertEqual(merge.merge_records(incoming, existing)["description"], "high")
        # NVD and MITRE share the top tier; same-tier resync refreshes.
        existing = merge.make_record(uid="CVE-2024-1", description="old", source="nvd")
        incoming = merge.make_record(uid="CVE-2024-1", description="new", source="mitre")
        self.assertEqual(merge.merge_records(existing, incoming)["description"], "new")

    def test_unknown_severity_is_filled_by_known(self):
        existing = merge.make_record(uid="CVE-2024-1", severity="UNKNOWN", source="nvd")
        incoming = merge.make_record(uid="CVE-2024-1", severity="HIGH", source="github")
        merged = merge.merge_records(existing, incoming)
        self.assertEqual(merged["severity"], "HIGH")

        existing = merge.make_record(uid="CVE-2024-1", severity="HIGH", source="nvd")
        incoming = merge.make_record(uid="CVE-2024-1", severity="UNKNOWN", source="nvd")
        merged = merge.merge_records(existing, incoming)
        self.assertEqual(merged["severity"], "HIGH")

    def test_chinese_fields_prefer_cnnvd(self):
        existing = merge.make_record(
            uid="CVE-2024-1",
            title="English",
            description="English description",
            title_zh="旧中文标题",
            description_zh="旧中文描述",
            source="nvd",
        )
        incoming_gh = merge.make_record(
            uid="CVE-2024-1",
            title_zh="GitHub 中文",
            description_zh="GitHub 描述",
            source="github",
        )
        merged = merge.merge_records(existing, incoming_gh)
        self.assertEqual(merged["title_zh"], "旧中文标题")
        self.assertEqual(merged["description_zh"], "旧中文描述")
        self.assertEqual(merged["title"], "English")

        incoming_cn = merge.make_record(
            uid="CVE-2024-1",
            title_zh="CNNVD 中文标题",
            description_zh="CNNVD 中文描述",
            source="cnnvd",
        )
        merged = merge.merge_records(existing, incoming_cn)
        self.assertEqual(merged["title_zh"], "CNNVD 中文标题")
        self.assertEqual(merged["description_zh"], "CNNVD 中文描述")
        self.assertEqual(merged["title"], "English")
        self.assertEqual(merged["description"], "English description")
        self.assertEqual(merged["source"], "nvd")

        merged = merge.merge_records(incoming_cn, incoming_gh)
        self.assertEqual(merged["title_zh"], "CNNVD 中文标题")
        self.assertEqual(merged["description_zh"], "CNNVD 中文描述")
        self.assertEqual(merged["source"], "github")  # GitHub 权威度高于 CNNVD

    def test_kev_fields_are_unioned(self):
        existing = merge.make_record(
            uid="CVE-2024-1",
            source="cisa-kev",
            in_kev=True,
            kev_date_added="2024-04-12",
            kev_due_date="2024-05-03",
            kev_ransomware=True,
            kev_action="Apply mitigations",
        )
        incoming = merge.make_record(
            uid="CVE-2024-1",
            source="nvd",
            description="nvd description",
            in_kev=False,
        )
        merged = merge.merge_records(existing, incoming)
        self.assertEqual(merged["in_kev"], 1)
        self.assertEqual(merged["kev_date_added"], "2024-04-12T00:00:00Z")
        self.assertEqual(merged["kev_due_date"], "2024-05-03T00:00:00Z")
        self.assertEqual(merged["kev_ransomware"], 1)
        self.assertEqual(merged["kev_action"], "Apply mitigations")
        self.assertEqual(merged["description"], "nvd description")
        self.assertEqual(merged["source"], "nvd")

        reverse = merge.merge_records(incoming, existing)
        self.assertEqual(reverse["in_kev"], 1)
        self.assertEqual(reverse["kev_date_added"], "2024-04-12T00:00:00Z")
        self.assertEqual(reverse["kev_action"], "Apply mitigations")
        self.assertEqual(reverse["source"], "nvd")

    def test_published_at_precision_and_earliest_rules(self):
        def m(ts, prec):
            return merge.make_record(uid="CVE-2024-1", published_at=ts, published_precision=prec, source="nvd")

        # Both second precision: earlier wins.
        merged = merge.merge_records(
            m("2024-04-10T12:00:00Z", "second"),
            m("2024-04-09T12:00:00Z", "second"),
        )
        self.assertEqual(merged["published_at"], "2024-04-09T12:00:00Z")
        self.assertEqual(merged["published_precision"], "second")
        merged = merge.merge_records(
            m("2024-04-09T12:00:00Z", "second"),
            m("2024-04-10T12:00:00Z", "second"),
        )
        self.assertEqual(merged["published_at"], "2024-04-09T12:00:00Z")

        # Second precision always beats date precision, no matter which is earlier.
        merged = merge.merge_records(
            m("2024-04-10T12:00:00Z", "second"),
            m("2024-04-12T00:00:00Z", "date"),
        )
        self.assertEqual(merged["published_at"], "2024-04-10T12:00:00Z")
        self.assertEqual(merged["published_precision"], "second")
        merged = merge.merge_records(
            m("2024-04-10T00:00:00Z", "date"),
            m("2024-04-12T00:00:00Z", "second"),
        )
        self.assertEqual(merged["published_at"], "2024-04-12T00:00:00Z")
        self.assertEqual(merged["published_precision"], "second")
        merged = merge.merge_records(
            m("2024-04-12T00:00:00Z", "date"),
            m("2024-04-10T12:00:00Z", "second"),
        )
        self.assertEqual(merged["published_at"], "2024-04-10T12:00:00Z")
        self.assertEqual(merged["published_precision"], "second")
        merged = merge.merge_records(
            m("2024-04-12T00:00:00Z", "date"),
            m("2024-04-20T00:00:00Z", "second"),
        )
        self.assertEqual(merged["published_at"], "2024-04-20T00:00:00Z")
        self.assertEqual(merged["published_precision"], "second")
        # A later second-precision timestamp DOES override an earlier date: the
        # date-only source (e.g. KEV dateAdded) must not mask a precise publish time.
        merged = merge.merge_records(
            m("2024-04-20T00:00:00Z", "second"),
            m("2024-04-12T00:00:00Z", "date"),
        )
        self.assertEqual(merged["published_at"], "2024-04-20T00:00:00Z")
        self.assertEqual(merged["published_precision"], "second")

        # Both date: earlier wins.
        merged = merge.merge_records(
            m("2024-04-12T00:00:00Z", "date"),
            m("2024-04-13T00:00:00Z", "date"),
        )
        self.assertEqual(merged["published_at"], "2024-04-12T00:00:00Z")
        self.assertEqual(merged["published_precision"], "date")

        # Equal timestamps: second precision wins.
        merged = merge.merge_records(
            m("2024-04-12T00:00:00Z", "date"),
            m("2024-04-12T00:00:00Z", "second"),
        )
        self.assertEqual(merged["published_precision"], "second")
        merged = merge.merge_records(
            m("2024-04-12T00:00:00Z", "second"),
            m("2024-04-12T00:00:00Z", "date"),
        )
        self.assertEqual(merged["published_precision"], "second")

        # One side missing.
        merged = merge.merge_records(m(None, None), m("2024-04-12T00:00:00Z", "date"))
        self.assertEqual(merged["published_at"], "2024-04-12T00:00:00Z")
        self.assertEqual(merged["published_precision"], "date")
        merged = merge.merge_records(m("2024-04-12T00:00:00Z", "date"), m(None, None))
        self.assertEqual(merged["published_at"], "2024-04-12T00:00:00Z")

    def test_published_at_log4shell_kev_date_does_not_mask_nvd_seconds(self):
        """Log4Shell：KEV dateAdded(仅日期) + NVD 发布秒级 → 取 NVD 秒级时间。"""
        kev = merge.make_record(
            uid="CVE-2021-44228",
            cve_id="CVE-2021-44228",
            source="cisa-kev",
            source_id="CVE-2021-44228",
            in_kev=True,
            kev_date_added="2021-12-10",
            kev_due_date="2021-12-24",
            title="Apache Log4j2 Remote Code Execution Vulnerability",
            published_at="2021-12-10",
            published_precision="date",
        )
        nvd = merge.make_record(
            uid="CVE-2021-44228",
            cve_id="CVE-2021-44228",
            source="nvd",
            source_id="CVE-2021-44228",
            title="Apache Log4j2 JNDI features do not protect against attacker controlled LDAP",
            published_at="2021-12-10T10:15:09Z",
            published_precision="second",
        )
        for existing, incoming in ((kev, nvd), (nvd, kev)):
            with self.subTest(order="kev-first" if existing is kev else "nvd-first"):
                merged = merge.merge_records(existing, incoming)
                self.assertEqual(merged["published_at"], "2021-12-10T10:15:09Z")
                self.assertEqual(merged["published_precision"], "second")
                # KEV 的 dateAdded 仍单独保存在 kev_date_added（日期精度补 00:00:00）
                self.assertEqual(merged["kev_date_added"], "2021-12-10T00:00:00Z")
                self.assertEqual(merged["in_kev"], 1)

    def test_modified_at_later_wins(self):
        existing = merge.make_record(uid="CVE-2024-1", modified_at="2024-04-10T00:00:00Z")
        incoming = merge.make_record(uid="CVE-2024-1", modified_at="2024-04-12T00:00:00Z")
        self.assertEqual(merge.merge_records(existing, incoming)["modified_at"], "2024-04-12T00:00:00Z")
        self.assertEqual(merge.merge_records(incoming, existing)["modified_at"], "2024-04-12T00:00:00Z")

    def test_references_aliases_and_cwe_union(self):
        existing = merge.make_record(
            uid="GHSA-1",
            cwe=["CWE-79"],
            references=[{"url": "https://a", "title": "A"}, {"url": "https://c", "title": "C"}],
            aliases=["GHSA-old"],
            source="github",
        )
        incoming = merge.make_record(
            uid="CVE-2024-2",
            cwe=["CWE-79", "CWE-89"],
            references=[{"url": "https://a", "title": "A2"}, {"url": "https://b", "title": "B"}],
            aliases=["OSV-1"],
            source="nvd",
        )
        merged = merge.merge_records(existing, incoming)
        self.assertEqual(merged["uid"], "CVE-2024-2")
        self.assertEqual(merged["cve_id"], "CVE-2024-2")
        self.assertEqual(
            [r["url"] for r in merged["references"]],
            ["https://a", "https://c", "https://b"],
        )
        self.assertEqual(merged["references"][0]["title"], "A")
        self.assertEqual(set(merged["aliases"]), {"GHSA-1", "GHSA-old", "OSV-1"})
        self.assertEqual(merged["cwe"], ["CWE-79", "CWE-89"])  # NVD wins core CWE
        # Lower-authority CWE does not replace, only fills empty.
        merged_low = merge.merge_records(incoming, existing)
        self.assertEqual(merged_low["cwe"], ["CWE-79", "CWE-89"])
        only_low = merge.merge_records(
            merge.make_record(uid="CVE-2024-2", source="nvd"),
            existing,
        )
        self.assertEqual(only_low["cwe"], ["CWE-79"])

    def test_sources_list_union_and_dedupe(self):
        existing = merge.make_record(
            uid="CVE-2024-1", source="nvd", source_id="CVE-2024-1", url="https://nvd/1"
        )
        incoming = merge.make_record(
            uid="CVE-2024-1", source="github", source_id="GHSA-1", url="https://gh/1"
        )
        merged = merge.merge_records(existing, incoming)
        sources = {entry["source"]: entry for entry in merged["sources"]}
        self.assertEqual(set(sources), {"nvd", "github"})
        self.assertEqual(sources["nvd"]["source_id"], "CVE-2024-1")
        self.assertEqual(sources["github"]["source_id"], "GHSA-1")

        again = merge.merge_records(
            merged,
            merge.make_record(uid="CVE-2024-1", source="github", source_id="GHSA-1b", url="https://gh/1b"),
        )
        sources = {entry["source"]: entry for entry in again["sources"]}
        self.assertEqual(len(again["sources"]), 2)
        self.assertEqual(sources["github"]["source_id"], "GHSA-1b")
        self.assertEqual(sources["github"]["url"], "https://gh/1b")
        self.assertEqual(sources["nvd"]["source_id"], "CVE-2024-1")

    def test_per_field_ownership_tracks_contributions(self):
        gh = merge.make_record(
            uid="CVE-2024-1",
            title="GH title",
            description="GH description",
            affected="A",
            source="github",
            source_id="GHSA-1",
        )
        m1 = merge.merge_records(None, gh)
        self.assertEqual(m1["sources"][0]["fields"]["affected"], "A")

        nvd = merge.make_record(
            uid="CVE-2024-1",
            title="NVD title",
            description="NVD description",
            severity="HIGH",
            source="nvd",
            source_id="CVE-2024-1",
        )
        m2 = merge.merge_records(m1, nvd)
        self.assertEqual(m2["source"], "nvd")
        self.assertEqual(m2["title"], "NVD title")
        self.assertEqual(m2["description"], "NVD description")
        self.assertEqual(m2["affected"], "A")
        by_src = {entry["source"]: entry for entry in m2["sources"]}
        self.assertEqual(by_src["github"]["fields"]["affected"], "A")
        self.assertEqual(by_src["github"]["fields"]["title"], "GH title")
        self.assertEqual(by_src["nvd"]["fields"]["title"], "NVD title")
        self.assertNotIn("affected", by_src["nvd"].get("fields", {}))

        # GitHub owns affected: it can refresh its own field even now that NVD
        # is primary and never contributed affected. It still cannot override
        # NVD-owned description/title.
        gh_update = merge.make_record(
            uid="CVE-2024-1",
            affected="B",
            description="GH new description",
            title="GH new title",
            source="github",
            source_id="GHSA-1",
        )
        m3 = merge.merge_records(m2, gh_update)
        self.assertEqual(m3["affected"], "B")
        self.assertEqual(m3["description"], "NVD description")
        self.assertEqual(m3["title"], "NVD title")
        self.assertEqual(m3["source"], "nvd")
        by_src = {entry["source"]: entry for entry in m3["sources"]}
        self.assertEqual(by_src["github"]["fields"]["affected"], "B")

        # Another lower-tier source cannot overwrite GitHub-owned affected.
        osv = merge.make_record(
            uid="CVE-2024-1", affected="C", source="osv", source_id="OSV-1"
        )
        m4 = merge.merge_records(m3, osv)
        self.assertEqual(m4["affected"], "B")

        # Higher-tier NVD can override the lower-owned field...
        nvd2 = merge.make_record(
            uid="CVE-2024-1", affected="N", source="nvd", source_id="CVE-2024-1"
        )
        m5 = merge.merge_records(m4, nvd2)
        self.assertEqual(m5["affected"], "N")
        # ...and after that GitHub can no longer refresh it.
        gh_update2 = merge.make_record(
            uid="CVE-2024-1", affected="B2", source="github", source_id="GHSA-1"
        )
        m6 = merge.merge_records(m5, gh_update2)
        self.assertEqual(m6["affected"], "N")
        by_src = {entry["source"]: entry for entry in m6["sources"]}
        self.assertEqual(by_src["nvd"]["fields"]["affected"], "N")
        self.assertEqual(by_src["github"]["fields"]["affected"], "B")

        # Same-tier source refreshes its own value after owning it.
        gh3 = merge.make_record(
            uid="CVE-2024-1", affected="B3", source="github", source_id="GHSA-1"
        )
        m7 = merge.merge_records(m3, gh3)
        self.assertEqual(m7["affected"], "B3")


class StoreRecordTestBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self._tmp.name, "vulns.db")
        self.conn = db.connect(self.db_path)
        db.init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self._tmp.cleanup()

    def count(self, table="vulnerabilities"):
        return self.conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]

    def row(self, uid):
        return self.conn.execute("SELECT * FROM vulnerabilities WHERE uid = ?", (uid,)).fetchone()

    def fts_count(self):
        return self.conn.execute("SELECT COUNT(*) FROM vulns_fts").fetchone()[0]


class StoreRecordTest(StoreRecordTestBase):
    def test_ghsa_with_cve_rekeys_to_canonical_cve(self):
        uid = merge.store_record(
            self.conn,
            merge.make_record(
                uid="GHSA-aaaa",
                cve_id="CVE-2024-1000",
                title="GHSA title",
                description="GHSA description",
                severity="MEDIUM",
                source="github",
                source_id="GHSA-aaaa",
                url="https://github.com/advisories/GHSA-aaaa",
                references=[{"url": "https://github.com/advisories/GHSA-aaaa", "title": "Advisory"}],
                published_at="2024-04-12T10:00:00Z",
            ),
        )
        self.assertEqual(uid, "CVE-2024-1000")
        self.assertEqual(db.resolve_uid(self.conn, "GHSA-aaaa"), "CVE-2024-1000")
        self.assertEqual(self.count(), 1)
        row = self.row("CVE-2024-1000")
        self.assertIsNotNone(row)
        self.assertEqual(row["cve_id"], "CVE-2024-1000")
        self.assertEqual(row["title"], "GHSA title")
        self.assertEqual(self.count("vuln_source_refs"), 1)
        ref = self.conn.execute(
            "SELECT uid, source, source_id, url FROM vuln_source_refs"
        ).fetchone()
        self.assertEqual(ref["uid"], "CVE-2024-1000")
        self.assertEqual(ref["source"], "github")
        self.assertEqual(ref["source_id"], "GHSA-aaaa")
        self.assertEqual(self.count("vuln_aliases"), 1)
        alias = self.conn.execute("SELECT alias, canonical_uid FROM vuln_aliases").fetchone()
        self.assertEqual((alias["alias"], alias["canonical_uid"]), ("GHSA-aaaa", "CVE-2024-1000"))

        rec = merge.get_record(self.conn, "GHSA-aaaa")
        self.assertEqual(rec["uid"], "CVE-2024-1000")
        self.assertEqual(rec["cve_id"], "CVE-2024-1000")
        self.assertEqual(rec["description"], "GHSA description")
        self.assertEqual(rec["aliases"], ["GHSA-aaaa"])
        self.assertEqual(self.fts_count(), 1)
        hit = self.conn.execute(
            "SELECT cve_id FROM vulns_fts WHERE vulns_fts MATCH ?", ("description",)
        ).fetchone()
        self.assertIsNotNone(hit)
        self.assertEqual(hit["cve_id"], "CVE-2024-1000")

    def test_reverse_order_ghsa_with_cve_alias_merges_into_existing_nvd_row(self):
        merge.store_record(
            self.conn,
            merge.make_record(
                uid="CVE-2024-1000",
                cve_id="CVE-2024-1000",
                title="NVD title",
                description="NVD description",
                severity="HIGH",
                cvss_score=7.5,
                cvss_vector="CVSS:3.1/AV:N/AC:L",
                cvss_version="3.1",
                cwe=["CWE-79"],
                affected="Product 1.0",
                source="nvd",
                source_id="CVE-2024-1000",
                url="https://nvd.nist.gov/vuln/detail/CVE-2024-1000",
                references=[{"url": "https://nvd.nist.gov/vuln/detail/CVE-2024-1000", "title": "NVD"}],
                published_at="2024-04-10T12:00:00Z",
            ),
        )
        # GHSA record without cve_id, only CVE in aliases.
        uid = merge.store_record(
            self.conn,
            {
                "uid": "GHSA-cccc",
                "cve_id": None,
                "aliases": ["CVE-2024-1000"],
                "title": "GHSA title",
                "description": "GHSA description",
                "severity": "LOW",
                "cvss_score": 1.2,
                "source": "github",
                "source_id": "GHSA-cccc",
                "url": "https://github.com/advisories/GHSA-cccc",
                "references": [{"url": "https://github.com/advisories/GHSA-cccc", "title": "GHSA"}],
                "published_at": "2024-04-11T00:00:00Z",
            },
        )
        self.assertEqual(uid, "CVE-2024-1000")
        self.assertEqual(self.count(), 1)
        self.assertEqual(db.resolve_uid(self.conn, "GHSA-cccc"), "CVE-2024-1000")

        rec = merge.get_record(self.conn, "CVE-2024-1000")
        self.assertEqual(rec["uid"], "CVE-2024-1000")
        self.assertEqual(rec["title"], "NVD title")
        self.assertEqual(rec["description"], "NVD description")
        self.assertEqual(rec["severity"], "HIGH")
        self.assertEqual(rec["cvss_score"], 7.5)
        self.assertEqual(rec["source"], "nvd")
        self.assertEqual(rec["source_id"], "CVE-2024-1000")
        self.assertEqual(rec["published_at"], "2024-04-10T12:00:00Z")
        self.assertIn("GHSA-cccc", rec["aliases"])
        source_names = {entry["source"] for entry in rec["sources"]}
        self.assertEqual(source_names, {"nvd", "github"})
        self.assertEqual(
            [r["url"] for r in rec["references"]],
            [
                "https://nvd.nist.gov/vuln/detail/CVE-2024-1000",
                "https://github.com/advisories/GHSA-cccc",
            ],
        )
        self.assertEqual(self.count("vuln_source_refs"), 2)

    def test_rekey_ghsa_row_merges_into_existing_kev_cve_row(self):
        merge.store_record(
            self.conn,
            merge.make_record(
                uid="GHSA-bbbb",
                title="GHSA old title",
                description="GHSA old description",
                severity="MEDIUM",
                source="github",
                source_id="GHSA-bbbb",
                url="https://github.com/advisories/GHSA-bbbb",
                references=[{"url": "https://github.com/advisories/GHSA-bbbb", "title": "GHSA"}],
            ),
        )
        merge.store_record(
            self.conn,
            merge.make_record(
                uid="CVE-2024-2000",
                source="cisa-kev",
                source_id="CVE-2024-2000",
                url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                in_kev=True,
                kev_date_added="2024-04-12",
                kev_due_date="2024-05-03",
                kev_ransomware=True,
                kev_action="Apply vendor updates",
                title="KEV title",
                description="KEV description",
                published_at="2024-04-12",
                published_precision="date",
            ),
        )
        self.assertEqual(self.count(), 2)

        uid = merge.store_record(
            self.conn,
            merge.make_record(
                uid="GHSA-bbbb",
                cve_id="CVE-2024-2000",
                title="GHSA updated title",
                description="GHSA updated description",
                source="github",
                source_id="GHSA-bbbb",
                url="https://github.com/advisories/GHSA-bbbb",
                references=[{"url": "https://github.com/advisories/GHSA-bbbb", "title": "GHSA"}],
            ),
        )
        self.assertEqual(uid, "CVE-2024-2000")
        self.assertEqual(self.count(), 1)
        self.assertEqual(db.resolve_uid(self.conn, "GHSA-bbbb"), "CVE-2024-2000")
        rec = merge.get_record(self.conn, "GHSA-bbbb")
        self.assertEqual(rec["uid"], "CVE-2024-2000")
        self.assertEqual(rec["in_kev"], 1)
        self.assertEqual(rec["kev_date_added"], "2024-04-12T00:00:00Z")
        self.assertEqual(rec["kev_due_date"], "2024-05-03T00:00:00Z")
        self.assertEqual(rec["kev_ransomware"], 1)
        self.assertEqual(rec["kev_action"], "Apply vendor updates")
        self.assertEqual(rec["title"], "GHSA updated title")
        self.assertEqual(rec["description"], "GHSA updated description")
        self.assertEqual(rec["source"], "github")
        self.assertEqual(rec["published_at"], "2024-04-12T00:00:00Z")
        self.assertEqual(rec["published_precision"], "date")
        self.assertIn("GHSA-bbbb", rec["aliases"])
        self.assertEqual({s["source"] for s in rec["sources"]}, {"github", "cisa-kev"})
        refs = self.conn.execute(
            "SELECT source, source_id FROM vuln_source_refs WHERE uid = ? ORDER BY source",
            ("CVE-2024-2000",),
        ).fetchall()
        self.assertEqual([(r["source"], r["source_id"]) for r in refs], [
            ("cisa-kev", "CVE-2024-2000"),
            ("github", "GHSA-bbbb"),
        ])
        self.assertEqual(self.count("vuln_source_refs"), 2)
        self.assertEqual(self.count("vuln_aliases"), 1)
        # FTS stays consistent after merge + delete of old row.
        self.assertEqual(self.fts_count(), 1)
        self.assertIsNone(
            self.conn.execute("SELECT rowid FROM vulns_fts WHERE vulns_fts MATCH ?", ("old",)).fetchone()
        )
        hit = self.conn.execute(
            "SELECT cve_id FROM vulns_fts WHERE vulns_fts MATCH ?", ("updated",)
        ).fetchone()
        self.assertIsNotNone(hit)
        self.assertEqual(hit["cve_id"], "CVE-2024-2000")

    def test_kev_arrives_after_nvd(self):
        merge.store_record(
            self.conn,
            merge.make_record(
                uid="CVE-2024-1",
                title="NVD title",
                description="NVD description",
                severity="HIGH",
                cvss_score=8.1,
                source="nvd",
                source_id="CVE-2024-1",
                url="https://nvd.nist.gov/vuln/detail/CVE-2024-1",
                published_at="2024-04-10T12:34:56Z",
                published_precision="second",
            ),
        )
        merge.store_record(
            self.conn,
            {
                "uid": "CVE-2024-1",
                "source": "cisa-kev",
                "source_id": "CVE-2024-1",
                "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                "in_kev": True,
                "kev_date_added": "2024-04-12",
                "kev_due_date": "2024-05-03",
                "kev_ransomware": True,
                "kev_action": "Apply mitigations",
                "title": "KEV title",
                "description": "KEV description",
                "severity": "LOW",
                "published_at": "2024-04-12",
                "published_precision": "date",
            },
        )
        self.assertEqual(self.count(), 1)
        rec = merge.get_record(self.conn, "CVE-2024-1")
        self.assertEqual(rec["title"], "NVD title")
        self.assertEqual(rec["description"], "NVD description")
        self.assertEqual(rec["severity"], "HIGH")
        self.assertEqual(rec["in_kev"], 1)
        self.assertEqual(rec["kev_date_added"], "2024-04-12T00:00:00Z")
        self.assertEqual(rec["kev_due_date"], "2024-05-03T00:00:00Z")
        self.assertEqual(rec["kev_ransomware"], 1)
        self.assertEqual(rec["kev_action"], "Apply mitigations")
        self.assertEqual(rec["published_at"], "2024-04-10T12:34:56Z")
        self.assertEqual(rec["published_precision"], "second")
        self.assertEqual(rec["source"], "nvd")
        self.assertEqual(rec["source_id"], "CVE-2024-1")
        self.assertEqual({s["source"] for s in rec["sources"]}, {"nvd", "cisa-kev"})
        refs = self.conn.execute(
            "SELECT source, source_id FROM vuln_source_refs WHERE uid = ? ORDER BY source",
            ("CVE-2024-1",),
        ).fetchall()
        self.assertEqual(
            [(r["source"], r["source_id"]) for r in refs],
            [("cisa-kev", "CVE-2024-1"), ("nvd", "CVE-2024-1")],
        )
        self.assertEqual(self.count("vuln_aliases"), 0)

    def test_kev_first_then_nvd_and_later_update_keeps_kev(self):
        merge.store_record(
            self.conn,
            merge.make_record(
                uid="CVE-2024-2",
                source="cisa-kev",
                source_id="CVE-2024-2",
                in_kev=True,
                kev_date_added="2024-04-12",
                kev_due_date="2024-05-03",
                kev_action="Patch",
                title="KEV title",
                description="KEV description",
                published_at="2024-04-12",
                published_precision="date",
            ),
        )
        merge.store_record(
            self.conn,
            merge.make_record(
                uid="CVE-2024-2",
                source="nvd",
                source_id="CVE-2024-2",
                title="NVD title",
                description="NVD description",
                severity="CRITICAL",
                cvss_score=9.8,
                published_at="2024-04-13T00:00:00Z",
                published_precision="second",
            ),
        )
        rec = merge.get_record(self.conn, "CVE-2024-2")
        self.assertEqual(rec["in_kev"], 1)
        self.assertEqual(rec["kev_date_added"], "2024-04-12T00:00:00Z")
        self.assertEqual(rec["kev_due_date"], "2024-05-03T00:00:00Z")
        self.assertEqual(rec["kev_action"], "Patch")
        self.assertEqual(rec["title"], "NVD title")
        self.assertEqual(rec["description"], "NVD description")
        self.assertEqual(rec["severity"], "CRITICAL")
        self.assertEqual(rec["cvss_score"], 9.8)
        self.assertEqual(rec["source"], "nvd")
        # Second-precision timestamp wins over KEV's date-only timestamp even
        # though the KEV date (2024-04-12) is earlier than NVD's published time.
        self.assertEqual(rec["published_at"], "2024-04-13T00:00:00Z")
        self.assertEqual(rec["published_precision"], "second")

        # A later NVD update without KEV data must not clear KEV flags.
        merge.store_record(
            self.conn,
            merge.make_record(
                uid="CVE-2024-2",
                source="nvd",
                source_id="CVE-2024-2",
                title="NVD title v2",
                description="NVD description v2",
                severity="CRITICAL",
                cvss_score=9.8,
                in_kev=False,
            ),
        )
        self.assertEqual(self.count(), 1)
        rec = merge.get_record(self.conn, "CVE-2024-2")
        self.assertEqual(rec["in_kev"], 1)
        self.assertEqual(rec["kev_date_added"], "2024-04-12T00:00:00Z")
        self.assertEqual(rec["kev_action"], "Patch")
        self.assertEqual(rec["description"], "NVD description v2")

    def test_nvd_fills_empty_fields_then_lower_priority_cannot_override(self):
        merge.store_record(
            self.conn,
            merge.make_record(
                uid="CVE-2024-3000",
                source="github",
                source_id="GHSA-3000",
                title="GitHub title",
                severity="bogus",
            ),
        )
        rec = merge.get_record(self.conn, "CVE-2024-3000")
        self.assertEqual(rec["severity"], "UNKNOWN")
        self.assertIsNone(rec["description"])
        self.assertIsNone(rec["cvss_score"])

        merge.store_record(
            self.conn,
            merge.make_record(
                uid="CVE-2024-3000",
                source="nvd",
                source_id="CVE-2024-3000",
                title="NVD title",
                description="NVD description",
                severity="HIGH",
                cvss_score=7.5,
                cvss_vector="CVSS:3.1/AV:N/AC:L",
                cvss_version="3.1",
                cwe=["CWE-79"],
                affected="Product X",
            ),
        )
        rec = merge.get_record(self.conn, "CVE-2024-3000")
        self.assertEqual(rec["title"], "NVD title")
        self.assertEqual(rec["description"], "NVD description")
        self.assertEqual(rec["severity"], "HIGH")
        self.assertEqual(rec["cvss_score"], 7.5)
        self.assertEqual(rec["cvss_vector"], "CVSS:3.1/AV:N/AC:L")
        self.assertEqual(rec["cvss_version"], "3.1")
        self.assertEqual(rec["cwe"], ["CWE-79"])
        self.assertEqual(rec["affected"], "Product X")
        self.assertEqual(rec["source"], "nvd")

        merge.store_record(
            self.conn,
            merge.make_record(
                uid="CVE-2024-3000",
                source="github",
                source_id="GHSA-3000",
                title="GitHub new title",
                description="GitHub new description",
                severity="LOW",
                cvss_score=1.0,
            ),
        )
        rec = merge.get_record(self.conn, "CVE-2024-3000")
        self.assertEqual(rec["title"], "NVD title")
        self.assertEqual(rec["description"], "NVD description")
        self.assertEqual(rec["severity"], "HIGH")
        self.assertEqual(rec["cvss_score"], 7.5)
        self.assertEqual(rec["source"], "nvd")
        self.assertEqual(self.count(), 1)

    def test_references_dedupe_and_cwe_list_roundtrip(self):
        merge.store_record(
            self.conn,
            merge.make_record(
                uid="CVE-2024-4000",
                source="nvd",
                references=[
                    {"url": "https://a", "title": "A"},
                    {"url": "https://a", "title": "A again"},
                    {"url": "https://b", "title": ""},
                ],
                cwe=["CWE-79", "CWE-79", "CWE-89"],
            ),
        )
        rec = merge.get_record(self.conn, "CVE-2024-4000")
        self.assertEqual(rec["cwe"], ["CWE-79", "CWE-89"])
        self.assertEqual([r["url"] for r in rec["references"]], ["https://a", "https://b"])
        self.assertEqual(rec["references"][0]["title"], "A")

        merge.store_record(
            self.conn,
            merge.make_record(
                uid="CVE-2024-4000",
                source="github",
                references=[
                    {"url": "https://a", "title": "A from GH"},
                    {"url": "https://b", "title": "B title"},
                    {"url": "https://c", "title": "C"},
                ],
            ),
        )
        rec = merge.get_record(self.conn, "CVE-2024-4000")
        self.assertEqual(
            [r["url"] for r in rec["references"]],
            ["https://a", "https://b", "https://c"],
        )
        self.assertEqual(rec["references"][0]["title"], "A")
        self.assertEqual(rec["references"][1]["title"], "B title")
        self.assertEqual(rec["references"][2]["title"], "C")
        self.assertIsInstance(rec["cwe"], list)

    def test_incomplete_input_does_not_raise(self):
        uid = merge.store_record(self.conn, {"uid": "GHSA-incomplete", "source": "github"})
        self.assertEqual(uid, "GHSA-incomplete")
        rec = merge.get_record(self.conn, "GHSA-incomplete")
        self.assertIsNotNone(rec)
        self.assertEqual(rec["uid"], "GHSA-incomplete")
        self.assertIsNone(rec["title"])
        self.assertIsNone(rec["description"])
        self.assertEqual(rec["severity"], "UNKNOWN")
        self.assertEqual(rec["cwe"], [])
        self.assertEqual(rec["references"], [])
        self.assertEqual(rec["aliases"], [])
        self.assertEqual(rec["in_kev"], 0)

        uid = merge.store_record(self.conn, {"uid": "CVE-2024-9999"})
        self.assertEqual(uid, "CVE-2024-9999")
        rec = merge.get_record(self.conn, "CVE-2024-9999")
        self.assertEqual(rec["severity"], "UNKNOWN")
        self.assertIsNone(rec["source"])

        # Completely empty input is ignored rather than crashing.
        self.assertEqual(merge.store_record(self.conn, {}), "")
        self.assertEqual(merge.store_record(self.conn, None), "")

    def test_alias_merge_without_cve_keeps_existing_canonical(self):
        merge.store_record(
            self.conn,
            merge.make_record(uid="GHSA-1", title="First", source="github", source_id="GHSA-1"),
        )
        uid = merge.store_record(
            self.conn,
            merge.make_record(
                uid="GHSA-2",
                aliases=["GHSA-1"],
                description="Second description",
                source="github",
                source_id="GHSA-2",
            ),
        )
        self.assertEqual(uid, "GHSA-1")
        self.assertEqual(self.count(), 1)
        self.assertEqual(db.resolve_uid(self.conn, "GHSA-2"), "GHSA-1")
        rec = merge.get_record(self.conn, "GHSA-2")
        self.assertEqual(rec["uid"], "GHSA-1")
        self.assertEqual(rec["title"], "First")
        self.assertEqual(rec["description"], "Second description")
        self.assertIn("GHSA-2", rec["aliases"])

    def test_get_record_unknown_and_unaliasable(self):
        self.assertIsNone(merge.get_record(self.conn, "CVE-2000-0001"))
        self.assertIsNone(merge.get_record(self.conn, ""))
        self.assertIsNone(merge.get_record(self.conn, None))

    def test_incoming_uid_that_is_an_existing_alias_rekeys_to_canonical(self):
        merge.store_record(
            self.conn,
            merge.make_record(
                uid="GHSA-zzzz",
                cve_id="CVE-2024-6000",
                title="NVD title",
                description="NVD description",
                source="nvd",
                source_id="CVE-2024-6000",
            ),
        )
        # GHSA-zzzz is already an alias of CVE-2024-6000; an update that only
        # carries the GHSA id must land on the CVE row.
        uid = merge.store_record(
            self.conn,
            merge.make_record(
                uid="GHSA-zzzz",
                description="GitHub description",
                severity="HIGH",
                source="github",
                source_id="GHSA-zzzz",
                url="https://github.com/advisories/GHSA-zzzz",
            ),
        )
        self.assertEqual(uid, "CVE-2024-6000")
        self.assertEqual(self.count(), 1)
        self.assertEqual(self.count("vuln_aliases"), 1)
        rec = merge.get_record(self.conn, "CVE-2024-6000")
        self.assertEqual(rec["title"], "NVD title")
        self.assertEqual(rec["description"], "NVD description")
        self.assertEqual(rec["source"], "nvd")
        self.assertEqual({s["source"] for s in rec["sources"]}, {"nvd", "github"})
        self.assertEqual(db.resolve_uid(self.conn, "GHSA-zzzz"), "CVE-2024-6000")

    def test_legacy_non_cve_row_with_cve_id_is_rekeyed(self):
        # Simulate a legacy row left behind with a non-canonical uid + cve_id.
        self.conn.execute(
            "INSERT INTO vulnerabilities (uid, cve_id, title, description, source, severity) "
            "VALUES ('GHSA-legacy', 'CVE-2024-7000', 'Legacy title', 'Legacy desc', 'github', 'MEDIUM')"
        )
        self.conn.commit()
        uid = merge.store_record(
            self.conn,
            merge.make_record(
                uid="GHSA-legacy",
                title="Updated title",
                source="github",
                source_id="GHSA-legacy",
            ),
        )
        self.assertEqual(uid, "CVE-2024-7000")
        self.assertEqual(self.count(), 1)
        rec = merge.get_record(self.conn, "GHSA-legacy")
        self.assertEqual(rec["uid"], "CVE-2024-7000")
        self.assertEqual(rec["cve_id"], "CVE-2024-7000")
        self.assertEqual(rec["description"], "Legacy desc")
        self.assertEqual(rec["title"], "Updated title")
        self.assertEqual(db.resolve_uid(self.conn, "GHSA-legacy"), "CVE-2024-7000")

    def test_references_only_urls_and_malformed_cwe_json_are_tolerated(self):
        uid = merge.store_record(self.conn, {"uid": "CVE-2024-8000", "source": "nvd"})
        self.assertEqual(uid, "CVE-2024-8000")
        # Simulate malformed JSON left in the DB.
        self.conn.execute(
            "UPDATE vulnerabilities SET cwe_json = 'not json', references_json = '{bad' "
            "WHERE uid = 'CVE-2024-8000'"
        )
        self.conn.commit()
        rec = merge.get_record(self.conn, "CVE-2024-8000")
        self.assertEqual(rec["cwe"], [])
        self.assertEqual(rec["references"], [])

    def test_second_store_updates_same_source(self):
        merge.store_record(
            self.conn,
            merge.make_record(
                uid="CVE-2024-5000",
                title="First title",
                description="First description",
                severity="MEDIUM",
                source="nvd",
                source_id="CVE-2024-5000",
            ),
        )
        merge.store_record(
            self.conn,
            merge.make_record(
                uid="CVE-2024-5000",
                title="Second title",
                description="Second description",
                severity="HIGH",
                cvss_score=8.0,
                source="nvd",
                source_id="CVE-2024-5000",
            ),
        )
        self.assertEqual(self.count(), 1)
        rec = merge.get_record(self.conn, "CVE-2024-5000")
        self.assertEqual(rec["title"], "Second title")
        self.assertEqual(rec["description"], "Second description")
        self.assertEqual(rec["severity"], "HIGH")
        self.assertEqual(rec["cvss_score"], 8.0)
        self.assertEqual(self.count("vuln_source_refs"), 1)
        self.assertEqual(self.fts_count(), 1)

    def test_cve_shaped_alias_does_not_steal_cve_shaped_uid(self):
        merge.store_record(
            self.conn,
            merge.make_record(
                uid="CVE-2024-1", title="Row 1", source="nvd", source_id="CVE-2024-1"
            ),
        )
        uid = merge.store_record(
            self.conn,
            {
                "uid": "CVE-2024-1",
                "aliases": ["CVE-2024-2"],
                "title": "Row 1 updated",
                "source": "nvd",
                "source_id": "CVE-2024-1",
            },
        )
        self.assertEqual(uid, "CVE-2024-1")
        self.assertEqual(self.count(), 1)
        self.assertIsNone(self.row("CVE-2024-2"))
        self.assertEqual(self.row("CVE-2024-1")["title"], "Row 1 updated")
        self.assertEqual(db.resolve_uid(self.conn, "CVE-2024-1"), "CVE-2024-1")
        self.assertEqual(db.resolve_uid(self.conn, "CVE-2024-2"), "CVE-2024-1")
        alias = self.conn.execute(
            "SELECT alias, canonical_uid FROM vuln_aliases"
        ).fetchone()
        self.assertEqual((alias["alias"], alias["canonical_uid"]), ("CVE-2024-2", "CVE-2024-1"))

        # Even if a row for the alias CVE exists, the incoming CVE-shaped uid
        # stays canonical and the alias row is folded into it (never reversed).
        merge.store_record(
            self.conn,
            merge.make_record(
                uid="CVE-2024-3", title="Row 3", source="nvd", source_id="CVE-2024-3"
            ),
        )
        merge.store_record(
            self.conn,
            merge.make_record(
                uid="CVE-2024-4", title="Row 4", source="nvd", source_id="CVE-2024-4"
            ),
        )
        uid = merge.store_record(
            self.conn,
            {
                "uid": "CVE-2024-3",
                "aliases": ["CVE-2024-4"],
                "source": "nvd",
                "source_id": "CVE-2024-3",
            },
        )
        self.assertEqual(uid, "CVE-2024-3")
        self.assertIsNotNone(self.row("CVE-2024-3"))
        self.assertIsNone(self.row("CVE-2024-4"))
        self.assertEqual(db.resolve_uid(self.conn, "CVE-2024-4"), "CVE-2024-3")

    def test_lower_tier_source_refreshes_its_own_field_after_primary_changes(self):
        merge.store_record(
            self.conn,
            merge.make_record(
                uid="CVE-2024-9000",
                title="GH title",
                description="GH description",
                affected="A",
                source="github",
                source_id="GHSA-9000",
                url="https://github.com/advisories/GHSA-9000",
            ),
        )
        merge.store_record(
            self.conn,
            merge.make_record(
                uid="CVE-2024-9000",
                title="NVD title",
                description="NVD description",
                severity="HIGH",
                source="nvd",
                source_id="CVE-2024-9000",
                url="https://nvd.nist.gov/vuln/detail/CVE-2024-9000",
            ),
        )
        rec = merge.get_record(self.conn, "CVE-2024-9000")
        self.assertEqual(rec["source"], "nvd")
        self.assertEqual(rec["title"], "NVD title")
        self.assertEqual(rec["description"], "NVD description")
        self.assertEqual(rec["affected"], "A")
        by_src = {entry["source"]: entry for entry in rec["sources"]}
        self.assertEqual(by_src["github"]["fields"]["affected"], "A")

        # GitHub can refresh its own affected field, but its description/title
        # attempts are rejected because NVD owns those fields.
        merge.store_record(
            self.conn,
            merge.make_record(
                uid="CVE-2024-9000",
                title="GH new title",
                description="GH new description",
                affected="B",
                source="github",
                source_id="GHSA-9000",
            ),
        )
        rec = merge.get_record(self.conn, "CVE-2024-9000")
        self.assertEqual(rec["source"], "nvd")
        self.assertEqual(rec["affected"], "B")
        self.assertEqual(rec["title"], "NVD title")
        self.assertEqual(rec["description"], "NVD description")
        by_src = {entry["source"]: entry for entry in rec["sources"]}
        self.assertEqual(by_src["github"]["fields"]["affected"], "B")

        # A lower-ranked source cannot overwrite GitHub-owned affected.
        merge.store_record(
            self.conn,
            merge.make_record(
                uid="CVE-2024-9000",
                affected="C",
                source="osv",
                source_id="OSV-9000",
            ),
        )
        rec = merge.get_record(self.conn, "CVE-2024-9000")
        self.assertEqual(rec["affected"], "B")
        self.assertEqual(rec["source"], "nvd")

        # Higher-ranked NVD overrides; afterwards GitHub cannot refresh it.
        merge.store_record(
            self.conn,
            merge.make_record(
                uid="CVE-2024-9000",
                affected="N",
                source="nvd",
                source_id="CVE-2024-9000",
            ),
        )
        rec = merge.get_record(self.conn, "CVE-2024-9000")
        self.assertEqual(rec["affected"], "N")
        merge.store_record(
            self.conn,
            merge.make_record(
                uid="CVE-2024-9000",
                affected="B2",
                source="github",
                source_id="GHSA-9000",
            ),
        )
        rec = merge.get_record(self.conn, "CVE-2024-9000")
        self.assertEqual(rec["affected"], "N")
        self.assertEqual(rec["description"], "NVD description")
        # sources_json persisted in the DB carries the ownership metadata.
        row = self.row("CVE-2024-9000")
        stored_sources = {entry["source"]: entry for entry in json.loads(row["sources_json"])}
        self.assertEqual(stored_sources["nvd"]["fields"]["affected"], "N")
        self.assertEqual(stored_sources["github"]["fields"]["affected"], "B")
        self.assertNotIn("affected", stored_sources["osv"].get("fields", {}))


class StoreRecordsTest(StoreRecordTestBase):
    """批量写入：整批一个事务、一次提交、失败整批回滚。"""

    def test_store_records_persists_multiple_records_in_one_batch(self):
        records = [
            merge.make_record(
                uid="CVE-2024-0101",
                cve_id="CVE-2024-0101",
                title="NVD one",
                description="NVD description one",
                severity="HIGH",
                source="nvd",
                source_id="CVE-2024-0101",
                published_at="2024-04-10T12:00:00Z",
            ),
            merge.make_record(
                uid="GHSA-1010",
                title="GitHub only",
                severity="MEDIUM",
                source="github",
                source_id="GHSA-1010",
                url="https://github.com/advisories/GHSA-1010",
            ),
            {
                # 无 uid：回退到 source_id
                "source": "cisa-kev",
                "source_id": "CVE-2024-0103",
                "in_kev": True,
                "kev_date_added": "2024-04-12",
                "published_at": "2024-04-12",
                "published_precision": "date",
            },
            # 空 uid 且无 source_id → 跳过
            {"source": "osv", "title": "no identity"},
        ]
        uids = merge.store_records(self.conn, records)
        self.assertEqual(
            uids, ["CVE-2024-0101", "GHSA-1010", "CVE-2024-0103"]
        )
        self.assertEqual(self.count(), 3)
        self.assertEqual(self.fts_count(), 3)
        self.assertEqual(self.count("vuln_source_refs"), 3)
        rec = merge.get_record(self.conn, "CVE-2024-0103")
        self.assertEqual(rec["in_kev"], 1)
        self.assertEqual(rec["kev_date_added"], "2024-04-12T00:00:00Z")
        self.assertEqual(rec["source"], "cisa-kev")

    def test_store_records_merges_aliases_within_one_batch(self):
        records = [
            # GHSA 先到（无 CVE）
            merge.make_record(
                uid="GHSA-2020",
                title="GHSA title",
                description="GHSA description",
                severity="MEDIUM",
                source="github",
                source_id="GHSA-2020",
                url="https://github.com/advisories/GHSA-2020",
            ),
            # 同一批里带 CVE 的同一条公告：并入 CVE 行，GHSA 变别名
            merge.make_record(
                uid="GHSA-2020",
                cve_id="CVE-2024-0200",
                title="GHSA title v2",
                description="GHSA description v2",
                severity="HIGH",
                source="github",
                source_id="GHSA-2020",
                url="https://github.com/advisories/GHSA-2020",
                published_at="2024-04-11T00:00:00Z",
            ),
            # 同一批里 KEV 也带来同一个 CVE
            merge.make_record(
                uid="CVE-2024-0200",
                source="cisa-kev",
                source_id="CVE-2024-0200",
                in_kev=True,
                kev_date_added="2024-04-12",
                published_at="2024-04-12",
                published_precision="date",
            ),
        ]
        uids = merge.store_records(self.conn, records)
        # 每条返回它写入当时的规范 uid（第一条写入时还没有 CVE → GHSA-2020），
        # 第三、四条都归到 CVE-2024-0200，去重后只剩一个。
        self.assertEqual(uids, ["GHSA-2020", "CVE-2024-0200"])
        self.assertEqual(self.count(), 1)
        self.assertEqual(db.resolve_uid(self.conn, "GHSA-2020"), "CVE-2024-0200")
        rec = merge.get_record(self.conn, "CVE-2024-0200")
        self.assertEqual(rec["uid"], "CVE-2024-0200")
        self.assertEqual(rec["in_kev"], 1)
        self.assertEqual(rec["kev_date_added"], "2024-04-12T00:00:00Z")
        self.assertEqual(rec["title"], "GHSA title v2")
        self.assertEqual(rec["published_at"], "2024-04-11T00:00:00Z")
        self.assertEqual(rec["published_precision"], "second")
        self.assertIn("GHSA-2020", rec["aliases"])
        self.assertEqual(self.fts_count(), 1)
        self.assertEqual(self.count("vuln_source_refs"), 2)

    def test_store_records_rolls_back_whole_batch_on_error(self):
        records = [
            merge.make_record(
                uid="CVE-2024-0301",
                cve_id="CVE-2024-0301",
                title="first",
                source="nvd",
                source_id="CVE-2024-0301",
            ),
            merge.make_record(
                uid="CVE-2024-0302",
                cve_id="CVE-2024-0302",
                title="second",
                source="nvd",
                source_id="CVE-2024-0302",
            ),
        ]
        real_tx = merge._store_record_tx
        seen = {"n": 0}

        def flaky_tx(conn, incoming):
            seen["n"] += 1
            if seen["n"] == 2:
                raise RuntimeError("boom on second record")
            return real_tx(conn, incoming)

        with patch("vulnalert.merge._store_record_tx", side_effect=flaky_tx):
            with self.assertRaises(RuntimeError):
                merge.store_records(self.conn, records)

        self.assertEqual(seen["n"], 2)
        # 第一条也不能留下：整批回滚。
        self.assertEqual(self.count(), 0)
        self.assertEqual(self.count("vuln_aliases"), 0)
        self.assertEqual(self.count("vuln_source_refs"), 0)
        self.assertEqual(self.fts_count(), 0)
        self.assertFalse(self.conn.in_transaction)

    def test_store_records_empty_or_broken_input_is_noop(self):
        self.assertEqual(merge.store_records(self.conn, []), [])
        self.assertEqual(merge.store_records(self.conn, None), [])
        self.assertEqual(merge.store_records(self.conn, [{"source": "nvd"}]), [])
        self.assertEqual(merge.store_records(self.conn, ["not a dict", 42]), [])
        self.assertEqual(self.count(), 0)

    def test_store_records_commits_once_per_batch(self):
        records = [
            merge.make_record(
                uid="CVE-2024-040%d" % index,
                cve_id="CVE-2024-040%d" % index,
                title="batch %d" % index,
                source="nvd",
                source_id="CVE-2024-040%d" % index,
            )
            for index in range(1, 5)
        ]
        commits = []

        class CommitSpy:
            def __init__(self, inner):
                self._inner = inner

            def __getattr__(self, name):
                return getattr(self._inner, name)

            def commit(self):
                commits.append(1)
                return self._inner.commit()

        uids = merge.store_records(CommitSpy(self.conn), records)
        self.assertEqual(len(uids), 4)
        # 四条记录只提交一次。
        self.assertEqual(len(commits), 1)
        self.assertEqual(self.count(), 4)


if __name__ == "__main__":
    unittest.main()
