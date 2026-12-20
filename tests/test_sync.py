"""Task 5 测试：同步引擎、调度线程与 CLI。"""

import io
import json
import os
import sqlite3
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from vulnalert import db
from vulnalert import merge as merge_module
from vulnalert import sync as sync_module
from vulnalert.config import Config
from vulnalert.sources.base import RateLimited, SourceUnavailable


def _record(uid, source="nvd", title=None, **extra):
    data = {
        "uid": uid,
        "cve_id": uid if uid.upper().startswith("CVE-") else None,
        "title": title or "Vulnerability %s" % uid,
        "description": "Description for %s." % uid,
        "source": source,
        "source_id": uid,
        "url": "https://example.test/%s" % uid,
    }
    data.update(extra)
    return data


class FakeSource:
    """可控的假来源：按顺序 emit 各页，可在中途抛出异常。"""

    name = "fake"

    def __init__(self, pages=(), cursor=None, error=None):
        self.pages = list(pages)
        self.cursor = cursor
        self.error = error
        self.calls = []

    def sync(self, config, emit, cursor, full=False, page_limit=None):
        self.calls.append(
            {
                "config": config,
                "cursor": cursor,
                "full": full,
                "page_limit": page_limit,
            }
        )
        for page in self.pages:
            if isinstance(page, BaseException):
                raise page
            emit(page)
        if self.error is not None:
            raise self.error
        return self.cursor


def _iso(seconds_ago, now=None):
    base = now or datetime.now(timezone.utc)
    return (base - timedelta(seconds=seconds_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


class SyncTestBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self._tmp.name, "vulns.db")
        self.config = Config(db_path=self.db_path)
        self.conn = db.connect(self.db_path)
        db.init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self._tmp.cleanup()

    def state_row(self, source):
        row = self.conn.execute(
            "SELECT * FROM sync_state WHERE source = ?", (source,)
        ).fetchone()
        return dict(row) if row is not None else None

    def vuln_uids(self):
        rows = self.conn.execute(
            "SELECT uid FROM vulnerabilities ORDER BY uid"
        ).fetchall()
        return [row["uid"] for row in rows]


class ScheduleAndStateTest(SyncTestBase):
    def test_schedule_matches_controller_decision(self):
        self.assertEqual(
            sync_module.SCHEDULE,
            {
                "nvd": 1800,
                "kev": 21600,
                "github": 21600,
                "msrc": 43200,
                "osv": 86400,
                "cnnvd": 21600,
            },
        )

    def test_due_sources_missing_state_is_due(self):
        now = datetime(2026, 12, 19, 12, 0, 0, tzinfo=timezone.utc)
        self.assertEqual(
            sync_module.due_source_names(self.conn, now=now),
            ["nvd", "kev", "github", "msrc", "osv", "cnnvd"],
        )

    def test_due_sources_compares_last_attempt_at_with_interval(self):
        now = datetime(2026, 12, 19, 12, 0, 0, tzinfo=timezone.utc)
        self.conn.executemany(
            "INSERT INTO sync_state (source, last_attempt_at) VALUES (?, ?)",
            [
                ("nvd", _iso(1801, now)),
                ("kev", _iso(21599, now)),
                ("github", _iso(21600, now)),
                ("msrc", _iso(100, now)),
                ("osv", _iso(86401, now)),
                ("cnnvd", _iso(1000, now)),
            ],
        )
        self.conn.commit()
        self.assertEqual(
            sync_module.due_source_names(self.conn, now=now),
            ["nvd", "github", "osv"],
        )

    def test_due_sources_excludes_disabled_names(self):
        now = datetime(2026, 12, 19, 12, 0, 0, tzinfo=timezone.utc)
        self.assertEqual(
            sync_module.due_source_names(self.conn, now=now, disabled=["cnnvd"]),
            ["nvd", "kev", "github", "msrc", "osv"],
        )
        self.assertEqual(
            sync_module.due_source_names(self.conn, now=now, disabled=["CNNVD", "osv"]),
            ["nvd", "kev", "github", "msrc"],
        )
        self.assertEqual(
            sync_module.due_source_names(self.conn, now=now, disabled=None),
            ["nvd", "kev", "github", "msrc", "osv", "cnnvd"],
        )
        self.assertEqual(
            sync_module.due_source_names(self.conn, now=now, disabled=[]),
            ["nvd", "kev", "github", "msrc", "osv", "cnnvd"],
        )

    def test_due_sources_treats_invalid_timestamp_as_due(self):
        now = datetime(2026, 12, 19, 12, 0, 0, tzinfo=timezone.utc)
        self.conn.executemany(
            "INSERT INTO sync_state (source, last_attempt_at) VALUES (?, ?)",
            [
                ("nvd", "not-a-timestamp"),
                ("kev", _iso(10, now)),
                ("github", _iso(10, now)),
                ("msrc", _iso(10, now)),
                ("osv", _iso(10, now)),
                ("cnnvd", _iso(10, now)),
            ],
        )
        self.conn.commit()
        self.assertEqual(
            sync_module.due_source_names(self.conn, now=now), ["nvd"]
        )


class SyncSourceTest(SyncTestBase):
    def test_success_dedupes_counts_updates_state_and_cursor(self):
        fake = FakeSource(
            pages=[
                [_record("CVE-2024-0001"), _record("CVE-2024-0002")],
                [_record("CVE-2024-0001")],
            ],
            cursor="cursor-1",
        )
        result = sync_module.sync_source(
            self.conn, "nvd", self.config, source_obj=fake
        )

        self.assertEqual(
            result,
            {
                "source": "nvd",
                "emitted": 3,
                "inserted": 2,
                "error": None,
                "cursor": "cursor-1",
            },
        )
        self.assertEqual(self.vuln_uids(), ["CVE-2024-0001", "CVE-2024-0002"])
        self.assertEqual(len(fake.calls), 1)
        self.assertIs(fake.calls[0]["config"], self.config)
        self.assertIsNone(fake.calls[0]["cursor"])
        self.assertFalse(fake.calls[0]["full"])
        self.assertIsNone(fake.calls[0]["page_limit"])

        state = self.state_row("nvd")
        self.assertIsNotNone(state)
        self.assertEqual(state["cursor"], "cursor-1")
        self.assertIsNone(state["last_error"])
        self.assertIsNotNone(state["last_success_at"])
        self.assertIsNotNone(state["last_attempt_at"])
        self.assertEqual(state["item_count"], 3)

        stored = self.conn.execute(
            "SELECT title, source FROM vulnerabilities WHERE uid = ?",
            ("CVE-2024-0001",),
        ).fetchone()
        self.assertEqual(stored["title"], "Vulnerability CVE-2024-0001")
        self.assertEqual(stored["source"], "nvd")

    def test_mid_sync_exception_recorded_and_prior_records_persist(self):
        fake = FakeSource(
            pages=[
                [_record("CVE-2024-0011"), _record("CVE-2024-0012")],
                RateLimited("429 slow down"),
            ]
        )
        result = sync_module.sync_source(
            self.conn, "nvd", self.config, source_obj=fake
        )

        self.assertEqual(result["source"], "nvd")
        self.assertEqual(result["emitted"], 2)
        self.assertEqual(result["inserted"], 2)
        self.assertIsNone(result["cursor"])
        self.assertIsInstance(result["error"], str)
        self.assertIn("slow down", result["error"])
        self.assertIn("RateLimited", result["error"])

        self.assertEqual(self.vuln_uids(), ["CVE-2024-0011", "CVE-2024-0012"])

        state = self.state_row("nvd")
        self.assertIsNotNone(state)
        self.assertIsNotNone(state["last_attempt_at"])
        self.assertIsNone(state["last_success_at"])
        self.assertIsNone(state["cursor"])
        self.assertEqual(state["item_count"], 0)
        self.assertIsNotNone(state["last_error"])
        self.assertIn("slow down", state["last_error"])

    def test_sqlite_error_during_store_is_caught_and_recorded(self):
        real_store_tx = merge_module._store_record_tx
        seen = {"n": 0}

        def flaky_store_tx(conn, incoming):
            seen["n"] += 1
            if seen["n"] == 2:
                raise sqlite3.OperationalError("database disk image is malformed")
            return real_store_tx(conn, incoming)

        fake = FakeSource(
            pages=[[_record("CVE-2024-0021"), _record("CVE-2024-0022")]]
        )
        with patch("vulnalert.merge._store_record_tx", side_effect=flaky_store_tx):
            result = sync_module.sync_source(
                self.conn, "nvd", self.config, source_obj=fake
            )

        self.assertIsInstance(result["error"], str)
        self.assertIn("malformed", result["error"])
        self.assertEqual(result["emitted"], 2)
        # 整批一个事务：第二条失败整批回滚，第一条也不会留下。
        self.assertEqual(result["inserted"], 0)
        self.assertEqual(self.vuln_uids(), [])
        self.assertEqual(seen["n"], 2)
        state = self.state_row("nvd")
        self.assertIn("malformed", state["last_error"])
        self.assertIsNone(state["last_success_at"])

    def test_emit_stores_each_batch_with_one_store_records_call(self):
        fake = FakeSource(
            pages=[
                [_record("CVE-2024-0091"), _record("CVE-2024-0092")],
                [_record("CVE-2024-0093")],
            ],
            cursor="cursor-batch",
        )
        calls = []
        real_store_records = sync_module.store_records

        def spy(conn, records):
            batch = list(records)
            calls.append([rec.get("uid") for rec in batch])
            return real_store_records(conn, batch)

        with patch("vulnalert.sync.store_records", side_effect=spy):
            result = sync_module.sync_source(
                self.conn, "nvd", self.config, source_obj=fake
            )

        self.assertIsNone(result["error"])
        self.assertEqual(result["inserted"], 3)
        # 每页一次 store_records（而不是逐条 store_record）。
        self.assertEqual(
            calls,
            [["CVE-2024-0091", "CVE-2024-0092"], ["CVE-2024-0093"]],
        )
        self.assertEqual(
            self.vuln_uids(),
            ["CVE-2024-0091", "CVE-2024-0092", "CVE-2024-0093"],
        )

    def test_second_sync_receives_stored_cursor_and_forwards_flags(self):
        first = FakeSource(pages=[[_record("CVE-2024-0031")]], cursor="cursor-1")
        sync_module.sync_source(self.conn, "nvd", self.config, source_obj=first)

        second = FakeSource(pages=[], cursor="cursor-2")
        result = sync_module.sync_source(
            self.conn,
            "nvd",
            self.config,
            full=True,
            source_obj=second,
            page_limit=3,
        )

        self.assertEqual(len(second.calls), 1)
        self.assertEqual(second.calls[0]["cursor"], "cursor-1")
        self.assertTrue(second.calls[0]["full"])
        self.assertEqual(second.calls[0]["page_limit"], 3)
        self.assertEqual(result["cursor"], "cursor-2")
        self.assertIsNone(result["error"])
        state = self.state_row("nvd")
        self.assertEqual(state["cursor"], "cursor-2")
        self.assertIsNone(state["last_error"])
        self.assertEqual(state["item_count"], 0)

    def test_success_after_failure_clears_last_error(self):
        failing = FakeSource(error=SourceUnavailable("temporary outage"))
        failed = sync_module.sync_source(
            self.conn, "nvd", self.config, source_obj=failing
        )
        self.assertIn("temporary outage", failed["error"])
        self.assertIsNotNone(self.state_row("nvd")["last_error"])

        ok = FakeSource(pages=[[_record("CVE-2024-0041")]], cursor="cursor-ok")
        result = sync_module.sync_source(
            self.conn, "nvd", self.config, source_obj=ok
        )
        self.assertIsNone(result["error"])
        state = self.state_row("nvd")
        self.assertIsNone(state["last_error"])
        self.assertEqual(state["cursor"], "cursor-ok")
        self.assertIsNotNone(state["last_success_at"])
        self.assertEqual(state["item_count"], 1)

    def test_disabled_source_can_still_be_synced_explicitly(self):
        fake = FakeSource(
            pages=[[_record("CVE-2024-0051", source="cnnvd")]], cursor="c-cnnvd"
        )
        result = sync_module.sync_source(
            self.conn, "cnnvd", self.config, source_obj=fake
        )
        self.assertIsNone(result["error"])
        self.assertEqual(result["cursor"], "c-cnnvd")
        self.assertEqual(result["inserted"], 1)
        self.assertIn("CVE-2024-0051", self.vuln_uids())

    def test_unknown_source_is_reported_not_raised(self):
        result = sync_module.sync_source(self.conn, "bogus", self.config)
        self.assertEqual(result["source"], "bogus")
        self.assertEqual(result["emitted"], 0)
        self.assertEqual(result["inserted"], 0)
        self.assertIsInstance(result["error"], str)
        self.assertIn("bogus", result["error"])
        state = self.state_row("bogus")
        self.assertIsNotNone(state)
        self.assertIsNotNone(state["last_error"])
        self.assertIsNotNone(state["last_attempt_at"])


class SyncAllTest(SyncTestBase):
    def _patched_registry(self, created, pages_by_name=None):
        def fake_get_source_class(name):
            def factory():
                pages = (pages_by_name or {}).get(
                    name,
                    [[_record("TEST-%s-1" % name, source=name)]],
                )
                src = FakeSource(pages=pages, cursor="c-%s" % name)
                created.append((name, src))
                return src

            return factory

        return patch(
            "vulnalert.sync.get_source_class",
            side_effect=fake_get_source_class,
        )

    def test_sync_all_default_names_skips_disabled_sources(self):
        created = []
        with self._patched_registry(created):
            results = sync_module.sync_all(self.conn, self.config)

        # 默认禁用 cnnvd（签名/反爬导致线上必然报错），其余五个来源照常运行。
        expected_names = ["nvd", "kev", "github", "msrc", "osv"]
        self.assertEqual([item[0] for item in created], expected_names)
        self.assertEqual([r["source"] for r in results], expected_names)
        for name, result in zip(expected_names, results):
            self.assertEqual(result["source"], name)
            self.assertEqual(result["emitted"], 1)
            self.assertEqual(result["inserted"], 1)
            self.assertIsNone(result["error"])
            self.assertEqual(result["cursor"], "c-%s" % name)

        uids = self.vuln_uids()
        self.assertEqual(len(uids), 5)
        for name in expected_names:
            self.assertIn("TEST-%s-1" % name, uids)
        self.assertIsNone(self.state_row("cnnvd"))

    def test_sync_all_explicit_names_still_honor_disabled_source(self):
        created = []
        with self._patched_registry(created):
            results = sync_module.sync_all(
                self.conn, self.config, names=["cnnvd"]
            )
        self.assertEqual([item[0] for item in created], ["cnnvd"])
        self.assertEqual([r["source"] for r in results], ["cnnvd"])
        self.assertIsNone(results[0]["error"])
        self.assertIn("TEST-cnnvd-1", self.vuln_uids())

    def test_sync_all_with_disabled_sources_empty_runs_all_six_sources(self):
        created = []
        config = Config(db_path=self.db_path, disabled_sources=[])
        with self._patched_registry(created):
            results = sync_module.sync_all(self.conn, config)
        self.assertEqual(
            [item[0] for item in created],
            ["nvd", "kev", "github", "msrc", "osv", "cnnvd"],
        )
        self.assertEqual(len(results), 6)

    def test_sync_all_selected_names_and_full_flag(self):
        created = []
        with self._patched_registry(created, pages_by_name={"kev": [], "nvd": []}):
            results = sync_module.sync_all(
                self.conn, self.config, names=["kev", "nvd"], full=True
            )

        self.assertEqual([item[0] for item in created], ["kev", "nvd"])
        self.assertEqual([r["source"] for r in results], ["kev", "nvd"])
        for _, src in created:
            self.assertEqual(len(src.calls), 1)
            self.assertTrue(src.calls[0]["full"])

    def test_sync_all_records_errors_without_aborting_remaining_sources(self):
        def fake_get_source_class(name):
            def factory():
                if name == "nvd":
                    return FakeSource(error=SourceUnavailable("nvd down"))
                return FakeSource(
                    pages=[[_record("TEST-%s-1" % name, source=name)]],
                    cursor="c-%s" % name,
                )

            return factory

        with patch(
            "vulnalert.sync.get_source_class",
            side_effect=fake_get_source_class,
        ):
            results = sync_module.sync_all(
                self.conn, self.config, names=["nvd", "kev"]
            )

        self.assertEqual([r["source"] for r in results], ["nvd", "kev"])
        self.assertIn("nvd down", results[0]["error"])
        self.assertIsNone(results[1]["error"])
        self.assertEqual(results[1]["cursor"], "c-kev")
        self.assertIn("TEST-kev-1", self.vuln_uids())


class SchedulerTest(SyncTestBase):
    def test_start_scheduler_returns_none_when_sync_disabled_env(self):
        stop_event = threading.Event()
        with patch.dict(os.environ, {"SYNC_DISABLED": "1"}):
            result = sync_module.start_scheduler(self.config, stop_event)
        self.assertIsNone(result)

    def test_start_scheduler_returns_none_when_config_disabled(self):
        stop_event = threading.Event()
        config = Config(db_path=self.db_path, sync_enabled=False)
        with patch.dict(os.environ, {"SYNC_DISABLED": "0"}):
            result = sync_module.start_scheduler(config, stop_event)
        self.assertIsNone(result)

    def test_scheduler_thread_runs_due_source_and_stops(self):
        now = datetime.now(timezone.utc)
        self.conn.executemany(
            "INSERT INTO sync_state (source, last_attempt_at) VALUES (?, ?)",
            [
                ("nvd", _iso(1801, now)),
                ("kev", _iso(0, now)),
                ("github", _iso(0, now)),
                ("msrc", _iso(0, now)),
                ("osv", _iso(0, now)),
                ("cnnvd", _iso(0, now)),
            ],
        )
        self.conn.commit()

        stop_event = threading.Event()
        calls = []

        def fake_sync(conn, name, config, full=False, source_obj=None, page_limit=None):
            conn.execute("SELECT 1").fetchone()
            calls.append((name, full, source_obj, page_limit))
            stop_event.set()
            return {
                "source": name,
                "emitted": 0,
                "inserted": 0,
                "error": None,
                "cursor": None,
            }

        with patch.dict(os.environ, {"SYNC_DISABLED": "0"}), patch(
            "vulnalert.sync.sync_source", side_effect=fake_sync
        ):
            thread = sync_module.start_scheduler(
                self.config, stop_event, interval=0.05
            )
            self.assertIsNotNone(thread)
            self.assertTrue(thread.daemon)
            thread.join(3.0)
            self.assertFalse(thread.is_alive())

        self.assertEqual(calls, [("nvd", False, None, None)])

    def test_run_due_sources_skips_disabled_cnnvd_by_default(self):
        calls = []

        def fake_sync(conn, name, config, full=False, source_obj=None, page_limit=None):
            calls.append(name)
            return {
                "source": name,
                "emitted": 0,
                "inserted": 0,
                "error": None,
                "cursor": None,
            }

        now = datetime(2026, 12, 19, 12, 0, 0, tzinfo=timezone.utc)
        with patch("vulnalert.sync.sync_source", side_effect=fake_sync):
            results = sync_module.run_due_sources(self.config, now=now)

        self.assertEqual(calls, ["nvd", "kev", "github", "msrc", "osv"])
        self.assertEqual(
            [item["source"] for item in results],
            ["nvd", "kev", "github", "msrc", "osv"],
        )
        # cnnvd 没被调度过：连状态行都没有
        self.assertIsNone(self.state_row("cnnvd"))

    def test_run_due_sources_runs_cnnvd_when_not_disabled(self):
        calls = []

        def fake_sync(conn, name, config, full=False, source_obj=None, page_limit=None):
            calls.append(name)
            return {
                "source": name,
                "emitted": 0,
                "inserted": 0,
                "error": None,
                "cursor": None,
            }

        config = Config(db_path=self.db_path, disabled_sources=[])
        now = datetime(2026, 12, 19, 12, 0, 0, tzinfo=timezone.utc)
        with patch("vulnalert.sync.sync_source", side_effect=fake_sync):
            sync_module.run_due_sources(config, now=now)

        self.assertEqual(calls, ["nvd", "kev", "github", "msrc", "osv", "cnnvd"])

    def test_scheduler_does_not_start_when_stop_event_already_set(self):
        stop_event = threading.Event()
        stop_event.set()
        with patch.dict(os.environ, {"SYNC_DISABLED": "0"}), patch(
            "vulnalert.sync.sync_source", side_effect=AssertionError("must not run")
        ):
            thread = sync_module.start_scheduler(
                self.config, stop_event, interval=0.05
            )
            self.assertIsNotNone(thread)
            thread.join(3.0)
            self.assertFalse(thread.is_alive())


class CliTest(SyncTestBase):
    def _registry(self, created, failing=None):
        failing = failing or set()

        def fake_get_source_class(name):
            def factory():
                if name in failing:
                    src = FakeSource(error=SourceUnavailable("upstream down"))
                else:
                    src = FakeSource(
                        pages=[[_record("TEST-%s-1" % name, source=name)]],
                        cursor="c-%s" % name,
                    )
                created.append((name, src))
                return src

            return factory

        return patch(
            "vulnalert.sync.get_source_class",
            side_effect=fake_get_source_class,
        )

    def test_cli_single_source_prints_one_json_line(self):
        created = []
        out = io.StringIO()
        with self._registry(created), redirect_stdout(out):
            code = sync_module.main(
                ["--source", "kev", "--db", self.db_path]
            )

        self.assertEqual(code, 0)
        lines = [line for line in out.getvalue().splitlines() if line.strip()]
        self.assertEqual(len(lines), 1)
        payload = json.loads(lines[0])
        self.assertEqual(
            payload,
            {
                "source": "kev",
                "emitted": 1,
                "inserted": 1,
                "error": None,
                "cursor": "c-kev",
            },
        )
        self.assertEqual([item[0] for item in created], ["kev"])
        self.assertFalse(created[0][1].calls[0]["full"])
        self.assertIn("TEST-kev-1", self.vuln_uids())

    def test_cli_all_and_full_prints_one_line_per_source(self):
        created = []
        out = io.StringIO()
        with self._registry(created), redirect_stdout(out):
            code = sync_module.main(
                ["--source", "all", "--full", "--db", self.db_path]
            )

        self.assertEqual(code, 0)
        lines = [line for line in out.getvalue().splitlines() if line.strip()]
        # --source all 跳过默认禁用的 cnnvd。
        self.assertEqual(len(lines), 5)
        payloads = [json.loads(line) for line in lines]
        expected_names = ["nvd", "kev", "github", "msrc", "osv"]
        self.assertEqual([p["source"] for p in payloads], expected_names)
        for payload in payloads:
            self.assertIsNone(payload["error"])
            self.assertEqual(payload["emitted"], 1)
        self.assertEqual([item[0] for item in created], expected_names)
        for _, src in created:
            self.assertTrue(src.calls[0]["full"])

    def test_cli_explicit_cnnvd_source_still_runs_when_disabled(self):
        created = []
        out = io.StringIO()
        with self._registry(created), redirect_stdout(out):
            code = sync_module.main(["--source", "cnnvd", "--db", self.db_path])

        self.assertEqual(code, 0)
        lines = [line for line in out.getvalue().splitlines() if line.strip()]
        self.assertEqual(len(lines), 1)
        self.assertEqual(json.loads(lines[0])["source"], "cnnvd")
        self.assertEqual([item[0] for item in created], ["cnnvd"])

    def test_cli_source_error_still_exits_zero_and_prints_error(self):
        created = []
        out = io.StringIO()
        with self._registry(created, failing={"kev"}), redirect_stdout(out):
            code = sync_module.main(
                ["--source", "kev", "--db", self.db_path]
            )

        self.assertEqual(code, 0)
        lines = [line for line in out.getvalue().splitlines() if line.strip()]
        self.assertEqual(len(lines), 1)
        payload = json.loads(lines[0])
        self.assertEqual(payload["source"], "kev")
        self.assertEqual(payload["emitted"], 0)
        self.assertEqual(payload["inserted"], 0)
        self.assertIn("upstream down", payload["error"])
        self.assertIsNone(payload["cursor"])
        state = self.state_row("kev")
        self.assertIn("upstream down", state["last_error"])

    def test_cli_uses_config_load_when_db_not_given(self):
        created = []

        def fake_load(root=None):
            return Config(db_path=self.db_path)

        out = io.StringIO()
        with self._registry(created), patch(
            "vulnalert.sync.Config.load", side_effect=fake_load
        ), redirect_stdout(out):
            code = sync_module.main(["--source", "kev"])

        self.assertEqual(code, 0)
        lines = [line for line in out.getvalue().splitlines() if line.strip()]
        self.assertEqual(len(lines), 1)
        self.assertEqual(json.loads(lines[0])["source"], "kev")
        self.assertIn("TEST-kev-1", self.vuln_uids())


class ConcurrencyTest(SyncTestBase):
    def test_one_writer_and_four_readers_no_database_locked(self):
        iterations = 20
        records_per_batch = 5
        errors = []
        reader_queries = [0, 0, 0, 0]
        writer_done = threading.Event()
        barrier = threading.Barrier(5)

        class BatchSource:
            def __init__(self, batch_id):
                self.batch_id = batch_id

            def sync(self, config, emit, cursor, full=False, page_limit=None):
                emit(
                    [
                        _record(
                            "CVE-2024-%04d" % (self.batch_id * 10 + i),
                            title="Batch %d record %d" % (self.batch_id, i),
                        )
                        for i in range(records_per_batch)
                    ]
                )
                return "cursor-%d" % self.batch_id

        def writer():
            conn = None
            try:
                conn = db.connect(self.db_path)
                barrier.wait(timeout=10)
                for batch_id in range(1, iterations + 1):
                    sync_module.sync_source(
                        conn,
                        "nvd",
                        self.config,
                        source_obj=BatchSource(batch_id),
                    )
            except BaseException as exc:  # noqa: BLE001 - 记录后由主线程断言
                errors.append(("writer", exc))
            finally:
                if conn is not None:
                    conn.close()
                writer_done.set()

        def reader(index):
            conn = None
            try:
                conn = db.connect(self.db_path)
                barrier.wait(timeout=10)
                while not writer_done.is_set() or reader_queries[index] < 1:
                    conn.execute("SELECT COUNT(*) FROM vulnerabilities").fetchone()
                    conn.execute(
                        "SELECT uid, title FROM vulnerabilities "
                        "ORDER BY published_at DESC LIMIT 5"
                    ).fetchall()
                    conn.execute(
                        "SELECT cursor, last_attempt_at, last_error "
                        "FROM sync_state WHERE source = ?",
                        ("nvd",),
                    ).fetchone()
                    reader_queries[index] += 1
            except BaseException as exc:  # noqa: BLE001 - 记录后由主线程断言
                errors.append(("reader-%d" % index, exc))
            finally:
                if conn is not None:
                    conn.close()

        threads = [threading.Thread(target=writer, name="sync-writer")]
        threads.extend(
            threading.Thread(target=reader, args=(i,), name="reader-%d" % i)
            for i in range(4)
        )
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(20.0)
            self.assertFalse(thread.is_alive(), "%s did not finish" % thread.name)

        self.assertEqual(errors, [])
        self.assertTrue(all(count > 0 for count in reader_queries))

        self.assertEqual(len(self.vuln_uids()), iterations * records_per_batch)
        state = self.state_row("nvd")
        self.assertEqual(state["cursor"], "cursor-%d" % iterations)
        self.assertEqual(state["item_count"], records_per_batch)
        self.assertIsNone(state["last_error"])


if __name__ == "__main__":
    unittest.main()
