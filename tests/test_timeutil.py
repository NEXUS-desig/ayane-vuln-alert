import re
import unittest
from datetime import datetime, timezone

from vulnalert.timeutil import normalize_ts, now_utc_iso, to_beijing_text


class NormalizeTsTest(unittest.TestCase):
    def test_fractional_seconds_are_truncated(self):
        self.assertEqual(
            normalize_ts("2024-04-12T14:15:03.123Z"),
            ("2024-04-12T14:15:03Z", "second"),
        )

    def test_positive_offset_is_converted_to_utc(self):
        self.assertEqual(
            normalize_ts("2024-04-12T14:15:03+08:00"),
            ("2024-04-12T06:15:03Z", "second"),
        )

    def test_negative_offset_is_converted_to_utc(self):
        self.assertEqual(
            normalize_ts("2024-04-12T14:15:03-05:00"),
            ("2024-04-12T19:15:03Z", "second"),
        )

    def test_date_only_gets_midnight_and_date_precision(self):
        self.assertEqual(normalize_ts("2024-04-12"), ("2024-04-12T00:00:00Z", "date"))

    def test_midnight_with_time_is_still_second_precision(self):
        self.assertEqual(
            normalize_ts("2024-04-12T00:00:00Z"),
            ("2024-04-12T00:00:00Z", "second"),
        )

    def test_missing_value(self):
        self.assertEqual(normalize_ts(None), (None, "unknown"))
        self.assertEqual(normalize_ts(""), (None, "unknown"))

    def test_invalid_value_does_not_raise(self):
        self.assertEqual(normalize_ts("not-a-date"), (None, "unknown"))

    def test_naive_datetime_is_treated_as_utc(self):
        self.assertEqual(
            normalize_ts("2024-04-12 14:15:03"),
            ("2024-04-12T14:15:03Z", "second"),
        )


class BeijingTextTest(unittest.TestCase):
    def test_utc_to_beijing(self):
        self.assertEqual(to_beijing_text("2024-04-12T14:15:03Z"), "2024-04-12 22:15:03")

    def test_crosses_day_boundary(self):
        self.assertEqual(to_beijing_text("2024-12-31T20:00:01Z"), "2025-01-01 04:00:01")

    def test_none_returns_none(self):
        self.assertIsNone(to_beijing_text(None))

    def test_invalid_returns_none(self):
        self.assertIsNone(to_beijing_text("not-a-date"))

    def test_accepts_offset_input(self):
        self.assertEqual(to_beijing_text("2024-04-12T14:15:03+08:00"), "2024-04-12 14:15:03")


class NowUtcIsoTest(unittest.TestCase):
    def test_format_and_recent(self):
        value = now_utc_iso()
        self.assertRegex(value, r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        delta = abs((datetime.now(timezone.utc) - parsed).total_seconds())
        self.assertLess(delta, 5)


if __name__ == "__main__":
    unittest.main()
