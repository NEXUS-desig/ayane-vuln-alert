"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");

const app = require(path.join(__dirname, "..", "..", "web", "app.js"));
const { buildListQuery, severityClass, formatTs, buildSourceOptions, autoRefreshStored, cleanDisplayText } = app;

test("exports the pure helpers", () => {
  assert.equal(typeof buildListQuery, "function");
  assert.equal(typeof severityClass, "function");
  assert.equal(typeof formatTs, "function");
  assert.equal(typeof buildSourceOptions, "function");
  assert.equal(typeof autoRefreshStored, "function");
});

test("cleanDisplayText strips markdown links and emphasis", () => {
  assert.equal(
    cleanDisplayText("[DDS2IceoryxGateway::forward()](https://github.com/eclipse-iceoryx/iceoryx) RCE"),
    "DDS2IceoryxGateway::forward() RCE"
  );
  assert.equal(cleanDisplayText("**严重** `code` ~~x~~"), "严重 code x");
  assert.equal(cleanDisplayText(null), "");
  assert.equal(cleanDisplayText("  a\n b  "), "a b");
});

test("autoRefreshStored defaults to on unless explicitly off", () => {
  assert.equal(autoRefreshStored(null), true);
  assert.equal(autoRefreshStored(undefined), true);
  assert.equal(autoRefreshStored(""), true);
  assert.equal(autoRefreshStored("on"), true);
  assert.equal(autoRefreshStored("off"), false);
});

test("buildListQuery encodes q, multi-severity, kev and page", () => {
  const qs = buildListQuery({ q: "openssl", severity: ["HIGH", "CRITICAL"], kev: true, page: 2 });
  assert.ok(!qs.startsWith("?"));
  assert.ok(qs.includes("q=openssl"));
  assert.ok(qs.includes("severity=HIGH%2CCRITICAL"));
  assert.ok(qs.includes("kev=1"));
  assert.ok(qs.includes("page=2"));
  const params = new URLSearchParams(qs);
  assert.equal(params.get("q"), "openssl");
  assert.equal(params.get("severity"), "HIGH,CRITICAL");
  assert.equal(params.get("kev"), "1");
  assert.equal(params.get("page"), "2");
});

test("buildListQuery omits empty filters and encodes special characters", () => {
  assert.equal(buildListQuery({}), "");
  assert.equal(buildListQuery({ q: "   ", severity: [], kev: false, source: "", year: "" }), "");
  const qs = buildListQuery({
    q: "a&b=c 中文",
    source: "nvd",
    year: 2024,
    sort: "score_desc",
    page: 3,
    page_size: 50,
  });
  const params = new URLSearchParams(qs);
  assert.equal(params.get("q"), "a&b=c 中文");
  assert.equal(params.get("source"), "nvd");
  assert.equal(params.get("year"), "2024");
  assert.equal(params.get("sort"), "score_desc");
  assert.equal(params.get("page"), "3");
  assert.equal(params.get("page_size"), "50");
  assert.equal(params.get("kev"), null);
  assert.equal(params.get("severity"), null);
});

test("buildListQuery trims q and supports comma-string severity", () => {
  const params = new URLSearchParams(buildListQuery({ q: "  log4j  ", severity: "medium,low", kev: 1 }));
  assert.equal(params.get("q"), "log4j");
  assert.equal(params.get("severity"), "MEDIUM,LOW");
  assert.equal(params.get("kev"), "1");
});

test("severityClass maps severities to css classes", () => {
  assert.equal(severityClass("CRITICAL"), "sev-critical");
  assert.equal(severityClass("HIGH"), "sev-high");
  assert.equal(severityClass("MEDIUM"), "sev-medium");
  assert.equal(severityClass("LOW"), "sev-low");
  assert.equal(severityClass("NONE"), "sev-none");
  assert.equal(severityClass("UNKNOWN"), "sev-unknown");
});

test("severityClass normalizes case and falls back to unknown", () => {
  assert.equal(severityClass("high"), "sev-high");
  assert.equal(severityClass("  medium "), "sev-medium");
  assert.equal(severityClass(""), "sev-unknown");
  assert.equal(severityClass(null), "sev-unknown");
  assert.equal(severityClass(undefined), "sev-unknown");
  assert.equal(severityClass("BOGUS"), "sev-unknown");
});

test("formatTs prefers published_at_text and keeps second precision clean", () => {
  const rec = {
    published_at_text: "2024-04-12 22:15:03",
    published_precision: "second",
    published_at: "2024-04-12T14:15:03Z",
  };
  assert.equal(formatTs(rec), "2024-04-12 22:15:03");
  assert.ok(!formatTs(rec).includes("仅日期"));
});

test("formatTs marks date-only precision", () => {
  // 后端对 published_precision == "date" 固定输出当日 00:00:00（不做 +8h 偏移）。
  const rec = {
    published_at_text: "2024-04-12 00:00:00",
    published_precision: "date",
    published_at: "2024-04-12T00:00:00Z",
  };
  const out = formatTs(rec);
  assert.equal(out, "2024-04-12 00:00:00（仅日期）");
  assert.ok(out.includes("仅日期"));
});

test("formatTs does not mark unknown precision", () => {
  const rec = { published_at_text: "2024-04-12 22:15:03", published_precision: "unknown" };
  assert.equal(formatTs(rec), "2024-04-12 22:15:03");
});

test("formatTs falls back to published_at ISO in Beijing time", () => {
  assert.equal(
    formatTs({ published_at: "2024-04-12T14:15:03Z", published_precision: "second" }),
    "2024-04-12 22:15:03"
  );
  assert.equal(
    formatTs({ published_at: "2024-04-12T00:00:00Z", published_precision: "date" }),
    "2024-04-12 00:00:00（仅日期）"
  );
});

test("formatTs handles missing or empty records", () => {
  assert.equal(formatTs({}), "—");
  assert.equal(formatTs(null), "—");
  assert.equal(formatTs(undefined), "—");
});

test("buildSourceOptions maps raw DB source values to display labels with counts", () => {
  const opts = buildSourceOptions([
    { source: "nvd", count: 120 },
    { source: "cisa-kev", count: 6 },
    { source: "github", count: 4 },
    { source: "msrc", count: 3 },
    { source: "osv", count: 0 },
    { source: "cnnvd", count: 2 },
    { source: "mitre", count: 1 },
  ]);
  assert.deepEqual(
    opts.map((o) => o.value),
    ["nvd", "cisa-kev", "github", "msrc", "osv", "cnnvd", "mitre"]
  );
  assert.deepEqual(
    opts.map((o) => o.label),
    ["NVD", "CISA KEV", "GitHub Advisory", "MSRC", "OSV", "CNNVD", "MITRE CVE"]
  );
  assert.equal(opts[0].count, 120);
  assert.equal(opts[1].count, 6);
  assert.strictEqual(opts[4].count, 0);
});

test("buildSourceOptions keeps raw DB source as value and dedupes by value or label", () => {
  const opts = buildSourceOptions([
    { source: "cisa-kev", count: 2 },
    { source: "kev", count: 1 },
    { source: "nvd", count: 5 },
    { source: "NVD", count: 9 },
    { source: "custom-feed", item_count: 7 },
    { source: "", count: 1 },
    null,
    "osv",
  ]);
  assert.deepEqual(
    opts.map((o) => o.value),
    ["cisa-kev", "nvd", "custom-feed", "osv"]
  );
  assert.deepEqual(
    opts.map((o) => o.label),
    ["CISA KEV", "NVD", "custom-feed", "OSV"]
  );
  assert.equal(opts[0].count, 2);
  assert.equal(opts[1].count, 5);
  assert.equal(opts[2].count, 7);
  assert.equal(opts[3].count, null);
});

test("buildSourceOptions tolerates non-array input", () => {
  assert.deepEqual(buildSourceOptions(null), []);
  assert.deepEqual(buildSourceOptions(undefined), []);
  assert.deepEqual(buildSourceOptions("cisa-kev"), []);
});
