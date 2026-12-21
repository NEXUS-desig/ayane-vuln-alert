/* 漏洞预警前端：无框架、无外部依赖；所有动态文本经 textContent 写入。 */
(function () {
  "use strict";

  /* ---------------- 纯函数（浏览器与 Node 测试共用） ---------------- */

  const SEVERITY_CLASS = {
    CRITICAL: "sev-critical",
    HIGH: "sev-high",
    MEDIUM: "sev-medium",
    LOW: "sev-low",
    NONE: "sev-none",
    UNKNOWN: "sev-unknown",
  };

  const SEVERITY_LABEL = {
    CRITICAL: "严重",
    HIGH: "高危",
    MEDIUM: "中危",
    LOW: "低危",
    NONE: "无",
    UNKNOWN: "未知",
  };

  const SOURCE_LABELS = {
    nvd: "NVD",
    "cisa-kev": "CISA KEV",
    cisa_kev: "CISA KEV",
    kev: "CISA KEV",
    github: "GitHub Advisory",
    ghsa: "GitHub Advisory",
    "github-advisory": "GitHub Advisory",
    msrc: "MSRC",
    osv: "OSV",
    cnnvd: "CNNVD",
    mitre: "MITRE CVE",
    "mitre-cve": "MITRE CVE",
  };

  function sourceLabel(source) {
    const raw = String(source === null || source === undefined ? "" : source).trim();
    if (!raw) return "未知来源";
    return SOURCE_LABELS[raw.toLowerCase()] || raw;
  }

  function normalizeSeverity(sev) {
    return String(sev === null || sev === undefined ? "" : sev).trim().toUpperCase();
  }

  function severityClass(sev) {
    const key = normalizeSeverity(sev);
    return SEVERITY_CLASS[key] || "sev-unknown";
  }

  function severityLabel(sev) {
    const key = normalizeSeverity(sev);
    return SEVERITY_LABEL[key] || SEVERITY_LABEL.UNKNOWN;
  }

  function buildListQuery(state) {
    const s = state && typeof state === "object" ? state : {};
    const params = new URLSearchParams();

    const q = typeof s.q === "string" ? s.q.trim() : "";
    if (q) params.set("q", q);

    let sev = "";
    if (Array.isArray(s.severity)) {
      sev = s.severity
        .map((value) => normalizeSeverity(value))
        .filter(Boolean)
        .join(",");
    } else if (typeof s.severity === "string") {
      sev = s.severity
        .split(",")
        .map((value) => value.trim().toUpperCase())
        .filter(Boolean)
        .join(",");
    }
    if (sev) params.set("severity", sev);

    const source = typeof s.source === "string" ? s.source.trim() : "";
    if (source) params.set("source", source);

    const year = s.year === null || s.year === undefined ? "" : String(s.year).trim();
    if (year) params.set("year", year);

    if (s.kev === true || s.kev === 1 || s.kev === "1" || s.kev === "true") {
      params.set("kev", "1");
    }

    const sort = typeof s.sort === "string" ? s.sort.trim() : "";
    if (sort) params.set("sort", sort);

    const page = s.page === null || s.page === undefined ? "" : String(s.page).trim();
    if (page) params.set("page", page);

    const pageSize = s.page_size === null || s.page_size === undefined ? "" : String(s.page_size).trim();
    if (pageSize) params.set("page_size", pageSize);

    return params.toString();
  }

  function pad2(n) {
    return n < 10 ? "0" + n : String(n);
  }

  function formatBeijing(date, withSeconds) {
    const bj = new Date(date.getTime() + 8 * 3600 * 1000);
    const datePart =
      bj.getUTCFullYear() + "-" + pad2(bj.getUTCMonth() + 1) + "-" + pad2(bj.getUTCDate());
    const hm = pad2(bj.getUTCHours()) + ":" + pad2(bj.getUTCMinutes());
    return withSeconds ? datePart + " " + hm + ":" + pad2(bj.getUTCSeconds()) : datePart + " " + hm;
  }

  function parseUtcDate(value) {
    if (typeof value !== "string") return null;
    const s = value.trim();
    if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(s)) return null;
    const hasZone = /[zZ]$|[+-]\d{2}:?\d{2}$/.test(s);
    const d = new Date(hasZone ? s : s + "Z");
    return Number.isNaN(d.getTime()) ? null : d;
  }

  function formatIsoBeijing(value, withSeconds) {
    const raw = typeof value === "string" ? value.trim() : "";
    if (!raw) return "";
    if (raw.indexOf("T") === -1) {
      const m = /^(\d{4}-\d{2}-\d{2})(?:[ ](\d{2}):(\d{2})(?::(\d{2}))?)?/.exec(raw);
      if (m && m[2]) {
        return withSeconds === false ? m[1] + " " + m[2] + ":" + m[3] : raw.slice(0, 19);
      }
      return raw;
    }
    const d = parseUtcDate(raw);
    if (!d) return raw;
    return formatBeijing(d, withSeconds !== false);
  }

  function formatDateBeijing(value) {
    const raw = typeof value === "string" ? value.trim() : "";
    if (!raw) return "";
    const d = parseUtcDate(raw);
    if (d) return formatBeijing(d, false).slice(0, 10);
    const m = /^(\d{4}-\d{2}-\d{2})/.exec(raw);
    return m ? m[1] : raw;
  }

  function buildSourceOptions(entries) {
    const out = [];
    const seenValues = new Set();
    const seenLabels = new Set();
    for (const entry of Array.isArray(entries) ? entries : []) {
      let raw = "";
      let count = null;
      if (typeof entry === "string") {
        raw = entry;
      } else if (entry && typeof entry === "object") {
        raw = typeof entry.source === "string" ? entry.source : "";
        const value = entry.count !== undefined && entry.count !== null ? entry.count : entry.item_count;
        if (value !== undefined && value !== null && value !== "" && Number.isFinite(Number(value))) {
          count = Number(value);
        }
      }
      const source = raw.trim();
      if (!source) continue;
      const label = sourceLabel(source);
      const valueKey = source.toLowerCase();
      const labelKey = label.toLowerCase();
      if (seenValues.has(valueKey) || seenLabels.has(labelKey)) continue;
      seenValues.add(valueKey);
      seenLabels.add(labelKey);
      out.push({ value: source, label: label, count: count });
    }
    return out;
  }

  function formatTs(record) {
    if (!record || typeof record !== "object") return "—";
    const isDateOnly = record.published_precision === "date";
    let text = typeof record.published_at_text === "string" ? record.published_at_text.trim() : "";
    if (!text && record.published_at) {
      if (isDateOnly) {
        const datePart = formatDateBeijing(record.published_at);
        text = datePart ? datePart + " 00:00:00" : "";
      } else {
        text = formatIsoBeijing(record.published_at, true);
      }
    }
    if (!text) return "—";
    if (isDateOnly) text += "（仅日期）";
    return text;
  }

  // 清洗展示文本：数据源标题/描述里常带 Markdown 链接与强调标记，直接展示会变成噪声。
  function cleanDisplayText(value) {
    if (value === null || value === undefined) return "";
    let s = String(value);
    s = s.replace(/!?\[([^\]]*)\]\([^)]*\)/g, "$1"); // [文本](链接) / ![alt](链接) → 文本
    s = s.replace(/[`*_~]+/g, ""); // 行内代码/粗斜体/删除线标记
    s = s.replace(/\s+/g, " ").trim();
    return s;
  }

  function autoRefreshStored(raw) {
    return raw !== "off";
  }

  if (typeof module !== "undefined" && module.exports) {
    module.exports = { buildListQuery, severityClass, formatTs, buildSourceOptions, autoRefreshStored, cleanDisplayText };
  }

  if (typeof document === "undefined") return;

  /* ---------------- 常量与模块状态 ---------------- */

  const THEME_KEY = "vuln-theme";
  const AUTO_REFRESH_KEY = "vuln-autorefresh";
  const AUTO_REFRESH_MS = 60000;
  const SEARCH_DEBOUNCE_MS = 250;
  const PAGE_SIZE = 20;

  const SEVERITY_OPTIONS = [
    ["CRITICAL", "严重"],
    ["HIGH", "高危"],
    ["MEDIUM", "中危"],
    ["LOW", "低危"],
    ["NONE", "无"],
    ["UNKNOWN", "未知"],
  ];
  const SEVERITY_ORDER = SEVERITY_OPTIONS.map((option) => option[0]);

  const SORT_OPTIONS = [
    ["published_desc", "发布时间（新→旧）"],
    ["published_asc", "发布时间（旧→新）"],
    ["score_desc", "CVSS 评分（高→低）"],
    ["updated_desc", "更新时间（新→旧）"],
  ];

  let sourcesCache = null;
  let routeToken = 0;
  let searchTimer = null;
  let listState = createDefaultListState();
  let autoRefreshTimer = null;
  let autoRefreshFn = null;
  let currentRoute = null;
  let listScrollY = 0;
  let restoreListScroll = false;

  function createDefaultListState() {
    return {
      q: "",
      severity: [],
      source: "",
      year: "",
      kev: false,
      sort: "published_desc",
      page: 1,
      page_size: PAGE_SIZE,
    };
  }

  /* ---------------- 通用 DOM / 格式工具 ---------------- */

  function h(tag, attrs, children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const key of Object.keys(attrs)) {
        const value = attrs[key];
        if (value === null || value === undefined || value === false) continue;
        if (key === "class") {
          node.className = value;
        } else if (key === "text") {
          node.textContent = String(value);
        } else if (key.indexOf("on") === 0 && typeof value === "function") {
          node.addEventListener(key.slice(2).toLowerCase(), value);
        } else if (value === true) {
          node.setAttribute(key, "");
        } else {
          node.setAttribute(key, String(value));
        }
      }
    }
    appendChildren(node, children);
    return node;
  }

  function appendChildren(node, children) {
    if (children === null || children === undefined || children === false) return;
    if (Array.isArray(children)) {
      for (const child of children) appendChildren(node, child);
      return;
    }
    if (children instanceof Node) {
      node.appendChild(children);
    } else {
      node.appendChild(document.createTextNode(String(children)));
    }
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function formatCount(value) {
    if (value === null || value === undefined || value === "") return "—";
    const num = Number(value);
    if (!Number.isFinite(num)) return "—";
    return num.toLocaleString("en-US");
  }

  function numericValue(value) {
    const num = Number(value);
    return Number.isFinite(num) ? num : 0;
  }

  function formatScore(value) {
    if (value === null || value === undefined || value === "") return "—";
    const num = Number(value);
    if (!Number.isFinite(num)) return "—";
    return num.toFixed(1);
  }

  function formatModified(record) {
    if (!record || typeof record !== "object") return "—";
    if (typeof record.modified_at_text === "string" && record.modified_at_text.trim()) {
      return record.modified_at_text.trim();
    }
    const fallback = formatIsoBeijing(record.modified_at, true);
    return fallback || "—";
  }

  function isTruthyFlag(value) {
    return value === 1 || value === true || value === "1" || value === "true";
  }

  function sourceNamesOf(record) {
    const out = [];
    const add = (value) => {
      const name = String(value === null || value === undefined ? "" : value).trim();
      if (name && out.indexOf(name) === -1) out.push(name);
    };
    if (record && record.source) add(record.source);
    const extra = record && Array.isArray(record.sources) ? record.sources : [];
    for (const entry of extra) {
      if (typeof entry === "string") add(entry);
      else if (entry && typeof entry === "object") add(entry.source);
    }
    return out;
  }

  function normalizeAliases(value) {
    const list = Array.isArray(value) ? value : [];
    const out = [];
    for (const item of list) {
      let text = "";
      if (typeof item === "string") text = item;
      else if (item && typeof item === "object" && typeof item.alias === "string") text = item.alias;
      const clean = text.trim();
      if (clean && out.indexOf(clean) === -1) out.push(clean);
    }
    return out;
  }

  function safeHttpUrl(raw) {
    if (typeof raw !== "string") return null;
    const value = raw.trim();
    if (!value) return null;
    try {
      const parsed = new URL(value);
      if (parsed.protocol === "http:" || parsed.protocol === "https:") return parsed.href;
    } catch (_err) {
      return null;
    }
    return null;
  }

  function hostOf(url) {
    try {
      return new URL(url).hostname.replace(/^www\./, "");
    } catch (_err) {
      return "";
    }
  }

  function kevBadge() {
    return h("span", {
      class: "kev-badge",
      title: "已列入 CISA 已知被利用漏洞目录（KEV）",
      text: "KEV",
    });
  }

  function showState(container, title, desc, actions) {
    clear(container);
    const block = h("div", { class: "state-block" }, [
      h("p", { class: "state-title", text: title }),
      desc ? h("p", { class: "state-desc", text: desc }) : null,
      actions && actions.length ? h("div", { class: "state-actions" }, actions) : null,
    ]);
    container.appendChild(block);
    return block;
  }

  /* ---------------- 主题 ---------------- */

  function storedTheme() {
    try {
      const value = window.localStorage.getItem(THEME_KEY);
      return value === "light" || value === "dark" ? value : null;
    } catch (_err) {
      return null;
    }
  }

  function systemTheme() {
    try {
      return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches
        ? "dark"
        : "light";
    } catch (_err) {
      return "light";
    }
  }

  function currentTheme() {
    return document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light";
  }

  function applyTheme(theme) {
    const value = theme === "dark" ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", value);
    const button = document.getElementById("theme-toggle");
    if (button) {
      const next = value === "dark" ? "浅色" : "深色";
      button.setAttribute("aria-label", "切换到" + next + "模式");
      button.setAttribute("title", "切换到" + next + "模式");
    }
  }

  function initTheme() {
    applyTheme(storedTheme() || systemTheme());
    const button = document.getElementById("theme-toggle");
    if (button) {
      button.addEventListener("click", () => {
        const next = currentTheme() === "dark" ? "light" : "dark";
        applyTheme(next);
        try {
          window.localStorage.setItem(THEME_KEY, next);
        } catch (_err) {
          /* 存储不可用时仅当前会话生效 */
        }
      });
    }
    try {
      if (window.matchMedia) {
        const media = window.matchMedia("(prefers-color-scheme: dark)");
        const onChange = (event) => {
          if (!storedTheme()) applyTheme(event.matches ? "dark" : "light");
        };
        if (media.addEventListener) media.addEventListener("change", onChange);
        else if (media.addListener) media.addListener(onChange);
      }
    } catch (_err) {
      /* 忽略 */
    }
  }

  /* ---------------- API / 顶栏同步状态 ---------------- */

  async function fetchJson(url) {
    let response;
    try {
      response = await fetch(url, { headers: { Accept: "application/json" } });
    } catch (_err) {
      const err = new Error("无法连接服务器，请稍后重试");
      err.status = 0;
      throw err;
    }
    let data = null;
    try {
      data = await response.json();
    } catch (_err) {
      data = null;
    }
    if (!response.ok) {
      const message =
        data && typeof data.error === "string" && data.error.trim()
          ? data.error.trim()
          : "请求失败（HTTP " + response.status + "）";
      const err = new Error(message);
      err.status = response.status;
      throw err;
    }
    if (!data || typeof data !== "object") {
      const err = new Error("服务器返回了无法解析的数据");
      err.status = response.status;
      throw err;
    }
    return data;
  }

  function updateSyncStatus(list) {
    const box = document.getElementById("sync-status");
    const textEl = document.getElementById("sync-status-text");
    if (!box || !textEl) return;

    const setSyncText = (main, detail) => {
      clear(textEl);
      textEl.appendChild(document.createTextNode(main));
      if (detail) textEl.appendChild(h("span", { class: "sync-detail", text: " · " + detail }));
      box.setAttribute("aria-label", detail ? main + "，" + detail : main);
    };

    const entries = Array.isArray(list) ? list : [];
    if (!entries.length) {
      box.setAttribute("data-state", "unknown");
      setSyncText("同步状态未知", "");
      box.title = "暂无同步状态信息";
      return;
    }

    let latestText = "";
    let latestMs = -Infinity;
    for (const entry of entries) {
      if (!entry || typeof entry.last_success_at !== "string" || !entry.last_success_at.trim()) {
        continue;
      }
      const raw = entry.last_success_at.trim();
      const date = parseUtcDate(raw);
      if (date) {
        if (date.getTime() > latestMs) {
          latestMs = date.getTime();
          latestText = formatBeijing(date, true);
        }
      } else if (!latestText) {
        latestText = formatIsoBeijing(raw, true);
      }
    }

    const failed = entries
      .filter((entry) => entry && typeof entry.last_error === "string" && entry.last_error.trim())
      .map((entry) => sourceLabel(entry.source));

    if (failed.length) {
      box.setAttribute("data-state", "error");
      setSyncText("同步异常（" + failed.length + " 个来源）", latestText ? "最近成功 " + latestText : "");
      box.title =
        "异常来源：" + failed.join("、") + (latestText ? " · 最近成功 " + latestText : "");
    } else if (latestText) {
      box.setAttribute("data-state", "ok");
      setSyncText("同步正常", "最近同步 " + latestText);
      box.title = "各来源最近同步成功时间（北京时间）：" + latestText;
    } else {
      box.setAttribute("data-state", "unknown");
      setSyncText("尚未同步", "");
      box.title = "各来源尚未完成首次同步";
    }
  }

  function fetchSources() {
    return fetchJson("/api/sources").then((list) => {
      if (!Array.isArray(list)) return [];
      sourcesCache = list;
      updateSyncStatus(list);
      return list;
    });
  }

  /* ---------------- 路由 ---------------- */

  function parseRoute() {
    let raw = window.location.hash || "#/";
    if (raw.charAt(0) === "#") raw = raw.slice(1);
    if (raw.indexOf("/vuln/") === 0) {
      const rest = raw.slice("/vuln/".length).split("?")[0];
      let uid = rest;
      try {
        uid = decodeURIComponent(rest);
      } catch (_err) {
        uid = rest;
      }
      uid = uid.trim();
      if (uid) return { name: "detail", uid: uid };
    }
    const clean = raw.trim();
    if (clean && clean !== "/" && clean !== "") return { name: "notfound" };
    return { name: "list" };
  }

  function stopAutoRefresh() {
    if (autoRefreshTimer !== null) {
      clearInterval(autoRefreshTimer);
      autoRefreshTimer = null;
    }
    autoRefreshFn = null;
  }

  function renderRoute() {
    stopAutoRefresh();
    routeToken += 1;
    if (searchTimer !== null) {
      clearTimeout(searchTimer);
      searchTimer = null;
    }
    const token = routeToken;
    const route = parseRoute();
    const prev = currentRoute;
    const changed =
      !prev ||
      prev.name !== route.name ||
      (route.name === "detail" && prev.uid !== route.uid);
    if (prev && changed && prev.name === "list") {
      listScrollY = window.scrollY || window.pageYOffset || 0;
    }
    if (prev && changed && prev.name === "detail" && route.name === "list") {
      restoreListScroll = true;
    }
    currentRoute = route;
    if (route.name === "detail") {
      if (changed) window.scrollTo(0, 0);
      renderDetail(route.uid, token);
    } else if (route.name === "notfound") {
      if (changed) window.scrollTo(0, 0);
      renderNotFound();
    } else {
      document.title = "漏洞预警";
      renderList(token);
    }
    if (prev && changed) {
      const app = document.getElementById("app");
      if (app) {
        try {
          app.focus({ preventScroll: true });
        } catch (_err) {
          app.focus();
        }
      }
    }
  }

  /* ---------------- 列表页 ---------------- */

  function populateSourceOptions(select, entries) {
    if (!select) return;
    const options = buildSourceOptions(entries);
    const current = listState.source;
    if (current && !options.some((option) => option.value === current)) {
      options.push({ value: current, label: sourceLabel(current), count: null });
    }
    clear(select);
    select.appendChild(h("option", { value: "", text: "全部来源" }));
    for (const option of options) {
      const text =
        option.count !== null ? option.label + " (" + formatCount(option.count) + ")" : option.label;
      select.appendChild(h("option", { value: option.value, text: text }));
    }
    select.value = current || "";
    if (select.value !== (current || "")) select.value = "";
  }

  function statCell(label, value, title) {
    const valueEl = h("div", { class: "stat-value" });
    if (typeof value === "string" || typeof value === "number") valueEl.textContent = String(value);
    else appendChildren(valueEl, value);
    return h("div", { class: "stat", title: title || null }, [
      h("div", { class: "stat-label", text: label }),
      valueEl,
    ]);
  }

  function renderStats(container, stats) {
    const s = stats && typeof stats === "object" ? stats : null;
    const counts = s && s.severity_counts && typeof s.severity_counts === "object" ? s.severity_counts : {};
    const crit = formatCount(s ? (counts.CRITICAL === undefined ? 0 : counts.CRITICAL) : null);
    const high = formatCount(s ? (counts.HIGH === undefined ? 0 : counts.HIGH) : null);
    const sevSplit = s
      ? h("span", { class: "stat-split" }, [
          h("span", { class: "stat-sev sev-critical", text: crit }),
          h("span", { class: "stat-slash", text: "/" }),
          h("span", { class: "stat-sev sev-high", text: high }),
        ])
      : "—";
    clear(container);
    container.appendChild(statCell("漏洞总数", s ? formatCount(s.total) : "—"));
    container.appendChild(
      statCell("严重 / 高危", sevSplit, s ? "严重 " + crit + " · 高危 " + high : null)
    );
    container.appendChild(statCell("KEV 在野利用", s ? formatCount(s.kev_count) : "—"));
    container.appendChild(statCell("今日新增", s ? formatCount(s.today_count) : "—"));
  }

  function paginationItems(current, total) {
    const out = [];
    if (total <= 7) {
      for (let i = 1; i <= total; i += 1) out.push(i);
      return out;
    }
    out.push(1);
    const start = Math.max(2, current - 1);
    const end = Math.min(total - 1, current + 1);
    if (start > 2) out.push("…");
    for (let i = start; i <= end; i += 1) out.push(i);
    if (end < total - 1) out.push("…");
    out.push(total);
    return out;
  }

  function buildVulnItem(item) {
    const rec = item && typeof item === "object" ? item : {};
    const uid = typeof rec.uid === "string" ? rec.uid.trim() : "";
    const idText = rec.cve_id || uid || "—";
    const title = cleanDisplayText(rec.title_zh || rec.title || uid || "（无标题）");
    const sev = normalizeSeverity(rec.severity);
    const sources = sourceNamesOf(rec).map(sourceLabel);
    const metaChildren = [];
    if (sources.length) {
      metaChildren.push(h("span", { class: "vuln-sources", text: sources.join(" · ") }));
    }
    metaChildren.push(h("span", { class: "vuln-time", text: formatTs(rec) }));
    const scoreText = formatScore(rec.cvss_score);
    const href = "#/vuln/" + encodeURIComponent(uid);
    const link = h("a", { class: "vuln-link", href: href }, [
      h("div", { class: "vuln-sev" }, [
        h("span", {
          class: "sev-tag " + severityClass(sev),
          title: "严重等级：" + (sev || "UNKNOWN"),
          text: severityLabel(sev),
        }),
      ]),
      h("div", { class: "vuln-main" }, [
        h("div", { class: "vuln-id" }, [
          h("span", { class: "vuln-uid", text: idText }),
          isTruthyFlag(rec.in_kev) ? kevBadge() : null,
        ]),
        h("div", { class: "vuln-title", text: title }),
        h("div", { class: "vuln-meta" }, metaChildren),
      ]),
      h(
        "div",
        {
          class: "vuln-score " + severityClass(sev),
          title: scoreText === "—" ? "暂无 CVSS 评分" : "CVSS " + scoreText,
        },
        [
          h("span", { class: "score-value", text: scoreText }),
          h("span", { class: "score-label", text: "CVSS" }),
        ]
      ),
    ]);
    return h("li", { class: "vuln-item" }, [link]);
  }

  function renderList(token) {
    const app = document.getElementById("app");
    if (!app) return;
    clear(app);

    const statsEl = h("section", { class: "stats-bar", "aria-label": "漏洞统计" });
    renderStats(statsEl, null);

    const searchInput = h("input", {
      id: "search-input",
      class: "search-input",
      type: "search",
      placeholder: "搜索 CVE 编号、关键词、厂商或产品",
      "aria-label": "搜索漏洞",
      autocomplete: "off",
      spellcheck: "false",
      enterkeyhint: "search",
      maxlength: "200",
    });
    searchInput.value = listState.q;
    const searchField = h("div", { class: "search-field" }, [searchInput]);

    const resetBtn = h("button", {
      id: "reset-filters",
      class: "btn-reset",
      type: "button",
      text: "重置筛选",
    });

    const chipButtons = [];
    const chipsWrap = h("div", { class: "sev-chips", role: "group", "aria-label": "按严重等级筛选" });
    for (const option of SEVERITY_OPTIONS) {
      const value = option[0];
      const label = option[1];
      const btn = h("button", {
        class: "chip",
        type: "button",
        "data-sev": value,
        "aria-pressed": "false",
      }, [h("span", { class: "chip-dot " + severityClass(value) }), label]);
      btn.addEventListener("click", () => {
        toggleSeverity(value);
        syncChips();
        syncReset();
        goToPage(1);
      });
      chipButtons.push(btn);
      chipsWrap.appendChild(btn);
    }

    const sourceSelect = h("select", {
      id: "filter-source",
      class: "filter-select",
      "aria-label": "来源",
    });
    populateSourceOptions(sourceSelect, []);
    sourceSelect.addEventListener("change", () => {
      listState.source = sourceSelect.value;
      syncReset();
      goToPage(1);
    });

    const yearSelect = h("select", {
      id: "filter-year",
      class: "filter-select",
      "aria-label": "年份",
    });
    yearSelect.appendChild(h("option", { value: "", text: "全部年份" }));
    const thisYear = new Date().getFullYear();
    for (let y = thisYear; y >= 1999; y -= 1) {
      yearSelect.appendChild(h("option", { value: String(y), text: String(y) }));
    }
    yearSelect.value = listState.year;
    if (yearSelect.value !== listState.year) yearSelect.value = "";
    yearSelect.addEventListener("change", () => {
      listState.year = yearSelect.value;
      syncReset();
      goToPage(1);
    });

    const kevInput = h("input", { id: "filter-kev", type: "checkbox" });
    kevInput.checked = Boolean(listState.kev);
    kevInput.addEventListener("change", () => {
      listState.kev = kevInput.checked;
      syncReset();
      goToPage(1);
    });
    const kevLabel = h("label", { class: "kev-check", for: "filter-kev" }, [
      kevInput,
      h("span", { text: "仅 KEV（在野利用）" }),
    ]);

    const sortSelect = h("select", {
      id: "filter-sort",
      class: "filter-select",
      "aria-label": "排序",
    });
    for (const option of SORT_OPTIONS) {
      sortSelect.appendChild(h("option", { value: option[0], text: option[1] }));
    }
    sortSelect.value = listState.sort;
    if (sortSelect.value !== listState.sort) sortSelect.value = "published_desc";
    sortSelect.addEventListener("change", () => {
      listState.sort = sortSelect.value;
      syncReset();
      goToPage(1);
    });

    const filterRow = h("div", { class: "filter-row" }, [
      chipsWrap,
      h("div", { class: "filter-controls" }, [sourceSelect, yearSelect, kevLabel, sortSelect]),
    ]);
    const toolbar = h("section", { class: "toolbar", "aria-label": "搜索与筛选" }, [
      h("div", { class: "search-row", role: "search" }, [searchField, resetBtn]),
      filterRow,
    ]);

    const countEl = h("span", { class: "list-count" });
    const statusEl = h("span", { class: "list-status", "aria-live": "polite" });
    const liveEl = h("span", { class: "sr-only", "aria-live": "polite", "aria-atomic": "true" });
    const refreshTimeEl = h("span", { class: "refresh-time" });
    const autoToggle = h("button", {
      class: "auto-toggle",
      type: "button",
      "aria-pressed": "true",
    });
    const listMeta = h("div", { class: "list-meta" }, [
      countEl,
      liveEl,
      h("span", { class: "list-meta-side" }, [statusEl, refreshTimeEl, autoToggle]),
    ]);
    const resultsEl = h("div", { id: "results", class: "results" });
    const paginationEl = h("nav", { class: "pagination", "aria-label": "分页" });

    let listSeq = 0;
    let autoOn = true;
    let refreshing = false;
    let lastRefreshDoneAt = 0;
    let lastListSig = null;
    let statsSourcesSig = null;

    try {
      autoOn = autoRefreshStored(window.localStorage.getItem(AUTO_REFRESH_KEY));
    } catch (_err) {
      autoOn = true;
    }

    function listSignature(data) {
      const items = Array.isArray(data && data.items) ? data.items : [];
      return JSON.stringify([
        numericValue(data && data.total),
        numericValue(data && data.page),
        numericValue(data && data.total_pages),
        items,
      ]);
    }

    function updateRefreshClock() {
      const full = formatBeijing(new Date(), true);
      refreshTimeEl.textContent = "更新于 " + full.slice(11);
      refreshTimeEl.title = "最近一次刷新（北京时间）：" + full;
    }

    function markRefreshed() {
      lastRefreshDoneAt = Date.now();
      updateRefreshClock();
    }

    function syncAutoToggle() {
      autoToggle.setAttribute("aria-pressed", autoOn ? "true" : "false");
      autoToggle.textContent = autoOn ? "自动刷新：开" : "自动刷新：关";
      autoToggle.title = autoOn
        ? "每 60 秒自动刷新一次，点击关闭"
        : "自动刷新已关闭，点击开启（每 60 秒）";
    }

    function hasActiveFilters() {
      return Boolean(
        listState.q ||
          listState.severity.length ||
          listState.source ||
          listState.year ||
          listState.kev ||
          listState.sort !== "published_desc"
      );
    }

    function syncReset() {
      resetBtn.hidden = !hasActiveFilters();
    }

    function syncChips() {
      for (const btn of chipButtons) {
        const value = btn.getAttribute("data-sev");
        btn.setAttribute("aria-pressed", listState.severity.indexOf(value) !== -1 ? "true" : "false");
      }
    }

    function toggleSeverity(value) {
      const set = new Set(listState.severity);
      if (set.has(value)) set.delete(value);
      else set.add(value);
      listState.severity = SEVERITY_ORDER.filter((sev) => set.has(sev));
    }

    function resetFilters() {
      listState = createDefaultListState();
      searchInput.value = "";
      sourceSelect.value = "";
      yearSelect.value = "";
      kevInput.checked = false;
      sortSelect.value = "published_desc";
      syncChips();
      syncReset();
      fetchList();
    }

    function renderPagination(currentPage, totalPages) {
      clear(paginationEl);
      if (totalPages <= 1) return;
      const safeCurrent = Math.min(Math.max(1, currentPage), totalPages);
      paginationEl.appendChild(
        h("span", { class: "page-info", text: "第 " + safeCurrent + " / " + totalPages + " 页" })
      );
      const controls = h("div", { class: "page-controls" });
      const prev = h("button", { class: "page-btn", type: "button", text: "上一页" });
      prev.disabled = safeCurrent <= 1;
      prev.addEventListener("click", () => onPageClick(safeCurrent - 1));
      controls.appendChild(prev);
      for (const entry of paginationItems(safeCurrent, totalPages)) {
        if (entry === "…") {
          controls.appendChild(h("span", { class: "page-ellipsis", "aria-hidden": "true", text: "…" }));
          continue;
        }
        const num = Number(entry);
        const btn = h("button", { class: "page-btn", type: "button", text: String(num) });
        btn.setAttribute("aria-label", "第 " + num + " 页");
        if (num === safeCurrent) btn.setAttribute("aria-current", "page");
        btn.addEventListener("click", () => onPageClick(num));
        controls.appendChild(btn);
      }
      const next = h("button", { class: "page-btn", type: "button", text: "下一页" });
      next.disabled = safeCurrent >= totalPages;
      next.addEventListener("click", () => onPageClick(safeCurrent + 1));
      controls.appendChild(next);
      paginationEl.appendChild(controls);
    }

    function onPageClick(page) {
      if (!Number.isFinite(page) || page < 1 || page === listState.page) return;
      listState.page = page;
      fetchList();
      const top = listMeta.getBoundingClientRect().top + window.pageYOffset - 64;
      window.scrollTo(0, Math.max(0, top));
    }

    function renderResultData(data, silent) {
      const items = Array.isArray(data.items) ? data.items : [];
      const total = numericValue(data.total);
      const currentPage = numericValue(data.page) || listState.page || 1;
      const totalPages = numericValue(data.total_pages);
      countEl.textContent = "共 " + formatCount(total) + " 条";
      statusEl.textContent = "";
      listMeta.hidden = false;
      if (!silent) liveEl.textContent = "找到 " + formatCount(total) + " 条漏洞";
      if (!items.length) {
        restoreListScroll = false;
        if (!hasActiveFilters() && total === 0) {
          showState(resultsEl, "暂无漏洞数据", "首次同步尚未完成，或数据库中还没有记录。");
        } else if (!hasActiveFilters() && listState.page > 1) {
          showState(resultsEl, "该页没有数据", "数据可能已更新，请返回第 1 页查看。", [
            h("button", { class: "btn-ghost", type: "button", text: "返回第 1 页", onclick: () => goToPage(1) }),
          ]);
        } else {
          showState(resultsEl, "没有符合条件的漏洞", "可以调整关键词或筛选条件后重试。", [
            h("button", { class: "btn-ghost", type: "button", text: "清除筛选条件", onclick: resetFilters }),
          ]);
        }
        clear(paginationEl);
        return;
      }
      const list = h("ul", { class: "vuln-list" });
      for (const item of items) list.appendChild(buildVulnItem(item));
      clear(resultsEl);
      resultsEl.appendChild(list);
      renderPagination(currentPage, totalPages);
      if (restoreListScroll) {
        restoreListScroll = false;
        window.scrollTo(0, listScrollY);
      }
    }

    function fetchList(options) {
      const silent = Boolean(options && options.silent === true);
      const seq = (listSeq += 1);
      const query = buildListQuery(listState);
      const url = "/api/vulnerabilities" + (query ? "?" + query : "");
      const hasList = Boolean(resultsEl.querySelector(".vuln-list"));
      const hasRendered = lastListSig !== null;
      if (silent) {
        if (hasRendered) statusEl.textContent = "正在刷新…";
        else {
          statusEl.textContent = "";
          listMeta.hidden = true;
          showState(resultsEl, "正在加载…", "正在读取漏洞数据。");
        }
      } else if (hasList) {
        statusEl.textContent = "正在更新…";
      } else {
        statusEl.textContent = "";
        if (!hasRendered) listMeta.hidden = true;
        showState(resultsEl, "正在加载…", "正在读取漏洞数据。");
      }
      resultsEl.setAttribute("aria-busy", "true");
      return fetchJson(url)
        .then((data) => {
          if (token !== routeToken || seq !== listSeq) return;
          resultsEl.removeAttribute("aria-busy");
          const sig = listSignature(data);
          if (silent && hasRendered && sig === lastListSig) {
            statusEl.textContent = "";
            markRefreshed();
            return;
          }
          lastListSig = sig;
          renderResultData(data, silent);
          markRefreshed();
        })
        .catch((err) => {
          if (token !== routeToken || seq !== listSeq) return;
          resultsEl.removeAttribute("aria-busy");
          if (silent && hasRendered) {
            statusEl.textContent = "自动刷新失败，稍后重试";
            return;
          }
          statusEl.textContent = "";
          countEl.textContent = "";
          liveEl.textContent = "加载失败";
          listMeta.hidden = true;
          restoreListScroll = false;
          clear(paginationEl);
          showState(resultsEl, "加载失败", err && err.message ? err.message : "无法获取漏洞列表。", [
            h("button", { class: "btn-ghost", type: "button", text: "重试", onclick: fetchList }),
          ]);
        });
    }

    function goToPage(page) {
      listState.page = page;
      fetchList();
    }

    function loadStats(silent) {
      return fetchJson("/api/stats")
        .then((stats) => {
          if (token !== routeToken) return;
          renderStats(statsEl, stats);
          const statsSources = stats && Array.isArray(stats.sources) ? stats.sources : [];
          const sig = JSON.stringify(statsSources);
          if (sig !== statsSourcesSig) {
            statsSourcesSig = sig;
            populateSourceOptions(sourceSelect, statsSources);
          }
        })
        .catch(() => {
          if (token !== routeToken) return;
          if (!silent) renderStats(statsEl, null);
        });
    }

    function runAutoRefresh() {
      if (token !== routeToken || !autoOn || refreshing) return;
      if (document.hidden) return;
      refreshing = true;
      const done = () => {
        refreshing = false;
      };
      Promise.all([
        fetchList({ silent: true }),
        loadStats(true),
        fetchSources().catch(() => {
          if (token === routeToken && !sourcesCache) updateSyncStatus(null);
        }),
      ]).then(done, done);
    }

    function autoRefreshTick() {
      if (token !== routeToken || !autoOn) return;
      if (Date.now() - lastRefreshDoneAt < AUTO_REFRESH_MS - 1000) return;
      runAutoRefresh();
    }

    autoToggle.addEventListener("click", () => {
      autoOn = !autoOn;
      try {
        window.localStorage.setItem(AUTO_REFRESH_KEY, autoOn ? "on" : "off");
      } catch (_err) {
        /* 存储不可用时仅当前页面生效 */
      }
      syncAutoToggle();
      if (autoOn) runAutoRefresh();
    });

    searchInput.addEventListener("input", () => {
      if (searchTimer !== null) clearTimeout(searchTimer);
      searchTimer = setTimeout(() => {
        searchTimer = null;
        const nextQ = searchInput.value.trim();
        if (nextQ === listState.q) return;
        listState.q = nextQ;
        syncReset();
        goToPage(1);
      }, SEARCH_DEBOUNCE_MS);
    });

    searchInput.addEventListener("keydown", (event) => {
      if (event.key !== "Enter") return;
      event.preventDefault();
      if (searchTimer !== null) {
        clearTimeout(searchTimer);
        searchTimer = null;
      }
      const nextQ = searchInput.value.trim();
      if (nextQ === listState.q) {
        fetchList();
        return;
      }
      listState.q = nextQ;
      syncReset();
      goToPage(1);
    });

    resetBtn.addEventListener("click", resetFilters);

    syncChips();
    syncReset();
    syncAutoToggle();

    app.appendChild(h("h1", { class: "sr-only", text: "漏洞预警 · 漏洞库" }));
    app.appendChild(statsEl);
    app.appendChild(toolbar);
    app.appendChild(listMeta);
    app.appendChild(resultsEl);
    app.appendChild(paginationEl);

    loadStats(false);

    // /api/sources 只用于顶栏同步状态；来源筛选项始终取 /api/stats 的 stats.sources（数据库来源名）。
    fetchSources().catch(() => {
      if (token !== routeToken) return;
      if (!sourcesCache) updateSyncStatus(null);
    });

    fetchList();

    autoRefreshFn = autoRefreshTick;
    autoRefreshTimer = setInterval(autoRefreshTick, AUTO_REFRESH_MS);
  }

  /* ---------------- 详情页 ---------------- */

  function scrollToTop() {
    let reduce = false;
    try {
      reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    } catch (_err) {
      reduce = false;
    }
    try {
      window.scrollTo({ top: 0, behavior: reduce ? "auto" : "smooth" });
    } catch (_err) {
      window.scrollTo(0, 0);
    }
  }

  function section(title, content) {
    return h("section", { class: "section" }, [
      h("h2", { class: "section-title", text: title }),
      content,
    ]);
  }

  function metaGrid(items) {
    const dl = h("dl", { class: "meta-grid" });
    for (const item of items) {
      const dd = h("dd");
      appendChildren(dd, item.value);
      dl.appendChild(
        h("div", { class: "meta-item" + (item.wide ? " meta-wide" : "") }, [
          h("dt", { text: item.label }),
          dd,
        ])
      );
    }
    return dl;
  }

  function buildDetailHeader(vuln, canonicalUid) {
    const sev = normalizeSeverity(vuln.severity);
    const ids = h("div", { class: "detail-ids" }, [
      h("span", { class: "detail-uid", text: canonicalUid || vuln.cve_id || "—" }),
      isTruthyFlag(vuln.in_kev) ? kevBadge() : null,
      h("span", {
        class: "sev-tag " + severityClass(sev),
        title: "严重等级：" + (sev || "UNKNOWN"),
        text: severityLabel(sev),
      }),
    ]);
    const titleZh = typeof vuln.title_zh === "string" ? vuln.title_zh.trim() : "";
    const titleEn = typeof vuln.title === "string" ? vuln.title.trim() : "";
    const primary = titleZh || titleEn || canonicalUid || "（无标题）";
    const children = [
      ids,
      h("h1", { class: "detail-title", lang: titleZh ? null : "en", text: primary }),
    ];
    if (titleZh && titleEn && titleEn !== titleZh) {
      children.push(h("p", { class: "detail-title-secondary", lang: "en", text: titleEn }));
    }
    return h("header", { class: "detail-head" }, children);
  }

  function buildDetailMeta(vuln, aliases) {
    const items = [];
    const uidText =
      typeof vuln.cve_id === "string" && vuln.cve_id.trim() ? vuln.cve_id.trim() : vuln.uid || "—";
    items.push({ label: "漏洞编号", value: h("span", { class: "meta-mono", text: uidText }) });

    const scoreText = formatScore(vuln.cvss_score);
    const scoreNode = h("span", {
      class: "meta-mono meta-score " + severityClass(normalizeSeverity(vuln.severity)),
      text: scoreText,
    });
    const version = typeof vuln.cvss_version === "string" ? vuln.cvss_version.trim() : "";
    items.push({
      label: "CVSS 评分",
      value:
        version && scoreText !== "—"
          ? [scoreNode, h("span", { class: "meta-hint", text: "CVSS " + version })]
          : scoreNode,
    });

    const publishedValue = [h("span", { class: "meta-time", text: formatTs(vuln) })];
    if (vuln.published_precision === "date") {
      publishedValue.push(h("span", { class: "meta-hint", text: "原始来源仅提供日期（显示为 00:00:00）" }));
    }
    items.push({ label: "发布时间", value: publishedValue });
    items.push({ label: "更新时间", value: h("span", { class: "meta-time", text: formatModified(vuln) }) });

    const cweList = Array.isArray(vuln.cwe)
      ? vuln.cwe.map((value) => String(value === null || value === undefined ? "" : value).trim()).filter(Boolean)
      : [];
    items.push({
      label: "CWE",
      value: h("span", { class: "meta-mono", text: cweList.length ? cweList.join(", ") : "—" }),
    });

    const sources = sourceNamesOf(vuln).map(sourceLabel);
    items.push({ label: "来源", value: h("span", { text: sources.length ? sources.join("、") : "—" }) });
    const inKev = isTruthyFlag(vuln.in_kev);
    items.push({
      label: "KEV 状态",
      value: h("span", {
        class: inKev ? "meta-kev" : "meta-muted",
        text: inKev ? "已收录（CISA KEV）" : "未收录",
      }),
    });

    const vector = typeof vuln.cvss_vector === "string" ? vuln.cvss_vector.trim() : "";
    if (vector) {
      items.push({
        label: "CVSS 向量",
        value: h("code", { class: "vector-code", title: vector, text: vector }),
        wide: true,
      });
    }
    if (aliases.length) {
      const aliasWrap = h(
        "div",
        { class: "meta-aliases" },
        aliases.map((alias) => h("span", { class: "alias-chip", text: alias }))
      );
      items.push({ label: "别名", value: aliasWrap, wide: true });
    }

    return h("section", { class: "section", "aria-label": "关键信息" }, [metaGrid(items)]);
  }

  function buildDescriptionBlock(vuln) {
    const zh = typeof vuln.description_zh === "string" ? cleanDisplayText(vuln.description_zh) : "";
    const en = typeof vuln.description === "string" ? cleanDisplayText(vuln.description) : "";
    if (!zh && !en) return h("p", { class: "empty-text", text: "暂无描述。" });
    if (zh && en && en !== zh) {
      return h("div", {}, [
        h("p", { class: "prose", text: zh }),
        h("div", { class: "prose-original" }, [
          h("div", { class: "sub-label", text: "原文" }),
          h("p", { class: "prose prose-en", lang: "en", text: en }),
        ]),
      ]);
    }
    if (!zh && en) return h("p", { class: "prose prose-en", lang: "en", text: en });
    return h("p", { class: "prose", text: zh || en });
  }

  function buildAffectedBlock(vuln) {
    const affected = typeof vuln.affected === "string" ? vuln.affected.trim() : "";
    if (!affected) return h("p", { class: "empty-text", text: "暂无影响范围信息。" });
    return h("p", { class: "prose", text: affected });
  }

  function buildReferencesBlock(vuln) {
    const refs = Array.isArray(vuln.references) ? vuln.references : [];
    const list = h("ul", { class: "ref-list" });
    for (const ref of refs) {
      let rawUrl = "";
      let title = "";
      if (typeof ref === "string") {
        rawUrl = ref;
      } else if (ref && typeof ref === "object") {
        rawUrl = typeof ref.url === "string" ? ref.url : "";
        title = typeof ref.title === "string" ? ref.title.trim() : "";
      }
      const href = safeHttpUrl(rawUrl);
      if (!href) continue;
      const text = title || href;
      const host = hostOf(href);
      list.appendChild(
        h("li", { class: "ref-item" }, [
          h("a", {
            class: "ref-link",
            href: href,
            target: "_blank",
            rel: "noopener noreferrer",
            text: text,
          }),
          host ? h("span", { class: "ref-host", text: host }) : null,
        ])
      );
    }
    if (!list.firstChild) return h("p", { class: "empty-text", text: "暂无参考链接。" });
    return list;
  }

  function buildKevSection(vuln) {
    const added = formatDateBeijing(vuln.kev_date_added_text || vuln.kev_date_added) || "—";
    const due = formatDateBeijing(vuln.kev_due_date) || "—";
    let ransomware = "—";
    if (isTruthyFlag(vuln.kev_ransomware)) ransomware = "已知被勒索利用";
    else if (vuln.kev_ransomware === 0 || vuln.kev_ransomware === false || vuln.kev_ransomware === "0") {
      ransomware = "未标记";
    }
    const items = [
      { label: "收录日期", value: h("span", { class: "meta-time", text: added }) },
      { label: "修复期限", value: h("span", { class: "meta-time", text: due }) },
      { label: "勒索软件利用", value: ransomware },
    ];
    const action = typeof vuln.kev_action === "string" ? vuln.kev_action.trim() : "";
    if (action) {
      items.push({ label: "处置要求", value: h("p", { class: "prose", text: action }), wide: true });
    }
    return h("section", { class: "section section-kev", "aria-label": "CISA KEV 在野利用" }, [
      h("h2", { class: "section-title", text: "CISA KEV 在野利用" }),
      h("div", { class: "kev-panel" }, [metaGrid(items)]),
    ]);
  }

  function findSyncEntry(list, sourceName) {
    if (!Array.isArray(list)) return null;
    const want = String(sourceName || "").trim().toLowerCase();
    let hit = list.find(
      (entry) => entry && String(entry.source || "").trim().toLowerCase() === want
    );
    if (hit) return hit;
    const wantLabel = sourceLabel(sourceName);
    hit = list.find((entry) => entry && sourceLabel(entry.source) === wantLabel);
    return hit || null;
  }

  function buildSourcesBlock(detailSources, vuln, syncList) {
    const entries =
      Array.isArray(detailSources) && detailSources.length
        ? detailSources
        : sourceNamesOf(vuln).map((name) => ({ source: name, source_id: null, url: null }));
    if (!entries.length) return h("p", { class: "empty-text", text: "暂无来源信息。" });
    const list = h("ul", { class: "source-list" });
    for (const entry of entries) {
      const rec = entry && typeof entry === "object" ? entry : { source: String(entry || "") };
      const name = String(rec.source === null || rec.source === undefined ? "" : rec.source).trim();
      const label = sourceLabel(name);
      const href = safeHttpUrl(rec.url);
      const nameNode = href
        ? h("a", {
            class: "source-name",
            href: href,
            target: "_blank",
            rel: "noopener noreferrer",
            text: label,
          })
        : h("span", { class: "source-name", text: label });
      const main = h("div", { class: "source-main" }, [
        nameNode,
        rec.source_id ? h("span", { class: "source-id", text: String(rec.source_id) }) : null,
      ]);
      const sync = findSyncEntry(syncList, name);
      const syncParts = [];
      if (sync) {
        if (typeof sync.last_success_at === "string" && sync.last_success_at.trim()) {
          syncParts.push(
            h("span", {
              text: "最近成功 " + formatIsoBeijing(sync.last_success_at, true),
            })
          );
        }
        if (sync.item_count !== null && sync.item_count !== undefined && sync.item_count !== "") {
          syncParts.push(h("span", { text: "上次同步 " + formatCount(sync.item_count) + " 条" }));
        }
        if (typeof sync.last_error === "string" && sync.last_error.trim()) {
          syncParts.push(h("span", { class: "sync-error", text: "最近错误：" + sync.last_error.trim() }));
        }
      }
      const syncNode = syncParts.length ? h("div", { class: "source-sync" }, syncParts) : null;
      list.appendChild(h("li", { class: "source-row" }, [main, syncNode]));
    }
    return list;
  }

  function renderDetailError(container, uid, err) {
    const status = err && typeof err.status === "number" ? err.status : 0;
    let title = "加载失败";
    let desc = err && err.message ? err.message : "无法读取该漏洞详情。";
    if (status === 404) {
      title = "未找到该漏洞";
      desc = "编号 “" + uid + "” 不存在，可能尚未同步或已被合并。";
    } else if (status === 400) {
      title = "请求无效";
    }
    const actions = [h("a", { class: "btn-ghost", href: "#/", text: "返回漏洞库" })];
    if (status !== 404 && status !== 400) {
      actions.unshift(h("button", { class: "btn-ghost", type: "button", text: "重试", onclick: renderRoute }));
    }
    clear(container);
    container.appendChild(
      h("div", { class: "state-block" }, [
        h("h1", { class: "state-title", text: title }),
        desc ? h("p", { class: "state-desc", text: desc }) : null,
        actions.length ? h("div", { class: "state-actions" }, actions) : null,
      ])
    );
  }

  function renderNotFound() {
    const app = document.getElementById("app");
    if (!app) return;
    clear(app);
    document.title = "页面不存在 · 漏洞预警";
    app.appendChild(
      h("div", { class: "state-block" }, [
        h("h1", { class: "state-title", text: "页面不存在" }),
        h("p", { class: "state-desc", text: "这个地址没有对应的页面，可能是链接过期或输入有误。" }),
        h("div", { class: "state-actions" }, [
          h("a", { class: "btn-ghost", href: "#/", text: "返回漏洞库" }),
        ]),
      ])
    );
  }

  function renderDetailData(container, data, requestedUid, syncList) {
    const payload = data && typeof data === "object" ? data : {};
    const vuln =
      payload.vulnerability && typeof payload.vulnerability === "object" ? payload.vulnerability : null;
    if (!vuln) {
      renderDetailError(container, requestedUid, { status: 0, message: "服务器返回的数据缺少漏洞信息。" });
      return;
    }

    const canonicalUid =
      typeof vuln.uid === "string" && vuln.uid.trim() ? vuln.uid.trim() : requestedUid;
    if (canonicalUid && canonicalUid !== requestedUid) {
      try {
        history.replaceState(null, "", "#/vuln/" + encodeURIComponent(canonicalUid));
      } catch (_err) {
        /* 忽略 */
      }
    }
    document.title = canonicalUid + " · 漏洞预警";

    const payloadAliases = Array.isArray(payload.aliases) && payload.aliases.length ? payload.aliases : vuln.aliases;
    const aliases = normalizeAliases(payloadAliases);
    const detailSources = Array.isArray(payload.sources)
      ? payload.sources
      : Array.isArray(vuln.sources)
        ? vuln.sources
        : [];

    clear(container);
    const article = h("article", { class: "detail-article" });
    article.appendChild(buildDetailHeader(vuln, canonicalUid));
    article.appendChild(buildDetailMeta(vuln, aliases));
    if (isTruthyFlag(vuln.in_kev)) article.appendChild(buildKevSection(vuln));
    article.appendChild(section("描述", buildDescriptionBlock(vuln)));
    article.appendChild(section("影响范围", buildAffectedBlock(vuln)));
    article.appendChild(section("参考链接", buildReferencesBlock(vuln)));
    article.appendChild(section("来源与同步", buildSourcesBlock(detailSources, vuln, syncList)));
    article.appendChild(
      h("div", { class: "detail-footer" }, [
        h("a", { class: "back-link", href: "#/", text: "← 返回漏洞库" }),
        h("button", { class: "btn-ghost btn-top", type: "button", text: "↑ 返回顶部", onclick: scrollToTop }),
      ])
    );
    container.appendChild(article);
  }

  async function renderDetail(uid, token) {
    const app = document.getElementById("app");
    if (!app) return;
    clear(app);
    document.title = uid + " · 漏洞预警";
    const content = h("div", { class: "detail-content" });
    app.appendChild(
      h("div", { class: "detail-page" }, [
        h("a", { class: "back-link", href: "#/", text: "← 返回漏洞库" }),
        content,
      ])
    );
    showState(content, "正在加载…", "正在读取漏洞详情。");

    const results = await Promise.allSettled([
      fetchJson("/api/vulnerabilities/" + encodeURIComponent(uid)),
      fetchSources(),
    ]);
    if (token !== routeToken) return;
    const detailResult = results[0];
    const sourcesResult = results[1];
    if (sourcesResult.status === "rejected" && !sourcesCache) updateSyncStatus(null);
    if (detailResult.status === "rejected") {
      renderDetailError(content, uid, detailResult.reason);
      return;
    }
    const syncList = sourcesResult.status === "fulfilled" ? sourcesResult.value : sourcesCache || [];
    renderDetailData(content, detailResult.value, uid, syncList);
  }

  /* ---------------- 启动 ---------------- */

  function init() {
    initTheme();
    const skipLink = document.querySelector(".skip-link");
    if (skipLink) {
      skipLink.addEventListener("click", (event) => {
        event.preventDefault();
        const app = document.getElementById("app");
        if (app) app.focus();
      });
    }
    window.addEventListener("hashchange", renderRoute);
    document.addEventListener("visibilitychange", () => {
      if (!document.hidden && typeof autoRefreshFn === "function") autoRefreshFn();
    });
    renderRoute();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
