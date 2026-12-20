# 漏洞预警站点（VulnAlert）

聚合公开漏洞来源的**本地自托管漏洞库**：抓取 NVD、CISA KEV、GitHub Advisory、
MSRC、MITRE、OSV（按需）与 CNNVD（默认禁用，见 `disabled_sources`），归一化去重后写入
SQLite（WAL + FTS5），由纯标准库 HTTP 服务提供 JSON API 与一个无框架的静态中文前端。

- **零第三方依赖**：仅用 Python 标准库（`http.server`、`sqlite3`、`urllib`、`json` 等）；
  需要 SQLite 支持 FTS5（官方 Python 发行版内置的 `sqlite3` 默认已启用）。
- **时间精确到秒**：所有时间以 UTC ISO 秒级存储，展示为北京时间的
  `YYYY-MM-DD HH:MM:SS`；仅提供日期的来源（如 CISA KEV `dateAdded`）按
  `00:00:00` 补齐，并在记录上标记 `published_precision="date"`。
- **跨源身份**：有 CVE 时 `uid` 即 `CVE-YYYY-NNNN`；纯 `GHSA-…`/`OSV-…` 记录后来
  获得 CVE 时并入 CVE 行，旧 uid 写入别名表，旧链接永久可用。
- **单进程**：一个进程内同时跑 HTTP 服务与后台同步调度线程。

![漏洞预警界面](docs/screenshot.png)

## 目录结构

```
漏洞警告网站/
  app.py                      # 入口：建库、启动后台同步调度线程 + HTTP 服务
  requirements.txt            # 说明本项目零第三方依赖
  README.md
  vulnalert/
    __init__.py
    config.py                 # 配置：环境变量优先，其次 data/config.json，最后默认值
    db.py                     # SQLite 连接、建表、FTS5 虚表与触发器、别名解析
    merge.py                  # 归一化与多源合并（来源权威度、KEV 并集、别名）
    sync.py                   # 同步引擎 + 调度线程 + CLI（python -m vulnalert.sync）
    http_client.py            # urllib 封装：UA、超时、有限重试与指数退避
    server.py                 # ThreadingHTTPServer、路由、安全响应头、每 IP 限流
    api.py                    # /api/* 业务逻辑（列表、详情、统计、来源状态）
    timeutil.py               # UTC → Asia/Shanghai、秒级格式化
    sources/
      __init__.py             # 来源注册表（惰性导入）
      base.py                 # Source 接口与 SourceError / RateLimited / SourceUnavailable
      nvd.py  kev.py  github.py  msrc.py  osv.py  cnnvd.py  mitre.py
  web/
    index.html                # 单页应用（列表 + 详情），无任何外部资源
    style.css                 # 浅色默认 + 深色主题（data-theme），克制工程风
    app.js                    # hash 路由 #/ 与 #/vuln/<uid>，textContent 渲染
  tests/
    test_*.py                 # unittest 单元/集成测试
    smoke_live.py             # 真实来源冒烟（联网，按需手动运行）
    js/test_app.cjs           # 前端纯函数的 Node 测试
    fixtures/                 # 各来源的小型 JSON 样本（测试不联网）
    tmp/                      # 测试临时数据库（.gitignore，运行后应清空）
  deploy/                     # 部署脚本与说明（见 deploy/deploy.md）
  docs/screenshot.png         # 界面截图（README 用）
  data/                       # 运行期数据（.gitignore）：vulns.db、config.json
  LICENSE                     # MIT
```

## 运行方式

环境要求：Python 3.10+（标准库即可，开发在 3.14 上验证）；仅前端 JS 单元测试需要 Node 18+。

```bash
# 默认：0.0.0.0:8100，数据库 data/vulns.db
python app.py

# 常用参数
python app.py --port 8100 --host 0.0.0.0 --db data/vulns.db

# 只跑服务、不开后台同步线程（本地看页面/调试时用）
SYNC_DISABLED=1 python app.py --port 8100
```

启动后：

- 页面：<http://127.0.0.1:8100/>
- 健康检查：`curl http://127.0.0.1:8100/api/health`
- 统计：`curl http://127.0.0.1:8100/api/stats`
- 列表：`/api/vulnerabilities?q=openssl&severity=HIGH&kev=1&sort=published_desc&page=1&page_size=20`
- 详情：`/api/vulnerabilities/CVE-2024-3094`（传别名 uid 会自动解析到规范记录）
- 来源同步状态：`/api/sources`

### 配置项

优先级：**环境变量 > `data/config.json` > 内置默认值**。`data/config.json`（可选）
只放服务器本地的机密与覆盖项，不进仓库：

```json
{
  "port": 8100,
  "host": "0.0.0.0",
  "db_path": "data/vulns.db",
  "http_timeout": 20,
  "nvd_api_key": "…",
  "github_token": "…",
  "osv_ecosystems": ["PyPI", "npm"],
  "sync_enabled": true,
  "rate_limit_enabled": true,
  "disabled_sources": ["cnnvd"]
}
```

| 配置项 | 环境变量 | 默认值 | 说明 |
|---|---|---|---|
| `host` | `HOST` | `0.0.0.0` | 监听地址 |
| `port` | `PORT` | `8100` | 监听端口 |
| `db_path` | `DB_PATH` | `data/vulns.db` | SQLite 路径，相对路径以项目根为基准 |
| `sync_enabled` | `SYNC_ENABLED` | `true` | 是否在服务进程内启动后台同步调度线程 |
| `nvd_api_key` | `NVD_API_KEY` | 无 | NVD API Key，可显著加速首次全量（无 Key 每请求间隔 ≥6s） |
| `github_token` | `GITHUB_TOKEN` | 无 | GitHub Token，未认证仅 60 次/小时且按 IP 计 |
| `osv_ecosystems` | `OSV_ECOSYSTEMS`（逗号分隔） | 空 | 要导入的 OSV 生态；**默认空 = 不导入**（全量归档约 3.4GB） |
| `http_timeout` | `HTTP_TIMEOUT` | `20` | 单次 HTTP 读超时（秒） |
| `user_agent` | — | `VulnAlert/1.0 (security advisory aggregator)` | 出站请求 UA |
| `rate_limit_enabled` | `RATE_LIMIT_ENABLED` | `true` | 每 IP 每分钟 120 次 `/api/*` 限流，超出返回 429 |
| `disabled_sources` | `DISABLED_SOURCES`（逗号分隔） | `["cnnvd"]` | 不参与调度（也不被 `--source all` 选中）的来源；**空串 / `none` / `[]` = 全部启用** |

> `disabled_sources` 默认禁用 `cnnvd`：该来源需要签名且常被反爬拦截，线上必然报错，
> 会把 `/api/health` 的 `sources_ok` 拉成 `false`。禁用后它既不进调度队列也不写
> `last_error`；排障时仍可显式跑 `python3 -m vulnalert.sync --source cnnvd`，
> 想长期启用就把它从 `disabled_sources` 里去掉（或 `DISABLED_SOURCES=none`）。

另有一个仅用于测试/调试的开关：`SYNC_DISABLED=1` 时 `start_scheduler` 直接返回，
不启动调度线程（等价于 `SYNC_ENABLED=0`）。

### 同步节奏

| 来源 | 方式 | 周期 | 备注 |
|---|---|---|---|
| `nvd` | `/rest/json/cves/2.0` 分页 2000 | 30 分钟 | 首次全量约 200–300 次分页请求（由新到旧的时间窗）；之后按 `lastModStartDate/EndModDate` 增量，区间自动夹到 ≤119 天（NVD 上限 120 天） |
| `kev` | 整份 KEV JSON | 6 小时 | 只提供日期精度，按 `00:00:00` 补时并标注 `date` |
| `github` | `/advisories` 分页 100 | 6 小时 | 未认证限流严格（60 次/小时），建议配 `GITHUB_TOKEN`；未认证全量会留下 `full:YYYY-MM-DD` 断点游标，分多次调度续跑 |
| `msrc` | MSRC SUG v2.0 分页 | 12 小时 | 微软自家通告 |
| `osv` | 按生态 GCS 归档流式导入 | 24 小时 | 默认生态为空 → 不联网 |
| `cnnvd` | 公开列表接口 | 6 小时 | **默认禁用**（`disabled_sources: ["cnnvd"]`）：需要签名/常被反爬拦截，启用只会让 `sources_ok=false` |

单个来源失败只会写入 `sync_state.last_error`，不会影响其它来源与 HTTP 服务。
首次上线只需先跑完 NVD 全量 + KEV 即可对外提供服务，其余来源在后台补齐。

NVD 全量的耗时量级：历史全量约 **200–300 次分页请求**（每页 2000 条）。**没有
`NVD_API_KEY` 时请求间隔要 sleep 6.5 秒**，加上抓取/解析整体约 **25–40 分钟**；
配了 `NVD_API_KEY` 后间隔降到 0.6 秒/请求，会快很多，但仍是十几分钟量级（**不是
2 分钟**）。

## 同步 CLI

部署后首轮导入与排障用（与服务内调度器共用同一套适配器）：

```bash
# 单来源全量
python -m vulnalert.sync --source nvd --full

# 单来源增量（按 sync_state 里的游标）
python -m vulnalert.sync --source kev

# 指定数据库
python -m vulnalert.sync --source nvd --full --db /path/to/vulns.db

# 全部（未被禁用的）来源（顺序执行，逐个打印一行 JSON 结果）
python -m vulnalert.sync --source all --full
```

`--source` 可选 `nvd | kev | github | msrc | osv | cnnvd | all`（默认 `all`）。
`--source all` **跳过 `disabled_sources` 里的来源**（默认禁用的是 `cnnvd`）；
显式 `--source cnnvd` 仍然会执行，用于排障（见下）。
每行输出的 JSON 形如
`{"source": "nvd", "emitted": 2000, "inserted": 2000, "error": null, "cursor": "…"}`。
可选环境变量：`NVD_API_KEY`、`GITHUB_TOKEN`（放在 `data/config.json` 也可）。

> CLI 与进程内调度线程共用同一套适配器与游标。**不要在服务运行时手工跑 `--full`**
> 全量：调度线程可能同时触发同一来源，白烧配额；要跑全量先停服务
> （`systemctl --user stop vuln-alert`），跑完再启动。

## 测试

```bash
# 全部 Python 单元 + 集成测试（不联网，使用 tests/fixtures）
python -m unittest discover -s tests -v

# 前端纯函数测试（Node 内置 test runner）
node --test tests/js/test_app.cjs

# 真实来源冒烟（联网，手动运行；临时库建在 tests/tmp/ 后自动删除）
python tests/smoke_live.py
```

- `tests/test_integration.py`：临时目录建库 → NVD + CISA KEV + GitHub 三源同 CVE
  样本（另有 CNNVD 中文标题/描述样本）按 KEV 先到/后到两种顺序落库 → 启动真实
  `ThreadingHTTPServer`（随机端口）→ 验证列表搜索（含中文关键词 FTS）、KEV 标记、
  北京时间秒级文本、别名解析、统计、400/404、限流与并发混合读取，并在结束时关闭
  服务、删除临时目录。
- `tests/smoke_live.py`：每个真实来源做一次极小请求（NVD 1 页、KEV 全量、
  GitHub 1 页、MSRC 1 页、CNNVD 探测、MITRE 单条），打印耗时与条数；CNNVD 被
  拦截属预期，出口被限流会重试并记为 WARN，其余异常退出码为 1。
- 所有单元测试只读 `tests/fixtures/`，**不访问网络**。

## 部署

部署脚本、systemd 用户服务（端口 8100）与回滚步骤见 **[deploy/deploy.md](deploy/deploy.md)**。
概要：打包上传源码（排除 `.git/`、`data/`、`__pycache__/`、`tests/tmp/`）→ 在服务器
**先跑首轮全量导入**（`python3 -m vulnalert.sync --source nvd --full --db data/vulns.db`、
`--source kev --full`）→ 再执行 `deploy/install.sh` 安装并启动 systemd 用户服务 →
访问 `http://<服务器>:8100/` 验收。顺序不能颠倒：服务启动后调度线程会立刻对未同步过
的来源排队，与手工全量并发写同一个库（详见 deploy.md §2）。反向代理场景下仅当请求
来自 `127.0.0.1` 时才信任 `X-Forwarded-For` 做限流分桶。

## 清理约定

仓库只保留源码、文档与必要运行配置；以下产物**不入库**（见 `.gitignore`）且每次
任务收尾要清掉：

- `__pycache__/`、`*.pyc`；
- `tests/tmp/`（测试与冒烟脚本的临时数据库都在此目录下，脚本自己在 `finally` 里删除）；
- 临时数据库（`*.db`、`*.db-wal`、`*.db-shm`）、临时配置文件、下载的测试数据；
- 调试用截图、临时脚本。

提交前检查：

```bash
git status --ignored --short   # 只应看到 .gitignore 覆盖的运行期目录
```

`data/`（`vulns.db`、`config.json`）是运行期数据，永远不要提交。

## 开源协议

本项目以 MIT 许可证开源，见 [LICENSE](LICENSE)。Copyright (c) 2026 NEXUS-desig。

漏洞数据本身来自各公开来源（NVD、CISA KEV、GitHub Advisory、MSRC、OSV、MITRE、
CNNVD 等），其版权与使用条款归各来源所有，不适用本项目的 MIT 许可证。
