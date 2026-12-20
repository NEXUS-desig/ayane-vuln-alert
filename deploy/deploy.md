# 漏洞预警站点 — 部署与运维手册

零第三方依赖（仅 Python 3 标准库 + SQLite）。下文用 `vuln-alert` 作为项目目录示例，
按需替换成你的实际路径（如 `/opt/vuln-alert`）。

---

## 1. 环境要求

- Linux（任意发行版）或 macOS，Python 3.10+
- 需要 SQLite 支持 FTS5（官方发行版内置的 `python3` 已启用）
- 无需 `pip install`，`requirements.txt` 为空
- 可选：Node 18+，仅用于跑前端 JS 单元测试

```bash
python3 -V
python3 -c "import sqlite3; print(sqlite3.sqlite_version)"
```

## 2. 上传代码

在本地项目根目录打包（脚本会排除 `.git/`、`data/`、缓存与 `config.json` 等）：

```bash
bash deploy/package.sh
# 生成 ../vuln-alert-deploy-YYYYmmdd-HHMMSS.tar.gz
scp ../vuln-alert-deploy-*.tar.gz <user>@<server>:/tmp/
```

在服务器上解包到目标目录：

```bash
sudo mkdir -p /opt/vuln-alert
sudo chown "$USER":"$USER" /opt/vuln-alert
tar -xzf /tmp/vuln-alert-deploy-*.tar.gz -C /opt/vuln-alert
```

或者直接用 `git clone` / `rsync`，效果相同。`data/` 目录会在首次启动时自动创建。

## 3. 安装 systemd 用户服务（端口 8100）

```bash
cd /opt/vuln-alert
bash deploy/install.sh
```

`install.sh` 会把 `deploy/vuln-alert.service` 安装到
`~/.config/systemd/user/`，并把 `WorkingDirectory` 自动改写为当前项目目录，
然后 `systemctl --user enable --now vuln-alert`。

长连接用户若希望退出 SSH 后服务常驻：

```bash
loginctl enable-linger "$USER"
```

检查状态：

```bash
systemctl --user status vuln-alert --no-pager
curl -s http://127.0.0.1:8100/api/health
```

如需对外使用 80/443，建议在前面放 Nginx/Caddy 做反向代理与 HTTPS；本项目
自身只监听 8100 的明文 HTTP。

## 4. 首次导入数据

服务启动后由一个后台线程按间隔增量同步。首次想要较快地拿到数据，可在项目
目录手动串行跑一次（与服务内线程共用同一套适配器，**不要并发跑**）：

```bash
# 只跑某个来源；--full 表示该来源全量（NVD/GitHub 支持断点续跑）
python3 -m vulnalert.sync --source kev --full --db data/vulns.db
python3 -m vulnalert.sync --source nvd --full --db data/vulns.db
python3 -m vulnalert.sync --source msrc --full --db data/vulns.db
```

NVD 未配置 `NVD_API_KEY` 时每请求至少间隔 6 秒，全量会很久；配置后显著加速。
GitHub Advisory 未登录时每小时只有 60 次请求，建议配置 `GITHUB_TOKEN`：

```bash
export NVD_API_KEY='...'
export GITHUB_TOKEN='...'
```

也可写进 `data/config.json`（该文件默认被 `.gitignore` 排除）：

```bash
mkdir -p data
cat > data/config.json <<'JSON'
{
  "nvd_api_key": "",
  "github_token": ""
}
JSON
chmod 600 data/config.json
```

来源调度、间隔、禁用列表等见 `README.md` 的「配置项」一节。

## 5. 备份与恢复

数据全部在 `data/vulns.db`（WAL 模式，尾部还有 `-wal` / `-shm`）。

```bash
# 在线备份（不锁库、不含 WAL 悬空页）
python3 - <<'PY'
import sqlite3
src = sqlite3.connect("data/vulns.db")
dst = sqlite3.connect("data/vulns-backup.db")
src.backup(dst)
dst.close(); src.close()
PY
```

恢复：停服务 → 用备份文件覆盖 `data/vulns.db`（同时删除 `-wal`/`-shm`）→ 启服务。

## 6. 更新与回滚

```bash
# 更新
cd /opt/vuln-alert
tar -xzf /tmp/vuln-alert-deploy-<new>.tar.gz   # 覆盖代码，不动 data/
systemctl --user restart vuln-alert

# 回滚代码
tar -xzf /tmp/vuln-alert-deploy-<old>.tar.gz
systemctl --user restart vuln-alert
```

数据库 schema 由 `vulnalert/db.py` 的 `init_db()` 在启动时幂等创建/补全，
升级前仍建议先按上文备份。

## 7. 排查清单

- `systemctl --user status vuln-alert`：进程是否在跑
- `curl -s http://127.0.0.1:8100/api/health`：`{"status":"ok","db_ok":true}`
- `curl -s http://127.0.0.1:8100/api/sources`：各来源最近成功时间与错误
- `journalctl --user -u vuln-alert -n 100 --no-pager`：服务日志
- 首次同步日志里每个来源结束会打印一行 JSON：
  `{"source":"nvd","emitted":...,"inserted":...,"error":null,"cursor":"..."}`
- 打开页面 DevTools 确认无控制台报错；`curl -I http://127.0.0.1:8100/` 可见
  CSP / `X-Content-Type-Options: nosniff` 等安全响应头

## 8. 安全与合规

- 服务默认无鉴权、刻意只读（只有公开 GET 接口），**不要**把管理/写操作暴露到公网
- 抓取频率遵守各来源的使用条款；数据版权归各来源所有，本项目的开源许可证
  不覆盖这些第三方数据
- `data/config.json` 里可能有 API Key/Token，务必不要提交或打包
