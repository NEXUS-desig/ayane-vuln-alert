#!/usr/bin/env bash
# 在服务器上的项目目录内执行：安装并启动 systemd 用户服务 vuln-alert。
#
# 用法：
#   cd /opt/vuln-alert && bash deploy/install.sh
#
# 行为：
#   1. 把 deploy/vuln-alert.service 安装到 $XDG_CONFIG_HOME/systemd/user/（默认 ~/.config）
#   2. 若模板里的 WorkingDirectory 与本脚本实际所在的项目目录不一致，自动改写为实际目录
#   3. systemctl --user daemon-reload && enable --now vuln-alert
#   4. 轮询 http://127.0.0.1:<port>/api/health 直到 200，最后打印服务状态
#
# 幂等：可重复执行；服务已在运行时只做 enable + restart。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
UNIT_SRC="${SCRIPT_DIR}/vuln-alert.service"
UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
UNIT_DST="${UNIT_DIR}/vuln-alert.service"
SERVICE_NAME="vuln-alert.service"
HEALTH_TIMEOUT="${HEALTH_TIMEOUT:-30}"

if [[ ! -f "${UNIT_SRC}" ]]; then
  echo "错误：找不到 unit 模板 ${UNIT_SRC}" >&2
  exit 1
fi

if ! command -v systemctl >/dev/null 2>&1; then
  echo "错误：找不到 systemctl（需要在服务器上以 systemd 用户会话运行本脚本）" >&2
  exit 1
fi

if [[ ! -f "${PROJECT_DIR}/app.py" ]]; then
  echo "错误：${PROJECT_DIR} 下没有 app.py，请先上传源码" >&2
  exit 1
fi

mkdir -p "${UNIT_DIR}"
install -m 0644 "${UNIT_SRC}" "${UNIT_DST}"

# 把 WorkingDirectory 同步为当前实际项目目录（首次部署与目录迁移后都能对上）。
# 用 python3 改写，避免路径中的 [ ] 等字符被 sed 解释。
if command -v python3 >/dev/null 2>&1; then
  python3 - "${UNIT_DST}" "${PROJECT_DIR}" <<'PY'
import pathlib
import sys

unit_path = pathlib.Path(sys.argv[1])
project_dir = sys.argv[2]
lines = unit_path.read_text(encoding="utf-8").splitlines(keepends=True)
changed = False
for index, line in enumerate(lines):
    if line.startswith("WorkingDirectory="):
        current = line[len("WorkingDirectory="):].rstrip("\n")
        if current != project_dir:
            lines[index] = f"WorkingDirectory={project_dir}\n"
            changed = True
        break
if changed:
    unit_path.write_text("".join(lines), encoding="utf-8")
    print(f"已把 WorkingDirectory 改写为 {project_dir}")
PY
else
  echo "提示：未找到 python3，保留 unit 模板中的 WorkingDirectory，请自行确认一致" >&2
fi

# 从 unit 中解析监听端口（用于健康检查），解析不到时回退 8100。
PORT="$(sed -n 's/.*--port[= ]\([0-9][0-9]*\).*/\1/p' "${UNIT_DST}" | head -n 1)"
PORT="${PORT:-8100}"

# 非 root 用户默认需要 linger 才能让用户服务在登出后继续运行。
if command -v loginctl >/dev/null 2>&1; then
  LINGER="$(loginctl show-user "${USER:-$(id -un)}" -p Linger --value 2>/dev/null || true)"
  if [[ "${LINGER}" != "yes" ]]; then
    echo "提示：未开启 linger，登出后用户服务会被停止；可执行：loginctl enable-linger"
  fi
fi

WAS_ACTIVE=0
if systemctl --user is-active --quiet "${SERVICE_NAME}"; then
  WAS_ACTIVE=1
fi

systemctl --user daemon-reload
systemctl --user enable --now "${SERVICE_NAME}"

if [[ "${WAS_ACTIVE}" == "1" ]]; then
  # 重复部署：重启以应用新的 unit / 新源码
  systemctl --user restart "${SERVICE_NAME}"
fi

HEALTH_URL="http://127.0.0.1:${PORT}/api/health"
echo "等待 ${HEALTH_URL} 就绪（最多 ${HEALTH_TIMEOUT} 秒）..."
READY=0
for ((i = 1; i <= HEALTH_TIMEOUT; i++)); do
  if curl -fsS -m 3 "${HEALTH_URL}" >/dev/null 2>&1; then
    READY=1
    break
  fi
  sleep 1
done

if [[ "${READY}" != "1" ]]; then
  echo "错误：${HEALTH_URL} 在 ${HEALTH_TIMEOUT} 秒内没有返回 200" >&2
  systemctl --user status --no-pager -l "${SERVICE_NAME}" >&2 || true
  echo "排查：journalctl --user -u vuln-alert -n 50 --no-pager" >&2
  exit 1
fi

echo "健康检查通过："
curl -fsS "${HEALTH_URL}"
echo
echo "---- systemctl status ----"
systemctl --user status --no-pager -l "${SERVICE_NAME}" || true
echo
echo "已启用并启动 ${SERVICE_NAME}（端口 ${PORT}）。日志：journalctl --user -u vuln-alert -f"
