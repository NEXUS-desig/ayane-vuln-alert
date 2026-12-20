#!/usr/bin/env bash
# 打包干净的部署包（不含运行期数据、缓存、测试临时文件与密钥）。
#
# 用法（本地项目根目录执行）：
#   bash deploy/package.sh                 # 输出到 ../vuln-alert-deploy-YYYYmmdd-HHMMSS.tar.gz
#   bash deploy/package.sh /path/out.tar.gz
#
# 包内是「目录内容」而非顶层目录，因此在服务器目标目录内直接 `tar -xzf` 即可。
# 产物落在项目目录之外，避免被误提交。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT="${1:-${PROJECT_DIR}/../vuln-alert-deploy-$(date +%Y%m%d-%H%M%S).tar.gz}"

if [[ -z "${OUT}" || -d "${OUT}" ]]; then
  echo "错误：输出路径无效：${OUT}" >&2
  exit 1
fi

EXCLUDES=(
  --exclude='./.git'
  --exclude='./.git/*'
  --exclude='./data/*'
  --exclude='./data'
  --exclude='__pycache__'
  --exclude='*/__pycache__'
  --exclude='./tests/tmp'
  --exclude='./tests/tmp/*'
  --exclude='./.superpowers'
  --exclude='./.superpowers/*'
  --exclude='./.pytest_cache'
  --exclude='./.pytest_cache/*'
  --exclude='*.pyc'
  --exclude='*.pyo'
  --exclude='*.db'
  --exclude='*.db-wal'
  --exclude='*.db-shm'
  --exclude='*.log'
  --exclude='config.json'
)

OUT_DIR="$(cd "$(dirname "${OUT}")" && pwd)"
OUT_NAME="$(basename "${OUT}")"

# 在输出目录里用相对文件名写包：Windows 的 Git Bash 下 tar 会把 "C:/..." 当成远程主机。
cd "${OUT_DIR}"
tar -czf "${OUT_NAME}" -C "${PROJECT_DIR}" "${EXCLUDES[@]}" .

echo "已生成部署包：${OUT}"
echo "包内不应包含：.git/ data/ __pycache__/ tests/tmp/ .superpowers/ .pytest_cache/ *.pyc"
echo "检查内容：tar -tzf \"${OUT}\""
