"""配置加载：环境变量优先于 ``data/config.json``，缺失或损坏时回退默认值。"""

from __future__ import annotations

import json
import logging
import os
from collections.abc import Mapping
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)

DEFAULT_USER_AGENT = "VulnAlert/1.0 (security advisory aggregator)"

# 默认禁用的来源：CNNVD 需要签名/反爬，线上必然报错并让 /api/health 的
# sources_ok 变 false。可通过 disabled_sources 配置或 DISABLED_SOURCES 环境变量
# 调整（空 / "none" 表示不启用任何禁用项，即全部开启）。
DEFAULT_DISABLED_SOURCES = ("cnnvd",)

_TRUE_VALUES = {"1", "true", "yes", "on"}
_FALSE_VALUES = {"0", "false", "no", "off"}


def project_root() -> str:
    """返回项目根目录（``vulnalert`` 包的上一级目录）。"""
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _as_int(value: object, default: int) -> int:
    if isinstance(value, bool) or value is None:
        return default
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _as_bool(value: object, default: bool) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        text = value.strip().lower()
        if text in _TRUE_VALUES:
            return True
        if text in _FALSE_VALUES:
            return False
    return default


def _as_optional_str(value: object) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _as_ecosystems(value: object) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        items: list[object] = value.split(",")
    elif isinstance(value, (list, tuple, set)):
        items = list(value)
    else:
        return []
    result: list[str] = []
    for item in items:
        name = str(item).strip()
        if name and name not in result:
            result.append(name)
    return result


def _as_source_names(value: object) -> list[str]:
    """把逗号分隔字符串或列表解析为来源名列表（小写去重）。

    特殊值 ``"none"`` 与空列表/空字符串都表示「不禁用任何来源」→ ``[]``。
    """
    if value is None:
        return []
    if isinstance(value, str):
        items: list[object] = value.split(",")
    elif isinstance(value, (list, tuple, set)):
        items = list(value)
    else:
        return []
    result: list[str] = []
    for item in items:
        name = str(item).strip().lower()
        if not name or name == "none" or name in result:
            continue
        result.append(name)
    return result


def _env_has(env: Mapping[str, str], name: str) -> bool:
    return bool((env.get(name) or "").strip())


@dataclass
class Config:
    host: str = "0.0.0.0"
    port: int = 8100
    db_path: str = os.path.join("data", "vulns.db")
    sync_enabled: bool = True
    nvd_api_key: str | None = None
    github_token: str | None = None
    osv_ecosystems: list[str] = field(default_factory=list)
    http_timeout: int = 20
    user_agent: str = DEFAULT_USER_AGENT
    rate_limit_enabled: bool = True
    disabled_sources: list[str] = field(
        default_factory=lambda: list(DEFAULT_DISABLED_SOURCES)
    )

    @classmethod
    def load(cls, root: str | None = None) -> "Config":
        """读取配置。``root`` 缺省为项目根目录。"""
        base = os.path.abspath(os.fspath(root)) if root is not None else project_root()
        defaults = cls()
        env = os.environ

        raw = _read_json_config(os.path.join(base, "data", "config.json"))

        host = _as_optional_str(env["HOST"]) if _env_has(env, "HOST") else None
        if host is None:
            host = _as_optional_str(raw.get("host")) or defaults.host

        json_port = _as_int(raw.get("port"), defaults.port)
        port = _as_int(env["PORT"], json_port) if _env_has(env, "PORT") else json_port

        raw_db_path = env["DB_PATH"].strip() if _env_has(env, "DB_PATH") else None
        if raw_db_path is None:
            raw_db_path = _as_optional_str(raw.get("db_path")) or defaults.db_path
        db_path = os.path.expanduser(raw_db_path)
        if not os.path.isabs(db_path):
            db_path = os.path.join(base, db_path)
        db_path = os.path.normpath(db_path)

        json_sync = _as_bool(raw.get("sync_enabled"), defaults.sync_enabled)
        sync_enabled = _as_bool(env["SYNC_ENABLED"], json_sync) if _env_has(env, "SYNC_ENABLED") else json_sync

        if _env_has(env, "NVD_API_KEY"):
            nvd_api_key = _as_optional_str(env["NVD_API_KEY"])
        else:
            nvd_api_key = _as_optional_str(raw.get("nvd_api_key"))

        if _env_has(env, "GITHUB_TOKEN"):
            github_token = _as_optional_str(env["GITHUB_TOKEN"])
        else:
            github_token = _as_optional_str(raw.get("github_token"))

        if "OSV_ECOSYSTEMS" in env:
            osv_ecosystems = _as_ecosystems(env.get("OSV_ECOSYSTEMS"))
        else:
            osv_ecosystems = _as_ecosystems(raw.get("osv_ecosystems"))

        json_timeout = _as_int(raw.get("http_timeout"), defaults.http_timeout)
        if _env_has(env, "HTTP_TIMEOUT"):
            http_timeout = _as_int(env["HTTP_TIMEOUT"], json_timeout)
        else:
            http_timeout = json_timeout
        if http_timeout <= 0:
            http_timeout = defaults.http_timeout

        user_agent = _as_optional_str(raw.get("user_agent")) or defaults.user_agent

        json_rate_limit = _as_bool(raw.get("rate_limit_enabled"), defaults.rate_limit_enabled)
        if _env_has(env, "RATE_LIMIT_ENABLED"):
            rate_limit_enabled = _as_bool(env["RATE_LIMIT_ENABLED"], json_rate_limit)
        else:
            rate_limit_enabled = json_rate_limit

        # 禁用来源：环境变量优先（空串 / "none" = 不禁用任何来源），
        # 其次 JSON 的 disabled_sources，最后内置默认（禁用 cnnvd）。
        if "DISABLED_SOURCES" in env:
            disabled_sources = _as_source_names(env.get("DISABLED_SOURCES"))
        elif "disabled_sources" in raw:
            disabled_sources = _as_source_names(raw.get("disabled_sources"))
        else:
            disabled_sources = list(defaults.disabled_sources)

        return cls(
            host=host,
            port=port,
            db_path=db_path,
            sync_enabled=sync_enabled,
            nvd_api_key=nvd_api_key,
            github_token=github_token,
            osv_ecosystems=osv_ecosystems,
            http_timeout=http_timeout,
            user_agent=user_agent,
            rate_limit_enabled=rate_limit_enabled,
            disabled_sources=disabled_sources,
        )


def _read_json_config(path: str) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            loaded = json.load(fh)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        logger.warning("无法读取配置文件 %s，使用默认配置: %s", path, exc)
        return {}
    if not isinstance(loaded, dict):
        logger.warning("配置文件 %s 不是 JSON 对象，已忽略", path)
        return {}
    return loaded
