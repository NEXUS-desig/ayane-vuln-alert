"""来源适配器注册表（惰性解析，避免导入尚未使用的来源模块）。"""

from __future__ import annotations

import importlib
from collections.abc import Iterator, Mapping

SOURCE_SPECS: dict[str, tuple[str, str]] = {
    "nvd": ("vulnalert.sources.nvd", "NvdSource"),
    "kev": ("vulnalert.sources.kev", "KevSource"),
    "github": ("vulnalert.sources.github", "GithubAdvisorySource"),
    "msrc": ("vulnalert.sources.msrc", "MsrcSource"),
    "osv": ("vulnalert.sources.osv", "OsvSource"),
    "cnnvd": ("vulnalert.sources.cnnvd", "CnnvdSource"),
}


def get_source_class(name: str) -> type:
    """按名称导入并返回来源适配器类；未知名称抛出 ``KeyError``。"""
    try:
        module_name, class_name = SOURCE_SPECS[name]
    except KeyError:
        raise KeyError(f"unknown source: {name!r}") from None
    module = importlib.import_module(module_name)
    return getattr(module, class_name)


class _LazySourceRegistry(Mapping):
    """以映射形式暴露注册表；仅在访问具体来源时才导入对应模块。"""

    def __getitem__(self, name: str) -> type:
        if name not in SOURCE_SPECS:
            raise KeyError(name)
        return get_source_class(name)

    def __iter__(self) -> Iterator[str]:
        return iter(SOURCE_SPECS)

    def __len__(self) -> int:
        return len(SOURCE_SPECS)

    def __contains__(self, name: object) -> bool:
        return name in SOURCE_SPECS


SOURCE_REGISTRY: Mapping[str, type] = _LazySourceRegistry()
