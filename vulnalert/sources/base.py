"""来源适配器基类与统一异常。"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from ..http_client import HttpError


class SourceError(Exception):
    """来源同步失败的基类。"""


class RateLimited(SourceError):
    """来源限流（HTTP 429 或限流提示）。"""


class SourceUnavailable(SourceError):
    """来源暂时不可用（网络错误、5xx、响应格式异常等）。"""


def to_source_error(exc: HttpError) -> SourceError:
    """把 :class:`HttpError` 归类为可重试/可记录的来源异常。"""
    status = getattr(exc, "status", None)
    message = str(exc)
    body = getattr(exc, "body", None) or ""
    text = f"{message} {body}".lower()
    if status == 429 or (status == 403 and "rate" in text):
        return RateLimited(message)
    return SourceUnavailable(message)


class BaseSource:
    """同步来源适配器基类。

    子类实现 :meth:`sync`：分页拉取并调用 ``emit(records)`` 提交每批记录，
    返回新的增量游标（无游标概念时返回 ``None``）。``page_limit`` 仅用于
    测试/冒烟时限制请求页数。
    """

    name: str = ""

    def sync(
        self,
        config: Any,
        emit: Callable[[list[dict]], None],
        cursor: str | None,
        full: bool = False,
        page_limit: int | None = None,
    ) -> str | None:
        raise NotImplementedError
