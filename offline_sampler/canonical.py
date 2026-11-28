"""规范化序列化与纯函数工具。

所有“承诺值 / 证据 / 快照”都基于同一种字节级规范化 JSON：
- 字典键递归排序；
- 紧凑分隔符、不转义非 ASCII、UTF-8 编码；
- 仅支持 int/str/bool/None 以及由它们构成的 list/dict（本系统不使用浮点，
  避免浮点字面量在不同环境下的表示差异）。

同一份逻辑对象在任何机器、任何读取顺序下都得到同一字节串，从而同一 SHA-256。
"""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any

_ALLOWED = (dict, list, tuple, str, int, bool, type(None))


def canonical_bytes(obj: Any) -> bytes:
    """把可 JSON 化对象编码为确定的 UTF-8 字节串。"""
    _check_types(obj)
    return json.dumps(
        obj,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def canonical_json(obj: Any) -> str:
    """规范化 JSON 字符串（与 :func:`canonical_bytes` 解码结果一致）。"""
    return canonical_bytes(obj).decode("utf-8")


def sha256_hex(obj: Any) -> str:
    """对规范化字节串取 SHA-256，返回小写十六进制摘要。"""
    return hashlib.sha256(canonical_bytes(obj)).hexdigest()


def hmac_sha256_hex(key: bytes, obj: Any) -> str:
    """对规范化字节串取 HMAC-SHA256，返回小写十六进制摘要。"""
    return hmac.new(key, canonical_bytes(obj), hashlib.sha256).hexdigest()


def _check_types(obj: Any) -> None:
    if isinstance(obj, bool) or isinstance(obj, (str, int)) or obj is None:
        return
    if isinstance(obj, (list, tuple)):
        for item in obj:
            _check_types(item)
        return
    if isinstance(obj, dict):
        for key, value in obj.items():
            if not isinstance(key, str):
                raise TypeError(f"规范化 JSON 只允许字符串键，收到: {type(key)!r}")
            _check_types(value)
        return
    raise TypeError(f"规范化 JSON 不支持类型: {type(obj)!r}")
