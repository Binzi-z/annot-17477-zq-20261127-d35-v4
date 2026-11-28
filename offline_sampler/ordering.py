"""种子提前承诺与承诺后固定排序。

承诺（commitment）在任何抽样动作之前生成并落盘，绑定：
- 抽样域描述与输入记录的规范化摘要（输入一旦确定，承诺即锁死）；
- 水位、名额配置、候选事件标识集合；
- 种子承诺值（HMAC 密钥只保存其 SHA-256 承诺，不保存明文）。

固定排序不依赖输入文件中的记录顺序：对每个候选事件计算
``HMAC-SHA256(seed, ["rank-v1", commitment_id, event_id])``，
按摘要十六进制字典序排列，碰撞时以 event_id 决胜，得到全序。
同一份承诺 + 同一批事件，乱序读取也必然得到同一排序。
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass

from .canonical import hmac_sha256_hex, sha256_hex
from .model import CanonicalEvent, QuotaConfig, Record

_COMMIT_DOMAIN = "rectification-sampling-commitment-v1"
_RANK_DOMAIN = "rank-v1"


@dataclass(frozen=True)
class Commitment:
    """提前承诺的完整内容（可直接规范化落盘）。"""

    commitment_id: str
    domain: str
    watermark: int
    total_k: int
    min_weight: int
    group_min: dict[str, int]
    input_digest: str
    candidate_ids: tuple[str, ...]
    seed_commitment: str          # SHA-256(seed)，明文种子不落盘
    hmac_label: str               # HMAC 域分隔标签

    def to_dict(self) -> dict:
        return {
            "commitment_id": self.commitment_id,
            "domain": self.domain,
            "watermark": self.watermark,
            "total_k": self.total_k,
            "min_weight": self.min_weight,
            "group_min": dict(sorted(self.group_min.items())),
            "input_digest": self.input_digest,
            "candidate_ids": list(self.candidate_ids),
            "seed_commitment": self.seed_commitment,
            "hmac_label": self.hmac_label,
        }


def new_seed(num_bytes: int = 32) -> bytes:
    """生成密码学随机种子（secrets 标准库）。"""
    return secrets.token_bytes(num_bytes)


def commit(
    records: list[Record],
    watermark: int,
    quota: QuotaConfig,
    events: tuple[CanonicalEvent, ...],
    seed: bytes,
) -> Commitment:
    """在抽样前构造承诺。``events`` 仅用于锁定候选集合，不参与排序本身。"""
    input_digest = sha256_hex(
        [
            _COMMIT_DOMAIN,
            watermark,
            [_record_public_tuple(r) for r in sorted(records, key=lambda r: r.rid)],
        ]
    )
    candidate_ids = tuple(sorted(e.event_id for e in events if e.eligible))
    commitment_body = [
        _COMMIT_DOMAIN,
        watermark,
        quota.total_k,
        quota.min_weight,
        dict(sorted(quota.group_min.items())),
        input_digest,
        list(candidate_ids),
        hashlib.sha256(seed).hexdigest(),
    ]
    commitment_id = sha256_hex(commitment_body)
    return Commitment(
        commitment_id=commitment_id,
        domain=_COMMIT_DOMAIN,
        watermark=watermark,
        total_k=quota.total_k,
        min_weight=quota.min_weight,
        group_min=dict(sorted(quota.group_min.items())),
        input_digest=input_digest,
        candidate_ids=candidate_ids,
        seed_commitment=hashlib.sha256(seed).hexdigest(),
        hmac_label=_RANK_DOMAIN,
    )


def fixed_order(
    commitment: Commitment, seed: bytes, events: tuple[CanonicalEvent, ...]
) -> tuple[tuple[CanonicalEvent, ...], dict[str, int]]:
    """计算承诺后固定排序及名次表。

    仅接受候选事件（eligible）。返回 ``(按固定排序升序的事件, 名次字典)``。
    """
    if hashlib.sha256(seed).hexdigest() != commitment.seed_commitment:
        raise ValueError("种子与承诺不一致：SHA-256(seed) 不匹配")

    candidates = [e for e in events if e.eligible]
    keys: list[tuple[str, str, CanonicalEvent]] = []
    for event in candidates:
        digest = hmac_sha256_hex(
            seed, [commitment.hmac_label, commitment.commitment_id, event.event_id]
        )
        keys.append((digest, event.event_id, event))
    keys.sort(key=lambda item: (item[0], item[1]))

    ordered = tuple(item[2] for item in keys)
    rank_of = {event.event_id: idx for idx, event in enumerate(ordered)}
    return ordered, rank_of


def rank_basis(commitment: Commitment, seed: bytes, event_id: str) -> dict:
    """单个中选位的可独立验算排序依据。"""
    digest = hmac_sha256_hex(
        seed, [commitment.hmac_label, commitment.commitment_id, event_id]
    )
    return {
        "event_id": event_id,
        "hmac_input": [commitment.hmac_label, commitment.commitment_id, event_id],
        "hmac_sha256_hex": digest,
        "note": "按 hmac_sha256_hex 升序、event_id 决胜得到全局固定名次",
    }


def _record_public_tuple(rec: Record) -> list:
    return [
        rec.rid,
        rec.event_hint,
        list(rec.groups),
        rec.weight,
        rec.observed_at,
        rec.dedup_revision,
        rec.upstream_marker,
        rec.payload,
    ]
