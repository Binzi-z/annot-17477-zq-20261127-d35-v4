"""持久化与恢复：名单字节一致、状态量清单。

落盘布局（目录下全部为 UTF-8 文本，便于离线独立验算）::

    commitment.json      提前承诺（含输入摘要、候选集合、种子承诺值）
    roster.json          冻结名单（规范化字节，字节一致性以此文件为准）
    roster.sha256        roster.json 的 SHA-256
    evidence.json        逐中选位证据（排序依据、入选原因、归并成员）
    state.json           实际保留的状态量清单及其去留理由
    inputs.records.json  冻结时的原始记录（供验算器重放）
    seed.hex             种子明文（演示用；生产环境应由持有人离线保管）

恢复时重新执行整条流水线，逐字节比对新名单与旧名单，并校验承诺摘要。
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

from .canonical import canonical_bytes, sha256_hex
from .model import QuotaConfig, Record
from .pipeline import RunArtifacts, run_pipeline

ROSTER_FILE = "roster.json"
ROSTER_HASH_FILE = "roster.sha256"
COMMITMENT_FILE = "commitment.json"
EVIDENCE_FILE = "evidence.json"
STATE_FILE = "state.json"
RECORDS_FILE = "inputs.records.json"
SEED_FILE = "seed.hex"

# 明确声明哪些状态被持久化、哪些刻意不保留。
_STATE_INVENTORY = [
    {
        "name": "commitment",
        "retained": True,
        "why": "种子承诺、输入摘要与候选集合是可重现性的锚点，必须落盘",
    },
    {
        "name": "roster_selected_ids",
        "retained": True,
        "why": "冻结名单本体，恢复后需逐字节比对",
    },
    {
        "name": "rank_of",
        "retained": True,
        "why": "每个事件的全局固定名次，供中选位反查与独立验算",
    },
    {
        "name": "group_counts",
        "retained": True,
        "why": "各组实际中选数，用于核对最低名额约束",
    },
    {
        "name": "core_and_backfill_tags",
        "retained": True,
        "why": "区分被迫保名额与回填，支撑冲突证据解释",
    },
    {
        "name": "late_and_superseded_record_ids",
        "retained": True,
        "why": "迟到隔离与同序号晚更覆盖的审计痕迹",
    },
    {
        "name": "inflight_arrival_order",
        "retained": False,
        "why": "到达顺序不参与任何结果（排序只认承诺 HMAC），无需保留",
    },
    {
        "name": "dp_suffix_tables",
        "retained": False,
        "why": "可行性预言机的中间表可由候选与名额确定性重算，不落盘",
    },
    {
        "name": "superseded_payloads",
        "retained": False,
        "why": "被晚更覆盖的报备正文不进入冻结视图，仅保留其标识痕迹",
    },
]


@dataclass(frozen=True)
class PersistedBundle:
    """一次落盘的句柄。"""

    directory: Path
    roster_bytes: bytes
    roster_sha256: str


def record_to_dict(rec: Record) -> dict:
    return {
        "rid": rec.rid,
        "event_hint": rec.event_hint,
        "groups": list(rec.groups),
        "weight": rec.weight,
        "observed_at": rec.observed_at,
        "dedup_revision": rec.dedup_revision,
        "upstream_marker": rec.upstream_marker,
        "payload": rec.payload,
    }


def record_from_dict(data: dict) -> Record:
    return Record(
        rid=data["rid"],
        event_hint=data["event_hint"],
        groups=tuple(data["groups"]),
        weight=data["weight"],
        observed_at=data["observed_at"],
        dedup_revision=data.get("dedup_revision", 0),
        upstream_marker=data.get("upstream_marker"),
        payload=data.get("payload", ""),
    )


def save_run(directory: str | Path, artifacts: RunArtifacts) -> PersistedBundle:
    """把一次运行的全部状态落盘。"""
    out = Path(directory)
    out.mkdir(parents=True, exist_ok=True)

    roster = _roster_object(artifacts)
    roster_bytes = canonical_bytes(roster)
    roster_digest = hashlib.sha256(roster_bytes).hexdigest()

    (out / COMMITMENT_FILE).write_bytes(canonical_bytes(artifacts.commitment.to_dict()))
    (out / ROSTER_FILE).write_bytes(roster_bytes)
    (out / ROSTER_HASH_FILE).write_text(
        roster_digest + "  " + ROSTER_FILE + "\n", encoding="ascii"
    )
    (out / EVIDENCE_FILE).write_bytes(canonical_bytes(artifacts.evidence()))
    (out / STATE_FILE).write_bytes(
        canonical_bytes(
            {
                "state_inventory": _STATE_INVENTORY,
                "retained_rank_of": dict(sorted(artifacts.rank_of.items())),
                "retained_group_counts": dict(
                    sorted(artifacts.result.group_counts.items())
                ),
                "late_record_ids": list(artifacts.late_record_ids),
                "superseded_record_ids": list(artifacts.superseded_record_ids),
            }
        )
    )
    raw_records = [
        record_to_dict(rec)
        for rec in sorted(artifacts.raw_records, key=lambda r: r.rid)
    ]
    (out / RECORDS_FILE).write_bytes(canonical_bytes(raw_records))
    (out / SEED_FILE).write_text(artifacts.seed.hex(), encoding="ascii")
    return PersistedBundle(out, roster_bytes, roster_digest)


def restore_and_check(
    directory: str | Path, quota: QuotaConfig
) -> dict:
    """从磁盘恢复并重放，返回字节一致性与承诺一致性核对报告。"""
    base = Path(directory)
    old_roster_bytes = (base / ROSTER_FILE).read_bytes()
    old_digest = hashlib.sha256(old_roster_bytes).hexdigest()
    stored_digest = (base / ROSTER_HASH_FILE).read_text(encoding="ascii").split()[0]

    raw_records = [
        record_from_dict(item)
        for item in _read_json(base / RECORDS_FILE)
    ]
    seed = bytes.fromhex((base / SEED_FILE).read_text(encoding="ascii").strip())
    commitment_on_disk = _read_json(base / COMMITMENT_FILE)
    watermark = commitment_on_disk["watermark"]

    # 故意打乱读取顺序：恢复路径必须与首次运行同结果。
    shuffled = list(reversed(raw_records))
    rerun = run_pipeline(shuffled, watermark, quota, seed)
    new_roster_bytes = canonical_bytes(_roster_object(rerun))
    new_digest = hashlib.sha256(new_roster_bytes).hexdigest()

    return {
        "directory": str(base),
        "stored_sha256": stored_digest,
        "old_roster_sha256": old_digest,
        "rerun_roster_sha256": new_digest,
        "roster_bytes_identical": old_roster_bytes == new_roster_bytes,
        "hash_file_matches": stored_digest == old_digest,
        "commitment_unchanged": (
            sha256_hex(commitment_on_disk)
            == sha256_hex(rerun.commitment.to_dict())
        ),
        "selected_identical": (
            list(rerun.result.selected) == _read_json(base / ROSTER_FILE)["selected"]
        ),
        "restored_state_keys": [
            item["name"] for item in _STATE_INVENTORY if item["retained"]
        ],
        "dropped_state_keys": [
            item["name"] for item in _STATE_INVENTORY if not item["retained"]
        ],
    }


def _roster_object(artifacts: RunArtifacts) -> dict:
    result = artifacts.result
    return {
        "commitment_id": artifacts.commitment.commitment_id,
        "watermark": artifacts.frozen_watermark,
        "feasible": result.feasible,
        "selected": list(result.selected),
        "minimum_cover_size": result.minimum_cover_size,
        "core": sorted(result.core),
        "backfill": list(result.backfill),
        "group_counts": dict(sorted(result.group_counts.items())),
        "conflict_codes": [c.code for c in result.conflicts],
    }


def _read_json(path: Path):
    import json

    return json.loads(path.read_text(encoding="utf-8"))
