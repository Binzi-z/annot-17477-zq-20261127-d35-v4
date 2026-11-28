"""端到端流水线编排与证据组装。

把“冻结 -> 归并 -> 承诺 -> 固定排序 -> 约束抽样”串成一次可复现运行，
并产出每个中选位都可独立验算的证据对象。流水线不做任何磁盘 I/O，
持久化由 :mod:`offline_sampler.persist` 负责，便于测试字节级一致性。
"""

from __future__ import annotations

from dataclasses import dataclass

from .dedup import canonicalize, freeze_at_watermark
from .model import QuotaConfig, Record, SelectionResult
from .ordering import Commitment, commit, fixed_order, rank_basis
from .sampler import select


@dataclass(frozen=True)
class RunArtifacts:
    """一次运行的全部产物。"""

    commitment: Commitment
    seed: bytes
    frozen_watermark: int
    late_record_ids: tuple[str, ...]
    superseded_record_ids: tuple[str, ...]
    events: tuple
    ordered_events: tuple
    rank_of: dict[str, int]
    result: SelectionResult
    raw_records: tuple[Record, ...] = ()

    def evidence(self) -> dict:
        """组装可独立验算的中选证据（纯 JSON 类型）。"""
        result = self.result
        per_position = []
        for pos, event_id in enumerate(result.selected):
            basis = rank_basis(self.commitment, self.seed, event_id)
            event = next(e for e in self.ordered_events if e.event_id == event_id)
            per_position.append(
                {
                    "position": pos,
                    "event_id": event_id,
                    "rank": self.rank_of[event_id],
                    "source_key": event.source_key,
                    "groups": sorted(event.groups),
                    "weight": event.weight,
                    "member_rids": list(event.member_rids),
                    "selection_reason": _reason(result, event_id),
                    "rank_basis": basis,
                }
            )
        return {
            "commitment": self.commitment.to_dict(),
            "watermark": self.frozen_watermark,
            "late_record_ids": list(self.late_record_ids),
            "superseded_record_ids": list(self.superseded_record_ids),
            "candidate_count": len(self.ordered_events),
            "excluded_events": [
                {
                    "event_id": e.event_id,
                    "source_key": e.source_key,
                    "weight": e.weight,
                    "reason": e.excluded_reason,
                    "member_rids": list(e.member_rids),
                }
                for e in self.events
                if not e.eligible
            ],
            "feasible": result.feasible,
            "selected": list(result.selected),
            "core": sorted(result.core),
            "backfill": list(result.backfill),
            "group_counts": dict(sorted(result.group_counts.items())),
            "conflicts": [
                {
                    "code": c.code,
                    "message": c.message,
                    "details": c.details,
                }
                for c in result.conflicts
            ],
            "per_position_evidence": per_position,
        }


def run_pipeline(
    records: list[Record], watermark: int, quota: QuotaConfig, seed: bytes
) -> RunArtifacts:
    """执行完整抽样流水线（纯内存，结果与输入记录顺序无关）。"""
    frozen = freeze_at_watermark(records, watermark)
    events = canonicalize(frozen, quota)
    commitment = commit(records, watermark, quota, events, seed)
    ordered_events, rank_of = fixed_order(commitment, seed, events)
    result = select(commitment, quota, ordered_events, rank_of)

    late_ids = tuple(
        sorted(r.rid for r in frozen.late_records if r.observed_at > watermark)
    )
    superseded_ids = tuple(
        sorted(r.rid for r in frozen.late_records if r.observed_at <= watermark)
    )
    return RunArtifacts(
        commitment=commitment,
        seed=seed,
        frozen_watermark=watermark,
        late_record_ids=late_ids,
        superseded_record_ids=superseded_ids,
        events=events,
        ordered_events=ordered_events,
        rank_of=rank_of,
        result=result,
        raw_records=tuple(records),
    )


def _reason(result: SelectionResult, event_id: str) -> str:
    from .sampler import selection_reason

    return selection_reason(result, event_id)
