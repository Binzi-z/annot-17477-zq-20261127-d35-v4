"""水位冻结与同源归并。

两条不可绕过的业务规则：

1. 迟到数据不能替换已冻结名单。
   ``observed_at > watermark`` 的记录在冻结时直接隔离；而同一时间
   （``observed_at`` 相等）的去重字段“晚更”按去重修订号
   ``dedup_revision`` 裁定：修订号小的同键报备被同序号晚更覆盖，
   修订号相同则按记录标识做确定性决胜。整个过程不依赖记录到达顺序。

2. 重复报备不是独立工单。
   长期共用同一个上游标记 ``upstream_marker`` 的报备视为同一来源；
   没有上游标记时退化为按事件标识 ``event_hint`` 归并。归并后的
   :class:`~offline_sampler.model.CanonicalEvent` 是唯一抽样单位，
   跨法规组的事件在名单中最多计一次中选。
"""

from __future__ import annotations

from .canonical import sha256_hex
from .model import CanonicalEvent, FrozenInput, QuotaConfig, Record


def freeze_at_watermark(records: list[Record], watermark: int) -> FrozenInput:
    """按水位冻结记录，并处理同一时间去重字段晚更。

    返回的 ``kept_records`` 与输入顺序无关：先按
    ``(observed_at, dedup_revision, rid)`` 做确定性排序，再逐键裁定。
    """
    ordered = sorted(records, key=lambda r: (r.observed_at, r.dedup_revision, r.rid))
    late = tuple(r for r in ordered if r.observed_at > watermark)
    on_time = [r for r in ordered if r.observed_at <= watermark]

    # 同来源键 + 同 observed_at 为一个裁定桶：
    # - 修订号严格小于桶内最大修订号的报备，被“同一时间晚更”覆盖；
    # - 修订号并列最大的报备全部保留（并发独立报备，交由归并处理）。
    buckets: dict[tuple[str, int], list[Record]] = {}
    for rec in on_time:
        buckets.setdefault((_source_key(rec), rec.observed_at), []).append(rec)

    kept: list[Record] = []
    superseded: list[Record] = []
    for bucket in buckets.values():
        max_revision = max(r.dedup_revision for r in bucket)
        for rec in bucket:
            if rec.dedup_revision < max_revision:
                superseded.append(rec)
            else:
                kept.append(rec)

    kept.sort(key=lambda r: (r.observed_at, r.rid))
    return FrozenInput(
        watermark=watermark,
        kept_records=tuple(kept),
        late_records=late + tuple(sorted(superseded, key=lambda r: r.rid)),
    )


def canonicalize(frozen: FrozenInput, quota: QuotaConfig) -> tuple[CanonicalEvent, ...]:
    """把冻结后的记录归并为规范事件。"""
    buckets: dict[str, list[Record]] = {}
    for rec in frozen.kept_records:
        buckets.setdefault(_source_key(rec), []).append(rec)

    events: list[CanonicalEvent] = []
    used_ids: dict[str, str] = {}
    for source_key in sorted(buckets):
        members = sorted(buckets[source_key], key=lambda r: r.rid)
        groups = frozenset(g for r in members for g in r.groups)
        weight = max(r.weight for r in members)
        event_id = "E-" + sha256_hex(["canonical-event", source_key])[:16]
        if event_id in used_ids and used_ids[event_id] != source_key:
            raise RuntimeError(f"事件标识碰撞（概率极低，需扩位）: {event_id}")
        used_ids[event_id] = source_key

        eligible = weight >= quota.min_weight
        reason = None if eligible else f"weight {weight} < min_weight {quota.min_weight}"
        events.append(
            CanonicalEvent(
                event_id=event_id,
                source_key=source_key,
                groups=groups,
                weight=weight,
                member_rids=tuple(r.rid for r in members),
                observed_at=min(r.observed_at for r in members),
                revisions=tuple(sorted(r.dedup_revision for r in members)),
                eligible=eligible,
                excluded_reason=reason,
            )
        )
    return tuple(events)


def _source_key(rec: Record) -> str:
    """来源键：有上游标记时以标记为准（共用标记即同一来源）。"""
    if rec.upstream_marker:
        return f"marker:{rec.upstream_marker}"
    return f"event:{rec.event_hint}"
