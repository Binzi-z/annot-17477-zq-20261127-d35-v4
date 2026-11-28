"""生产抽样算法：约束下选全局最小排序向量。

目标函数
========
在全部可行名单（大小恰为 total_k、每组中选数 >= 该组最低名额）中，
最小化“中选事件在承诺后固定排序中的名次升序向量”的字典序。
这是全局判据，不是各组分别排序后拼接——同一主事件可属多个法规组，
但在名单中只能计一次中选。

可行性预言机（精确，非启发式）
==============================
“从某后缀事件集合中，最少选多少个事件才能补齐各组尚缺名额”是带下界的
集合多重覆盖问题。法规组数量与名额都很小，用名额覆盖向量上的后缀 DP
精确求解：状态向量每一维对应该组仍需名额（封顶在 min_g），
状态空间大小为 Π(min_g + 1)。

预言机回答：给定尚缺向量 d 与剩余槽位 t、后缀事件 R，
存在可行补全  ⇔  min_selections(R, d) ≤ t ≤ |R|。
（多选事件不破坏任何下界，故精确取 t 个只需 t 不超过后缀大小。）

贪心（字典序最优）
==================
沿承诺后固定排序逐个考察事件 e：试探“收下 e”，若预言机判定仍可补全，
则收下（字典序偏好最早名次）；否则排除。被排除者若本可满足某组名额，
说明它是为给更优名次让路而被后续事件替代，证据中保留完整判定链。

最小名额冲突
============
- empty_group_quota           整组在候选池中为空却有名额要求；
- minimum_quota_unreachable   联合覆盖不可行（DP 给出具体缺额组）；
- independent_slots_exhausted 补齐最低名额所需最少事件数 > total_k，
                              即独立名额被抽空（DP 给出该最小数）；
- insufficient_candidates     候选总数不足以填满 total_k。
"""

from __future__ import annotations

from itertools import product

from .model import (
    CanonicalEvent,
    QuotaConfig,
    SelectionConflict,
    SelectionResult,
)
from .ordering import Commitment

# 名额向量状态空间保护上限：超出时说明名额配置不适合 DP 精确求解。
_MAX_STATE_SPACE = 500_000


def suffix_cover_tables(
    events: tuple[CanonicalEvent, ...], groups: tuple[str, ...],
    quota: QuotaConfig,
) -> list[dict[tuple[int, ...], int]]:
    """预计算每个后缀的覆盖表。

    ``tables[k][d]`` = 在 ``events[k:]`` 中满足需求向量 d 的最少事件数。
    总体复杂度 O(n × 状态数 × 组数)，贪心阶段只查表。
    """
    ranges = [range(quota.group_min[g] + 1) for g in groups]
    states = list(product(*ranges))
    if len(states) > _MAX_STATE_SPACE:
        raise ValueError(
            f"名额向量状态空间 {len(states)} 超过上限 {_MAX_STATE_SPACE}，"
            "请拆分批次或缩小最低名额；小图可改用 reference 枚举"
        )
    inf = len(events) + 1

    table: dict[tuple[int, ...], int] = {
        state: (0 if all(v == 0 for v in state) else inf) for state in states
    }
    tables: list[dict[tuple[int, ...], int]] = [dict(table)]
    for event in reversed(events):
        cover = tuple(1 if g in event.groups else 0 for g in groups)
        new_table = dict(table)
        for state in states:
            # 背包转移：在“尚未满足 state”时选下当前事件，
            # 需求降到 reduced，代价 = 1 + 后缀上满足 reduced 的最优值。
            reduced = tuple(
                max(0, state[i] - cover[i]) for i in range(len(groups))
            )
            candidate = 1 + table[reduced]
            if candidate < new_table[state]:
                new_table[state] = candidate
        table = new_table
        tables.append(dict(table))
    tables.reverse()  # tables[k] 对应 events[k:]
    return tables


def _is_feasible(
    min_needed: int, suffix_size: int, slots_left: int
) -> bool:
    """补全可行性：最少所需 <= 剩余槽位 <= 后缀事件数。"""
    return min_needed <= slots_left <= suffix_size


def select(
    commitment: Commitment,
    quota: QuotaConfig,
    ordered_events: tuple[CanonicalEvent, ...],
    rank_of: dict[str, int],
) -> SelectionResult:
    """在固定排序上用 DP 预言机执行字典序最优贪心。"""
    groups = quota.groups
    candidates = ordered_events
    n = len(candidates)

    membership: dict[str, list[str]] = {g: [] for g in groups}
    for event in candidates:
        for group in event.groups:
            if group in membership:
                membership[group].append(event.event_id)

    # 冲突一：整组为空却仍有最低名额。
    conflicts: list[SelectionConflict] = []
    for group in groups:
        if quota.group_min[group] > 0 and not membership[group]:
            conflicts.append(
                SelectionConflict(
                    code="empty_group_quota",
                    message=(
                        f"法规组 {group} 最低名额 {quota.group_min[group]} 无法满足："
                        "候选池中该组没有任何事件"
                    ),
                    details={
                        "group": group,
                        "required_min": quota.group_min[group],
                        "candidate_count": 0,
                    },
                )
            )
    if conflicts:
        return _infeasible(commitment, quota, candidates, rank_of, conflicts)

    # 全局可行性：先求“补齐全部最低名额最少需要几个事件”。
    full_demand = tuple(quota.group_min[g] for g in groups)
    # tables[k][d] = 仅用 candidates[k:] 满足需求 d 的最少事件数。
    tables = suffix_cover_tables(candidates, groups, quota)
    full_table = tables[0]
    min_for_quotas = full_table[full_demand]
    inf = n + 1

    if min_for_quotas == inf:
        shortfalls = []
        for idx, group in enumerate(groups):
            demand = tuple(
                quota.group_min[g] if i == idx else 0
                for i, g in enumerate(groups)
            )
            if full_table[demand] == inf:
                shortfalls.append(
                    {
                        "group": group,
                        "required_min": quota.group_min[group],
                        "candidate_count": len(membership[group]),
                    }
                )
        conflicts.append(
            SelectionConflict(
                code="minimum_quota_unreachable",
                message="联合覆盖不可行：部分法规组的候选事件数低于其最低名额",
                details={"shortfall_groups": shortfalls},
            )
        )
        return _infeasible(
            commitment, quota, candidates, rank_of, conflicts,
            minimum_cover_size=None,
        )

    if min_for_quotas > quota.total_k:
        conflicts.append(
            SelectionConflict(
                code="independent_slots_exhausted",
                message=(
                    f"跨组归并后，补齐各组最低名额最少仍需 {min_for_quotas} 个"
                    f"互不可替代事件，超过总名额 {quota.total_k}：独立名额被抽空"
                ),
                details={
                    "minimum_events_for_quotas": min_for_quotas,
                    "total_k": quota.total_k,
                    "group_min": dict(sorted(quota.group_min.items())),
                },
            )
        )
        return _infeasible(
            commitment, quota, candidates, rank_of, conflicts,
            minimum_cover_size=min_for_quotas,
        )

    if quota.total_k > n:
        conflicts.append(
            SelectionConflict(
                code="insufficient_candidates",
                message=(
                    f"总名额 {quota.total_k} 大于去重/权重过滤后的候选事件数 {n}"
                ),
                details={"total_k": quota.total_k, "candidate_count": n},
            )
        )
        return _infeasible(
            commitment, quota, candidates, rank_of, conflicts,
            minimum_cover_size=min_for_quotas,
        )

    # 字典序最优贪心：每个位上“能收则收”，可行性问后缀 DP 预言机。
    selected: list[str] = []
    forced_core: list[str] = []
    backfill: list[str] = []
    demand = list(full_demand)
    slots_left = quota.total_k

    for pos, event in enumerate(candidates):
        suffix_table = tables[pos + 1]  # 仅含 candidates[pos+1:]
        # 试探收下 event 后的新需求与槽位。
        new_demand = [
            max(0, demand[i] - (1 if groups[i] in event.groups else 0))
            for i in range(len(groups))
        ]
        include_ok = _is_feasible(
            suffix_table[tuple(new_demand)], n - pos - 1, slots_left - 1
        )

        if include_ok:
            selected.append(event.event_id)
            slots_left -= 1
            # 保名额阶段：尚有未满足的最低名额时收下，记为 core；
            # 所有组名额已满足后再收下，记为剩余名额回填 backfill。
            if any(d > 0 for d in demand):
                forced_core.append(event.event_id)
            else:
                backfill.append(event.event_id)
            demand = new_demand
        # 不可行则排除：后缀预言机保证剩余事件仍能补全。

    group_counts = {g: 0 for g in groups}
    chosen = set(selected)
    for event in candidates:
        if event.event_id in chosen:
            for group in event.groups:
                if group in group_counts:
                    group_counts[group] += 1

    return SelectionResult(
        feasible=True,
        commitment_id=commitment.commitment_id,
        watermark=commitment.watermark,
        ordered_events=candidates,
        rank_of=rank_of,
        selected=tuple(selected),
        minimum_cover_size=min_for_quotas,
        core=frozenset(forced_core),
        backfill=tuple(backfill),
        group_counts=group_counts,
        conflicts=(),
    )


def selection_reason(result: SelectionResult, event_id: str) -> str:
    """反查某中选位的入选原因。"""
    if event_id in result.core:
        return "core: 保名额阶段收下（此时仍有法规组最低名额未满足）"
    if event_id in result.backfill:
        return "backfill: 全部最低名额已满足，按承诺后固定排序回填剩余名额"
    return "not_selected"


def _infeasible(
    commitment: Commitment,
    quota: QuotaConfig,
    candidates: tuple[CanonicalEvent, ...],
    rank_of: dict[str, int],
    conflicts: list[SelectionConflict],
    minimum_cover_size: int | None = None,
) -> SelectionResult:
    return SelectionResult(
        feasible=False,
        commitment_id=commitment.commitment_id,
        watermark=commitment.watermark,
        ordered_events=candidates,
        rank_of=rank_of,
        selected=(),
        minimum_cover_size=minimum_cover_size,
        core=frozenset(),
        backfill=(),
        group_counts={g: 0 for g in quota.groups},
        conflicts=tuple(conflicts),
    )
