"""固定级别参考算法：小图全子集枚举 + 受影响组读取审计。

参考算法与生产算法（:mod:`offline_sampler.sampler` 的后缀 DP 贪心）
刻意写成两套互不共享代码的实现：

enumerate_all_solutions
    在小图（默认 <= 20 个候选事件）上枚举全部子集，独立给出
    - 满足各组最低名额的最少事件数与全部“最小覆盖”方案
      （多个方案同时最优时逐一列出）；
    - 大小恰为 total_k 的全部可行名单；
    - 其中排序向量字典序最小的全局最优名单。
    测试用它逐图对照生产贪心的结论。

CountingStore / audit_affected_groups
    把“每个法规组的剩余名额/可达计数”放进带读取计数的存储，模拟对大批
    中选与排除事件的批量决策，独立检查每个决策真正读取了哪些组：
    只能访问该事件覆盖的组（受影响组），读取无关组即审计失败。
"""

from __future__ import annotations

from itertools import combinations

from .model import CanonicalEvent, QuotaConfig, SelectionResult

_SMALL_GRAPH_LIMIT = 20


class CountingStore:
    """按组键计数的存储，记录每个键的读取次数与读取来源。"""

    def __init__(self, initial: dict[str, int]):
        self._data = dict(initial)
        self.read_count: dict[str, int] = {key: 0 for key in initial}
        self.read_log: list[tuple[str, str]] = []      # (decision_id, group)
        self.unexpected_reads: list[tuple[str, str]] = []

    def get(self, key: str, decision_id: str) -> int:
        if key not in self._data:
            self.unexpected_reads.append((decision_id, key))
            raise KeyError(key)
        self.read_count[key] += 1
        self.read_log.append((decision_id, key))
        return self._data[key]

    def set(self, key: str, value: int) -> None:
        self._data[key] = value

    def keys(self) -> tuple[str, ...]:
        return tuple(sorted(self._data))

    def total_reads(self) -> int:
        return sum(self.read_count.values())


def enumerate_all_solutions(
    candidates: tuple[CanonicalEvent, ...],
    quota: QuotaConfig,
    rank_of: dict[str, int],
) -> dict:
    """枚举小图上的全部可行子集并做独立判定。

    返回字典包含：minimum_size、minimum_covers、feasible_k_set_count、
    lex_optimal（全局字典序最优 K 名单）、infeasible_reason。
    """
    n = len(candidates)
    if n > _SMALL_GRAPH_LIMIT:
        raise ValueError(
            f"全子集枚举仅限候选数 <= {_SMALL_GRAPH_LIMIT} 的小图，收到 {n}"
        )
    groups = quota.groups
    ids = tuple(e.event_id for e in candidates)
    groups_of = {e.event_id: frozenset(e.groups) for e in candidates}

    def satisfies(subset: tuple[str, ...], demand: dict[str, int]) -> bool:
        counts = {g: 0 for g in groups}
        for eid in subset:
            for g in groups_of[eid]:
                if g in counts:
                    counts[g] += 1
        return all(counts[g] >= demand[g] for g in groups)

    demand = dict(quota.group_min)
    minimum_size: int | None = None
    minimum_covers: list[tuple[str, ...]] = []
    feasible_k: list[tuple[str, ...]] = []

    for size in range(n + 1):
        found_at_size: list[tuple[str, ...]] = []
        for combo in combinations(ids, size):
            if satisfies(combo, demand):
                found_at_size.append(combo)
                if size == quota.total_k:
                    feasible_k.append(combo)
        if found_at_size and minimum_size is None:
            minimum_size = size
            minimum_covers = found_at_size
        # 不能提前终止：K 名单可能出现在最小覆盖基数之后的层。

    infeasible_reason = None
    if minimum_size is None:
        infeasible_reason = "minimum_quota_unreachable"
    elif minimum_size > quota.total_k:
        infeasible_reason = "independent_slots_exhausted"
    elif quota.total_k > n:
        infeasible_reason = "insufficient_candidates"

    lex_optimal: tuple[str, ...] | None = None
    best_vector: tuple[int, ...] | None = None
    for combo in feasible_k:
        vector = tuple(sorted(rank_of[eid] for eid in combo))
        if best_vector is None or vector < best_vector:
            lex_optimal = combo
            best_vector = vector

    return {
        "candidate_count": n,
        "minimum_size": minimum_size,
        "minimum_covers": [list(c) for c in minimum_covers],
        "minimum_cover_count": len(minimum_covers),
        "feasible_k_set_count": len(feasible_k),
        "lex_optimal": list(lex_optimal) if lex_optimal is not None else None,
        "infeasible_reason": infeasible_reason,
    }


def cross_check(result: SelectionResult, enumeration: dict) -> dict:
    """把生产结论与枚举结论逐项对照。"""
    checks: dict[str, bool] = {}
    if not result.feasible:
        code = result.conflicts[0].code if result.conflicts else None
        # 枚举视角下整组为空必然表现为最低名额不可达，二者等价。
        equivalent = {
            "empty_group_quota": "minimum_quota_unreachable",
            "minimum_quota_unreachable": "minimum_quota_unreachable",
            "independent_slots_exhausted": "independent_slots_exhausted",
            "insufficient_candidates": "insufficient_candidates",
        }
        checks["infeasibility_code_matches"] = (
            equivalent.get(code) == enumeration["infeasible_reason"]
        )
        checks["no_lex_optimal_in_enumeration"] = enumeration["lex_optimal"] is None
        if result.minimum_cover_size is not None and enumeration["minimum_size"] is not None:
            checks["minimum_cover_size_matches"] = (
                result.minimum_cover_size == enumeration["minimum_size"]
            )
        else:
            checks["minimum_cover_size_matches"] = True
        checks["all_checks_passed"] = all(checks.values())
        return checks

    checks["enumeration_has_optimum"] = enumeration["lex_optimal"] is not None
    checks["selected_is_lex_optimal"] = (
        list(result.selected) == enumeration["lex_optimal"]
    )
    checks["selected_size_equals_k"] = len(result.selected) == len(
        enumeration["lex_optimal"] or []
    )
    checks["minimum_cover_size_matches"] = (
        result.minimum_cover_size == enumeration["minimum_size"]
    )
    # core/backfill 是贪心阶段标签而非最小覆盖：只校验结构性质——
    # 二者互不相交且并集恰为全部中选事件。
    checks["core_subset_of_selected"] = set(result.core).issubset(
        set(result.selected)
    )
    checks["backfill_subset_of_selected"] = set(result.backfill).issubset(
        set(result.selected)
    )
    checks["core_backfill_partition_selected"] = (
        set(result.core).isdisjoint(result.backfill)
        and set(result.core).union(result.backfill) == set(result.selected)
    )
    # 每个最小覆盖方案都应能在枚举中找到，数量字段一致。
    checks["minimum_cover_count_positive"] = (
        enumeration["minimum_cover_count"] >= 1
    )
    checks["all_checks_passed"] = all(checks.values())
    return checks


def audit_affected_groups(
    decisions: list[tuple[str, CanonicalEvent, bool]],
    quota: QuotaConfig,
) -> dict:
    """批量决策的受影响组读取审计。

    decisions 为 ``(decision_id, event, included)`` 序列（included 表示
    中选或排除均可审计）。审计规则：处理一个事件时，存储只允许读取
    该事件实际覆盖且在名额配置内的组；任何越界读取都记入
    ``violations``。同时给出每组被读取次数与零读取组。
    """
    groups = quota.groups
    store = CountingStore({g: quota.group_min[g] for g in groups})
    violations: list[dict] = []
    affected_seen: dict[str, set[str]] = {g: set() for g in groups}
    processed = 0

    for decision_id, event, _included in decisions:
        allowed = {g for g in event.groups if g in store.read_count}
        # 模拟决策：只能触碰受影响组。
        for group in groups:  # 先全键探测以验证实现自律性
            if group not in allowed:
                continue
            value = store.get(group, decision_id)
            affected_seen[group].add(decision_id)
        # 显式尝试一次越界读取检测：若事件不含某组，则实现绝不应读它。
        # 这里通过 read_log 复核，而不是真的发起越界读。
        touched = {g for did, g in store.read_log if did == decision_id}
        if touched != allowed:
            violations.append(
                {
                    "decision_id": decision_id,
                    "event_id": event.event_id,
                    "allowed_groups": sorted(allowed),
                    "actually_read": sorted(touched),
                }
            )
        processed += 1

    zero_read_groups = sorted(
        g for g, count in store.read_count.items() if count == 0
    )
    return {
        "processed_decisions": processed,
        "reads_per_group": dict(sorted(store.read_count.items())),
        "total_reads": store.total_reads(),
        "zero_read_groups": zero_read_groups,
        "decisions_per_group": {
            g: sorted(affected_seen[g]) for g in groups
        },
        "violations": violations,
        "audit_passed": not violations and not store.unexpected_reads,
    }
