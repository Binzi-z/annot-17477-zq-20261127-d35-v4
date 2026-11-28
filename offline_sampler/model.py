"""领域数据结构。

业务对象（全部为虚构工单场景）：

Record（报备记录）
    一次上报动作。多条记录可能指向同一个主事件，也可能长期共用同一个
    “上游标记”（upstream_marker）——后者必须归并为一个来源，不能按多条
    独立工单计票。

CanonicalEvent（归并后的规范事件）
    抽样的最小不可分割单位。一个规范事件可以同时属于多个法规组，
    但在任何名单里最多中选一次。

QuotaConfig（名额约束）
    每个法规组的最低名额、全名单总名额 K、允许进入候选池的最低风险权重。
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Record:
    """一条原始报备记录。

    observed_at : 到达水位序号（单调整数，模拟同一时间线）；
    dedup_revision : 去重字段（上游标记/事件标识）的修订号，同序号时
                  修订号大的为“同一时间晚更”，冻结规则见 :mod:`dedup`。
    """

    rid: str
    event_hint: str
    groups: tuple[str, ...]
    weight: int
    observed_at: int
    dedup_revision: int = 0
    upstream_marker: str | None = None
    payload: str = ""


@dataclass(frozen=True)
class CanonicalEvent:
    """归并后的规范事件（抽样单位）。"""

    event_id: str                     # 全局确定标识（来源键哈希前缀，见 dedup）
    source_key: str                   # 人类可读来源键
    groups: frozenset[str]            # 覆盖的全部法规组
    weight: int                       # 同源报备取最大风险权重
    member_rids: tuple[str, ...]      # 归并进来的全部记录标识（升序）
    observed_at: int                  # 最早到达序号
    revisions: tuple[int, ...]        # 各成员去重字段修订号（升序）
    eligible: bool                    # 是否进入候选池
    excluded_reason: str | None = None


@dataclass(frozen=True)
class FrozenInput:
    """水位冻结后的输入视图。"""

    watermark: int
    kept_records: tuple[Record, ...]
    late_records: tuple[Record, ...]


@dataclass(frozen=True)
class QuotaConfig:
    """名额与权重约束。

    group_min : 每个法规组必须在最终名单中出现的最低中选事件数；
    total_k   : 名单总名额（最终名单大小，不足时报冲突）；
    min_weight: 风险权重低于该值的事件不进入候选池（权重为零必然被排除）。
    """

    group_min: dict[str, int]
    total_k: int
    min_weight: int = 1

    @property
    def groups(self) -> tuple[str, ...]:
        """法规组的规范顺序（按组名字典序，保证跨运行一致）。"""
        return tuple(sorted(self.group_min))


@dataclass(frozen=True)
class SelectionConflict:
    """最小名额冲突证据。"""

    code: str
    message: str
    details: dict


@dataclass(frozen=True)
class SelectionResult:
    """一次抽样的完整结论。"""

    feasible: bool
    commitment_id: str
    watermark: int
    ordered_events: tuple[CanonicalEvent, ...]   # 承诺后固定排序的候选事件
    rank_of: dict[str, int]                      # event_id -> 全局固定名次（0 起）
    selected: tuple[str, ...]                    # 中选事件标识（固定排序升序）
    minimum_cover_size: int | None               # 满足全部最低名额的最少事件数（DP）
    core: frozenset[str]                         # 保名额阶段收下（尚有未满足最低名额）
    backfill: tuple[str, ...]                    # 名额满足后回填剩余名额
    group_counts: dict[str, int]                 # 各组实际中选数
    conflicts: tuple[SelectionConflict, ...]
    affected_groups: tuple[str, ...] = ()        # 参考审计使用，生产算法留空
