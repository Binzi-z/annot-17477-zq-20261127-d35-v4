"""全场景离线演示（python run_demo.py）。

覆盖题面要求的全部情形：
  小例 1  同一工单在多组重复（跨组只计一次 + 同源标记归并）
  小例 2  整组为空（empty_group_quota 冲突证据）
  小例 3  权重为零（候选池排除证据）
  小例 4  剩余名额回填（core 与 backfill 分别标注）
  冲突 A  抽空独立名额（independent_slots_exhausted）
  冲突 B  多个方案同时最优（枚举列出全部最小覆盖）
  晚更 C  同一时间去重字段晚更 + 迟到数据不能替换冻结名单
  大样本  200 个候选事件：逐位反查、持久化字节一致、状态量、受影响组审计

全部输出写入 demo_output/，并由独立验算器逐目录复核。
"""

from __future__ import annotations

import json
import random
from pathlib import Path

from offline_sampler.canonical import canonical_bytes, sha256_hex
from offline_sampler.dedup import canonicalize, freeze_at_watermark
from offline_sampler.model import QuotaConfig, Record
from offline_sampler.ordering import new_seed
from offline_sampler.persist import restore_and_check, save_run
from offline_sampler.pipeline import run_pipeline
from offline_sampler.reference import (
    audit_affected_groups,
    cross_check,
    enumerate_all_solutions,
)
from offline_sampler.verifier import verify_directory

OUT_ROOT = Path("demo_output")
GROUPS = ("G-FIRE", "G-PRIVACY", "G-AUDIT")


def rec(
    rid,
    hint,
    groups,
    weight,
    observed_at,
    revision=0,
    marker=None,
    payload="",
):
    return Record(
        rid=rid,
        event_hint=hint,
        groups=tuple(groups),
        weight=weight,
        observed_at=observed_at,
        dedup_revision=revision,
        upstream_marker=marker,
        payload=payload,
    )


def banner(title: str) -> None:
    print("\n" + "=" * 72)
    print(title)
    print("=" * 72)


def show_result(name: str, artifacts, quota: QuotaConfig) -> None:
    result = artifacts.result
    print(f"[{name}] feasible={result.feasible} 候选={len(artifacts.ordered_events)} "
          f"中选={len(result.selected)} core={len(result.core)} "
          f"backfill={len(result.backfill)}")
    print("  各组中选数:", result.group_counts, " 最低名额:", quota.group_min)
    if result.conflicts:
        for conflict in result.conflicts:
            print(f"  冲突证据 {conflict.code}: {conflict.message}")
    for pos, eid in enumerate(result.selected):
        event = next(e for e in artifacts.ordered_events if e.event_id == eid)
        tag = "core" if eid in result.core else "backfill"
        print(f"    位{pos:02d} rank={artifacts.rank_of[eid]:03d} {eid} "
              f"[{tag}] groups={sorted(event.groups)} w={event.weight} "
              f"members={event.member_rids}")
    excluded = [e for e in artifacts.events if not e.eligible]
    for event in excluded:
        print(f"    排除 {event.event_id} {event.excluded_reason} "
              f"members={event.member_rids}")


def small_enumeration(name: str, artifacts, quota: QuotaConfig) -> None:
    """小图全子集枚举并与生产算法对照。"""
    enumeration = enumerate_all_solutions(
        artifacts.ordered_events, quota, artifacts.rank_of
    )
    checks = cross_check(artifacts.result, enumeration)
    print(f"[{name}] 枚举: 最小覆盖基数={enumeration['minimum_size']} "
          f"最小覆盖方案数={enumeration['minimum_cover_count']} "
          f"可行K名单数={enumeration['feasible_k_set_count']}")
    if enumeration["minimum_cover_count"] > 1:
        for idx, cover in enumerate(enumeration["minimum_covers"]):
            print(f"    最优方案{idx}: {cover}")
    print(f"[{name}] 对照检查: {checks}")
    assert checks["all_checks_passed"], f"枚举对照失败: {checks}"


def case1_multi_group_duplicates() -> tuple[list[Record], QuotaConfig, int]:
    banner("小例 1：同一工单在多组重复 + 共用上游标记归并")
    records = [
        # 主事件 T-100 同时报两个法规组；两条报备共用上游标记 M-7。
        rec("R01", "T-100", ["G-FIRE"], 5, 1, marker="M-7"),
        rec("R02", "T-100", ["G-PRIVACY"], 4, 2, marker="M-7"),
        # 同一事件提示但无上游标记，仍按 event 键归并。
        rec("R03", "T-200", ["G-FIRE", "G-AUDIT"], 3, 3),
        rec("R04", "T-200", ["G-AUDIT"], 3, 4),
        rec("R05", "T-300", ["G-PRIVACY"], 2, 5),
        rec("R06", "T-400", ["G-AUDIT"], 6, 6),
    ]
    quota = QuotaConfig(
        group_min={"G-FIRE": 1, "G-PRIVACY": 1, "G-AUDIT": 1},
        total_k=3,
    )
    return records, quota, 10


def case2_empty_group() -> tuple[list[Record], QuotaConfig, int]:
    banner("小例 2：整组为空")
    records = [
        rec("R01", "T-1", ["G-FIRE"], 5, 1),
        rec("R02", "T-2", ["G-FIRE"], 4, 2),
        rec("R03", "T-3", ["G-PRIVACY"], 3, 3),
    ]
    quota = QuotaConfig(
        group_min={"G-FIRE": 1, "G-PRIVACY": 1, "G-AUDIT": 2},
        total_k=4,
    )
    return records, quota, 10


def case3_zero_weight() -> tuple[list[Record], QuotaConfig, int]:
    banner("小例 3：权重为零（不进入候选池）")
    records = [
        rec("R01", "T-1", ["G-FIRE"], 0, 1),
        rec("R02", "T-2", ["G-FIRE"], 5, 2),
        rec("R03", "T-3", ["G-PRIVACY"], 2, 3),
        rec("R04", "T-4", ["G-AUDIT"], 7, 4),
    ]
    quota = QuotaConfig(
        group_min={"G-FIRE": 1, "G-PRIVACY": 1, "G-AUDIT": 1},
        total_k=3,
        min_weight=1,
    )
    return records, quota, 10


def case4_backfill() -> tuple[list[Record], QuotaConfig, int]:
    banner("小例 4：最低名额满足后剩余名额回填")
    records = [
        rec("R01", "T-1", ["G-FIRE"], 5, 1),
        rec("R02", "T-2", ["G-FIRE"], 5, 2),
        rec("R03", "T-3", ["G-PRIVACY"], 5, 3),
        rec("R04", "T-4", ["G-PRIVACY"], 5, 4),
        rec("R05", "T-5", ["G-AUDIT"], 5, 5),
        rec("R06", "T-6", ["G-AUDIT"], 5, 6),
        rec("R07", "T-7", ["G-FIRE", "G-AUDIT"], 5, 7),
    ]
    quota = QuotaConfig(
        group_min={"G-FIRE": 1, "G-PRIVACY": 1, "G-AUDIT": 1},
        total_k=5,
    )
    return records, quota, 10


def case_a_exhausted_slots() -> tuple[list[Record], QuotaConfig, int]:
    banner("冲突 A：抽空独立名额（最低名额最少事件数 > 总名额）")
    # 每组都有充足候选（各 2 个），但组间互不重叠，没有任何跨组事件
    # 可以同时服务两个组：补齐三组各 2 个名额最少需要 6 个事件，总名额仅 4。
    records = [
        rec("R01", "T-1", ["G-FIRE"], 5, 1),
        rec("R02", "T-2", ["G-FIRE"], 5, 2),
        rec("R03", "T-3", ["G-PRIVACY"], 5, 3),
        rec("R04", "T-4", ["G-PRIVACY"], 5, 4),
        rec("R05", "T-5", ["G-AUDIT"], 5, 5),
        rec("R06", "T-6", ["G-AUDIT"], 5, 6),
    ]
    quota = QuotaConfig(
        group_min={"G-FIRE": 2, "G-PRIVACY": 2, "G-AUDIT": 2},
        total_k=4,
    )
    return records, quota, 10


def case_b_multiple_optima() -> tuple[list[Record], QuotaConfig, int]:
    banner("冲突 B 前置：多个方案同时最优（枚举全部最小覆盖）")
    records = [
        # T-3、T-4 各自横跨 G-FIRE 与 G-PRIVACY，任一单事件即可同时
        # 满足这两个组的名额 -> 最小覆盖存在两个并列最优方案。
        rec("R01", "T-1", ["G-FIRE", "G-PRIVACY"], 5, 1),
        rec("R02", "T-2", ["G-FIRE", "G-PRIVACY"], 5, 2),
        rec("R03", "T-3", ["G-AUDIT"], 5, 3),
        rec("R04", "T-4", ["G-AUDIT"], 5, 4),
        rec("R05", "T-5", ["G-FIRE"], 5, 5),
    ]
    # 最低名额：FIRE 1、PRIVACY 1（可由 T-1 或 T-2 单独覆盖，2 个最优方案）、
    # AUDIT 1。总名额 3：在两个最优最小覆盖中由固定排序裁决全局字典序最优。
    quota = QuotaConfig(
        group_min={"G-FIRE": 1, "G-PRIVACY": 1, "G-AUDIT": 1},
        total_k=3,
    )
    return records, quota, 10


def case_c_late_and_revision() -> tuple[list[Record], QuotaConfig, int]:
    banner("晚更 C：同序号去重字段晚更 + 迟到报备不能替换冻结名单")
    records = [
        rec("R01", "T-1", ["G-FIRE"], 3, 5, revision=1, marker="M-1"),
        # 同一来源键、同一 observed_at 的晚更（修订号更大），R01 被覆盖。
        rec("R02", "T-1", ["G-FIRE", "G-AUDIT"], 8, 5, revision=2, marker="M-1"),
        rec("R03", "T-2", ["G-PRIVACY"], 4, 6),
        # 迟到数据：observed_at=12 > 水位 10，必须隔离。
        rec("R04", "T-3", ["G-FIRE"], 9, 12),
        rec("R05", "T-4", ["G-AUDIT"], 2, 7),
    ]
    quota = QuotaConfig(
        group_min={"G-FIRE": 1, "G-PRIVACY": 1, "G-AUDIT": 1},
        total_k=3,
    )
    return records, quota, 10


def case_large_sample() -> tuple[list[Record], QuotaConfig, int]:
    banner("大样本：260 条报备（去重/权重过滤后约 200 个候选事件）")
    rng = random.Random(20261129)
    records: list[Record] = []
    for i in range(260):
        rid = f"L{i:04d}"
        ts = 1 + i
        # 约 15% 的记录复用已有上游标记，制造同源重复报备。
        if i >= 12 and rng.random() < 0.15:
            marker = f"M-{rng.randrange(i):04d}"
            hint = f"H-{marker}"
        else:
            marker = f"M-{i:04d}"
            hint = f"H-{i:04d}"
        group_count = rng.choice((1, 1, 1, 2, 3))
        groups = rng.sample(GROUPS, group_count)
        weight = rng.choice((0, 1, 2, 3, 5, 8))
        records.append(rec(rid, hint, groups, weight, ts, marker=marker))
    # 插入 8 条迟到记录（水位 300 之后）。
    for j in range(8):
        records.append(
            rec(
                f"LATE{j:02d}", f"LH-{j}", [rng.choice(GROUPS)], 9,
                301 + j, marker=f"LM-{j}",
            )
        )
    quota = QuotaConfig(
        group_min={"G-FIRE": 12, "G-PRIVACY": 10, "G-AUDIT": 8},
        total_k=40,
    )
    return records, quota, 300


def run_small_case(
    name: str,
    records: list[Record],
    quota: QuotaConfig,
    watermark: int,
    seed: bytes,
) -> None:
    # 乱序读取一致性：把记录反转后运行，结果必须相同。
    artifacts = run_pipeline(list(reversed(records)), watermark, quota, seed)
    show_result(name, artifacts, quota)
    small_enumeration(name, artifacts, quota)

    out_dir = OUT_ROOT / name
    save_run(out_dir, artifacts)
    report = restore_and_check(out_dir, quota)
    print(f"[{name}] 持久化恢复: {report}")
    assert report["roster_bytes_identical"], "恢复前后名单字节不一致"
    assert report["commitment_unchanged"], "承诺发生变化"

    verification = verify_directory(out_dir)
    print(f"[{name}] 独立验算 all_passed={verification['all_checks_passed']}")
    assert verification["all_checks_passed"], verification
    (out_dir / "verification.json").write_bytes(
        canonical_bytes(verification)
    )


def run_large_case(
    name: str,
    records: list[Record],
    quota: QuotaConfig,
    watermark: int,
    seed: bytes,
) -> None:
    artifacts_a = run_pipeline(records, watermark, quota, seed)
    artifacts_b = run_pipeline(
        _shuffle(records, 991), watermark, quota, seed
    )
    assert artifacts_a.result.selected == artifacts_b.result.selected, (
        "乱序读取导致名单变化"
    )
    assert artifacts_a.rank_of == artifacts_b.rank_of
    print(f"[{name}] 乱序读取一致性: 通过（{len(records)} 条记录两种顺序同名单）")
    show_result(name, artifacts_a, quota)

    # 逐中选位反查排序依据。
    from offline_sampler.ordering import rank_basis

    for pos, eid in enumerate(artifacts_a.result.selected[:8]):
        basis = rank_basis(artifacts_a.commitment, seed, eid)
        print(f"    位{pos:02d} {eid} rank={artifacts_a.rank_of[eid]:03d} "
              f"hmac={basis['hmac_sha256_hex'][:24]}...")
    print(f"    ... 共 {len(artifacts_a.result.selected)} 个中选位，"
          "完整依据见 evidence.json")

    # 受影响组读取审计：对全部候选的中选/排除决策批量检查。
    chosen = set(artifacts_a.result.selected)
    decisions = [
        (f"D-{pos:04d}", event, event.event_id in chosen)
        for pos, event in enumerate(artifacts_a.ordered_events)
    ]
    audit = audit_affected_groups(decisions, quota)
    print(f"[{name}] 受影响组审计: passed={audit['audit_passed']} "
          f"总读取={audit['total_reads']} 零读取组={audit['zero_read_groups']}")
    assert audit["audit_passed"]

    out_dir = OUT_ROOT / name
    save_run(out_dir, artifacts_a)
    report = restore_and_check(out_dir, quota)
    print(f"[{name}] 持久化恢复: 字节一致={report['roster_bytes_identical']} "
          f"承诺不变={report['commitment_unchanged']}")
    print(f"[{name}] 实际保留状态量: {report['restored_state_keys']}")
    print(f"[{name}] 刻意不保留状态量: {report['dropped_state_keys']}")
    assert report["roster_bytes_identical"]

    verification = verify_directory(out_dir)
    print(f"[{name}] 独立验算 all_passed={verification['all_checks_passed']} "
          f"(大图无暴力枚举: bruteforce_available={verification['bruteforce_available']})")
    assert verification["all_checks_passed"], verification
    (out_dir / "verification.json").write_bytes(canonical_bytes(verification))
    (out_dir / "affected_group_audit.json").write_bytes(canonical_bytes(audit))


def _shuffle(records: list[Record], salt: int) -> list[Record]:
    rng = random.Random(salt)
    copy = list(records)
    rng.shuffle(copy)
    return copy


def main() -> None:
    OUT_ROOT.mkdir(exist_ok=True)
    # 种子提前承诺：每个场景独立种子，先生成再运行，种子写入各自目录。
    seeds = {name: new_seed() for name in (
        "case1_multi_group", "case2_empty_group", "case3_zero_weight",
        "case4_backfill", "caseA_exhausted", "caseB_optima", "caseC_late",
        "large_sample",
    )}

    small_cases = [
        ("case1_multi_group", case1_multi_group_duplicates()),
        ("case2_empty_group", case2_empty_group()),
        ("case3_zero_weight", case3_zero_weight()),
        ("case4_backfill", case4_backfill()),
        ("caseA_exhausted", case_a_exhausted_slots()),
        ("caseB_optima", case_b_multiple_optima()),
        ("caseC_late", case_c_late_and_revision()),
    ]
    for name, (records, quota, watermark) in small_cases:
        run_small_case(name, records, quota, watermark, seeds[name])

    records, quota, watermark = case_large_sample()
    run_large_case("large_sample", records, quota, watermark, seeds["large_sample"])

    banner("全部场景结束")
    summary = {
        "output_root": str(OUT_ROOT),
        "cases": sorted(p.name for p in OUT_ROOT.iterdir() if p.is_dir()),
        "note": "每个目录含 commitment/roster/evidence/state/records/seed 与验算报告",
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
