"""可独立验算器。

本模块刻意 **不导入 offline_sampler 的任何其他模块**，只使用 Python 3.12
标准库（hashlib / hmac / json / itertools），对持久化目录中的文件做独立重放：

1. 用保存的原始记录重新冻结、按上游标记/事件标识重新归并；
2. 重算承诺标识，核对与 commitment.json 完全一致；
3. 用 seed.hex 重算每个事件的 HMAC 排序摘要与全局名次；
4. 独立重写后缀 DP 字典序贪心，验证名单全局最优且满足全部最低名额；
5. 小图（<= 20 候选）额外全子集枚举，逐方案对照；
6. 逐中选位核对 evidence.json 的排序依据与入选原因。

任何一项不一致都会在报告中置 False 并给出差异说明。
"""

from __future__ import annotations

import hashlib
import hmac
import json
from itertools import combinations, product
from pathlib import Path

from .persist import (
    COMMITMENT_FILE,
    EVIDENCE_FILE,
    RECORDS_FILE,
    ROSTER_FILE,
    SEED_FILE,
    STATE_FILE,
)


def _canon(obj) -> bytes:
    return json.dumps(
        obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def _sha(obj) -> str:
    return hashlib.sha256(_canon(obj)).hexdigest()


def verify_directory(directory: str | Path) -> dict:
    """对一个持久化运行目录执行完整独立验算。"""
    base = Path(directory)
    commitment = json.loads((base / COMMITMENT_FILE).read_text(encoding="utf-8"))
    roster = json.loads((base / ROSTER_FILE).read_text(encoding="utf-8"))
    evidence = json.loads((base / EVIDENCE_FILE).read_text(encoding="utf-8"))
    state = json.loads((base / STATE_FILE).read_text(encoding="utf-8"))
    raw = json.loads((base / RECORDS_FILE).read_text(encoding="utf-8"))
    seed = bytes.fromhex((base / SEED_FILE).read_text(encoding="ascii").strip())

    checks: dict[str, object] = {}

    # --- 步骤 1：独立冻结与归并 ---
    watermark = commitment["watermark"]
    kept, late, superseded = _freeze(raw, watermark)
    events = _canonicalize(kept, commitment["min_weight"])
    checks["freeze_late_isolated"] = sorted(late) == sorted(
        evidence["late_record_ids"]
    )
    checks["freeze_superseded_tracked"] = sorted(superseded) == sorted(
        evidence["superseded_record_ids"]
    )

    # --- 步骤 2：重算承诺 ---
    input_digest = _sha(
        [
            commitment["domain"],
            watermark,
            [_record_tuple(r) for r in sorted(raw, key=lambda r: r["rid"])],
        ]
    )
    candidate_ids = tuple(sorted(e["event_id"] for e in events if e["eligible"]))
    body = [
        commitment["domain"],
        watermark,
        commitment["total_k"],
        commitment["min_weight"],
        dict(sorted(commitment["group_min"].items())),
        input_digest,
        list(candidate_ids),
        hashlib.sha256(seed).hexdigest(),
    ]
    recomputed_commitment_id = _sha(body)
    checks["commitment_id_recomputed"] = (
        recomputed_commitment_id == commitment["commitment_id"]
    )
    checks["seed_commitment_matches"] = (
        hashlib.sha256(seed).hexdigest() == commitment["seed_commitment"]
    )
    checks["candidate_set_matches_commitment"] = (
        list(candidate_ids) == commitment["candidate_ids"]
    )

    # --- 步骤 3：重算固定排序 ---
    rank_keys = []
    for eid in candidate_ids:
        digest = hmac.new(
            seed,
            _canon([commitment["hmac_label"], commitment["commitment_id"], eid]),
            hashlib.sha256,
        ).hexdigest()
        rank_keys.append((digest, eid))
    rank_keys.sort()
    rank_of = {eid: i for i, (_d, eid) in enumerate(rank_keys)}
    ordered = [eid for _d, eid in rank_keys]
    checks["rank_table_matches_state"] = (
        {k: rank_of[k] for k in sorted(rank_of)} == state["retained_rank_of"]
    )

    # --- 步骤 4：独立后缀 DP 字典序贪心 ---
    groups = tuple(sorted(commitment["group_min"]))
    group_min = commitment["group_min"]
    total_k = commitment["total_k"]
    groups_of = {
        e["event_id"]: frozenset(e["groups"])
        for e in events
        if e["eligible"]
    }
    independent = _independent_greedy(ordered, groups, group_min, total_k, groups_of)
    if roster["feasible"]:
        checks["roster_matches_independent_greedy"] = (
            independent["selected"] == roster["selected"]
        )
        checks["quota_minima_satisfied"] = independent["minima_satisfied"]
        checks["roster_size_equals_k"] = len(roster["selected"]) == total_k
        checks["group_counts_match"] = (
            independent["group_counts"] == roster["group_counts"]
        )
        checks["independent_reason_none"] = independent["infeasible_reason"] is None
    else:
        # 不可行名单：独立重算必须给出同一类冲突原因。
        checks["roster_conflict_codes"] = roster["conflict_codes"]
        checks["independent_infeasible_reason"] = independent["infeasible_reason"]
        checks["infeasibility_consistent"] = (
            independent["infeasible_reason"] in roster["conflict_codes"]
            or (
                independent["infeasible_reason"] == "minimum_quota_unreachable"
                and "empty_group_quota" in roster["conflict_codes"]
            )
        )

    # --- 步骤 5：小图全子集枚举对照 ---
    if len(ordered) <= 20:
        brute = _brute_force(ordered, groups, group_min, total_k, groups_of, rank_of)
        if roster["feasible"]:
            checks["bruteforce_lex_optimal_matches_roster"] = (
                brute["lex_optimal"] == roster["selected"]
            )
            checks["bruteforce_minimum_cover_size_matches"] = (
                brute["minimum_size"] == roster["minimum_cover_size"]
            )
            checks["bruteforce_minimum_cover_count_positive"] = (
                len(brute["minimum_covers"]) >= 1
            )
        else:
            checks["bruteforce_infeasible_reason_matches"] = (
                brute["infeasible_reason"] in roster["conflict_codes"]
                or (
                    brute["infeasible_reason"] == "minimum_quota_unreachable"
                    and "empty_group_quota" in roster["conflict_codes"]
                )
            )
    else:
        brute = None

    # --- 步骤 6：逐中选位证据核对 ---
    position_failures = []
    for pos, item in enumerate(evidence["per_position_evidence"]):
        eid = item["event_id"]
        expect_digest = hmac.new(
            seed,
            _canon([commitment["hmac_label"], commitment["commitment_id"], eid]),
            hashlib.sha256,
        ).hexdigest()
        if item["rank"] != rank_of[eid]:
            position_failures.append((pos, eid, "rank mismatch"))
        if item["rank_basis"]["hmac_sha256_hex"] != expect_digest:
            position_failures.append((pos, eid, "hmac mismatch"))
        if item["position"] != pos or roster["selected"][pos] != eid:
            position_failures.append((pos, eid, "position mismatch"))
    checks["per_position_evidence_valid"] = not position_failures
    checks["position_failures"] = position_failures

    # --- 汇总 ---
    boolean_checks = [v for k, v in checks.items() if isinstance(v, bool)]
    checks["all_checks_passed"] = all(boolean_checks)
    checks["independent_algorithm"] = "standalone suffix-DP greedy (stdlib only)"
    checks["bruteforce_available"] = brute is not None
    return checks


# ----------------------------------------------------------------------
# 以下为验算器自带的独立实现，与 offline_sampler 生产代码无共享。
# ----------------------------------------------------------------------

def _record_tuple(rec: dict) -> list:
    return [
        rec["rid"], rec["event_hint"], list(rec["groups"]), rec["weight"],
        rec["observed_at"], rec.get("dedup_revision", 0),
        rec.get("upstream_marker"), rec.get("payload", ""),
    ]


def _freeze(raw: list[dict], watermark: int):
    ordered = sorted(
        raw, key=lambda r: (r["observed_at"], r.get("dedup_revision", 0), r["rid"])
    )
    late = [r["rid"] for r in ordered if r["observed_at"] > watermark]
    on_time = [r for r in ordered if r["observed_at"] <= watermark]
    best: dict[tuple[str, int], dict] = {}
    superseded: list[str] = []
    for rec in on_time:
        key = (_source_key(rec), rec["observed_at"])
        cur = best.get(key)
        if cur is None:
            best[key] = rec
        elif (rec.get("dedup_revision", 0), rec["rid"]) > (
            cur.get("dedup_revision", 0), cur["rid"]
        ):
            superseded.append(cur["rid"])
            best[key] = rec
        else:
            superseded.append(rec["rid"])
    return list(best.values()), late, sorted(superseded)


def _source_key(rec: dict) -> str:
    if rec.get("upstream_marker"):
        return "marker:" + rec["upstream_marker"]
    return "event:" + rec["event_hint"]


def _canonicalize(kept: list[dict], min_weight: int) -> list[dict]:
    buckets: dict[str, list[dict]] = {}
    for rec in kept:
        buckets.setdefault(_source_key(rec), []).append(rec)
    out = []
    for source_key in sorted(buckets):
        members = sorted(buckets[source_key], key=lambda r: r["rid"])
        groups = frozenset(g for r in members for g in r["groups"])
        weight = max(r["weight"] for r in members)
        event_id = "E-" + _sha(["canonical-event", source_key])[:16]
        out.append(
            {
                "event_id": event_id,
                "source_key": source_key,
                "groups": groups,
                "weight": weight,
                "eligible": weight >= min_weight,
                "member_rids": [r["rid"] for r in members],
            }
        )
    return out


def _suffix_tables(ordered, groups, group_min, groups_of):
    states = list(product(*[range(group_min[g] + 1) for g in groups]))
    inf = len(ordered) + 1
    table = {s: (0 if all(v == 0 for v in s) else inf) for s in states}
    tables = [dict(table)]
    for eid in reversed(ordered):
        cover = tuple(1 if g in groups_of[eid] else 0 for g in groups)
        nxt = dict(table)
        for s in states:
            reduced = tuple(max(0, s[i] - cover[i]) for i in range(len(groups)))
            candidate = 1 + table[reduced]
            if candidate < nxt[s]:
                nxt[s] = candidate
        table = nxt
        tables.append(dict(table))
    tables.reverse()
    return tables


def _independent_greedy(ordered, groups, group_min, total_k, groups_of):
    inf = len(ordered) + 1
    tables = _suffix_tables(ordered, groups, group_min, groups_of)
    full_demand = tuple(group_min[g] for g in groups)
    min_needed = tables[0][full_demand]

    infeasible_reason = None
    if min_needed == inf:
        infeasible_reason = "minimum_quota_unreachable"
    elif min_needed > total_k:
        infeasible_reason = "independent_slots_exhausted"
    elif total_k > len(ordered):
        infeasible_reason = "insufficient_candidates"

    demand = [group_min[g] for g in groups]
    selected: list[str] = []
    slots = total_k
    for pos, eid in enumerate(ordered):
        tbl = tables[pos + 1]
        new_demand = [
            max(0, demand[i] - (1 if groups[i] in groups_of[eid] else 0))
            for i in range(len(groups))
        ]
        suffix_size = len(ordered) - pos - 1
        include_ok = tbl[tuple(new_demand)] <= slots - 1 <= suffix_size
        if include_ok:
            selected.append(eid)
            slots -= 1
            demand = new_demand
    counts = {g: 0 for g in groups}
    for eid in selected:
        for g in groups_of[eid]:
            if g in counts:
                counts[g] += 1
    minima_ok = all(counts[g] >= group_min[g] for g in groups)
    return {
        "selected": selected,
        "group_counts": dict(sorted(counts.items())),
        "minima_satisfied": minima_ok,
        "infeasible_reason": infeasible_reason,
    }


def _brute_force(ordered, groups, group_min, total_k, groups_of, rank_of):
    feasible_k: list[tuple[str, ...]] = []
    minimum_size = None
    minimum_covers: list[tuple[str, ...]] = []

    def ok(subset):
        counts = {g: 0 for g in groups}
        for eid in subset:
            for g in groups_of[eid]:
                if g in counts:
                    counts[g] += 1
        return all(counts[g] >= group_min[g] for g in groups)

    for size in range(len(ordered) + 1):
        hits = [c for c in combinations(ordered, size) if ok(c)]
        if hits and minimum_size is None:
            minimum_size = size
            minimum_covers = hits
        if size == total_k:
            feasible_k = hits
        # 必须扫完全部层级，K 名单可能晚于最小覆盖层出现。

    infeasible_reason = None
    if minimum_size is None:
        infeasible_reason = "minimum_quota_unreachable"
    elif minimum_size > total_k:
        infeasible_reason = "independent_slots_exhausted"
    elif total_k > len(ordered):
        infeasible_reason = "insufficient_candidates"

    lex_optimal = None
    best_vector = None
    for combo in feasible_k:
        vector = tuple(sorted(rank_of[eid] for eid in combo))
        if best_vector is None or vector < best_vector:
            best_vector = vector
            lex_optimal = list(combo)
    return {
        "minimum_size": minimum_size,
        "minimum_covers": [list(c) for c in minimum_covers],
        "lex_optimal": lex_optimal,
        "infeasible_reason": infeasible_reason,
    }
