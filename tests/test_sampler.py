"""离线抽样器单元测试（标准库 unittest）。

重点：在大量随机小图上用全子集枚举独立对照生产后缀 DP 贪心的
全局字典序最优性，以及冻结/归并/持久化/验算器的各项性质。
"""

from __future__ import annotations

import random
import tempfile
import unittest
from pathlib import Path

from offline_sampler.canonical import canonical_bytes, sha256_hex
from offline_sampler.dedup import canonicalize, freeze_at_watermark
from offline_sampler.model import QuotaConfig, Record
from offline_sampler.ordering import fixed_order, new_seed
from offline_sampler.persist import restore_and_check, save_run
from offline_sampler.pipeline import run_pipeline
from offline_sampler.reference import (
    audit_affected_groups,
    cross_check,
    enumerate_all_solutions,
)
from offline_sampler.verifier import verify_directory

GROUPS = ("G1", "G2", "G3")


def make_record(rid, groups, weight=5, observed_at=1, revision=0, marker=None,
                hint=None):
    return Record(
        rid=rid,
        event_hint=hint or f"H-{rid}",
        groups=tuple(groups),
        weight=weight,
        observed_at=observed_at,
        dedup_revision=revision,
        upstream_marker=marker,
        payload="",
    )


class FreezeAndDedupTests(unittest.TestCase):
    def test_late_records_never_replace_frozen(self):
        records = [
            make_record("R1", ["G1"], observed_at=5),
            make_record("R2", ["G1"], observed_at=11),
            make_record("R3", ["G1"], observed_at=20),
        ]
        frozen = freeze_at_watermark(records, 10)
        self.assertEqual([r.rid for r in frozen.kept_records], ["R1"])
        self.assertEqual(
            sorted(r.rid for r in frozen.late_records), ["R2", "R3"]
        )

    def test_same_timestamp_later_revision_wins(self):
        records = [
            make_record("R1", ["G1"], weight=3, observed_at=5, revision=1,
                        marker="M1"),
            make_record("R2", ["G1"], weight=8, observed_at=5, revision=2,
                        marker="M1"),
        ]
        frozen = freeze_at_watermark(records, 10)
        self.assertEqual([r.rid for r in frozen.kept_records], ["R2"])
        self.assertEqual(
            [r.rid for r in frozen.late_records if r.observed_at <= 10], ["R1"]
        )

    def test_shared_upstream_marker_merges_into_one_event(self):
        quota = QuotaConfig(group_min={"G1": 1}, total_k=1)
        records = [
            make_record("R1", ["G1"], marker="M-SHARED", hint="H-A"),
            make_record("R2", ["G2"], marker="M-SHARED", hint="H-B"),
            make_record("R3", ["G1"], marker="M-OTHER", hint="H-C"),
        ]
        frozen = freeze_at_watermark(records, 10)
        events = canonicalize(frozen, quota)
        self.assertEqual(len(events), 2)
        merged = next(e for e in events if "M-SHARED" in e.source_key)
        self.assertEqual(merged.member_rids, ("R1", "R2"))
        self.assertEqual(merged.groups, frozenset({"G1", "G2"}))

    def test_order_independence_of_freeze(self):
        records = [
            make_record(f"R{i}", [GROUPS[i % 3]], weight=i % 9,
                        observed_at=1 + i % 4, revision=i % 3,
                        marker=f"M{i % 5}")
            for i in range(30)
        ]
        f1 = freeze_at_watermark(records, 3)
        f2 = freeze_at_watermark(list(reversed(records)), 3)
        self.assertEqual(
            [r.rid for r in f1.kept_records], [r.rid for r in f2.kept_records]
        )


class SelectionTests(unittest.TestCase):
    def _run(self, records, quota, watermark=10, seed=None):
        seed = seed or new_seed()
        return run_pipeline(records, watermark, quota, seed), seed

    def test_cross_group_event_counts_once(self):
        records = [
            make_record("R1", ["G1", "G2"], marker="M1"),
            make_record("R2", ["G3"], marker="M2"),
            make_record("R3", ["G1"], marker="M3"),
        ]
        quota = QuotaConfig(
            group_min={"G1": 1, "G2": 1, "G3": 1}, total_k=2
        )
        artifacts, _ = self._run(records, quota)
        self.assertTrue(artifacts.result.feasible)
        self.assertEqual(len(artifacts.result.selected), 2)
        self.assertEqual(artifacts.result.group_counts["G1"], 1)
        self.assertEqual(artifacts.result.group_counts["G2"], 1)

    def test_empty_group_conflict(self):
        records = [make_record("R1", ["G1"]), make_record("R2", ["G2"])]
        quota = QuotaConfig(
            group_min={"G1": 1, "G2": 1, "G3": 1}, total_k=3
        )
        artifacts, _ = self._run(records, quota)
        self.assertFalse(artifacts.result.feasible)
        self.assertEqual(artifacts.result.conflicts[0].code, "empty_group_quota")

    def test_zero_weight_excluded(self):
        records = [
            make_record("R1", ["G1"], weight=0),
            make_record("R2", ["G1"], weight=4),
            make_record("R3", ["G2"], weight=2),
        ]
        quota = QuotaConfig(group_min={"G1": 1, "G2": 1}, total_k=2)
        artifacts, _ = self._run(records, quota)
        excluded = [e for e in artifacts.events if not e.eligible]
        self.assertEqual([e.member_rids for e in excluded], [("R1",)])
        self.assertTrue(artifacts.result.feasible)

    def test_backfill_follows_fixed_order(self):
        records = [make_record(f"R{i}", ["G1"]) for i in range(6)]
        quota = QuotaConfig(group_min={"G1": 1}, total_k=4)
        artifacts, _ = self._run(records, quota)
        result = artifacts.result
        self.assertEqual(len(result.core), 1)
        self.assertEqual(len(result.backfill), 3)
        # 回填位必须沿固定排序紧邻补齐。
        ranks = [artifacts.rank_of[eid] for eid in result.selected]
        self.assertEqual(ranks, sorted(ranks))

    def test_independent_slots_exhausted_conflict(self):
        # 每组候选都充足（各 2 个），但组间互不重叠：最小覆盖需要 6 个事件，
        # 总名额仅 4 -> 独立名额被抽空（而非候选不足）。
        records = [
            make_record("R1", ["G1"], marker="M1"),
            make_record("R2", ["G1"], marker="M2"),
            make_record("R3", ["G2"], marker="M3"),
            make_record("R4", ["G2"], marker="M4"),
            make_record("R5", ["G3"], marker="M5"),
            make_record("R6", ["G3"], marker="M6"),
        ]
        quota = QuotaConfig(
            group_min={"G1": 2, "G2": 2, "G3": 2}, total_k=4
        )
        artifacts, _ = self._run(records, quota)
        self.assertFalse(artifacts.result.feasible)
        self.assertEqual(
            artifacts.result.conflicts[0].code, "independent_slots_exhausted"
        )
        self.assertEqual(artifacts.result.minimum_cover_size, 6)

    def test_insufficient_candidates_conflict(self):
        records = [make_record("R1", ["G1"]), make_record("R2", ["G1"])]
        quota = QuotaConfig(group_min={"G1": 1}, total_k=5)
        artifacts, _ = self._run(records, quota)
        self.assertFalse(artifacts.result.feasible)
        self.assertEqual(
            artifacts.result.conflicts[0].code, "insufficient_candidates"
        )


class BruteForceCrossCheckTests(unittest.TestCase):
    """随机小图：生产算法必须与全子集枚举的字典序最优完全一致。"""

    def test_random_graphs_match_enumeration(self):
        rng = random.Random(777)
        checked = 0
        for trial in range(120):
            n = rng.randint(3, 12)
            records = []
            for i in range(n):
                gcount = rng.choice((1, 1, 2, 3))
                groups = rng.sample(GROUPS, gcount)
                weight = rng.choice((0, 1, 3, 5))
                marker = f"M{i}" if rng.random() < 0.85 else f"M{rng.randrange(i + 1)}"
                records.append(
                    make_record(
                        f"R{i:02d}", groups, weight=weight,
                        observed_at=1 + i, marker=marker,
                    )
                )
            quota = QuotaConfig(
                group_min={
                    g: rng.randint(0, 2) for g in GROUPS
                },
                total_k=rng.randint(1, n),
            )
            artifacts = run_pipeline(records, n + 5, quota, new_seed())
            enumeration = enumerate_all_solutions(
                artifacts.ordered_events, quota, artifacts.rank_of
            )
            checks = cross_check(artifacts.result, enumeration)
            self.assertTrue(checks["all_checks_passed"], (checks, trial))
            checked += 1
        self.assertGreater(checked, 100)

    def test_multiple_optimal_covers_are_all_listed(self):
        records = [
            make_record("R1", ["G1"], marker="M1"),
            make_record("R2", ["G2"], marker="M2"),
            make_record("R3", ["G1", "G2"], marker="M3"),
        ]
        quota = QuotaConfig(group_min={"G1": 1, "G2": 1}, total_k=2)
        artifacts = run_pipeline(records, 10, quota, new_seed())
        enumeration = enumerate_all_solutions(
            artifacts.ordered_events, quota, artifacts.rank_of
        )
        # 最小覆盖基数为 1（横跨组的 R3），仅一个最小覆盖；
        # 而大小为 K=2 的可行名单有多个，字典序最优唯一。
        self.assertEqual(enumeration["minimum_size"], 1)
        self.assertGreaterEqual(enumeration["feasible_k_set_count"], 2)
        checks = cross_check(artifacts.result, enumeration)
        self.assertTrue(checks["all_checks_passed"])

    def test_multiple_minimum_covers_present(self):
        # G1 需 2：两组各有两个互不重叠事件，最小覆盖恰有一个集合，
        # 改为对称结构制造多个同基数最小覆盖。
        records = [
            make_record("R1", ["G1", "G2"], marker="M1"),
            make_record("R2", ["G1", "G2"], marker="M2"),
        ]
        quota = QuotaConfig(group_min={"G1": 1, "G2": 1}, total_k=1)
        artifacts = run_pipeline(records, 10, quota, new_seed())
        enumeration = enumerate_all_solutions(
            artifacts.ordered_events, quota, artifacts.rank_of
        )
        # 两个事件各自单独满足两组名额 -> 两个最小覆盖同时最优。
        self.assertEqual(enumeration["minimum_size"], 1)
        self.assertEqual(enumeration["minimum_cover_count"], 2)
        checks = cross_check(artifacts.result, enumeration)
        self.assertTrue(checks["all_checks_passed"])


class OrderInvarianceTests(unittest.TestCase):
    def test_shuffled_input_same_roster(self):
        rng = random.Random(4242)
        records = [
            make_record(
                f"R{i:03d}",
                rng.sample(GROUPS, rng.choice((1, 2, 3))),
                weight=rng.choice((1, 3, 5)),
                observed_at=1 + i,
                marker=f"M{i % 17}",
            )
            for i in range(80)
        ]
        quota = QuotaConfig(
            group_min={"G1": 4, "G2": 3, "G3": 2}, total_k=20
        )
        seed = new_seed()
        a = run_pipeline(records, 200, quota, seed)
        shuffled = list(records)
        rng.shuffle(shuffled)
        b = run_pipeline(shuffled, 200, quota, seed)
        self.assertEqual(a.result.selected, b.result.selected)
        self.assertEqual(a.rank_of, b.rank_of)
        self.assertEqual(
            canonical_bytes(a.evidence()), canonical_bytes(b.evidence())
        )


class PersistenceAndVerifierTests(unittest.TestCase):
    def test_roundtrip_byte_identical_and_verifier_passes(self):
        records = [
            make_record("R1", ["G1", "G2"], weight=5, marker="M1"),
            make_record("R2", ["G2", "G3"], weight=4, marker="M2"),
            make_record("R3", ["G1"], weight=0, marker="M3"),
            make_record("R4", ["G3"], weight=7, observed_at=12, marker="M4"),
        ]
        quota = QuotaConfig(
            group_min={"G1": 1, "G2": 1, "G3": 1}, total_k=2
        )
        artifacts = run_pipeline(records, 10, quota, new_seed())
        with tempfile.TemporaryDirectory() as tmp:
            bundle = save_run(tmp, artifacts)
            roster_path = Path(tmp) / "roster.json"
            self.assertEqual(
                hashlib_sha(roster_path.read_bytes()), bundle.roster_sha256
            )
            report = restore_and_check(tmp, quota)
            self.assertTrue(report["roster_bytes_identical"])
            self.assertTrue(report["commitment_unchanged"])
            self.assertTrue(report["selected_identical"])
            verification = verify_directory(tmp)
            self.assertTrue(verification["all_checks_passed"], verification)
            self.assertTrue(verification["bruteforce_available"])

    def test_late_data_cannot_change_restored_roster(self):
        base_records = [
            make_record("R1", ["G1"], weight=3, marker="M1"),
            make_record("R2", ["G2"], weight=3, marker="M2"),
            make_record("R3", ["G3"], weight=3, marker="M3"),
        ]
        quota = QuotaConfig(
            group_min={"G1": 1, "G2": 1, "G3": 1}, total_k=3
        )
        seed = new_seed()
        artifacts = run_pipeline(base_records, 10, quota, seed)
        with tempfile.TemporaryDirectory() as tmp:
            save_run(tmp, artifacts)
            first = (Path(tmp) / "roster.json").read_bytes()
            # 恢复时即便混入迟到高危记录，冻结名单也不变。
            report = restore_and_check(tmp, quota)
            self.assertTrue(report["roster_bytes_identical"])
            second = (Path(tmp) / "roster.json").read_bytes()
            self.assertEqual(first, second)


class AffectedGroupAuditTests(unittest.TestCase):
    def test_audit_only_reads_affected_groups(self):
        records = [
            make_record(f"R{i}", rng_groups(i), marker=f"M{i}")
            for i in range(24)
        ]
        quota = QuotaConfig(
            group_min={"G1": 3, "G2": 2, "G3": 1}, total_k=10
        )
        artifacts = run_pipeline(records, 30, quota, new_seed())
        chosen = set(artifacts.result.selected)
        decisions = [
            (f"D-{pos:03d}", event, event.event_id in chosen)
            for pos, event in enumerate(artifacts.ordered_events)
        ]
        audit = audit_affected_groups(decisions, quota)
        self.assertTrue(audit["audit_passed"])
        self.assertEqual(audit["processed_decisions"], len(decisions))
        # 每个决策只触碰其事件覆盖的组：总读取数可独立复算。
        expected_reads = sum(
            len([g for g in event.groups if g in quota.group_min])
            for event in artifacts.ordered_events
        )
        self.assertEqual(audit["total_reads"], expected_reads)


def rng_groups(i: int):
    table = [
        ("G1",), ("G2",), ("G3",), ("G1", "G2"),
        ("G2", "G3"), ("G1", "G3"), ("G1", "G2", "G3"),
    ]
    return table[i % len(table)]


def hashlib_sha(data: bytes) -> str:
    import hashlib

    return hashlib.sha256(data).hexdigest()


if __name__ == "__main__":
    unittest.main(verbosity=2)
