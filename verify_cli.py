"""独立验算命令行入口。

用法::

    python verify_cli.py demo_output/large_sample
    python verify_cli.py demo_output/case1_multi_group demo_output/caseC_late

仅依赖标准库与持久化目录中的文件，重放冻结、归并、承诺、固定排序、
后缀 DP 字典序贪心（小图另做全子集枚举），全部检查通过时退出码为 0。
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from offline_sampler.canonical import canonical_json
from offline_sampler.verifier import verify_directory


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("用法: python verify_cli.py <持久化目录> [更多目录...]", file=sys.stderr)
        return 2

    overall_ok = True
    for raw in argv[1:]:
        directory = Path(raw)
        if not directory.is_dir():
            print(f"[跳过] 目录不存在: {directory}", file=sys.stderr)
            overall_ok = False
            continue
        report = verify_directory(directory)
        print(f"=== {directory} ===")
        print(canonical_json(report))
        overall_ok = overall_ok and bool(report["all_checks_passed"])
    return 0 if overall_ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
