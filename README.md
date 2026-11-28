# 安全整改抽检名单的可重现抽样

题面见 `task/PROMPT.txt`。本仓库用 **Windows Python 3.12 标准库**（无第三方依赖）
实现离线分层抽样器、可独立验算的中选证据与固定级别参考算法。

## 运行方式

```powershell
python -m unittest discover -s tests -v   # 单元测试（含 120 张随机小图枚举对照）
python run_demo.py                        # 全场景演示，产物写入 demo_output/
python verify_cli.py demo_output/large_sample   # 独立验算（可对任意持久化目录）
```

## 模块结构（`offline_sampler/`）

| 模块 | 职责 |
| --- | --- |
| `canonical.py` | 规范化 JSON（键排序、紧凑编码），同一逻辑对象必有同一字节与 SHA-256 |
| `model.py` | 报备记录、归并事件、名额约束、冲突证据等数据结构 |
| `dedup.py` | 水位冻结（迟到隔离、同刻晚更按修订号裁定）与同源归并（上游标记/事件标识） |
| `ordering.py` | 种子提前承诺（只落盘 SHA-256(seed)）与 HMAC-SHA256 承诺后固定排序 |
| `sampler.py` | 生产算法：后缀多重覆盖 DP 预言机 + 固定排序上的字典序最优贪心 |
| `reference.py` | 固定级别参考：小图全子集枚举（≤20 候选）与受影响组读取审计 `CountingStore` |
| `persist.py` | 名单/证据/状态量落盘与恢复，恢复前后名单逐字节比对 |
| `verifier.py` | **不导入本包任何模块**的独立验算器，仅用 hashlib/hmac/json/itertools 重放 |
| `pipeline.py` | 冻结→归并→承诺→排序→抽样的端到端编排 |

## 关键设计如何对应题面要求

- **重复报备不是独立工单**：共用 `upstream_marker`（或同事件标识）的报备归并为一个
  `CanonicalEvent`；同一主事件可属多个法规组，但名单中只计一次中选。
- **迟到数据不能替换冻结名单**：`observed_at > watermark` 一律隔离；同水位的去重字段
  晚更按 `dedup_revision` 裁定，全过程与输入顺序无关（测试覆盖乱序一致）。
- **全局最小排序向量而非分组拼接**：先承诺种子与候选集合，再以
  `HMAC-SHA256(seed, [标签, commitment_id, event_id])` 建立全序；贪心在每个名次上
  “能收则收”，可行性问后缀覆盖 DP，保证选出的名次向量在全部可行 K 名单中字典序最小。
- **所有组最低名额同时满足**：DP 状态是各组需求向量（Π(min_g+1) 个状态），
  联合求解；冲突给出 `empty_group_quota` / `minimum_quota_unreachable` /
  `independent_slots_exhausted`（抽空独立名额）/ `insufficient_candidates` 证据。
- **多方案同时最优**：参考枚举列出全部同基数最小覆盖，再由固定排序裁决唯一字典序最优。
- **可独立验算**：每个中选位证据含 HMAC 输入与摘要、名次、归并成员、入选原因
  （core 保名额 / backfill 回填）；`verifier.py` 独立重写冻结、归并、承诺、排序、
  DP 贪心，小图另做全子集枚举逐项核对。
- **受影响组审计**：批量中选/排除决策经 `CountingStore` 计数，验证每个决策只读取
  该事件覆盖的法规组，并给出零读取组清单。
- **持久化状态量**：`state.json` 显式列出保留项（承诺、名次表、组计数、core/backfill
  标签、迟到/晚更痕迹）与刻意不保留项（到达顺序、DP 中间表、被覆盖正文）。

## 演示场景（`run_demo.py` → `demo_output/`）

`case1_multi_group` 多组重复与标记归并；`case2_empty_group` 整组为空；
`case3_zero_weight` 权重为零排除；`case4_backfill` 剩余名额回填；
`caseA_exhausted` 抽空独立名额；`caseB_optima` 多个最小覆盖同时最优；
`caseC_late` 同刻晚更与迟到隔离；`large_sample` 260 条报备大样本全链路。
