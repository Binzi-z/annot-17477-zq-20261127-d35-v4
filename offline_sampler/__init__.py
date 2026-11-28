"""可重现离线分层抽样器（仅使用 Windows Python 3.12 标准库）。

模块划分
--------
canonical : 规范化 JSON、哈希、字典序向量比较等纯工具
model     : 记录、归并后事件、名额配置、承诺值等数据结构
dedup     : 水位冻结与按上游标记/事件标识的同源归并
ordering  : 种子承诺与承诺后固定排序（HMAC-SHA256）
sampler   : 约束下选全局最小排序向量的生产算法与最小名额冲突证据
reference : 固定级别参考算法（小图全子集枚举）与受影响组审计
persist   : 名单/状态快照持久化与恢复
verifier  : 不依赖本包实现的独立验算器
"""

__all__ = [
    "canonical",
    "model",
    "dedup",
    "ordering",
    "sampler",
    "reference",
    "persist",
    "verifier",
]
