# ============================================================
#  ESK  ·  Calmgh06
#  Electronic Software Kit  |  MQL4/MQL5 (EX4/EX5) 取证
# ============================================================
"""mql_entropy.py —— 熵与加壳/加密的启发式判定（纯标准库）

已实现
------
* shannon(data)          : 香农熵，返回 0..8 的浮点；空输入返回 0.0
* analyze(data, block)   : 整体熵 + 分块熵扫描 + 高/低熵块计数 + 加壳嫌疑与等级
* section_entropies(...) : 按段表 [{"name","offset","size"}] 逐段算熵（缺键容错）

不实现
------
* 不判定具体是哪种壳 / 哪种加密算法（那是 D 组同事的活儿）
* 不做任何解密 / 脱壳 / 反混淆，只给"像不像被处理过"的统计信号
* 阈值只做经验性分档，不针对任何具体样本做标定

判定规则（经验值，可配）
------------------------
模块级常量 DEFAULT_* 是可调的阈值。规则：

* packed_suspect = (整体熵 > DEFAULT_HIGH_ENTROPY 且 高熵块占比 > DEFAULT_HIGH_BLOCK_RATIO)
* level:
    - "high"   : 上述 packed_suspect 成立
    - "medium" : 整体熵 > DEFAULT_HIGH_ENTROPY 但高熵块占比不足；
                 或 DEFAULT_MEDIUM_ENTROPY <= 整体熵 <= DEFAULT_HIGH_ENTROPY；
                 或高熵块占比 >= DEFAULT_MEDIUM_BLOCK_RATIO（局部大面积高熵，
                 例如半明文半压缩/加密，整体熵被拉低但仍有明显处理痕迹）
    - "low"    : 其余

高熵块定义：块熵 >= DEFAULT_BLOCK_HIGH
低熵块定义：块熵 <= DEFAULT_BLOCK_LOW

>> 注意：以上阈值全部是经验值，非样本标定。真实取舍请结合具体家族 / 编译器 / 加壳器再调。
"""

from __future__ import annotations

import math
import struct

__all__ = [
    "shannon",
    "analyze",
    "section_entropies",
    "DEFAULT_BLOCK",
    "DEFAULT_HIGH_ENTROPY",
    "DEFAULT_MEDIUM_ENTROPY",
    "DEFAULT_HIGH_BLOCK_RATIO",
    "DEFAULT_MEDIUM_BLOCK_RATIO",
    "DEFAULT_BLOCK_HIGH",
    "DEFAULT_BLOCK_LOW",
]

# ---------------------------------------------------------------------------
# 可配阈值（全部为经验值，未做样本标定）
# ---------------------------------------------------------------------------
DEFAULT_BLOCK = 4096              # 分块大小（字节）
DEFAULT_HIGH_ENTROPY = 7.5        # 整体"高熵"阈值（0..8）
DEFAULT_MEDIUM_ENTROPY = 7.0      # 整体"中熵"下界
DEFAULT_HIGH_BLOCK_RATIO = 0.60   # 高熵块占比阈值（packed_suspect 用）
DEFAULT_MEDIUM_BLOCK_RATIO = 0.30  # 高熵块占比达到此值时至少判中危（局部高熵）
DEFAULT_BLOCK_HIGH = 7.0          # 单块判为"高熵块"的下界
DEFAULT_BLOCK_LOW = 2.0           # 单块判为"低熵块"的上界


# ---------------------------------------------------------------------------
# 核心：香农熵
# ---------------------------------------------------------------------------
def shannon(data: bytes) -> float:
    """计算字节序列的香农熵，范围 0..8；空输入返回 0.0。

    以 256 个符号（字节）为字母表，H = -Σ p_i·log2(p_i)。
    """
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return ent


# ---------------------------------------------------------------------------
# 分块分析 + 加壳/加密嫌疑判定
# ---------------------------------------------------------------------------
def analyze(data: bytes, block: int = DEFAULT_BLOCK) -> dict:
    """对数据做整体 + 分块的熵分析，给出加壳/加密的启发式结论。

    返回固定键的字典：
        {"size", "entropy", "blocks", "high_entropy_blocks",
         "low_entropy_blocks", "packed_suspect", "level", "reasons", "notes"}

    blocks 每项为 {"offset","size","entropy"}；末块可能短于 block。
    """
    if block is None or block <= 0:
        block = DEFAULT_BLOCK

    n = len(data)
    overall = shannon(data)

    blocks = []
    high = 0
    low = 0
    if n:
        for off in range(0, n, block):
            chunk = data[off:off + block]
            e = shannon(chunk)
            blocks.append({"offset": off, "size": len(chunk), "entropy": e})
            if e >= DEFAULT_BLOCK_HIGH:
                high += 1
            elif e <= DEFAULT_BLOCK_LOW:
                low += 1

    total_blocks = len(blocks)
    high_ratio = (high / total_blocks) if total_blocks else 0.0

    packed = (overall > DEFAULT_HIGH_ENTROPY) and (high_ratio > DEFAULT_HIGH_BLOCK_RATIO)
    medium_by_ratio = high_ratio >= DEFAULT_MEDIUM_BLOCK_RATIO

    if packed:
        level = "high"
    elif (overall > DEFAULT_HIGH_ENTROPY
          or overall >= DEFAULT_MEDIUM_ENTROPY
          or medium_by_ratio):
        level = "medium"
    else:
        level = "low"

    # ---- 说明性 reasons ----
    reasons = []
    if overall > DEFAULT_HIGH_ENTROPY:
        reasons.append("整体熵 %.3f > 高阈值 %.2f" % (overall, DEFAULT_HIGH_ENTROPY))
    elif overall >= DEFAULT_MEDIUM_ENTROPY:
        reasons.append("整体熵 %.3f 落在中熵区间 [%.2f, %.2f]"
                       % (overall, DEFAULT_MEDIUM_ENTROPY, DEFAULT_HIGH_ENTROPY))
    else:
        reasons.append("整体熵 %.3f < 中熵下界 %.2f" % (overall, DEFAULT_MEDIUM_ENTROPY))

    if total_blocks:
        reasons.append("高熵块 %d/%d，占比 %.1f%%（阈值 %.0f%%）"
                       % (high, total_blocks, high_ratio * 100.0,
                          DEFAULT_HIGH_BLOCK_RATIO * 100.0))
        if low:
            reasons.append("低熵块 %d/%d（块熵 <= %.2f）" % (low, total_blocks, DEFAULT_BLOCK_LOW))

    if packed:
        reasons.append("整体高熵且高熵块占比超阈值 → 疑似加壳/加密")
    elif level == "medium":
        if medium_by_ratio and overall < DEFAULT_MEDIUM_ENTROPY:
            reasons.append("高熵块占比 %.1f%% >= %.0f%% → 局部大面积高熵，中等可疑"
                           % (high_ratio * 100.0, DEFAULT_MEDIUM_BLOCK_RATIO * 100.0))
        else:
            reasons.append("存在高熵特征但未同时满足整体高熵 + 高熵块占比 → 中等可疑")

    # ---- notes：上下文 / 免责 ----
    notes = [
        "阈值均为经验值，未针对任何具体样本标定",
        "块大小 %d B，共 %d 块" % (block, total_blocks),
        "高熵块下界 %.2f，低熵块上界 %.2f" % (DEFAULT_BLOCK_HIGH, DEFAULT_BLOCK_LOW),
        "仅给统计信号，不识别具体壳/加密算法，也不解密",
    ]
    if not n:
        notes.append("输入为空，熵按 0.0 处理")

    return {
        "size": n,
        "entropy": overall,
        "blocks": blocks,
        "high_entropy_blocks": high,
        "low_entropy_blocks": low,
        "packed_suspect": packed,
        "level": level,
        "reasons": reasons,
        "notes": notes,
    }


# ---------------------------------------------------------------------------
# 按段表逐段算熵
# ---------------------------------------------------------------------------
def section_entropies(data: bytes, segments) -> list:
    """给定段表 [{"name","offset","size"}] 逐段算熵。

    - name 缺省 "?"；offset 缺省 0；size 缺省 = len(data) - offset。
    - 越界自动夹取；任何非法值按 0 容错，不抛异常。
    返回 [{"name","offset","size","entropy"}, ...]。
    """
    out = []
    n = len(data)
    for seg in segments or []:
        if not isinstance(seg, dict):
            seg = {}
        name = seg.get("name", "?")

        try:
            off = int(seg.get("offset", 0))
        except (TypeError, ValueError):
            off = 0

        if "size" in seg and seg["size"] is not None:
            try:
                size = int(seg["size"])
            except (TypeError, ValueError):
                size = 0
        else:
            # 缺 size：回退到从 offset 到末尾
            size = max(0, n - off)

        start = max(0, min(off, n))
        end = max(start, min(off + max(0, size), n))
        chunk = data[start:end] if end > start else b""

        out.append({
            "name": name,
            "offset": off,
            "size": size,
            "entropy": shannon(chunk),
        })
    return out


# ---------------------------------------------------------------------------
# 自检
# ---------------------------------------------------------------------------
def _lcg_bytes(n: int, seed: int = 0x2545F491) -> bytes:
    """确定性伪随机字节（纯 stdlib，便于自检可复现）。"""
    out = bytearray()
    x = seed & 0xFFFFFFFF
    while len(out) < n:
        x = (1664525 * x + 1013904223) & 0xFFFFFFFF
        out += struct.pack("<I", x)
    return bytes(out[:n])


def _selfcheck() -> int:
    results = []

    def rec(name, ok, detail=""):
        results.append(bool(ok))
        print(("PASS" if ok else "FAIL") + " - " + name
              + ("" if not detail else "  | " + detail))

    # 1) 全零 64KB → 熵 == 0.0
    z = b"\x00" * (64 * 1024)
    ez = shannon(z)
    rec("1 全零 64KB 熵 == 0.0", ez == 0.0, "e=%r" % ez)

    # 2) bytes(range(256))*256 → 熵 ≈ 8.0
    e8 = shannon(bytes(range(256)) * 256)
    rec("2 均匀 256 符号 熵 ≈ 8.0", abs(e8 - 8.0) < 1e-6, "e=%.9f" % e8)

    # 3) 重复文本 → 熵 < 3.0
    et = shannon(b"hello world " * 10000)
    rec("3 重复文本 熵 < 3.0", et < 3.0, "e=%.4f" % et)

    # 4) 混合（半零 + 半随机）→ level 至少 medium，两种块都识别
    mixed = b"\x00" * (32 * 1024) + _lcg_bytes(32 * 1024)
    am = analyze(mixed)
    has_high_block = any(b["entropy"] >= DEFAULT_BLOCK_HIGH for b in am["blocks"])
    has_low_block = any(b["entropy"] <= DEFAULT_BLOCK_LOW for b in am["blocks"])
    rec("4 混合数据 level≥medium 且高/低块均识别",
        am["level"] in ("medium", "high")
        and am["high_entropy_blocks"] > 0
        and am["low_entropy_blocks"] > 0
        and has_high_block and has_low_block,
        "level=%s high=%d low=%d" % (am["level"],
                                     am["high_entropy_blocks"],
                                     am["low_entropy_blocks"]))

    # 5) 空 b"" → entropy 0.0 且不抛
    ae = analyze(b"")
    rec("5 空输入 熵 0.0 且不抛",
        shannon(b"") == 0.0 and ae["entropy"] == 0.0
        and ae["blocks"] == [] and ae["level"] == "low",
        "level=%s blocks=%d" % (ae["level"], len(ae["blocks"])))

    # 6) 1 字节 → 熵 0.0
    e1 = shannon(b"\x00")
    rec("6 单字节 熵 0.0", e1 == 0.0, "e=%r" % e1)

    # 7) section_entropies 两段（零 / 随机）熵显著不同；缺 size 不崩
    seg_data = b"\x00" * 8192 + _lcg_bytes(8192)
    segs = [
        {"name": "zero", "offset": 0, "size": 8192},
        {"name": "rand", "offset": 8192, "size": 8192},
    ]
    se = section_entropies(seg_data, segs)
    ok7 = (len(se) == 2
           and se[0]["entropy"] < 0.01
           and se[1]["entropy"] > 7.0
           and (se[1]["entropy"] - se[0]["entropy"]) > 6.0)
    # 缺 size 键容错（缺 offset 也顺带覆盖）
    try:
        se2 = section_entropies(seg_data, [{"name": "nokeysize", "offset": 0},
                                           {"name": "empty"}])
        ok7 = ok7 and isinstance(se2, list) and len(se2) == 2
    except Exception as exc:  # noqa: BLE001
        ok7 = False
        print("   section_entropies 缺键异常:", exc)
    rec("7 section_entropies 两段熵显著不同 + 缺 size 不崩", ok7,
        "zero=%.4f rand=%.4f" % (se[0]["entropy"], se[1]["entropy"]))

    # 8) 阈值边界：刚好 7.5 上下两侧 → level 符合规则
    #    range(170) 均匀 → log2(170)=7.409 < 7.5 → medium
    #    range(200) 均匀 → log2(200)=7.644 > 7.5 → high(packed)
    A = bytes(range(170)) * 1000
    B = bytes(range(200)) * 1000
    eA, eB = shannon(A), shannon(B)
    aa, ab = analyze(A), analyze(B)
    ok8 = (eA < DEFAULT_HIGH_ENTROPY and eB > DEFAULT_HIGH_ENTROPY
           and aa["level"] == "medium" and aa["packed_suspect"] is False
           and ab["level"] == "high" and ab["packed_suspect"] is True)
    rec("8 阈值边界 7.5 上下 level 判定符合规则", ok8,
        "eA=%.4f(%s) eB=%.4f(%s)" % (eA, aa["level"], eB, ab["level"]))

    passed = sum(results)
    total = len(results)
    print("-" * 48)
    if passed == total:
        print("自检 %d 项通过" % total)
        return 0
    print("自检 %d/%d 项通过" % (passed, total))
    return 1


if __name__ == "__main__":
    import sys
    sys.exit(_selfcheck())
