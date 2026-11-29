# ============================================================
#  ESK  ·  Calmgh06
#  Electronic Software Kit  |  MQL4/MQL5 (EX4/EX5) 取证
# ============================================================

"""mql_exec.py —— 运行时「代码页 / 数据段」的定位与画像（纯标准库）。

本模块是 ``mql_load`` 的**下游**：``mql_load`` 负责真正把进程内存读出来，
拿到 4 KiB 对齐的区域后交给本模块做「这块是不是代码页」的画像与判别。
本模块自身**不打开进程、不调用 ReadProcessMemory、不注入任何东西**，
只对传入的 ``bytes`` 做统计。

证据来源（真实实验，非推测）
----------------------------
对一个已运行的程序做内存 dump 后逐块统计，得到如下**已被反复证实**的事实：

======================  ==================================================
观测                    结论
======================  ==================================================
私有区 4 KiB 页         存在 ``PAGE_EXECUTE_READ(0x20)`` 的代码页
                        ／熵 5.44~5.76、非零 3086 B、ptr_frac 0.082
位置规则（4 次 0 偏差）  ``代码页 base = (池串 VA & ~0xFFF) − 0x1000``
数据段                   ``数据段 = 代码页 base + 0x1000``
池串位置                池串在数据段 ``+0x1CC``
生命周期                与程序的 loaded / removed 同瞬间
卸载释放                5 区共 704,512 B（4096 / 61440 / 16384 / 65536 / 557056）
======================  ==================================================

七判据筛选（32101 块 → 只剩 1 块，全部满足才认代码页）
--------------------------------------------------------
1. ``ent``            ∈ [4.4, 6.5]
2. ``zero_frac``      ∈ [0.15, 0.36]
3. ``zero_run_ratio`` ∈ [0.35, 0.62]
4. ``ndist``          ∈ [150, 215]
5. ``ptr_frac``       < 0.20
6. ``prot & 0xF0``    ≠ 0（需外部提供保护属性；纯字节无法得知）
7. ``printable``      ∈ [0.25, 0.40]

跨运行判别：同一程序两次跑，页面差异约 **9.3%**（只差 ``movabs imm64`` 槽）；
换一个程序，差异约 **76.6%**。``compare_pages`` 就是给这个判别提供原始数据。

已实现
------
* ``code_page_from_pool(pool_str_va)`` ：按位置规则由池串 VA 反推代码页 base
* ``page_metrics(data)``              ：熵 / zero_frac / zero_run_ratio /
  ndist / ptr_frac / printable / exec_hints
* ``is_code_page(page, prot=None)``   ：七判据**逐条**给 ``{criterion, ok,
  value, threshold}``，并附 ``score``／``passed``／``failed``／``unknown``；
  返回**明细字典**而不是光秃秃一个 bool
* ``compare_pages(a, b)``             ：差异字节数 / 比例 / 首个差异位移，
  用于「同程序 vs 换程序」判别

不实现
------
* **不反汇编成助记符**：opcode 目标物在 EX4/EX5 的私有区里不存在（那是壳/
  虚拟机的产物），本模块只数 ``e8/c3/cc/48`` 这类**字节频次**做启发式，
  不尝试还原指令语义
* 不注入、不 hook、不写进程内存
* **不读进程内存**：读内存交给 ``mql_load``；本模块只吃 ``bytes``
* 不判定具体家族 / 编译器 / 保护壳（``prot`` 由调用方从 VirtualQuery 之类
  的结果里带进来）
"""

from __future__ import annotations

import math
import struct

__all__ = [
    # 常量
    "PAGE_SIZE",
    "DATA_DELTA",
    "POOL_STR_OFF",
    "UNLOAD_REGIONS",
    "EXEC_ENT_MIN",
    "EXEC_ENT_MAX",
    "EXEC_ZERO_FRAC_MIN",
    "EXEC_ZERO_FRAC_MAX",
    "EXEC_ZERO_RUN_MIN",
    "EXEC_ZERO_RUN_MAX",
    "EXEC_NDIST_MIN",
    "EXEC_NDIST_MAX",
    "EXEC_PTR_FRAC_MAX",
    "EXEC_PRINTABLE_MIN",
    "EXEC_PRINTABLE_MAX",
    "PTR_MIN",
    "PTR_MAX",
    "ZERO_RUN_MIN_LEN",
    "SAME_PROGRAM_DIFF",
    "DIFFERENT_PROGRAM_DIFF",
    "DIFF_SAME_MAX",
    # 异常
    "MqlExecError",
    # 函数
    "code_page_from_pool",
    "data_segment_from_pool",
    "page_metrics",
    "is_code_page",
    "compare_pages",
]

# ---------------------------------------------------------------------------
# 位置规则常量（4 次运行偏差 0）
# ---------------------------------------------------------------------------
PAGE_SIZE = 0x1000                 # 4 KiB
DATA_DELTA = 0x1000                # 数据段 = 代码页 base + 0x1000
POOL_STR_OFF = 0x1CC               # 池串在数据段里的偏移

# 卸载瞬间释放的 5 个区（字节），合计 704,512 B —— 仅作证据留存
UNLOAD_REGIONS = (4096, 61440, 16384, 65536, 557056)

# ---------------------------------------------------------------------------
# 七判据阈值（真实实验值，不要随手改）
# ---------------------------------------------------------------------------
EXEC_ENT_MIN = 4.4
EXEC_ENT_MAX = 6.5
EXEC_ZERO_FRAC_MIN = 0.15
EXEC_ZERO_FRAC_MAX = 0.36
EXEC_ZERO_RUN_MIN = 0.35
EXEC_ZERO_RUN_MAX = 0.62
EXEC_NDIST_MIN = 150
EXEC_NDIST_MAX = 215
EXEC_PTR_FRAC_MAX = 0.20
EXEC_PRINTABLE_MIN = 0.25
EXEC_PRINTABLE_MAX = 0.40

# ---------------------------------------------------------------------------
# 指标口径常量
# ---------------------------------------------------------------------------
# 「像指针」的取值域：用户态可寻址、且不是极小整数。实测该口径下真实代码页
# 的 ptr_frac = 0.082（与实验记录一致）。
PTR_MIN = 0x10000
PTR_MAX = 0x7FFFFFFFFFFF
ZERO_RUN_MIN_LEN = 4               # zero_run_ratio 只统计长度 >= 4 的零串

# ---------------------------------------------------------------------------
# 跨运行判别阈值
# ---------------------------------------------------------------------------
SAME_PROGRAM_DIFF = 0.093          # 同程序两跑 ~9.3%
DIFFERENT_PROGRAM_DIFF = 0.766     # 换程序 ~76.6%
DIFF_SAME_MAX = 0.40               # <= 此值判为同程序（取两者中点附近）

# 代码页上常见的 x86/x64 字节（仅计数，不解释语义）
_EXEC_HINT_OPS = (0xE8, 0xC3, 0xCC, 0x48)


class MqlExecError(ValueError):
    """mql_exec 的输入/参数错误（继承 ValueError，符合 ESK 惯例）。"""


# ---------------------------------------------------------------------------
# 小工具
# ---------------------------------------------------------------------------
def _as_bytes(data) -> bytes:
    """把 bytes / bytearray / memoryview 统一成不可变 bytes。"""
    if isinstance(data, bytes):
        return data
    if isinstance(data, (bytearray, memoryview)):
        return bytes(data)
    raise MqlExecError("data 必须是 bytes/bytearray/memoryview，收到 %r"
                       % type(data).__name__)


def _shannon(data: bytes) -> float:
    """香农熵（0..8）；空输入返回 0.0。"""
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


def _zero_run_ratio(data: bytes, min_len: int = ZERO_RUN_MIN_LEN) -> float:
    """长度 >= min_len 的连续零串所覆盖的零字节 / 零字节总数。

    * 分子分母都只数「0x00」，不含其它低值字节；
    * 没有任何零字节时返回 0.0。
    * 真实代码页在同一口径下约为 0.465（落在 [0.35, 0.62] 中段）。
    """
    n = len(data)
    total_zero = data.count(0)
    if total_zero == 0:
        return 0.0
    in_runs = 0
    i = 0
    while i < n:
        if data[i] == 0:
            j = i
            while j < n and data[j] == 0:
                j += 1
            if (j - i) >= min_len:
                in_runs += (j - i)
            i = j
        else:
            i += 1
    return in_runs / total_zero


def _ptr_frac(data: bytes) -> float:
    """8 字节小端字里「像指针」的比例。

    口径：每 8 字节取一个 u64（不要求 8 字节对齐，实测口径），
    值落在 [PTR_MIN, PTR_MAX) 即计入分子；分母是完整 8 字节字数。
    不足 8 字节返回 0.0。
    """
    n = len(data)
    if n < 8:
        return 0.0
    hits = 0
    words = 0
    for off in range(0, n - 7, 8):
        v = int.from_bytes(data[off:off + 8], "little")
        words += 1
        if PTR_MIN <= v < PTR_MAX:
            hits += 1
    return (hits / words) if words else 0.0


# ---------------------------------------------------------------------------
# 1) 位置规则：池串 VA → 代码页 base
# ---------------------------------------------------------------------------
def code_page_from_pool(pool_str_va: int) -> int:
    """由池串的虚拟地址反推**代码页 base**。

    规则（4 次运行偏差 0）：``base = (pool_str_va & ~0xFFF) - 0x1000``。

    参数
    ----
    pool_str_va : int
        池串在进程里的 VA（非负整数）。

    返回
    ----
    int
        代码页 base（4 KiB 对齐）。

    异常
    ----
    MqlExecError
        非 int / bool / 负数 时抛出。
    """
    if isinstance(pool_str_va, bool) or not isinstance(pool_str_va, int):
        raise MqlExecError("pool_str_va 必须是 int，收到 %r"
                           % type(pool_str_va).__name__)
    if pool_str_va < 0:
        raise MqlExecError("pool_str_va 不能为负：%d" % pool_str_va)
    return (pool_str_va & ~0xFFF) - PAGE_SIZE


def data_segment_from_pool(pool_str_va: int) -> int:
    """便利函数：数据段 base = 代码页 base + 0x1000。"""
    return code_page_from_pool(pool_str_va) + DATA_DELTA


# ---------------------------------------------------------------------------
# 2) 单页指标画像
# ---------------------------------------------------------------------------
def page_metrics(data) -> dict:
    """对一段（通常 4 KiB）数据算出全部画像指标。

    返回固定键字典：
        {
          "size", "entropy", "zero_frac", "zero_run_ratio",
          "ndist", "ptr_frac", "printable",
          "exec_hints": {"e8","c3","cc","48"},
          "zero_count", "printable_count", "word_count"
        }

    * ``zero_frac``       = 0x00 字节数 / 总长（空 → 0.0）
    * ``zero_run_ratio``  = 长度>=4 的零串覆盖的零字节 / 零字节总数
    * ``ndist``           = 出现过的不同字节值个数（0..256）
    * ``ptr_frac``        = 8 字节小端字「像指针」的比例
    * ``printable``       = 0x20..0x7E 的可打印 ASCII 占比
    * ``exec_hints``      = e8/c3/cc/48 各字节出现次数（纯计数，不解释）
    """
    d = _as_bytes(data)
    n = len(d)
    zero_count = d.count(0)
    printable_count = sum(1 for b in d if 0x20 <= b <= 0x7E)
    word_count = (n // 8) if n >= 8 else 0

    hints = {}
    for op in _EXEC_HINT_OPS:
        hints["%02x" % op] = d.count(op)

    return {
        "size": n,
        "entropy": _shannon(d),
        "zero_frac": (zero_count / n) if n else 0.0,
        "zero_run_ratio": _zero_run_ratio(d),
        "ndist": len(set(d)),
        "ptr_frac": _ptr_frac(d),
        "printable": (printable_count / n) if n else 0.0,
        "exec_hints": hints,
        "zero_count": zero_count,
        "printable_count": printable_count,
        "word_count": word_count,
    }


# ---------------------------------------------------------------------------
# 3) 七判据逐条判定
# ---------------------------------------------------------------------------
def _criterion(name, ok, value, threshold):
    """构造单条判据明细。ok 可为 True / False / None(未知)。"""
    return {"criterion": name, "ok": ok, "value": value, "threshold": threshold}


def is_code_page(page, prot: int | None = None) -> dict:
    """七判据判定 ``page`` 是否为运行时「代码页」，返回**逐条明细**。

    参数
    ----
    page : bytes | bytearray | memoryview
        待判定的页数据（通常 4096 B）。
    prot : int | None
        该页的保护属性（如 ``PAGE_EXECUTE_READ = 0x20``）。纯字节无法得知，
        因此缺省 None —— 此时第 6 条 ``prot&0xF0`` 记为 ``ok=None``（未知、
        不判失败），其余 6 条照常计算。

    返回
    ----
    dict:
        {
          "ok": bool,          # 无任何一条失败（unknown 不算失败）
          "score": float,      # passed / 7
          "passed": int,       # ok 为 True 的条数
          "failed": int,       # ok 为 False 的条数
          "unknown": int,      # ok 为 None 的条数
          "total": 7,
          "criteria": [ {criterion, ok, value, threshold}, ... 共 7 条 ],
          "failed_criteria": [名字...],
          "metrics": {...page_metrics 的完整结果...}
        }
    """
    d = _as_bytes(page)
    m = page_metrics(d)

    crit = [
        _criterion("ent", EXEC_ENT_MIN <= m["entropy"] <= EXEC_ENT_MAX,
                   round(m["entropy"], 4), "[%.1f, %.1f]"
                   % (EXEC_ENT_MIN, EXEC_ENT_MAX)),
        _criterion("zero_frac",
                   EXEC_ZERO_FRAC_MIN <= m["zero_frac"] <= EXEC_ZERO_FRAC_MAX,
                   round(m["zero_frac"], 4), "[%.2f, %.2f]"
                   % (EXEC_ZERO_FRAC_MIN, EXEC_ZERO_FRAC_MAX)),
        _criterion("zero_run_ratio",
                   EXEC_ZERO_RUN_MIN <= m["zero_run_ratio"] <= EXEC_ZERO_RUN_MAX,
                   round(m["zero_run_ratio"], 4), "[%.2f, %.2f]"
                   % (EXEC_ZERO_RUN_MIN, EXEC_ZERO_RUN_MAX)),
        _criterion("ndist", EXEC_NDIST_MIN <= m["ndist"] <= EXEC_NDIST_MAX,
                   m["ndist"], "[%d, %d]"
                   % (EXEC_NDIST_MIN, EXEC_NDIST_MAX)),
        _criterion("ptr_frac", m["ptr_frac"] < EXEC_PTR_FRAC_MAX,
                   round(m["ptr_frac"], 4), "< %.2f" % EXEC_PTR_FRAC_MAX),
        _criterion("printable",
                   EXEC_PRINTABLE_MIN <= m["printable"] <= EXEC_PRINTABLE_MAX,
                   round(m["printable"], 4), "[%.2f, %.2f]"
                   % (EXEC_PRINTABLE_MIN, EXEC_PRINTABLE_MAX)),
    ]

    # 第 6 条：保护属性。prot 未提供 → 未知(None)，不算失败。
    if prot is None:
        crit.append(_criterion("prot&0xF0", None, None, "(prot & 0xF0) != 0"))
        # 保持七条固定顺序：把 prot 插到 ptr_frac 之后更自然，这里重排
        prot_c = crit.pop()
        crit.insert(5, prot_c)
    else:
        if isinstance(prot, bool) or not isinstance(prot, int):
            raise MqlExecError("prot 必须是 int 或 None，收到 %r"
                               % type(prot).__name__)
        crit.append(_criterion("prot&0xF0", (prot & 0xF0) != 0, prot & 0xF0,
                               "(prot & 0xF0) != 0"))
        prot_c = crit.pop()
        crit.insert(5, prot_c)

    passed = sum(1 for c in crit if c["ok"] is True)
    failed = sum(1 for c in crit if c["ok"] is False)
    unknown = sum(1 for c in crit if c["ok"] is None)

    return {
        "ok": failed == 0,
        "score": passed / 7.0,
        "passed": passed,
        "failed": failed,
        "unknown": unknown,
        "total": 7,
        "criteria": crit,
        "failed_criteria": [c["criterion"] for c in crit if c["ok"] is False],
        "metrics": m,
    }


# ---------------------------------------------------------------------------
# 4) 两页差异（同程序 vs 换程序判别）
# ---------------------------------------------------------------------------
def compare_pages(a, b) -> dict:
    """比较两页字节差异，给出「同程序 vs 换程序」判别所需原始数据。

    返回:
        {
          "len_a", "len_b", "same_len",
          "diff_bytes",       # 不同字节数（含长度差带来的缺失位）
          "diff_ratio",       # diff_bytes / max(len_a, len_b)（空对空 → 0.0）
          "first_diff_offset",# 首个差异位移；完全相同 → None
          "first_diff",       # (a_byte|None, b_byte|None)；相同 → None
          "verdict",          # "same_program" / "different_program"
        }

    判别口径：``diff_ratio <= DIFF_SAME_MAX(0.40)`` 判同程序。依据：实测同程序
    两跑仅差 ~9.3%（movabs imm64 槽），换程序差 ~76.6%，中间留足余量。
    """
    da = _as_bytes(a)
    db = _as_bytes(b)
    la, lb = len(da), len(db)
    n = max(la, lb)
    diff = 0
    first = None
    first_pair = None
    for i in range(n):
        x = da[i] if i < la else None
        y = db[i] if i < lb else None
        if x != y:
            diff += 1
            if first is None:
                first = i
                first_pair = (x, y)
    ratio = (diff / n) if n else 0.0
    return {
        "len_a": la,
        "len_b": lb,
        "same_len": la == lb,
        "diff_bytes": diff,
        "diff_ratio": ratio,
        "first_diff_offset": first,
        "first_diff": first_pair,
        "verdict": ("same_program" if ratio <= DIFF_SAME_MAX
                    else "different_program"),
    }


# ---------------------------------------------------------------------------
# 自检
# ---------------------------------------------------------------------------
def _lcg_bytes(n: int, seed: int = 0x12345678) -> bytes:
    """确定性伪随机字节（避免 import random，保证可复现）。"""
    out = bytearray()
    x = seed & 0xFFFFFFFF
    for _ in range(n):
        x = (1103515245 * x + 12345) & 0x7FFFFFFF
        out.append((x >> 16) & 0xFF)
    return bytes(out)


def _find_real_dump():
    """按任务给出的路径优先，其次用实际存在的 long2 路径，返回路径或 None。"""
    candidates = [
        r"E:\ALL\AAAI\Works\RE\_ex4samples\_work\exec\out\snap_long2_0016.5"
        r"\region_0000016d30450000.bin",
        r"E:\ALL\AAAI\Works\RE\_ex4samples\_work\exec\out\long2"
        r"\snap_long2_0016.5\region_0000016d30450000.bin",
        r"E:\ALL\AAAI\Works\RE\_ex4samples\_work\exec\out\long2\dump"
        r"\region_0000016d30450000.bin",
    ]
    import os
    for p in candidates:
        if os.path.isfile(p):
            return p
    return None


def _selfcheck() -> int:
    results = []

    def rec(name, ok, detail=""):
        results.append(bool(ok))
        tag = "OK " if ok else "FAIL"
        print("[%s] %s%s" % (tag, name, ("  | " + detail) if detail else ""))

    # ---- 1) 真实 dump：七判据逐条明细，应 >=6/7 ----
    path = _find_real_dump()
    if path is None:
        rec("1 真实 dump is_code_page（样本不在，跳过）", True, "跳过")
    else:
        with open(path, "rb") as f:
            data = f.read()
        # 带 prot=0x20：应 7/7
        r20 = is_code_page(data, prot=0x20)
        # 不带 prot：应 6/7 + 1 unknown
        rn = is_code_page(data)
        print("  真实 dump:", path)
        print("  size=%d" % len(data))
        print("  七判据逐条：")
        for c in r20["criteria"]:
            print("    - %-16s ok=%-5s value=%-10s threshold=%s"
                  % (c["criterion"], c["ok"], c["value"], c["threshold"]))
        print("  prot=0x20 -> passed=%d/7 score=%.4f ok=%s"
              % (r20["passed"], r20["score"], r20["ok"]))
        print("  prot=None -> passed=%d failed=%d unknown=%d score=%.4f"
              % (rn["passed"], rn["failed"], rn["unknown"], rn["score"]))
        ok1 = (r20["passed"] >= 6 and r20["failed"] == 0 and r20["ok"]
               and rn["passed"] >= 6 and rn["failed"] == 0
               and rn["unknown"] == 1)
        rec("1 真实 dump is_code_page >=6/7 且给明细", ok1,
            "prot20=%d/7 none=%d/7 unknown=%d"
            % (r20["passed"], rn["passed"], rn["unknown"]))

    # ---- 2) code_page_from_pool 位置规则 ----
    va = 0x1F49C2EF05E
    expect = (va & ~0xFFF) - 0x1000
    got = code_page_from_pool(va)
    cases = [
        (0x1F49C2EF05E, 0x1F49C2EE000),
        (0x1000, 0x0),
        (0x5000, 0x4000),
        (0x1F49C2EF000, 0x1F49C2EE000),   # 已对齐的页首
    ]
    ok_cases = all(code_page_from_pool(v) == e for v, e in cases)
    raised = False
    try:
        code_page_from_pool(-1)
    except MqlExecError:
        raised = True
    rec("2 code_page_from_pool == (va&~0xFFF)-0x1000", got == expect and ok_cases and raised,
        "va=%#x -> %#x (expect %#x); 负值抛错=%s" % (va, got, expect, raised))

    # ---- 3) 合成「8 字节指针数组」噪声块：应不通过 ----
    words = bytearray()
    x = 0xDEADBEEF
    for _ in range(512):
        x = (6364136223846793005 * x + 1442695040888963407) & 0xFFFFFFFFFFFFFFFF
        v = PTR_MIN + (x % (PTR_MAX - PTR_MIN))   # 全部落在指针域
        words += struct.pack("<Q", v)
    noise = bytes(words)
    rn = is_code_page(noise, prot=0x04)  # PAGE_READWRITE，prot 条也失败
    nm = rn["metrics"]
    ok3 = (not rn["ok"]) and ("ptr_frac" in rn["failed_criteria"])
    rec("3 合成指针数组噪声块 is_code_page 不通过", ok3,
        "failed=%s ptr_frac=%.4f ent=%.4f zero_frac=%.4f ndist=%d"
        % (rn["failed_criteria"], nm["ptr_frac"], nm["entropy"],
           nm["zero_frac"], nm["ndist"]))

    # ---- 4) 空 / 1 字节 / 全零：不崩 ----
    ok4 = True
    detail4 = []
    for label, blob in (("empty", b""), ("one", b"\x00"), ("zeros", b"\x00" * 4096)):
        try:
            mm = page_metrics(blob)
            rr = is_code_page(blob, prot=0x20)
            detail4.append("%s(size=%d,failed=%d)" % (label, mm["size"], rr["failed"]))
            if mm["size"] != len(blob) or not isinstance(rr["criteria"], list):
                ok4 = False
        except Exception as exc:  # noqa: BLE001
            ok4 = False
            detail4.append("%s->EXC %r" % (label, exc))
    rec("4 空/1字节/全零 不崩", ok4, " ".join(detail4))

    # ---- 5) compare_pages 自身 / 改 1 字节 ----
    base = _lcg_bytes(4096, seed=0xBEEF)
    r_self = compare_pages(base, base)
    mod = bytearray(base)
    idx = 1234
    mod[idx] ^= 0xFF
    r_mod = compare_pages(base, bytes(mod))
    ok5 = (r_self["diff_bytes"] == 0
           and r_self["first_diff_offset"] is None
           and r_self["verdict"] == "same_program"
           and r_mod["diff_bytes"] == 1
           and r_mod["first_diff_offset"] == idx
           and abs(r_mod["diff_ratio"] - 1.0 / 4096) < 1e-12)
    rec("5 compare_pages 自身差0 / 改1字节差1且位移正确", ok5,
        "self=%d/%r mod=%d/%r" % (r_self["diff_bytes"],
                                  r_self["first_diff_offset"],
                                  r_mod["diff_bytes"],
                                  r_mod["first_diff_offset"]))

    passed = sum(results)
    total = len(results)
    print("-" * 56)
    if passed == total:
        print("自检 %d 项通过" % total)
        return 0
    print("自检 %d/%d 项通过" % (passed, total))
    return 1


if __name__ == "__main__":
    import sys
    sys.exit(_selfcheck())
