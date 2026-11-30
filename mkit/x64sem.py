# ============================================================
#  ESK  ·  Calmgh06
#  Electronic Software Kit  |  x64 语义标签（函数 ↔ 字符串归属）
# ============================================================

"""x64sem.py —— 原生 x64 代码镜像里的「函数 ↔ 字符串」归属与语义标签（依赖 capstone）。

定位
----
在 :mod:`mkit.x64lift` 把机器码切成函数、反汇编成指令的基础之上，本模块做**一层**
更上层的语义归纳：把「某函数引用了池里的哪个字符串常量」恢复出来，再按字符串内容
给函数打一组**语义标签**（``order_types`` / ``symbol_alias_table`` / ``status_messages``
/ ``lot_settings`` / ``ui_assets``）。它**复用** ``x64lift.disasm`` / ``x64lift.find_functions``，
不重写任何反汇编逻辑。

与 MQL 的关系
-------------
**本模块不产出 MQL，也不解析 MQL。** 输入是运行时抓到的原生 x64 代码镜像与对应的
全局数据池（``p1``，即 EA 的 ``.data`` / ``.bss`` 区），输出是「函数 → 字符串 → 标签」
的结构化字典。它给人工定名、按功能聚类、快速定位「订单类型表在哪、状态消息在哪」提供
锚点，而**不是**源码级还原。

数据形态（已实测事实，照此实现；数字口径见下「归属口径」）
--------------------------------------------------------
* 405,504 B 代码镜像：``x64lift.find_functions`` 现版给出 **138** 个函数（旧版把 prologue
  当起点会数出 231，偏碎）；本模块只要求调用方把 ``funcs`` 传进来，不自己切。
* 5,991 条 ``call`` **全部是寄存器间址**（``movabs rax,<tgt>; call rax``），无 ``e8 rel32``。
* 串常量在 ``p1`` 全局数据区（``.data`` / ``.bss``），**不是**独立字符串池；串对象形态：

      [u32 type=2][u32 len][UTF-16LE 文本 ...]

  即对象基址 ``obj`` 处是 ``type``，``obj+4`` 是字符长度 ``len``，``obj+8`` 起是 UTF-16LE 文本。
* 代码里的引用形式（实测）：``obj+8``（文本指针，**270** 处）、``obj+4``（长度字段，
  **185** 处）、``obj+0`` **恒不出现（0 处）**。全部以 ``movabs reg,<addr>`` 形式出现。
* 实测 **132 个不同字符串 → 187 个 (func,string) 对 → 39 个函数**（138 函数切分）。

归属口径（本模块的判据，已按实测反证固定；改动前请先读这一节）
------------------------------------------------------------
一次归属 = **一条 ``movabs`` 指令 + 一个串对象**，四层数字必须分开报，不许互相顶替：

1. **对象枚举**：串对象靠**结构扫描**认定（:func:`pool_index`）——池内每个偏移读
   ``[u32 type==2][u32 1<=len<=0x400][2*len 字节 UTF-16LE 可解且不含 NUL]``。
   本样得 **496** 个对象。**不要**用「串清单 + len>=2」建索引：清单的 ``len>=2`` 过滤会
   丢掉 30 个单字符对象（``_`` / ``|`` / ``.`` / ``#`` / ``\\n`` …）和 40 个含 ``\\n`` 的多行
   对象，实测少 74 个对象、少 247 个引用点（131+77 与 270+185 的差就是这么来的）。
2. **引用点（site）**：``movabs reg, imm64`` 的立即数若等于 ``obj+8`` 或 ``obj+4``，
   记一条。一条指令只记一条（``obj+8`` 优先）。``mov reg,imm32`` / ``lea reg,[rip+x]`` /
   ``mov reg,[mem]`` 实测 **0 次**落到池地址（32 位立即数够不到 ``0x2252…``），所以
   「只认 movabs」不会漏。
3. **+4 与 +8 是同一条链**：``obj+4`` 是同一对象的长度字段，不是第二个串。实测不变式：
   任何被引用的 ``(func, obj)``，只要出现 ``obj+4`` 站点，该函数内**必有** ``obj+8`` 站点
   （只有 +4 的 (func,obj) = **0** 组）——所以 +4 站点只增「引用点」与证据强度，**从不新增
   (func,string) 对**。顺序：先 ``obj+8`` 后 ``obj+4``。
4. **护栏落 obj，不落 imm**：对象基址必须满足 ``pool_base <= obj < pool_end``。判 ``imm``
   会把「基址在池外、文本指针刚好落进池内」的 8 字节窗口也收进来。
5. **四层**：引用点（455）/ ``(func,obj)``（187）/ ``(func,string)``（187）/ 覆盖函数 39 /
   不同串 132。把 site 数当「对」数、或把 ``(func,obj)`` 当「引用点」数，都会把两套口径
   的数字对错。

公共 API
--------
* ``X64SemError(ValueError)``                       —— 调用方错误（入参类型不对 / 缺 capstone）
* ``pool_index(pool, pool_base, pool_size)``        —— 结构扫描 p1，枚举串对象 ``{obj: 文本}``
* ``attribute_strings(data, funcs, pool_base, pool_end, strings, base=None)``
  —— 扫 ``movabs reg,<addr>``，把引用解析到串对象 → 归属记录列表
* ``label_functions(attrib) -> dict``               —— 按内置规则表给函数打语义标签
* ``summarize(attrib, labels) -> dict``             —— 汇总：函数数 / 有串函数数 / 归属串数 / Top / 未标注

``strings`` 索引形状
--------------------
``attribute_strings`` 的最后一个参数 ``strings`` 是**串对象索引**，把「对象基址」映射到
「文本」。支持三种写法（都会被 :func:`_normalize_index` 归一）：

1. ``{obj_addr: "文本"}``                         —— 首选，``obj_addr`` 是对象基址（含头部）；
2. ``[(obj_addr, "文本"), ...]``                  —— 序列；
3. ``[{"addr": obj_addr, "text": "文本"}, ...]``  —— 记录字典（键也接受 ``obj`` / ``base``）。

索引由 :func:`pool_index` 扫池字节得到（本样 496 个对象）。本模块**不假设**某一种池布局，
但仍提供这一个已实测验证的枚举器：没有它，「用了多少个串对象」就会变成调用方的私人口径，
两个模块对同一镜像数出不同的串数（实测 422 / 454 / 496 三档，见「归属口径」1）。

本模块**不做什么**（这一节比上面重要）
-------------------------------------
1. **不做表达式重建**：不把「读 ``obj+8`` 文本指针 + 读 ``obj+4`` 长度」还原成一次
   ``print(str(obj))`` 之类的表达式。
2. **不猜变量名 / 函数名**：只用地址占位（``func`` 是函数起始地址），不臆造 ``SendOrder``
   之类符号。
3. **不产出 MQL**：输出是 Python 字典，喂不进 MQL 编译器；标签是**启发式归类**，不是语义证明。
4. **不做数据流**：只认「同一条 ``movabs`` 立即数 → 池内对象」的**单点**归属；寄存器被
   复写、经栈中转、跨基本块传播的引用一律不计（宁可漏，不臆造）。长度字段（``obj+4``）
   只作**第二证据**，不作为唯一来源。

标签规则（内置表，见 :data:`LABEL_RULES`）
------------------------------------------
* ``order_types``        ：含 ``BUY`` / ``SELL`` / ``LIMIT`` / ``STOP``（订单类型枚举）
* ``symbol_alias_table`` ：形如 ``AAA,BBB``（含逗号且每段为 ``[A-Z0-9]{2,}``，品种别名表）
* ``status_messages``    ：含 ``BROADCAST`` / ``CONNECTED`` / ``PAUSED``（状态消息）
* ``lot_settings``       ：含 ``LOT`` / ``RISK`` / ``RATIO``（手数 / 风险参数）
* ``ui_assets``          ：含 ``.bmp`` / ``hover`` / ``tip``（界面资源）

``label_functions`` 输出的每个标签**只会**来自这张表，不凭空发明标签（自检第 5 项断言此事）。
"""

from __future__ import annotations

import re

try:  # 作为包导入（from mkit.x64sem import ...）
    from .x64lift import (
        disasm as _disasm,
        find_functions as _find_functions,
        X64LiftError as _X64LiftError,
        _CAPSTONE_OK,
    )
except (ImportError, ValueError):  # 直接 ``python mkit/x64sem.py`` 运行
    from x64lift import (  # type: ignore
        disasm as _disasm,
        find_functions as _find_functions,
        X64LiftError as _X64LiftError,
        _CAPSTONE_OK,
    )

__all__ = [
    "X64SemError",
    "pool_index",
    "attribute_strings",
    "label_functions",
    "summarize",
    "LABEL_RULES",
    "LABEL_NAMES",
]

_MODULE_TAG = "ESK x64sem · 函数↔字符串语义标签 · 非反编译器 / 非 MQL"
_MASK64 = (1 << 64) - 1

#: ``movabs reg, <imm>`` 的 ``op_str`` 形如 ``"rax, 0x22527905134"`` / ``"rbx, 16"``。
_MOVABS_RE = re.compile(r"^([a-z0-9]+),\s*(0x[0-9a-fA-F]+|-?\d+)$")


class X64SemError(ValueError):
    """调用方错误：入参类型不对，或运行环境缺少 capstone。

    内容层面的「空 / 垃圾 / 无法归属」**不算**错误——那类输入一律返回空结果，不抛异常
    （自检第 3 项要求空 attrib 不崩）。唯独缺 capstone 时**必须**显式抛错，不静默降级。
    """


# ------------------------------------------------------------------
# 语义标签规则表（唯一标签来源）
# ------------------------------------------------------------------
def _has_any(upper, words):
    """``upper``（已大写）中是否出现 ``words`` 里任一子串。"""
    return any(w in upper for w in words)


def _is_symbol_alias(s):
    """是否形如 ``AAA,BBB``（至少两段、每段 ``[A-Z0-9]{2,}``，以逗号分隔）。"""
    s2 = s.strip().upper()
    if "," not in s2:
        return False
    parts = s2.split(",")
    if len(parts) < 2:
        return False
    return all(re.fullmatch(r"[A-Z0-9]{2,}", p or "") for p in parts)


#: 内置规则表：``(标签名, 说明, 匹配函数)``。``label_functions`` 只会输出这里的标签名。
LABEL_RULES = [
    (
        "order_types",
        "含 BUY/SELL/LIMIT/STOP —— 订单类型枚举",
        lambda s: _has_any(s.upper(), ("BUY", "SELL", "LIMIT", "STOP")),
    ),
    (
        "symbol_alias_table",
        "形如 AAA,BBB —— 品种别名表",
        lambda s: _is_symbol_alias(s),
    ),
    (
        "status_messages",
        "含 BROADCAST/CONNECTED/PAUSED —— 状态消息",
        lambda s: _has_any(s.upper(), ("BROADCAST", "CONNECTED", "PAUSED")),
    ),
    (
        "lot_settings",
        "含 LOT/RISK/RATIO —— 手数 / 风险参数",
        lambda s: _has_any(s.upper(), ("LOT", "RISK", "RATIO")),
    ),
    (
        "ui_assets",
        "含 .bmp/hover/tip —— 界面资源",
        lambda s: _has_any(s.lower(), (".bmp", "hover", "tip")),
    ),
]

#: 所有合法标签名（供外部校验 / 自检引用）。
LABEL_NAMES = tuple(rule[0] for rule in LABEL_RULES)


# ------------------------------------------------------------------
# 内部工具
# ------------------------------------------------------------------
def _coerce_data(data):
    """把入参统一成 ``bytes``；类型不对抛 :class:`X64SemError`。"""
    if isinstance(data, (bytes, bytearray)):
        return bytes(data)
    if isinstance(data, memoryview):
        return data.tobytes()
    raise X64SemError(
        "data 必须是 bytes/bytearray/memoryview，收到 %r" % type(data).__name__
    )


def _normalize_index(strings):
    """把多种 ``strings`` 写法归一成 ``{obj_addr:int -> text:str}``。

    接受：``{int: str}``、``{int: {"text": ...}}``、``[(int, str), ...]``、
    ``[{"addr"/"obj"/"base": int, "text"/"value"/"s": str}, ...]``。
    非法元素抛 :class:`X64SemError`。
    """
    idx = {}
    if strings is None:
        return idx

    if isinstance(strings, dict):
        for k, v in strings.items():
            if isinstance(v, str):
                try:
                    idx[int(k)] = v
                except (TypeError, ValueError):
                    raise X64SemError("strings 字典键必须是整数对象地址，收到 %r" % (k,))
            elif isinstance(v, dict) and ("text" in v or "value" in v or "s" in v):
                txt = v.get("text", v.get("value", v.get("s")))
                idx[int(k)] = str(txt)
            else:
                raise X64SemError("strings[%r] 的值无法解析成文本：%r" % (k, v))
        return idx

    if isinstance(strings, (list, tuple)):
        for e in strings:
            if isinstance(e, dict):
                addr = e.get("addr", e.get("obj", e.get("base")))
                txt = e.get("text", e.get("value", e.get("s")))
                if addr is None or txt is None:
                    raise X64SemError("strings 记录缺少 addr/text：%r" % (e,))
                idx[int(addr)] = str(txt)
            elif isinstance(e, (list, tuple)) and len(e) >= 2:
                idx[int(e[0])] = str(e[1])
            else:
                raise X64SemError("strings 序列元素无法解析：%r" % (e,))
        return idx

    raise X64SemError(
        "strings 必须是 dict / list / tuple，收到 %r" % type(strings).__name__
    )


# ------------------------------------------------------------------
# 公共：pool_index（串对象枚举 —— 「用了多少个对象」的唯一口径）
# ------------------------------------------------------------------
#: 对象头 ``len`` 的合法上限（本样最大 204 字符，0x400 是宽松封顶，实测 0 命中上限）。
MAX_OBJ_LEN = 0x400


def pool_index(pool, pool_base, pool_size, max_len=MAX_OBJ_LEN):
    """结构扫描串池，枚举 ``[u32 type=2][u32 len][UTF-16LE len 字符]`` 对象。

    参数
    ----
    pool : bytes/bytearray/memoryview
        池区原始字节（本样为 ``p1`` 的 118,784 B dump）。
    pool_base : int
        池区运行时基址（本样 ``0x22527903000``）；返回的键 = ``pool_base + 池内偏移``。
    pool_size : int
        池区长度（本样 ``0x1D000``）；只扫 ``[0, pool_size)``。
    max_len : int
        ``len`` 上限，默认 :data:`MAX_OBJ_LEN`。

    返回
    ----
    ``{obj_addr: 文本}``。认定条件（四条全中才算对象）：

    1. 池内偏移 ``o`` 处 ``u32 type == 2``；
    2. ``u32 len`` 满足 ``1 <= len <= max_len``；
    3. ``o + 8 + 2*len <= pool_size``（文本完整落在池内）；
    4. 文本按 UTF-16LE 严格解码成功，且**不含 NUL**。

    为什么**不**按「串清单 + ``len>=2``」枚举：清单那条过滤会丢掉单字符对象与含 ``\\n`` 的
    多行对象，本样实测掉 74 个对象 / 247 个引用点（422 vs 496 对象，208 vs 455 引用点）。
    为什么要放行控制字符：本样 40 个对象是 ``"…\\nheartbeat "`` 这类多行 UI 文案，
    其中 11 个被代码引用（43 条引用点），丢掉它们等于把真串当噪声。
    """
    if isinstance(pool, memoryview):
        pool = pool.tobytes()
    if not isinstance(pool, (bytes, bytearray)):
        raise X64SemError(
            "pool 必须是 bytes/bytearray/memoryview，收到 %r" % type(pool).__name__
        )
    if not isinstance(pool_base, int) or not isinstance(pool_size, int):
        raise X64SemError("pool_base / pool_size 必须是整数")
    if pool_size < 0 or pool_size > len(pool):
        raise X64SemError(
            "pool_size 必须在 [0, %d] 内，收到 %d" % (len(pool), pool_size)
        )
    if not isinstance(max_len, int) or max_len < 1:
        raise X64SemError("max_len 必须是正整数，收到 %r" % (max_len,))

    import struct

    out = {}
    n = pool_size
    for o in range(0, n - 8):
        ty, ln = struct.unpack_from("<II", pool, o)
        if ty != 2 or ln < 1 or ln > max_len:
            continue
        end = o + 8 + 2 * ln
        if end > n:
            continue
        try:
            txt = pool[o + 8:end].decode("utf-16-le")
        except UnicodeDecodeError:
            continue
        if "\x00" in txt:
            continue
        out[pool_base + o] = txt
    return out


def _records_of(attrib):
    """从 ``attrib`` 取出归属记录列表（``attribute_strings`` 返回 dict 或直接 list 都兼容）。"""
    if attrib is None:
        return []
    if isinstance(attrib, dict):
        recs = attrib.get("records", [])
        return list(recs) if recs else []
    if isinstance(attrib, (list, tuple)):
        return list(attrib)
    raise X64SemError("attrib 必须是 attribute_strings 的返回值，收到 %r" % type(attrib).__name__)


def _functions_total_of(attrib, records):
    """从 ``attrib`` 读 ``functions_total``；缺失时退回「记录里去重后的函数数」。"""
    if isinstance(attrib, dict) and "functions_total" in attrib:
        try:
            return int(attrib["functions_total"])
        except (TypeError, ValueError):
            return 0
    return len({r["func"] for r in records})


def _span_lookup(funcs):
    """由 ``funcs`` 构造「地址 → 所属函数起点」的闭包（二分查找，O(log n)）。"""
    spans = sorted((int(f["start"]), int(f["end"])) for f in funcs)
    starts = [s for s, _e in spans]

    def enclosing(addr):
        import bisect

        i = bisect.bisect_right(starts, addr) - 1
        if i < 0:
            return None
        s, e = spans[i]
        return s if s <= addr < e else None

    return enclosing, len(spans)


def _reads_length_field(insns, pos, reg, func_end):
    """从 ``pos`` 之后最多 12 条指令内，找 ``[reg - 4]`` 读——长度字段的旁证。"""
    pat = re.compile(r"\[\s*" + re.escape(reg) + r"\s*-\s*4\s*\]")
    for q in range(pos + 1, min(pos + 13, len(insns))):
        ins = insns[q]
        if ins["addr"] >= func_end:
            break
        if pat.search(ins["op_str"]):
            return True
    return False


# ------------------------------------------------------------------
# 公共：attribute_strings
# ------------------------------------------------------------------
def attribute_strings(data, funcs, pool_base, pool_end, strings, base=None):
    """把「函数 → 字符串」的归属关系恢复成记录列表。

    参数
    ----
    data : bytes/bytearray/memoryview
        x64 代码镜像（与 ``funcs`` 同一地址空间）。
    funcs : list[dict]
        :func:`mkit.x64lift.find_functions` 的返回值（每项含 ``start`` / ``end``）。
    pool_base / pool_end : int
        串常量所在全局数据区 ``p1`` 的半开区间 ``[pool_base, pool_end)``。
    strings : dict / list / tuple
        串对象索引（见模块 docstring），把「对象基址 obj」映射到文本。
    base : int | None
        代码镜像首字节的运行时地址。``None`` 时取 ``min(funcs[*].start)``（真实镜像里
        首个函数即映像基址，见 ``x64lift.find_functions`` 的 ``"base"`` 线索）。

    返回
    ----
    ``dict``：

    * ``records`` —— 每条 ``record`` 是**一个引用点**：

          {"func": 函数起始地址, "string": 文本, "obj": 对象基址,
           "site": movabs 指令地址, "field": "+8" / "+4",
           "evidence": "text_ref" / "text_ref+len" / "len_ref"}

    * ``functions_total`` —— 参与归属的函数总数（= ``len(funcs)``）
    * ``sites`` —— 引用点条数（= ``len(records)``）
    * ``pairs`` —— ``(func, string)`` 去重后的对，``[(func_start, 文本), ...]``（按 func/文本升序）
    * ``obj_pairs`` —— ``(func, obj)`` 去重后的对，``[(func_start, obj_addr), ...]``

    四层分开给，是因为「引用点 / 对 / 函数 / 串」四个数会被互相顶替：本样同一次归属在
    site 层是 455，在 ``(func,obj)`` 层是 187，在 ``(func,string)`` 层也是 187 —— 拿 site
    数去和另一方的 pair 数比，差 268 全是口径错配，不是判据错。

    判据
    ----
    * 主证据：``movabs reg, obj+8``（文本指针）——``obj = imm-8`` 命中索引，``field="+8"``；
    * 第二证据：``movabs reg, obj+4``（长度字段）——``obj = imm-4`` 命中索引，``field="+4"``；
      主证据成立且同函数近邻存在 ``[reg-4]`` 读时，``evidence`` 升级为 ``"text_ref+len"``。
    * ``obj+8`` 优先：一条指令不可能同时给出两个字段（实测同一 ``imm`` 同时解出两个对象的
      站点 = 0，因为索引内不存在相距 4 / 8 字节的两个对象基址），所以「+8 优先」不会藏掉 +4。
    * 护栏落在 **obj**（``pool_base <= obj < pool_end``）；判 ``imm`` 会放过基址在池外、
      文本指针刚好落进池内的 8 字节窗口。

    说明
    ----
    * 只认 ``movabs`` 的**立即数**操作数；``lea rip`` / ``mov reg,imm32`` / ``mov reg,[mem]``
      实测 0 次落到池地址，所以「只认 movabs」在本样不漏；经寄存器中转、跨块传播一律不计。
    * 一条 ``movabs`` 记一条（**引用点**级，不在这里去重）；函数/字符串去重由 ``pairs``
      或 :func:`label_functions` / :func:`summarize` 完成。
    * 缺 capstone 时抛 :class:`X64SemError`，不静默返回空。
    """
    if not _CAPSTONE_OK:
        raise X64SemError(
            "缺少 capstone 依赖，无法做字符串归属。安装：pip install capstone"
        )
    data = _coerce_data(data)
    if not isinstance(pool_base, int) or not isinstance(pool_end, int):
        raise X64SemError("pool_base / pool_end 必须是整数")
    if pool_base > pool_end:
        raise X64SemError("pool_base 不能大于 pool_end：%r > %r" % (pool_base, pool_end))
    if not funcs:
        return {"records": [], "functions_total": 0}

    try:
        funcs = list(funcs)
    except TypeError:
        raise X64SemError("funcs 必须是可迭代的函数区间列表")

    index = _normalize_index(strings)
    if not index:
        return {"records": [], "functions_total": len(funcs), "sites": 0,
                "pairs": [], "obj_pairs": []}

    if base is None:
        try:
            base = min(int(f["start"]) for f in funcs)
        except (KeyError, TypeError, ValueError):
            raise X64SemError("funcs 每项需含整数 start/end")
    if not isinstance(base, int) or base < 0:
        raise X64SemError("base 必须是非负整数或 None，收到 %r" % (base,))

    try:
        insns = _disasm(data, base=base)
    except _X64LiftError as exc:  # capstone 缺失 / data 非法，统一成本模块的异常
        raise X64SemError(str(exc))

    enclosing, _n = _span_lookup(funcs)

    records = []
    for pos, ins in enumerate(insns):
        if ins["mnemonic"] != "movabs":
            continue
        m = _MOVABS_RE.match(ins["op_str"].strip())
        if not m:
            continue
        reg = m.group(1)
        imm = int(m.group(2), 0) & _MASK64

        obj = None
        evidence = None
        field = None
        # 主证据：文本指针 obj+8
        if (imm - 8) in index:
            obj, evidence, field = imm - 8, "text_ref", "+8"
        # 第二证据：长度字段 obj+4（同一对象的另一字段，不新增 (func,string) 对）
        elif (imm - 4) in index:
            obj, evidence, field = imm - 4, "len_ref", "+4"

        if obj is None:
            continue
        # 范围护栏：对象基址必须落在池区间内（不是判 imm —— imm 只是 obj+4 / obj+8）
        if not (pool_base <= obj < pool_end):
            continue

        func = enclosing(ins["addr"])
        if func is None:
            continue

        if evidence == "text_ref":
            # 同函数近邻若有 [reg-4] 读长度，作为旁证升级
            f_end = None
            for f in funcs:
                if int(f["start"]) == func:
                    f_end = int(f["end"])
                    break
            if f_end is not None and _reads_length_field(insns, pos, reg, f_end):
                evidence = "text_ref+len"

        records.append(
            {
                "func": func,
                "string": index[obj],
                "obj": obj,
                "site": ins["addr"],
                "field": field,
                "evidence": evidence,
            }
        )

    obj_pairs = sorted({(r["func"], r["obj"]) for r in records})
    pairs = sorted({(r["func"], r["string"]) for r in records})
    return {
        "records": records,
        "functions_total": len(funcs),
        "sites": len(records),
        "pairs": pairs,
        "obj_pairs": obj_pairs,
    }


# ------------------------------------------------------------------
# 公共：label_functions
# ------------------------------------------------------------------
def label_functions(attrib):
    """按内置规则表给每个「有字符归属」的函数打语义标签。

    参数
    ----
    attrib : attribute_strings 的返回值（``dict`` 或直接记录 ``list`` 均可）。

    返回
    ----
    ``{func_start: {"labels": [标签...], "strings": [文本...], "confidence": float}}``。

    * ``labels``：命中 :data:`LABEL_RULES` 的标签名（升序去重），保证**只来自内置表**；
    * ``strings``：该函数归属到的**不同**字符串（升序去重）；
    * ``confidence``：``命中的串数 / 该函数不同串数``，取值 ``[0,1]``；无串时为 ``0.0``。

    空 ``attrib`` 返回空 ``dict``。
    """
    records = _records_of(attrib)
    by_func = {}
    for r in records:
        try:
            func = r["func"]
            text = r["string"]
        except (KeyError, TypeError):
            raise X64SemError("归属记录缺少 func/string 字段：%r" % (r,))
        by_func.setdefault(func, set()).add(text)

    out = {}
    for func, texts in by_func.items():
        labels = set()
        matched = 0
        for s in texts:
            hit = False
            for name, _desc, matcher in LABEL_RULES:
                if matcher(s):
                    labels.add(name)
                    hit = True
            if hit:
                matched += 1
        total = len(texts)
        out[func] = {
            "labels": sorted(labels),
            "strings": sorted(texts),
            "confidence": round(matched / total, 3) if total else 0.0,
        }
    return out


# ------------------------------------------------------------------
# 公共：summarize
# ------------------------------------------------------------------
def summarize(attrib, labels):
    """汇总归属与标签结果。

    参数
    ----
    attrib : attribute_strings 的返回值。
    labels : :func:`label_functions` 的返回值（用于在 ``top`` 里回填标签；可为 ``{}``）。

    返回
    ----
    ``dict``：

    * ``functions_total``        —— 参与归属的函数总数（``attribute_strings`` 记录的总数）
    * ``functions_with_strings`` —— 至少归属到 1 个字符串的函数数
    * ``strings_attributed``     —— 归属到的**不同**字符串数
    * ``top``                    —— 按「不同串数」降序的 Top10：
      ``[{"func", "strings", "labels"}]``
    * ``unlabeled``              —— ``functions_total - functions_with_strings``
      （即「完全没有字符串归属、因而无法打语义标签」的函数数）

    空 attrib 时：``functions_with_strings = strings_attributed = 0``，不崩。
    """
    records = _records_of(attrib)
    functions_total = _functions_total_of(attrib, records)

    by_func = {}
    all_text = set()
    for r in records:
        by_func.setdefault(r["func"], set()).add(r["string"])
        all_text.add(r["string"])

    lab_map = labels if isinstance(labels, dict) else {}
    ordered = sorted(by_func.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    top = []
    for func, texts in ordered[:10]:
        info = lab_map.get(func, {})
        lab = info.get("labels", []) if isinstance(info, dict) else []
        top.append({"func": func, "strings": len(texts), "labels": list(lab)})

    return {
        "functions_total": functions_total,
        "functions_with_strings": len(by_func),
        "strings_attributed": len(all_text),
        "top": top,
        "unlabeled": max(0, functions_total - len(by_func)),
    }


# ------------------------------------------------------------------
# 自检
# ------------------------------------------------------------------
class _Skip(Exception):
    """自检里用于「跳过（不失败）」的哨兵。"""


def _real_paths():
    dumpdir = r"E:\ALL\AAAI\Works\RE\_ex4samples\_work\mt5test\out\D_tl_full\dumps"
    basedir = r"E:\ALL\AAAI\Works\RE\_ex4samples\_work\mt5test\out\D_tl_full"
    return {
        "code": (dumpdir + r"\dump_00000225278a0000_63000.bin", 0x225278A0000),
        "pool": (dumpdir + r"\dump_0000022527903000_1d000.bin", 0x22527903000, 0x1D000),
        "strings": basedir + r"\pool_strings.txt",
    }


def _real_index(pool_path, pool_base, pool_size, str_path=None):
    """用 :func:`pool_index` 结构扫描 ``p1`` dump 建串对象索引 ``{obj_addr: text}``。

    **不再**用 ``pool_strings.txt`` 当权威：那份清单的 ``len>=2`` 过滤会丢掉单字符对象与
    含 ``\\n`` 的多行对象（本样 74 个对象 / 247 个引用点）。清单只作**交叉核对**：
    :func:`_listing_cover` 返回「清单里的条目有多少被结构索引覆盖」，覆盖率 <1 就说明
    清单不完整，告警不报错。
    """
    pool = open(pool_path, "rb").read()
    idx = pool_index(pool, pool_base, pool_size)
    if not idx:  # 拿错文件 / 池布局不符
        raise _Skip("p1 dump 里扫不出 type=2 对象，索引不可用")
    return idx


def _listing_cover(pool_path, pool_base, idx, str_path):
    """清单 ↔ 结构索引的交叉核对：清单里 len>=1 的文本，多少个能在索引里找到。

    返回 ``(covered, total)``。``covered < total`` 说明清单漏项（不许把清单当归一化来源）。
    """
    import struct

    pool = open(pool_path, "rb").read()
    text = open(str_path, encoding="utf-8", errors="replace").read()
    pat = re.compile(
        r"(\d+) off=0x([0-9a-fA-F]+) type=(\d+) len=\s*(\d+) '(.*?)'"
        r"(?=\s*\n\d+\s+off=0x|\s*$)",
        re.S,
    )
    seen = set()
    covered = 0
    for m in pat.finditer(text):
        ln = int(m.group(4))
        s = m.group(5)
        if ln < 1:
            continue
        hit = False
        for obj, txt in idx.items():
            if txt == s:
                hit = True
                seen.add(obj)
                break
        covered += 1 if hit else 0
    return covered, len(seen)


def _selftest():
    """6 项自检，返回进程退出码（0 全过 / 1 有失败）。"""
    results = []

    def rec(name, ok, detail="", skip=False):
        if skip:
            print("  [SKIP] %s%s" % (name, ("  — " + detail) if detail else ""))
            return
        results.append(bool(ok))
        print(
            "  [%s] %s%s"
            % ("PASS" if ok else "FAIL", name, ("  — " + detail) if detail else "")
        )

    print("== x64sem 自检 ==")

    if not _CAPSTONE_OK:
        print("  capstone 缺失：跳过全部自检（不失败）")
        print("-" * 56)
        print("自检跳过（capstone 未安装）")
        return 0

    # ---- 1) 合成 movabs rax,<pool+8>; mov edi,[rax-4] → 能归属 ----
    pool_base = 0x1000
    obj0 = pool_base  # 对象基址；文本指针 = obj+8
    code1 = bytes([0x48, 0xB8]) + (obj0 + 8).to_bytes(8, "little") + bytes(
        [0x8B, 0x78, 0xFC, 0xC3]
    )  # movabs rax,obj+8 ; mov edi,[rax-4] ; ret
    funcs1 = [{"start": 0x4000, "end": 0x4000 + len(code1)}]
    attr1 = attribute_strings(
        code1, funcs1, pool_base, pool_base + 0x1000, {obj0: "BUY LIMIT"}, base=0x4000
    )
    r1 = attr1["records"]
    ok1 = (
        len(r1) == 1
        and r1[0]["func"] == 0x4000
        and r1[0]["string"] == "BUY LIMIT"
        and r1[0]["obj"] == obj0
        and r1[0]["evidence"] in ("text_ref", "text_ref+len")
    )
    rec(
        "1 合成 movabs rax,<pool+8>; mov edi,[rax-4] → attribute_strings 能归属",
        ok1,
        "records=%d evidence=%s"
        % (len(r1), r1[0]["evidence"] if r1 else "-"),
    )

    # ---- 2) 合成 "BUY LIMIT" / "XAUUSD,GOLD" → 分别 order_types / symbol_alias_table ----
    o_buy, o_sym = 0x2000, 0x2100
    # func A @0x5000: movabs rax,o_buy+8 ; ret
    a = bytes([0x48, 0xB8]) + (o_buy + 8).to_bytes(8, "little") + bytes([0xC3])
    # func B @0x5000+len(a): movabs rbx,o_sym+8 ; ret
    b = bytes([0x48, 0xBB]) + (o_sym + 8).to_bytes(8, "little") + bytes([0xC3])
    code2 = a + b
    fb = 0x5000 + len(a)
    funcs2 = [
        {"start": 0x5000, "end": 0x5000 + len(a)},
        {"start": fb, "end": fb + len(b)},
    ]
    attr2 = attribute_strings(
        code2,
        funcs2,
        0x2000,
        0x2200,
        {o_buy: "BUY LIMIT", o_sym: "XAUUSD,GOLD"},
        base=0x5000,
    )
    labels2 = label_functions(attr2)
    ok2 = (
        0x5000 in labels2
        and "order_types" in labels2[0x5000]["labels"]
        and fb in labels2
        and "symbol_alias_table" in labels2[fb]["labels"]
        and "order_types" not in labels2[fb]["labels"]
    )
    rec(
        "2 合成 BUY LIMIT / XAUUSD,GOLD → order_types / symbol_alias_table",
        ok2,
        "A=%s B=%s"
        % (
            labels2.get(0x5000, {}).get("labels"),
            labels2.get(fb, {}).get("labels"),
        ),
    )

    # ---- 3) 空 attrib → label_functions={}；summarize 的 functions_with_strings=0；不崩 ----
    ok3 = True
    d3 = []
    for empty in ({"records": [], "functions_total": 0}, [], None):
        try:
            lf = label_functions(empty)
            sm = summarize(empty, lf)
            d3.append("fws=%d" % sm["functions_with_strings"])
            if lf != {} or sm["functions_with_strings"] != 0:
                ok3 = False
        except Exception as exc:  # noqa: BLE001
            ok3 = False
            d3.append("EXC=%r" % (exc,))
    rec("3 空 attrib 不崩（label_functions={}、functions_with_strings=0）", ok3, " ".join(d3))

    # ---- 4) 真实 405KB 镜像：归属 >0，functions_with_strings 落在 30–50 ----
    paths = _real_paths()
    code_path, code_base = paths["code"]
    pool_path, pool_base_r, pool_size = paths["pool"]
    str_path = paths["strings"]
    real = None
    try:
        import os

        if not (os.path.exists(code_path) and os.path.exists(pool_path)):
            raise _Skip("镜像/池 dump 缺失")
        code = open(code_path, "rb").read()
        funcs = _find_functions(code, base=code_base)
        index = _real_index(pool_path, pool_base_r, pool_size)
        attrib = attribute_strings(
            code, funcs, pool_base_r, pool_base_r + pool_size, index, base=code_base
        )
        labels = label_functions(attrib)
        summ = summarize(attrib, labels)
        top5 = summ["top"][:5]
        top5_sum = sum(t["strings"] for t in top5)
        total_distinct = summ["strings_attributed"]
        real = {
            "funcs": len(funcs),
            "index": len(index),
            "index_map": index,
            "records": attrib["records"],
            "attrib": attrib,
            "labels": labels,
            "summ": summ,
            "sites": attrib["sites"],
            "pairs": len(attrib["pairs"]),
            "obj_pairs": len(attrib["obj_pairs"]),
            "top5": top5,
            "top5_sum": top5_sum,
            "top5_pct": (top5_sum / total_distinct) if total_distinct else 0.0,
            "c8": sum(1 for r in attrib["records"] if r["field"] == "+8"),
            "c4": sum(1 for r in attrib["records"] if r["field"] == "+4"),
        }
        ok4 = (len(attrib["records"]) > 0) and (30 <= summ["functions_with_strings"] <= 50)
        rec(
            "4 真实 405KB 镜像：归属 >0 & functions_with_strings∈[30,50]",
            ok4,
            "funcs=%d(cut) 对象=%d sites=%d(+8 %d/+4 %d) obj对=%d 串对=%d "
            "不同串=%d 有串函数=%d"
            % (
                len(funcs),
                len(index),
                real["sites"],
                real["c8"],
                real["c4"],
                real["obj_pairs"],
                real["pairs"],
                summ["strings_attributed"],
                summ["functions_with_strings"],
            ),
        )
    except _Skip as sk:
        rec("4 真实 405KB 镜像", False, "跳过：%s" % sk, skip=True)
    except Exception as exc:  # noqa: BLE001
        rec("4 真实 405KB 镜像", False, "EXC %r" % (exc,))

    # ---- 5) label_functions 输出的每个 label 都来自内置规则表 ----
    ok5 = True
    d5 = []
    checked = 0
    # 5a：合成结果
    for lab in label_functions(attr2).values():
        for name in lab["labels"]:
            checked += 1
            if name not in LABEL_NAMES:
                ok5 = False
                d5.append("bogus:%s" % name)
    # 5b：真实结果（若有）
    if real is not None:
        for _f, lab in real["labels"].items():
            for name in lab["labels"]:
                checked += 1
                if name not in LABEL_NAMES:
                    ok5 = False
                    d5.append("bogus:%s" % name)
    rec(
        "5 label_functions 的每个 label 都来自内置规则表（无凭空发明）",
        ok5,
        "checked=%d labels=%s" % (checked, list(LABEL_NAMES)),
    )

    # ---- 6) 归属口径锁死（本模块的判据不许再漂）----
    # 断言五件事：
    #   L1 对象枚举 = 结构扫描（496），不是「清单 + len>=2」（422），更不是 454；
    #   L2 四层数字对得上：sites 455(+8 270/+4 185) / (func,obj) 187 / (func,string) 187
    #      / 函数 39 / 不同串 132；
    #   L3 obj+0 引用恒为 0；
    #   L4 「+4 与 +8 同链」：任何只有 +4 的 (func,obj) 组 = 0，且只算 +8 得到的
    #      (func,obj) 集合与 +8/+4 合并的完全相同；
    #   L5 每个被归属对象的头不变式成立（type=2 / len∈[1,0x400] / 文本与索引一致）。
    LOCK = {
        "objects": 496,
        "sites": 455,
        "c8": 270,
        "c4": 185,
        "obj_pairs": 187,
        "pairs": 187,
        "funcs": 39,
        "strings": 132,
    }
    if real is None:
        rec("6 归属口径锁死（对象枚举/四层/obj+0/字段链/头不变式）", False,
            "真实镜像缺失，无法锁口径", skip=True)
    else:
        got = {
            "objects": real["index"],
            "sites": real["sites"],
            "c8": real["c8"],
            "c4": real["c4"],
            "obj_pairs": real["obj_pairs"],
            "pairs": real["pairs"],
            "funcs": real["summ"]["functions_with_strings"],
            "strings": real["summ"]["strings_attributed"],
        }
        bad = {k: (got[k], v) for k, v in LOCK.items() if got[k] != v}

        recs = real["records"]
        idxr = real["index_map"]
        # L3：obj+0 —— 立即数恰等于某对象基址的指令数（必须 0）
        obj0 = 0
        # 直接用 disasm 的 op_str 扫「立即数恰等于某对象基址」
        for ins in _disasm(code, base=code_base):
            if ins["mnemonic"] not in ("movabs", "mov"):
                continue
            m = _MOVABS_RE.match(ins["op_str"].strip())
            if not m:
                continue
            if (int(m.group(2), 0) & _MASK64) in idxr:
                obj0 += 1
        # L4：字段链
        fo = {}
        for r in recs:
            fo.setdefault((r["func"], r["obj"]), set()).add(r["field"])
        only4 = sum(1 for v in fo.values() if v == {"+4"})
        obj8_only = {(r["func"], r["obj"]) for r in recs if r["field"] == "+8"}
        chain_extra = len(set(fo) - obj8_only)
        # L5：头不变式
        import struct as _st

        pool_bytes = open(pool_path, "rb").read()
        hdr_bad = 0
        for obj, txt in idxr.items():
            oo = obj - pool_base_r
            ty, ln = _st.unpack_from("<II", pool_bytes, oo)
            if ty != 2 or not (1 <= ln <= MAX_OBJ_LEN) or ln != len(txt):
                hdr_bad += 1
                continue
            dec = pool_bytes[oo + 8:oo + 8 + 2 * ln].decode("utf-16-le", "replace")
            if dec != txt:
                hdr_bad += 1

        ok6 = (not bad) and obj0 == 0 and only4 == 0 and chain_extra == 0 and hdr_bad == 0
        # 交叉核对（仅当清单存在）：清单覆盖了多少结构对象 —— 用来证明「清单不是权威」
        cover = ""
        try:
            import os as _os

            if _os.path.exists(str_path):
                _covered, seen = _listing_cover(pool_path, pool_base_r, idxr, str_path)
                cover = " | 清单覆盖对象=%d/%d" % (seen, len(idxr))
        except Exception:  # noqa: BLE001 - 交叉核对失败不影响口径断言
            cover = ""
        detail = "对象=%d sites=%d(+8 %d/+4 %d) obj对=%d 串对=%d 函数=%d 串=%d" % (
            got["objects"], got["sites"], got["c8"], got["c4"],
            got["obj_pairs"], got["pairs"], got["funcs"], got["strings"],
        )
        if bad:
            detail += " | 数字漂移:" + ",".join(
                "%s %d≠%d" % (k, a, b) for k, (a, b) in bad.items())
        detail += " | obj+0=%d 只有+4的组=%d 仅+8的组缺%r 头异常=%d%s" % (
            obj0, only4, chain_extra, hdr_bad, cover)
        rec("6 归属口径锁死（对象枚举/四层/obj+0/字段链/头不变式）", ok6, detail)

    # ---------------- 报告（真实镜像口径） ----------------
    print("-" * 56)
    if real is not None:
        summ = real["summ"]
        print("真实镜像：文件 %s" % code_path)
        print("  函数(cut)=%d  池串对象=%d（结构扫描）" % (real["funcs"], real["index"]))
        print(
            "  四层：引用点=%d（+8 %d / +4 %d）→ (func,obj)=%d → (func,string)=%d "
            "→ 函数=%d / 不同串=%d"
            % (
                real["sites"],
                real["c8"],
                real["c4"],
                real["obj_pairs"],
                real["pairs"],
                summ["functions_with_strings"],
                summ["strings_attributed"],
            )
        )
        print("  未标注函数=%d（138 函数切分里完全无串归属的那批）" % summ["unlabeled"])
        print(
            "  Top5（不同串/函数）：%s  合计=%d/%d=%.1f%%"
            % (
                [(hex(t["func"]), t["strings"]) for t in real["top5"]],
                real["top5_sum"],
                summ["strings_attributed"],
                real["top5_pct"] * 100.0,
            )
        )
        for t in real["top5"]:
            info = real["labels"].get(t["func"], {})
            print(
                "    %#x  strings=%d  labels=%s  conf=%.3f"
                % (
                    t["func"],
                    t["strings"],
                    info.get("labels", []),
                    info.get("confidence", 0.0),
                )
            )
    else:
        print("真实镜像：跳过（无可用路径）")

    passed = sum(results)
    total = len(results)
    if total == 0:
        print("自检跳过")
        return 0
    if passed == total:
        print("自检 %d 项通过" % total)
        return 0
    print("自检 %d/%d 项通过" % (passed, total))
    return 1


if __name__ == "__main__":
    import sys

    sys.exit(_selftest())
