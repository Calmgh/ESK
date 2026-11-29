# ============================================================
#  ESK  ·  Calmgh06
#  Electronic Software Kit  |  x64 语义还原（骨架）
# ============================================================

"""x64lift.py —— 原生 x64 代码镜像的「语义还原骨架」（依赖 capstone）。

定位
----
输入是**运行时抓到的原生 x64 代码页 / 代码镜像**（例如 MQL EA 被 JIT 成的机器码
块），输出是**可读的伪代码骨架 + 结构统计**。本模块是「骨架」而不是「反编译器」：
它把机器码切成函数、切成基本块、抽出关键指令排成可读行，但**不重建表达式、不做
类型推断、不恢复变量名、不结构化控制流**（详见「不做什么」一节）。

与 MQL 的关系
-------------
**本模块不产出 MQL，也不解析 MQL。** 上游若能把 EX4/EX5 的 JIT 代码页 dump 出来，
本模块只把这些 x64 字节做「逆向骨架」。伪代码里出现的都是 x86-64 助记符
（``mov`` / ``call`` / ``jne`` …），**不是** ``OnTick`` / ``OrderSend`` 之类的
MQL 关键字，也**不可编译**。这是刻意的：MQL 源码级语义（类型、事件函数边界、
对象模型）在 JIT 之后不存在，任何声称「还原成 MQL 源码」的说法都不可信。

公共 API
--------
* ``X64LiftError(ValueError)``                —— 调用方错误（入参类型不对 / capstone 缺失）
* ``disasm(data, base=0, limit=None)``        —— 线性反汇编 → ``[{addr,size,mnemonic,op_str,bytes}]``
* ``find_functions(data, base=0)``            —— 三线索合并定函数 → ``[{start,end,evidence}]``
* ``basic_blocks(insns)``                     —— 按跳转/call/ret 切块 → ``[{start,end,insn_count,insns}]``
* ``call_graph(funcs, insns)``                —— 调用目标 → 调用者集合 ``{target: [caller_start,...]}``
* ``pseudo(func, insns)``                     —— 伪代码骨架文本（逐块注释 + 关键指令）
* ``report_mirror(data, base=0)``             —— 一键统计（函数数 / 指令数 / 平均长度）

``disasm`` 的 ``limit`` 是**指令条数上限**（``None`` 表示不限），不是字节数。

三条函数线索（``find_functions``）
---------------------------------
1. **prologue 模式**：函数序言字节特征（``push rbp`` / ``sub rsp,imm`` /
   ``mov [rsp+x],rbx`` / ``push rbx`` …）。**注意**：本样本里 JIT 代码普遍没有
   ``push rbp; mov rbp,rsp`` 的标准帧，所以序言表必须包含「无帧指针」形态。
2. **``ret`` / ``int3`` 收尾**：终结指令之后的下一条（非 ``int3`` 填充）是候选起点。
3. **直接 ``call`` / ``jmp`` 目标**：``call rel32`` / ``jmp rel32`` 的立即数落回镜像
   范围内的地址是候选起点。

三条线索合并成候选起点集合后，从每个起点向后扫描到第一个 ``ret``（或真实
``int3`` 尾巴）定出 ``end``；落在这段窗口内的其它候选起点被**吸收**（只并入
``evidence``，不单独成函数）。

本模块**不做什么**（这一节比上面重要）
------------------------------------
1. **不重建表达式**：不把 ``mov rax,[rbp-8]; add rax,5`` 还原成 ``x = x + 5``。
2. **不做类型推断**：不判断某个寄存器/栈槽是 int / double / 指针 / 结构体。
3. **不恢复变量名 / 函数名**：符号表在 JIT 之后不存在，全部用地址占位。
4. **不做控制流结构化**：不生成 ``if/while/for`` 嵌套；只按块线性罗列并标注跳转目标。
5. **不做过程间分析**：``call_graph`` 只给出可静态解析的边；JIT 代码里绝大多数
   ``call`` 是「寄存器间址」（``call rax``，经函数指针表），静态无法定目标——这些边
   直接缺失，不猜。少数能通过「同函数内近邻 ``lea reg,[rip+X]`` / ``movabs reg,imm``
   回填寄存器」启发式解析的，才计入（并明确标注为启发式）。
6. **不保证语义完整、不保证可编译**：本模块输出是「骨架」，用于人工快速定位
   关键调用/比较/分支，而不是可运行的还原结果。

已实测事实（本仓真实样本）
-------------------------
* 405,504 B 代码镜像（熵 6.095）：线性反汇编 **100% 覆盖**（无非法字节），约 8.3 万条
  指令；``ret`` 152 个、``int3`` 83 个；``call`` 5991 个**全部为寄存器间址**
  （``call r8/rax/r9…``），``e8 rel32`` 直接调用为 **0**。``jmp`` 1795 个（多为直接）。
* 4096 B 代码页（熵 5.476，七判据全部命中）：900 条指令；``call`` 54 个同样全是
  寄存器间址；``addsd/movapd`` 出现，说明混有浮点 SIMD 代码。
这两点决定了：真实镜像上的 ``find_functions`` 主要靠「序言 + ``ret``/``int3`` +
``jmp`` 目标」，``call_graph`` 的真实静态边几乎为空——这是如实结论，不是 bug。
"""

from __future__ import annotations

import re

try:  # capstone 为可选依赖（requirements.txt 标注「按需」）
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    from capstone.x86 import X86_OP_IMM, X86_OP_REG, X86_OP_MEM, X86_REG_RIP

    _CAPSTONE_OK = True
except Exception:  # pragma: no cover - 环境缺 capstone 时走错误分支
    Cs = None
    CS_ARCH_X86 = CS_MODE_64 = None
    X86_OP_IMM = 2
    X86_OP_REG = 1
    X86_OP_MEM = 3
    X86_REG_RIP = 41
    _CAPSTONE_OK = False

__all__ = [
    "X64LiftError",
    "disasm",
    "find_functions",
    "basic_blocks",
    "call_graph",
    "pseudo",
    "report_mirror",
    "PROLOGUE_PATTERNS",
]

_MODULE_TAG = "ESK x64lift · 语义还原骨架 · 非反编译器"


class X64LiftError(ValueError):
    """调用方错误：入参类型不对，或运行环境缺少 capstone。

    内容层面的「空 / 垃圾 / 非法字节」**不算**错误——那类输入一律返回空结果，
    不抛异常（自检第 5 项要求 garbage 不崩）。
    """


# ------------------------------------------------------------------
# prologue 字节模式（函数序言线索）
# ------------------------------------------------------------------
# 顺序有意义：先标准帧，再「无帧指针」形态（JIT 常见），最后是寄存器保存形态。
PROLOGUE_PATTERNS = [
    ("push_rbp_mov_frame", b"\x55\x48\x89\xe5"),      # push rbp; mov rbp,rsp
    ("push_rbp", b"\x55"),                             # push rbp（单独出现）
    ("sub_rsp_imm8", b"\x48\x83\xec"),                # sub rsp, imm8
    ("sub_rsp_imm32", b"\x48\x81\xec"),               # sub rsp, imm32
    ("mov_rsp_rbx", b"\x48\x89\x5c\x24"),             # mov [rsp+x], rbx
    ("mov_rsp_rcx", b"\x48\x89\x4c\x24"),             # mov [rsp+x], rcx
    ("mov_rsp_rdx", b"\x48\x89\x54\x24"),             # mov [rsp+x], rdx
    ("mov_rsp_rsi", b"\x48\x89\x74\x24"),             # mov [rsp+x], rsi
    ("mov_rsp_rdi", b"\x48\x89\x7c\x24"),             # mov [rsp+x], rdi
    ("push_rbx", b"\x40\x53"),                         # push rbx（REX 前缀形）
    ("push_rbp_r", b"\x40\x55"),                       # push rbp
    ("push_rsi", b"\x40\x56"),                         # push rsi
    ("push_rdi", b"\x40\x57"),                         # push rdi
    ("push_r12_r15", b"\x41\x54"),                    # push r12
    ("mov_rax_rsp", b"\x48\x8b\xc4"),                 # mov rax, rsp
    ("lea_rsp", b"\x48\x8d\x64\x24"),                 # lea rsp,[rsp+x]
]

_TERMINATORS = frozenset({"ret", "retf", "int3", "hlt", "ud2"})
_PADDING = frozenset({"int3", "nop"})
_IMM_RE = re.compile(r",\s*(-?0x[0-9a-fA-F]+|-?\d+)\s*$")


# ------------------------------------------------------------------
# 内部：入参 / 解码器
# ------------------------------------------------------------------
def _coerce_data(data):
    """把入参统一成 ``bytes``；类型不对抛 :class:`X64LiftError`。"""
    if isinstance(data, (bytes, bytearray)):
        return bytes(data)
    if isinstance(data, memoryview):
        return data.tobytes()
    raise X64LiftError(
        "data 必须是 bytes/bytearray/memoryview，收到 %r" % type(data).__name__
    )


_MD = None


def _md():
    """惰性构造并复用一个带 detail 的 capstone 解码器。"""
    global _MD
    if not _CAPSTONE_OK:
        raise X64LiftError(
            "缺少 capstone 依赖，无法反汇编。安装：pip install capstone"
        )
    if _MD is None:
        md = Cs(CS_ARCH_X86, CS_MODE_64)
        md.detail = True
        _MD = md
    return _MD


def _decode_detailed(data, base, limit=None):
    """返回 capstone 指令对象列表（含 operands），供结构分析用。"""
    if limit is not None:
        if not isinstance(limit, int) or limit < 0:
            raise X64LiftError("limit 必须是非负整数或 None，收到 %r" % (limit,))
    out = []
    for ins in _md().disasm(data, base):
        out.append(ins)
        if limit is not None and len(out) >= limit:
            break
    return out


def _decode_one(insn):
    """把一条公共 dict 指令重新解码成 capstone 对象（用于取操作数）。"""
    try:
        for i in _md().disasm(insn["bytes"], insn["addr"]):
            return i
    except Exception:  # noqa: BLE001 - 单条解码失败不应拖垮整体
        return None
    return None


# ------------------------------------------------------------------
# 公共：disasm
# ------------------------------------------------------------------
def disasm(data, base=0, limit=None):
    """线性反汇编。

    参数
    ----
    data : bytes/bytearray/memoryview
    base : 镜像在运行时的虚拟基址（指令 ``addr`` 会加这个偏移）
    limit: 最多解码的**指令条数**（``None`` 不限）

    返回
    ----
    ``list[dict]``，每条 ``{"addr", "size", "mnemonic", "op_str", "bytes"}``。

    说明
    ----
    capstone 线性扫描（非递归下降）；遇到无法解码的字节就**停止**并返回已解出的
    前缀——本仓两个真实样本都能 100% 覆盖，但垃圾输入会被截断，这是预期行为。
    """
    data = _coerce_data(data)
    if not isinstance(base, int) or base < 0:
        raise X64LiftError("base 必须是非负整数，收到 %r" % (base,))
    if not data:
        return []
    result = []
    for ins in _decode_detailed(data, base, limit):
        result.append(
            {
                "addr": ins.address,
                "size": ins.size,
                "mnemonic": ins.mnemonic,
                "op_str": ins.op_str,
                "bytes": bytes(ins.bytes),
            }
        )
    return result


# ------------------------------------------------------------------
# 内部：分支判定
# ------------------------------------------------------------------
def _is_jump(mnemonic):
    """是否为跳转类指令（``jmp`` 或条件跳转 ``jcc``）。"""
    return mnemonic == "jmp" or (mnemonic.startswith("j") and mnemonic != "jmp")


def _is_block_end(mnemonic):
    """该指令是否终止一个基本块。"""
    return _is_jump(mnemonic) or mnemonic == "call" or mnemonic in _TERMINATORS


def _imm_branch_target(insn_obj, allow_call=False):
    """从 capstone 指令对象取直接分支目标（仅当分支指令且操作数是立即数）。"""
    if insn_obj is None or not insn_obj.operands:
        return None
    m = insn_obj.mnemonic
    if not (_is_jump(m) or (allow_call and m == "call")):
        return None
    op = insn_obj.operands[0]
    if op.type == X86_OP_IMM:
        return op.imm
    return None


def _branch_target_of_dict(insn, allow_call=False):
    """从公共 dict 指令取直接分支目标（默认只认跳转；``allow_call`` 也认 ``call``）。"""
    return _imm_branch_target(_decode_one(insn), allow_call=allow_call)


def _has_immediate(op_str):
    """``op_str`` 形如 ``"eax, 5"`` / ``"rbx, 0x10"`` 时判为含立即数。"""
    return bool(_IMM_RE.search(op_str))


# ------------------------------------------------------------------
# 公共：find_functions
# ------------------------------------------------------------------
def find_functions(data, base=0):
    """用「序言模式 + ``ret``/``int3`` 收尾 + 直接 ``call``/``jmp`` 目标」三线索定函数。

    返回 ``list[dict]``，每个 ``{"start", "end", "evidence"}``：

    * ``start`` / ``end``：函数在运行时地址空间的半开区间 ``[start, end)``
    * ``evidence``：``list[str]``，命中的线索名（如 ``"prologue:sub_rsp_imm8"``、
      ``"after_ret"``、``"target_jmp"``、``"base"``）

    只保留「起点落在一条已成功解码的指令边界上」的候选，避免把指令中间偶然出现的
    序言字节当成函数头。``end`` 取从起点向后第一个 ``ret``（或非填充的 ``int3``
    尾巴）；窗口内其它候选起点被吸收（只并入 ``evidence``）。

    这是**启发式切分**：无符号表、无递归下降、无异常表参与，函数边界可能偏大或偏小。
    """
    data = _coerce_data(data)
    if not isinstance(base, int) or base < 0:
        raise X64LiftError("base 必须是非负整数，收到 %r" % (base,))
    if not data:
        return []

    det = _decode_detailed(data, base)
    if not det:
        return []

    addr_index = {ins.address: idx for idx, ins in enumerate(det)}
    starts = {}

    def _add(addr, ev):
        starts.setdefault(addr, set()).add(ev)

    # ---- 线索 1：prologue 模式（仅在指令边界上认） ----
    for name, pat in PROLOGUE_PATTERNS:
        pos = 0
        plen = len(pat)
        while True:
            j = data.find(pat, pos)
            if j < 0:
                break
            a = base + j
            if a in addr_index:
                _add(a, "prologue:" + name)
            pos = j + 1

    # ---- 线索 2：ret / int3 之后的下一条（跳过 int3 填充） ----
    _add(base, "base")
    for idx, ins in enumerate(det):
        if ins.mnemonic in ("ret", "retf", "int3"):
            nxt = idx + 1
            if nxt < len(det):
                nins = det[nxt]
                if nins.mnemonic not in _PADDING:
                    _add(nins.address, "after_" + ins.mnemonic)

    # ---- 线索 3：直接 call / jmp 目标 ----
    hi = base + len(data)
    for ins in det:
        if ins.mnemonic in ("call", "jmp") and ins.operands:
            op = ins.operands[0]
            if op.type == X86_OP_IMM and base <= op.imm < hi:
                _add(op.imm, "target_" + ins.mnemonic)

    # ---- 合并候选，扫描定界 ----
    cand = sorted(starts)
    funcs = []
    i = 0
    n = len(cand)
    while i < n:
        s = cand[i]
        if s not in addr_index:
            i += 1
            continue
        idx0 = addr_index[s]
        end = None
        j = idx0
        while j < len(det):
            ins = det[j]
            if j > idx0 and ins.mnemonic in ("ret", "retf"):
                end = ins.address + ins.size
                break
            if j > idx0 and ins.mnemonic == "int3":
                # 连续 int3 视为填充尾巴：函数在其前结束
                if j + 1 < len(det) and det[j + 1].mnemonic == "int3":
                    end = ins.address
                else:
                    end = ins.address + ins.size
                break
            j += 1
        if end is None:
            end = det[-1].address + det[-1].size

        evidence = set(starts[s])
        k = i + 1
        while k < n and cand[k] < end:
            evidence |= starts[cand[k]]
            k += 1

        funcs.append({"start": s, "end": end, "evidence": sorted(evidence)})
        i = k

    return funcs


# ------------------------------------------------------------------
# 公共：basic_blocks
# ------------------------------------------------------------------
def basic_blocks(insns):
    """按跳转 / ``call`` / ``ret`` 把一个指令序列切成基本块。

    返回 ``list[dict]``：``{"start", "end", "insn_count", "insns"}``，
    其中 ``insns`` 是切出的该块指令（公共 dict 形态）。

    切块规则（经典 leader 法，作用域限定在传入的 ``insns`` 内）：
    * 首条指令是 leader；
    * 任何跳转/``call``/``ret`` 的**下一条**是 leader；
    * 任何落回本序列范围内的直接跳转**目标**是 leader。

    ``insns`` 可以是一个函数的指令，也可以是整镜像——但整镜像切块会很碎，通常按函数调用。
    """
    if not insns:
        return []
    insns = sorted(insns, key=lambda x: x["addr"])
    addrs = set(i["addr"] for i in insns)

    leaders = {insns[0]["addr"]}
    for idx, ins in enumerate(insns):
        if _is_block_end(ins["mnemonic"]):
            if idx + 1 < len(insns):
                leaders.add(insns[idx + 1]["addr"])
        if _is_jump(ins["mnemonic"]):
            t = _branch_target_of_dict(ins)
            if t is not None and t in addrs:
                leaders.add(t)

    blocks = []
    cur = []
    for ins in insns:
        if cur and ins["addr"] in leaders:
            blocks.append(cur)
            cur = []
        cur.append(ins)
    if cur:
        blocks.append(cur)

    out = []
    for b in blocks:
        out.append(
            {
                "start": b[0]["addr"],
                "end": b[-1]["addr"] + b[-1]["size"],
                "insn_count": len(b),
                "insns": b,
            }
        )
    return out


# ------------------------------------------------------------------
# 公共：call_graph
# ------------------------------------------------------------------
def _resolve_reg_call_target(call_ins, insns, addr_pos, func_start, window=12):
    """启发式：``call reg`` 的 register 若在同函数近邻被 ``lea reg,[rip+X]`` 或
    ``mov/movabs reg, imm`` 写过，则回填成静态目标。找不到返回 ``None``。

    这是**一步回填**，不做数据流；跨块 / 复写 / 别名一律解析不出，属可接受的失真。
    """
    obj = _decode_one(call_ins)
    if obj is None or not obj.operands:
        return None
    op = obj.operands[0]
    if op.type != X86_OP_REG:
        return None
    want_reg = op.reg

    k = addr_pos - 1
    steps = 0
    while k >= 0 and steps < window:
        prev = insns[k]
        if prev["addr"] < func_start:
            break
        pobj = _decode_one(prev)
        if pobj is not None and pobj.operands:
            p0 = pobj.operands[0]
            if p0.type == X86_OP_REG and p0.reg == want_reg:
                if pobj.mnemonic == "lea" and len(pobj.operands) > 1:
                    mem = pobj.operands[1]
                    if mem.type == X86_OP_MEM and mem.mem.base == X86_REG_RIP:
                        return prev["addr"] + prev["size"] + mem.mem.disp
                if pobj.mnemonic in ("mov", "movabs"):
                    if len(pobj.operands) > 1 and pobj.operands[1].type == X86_OP_IMM:
                        return pobj.operands[1].imm
        k -= 1
        steps += 1
    return None


def call_graph(funcs, insns):
    """构建「调用目标 → 调用者起点集合」。

    返回 ``{target_addr: [caller_start, ...]}``（调用者按 ``funcs`` 的区间归属，
    列表去重并升序）。

    说明：真实 JIT 镜像里 ``call`` 几乎全是 ``call reg``（寄存器间址），可静态解析的
    边极少甚至为空——这是如实结论。能解析的两类：
    1. ``call rel32``（立即数目标）；
    2. 同函数近邻 ``lea reg,[rip+X]`` / ``mov/movabs reg,imm`` 回填的 ``call reg``（启发式）。
    """
    if not insns:
        return {}
    insns = sorted(insns, key=lambda x: x["addr"])
    pos = {ins["addr"]: idx for idx, ins in enumerate(insns)}

    spans = sorted((f["start"], f["end"]) for f in funcs)
    import bisect

    span_starts = [s for s, _e in spans]

    def enclosing(addr):
        idx = bisect.bisect_right(span_starts, addr) - 1
        if idx < 0:
            return None
        s, e = spans[idx]
        if s <= addr < e:
            return s
        return None

    edges = {}
    for ins in insns:
        if ins["mnemonic"] != "call":
            continue
        obj = _decode_one(ins)
        target = None
        caller = enclosing(ins["addr"])
        if obj is not None and obj.operands:
            op = obj.operands[0]
            if op.type == X86_OP_IMM:
                target = op.imm
            elif op.type == X86_OP_REG and caller is not None:
                target = _resolve_reg_call_target(
                    ins, insns, pos[ins["addr"]], caller
                )
        if target is None or caller is None:
            continue
        edges.setdefault(target, set()).add(caller)

    return {t: sorted(v) for t, v in sorted(edges.items())}


# ------------------------------------------------------------------
# 公共：pseudo
# ------------------------------------------------------------------
_PSEUDO_HEADER = [
    "; ==========================================================",
    "; 伪代码骨架 (pseudo-code skeleton) —— 不是 MQL，不可编译",
    "; 仅作语义还原占位：未做表达式重建 / 类型推断 / 变量名恢复 / 控制流结构化",
    "; ==========================================================",
]


def pseudo(func, insns):
    """输出一个函数的**伪代码骨架**（字符串）。

    结构：文件头声明（含「伪代码」「不可编译」）+ 每个基本块一行注释头 + 关键指令
    （``call`` / 带立即数的 ``mov`` / ``cmp``、``test`` / 跳转 / ``ret``）转可读行，
    其余指令按块折叠成一行 ``; ... N 条其他指令已折叠 ...``。

    **明确**：输出里只有 x86-64 助记符，没有 MQL 关键字，不能喂给 MQL 编译器。
    """
    func = func or {}
    start = func.get("start", 0) or 0
    end = func.get("end", 0) or 0

    lines = list(_PSEUDO_HEADER)
    lines.append(
        "; function 0x%x .. 0x%x  (insns=%d)" % (start, end, len(insns) if insns else 0)
    )
    lines.append("; ==========================================================")

    if not insns:
        lines.append("; <空函数：无指令>")
        return "\n".join(lines)

    blocks = basic_blocks(insns)
    for bi, b in enumerate(blocks):
        lines.append("")
        lines.append(
            "; ---- block %d  0x%x..0x%x  (%d insns) ----"
            % (bi, b["start"], b["end"], b["insn_count"])
        )
        folded = 0
        for ins in b["insns"]:
            m = ins["mnemonic"]
            op = ins["op_str"]
            if m == "call":
                lines.append("    call    %s" % op)
            elif _is_jump(m):
                lines.append("    %-7s %s" % (m, op))
            elif m in ("cmp", "test"):
                lines.append("    %-7s %s" % (m, op))
            elif m in ("mov", "movabs") and _has_immediate(op):
                lines.append("    %-7s %s" % (m, op))
            elif m in ("ret", "retf"):
                lines.append("    ret")
            else:
                folded += 1
        if folded:
            lines.append("    ; ... %d 条其他指令已折叠 ..." % folded)
    return "\n".join(lines)


# ------------------------------------------------------------------
# 公共：report_mirror（一键统计，供 __main__ 与外部报告用）
# ------------------------------------------------------------------
def report_mirror(data, base=0):
    """对一段代码镜像做端到端统计。

    返回 ``dict``：``size`` / ``insn_count`` / ``coverage`` / ``func_count`` /
    ``avg_func_bytes`` / ``avg_func_insns`` / ``block_count`` / ``ret`` / ``int3`` /
    ``call`` / ``direct_call`` / ``jmp`` / ``direct_jmp`` / ``unparsed_bytes``。
    """
    data = _coerce_data(data)
    if not data:
        return {
            "size": 0, "insn_count": 0, "coverage": 0.0, "func_count": 0,
            "avg_func_bytes": 0.0, "avg_func_insns": 0.0, "block_count": 0,
            "ret": 0, "int3": 0, "call": 0, "direct_call": 0, "jmp": 0,
            "direct_jmp": 0, "unparsed_bytes": 0,
        }
    insns = disasm(data, base=base)
    funcs = find_functions(data, base=base)
    covered = sum(i["size"] for i in insns)
    addr_index = {i["addr"]: i for i in insns}

    def _count_in_funcs(mnem):
        c = 0
        for ins in insns:
            if ins["mnemonic"] == mnem:
                c += 1
        return c

    direct_call = 0
    direct_jmp = 0
    for ins in insns:
        if ins["mnemonic"] in ("call", "jmp"):
            t = _branch_target_of_dict(ins, allow_call=True)
            if t is not None:
                if ins["mnemonic"] == "call":
                    direct_call += 1
                else:
                    direct_jmp += 1

    total_func_bytes = sum(f["end"] - f["start"] for f in funcs)
    total_func_insns = 0
    block_count = 0
    for f in funcs:
        f_ins = [addr_index[a] for a in addr_index if f["start"] <= a < f["end"]]
        f_ins.sort(key=lambda x: x["addr"])
        total_func_insns += len(f_ins)
        block_count += len(basic_blocks(f_ins))

    return {
        "size": len(data),
        "insn_count": len(insns),
        "coverage": (covered / len(data)) if data else 0.0,
        "func_count": len(funcs),
        "avg_func_bytes": (total_func_bytes / len(funcs)) if funcs else 0.0,
        "avg_func_insns": (total_func_insns / len(funcs)) if funcs else 0.0,
        "block_count": block_count,
        "ret": _count_in_funcs("ret"),
        "int3": _count_in_funcs("int3"),
        "call": _count_in_funcs("call"),
        "direct_call": direct_call,
        "jmp": _count_in_funcs("jmp"),
        "direct_jmp": direct_jmp,
        "unparsed_bytes": len(data) - covered,
    }


# ------------------------------------------------------------------
# 自检
# ------------------------------------------------------------------
def _selftest():
    """6 项自检，返回进程退出码（0 全过 / 1 有失败）。"""
    results = []

    def rec(name, ok, detail=""):
        results.append(bool(ok))
        print("  [%s] %s%s" % ("PASS" if ok else "FAIL", name, ("  — " + detail) if detail else ""))

    mirror_paths = [
        r"E:\ALL\AAAI\Works\RE\_ex4samples\_work\mt5test\out\D_tl_full\dumps\dump_00000225278a0000_63000.bin",
    ]
    page_paths = [
        r"E:\ALL\AAAI\Works\RE\_ex4samples\_work\exec\out\long2\snap_long2_0016.5\region_0000016d30450000.bin",
    ]

    def _load(paths):
        for p in paths:
            try:
                with open(p, "rb") as fh:
                    return p, fh.read()
            except OSError:
                continue
        return None, None

    print("== x64lift 自检 ==")

    # ---- 1) 合成已知 x64：disasm 条数正确 + find_functions 恰好 1 个 ----
    # push rbp; mov rbp,rsp; sub rsp,0x20; mov qword[rbp-8],5; mov eax,[rbp-8];
    # add rsp,0x20; pop rbp; ret   —— 共 8 条
    synth = bytes(
        [
            0x55,                                            # push rbp
            0x48, 0x89, 0xE5,                                # mov rbp, rsp
            0x48, 0x83, 0xEC, 0x20,                          # sub rsp, 0x20
            0x48, 0xC7, 0x45, 0xF8, 0x05, 0x00, 0x00, 0x00,  # mov qword [rbp-8], 5
            0x8B, 0x45, 0xF8,                                # mov eax, [rbp-8]
            0x48, 0x83, 0xC4, 0x20,                          # add rsp, 0x20
            0x5D,                                            # pop rbp
            0xC3,                                            # ret
        ]
    )
    di = disasm(synth, base=0x1000)
    ff = find_functions(synth, base=0x1000)
    ok1 = (len(di) == 8) and (len(ff) == 1) and ff[0]["start"] == 0x1000
    rec(
        "1 合成 push rbp/mov rbp,rsp/.../ret：disasm=8 条 & find_functions=1 个",
        ok1,
        "insns=%d funcs=%d start=%#x end=%#x"
        % (len(di), len(ff), ff[0]["start"] if ff else 0, ff[0]["end"] if ff else 0),
    )

    # ---- 2) 真实 405KB 镜像：find_functions > 10，报统计 ----
    mp, mdata = _load(mirror_paths)
    if mdata is None:
        rec("2 真实 405KB 镜像 find_functions>10（并报函数/指令/平均长度）", False,
            "镜像文件缺失：%s" % mirror_paths[0])
        mstat = None
    else:
        mstat = report_mirror(mdata, base=0x225278A0000)
        ok2 = mstat["func_count"] > 10
        rec(
            "2 真实 405KB 镜像 find_functions>10（并报函数/指令/平均长度）",
            ok2,
            "funcs=%d insns=%d avg_bytes=%.1f avg_insns=%.1f blocks=%d ret=%d int3=%d "
            "call=%d(direct=%d) jmp=%d(direct=%d) coverage=%.3f"
            % (
                mstat["func_count"], mstat["insn_count"], mstat["avg_func_bytes"],
                mstat["avg_func_insns"], mstat["block_count"], mstat["ret"],
                mstat["int3"], mstat["call"], mstat["direct_call"], mstat["jmp"],
                mstat["direct_jmp"], mstat["coverage"],
            ),
        )

    # ---- 3) basic_blocks 对含 jne 的函数给 >=2 块 ----
    ok3 = False
    d3 = "未找到含 jne 的函数"
    if mdata is not None:
        dins = disasm(mdata, base=0x225278A0000)
        idx = {i["addr"]: i for i in dins}
        ffs = find_functions(mdata, base=0x225278A0000)
        for f in ffs:
            f_ins = sorted(
                [idx[a] for a in idx if f["start"] <= a < f["end"]],
                key=lambda x: x["addr"],
            )
            if any(i["mnemonic"] == "jne" for i in f_ins):
                blks = basic_blocks(f_ins)
                ok3 = len(blks) >= 2
                d3 = "func=%#x insns=%d jne=%d blocks=%d" % (
                    f["start"],
                    len(f_ins),
                    sum(1 for i in f_ins if i["mnemonic"] == "jne"),
                    len(blks),
                )
                break
    rec("3 basic_blocks 对含 jne 的函数给 >=2 块", ok3, d3)

    # ---- 4) pseudo 含「伪代码」「不可编译」且不含 MQL 关键字 ----
    ok4 = False
    d4 = ""
    if mdata is not None:
        dins = disasm(mdata, base=0x225278A0000)
        idx = {i["addr"]: i for i in dins}
        ffs = find_functions(mdata, base=0x225278A0000)
        # 选一个中等大小、含 call 或 jne 的函数，便于展示
        target = None
        for f in ffs:
            f_ins = sorted([idx[a] for a in idx if f["start"] <= a < f["end"]],
                           key=lambda x: x["addr"])
            if 20 <= len(f_ins) <= 400 and any(
                i["mnemonic"] in ("call", "jne") for i in f_ins
            ):
                target = (f, f_ins)
                break
        if target is None and ffs:
            f = ffs[0]
            f_ins = sorted([idx[a] for a in idx if f["start"] <= a < f["end"]],
                           key=lambda x: x["addr"])
            target = (f, f_ins)
        if target:
            txt = pseudo(target[0], target[1])
            mql_kw = ["OnTick", "OrderSend", "#property"]
            has_decl = ("伪代码" in txt) and ("不可编译" in txt)
            has_mql = any(k in txt for k in mql_kw)
            ok4 = has_decl and not has_mql
            d4 = "decl=%s mql_kw_hit=%s lines=%d func=%#x" % (
                has_decl, has_mql, txt.count("\n") + 1, target[0]["start"])
        else:
            d4 = "无可用函数"
    rec("4 pseudo 含「伪代码/不可编译」且不含 MQL 关键字", ok4, d4)

    # ---- 5) 空 / 垃圾输入不崩 ----
    ok5 = True
    d5 = []
    cases = [
        ("empty", b"", 0),
        ("one", b"\x00", 0),
        ("zeros", b"\x00" * 256, 0),
        ("int3pad", b"\xcc" * 64, 0),
        ("random", bytes((i * 131 + 7) & 0xFF for i in range(512)), 0),
        ("badinsn", b"\x0f\xff\xff\xff", 0),
    ]
    for label, blob, b in cases:
        try:
            d = disasm(blob, base=b)
            fs = find_functions(blob, base=b)
            bs = basic_blocks(d)
            ps = pseudo({"start": b, "end": b + len(blob)}, d)
            d5.append("%s(ins=%d,fn=%d,blk=%d)" % (label, len(d), len(fs), len(bs)))
            if not isinstance(ps, str):
                ok5 = False
        except Exception as exc:  # noqa: BLE001
            ok5 = False
            d5.append("%s->EXC %r" % (label, exc))
    # 非法类型必须抛 X64LiftError（调用方错误）
    try:
        disasm("not bytes")  # type: ignore[arg-type]
        ok5 = False
        d5.append("str->NO-RAISE")
    except X64LiftError:
        d5.append("str->X64LiftError")
    rec("5 空/垃圾输入不崩（非法类型抛 X64LiftError）", ok5, " ".join(d5))

    # ---- 6) 真实 4096B 代码页：全链路跑通 ----
    pp, pdata = _load(page_paths)
    if pdata is None:
        rec("6 真实 4096B 代码页全链路（disasm→find→blocks→call_graph→pseudo）", False,
            "代码页缺失：%s" % page_paths[0])
    else:
        try:
            pbase = 0x16D30450000
            p_ins = disasm(pdata, base=pbase)
            p_idx = {i["addr"]: i for i in p_ins}
            p_funcs = find_functions(pdata, base=pbase)
            p_blocks = 0
            p_pseudo_ok = True
            for f in p_funcs:
                fi = sorted([p_idx[a] for a in p_idx if f["start"] <= a < f["end"]],
                            key=lambda x: x["addr"])
                p_blocks += len(basic_blocks(fi))
                if not isinstance(pseudo(f, fi), str):
                    p_pseudo_ok = False
            p_cg = call_graph(p_funcs, p_ins)
            ok6 = (len(p_ins) > 0 and len(p_funcs) > 0 and p_blocks > 0 and p_pseudo_ok)
            rec(
                "6 真实 4096B 代码页全链路（disasm→find→blocks→call_graph→pseudo）",
                ok6,
                "insns=%d funcs=%d blocks=%d call_graph_edges=%d"
                % (len(p_ins), len(p_funcs), p_blocks, len(p_cg)),
            )
        except Exception as exc:  # noqa: BLE001
            rec("6 真实 4096B 代码页全链路", False, "EXC %r" % (exc,))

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

    sys.exit(_selftest())
