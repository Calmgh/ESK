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
* ``find_functions(data, base=0)``            —— call/jmp 目标定边界（prologue 仅加分）→ ``[{start,end,evidence}]``
* ``basic_blocks(insns)``                     —— 按跳转/call/ret 切块 → ``[{start,end,insn_count,insns}]``
* ``call_graph(funcs, insns)``                —— 调用目标（寄存器常量传播）→ ``{target: [caller_start,...]}``
* ``attribute_strings(data, funcs, pool_region, strings, pool=None)`` —— 串常量
  （obj+8/obj+4）**逐 site + field** 归属到函数（对象枚举交给 ``x64sem.pool_index``）
* ``attribution_stats(attrib)``                —— 四层计数（引用点 / 对 / 函数 / 不同串）
* ``StringAttribution``                       —— ``{func: [record]}`` dict 子类（带 ``stats`` / ``warnings``）
* ``pseudo(func, insns)``                     —— 伪代码骨架文本（逐块注释 + 关键指令）
* ``report_mirror(data, base=0)``             —— 一键统计（函数数 / 指令数 / 平均长度）

``disasm`` 的 ``limit`` 是**指令条数上限**（``None`` 表示不限），不是字节数。

函数边界（``find_functions``）
------------------------------
**边界集合 = ``call`` 目标 ∪ ``jmp`` 目标 ∪ 文件首**，全都经轻量线性数据流还原
（``movabs reg,imm64`` / ``mov reg,reg``，``call`` 后按 MSVC ABI 作废
rax/rcx/rdx/r8–r11、保留 rbx/rbp/rsi/rdi/r12–r15）。``jmp`` 只取寄存器间址的
**尾调用**目标，普通 ``jmp rel32`` 是函数内分支、不算起点。``end`` 取下一个边界
（最后一个到文件尾）。

**prologue 字节特征仅作 ``evidence`` 加分项**，不作起点：本样里 prologue 命中
500+ 处，绝大多数落在函数体内部，当起点会把函数数从真实的 138 高估到 231。

本模块**不做什么**（这一节比上面重要）
------------------------------------
1. **不重建表达式**：不把 ``mov rax,[rbp-8]; add rax,5`` 还原成 ``x = x + 5``。
2. **不做类型推断**：不判断某个寄存器/栈槽是 int / double / 指针 / 结构体。
3. **不恢复变量名 / 函数名**：符号表在 JIT 之后不存在，全部用地址占位。
4. **不做控制流结构化**：不生成 ``if/while/for`` 嵌套；只按块线性罗列并标注跳转目标。
5. **不做完整过程间分析**：``call_graph`` 只给出可静态解析的边。JIT 代码里
   ``call`` 全部是「寄存器间址」（``call rax``，经函数指针表），但目标寄存器在本函数
   内由 ``movabs reg,imm64`` / ``mov reg,reg`` 装入常量；本模块用**轻量线性数据流**
   （见下）把这类目标还原成静态边。``call`` 之后按 MSVC ABI 作废
   rax/rcx/rdx/r8–r11，保留 rbx/rbp/rsi/rdi/r12–r15（证据：``mov rsi,rcx`` 存首参）。
   跨块、被内存改写、跨函数继承的别名仍会解析不出——这是可接受的失真，不猜。
6. **不保证语义完整、不保证可编译**：本模块输出是「骨架」，用于人工快速定位
   关键调用/比较/分支，而不是可运行的还原结果。

已实测事实（本仓真实样本）
-------------------------
* 405,504 B 代码镜像（熵 6.095）：线性反汇编 **100% 覆盖**（无非法字节），约 8.3 万条
  指令；``ret`` 152 个、``int3`` 83 个；``call`` 5991 个**全部为寄存器间址**
  （``call r8/rax/r9…``），``e8 rel32`` 直接调用为 **0**。``jmp`` 1795 个（1763 直接、
  20 寄存器间址、12 内存间址）。
* 寄存器常量传播实测：5991 条 ``call`` 里约 96.6% 的目标寄存器能在本函数内被
  ``movabs reg,imm64`` / ``mov reg,reg`` 线性数据流还原（``movabs rax,<tgt>; call rax``
  或把指针装进 r13/rsi 反复 call）；还原出的**镜像内不同目标恰好 138 个**，即真实
  函数数。prologue 字节模式命中 500+ 处、绝大多数落在函数体内部，因此**只能当
  evidence 加分项**，不能当函数起点（旧实现据此数出 231 个函数，偏多）。
* 串常量池在 p1（``0x22527903000`` 起 118,784 B）：对象布局 ``obj+0=type(2)``、
  ``obj+4=len``、``obj+8=UTF-16 文本``；代码用 ``movabs reg,<obj+8>`` 或
  ``movabs reg,<obj+4>`` 取址，**``obj+0`` 恒不出现**。p4（``0x2253304B000``）里的
  ``0x225332F2B60`` 是运行时上下文句柄，必须特判、不当串地址。
* 串归属四层（同镜像、同 138 切分，对象枚举交给 :func:`mkit.x64sem.pool_index` 的结构
  扫描）：**对象 496 / 引用点 455（+8 270 / +4 185）/ ``(func,string)`` 对 187 /
  函数 39 / 不同串 132 / ``obj+0`` = 0**。旧实现自己那套串对象枚举报 454（少 42 个对象），
  且把站点按 ``(func,obj)`` 折叠、``via`` 取首见，于是 161 条 ``+4`` 原始站点只剩 80 条带标签。
  现在**逐 site + field** 保留，:func:`attribution_stats` 出四层计数，与 ``x64sem`` 逐 site 相等。
* 4096 B 代码页（熵 5.476，七判据全部命中）：900 条指令；``call`` 54 个同样全是
  寄存器间址；``addsd/movapd`` 出现，说明混有浮点 SIMD 代码。
"""

from __future__ import annotations

import bisect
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
    "attribute_strings",
    "attribution_stats",
    "StringAttribution",
    "pseudo",
    "report_mirror",
    "PROLOGUE_PATTERNS",
    "CONTEXT_HANDLE",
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
# 内部：寄存器常量传播（轻量线性数据流）
# ------------------------------------------------------------------
# p4 里的运行时上下文句柄：不是串地址，串归属时特判跳过。
CONTEXT_HANDLE = 0x225332F2B60

# MSVC x64 ABI：call 之后作废易失寄存器，保留被调用者保存寄存器。
_CALLER_CLOBBER = ("rax", "rcx", "rdx", "r8", "r9", "r10", "r11")
_CALLEE_SAVED = ("rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15")

# 不写第一个操作数（或根本不是「写 GPR」）的助记符。
_NON_WRITE = frozenset(
    {
        "cmp", "test", "push", "call", "jmp", "ret", "retf", "nop", "int3",
        "hlt", "ud2", "bt", "ucomisd", "comisd", "addsd", "subsd", "mulsd",
        "divsd", "movsd", "movapd", "movaps", "movups", "movss", "cvtsi2sd",
        "cvttsd2si", "xorps", "pxor", "andpd", "orps", "prefetch", "lea",
    }
)

_REG_CANON = None


def _reg_canon_map():
    """构造「寄存器名 → 64 位规范名」映射（eax→rax、r8d→r8 等）。"""
    global _REG_CANON
    if _REG_CANON is not None:
        return _REG_CANON
    c = {}
    base64 = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp"]
    base64 += ["r%d" % i for i in range(8, 16)]
    for r in base64:
        c[r] = r
        if r.startswith("r") and r[1:].isdigit():
            c[r + "d"] = r
            c[r + "w"] = r
            c[r + "b"] = r
    c.update(
        {
            "eax": "rax", "ebx": "rbx", "ecx": "rcx", "edx": "rdx",
            "esi": "rsi", "edi": "rdi", "ebp": "rbp", "esp": "rsp",
            "ax": "rax", "bx": "rbx", "cx": "rcx", "dx": "rdx",
            "si": "rsi", "di": "rdi", "bp": "rbp", "sp": "rsp",
            "al": "rax", "ah": "rax", "bl": "rbx", "bh": "rbx",
            "cl": "rcx", "ch": "rcx", "dl": "rdx", "dh": "rdx",
            "sil": "rsi", "dil": "rdi", "bpl": "rbp", "spl": "rsp",
        }
    )
    _REG_CANON = c
    return c


def _canon_reg(reg_id):
    """capstone 寄存器 id → 64 位规范名（非 GPR 返回 ``None``）。"""
    if reg_id is None:
        return None
    nm = _md().reg_name(reg_id)
    return _reg_canon_map().get(nm)


def _gpr_written(insn_obj):
    """若该指令显式写一个 GPR（作为目的），返回其规范名；否则 ``None``。"""
    if insn_obj is None or not insn_obj.operands:
        return None
    m = insn_obj.mnemonic
    if m in _NON_WRITE or m.startswith("j"):
        return None
    op = insn_obj.operands[0]
    if op.type != X86_OP_REG:
        return None
    return _canon_reg(op.reg)


def _dataflow_targets(insns, reset_addrs=None):
    """轻量线性数据流：还原 ``call`` / ``jmp`` 的目标地址。

    ``insns`` 是按地址升序的 capstone 指令对象序列。返回
    ``{addr: (mnemonic, target_or_None)}``，仅收录 ``call`` / ``jmp`` 指令。

    规则：
    * ``movabs reg, imm64`` / ``mov reg, imm`` → 记录 ``reg = imm``；
    * ``mov reg, reg2`` → 若 ``reg2`` 已知则复制常量，否则作废 ``reg``；
    * ``lea reg, [rip+disp]`` → 记录绝对地址（附带启发式）；
    * 其余写 GPR 的指令 → 作废该寄存器；
    * ``call`` 处用登记表解析目标寄存器；解析后作废 rax/rcx/rdx/r8–r11，
      保留 rbx/rbp/rsi/rdi/r12–r15（MSVC ABI）；
    * ``ret`` / ``int3`` 以及 ``reset_addrs`` 中的地址清空整张表（函数边界）。
    """
    out = {}
    regmap = {}
    reset_addrs = reset_addrs or ()
    for ins in insns:
        if ins.address in reset_addrs:
            regmap = {}
        m = ins.mnemonic
        if m in ("call", "jmp"):
            op = ins.operands[0] if ins.operands else None
            tgt = None
            if op is not None:
                if op.type == X86_OP_IMM:
                    tgt = op.imm
                elif op.type == X86_OP_REG:
                    r = _canon_reg(op.reg)
                    if r is not None and r in regmap:
                        tgt = regmap[r]
            out[ins.address] = (m, tgt)
            if m == "call":
                for r in _CALLER_CLOBBER:
                    regmap.pop(r, None)
            continue
        if m in ("mov", "movabs") and len(ins.operands) >= 2:
            dst, src = ins.operands[0], ins.operands[1]
            if dst.type == X86_OP_REG:
                d = _canon_reg(dst.reg)
                if d is not None:
                    if src.type == X86_OP_IMM:
                        regmap[d] = src.imm
                        continue
                    if src.type == X86_OP_REG:
                        s = _canon_reg(src.reg)
                        if s is not None and s in regmap:
                            regmap[d] = regmap[s]
                        else:
                            regmap.pop(d, None)
                        continue
                    regmap.pop(d, None)
            continue
        if m == "lea" and len(ins.operands) >= 2:
            dst, src = ins.operands[0], ins.operands[1]
            if dst.type == X86_OP_REG:
                d = _canon_reg(dst.reg)
                if (
                    src.type == X86_OP_MEM
                    and src.mem.base == X86_REG_RIP
                    and d is not None
                ):
                    regmap[d] = ins.address + ins.size + src.mem.disp
                    continue
                if d is not None:
                    regmap.pop(d, None)
            continue
        w = _gpr_written(ins)
        if w is not None:
            regmap.pop(w, None)
        if m in ("ret", "retf", "int3"):
            regmap = {}
    return out


# ------------------------------------------------------------------
# 公共：find_functions
# ------------------------------------------------------------------
def find_functions(data, base=0):
    """用「``call`` 目标 + ``jmp`` 目标 + 文件首」定函数边界，prologue 只当 evidence。

    返回 ``list[dict]``，每个 ``{"start", "end", "evidence"}``：

    * ``start`` / ``end``：函数在运行时地址空间的半开区间 ``[start, end)``
    * ``evidence``：``list[str]``，加分线索（``"base"`` / ``"target_call"`` /
      ``"target_jmp"`` / ``"prologue:<name>"``）

    边界集合 = 数据流还原出的 ``call`` 目标 ∪ 寄存器间址 ``jmp``（尾调用）目标 ∪
    文件首，且只保留落在指令边界上的地址。``end`` 取下一个边界（最后一个到文件尾）。

    **prologue 字节模式仅作 evidence 加分项**：真实镜像里 prologue 命中 500+ 处，
    绝大多数位于函数体内部，若当作起点会严重高估函数数（旧实现数出 231，实际 138）。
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
    hi = base + len(data)

    # ---- 边界线索：call / jmp 目标（经轻量寄存器常量传播还原） ----
    targets = _dataflow_targets(det)
    # 只把「寄存器间址的 jmp」（尾调用，``jmp rax``）当边界；直接 ``jmp rel32`` 是
    # 函数内分支，不能当函数起点，否则会把每个基本块都当成一个函数。
    jmp_reg_addrs = set()
    for ins in det:
        if (
            ins.mnemonic == "jmp"
            and ins.operands
            and ins.operands[0].type == X86_OP_REG
        ):
            jmp_reg_addrs.add(ins.address)
    call_targets = set()
    jmp_targets = set()
    for addr, (mnem, tgt) in targets.items():
        if tgt is None or not (base <= tgt < hi):
            continue
        if mnem == "call":
            call_targets.add(tgt)
        elif mnem == "jmp" and addr in jmp_reg_addrs:
            jmp_targets.add(tgt)

    # ---- prologue：仅作为 evidence 加分项（在指令边界上认） ----
    prologue_hits = {}
    for name, pat in PROLOGUE_PATTERNS:
        pos = 0
        while True:
            j = data.find(pat, pos)
            if j < 0:
                break
            a = base + j
            if a in addr_index:
                prologue_hits.setdefault(a, set()).add("prologue:" + name)
            pos = j + 1

    boundaries = sorted((call_targets | jmp_targets | {base}) & set(addr_index))

    funcs = []
    nsc = len(boundaries)
    for i, s in enumerate(boundaries):
        end = boundaries[i + 1] if i + 1 < nsc else hi
        ev = set()
        if s == base:
            ev.add("base")
        if s in call_targets:
            ev.add("target_call")
        if s in jmp_targets:
            ev.add("target_jmp")
        ev |= prologue_hits.get(s, set())
        funcs.append({"start": s, "end": end, "evidence": sorted(ev)})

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
def call_graph(funcs, insns):
    """构建「调用目标 → 调用者起点集合」。

    返回 ``{target_addr: [caller_start, ...]}``（调用者按 ``funcs`` 的区间归属，
    列表去重并升序）。

    真实 JIT 镜像里 ``call`` 全是 ``call reg``（寄存器间址），但目标寄存器在本函数内
    由 ``movabs reg,imm64`` / ``mov reg,reg`` 装入常量；这里用与 ``find_functions``
    一致的**轻量线性数据流**还原目标（``call`` 后按 MSVC ABI 作废
    rax/rcx/rdx/r8–r11，保留 rbx/rbp/rsi/rdi/r12–r15），数据流在每个函数起点复位。
    解析出的目标可能是镜像外的 API 地址——照样计入（调用者已知即可）。
    """
    if not insns:
        return {}
    insns = sorted(insns, key=lambda x: x["addr"])

    objs = []
    for ins in insns:
        obj = _decode_one(ins)
        if obj is not None:
            objs.append(obj)
    reset = {f["start"] for f in funcs}
    targets = _dataflow_targets(objs, reset_addrs=reset)

    spans = sorted((f["start"], f["end"]) for f in funcs)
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
    for addr, (mnem, target) in targets.items():
        if mnem != "call" or target is None:
            continue
        caller = enclosing(addr)
        if caller is None:
            continue
        edges.setdefault(target, set()).add(caller)

    return {t: sorted(v) for t, v in sorted(edges.items())}


# ------------------------------------------------------------------
# 公共：attribute_strings（串常量归属）
# ------------------------------------------------------------------
class StringAttribution(dict):
    """``{func_start: [record, ...]}``，附带 ``stats`` 与 ``warnings``。

    保持普通 ``dict`` 的全部行为（老调用方按 ``{func: [record]}`` 用不会坏），
    另加两个属性：

    * ``stats``    —— 四层计数（见 :func:`attribution_stats`）
    * ``warnings`` —— ``list[str]``：清单式输入告警、文本不可解析告警
    """

    def __init__(self, *args, **kwargs):
        dict.__init__(self, *args, **kwargs)
        self.stats = {}
        self.warnings = []


def _text_of(v):
    """从索引值里取文本；**只在 ``isinstance(v, str)`` 时取**。

    这是类型守卫（旧实现把任何非 ``str`` 值写成 ``None``，于是 ``{obj: (idx, text)}``
    这类输入会**静默塌成一个 None**，再按文本去重就只剩 1 条）。现在：

    * ``str``                 → 原样返回
    * ``(idx, text)`` / ``[idx, text]`` → 取其中**第一个 str**（索引值常是元组）
    * ``{"text"|"value"|"s": str}``      → 取该字段
    * 其余 / 非 str          → ``None``（并计入 ``unknown``，不再冒充一个「空串」）
    """
    if isinstance(v, str):
        return v
    if isinstance(v, dict):
        for k in ("text", "value", "s", "string"):
            t = v.get(k)
            if isinstance(t, str):
                return t
        return None
    if isinstance(v, (tuple, list)):
        for e in v:
            t = _text_of(e)  # 递归：``((idx, text),)`` / ``(idx, text)`` 都能取到
            if t is not None:
                return t
        return None
    return None


def _normalize_string_index(strings, warnings):
    """归一化 ``strings`` → ``(smap, unknown)``。

    ``smap`` 是 ``{obj_addr: text|None}``（``None`` 表示对象已知、文本不可解析）；
    ``unknown`` 是这类对象的个数。检测到**清单式输入**（记录序列 / 只有地址没有文本）
    时向 ``warnings`` 里告警——对象枚举的唯一口径是 :func:`mkit.x64sem.pool_index`。
    """
    smap = {}
    unknown = 0
    listing = False

    if isinstance(strings, dict):
        for k, v in strings.items():
            try:
                a = int(k)
            except (TypeError, ValueError):
                raise X64LiftError("strings 字典键必须是整数对象地址，收到 %r" % (k,))
            t = _text_of(v)
            smap[a] = t
            if t is None:
                unknown += 1
    else:
        if isinstance(strings, (list, tuple)):
            listing = True
        for item in strings or []:
            if isinstance(item, dict):
                a = item.get("addr", item.get("address", item.get("obj")))
                if a is None:
                    raise X64LiftError("strings 记录缺少 addr：%r" % (item,))
                t = _text_of(item)
                smap[int(a)] = t
                if t is None:
                    unknown += 1
            elif isinstance(item, (tuple, list)) and len(item) >= 1:
                t = _text_of(item[1:]) if len(item) > 1 else None
                smap[int(item[0])] = t
                if t is None:
                    unknown += 1
            else:
                smap[int(item)] = None
                unknown += 1

    if listing:
        warnings.append(
            "strings 传入的是清单式序列（%d 条）：清单只是「见证集」，不是对象全集"
            "（本样 496 对象里清单只覆盖 450）。对象枚举请改用 x64sem.pool_index 的"
            "结构扫描结果，或直接传 pool=" % len(smap)
        )
    if unknown:
        warnings.append(
            "%d/%d 个对象的文本无法解析（非 str，已按 None 处理，不参与「不同串」计数）"
            % (unknown, len(smap))
        )
    return smap, unknown


def attribution_stats(attrib):
    """四层计数：引用点 / ``(func,obj)`` 对 / ``(func,string)`` 对 / 函数 / 不同串。

    「一次归属 = 一条 ``movabs`` + 一个对象」，四层必须分开报，不许互相顶替：

    * ``sites``     —— 引用点条数（= 记录条数，**逐 site + field**）
    * ``c8`` / ``c4`` —— ``field`` 为 ``+8`` / ``+4`` 的引用点条数
    * ``obj_pairs`` —— ``(func, obj)`` 去重对数
    * ``pairs``     —— ``(func, string)`` 去重对数（文本已知的那些）
    * ``funcs``     —— 有串归属的函数数
    * ``strings``   —— 不同文本数（``None`` 不参与）
    * ``unknown``   —— 文本不可解析的引用点条数
    """
    recs = []
    for _fs, lst in attrib.items():
        recs.extend(lst)
    obj_pairs = {(r["func"], r["obj"]) for r in recs}
    known = [r for r in recs if isinstance(r.get("text"), str)]
    str_pairs = {(r["func"], r["text"]) for r in known}
    return {
        "sites": len(recs),
        "c8": sum(1 for r in recs if r["field"] == "+8"),
        "c4": sum(1 for r in recs if r["field"] == "+4"),
        "obj_pairs": len(obj_pairs),
        "pairs": len(str_pairs),
        "funcs": len({r["func"] for r in recs}),
        "strings": len({r["text"] for r in known}),
        "unknown": len(recs) - len(known),
    }


def attribute_strings(data, funcs, pool_region, strings=None, pool=None):
    """把串池里的字符串对象**逐 site + field** 归属到引用它的函数。

    参数
    ----
    data        : 代码镜像 bytes（与 ``find_functions`` 同一段）
    funcs       : ``find_functions`` 的返回值（用于确定 base 与归属区间）
    pool_region : 串池所在区间 ``(base, size)``（也接受单个 base）；``None`` 表示不
                  限定区间。串常量实测在 p1（``0x22527903000``），不在 p4。
    strings     : 串对象索引 ``{obj_addr: text}``（``x64sem.pool_index`` 的返回值）。
                  也接受记录序列 ``[{"addr": int, "text": str}, ...]`` / ``(addr, text)``
                  / 直接 ``int`` 地址——但那是**清单式输入**，会告警（见 ``warnings``）。
    pool        : 串池原始字节。给了它就用 :func:`mkit.x64sem.pool_index` **结构扫描**
                  枚举对象（唯一口径：本样 **496** 个对象，清单口径只有 422/454）。
                  与 ``strings`` 二选一，``pool`` 优先。

    引用模式
    --------
    代码用 ``movabs reg, <p1 内地址>`` 取串地址，取的是对象头之后：
    ``obj+8``（UTF-16 文本指针，常见）或 ``obj+4``（长度字段）；**``obj+0`` 恒不出现**。
    因此给定 ``imm``，若 ``imm-8`` 或 ``imm-4`` 命中对象基址即归属该串。
    p4 的运行时上下文句柄 :data:`CONTEXT_HANDLE`（``0x225332F2B60``）特判跳过。

    返回
    ----
    :class:`StringAttribution`（``dict`` 子类）：``{func_start: [record, ...]}``，
    每个 **record 是一条 site+field**（不再按 ``(func, obj)`` 折叠）：

        {"site": movabs 地址, "field": "+8" / "+4", "func": 函数起点,
         "obj": 对象基址, "text": 文本或 None, "via": "obj+8" / "obj+4",
         "ref": 立即数, "addr": 同 obj（旧键，兼容保留）}

    列表按 ``(site, field)`` 升序；``.stats`` 是四层计数，``.warnings`` 是告警。
    """
    data = _coerce_data(data)
    if not data or not funcs:
        return StringAttribution()

    # ---- 归一化 pool_region → (pbase, pend) ----
    if pool_region is None:
        pbase = pend = None
    elif isinstance(pool_region, (tuple, list)):
        pbase = int(pool_region[0])
        psize = int(pool_region[1])
        pend = pbase + psize
    else:
        pbase = int(pool_region)
        psize = None
        pend = None

    warnings = []

    # ---- 对象枚举：唯一口径是结构扫描池字节 ----
    if pool is not None:
        if pbase is None:
            raise X64LiftError("给了 pool 时必须同时给 pool_region=(base, size)")
        try:  # 延迟导入：x64sem 顶层反过来 import 本模块，只能调用时导入
            from .x64sem import pool_index as _pool_index
        except (ImportError, ValueError):  # 直接 python mkit/x64lift.py 运行
            from x64sem import pool_index as _pool_index  # type: ignore

        size = psize if psize is not None else len(pool)
        idx = _pool_index(pool, pbase, size)
        smap = dict(idx)
        unknown = 0
    else:
        smap, unknown = _normalize_string_index(strings, warnings)

    funcs_sorted = sorted(funcs, key=lambda f: f["start"])
    starts = [f["start"] for f in funcs_sorted]

    def enclosing(addr):
        i = bisect.bisect_right(starts, addr) - 1
        if i < 0:
            return None
        f = funcs_sorted[i]
        if f["start"] <= addr < f["end"]:
            return f["start"]
        return None

    objset = set(smap)
    base = starts[0]
    insns = _decode_detailed(data, base)

    out = {}
    for ins in insns:
        if ins.mnemonic not in ("mov", "movabs") or len(ins.operands) < 2:
            continue
        if ins.operands[0].type != X86_OP_REG:
            continue
        if ins.operands[1].type != X86_OP_IMM:
            continue
        imm = ins.operands[1].imm
        if imm == CONTEXT_HANDLE:  # p4 运行时上下文句柄，非串地址
            continue
        obj = None
        field = None
        if (imm - 8) in objset:
            obj = imm - 8
            field = "+8"
        elif (imm - 4) in objset:
            obj = imm - 4
            field = "+4"
        if obj is None:
            continue
        # 护栏判 **obj**（不是 imm）：基址在池外的 8 字节窗口必须被挡掉
        if pbase is not None:
            if obj < pbase or (pend is not None and obj >= pend):
                continue
        fs = enclosing(ins.address)
        if fs is None:
            continue
        out.setdefault(fs, []).append(
            {
                "site": ins.address,
                "field": field,
                "func": fs,
                "obj": obj,
                "text": smap.get(obj),
                "via": "obj+8" if field == "+8" else "obj+4",
                "ref": imm,
                "addr": obj,  # 旧键，兼容保留
            }
        )

    attrib = StringAttribution(
        (fs, sorted(lst, key=lambda r: (r["site"], r["field"])))
        for fs, lst in sorted(out.items())
    )
    attrib.warnings = warnings
    attrib.stats = attribution_stats(attrib)
    return attrib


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
    ``call`` / ``direct_call`` / ``call_resolved`` / ``call_resolve_rate`` /
    ``jmp`` / ``direct_jmp`` / ``unparsed_bytes``。

    其中 ``direct_call`` 只数 ``call rel32`` 立即数目标（本样本为 0）；
    ``call_resolved`` 是经寄存器常量传播还原出目标的 ``call`` 数，
    ``call_resolve_rate = call_resolved / call``。
    """
    data = _coerce_data(data)
    if not data:
        return {
            "size": 0, "insn_count": 0, "coverage": 0.0, "func_count": 0,
            "avg_func_bytes": 0.0, "avg_func_insns": 0.0, "block_count": 0,
            "ret": 0, "int3": 0, "call": 0, "direct_call": 0, "call_resolved": 0,
            "call_resolve_rate": 0.0, "jmp": 0, "direct_jmp": 0,
            "unparsed_bytes": 0,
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

    # ---- call 目标解析率（轻量寄存器常量传播） ----
    dt = _dataflow_targets(_decode_detailed(data, base))
    call_total = _count_in_funcs("call")
    call_resolved = sum(
        1 for _a, (mnem, tgt) in dt.items() if mnem == "call" and tgt is not None
    )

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
        "call_resolved": call_resolved,
        "call_resolve_rate": (call_resolved / call_total) if call_total else 0.0,
        "jmp": _count_in_funcs("jmp"),
        "direct_jmp": direct_jmp,
        "unparsed_bytes": len(data) - covered,
    }


# ------------------------------------------------------------------
# 自检
# ------------------------------------------------------------------
def _selftest():
    """9 项自检（6 项原有 + 3 项新增），返回进程退出码（0 全过 / 1 有失败）。"""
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

    # ---- 7) 合成 movabs rax,0x1234; call rax → 必须解析出目标 0x1234 ----
    # 48 b8 imm64 = movabs rax, imm64 ; ff d0 = call rax ; c3 = ret
    def _movabs_call(tgt):
        return bytes([0x48, 0xB8]) + int(tgt).to_bytes(8, "little")

    b7 = _movabs_call(0x1234) + bytes([0xFF, 0xD0, 0xC3])
    d7 = _decode_detailed(b7, 0x2000)
    t7 = _dataflow_targets(d7)
    call_addrs = [a for a, (m, t) in t7.items() if m == "call"]
    tgt7 = t7[call_addrs[0]][1] if call_addrs else None
    cg7 = call_graph([{"start": 0x2000, "end": 0x2000 + len(b7)}], disasm(b7, base=0x2000))
    # clobber 校验：call 后再 call rax（未重装）应解析不出（rax 已按 ABI 作废）
    b7b = _movabs_call(0x1234) + bytes([0xFF, 0xD0, 0xFF, 0xD0, 0xC3])
    t7b = _dataflow_targets(_decode_detailed(b7b, 0x2000))
    resolved7b = sum(1 for _a, (m, t) in t7b.items() if m == "call" and t is not None)
    ok7 = (tgt7 == 0x1234) and (cg7.get(0x1234) == [0x2000]) and (resolved7b == 1)
    rec(
        "7 寄存器常量传播：movabs rax,0x1234; call rax → 目标 0x1234（call 后作废 rax）",
        ok7,
        "target=%s edges=%s clobber_resolved=%d/2"
        % (hex(tgt7) if tgt7 is not None else None, cg7.get(0x1234), resolved7b),
    )

    # ---- 8) 真实 405KB 镜像：函数数取边界集合规模，预期 ~138（±10%） ----
    ok8 = False
    d8 = ""
    if mdata is None:
        d8 = "镜像缺失"
    else:
        mb = 0x225278A0000
        mm = find_functions(mdata, base=mb)
        mcount = len(mm)
        m_ins = disasm(mdata, base=mb)
        m_addrs = set(i["addr"] for i in m_ins)
        ph = set()
        for _name, pat in PROLOGUE_PATTERNS:
            pos = 0
            while True:
                j = mdata.find(pat, pos)
                if j < 0:
                    break
                a = mb + j
                if a in m_addrs:
                    ph.add(a)
                pos = j + 1
        lo, hi = 138 * 0.9, 138 * 1.1
        ok8 = (lo <= mcount <= hi) and (len(ph) > mcount)
        d8 = "funcs=%d（预期 ~138，容许 %.0f..%.0f） prologue_hits=%d（远大于函数数，仅作 evidence）" % (
            mcount, lo, hi, len(ph),
        )
    rec("8 真实 405KB 镜像 函数数≈138（边界集合规模，prologue 仅加分）", ok8, d8)

    # ---- 9) 串常量归属：四条判据一次性验 ----
    #   9a 逐 site + field（不按 (func,obj) 折叠，两条 +4 站点都在）
    #   9b 护栏判 obj：imm=pbase 但 obj=pbase-8 必须被挡
    #   9c text 类型守卫：{obj: (idx, text)} 取出真文本，不再塌成 None
    #   9d 上下文句柄 CONTEXT_HANDLE 特判
    ok9 = False
    d9 = ""
    obj8, obj4 = 0x5100, 0x5120
    obj_out = 0x5000 - 8  # 基址在池外（pool 从 0x5000 起），其 +8 = 0x5000 落在池内
    b9 = (
        _movabs_call(obj8 + 8)            # movabs rax, obj+8
        + _movabs_call(obj4 + 4)          # movabs rax, obj+4
        + _movabs_call(obj4 + 4)          # 同 obj 的第二条 +4 站点（折叠会吃掉它）
        + _movabs_call(obj_out + 8)       # 基址在池外 → 必须被挡
        + _movabs_call(CONTEXT_HANDLE)    # movabs rax, <上下文句柄>
        + bytes([0xC3])                   # ret
    )
    f9 = [{"start": 0x3000, "end": 0x3000 + len(b9)}]
    # 9c：文本用 (idx, text) 元组给出 —— 旧实现会塌成 1 个 None
    st9 = {obj8: (3, "hello"), obj4: (5, "world"), obj_out: (0, "outside")}
    st9_list = [(obj8, (3, "hello")), (obj4, (5, "world")), (obj_out, (0, "outside"))]
    attr9 = attribute_strings(b9, f9, (0x5000, 0x1000), st9)
    got = attr9.get(0x3000, [])
    fields = [(g["field"], g["obj"], g["text"], g["site"]) for g in got]
    st9s = attr9.stats
    leak = [g for g in got if g["obj"] == obj_out]
    # 上下文句柄特判：即使 pool 覆盖 p4 且伪造一个 obj 恰好 +8 命中，也必须被跳过
    attr_ctx = attribute_strings(
        _movabs_call(CONTEXT_HANDLE) + bytes([0xC3]),
        [{"start": 0x4000, "end": 0x4000 + 11}],
        (0x2253304B000, 0x7DA000),
        [{"addr": CONTEXT_HANDLE - 8, "text": "fake"}],
    )
    ok9a = (
        len(got) == 3
        and [f for f, _o, _t, _s in fields] == ["+8", "+4", "+4"]
        and st9s["sites"] == 3
        and st9s["c8"] == 1
        and st9s["c4"] == 2
        and st9s["obj_pairs"] == 2
        and st9s["pairs"] == 2
        and st9s["funcs"] == 1
        and st9s["strings"] == 2
        and st9s["unknown"] == 0
    )
    ok9b = not leak
    ok9c = (
        [t for _f, _o, t, _s in fields] == ["hello", "world", "world"]
        and all(isinstance(t, str) for _f, _o, t, _s in fields)
    )
    ok9d = attr_ctx == {}
    # 9e 清单式输入必须告警（序列 / 只有地址没有文本）
    attr_list = attribute_strings(b9, f9, (0x5000, 0x1000), st9_list)
    warn_ok = any("清单式" in w for w in attr_list.warnings)
    attr_addr_only = attribute_strings(b9, f9, (0x5000, 0x1000), [obj8, obj4])
    warn_addr = any("清单式" in w for w in attr_addr_only.warnings) and any(
        "无法解析" in w for w in attr_addr_only.warnings
    )
    # 清单式输入仍要能对上逐 site 结果（告警不等于降级）
    same_as_dict = attr_list.stats == st9s
    ok9e = warn_ok and warn_addr and same_as_dict
    ok9 = ok9a and ok9b and ok9c and ok9d and ok9e
    d9 = (
        "sites=%d(+8 %d/+4 %d) 对=obj %d/str %d 函数=%d 串=%d | 折叠保留=%s "
        "护栏挡外=%d 文本=%s 清单告警=%s/%s 同结果=%s ctx_skipped=%s"
        % (
            st9s["sites"], st9s["c8"], st9s["c4"], st9s["obj_pairs"], st9s["pairs"],
            st9s["funcs"], st9s["strings"],
            [f for f, _o, _t, _s in fields] == ["+8", "+4", "+4"],
            len(leak), ok9c, warn_ok, warn_addr, same_as_dict, ok9d,
        )
    )
    rec("9 串归属五判据：逐 site+field / 护栏判 obj / text 守卫 / 句柄特判 / 清单告警",
        ok9, d9)

    # ---- 10) 真实镜像四层数字锁死（对象枚举交给 pool_index）----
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
    ok10 = False
    d10 = ""
    pool_path = (
        r"E:\ALL\AAAI\Works\RE\_ex4samples\_work\mt5test\out\D_tl_full\dumps"
        r"\dump_0000022527903000_1d000.bin"
    )
    pool_bytes = None
    for p in (pool_path,):
        try:
            with open(p, "rb") as fh:
                pool_bytes = fh.read()
            break
        except OSError:
            continue
    if mdata is None or pool_bytes is None:
        d10 = "镜像或池 dump 缺失（%s）" % pool_path
        rec("10 真实镜像四层锁死（对象 496 / 点 455 / 对 187 / 函数 39 / 串 132）",
            False, d10)
    else:
        try:
            from .x64sem import pool_index as _pool_index
        except (ImportError, ValueError):
            from x64sem import pool_index as _pool_index  # type: ignore
        pb, psz = 0x22527903000, 0x1D000
        mf = find_functions(mdata, base=0x225278A0000)
        attr10 = attribute_strings(
            mdata, mf, (pb, psz), pool=pool_bytes
        )
        got10 = dict(attr10.stats)
        got10["objects"] = len(_pool_index(pool_bytes, pb, psz))
        idx10 = _pool_index(pool_bytes, pb, psz)
        # obj+0：立即数恰等于某对象基址的指令数（必须 0）
        obj0 = 0
        for ins in _decode_detailed(mdata, 0x225278A0000):
            if ins.mnemonic not in ("mov", "movabs") or len(ins.operands) < 2:
                continue
            if ins.operands[1].type != X86_OP_IMM:
                continue
            if ins.operands[1].imm in idx10:
                obj0 += 1
        bad = {k: (got10.get(k), v) for k, v in LOCK.items() if got10.get(k) != v}
        ok10 = (not bad) and obj0 == 0 and not attr10.warnings
        d10 = (
            "对象=%d 点=%d(+8 %d/+4 %d) 对=%d 函数=%d 串=%d obj+0=%d"
            % (
                got10["objects"], got10["sites"], got10["c8"], got10["c4"],
                got10["pairs"], got10["funcs"], got10["strings"], obj0,
            )
        )
        if bad:
            d10 += " | 漂移:" + ",".join(
                "%s %d≠%d" % (k, a, b) for k, (a, b) in bad.items()
            )
        if attr10.warnings:
            d10 += " | 告警:" + "; ".join(attr10.warnings)
    rec("10 真实镜像四层锁死（对象 496 / 点 455 / 对 187 / 函数 39 / 串 132）",
        ok10, d10)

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
