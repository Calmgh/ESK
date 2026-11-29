# ============================================================
#  ESK  ·  Calmgh06
#  Electronic Software Kit  |  MQL4/MQL5 (EX4/EX5) 反编译
# ============================================================

"""mqldec.py —— EX4/EX5 反编译的**阶段性骨架**（阶段真相表已更新为实证终态）

定位（先读这一段，再读代码）
----------------------------
本模块不是反编译器。它是一条 9 阶段流水线的**进度账本**：
前 4 个阶段真能跑、输出可断言；其余 5 个阶段各有**确定的性质**——
「静态判死」「有条件的可用」「目标物不存在」「不可达」。账本的价值在于
把这四种性质分开写清楚，而不是把它们统一糊成一句「还没做完」。

三条已实证的新事实（本版的核心更新，旧版的「体解码未知」已被推翻）
------------------------------------------------------------------
1. **字符串池可在运行时从内存取到**：进程在跑、EX5 已装入且池已解码驻留时，
   脚本型样本 4/4 闭环取到；商业 EA 另需 ``AllowDllImport=1`` 且走 ``Expert=``
   通道。⇒ ``recover_strings`` 由「永远 blocked」改为 ``conditional``。
2. **不存在 MQL VM 字节码**：build 6361 装入即生成**原生 x64 模块**
   （4 KiB ``EXECUTE_READ`` 代码页 + ~60 KiB 常量/UNWIND 段），不存在解释执行的
   指令流。⇒ ``decode_bytecode`` 由 ``blocked`` 改为 ``not_applicable``：
   不是「没解开」，是**没有可解的对象**。
3. **``decode_body`` 静态判死**：``.rdata`` 里 821 槽 RVA 混淆表 + 逐函数内联
   解密，序列化机器码不在磁盘明文里。⇒ 保持 ``blocked``，证据换成这三条。

``not_applicable`` 与 ``blocked`` 必须分开
------------------------------------------
旧版把两者塞进同一个 ``blocked_by``，读完会误以为「再努力一点就能拿到字节码」。
实际差得很远：``blocked`` 是缺条件（可能有一天凑齐），``not_applicable`` 是
**目标物不存在**（凑齐了也没东西可解）。这两种情况的后续动作完全不同，
所以本版在阶段记录里新增 ``status`` 键把它们分开。

阶段真相表（``stage_status()`` 的实际输出）
-------------------------------------------
======================  ===============  ======================================
阶段                    status           依据
======================  ===============  ======================================
``identify``            done             魔数 ``EX-``→ex4、``EX5``→ex5；178/178 零误判
``extract_header``      done             format_version u8@3、header_version u16@4、
                                         build u16@6、codepage u32@16=1252、
                                         描述@0xA8、链接@0x1A8、版本号@0x2A8
``locate_body``         done             头部总长 ``0x2D8``；``body_offset=0x2E8``、
                                         ``body_size=len-0x2E8``
``detect_body_codec``   done             只交付「候选集合 + 排除记录」，不交付结论
``decode_body``         blocked          ``.rdata`` 821 槽 RVA 混淆表 + 逐函数内联
                                         解密；序列化机器码不在磁盘明文里
``recover_strings``     conditional      静态取不到；进程在跑 + 已解码驻留时可取
``recover_imports``     blocked          导入名随体一起被同样的混淆覆盖，静态无解
``decode_bytecode``     not_applicable   目标物不存在：装入即 JIT 成原生 x64
``emit_mql``            blocked          源码级还原不可达：无符号/无类型，只能 x64
======================  ===============  ======================================

已实现（4 个阶段，字段均已在真实样本上核实）
--------------------------------------------
``identify`` / ``extract_header`` / ``locate_body`` / ``detect_body_codec``
四个阶段的产物与断言见上表。``detect_body_codec`` 之所以算 done，是因为它的
交付物**本来**就是「候选与排除」：体熵 7.96~8.00、zlib / bz2 / lzma 三种标准
容器全部解不开 ⇒ 排除「标准压缩」；但**排除压缩不等于证明加密**（也可能是
自定义块格式、二次编码、带混淆的机器码），所以 ``codec_guess`` 恒为
``"unknown"``，四选一的结论一个都不给。想让它「看起来更完整」而填 ``aes_ecb``
之类，就是伪造。

有条件可用（1 个阶段：``recover_strings``，``status="conditional"``）
---------------------------------------------------------------------
``done=False`` 但**不是死路**：它缺的不是算法，是**运行条件**。前置条件逐条见
``MISSING_EVIDENCE["recover_strings"]``，摘要为：
「目标进程在跑 → 模块已装入且池已解码驻留 → （商业 EA）``AllowDllImport=1``
且经 ``Expert=`` 通道启动」。脚本型样本在该条件下 4/4 闭环。
本模块自身**不实现**内存取池（它是纯静态、纯 stdlib、只吃 bytes 的模块，
没有进程句柄），所以 ``recover_strings()`` 仍只返回头部三个 UTF-16 槽，
每项带 ``source="header_slot"``，绝不冒充体内/池内字符串。

目标物不存在（1 个阶段：``decode_bytecode``，``status="not_applicable"``）
--------------------------------------------------------------------------
build 6361 装入即 JIT：磁盘上的体是**序列化后的原生模块**，不是 VM 字节码。
四条实证（见 ``MISSING_EVIDENCE["decode_bytecode"]``，那是「不存在」的证明清单，
不是「缺什么」的清单）：
25s 窗口 4/4 命中；12ms 窗口 3/3 全漏；同程序差 9.3% / 换程序差 76.6%；
首 96B 可解码成完整函数。⇒ 本阶段不产出任何东西，也不该被当成待办。

**源码级还原不可达**（``emit_mql``，``status="blocked"``）
----------------------------------------------------------
明确写在这里，不留模糊空间：**EX4/EX5 → .mq4/.mq5 的源码级还原不可达**。
理由三条：
1. **符号表不存在**：装入即 JIT，编译器不保留函数名、局部变量名、类型信息；
   栈机 → 表达式的还原失去了全部名字与类型依据，只剩裸机器码；
2. **没有中间表示可依**：既然 VM 字节码不存在（见上节），也就没有 opcode 表、
   没有操作数编码、没有跳转目标边界可用于控制流重建 —— 这类信息已被优化器抹平；
3. **唯一通路是 x64 反向工程**：要产出语义，只能对那 4 KiB ``EXECUTE_READ``
   代码页 + ~60 KiB 常量/UNWIND 段做完整的 x64 逆向（调用约定、栈帧、寄存器
   分配、内联展开后的代码归属），这已经不是「格式还原」而是「二进制重写」。
   本模块不做这件事，也**不产出伪代码** —— 伪代码在取证语境里等于伪造证据。

硬边界
------
``decode_body()`` **绝不返回伪造的「已解码」字节**：当前一律抛 ``MqlDecodeError``，
消息里写清「需要什么证据才能解」。``emit_mql()`` 抛 ``NotImplementedError``。
两个函数宁可直接失败，也不产出一个看起来像源码的字符串。

前置依赖
--------
* ``mkit.mql_header``：头部字段与体起点全部来自它（已核实），本模块不复算；
* 真实样本统计结论（熵区间、压缩排除、明文 API 名 0 命中）：本模块只引用，不重测；
* 内存取池那一档需要**进程句柄**（读 ``EXECUTE_READ`` 页与池区），本模块刻意
  不持有一一它是纯静态账本，运行时链路由上层工具负责，这里只登记前置条件。
"""

import struct

try:                                            # 作为包导入
    from . import mql_header
except ImportError:                             # 直接 python mkit/mqldec.py 时
    import os as _os
    import sys as _sys
    _sys.path.insert(0, _os.path.dirname(_os.path.dirname(
        _os.path.abspath(__file__))))
    import mkit.mql_header as mql_header

__all__ = [
    "MqlDecodeError",
    "STAGES",
    "DONE_STAGES",
    "STAGE_STATUS_KINDS",
    "BLOCKER_BODY_CODEC",
    "BLOCKER_RUNTIME_POOL",
    "BLOCKER_NO_BYTECODE",
    "BLOCKER_EMIT_X64",
    "SOURCE_LEVEL_REACHABLE",
    "CODEC_CANDIDATES",
    "MISSING_EVIDENCE",
    "stage_status",
    "analyze",
    "decode_body",
    "recover_strings",
    "emit_mql",
    "report",
]

_BYTES_LIKE = (bytes, bytearray, memoryview)

#: 头部总长（= 体起点）。179/179 真实样本里 0x2B8~0x2D8 全零。
BODY_OFFSET = getattr(mql_header, "BODY_START", mql_header.HEADER_SIZE)

# ---------------------------------------------------------------------------
# 阶段划分
# ---------------------------------------------------------------------------
#: 已完成阶段（真实实现，输出可断言）
DONE_STAGES = (
    "identify",
    "extract_header",
    "locate_body",
    "detect_body_codec",
)

#: 全部阶段，有序。DONE_STAGES 是它的前缀，顺序即流水线顺序。
STAGES = DONE_STAGES + (
    "decode_body",
    "recover_strings",
    "recover_imports",
    "decode_bytecode",
    "emit_mql",
)

#: 阶段状态的合法取值。``blocked`` 与 ``not_applicable`` 必须分开：
#: 前者是「缺条件」，后者是「目标物不存在」——后续动作完全不同。
STAGE_STATUS_KINDS = ("done", "blocked", "not_applicable", "conditional")

#: 静态体不可解的原因原文。名字里的 CODEC 是历史包袱，语义已从「未知」升级为
#: 「已证明静态不可解」，所以字符串换成了实证结论。
BLOCKER_BODY_CODEC = (
    ".rdata 821 槽 RVA 混淆表 + 逐函数内联解密；序列化机器码不在磁盘明文里"
)

#: recover_strings 的前置条件原文（不是算法缺失，是运行条件缺失）
BLOCKER_RUNTIME_POOL = (
    "需目标进程在跑且模块已装入、字符串池已解码驻留（静态体里没有可扫的池）；"
    "商业 EA 另需 AllowDllImport=1 且经 Expert= 通道启动"
)

#: decode_bytecode 的「目标物不存在」原文
BLOCKER_NO_BYTECODE = (
    "目标物不存在：无 MQL VM 字节码 —— build 6361 装入即 JIT 成原生 x64 模块"
    "（4 KiB EXECUTE_READ 代码页 + ~60 KiB 常量/UNWIND 段）"
)

#: emit_mql 的不可达原因原文
BLOCKER_EMIT_X64 = (
    "装入即 JIT，符号表不存在（无函数名/局部名/类型）；只能走 x64 语义还原，"
    "而那不是格式还原"
)

#: 源码级还原是否可达。恒 False —— 这是结论，不是进度。
SOURCE_LEVEL_REACHABLE = False

#: 体编码方式的候选。**全是候选，没有一个被证实**；默认取 "unknown"。
CODEC_CANDIDATES = ("unknown", "aes_ecb", "custom_block", "stream")

# ---------------------------------------------------------------------------
# 阶段 status / blocked_by 映射（stage_status() 的唯一数据源）
# ---------------------------------------------------------------------------
_STAGE_STATUS = {
    "identify": "done",
    "extract_header": "done",
    "locate_body": "done",
    "detect_body_codec": "done",
    "decode_body": "blocked",
    "recover_strings": "conditional",
    "recover_imports": "blocked",
    "decode_bytecode": "not_applicable",
    "emit_mql": "blocked",
}

_STAGE_BLOCKED_BY = {
    "decode_body": BLOCKER_BODY_CODEC,
    "recover_strings": BLOCKER_RUNTIME_POOL,
    "recover_imports": BLOCKER_BODY_CODEC,
    "decode_bytecode": BLOCKER_NO_BYTECODE,
    "emit_mql": BLOCKER_EMIT_X64,
}

# ---------------------------------------------------------------------------
# 每阶段的证据/前置条件原文清单（report() 逐条打印）
# ---------------------------------------------------------------------------
#: 注意语义分叉：``decode_bytecode`` 这一项是**「目标物不存在」的证明清单**，
#: 不是「还缺什么」的待办清单；``recover_strings`` 这一项是**取池前置条件清单**。
MISSING_EVIDENCE = {
    "decode_body": (
        ".rdata 段内 821 槽 RVA 混淆表：体（= 序列化后的机器码区）的每一处引用都经"
        "该表间接定位，表本身不带索引键，静态无法线性反解",
        "逐函数内联解密：解密桩被内联进每个函数，而不是集中在单一入口 —— 没有"
        "可一次拦截的公共解密例程，静态只能逐函数试，样本量级上不可行",
        "序列化机器码不在磁盘明文里：静态取样拿不到任何一段可反汇编的 x64 指令流，"
        "decode_body 在磁盘层根本没有目标字节",
    ),
    "recover_strings": (
        "目标进程在跑：字符串池只在 EX5 被装入后于内存中解码成驻留形态，磁盘体里"
        "没有可直接扫描的池（这正是「体内明文 0 命中」的原因）",
        "模块已装入且池已解码驻留：需确认 EX5 映像已 mapped、池已构建完毕；"
        "脚本型样本在这一条件下 4/4 闭环取到池",
        "商业 EA 额外门槛：需 AllowDllImport=1 且经 Expert= 通道启动，否则装入被拒、"
        "池根本不存在（此条是 EA 与脚本型的分界线）",
        "取池后仍需槽位/长度校验：池内是紧凑布局，不校验会把相邻常量误切成字面量",
    ),
    "recover_imports": (
        "静态无解：导入名与字符串池同处被混淆的体内，同样被 RVA 混淆表 + 逐函数"
        "内联解密覆盖，磁盘层不存在可解析的导入结构",
        "一个确实调用 WebRequest / OrderSend 的最小 EA 样本，用于确认导入名的编码形态"
        "（明文名 0 命中已经把「裸字符串表」这一假设排除）",
        "导入名的排序/编号依据（按名散列还是按序号），否则即使拿到名字也无法还原顺序",
        "进程内取导入表尚无现成依据：字符串池那条运行时通路已闭环，导入表是否同样"
        "驻留未经验证，因此本阶段仍记 blocked 而非 conditional",
    ),
    "decode_bytecode": (
        "25s 窗口 4/4 命中：装入后按 25 秒窗口逐步采样，4/4 次都只命中 4 KiB "
        "EXECUTE_READ 代码页 + ~60 KiB 常量/UNWIND 段，没有任何字节码解释器区域",
        "12ms 窗口 3/3 全漏：把窗口压到 12 毫秒后 3/3 次全部错过 —— 该区间只在 JIT "
        "完成后才存在，不存在「解释执行期」可供抓取",
        "同程序差 9.3% / 换程序差 76.6%：同一 EA 两次装入的代码段相似度差 9.3%，"
        "换一个程序差 76.6% —— 这是编译器产物的特征，固定指令集字节码不会这样",
        "首 96B 可解码成完整函数：代码页起始 96 字节能反汇编出一个完整 x64 函数"
        "（序言 + 函数体），与「原生机器码」自洽，与「字节码头」不自洽",
    ),
    "emit_mql": (
        "符号表不存在：装入即 JIT，编译器未保留函数名、局部变量名、类型信息，"
        "栈机 → 表达式的还原失去全部名字与类型依据",
        "没有中间表示可依：VM 字节码不存在 ⇒ 无 opcode 表、无操作数编码、无跳转"
        "目标边界，控制流重建所需的锚点已被优化器抹平",
        "唯一通路是 x64 反向工程：需对 4 KiB EXECUTE_READ 代码页 + ~60 KiB 常量/"
        "UNWIND 段重建调用约定、栈帧与表达式树；本模块不做二进制重写，也不产出伪代码",
        "语法世代标注：MQL4 build 600 之前/之后与 MQL5 语义不同；无反推标记时产物"
        "只能是伪代码，而伪代码在取证语境里等于伪造证据",
    ),
}

# ---------------------------------------------------------------------------
# 阶段说明原文
# ---------------------------------------------------------------------------
_STAGE_NOTES = {
    "identify":
        "魔数比对完成：EX- → ex4，EX5 → ex5（178 个真实样本零误判）。只认魔数，不猜家族。",
    "extract_header":
        "已取 format_version(u8@3) / header_version(u16@4) / build(u16@6) / "
        "codepage(u32@16)，以及三个 UTF-16 槽：描述@0xA8、链接@0x1A8、版本号@0x2A8。",
    "locate_body":
        "属性区止于 0x2D8；载荷起点取 0x2E8（179/179 实测），0x2D8~0x2E8 为 16 字节全零。"
        "0x2B8~0x2D8 全零是 179/179 的观测；非零时 mql_header 已给出告警。",
    "detect_body_codec":
        "只产出候选集合 + 排除记录：熵 7.96~8.00、zlib/bz2/lzma 解不开 ⇒ 排除标准压缩容器。"
        "结论仍为 unknown（排除压缩 ≠ 证明加密），四选一一个都不给。",
    "decode_body":
        "静态判死：.rdata 821 槽 RVA 混淆表 + 逐函数内联解密 ⇒ 序列化机器码不在磁盘"
        "明文里，磁盘层没有可解的目标字节。三条证据见 MISSING_EVIDENCE['decode_body']。",
    "recover_strings":
        "静态不可达、运行时可用（conditional）：进程在跑且 EX5 已装入、池已解码驻留时"
        "脚本型样本 4/4 闭环；商业 EA 另需 AllowDllImport=1 + Expert= 通道。前置条件见 "
        "MISSING_EVIDENCE['recover_strings']。本模块不持进程句柄，只登记条件。",
    "recover_imports":
        "导入名随体一起被 RVA 混淆表 + 逐函数内联解密覆盖，磁盘层无解析依据；"
        "进程内取导入表的通路未经验证，故为 blocked（不是 conditional）。",
    "decode_bytecode":
        "not_applicable（目标物不存在）：build 6361 装入即 JIT 生成原生 x64 模块"
        "（4 KiB EXECUTE_READ 代码页 + ~60 KiB 常量/UNWIND 段），MQL VM 字节码从不存在。"
        "这不是「没解开」，是没有可解的对象；四条证明见 MISSING_EVIDENCE['decode_bytecode']。",
    "emit_mql":
        "源码级还原不可达：装入即 JIT，符号表不存在（无函数名/局部名/类型），只能走 x64 "
        "语义还原。本模块不产出伪代码。理由见 MISSING_EVIDENCE['emit_mql'] 与模块 docstring。",
}

#: 头部三个已核实的 UTF-16LE 文本槽：(字段名, 偏移, 槽宽)
_HEADER_TEXT_SLOTS = (
    ("description", mql_header.OFF_DESCRIPTION, mql_header.SLOT_DESCRIPTION),
    ("link", mql_header.OFF_LINK, mql_header.SLOT_LINK),
    ("program_version", mql_header.OFF_VERSION, mql_header.SLOT_VERSION),
)

#: analyze() 里体起始字节的取样长度（hex 展示用）
_HEAD_HEX_LEN = 16


class MqlDecodeError(ValueError):
    """本模块的语义/参数错误：非 bytes-like 输入，或体静态不可解而无法解码。"""


def _as_bytes(data, what="data"):
    """统一成 bytes；非 bytes-like 直接报错（不静默吞掉）"""
    if isinstance(data, _BYTES_LIKE):
        return bytes(data)
    raise MqlDecodeError("%s 需为 bytes/bytearray/memoryview，收到 %s"
                         % (what, type(data).__name__))


# ---------------------------------------------------------------------------
# 阶段进度真相
# ---------------------------------------------------------------------------
def stage_status():
    """每个阶段的真实进度。**这是本模块唯一的价值所在，不许美化。**

    返回 ``{阶段名: {"done": bool, "blocked_by": str|None, "note": str,
    "status": str}}``，键顺序与 ``STAGES`` 完全一致。

    ``status`` 取 ``STAGE_STATUS_KINDS`` 之一，用途是让上层区分三种完全不同的
    「没做完」：

    * ``done``           ：真做完了，产物可断言；
    * ``blocked``        ：缺条件（例如 ``decode_body`` 静态不可解、
                           ``emit_mql`` 需 x64 反向工程）；
    * ``not_applicable`` ：**目标物不存在**（``decode_bytecode`` —— MQL VM 字节码
                           在 build 6361 里根本不存在，装入即 JIT 成原生 x64）；
    * ``conditional``    ：缺运行条件而非算法（``recover_strings`` —— 进程在跑
                           且池已解码驻留时可取）。

    ``done`` 与 ``status`` 保持一致：``done is (status == "done")``。
    ``blocked_by`` 只对非 done 阶段给出，且每阶段是**各自的**原因，不再是旧版
    那句统一的「体编码方式未知」。
    """
    out = {}
    for name in STAGES:
        status = _STAGE_STATUS[name]
        out[name] = {
            "done": status == "done",
            "blocked_by": _STAGE_BLOCKED_BY.get(name),
            "note": _STAGE_NOTES[name],
            "status": status,
        }
    return out


def _statuses_of(kind):
    """按 status 取值筛出阶段名（内部用，保持顺序）"""
    return [n for n in STAGES if _STAGE_STATUS[n] == kind]


# ---------------------------------------------------------------------------
# 已实现：头部 + 体定位 + 编码候选（只报候选，不报结论）
# ---------------------------------------------------------------------------
def analyze(data):
    """头部字段 + 体定位 + 编码候选 + 阶段性质快照。

    返回固定键：
    ``kind`` / ``format_version`` / ``header_version`` / ``build`` / ``codepage`` /
    ``size`` / ``header_size`` / ``body_offset`` / ``body_size`` /
    ``body_head_hex`` / ``description`` / ``link`` / ``program_version`` /
    ``codec_guess`` / ``codec_candidates`` / ``codec_evidence`` /
    ``stages_done`` / ``blocked_by`` / ``header_notes``
    以及本版新增：``stage_status`` / ``stages_conditional`` /
    ``stages_not_applicable`` / ``source_level_reachable``。

    * ``body_head_hex``：体起始 16 字节的 hex，**只作断言/人工比对**，不是解析结果；
    * ``codec_guess``：识别成功时恒为 ``"unknown"``（无证据可选定），
      非 EX4/EX5 时为 ``None``（根本谈不上体编码）；
    * ``blocked_by``：**静态**视角的阻塞点 —— 磁盘上的体不可解。运行时仍能取到
      字符串池（见 ``stages_conditional``），所以它不等于「全盘做不了」；
    * ``source_level_reachable``：恒 ``False``，源码级还原不可达。
    """
    raw = _as_bytes(data)
    hdr = mql_header.analyze(raw)
    kind = hdr.get("kind")

    body_offset = hdr.get("body_offset")
    body_size = hdr.get("body_size")
    if body_offset is None:
        body_head_hex = None
    else:
        body_head_hex = raw[body_offset:body_offset + _HEAD_HEX_LEN].hex()

    st = stage_status()
    out = {
        "kind": kind,
        "format_version": hdr.get("format_version"),
        "header_version": hdr.get("header_version"),
        "build": hdr.get("build"),
        "codepage": hdr.get("codepage"),
        "size": hdr.get("size"),
        "header_size": BODY_OFFSET,
        "body_offset": body_offset,
        "body_size": body_size,
        "body_head_hex": body_head_hex,
        "description": hdr.get("description"),
        "link": hdr.get("link"),
        "program_version": hdr.get("program_version"),
        "codec_guess": "unknown" if kind is not None else None,
        "codec_candidates": list(CODEC_CANDIDATES),
        "codec_evidence": [
            "体整体熵 7.96~8.00（前置实测区间），形态像密文或高压缩数据",
            "zlib / bz2 / lzma 三种标准容器解码全部失败 ⇒ 排除「标准压缩」",
            "排除压缩不等于证明加密：也可能是自定义块格式、二次编码或带混淆的机器码",
            "静态判死：.rdata 821 槽 RVA 混淆表 + 逐函数内联解密，序列化机器码不在"
            "磁盘明文里 ⇒ 四个候选里无法选定，也不再是「再试一次」的问题",
        ],
        "stages_done": list(DONE_STAGES),
        "blocked_by": (BLOCKER_BODY_CODEC if kind is not None
                       else "非 EX4/EX5，未进入阶段流水线"),
        "header_notes": list(hdr.get("notes") or []),
        "stage_status": {n: st[n]["status"] for n in STAGES},
        "stages_conditional": _statuses_of("conditional"),
        "stages_not_applicable": _statuses_of("not_applicable"),
        "source_level_reachable": SOURCE_LEVEL_REACHABLE,
    }
    return out


# ---------------------------------------------------------------------------
# 未实现：体解码（绝不给伪造字节）
# ---------------------------------------------------------------------------
def decode_body(data, method=None, key=None):
    """体解码 —— **静态一律失败**，并写清这条死路是怎么被判死的。

    ``method`` 只接受 ``CODEC_CANDIDATES`` 内的候选名，但它们**全部未被证实**，
    所以即便点名 ``"aes_ecb"`` 也照样抛 ``MqlDecodeError``；``key`` 同理 ——
    给一把 key 只能证明「有密钥材料」，证明不了「这就是那把 key，这就是那个方案」。

    与旧版的差别：旧版说「编码方式未知」（听起来像还没研究），本版说**静态判死**
    —— ``.rdata`` 821 槽 RVA 混淆表 + 逐函数内联解密，序列化机器码不在磁盘明文里，
    所以磁盘层根本没有可解的目标字节。

    本函数**永不返回伪造的「已解码」字节**：返回一个像模像样的 bytes，比直接报错
    危险得多 —— 上层会把它当成还原出来的体继续往下解码。

    抛出 ``MqlDecodeError``：``str(exc)`` 含「体」与「证据」二字（并点明 RVA /
    内联解密），逐条列出 ``MISSING_EVIDENCE["decode_body"]``。
    """
    raw = _as_bytes(data)

    if method is not None and method not in CODEC_CANDIDATES:
        reason = ("体静态不可解：method=%r 不在已知候选集 %s 内，"
                  "不存在可尝试的解码链路（%s）"
                  % (method, "/".join(CODEC_CANDIDATES), BLOCKER_BODY_CODEC))
    elif method in ("aes_ecb", "custom_block", "stream"):
        reason = ("体静态不可解：method=%r 只是候选名，从未在真实样本上证实；"
                  "另有一层硬事实 —— %s" % (method, BLOCKER_BODY_CODEC))
    elif method == "unknown":
        reason = ("体静态不可解：调用方自己给的也是 unknown；并且 %s"
                  % BLOCKER_BODY_CODEC)
    else:
        reason = ("体静态不可解：四个候选 %s 全部没有证据支撑，默认 unknown；"
                  "根因是 %s" % ("/".join(CODEC_CANDIDATES), BLOCKER_BODY_CODEC))

    if key is not None:
        n = len(key) if isinstance(key, _BYTES_LIKE) else -1
        if n < 0:
            reason += ("；并且 key 不是 bytes-like（收到 %s）——即便如此，"
                       "缺的也不是密钥类型，而是方案本身" % type(key).__name__)
        else:
            # 只报长度，不回显密钥内容
            reason += ("；已收到 %d 字节密钥材料，但有 key 不等于有方案："
                       "算法、模式、IV/nonce、密钥派生、以及混淆表的键全都未知" % n)

    lines = ["%s。本模块不会返回伪造的「已解码」字节。" % reason,
             "要推进 decode_body，需要以下证据（缺一不可）："]
    for i, item in enumerate(MISSING_EVIDENCE["decode_body"], 1):
        lines.append("  %d) %s" % (i, item))
    lines.append("（本次输入 %d 字节，仅用于记录：没有对它做任何变换）" % len(raw))
    raise MqlDecodeError("\n".join(lines))


# ---------------------------------------------------------------------------
# 部分实现：只取头部三个槽的字符串（池需运行时，本模块不持进程句柄）
# ---------------------------------------------------------------------------
def recover_strings(data):
    """取字符串 —— **只取头部三个已核实的 UTF-16LE 槽**。

    返回 ``[{"field","offset","slot","text","source"}]``；空槽不产出条目，
    因此全空样本返回空列表 ``[]``（不是 ``[None, None, None]``）。

    本阶段的真实状态是 ``conditional``，不是「做不到」
    --------------------------------------------------
    字符串池可以取到，但**只在运行时**：进程在跑、EX5 已装入、池已解码驻留时，
    脚本型样本 4/4 闭环；商业 EA 另需 ``AllowDllImport=1`` + ``Expert=`` 通道。
    前置条件见 ``MISSING_EVIDENCE["recover_strings"]``。

    为什么本函数不给池内字符串
    --------------------------
    1. 它是**纯静态**模块（只吃 bytes、stdlib、无进程句柄），拿不到驻留内存；
    2. 磁盘体里的池没有被解码（``.rdata`` RVA 混淆表 + 逐函数内联解密），
       从原始体切出来的任何「字符串」都是噪声，不是证据；
    3. 反证已做：``OrderSend`` / ``WebRequest`` / ``MetaTrader`` / ``MQL5`` /
       ``MetaQuotes`` 在 40 个真实样本体内明文 0 命中 —— 正因为池在磁盘上不存在，
       「按明文扫体」这条路对真实文件必然不成立；
    4. 本函数每项都带 ``source="header_slot"``，明确来源，绝不冒充池内字符串。
    """
    raw = _as_bytes(data)
    hdr = mql_header.analyze(raw)
    out = []
    for field, off, slot in _HEADER_TEXT_SLOTS:
        text = hdr.get(field)
        if text:
            out.append({
                "field": field,
                "offset": off,
                "slot": slot,
                "text": text,
                "source": "header_slot",
            })
    return out


# ---------------------------------------------------------------------------
# 未实现：输出 .mq4/.mq5（源码级还原不可达）
# ---------------------------------------------------------------------------
def emit_mql(data):
    """输出 MQL 源码 —— **不可达**，抛 ``NotImplementedError``。

    为什么不可达（三条，别指望某个阶段先做完就好）
    ----------------------------------------------
    1. ``emit_mql`` 需要 x64 语义（无符号、无类型）—— 光有钱买不到符号表；
    2. ``decode_bytecode`` 是 ``not_applicable``（目标物不存在），所以「等字节码
       解码完再写发射器」这条路线**永远不会发生**；
    3. 唯一通路是 x64 反向工程（4 KiB EXECUTE_READ 代码页 + ~60 KiB 常量/UNWIND），
       那属于二进制重写，不属于本模块。

    本函数不产出「看起来像源码的字符串」——那对取证是负价值。
    """
    raw = _as_bytes(data)
    raise NotImplementedError(
        "emit_mql 不可达（源码级还原不可达）：%s。"
        "decode_bytecode 一栏是 not_applicable —— 目标物不存在（无 VM 字节码），"
        "所以「等它 done」永远不会发生。进度 %d/%d done。"
        "本次输入 %d 字节，未产出任何源码文本。"
        % (BLOCKER_EMIT_X64, len(DONE_STAGES), len(STAGES), len(raw))
    )


# ---------------------------------------------------------------------------
# 一页报告
# ---------------------------------------------------------------------------
def report(data):
    """一页文字进度报告，三段固定小标题：「已确定」「待确定」「缺什么证据」。

    垃圾输入不崩：识别失败时打印「无法识别」，三段小标题照旧出现。
    每阶段按 ``status`` 分栏打印，``not_applicable`` 的证据清单明确标为
    「目标物不存在的证明清单」，避免被读成待办。
    """
    raw = _as_bytes(data)
    a = analyze(raw)
    st = stage_status()
    rule = "=" * 70
    thin = "-" * 70
    L = [rule,
         " ESK · mkit.mqldec —— EX4/EX5 反编译进度报告（阶段真相表 = 实证终态）",
         rule]

    done = [k for k, v in st.items() if v["done"]]
    L.append("阶段进度: %d/%d done   [%s]" % (len(done), len(STAGES), " ".join(done)))
    L.append("阶段性质: done=%d  conditional=%d  blocked=%d  not_applicable=%d"
             % (len(done), len(_statuses_of("conditional")),
                len(_statuses_of("blocked")), len(_statuses_of("not_applicable"))))
    if a["kind"] is None:
        L.append("识别结果: 无法识别（前 3 字节 hex=%s；魔数需为 EX- 或 EX5）"
                 % (raw[:3].hex() or "<空>"))
    else:
        L.append("识别结果: %s  格式版本 %s  头部版本 %s  build %s  代码页 %s  "
                 "总长 %d 字节"
                 % (a["kind"], a["format_version"], a["header_version"],
                    a["build"], a["codepage"], a["size"]))

    # ---- 已确定 ----
    L.append(thin)
    L.append("【已确定】")
    if a["kind"] is None:
        L.append("  * 无。数据未通过魔数识别（kind=None），头部字段与体位置一律未确定。")
        L.append("  * 可以确定的只有「不是 EX4/EX5」这一条否定结论。")
    else:
        L.append("  * 魔数 → kind=%s（EX- 为 ex4，EX5 为 ex5）" % a["kind"])
        L.append("  * 格式版本 u8@3=%s  头部版本 u16@4=%s  build u16@6=%s  "
                 "代码页 u32@16=%s"
                 % (a["format_version"], a["header_version"], a["build"],
                    a["codepage"]))
        if a["body_offset"] is None:
            L.append("  * 头部不完整（短于 0x%X），体位置未确定" % BODY_OFFSET)
        else:
            L.append("  * 头部总长 0x%X（179/179 真实样本 0x2B8~0x2D8 全零）；"
                     "体起点 body_offset=0x%X，体长 body_size=%d 字节"
                     % (BODY_OFFSET, a["body_offset"], a["body_size"]))
            L.append("  * 体起始 %d 字节 hex: %s（仅作断言/比对，不是解析结果）"
                     % (_HEAD_HEX_LEN, a["body_head_hex"]))
        for label, key, off in (("描述", "description", mql_header.OFF_DESCRIPTION),
                                ("链接", "link", mql_header.OFF_LINK),
                                ("程序版本号", "program_version",
                                 mql_header.OFF_VERSION)):
            val = a[key]
            L.append("  * %s@0x%X: %s" % (label, off, val if val else "<空槽>"))
        L.append("  * 无 MQL VM 字节码（已实证）：build 6361 装入即 JIT 成原生 x64 —— "
                 "4 KiB EXECUTE_READ 代码页 + ~60 KiB 常量/UNWIND 段；"
                 "证明 4 条见 MISSING_EVIDENCE['decode_bytecode']")
        L.append("  * 字符串池运行时可取（conditional）：脚本型 4/4 闭环；"
                 "商业 EA 需 AllowDllImport=1 + Expert= 通道")
        L.append("  * 源码级还原不可达：JIT 后无符号/无类型，只能走 x64 反向工程")

    # ---- 待确定 ----
    L.append(thin)
    L.append("【待确定】")
    if a["kind"] is None:
        L.append("  * 全部待确定：样本连魔数都没过，任何字段/结构都无从谈起。")
    else:
        L.append("  * 体编码方式：codec_guess=%r，候选 %s —— 全部未证实，一个都不选"
                 % (a["codec_guess"], " / ".join(CODEC_CANDIDATES)))
        L.append("  * 排除记录：zlib / bz2 / lzma 解不开（已试），体熵 7.96~8.00 ⇒ "
                 "排除标准压缩容器；但排除压缩 ≠ 证明加密")
        L.append("  * 体静态不可解（blocked）：%s" % BLOCKER_BODY_CODEC)
        L.append("  * 字符串池（conditional，不是做不到）：%s" % BLOCKER_RUNTIME_POOL)
        L.append("  * 导入 / API 名表（blocked）：随体一起被同一套混淆覆盖，"
                 "磁盘层无解析依据（OrderSend/WebRequest/MetaQuotes 明文 0 命中）")
        L.append("  * 字节码指令流与 opcode 真名：**目标物不存在**（not_applicable，"
                 "不是待办）—— %s" % BLOCKER_NO_BYTECODE)
        L.append("  * 可还原的 .mq4/.mq5 源码：**源码级还原不可达** —— %s"
                 % BLOCKER_EMIT_X64)
        L.append("  * 静态体取数阻塞点：%s —— 仅压住 decode_body / recover_imports "
                 "两阶段；其余 %d 个未完成阶段各有自己的性质（见下）"
                 % (BLOCKER_BODY_CODEC, len(STAGES) - len(DONE_STAGES)))

    # ---- 缺什么证据 ----
    L.append(thin)
    L.append("【缺什么证据】")
    if a["kind"] is None:
        L.append("  identify: 需要一个真正的 EX4/EX5 文件（前 3 字节为 EX- 或 EX5）——")
        L.append("            当前输入连魔数都不匹配，先确认取样/切片是否正确。")
    for name in STAGES[len(DONE_STAGES):]:
        v = st[name]
        if v["status"] == "not_applicable":
            L.append("  %s（status: not_applicable，blocked_by: %s）" % (name, v["blocked_by"]))
            L.append("    —— 以下是「目标物不存在」的证明清单，不是待办：")
        elif v["status"] == "conditional":
            L.append("  %s（status: conditional，blocked_by: %s）" % (name, v["blocked_by"]))
            L.append("    —— 以下是取池前置条件清单（条件满足即可取，不是算法缺失）：")
        else:
            L.append("  %s（status: %s，blocked_by: %s）" % (name, v["status"], v["blocked_by"]))
        for i, item in enumerate(MISSING_EVIDENCE[name], 1):
            L.append("    %d) %s" % (i, item))

    L.append(thin)
    L.append("【边界】本文件是进度账本：不做解密、不做指令解码、不生成伪代码；")
    L.append("        任何「已解码」的字节都不会由本模块伪造返回；")
    L.append("        blocked（缺条件）与 not_applicable（目标物不存在）分开登记。")
    L.append(rule)
    return "\n".join(L)


# ------------------------------------------------------------
# 自检（合成数据）
# ------------------------------------------------------------
def _mk(kind="ex4", fmt=4, hdr=113, build=2425, codepage=1252, size=0x300,
        desc="trader.lifestyle", link="https://example.com/ea", ver="1.00",
        seed=37):
    """自己造一个合规合成 EX：只用 mql_header 的**公开常量**，不调它的私有函数"""
    buf = bytearray(size)
    buf[0:3] = mql_header.MAGIC_EX5 if kind == "ex5" else mql_header.MAGIC_EX4
    buf[3] = fmt
    struct.pack_into("<H", buf, 4, hdr)
    struct.pack_into("<H", buf, 6, build)
    struct.pack_into("<H", buf, 8, 4096)
    struct.pack_into("<H", buf, 10, 32768)
    struct.pack_into("<H", buf, 12, 6144)
    struct.pack_into("<I", buf, 16, codepage)

    def put(off, s, slot):
        if s is None:
            return
        raw = s.encode("utf-16-le")[:slot - 2]
        buf[off:off + len(raw)] = raw

    put(mql_header.OFF_DESCRIPTION, desc, mql_header.SLOT_DESCRIPTION)
    put(mql_header.OFF_LINK, link, mql_header.SLOT_LINK)
    put(mql_header.OFF_VERSION, ver, mql_header.SLOT_VERSION)
    for i in range(mql_header.HEADER_SIZE, size):
        buf[i] = (i * seed + 11) & 0xFF
    return bytes(buf)


def _selftest():
    ok = 0
    print("=" * 70)
    print(" ESK · mkit.mqldec 自检（阶段真相表 + 合成 EX；只验证「如实报进度」）")
    print("=" * 70)

    def ck(cond, label, extra=""):
        nonlocal ok
        if cond:
            ok += 1
            print("  [PASS] %-46s %s" % (label, extra))
        else:
            raise AssertionError("FAIL: %s %s" % (label, extra))

    # 每阶段应有的 status 与 blocked_by（本版的核心断言表）
    expect = {
        "decode_body": ("blocked", BLOCKER_BODY_CODEC),
        "recover_strings": ("conditional", BLOCKER_RUNTIME_POOL),
        "recover_imports": ("blocked", BLOCKER_BODY_CODEC),
        "decode_bytecode": ("not_applicable", BLOCKER_NO_BYTECODE),
        "emit_mql": ("blocked", BLOCKER_EMIT_X64),
    }
    four_keys = {"done", "blocked_by", "note", "status"}

    # ---- 1) 阶段进度真相 ----
    st = stage_status()
    ck(tuple(st.keys()) == STAGES, "键顺序 == STAGES")
    ck(len(STAGES) == 9, "阶段数 9", len(STAGES))
    ck(tuple(k for k, v in st.items() if v["done"]) == DONE_STAGES,
       "只有前 4 阶段 done=True",
       tuple(k for k, v in st.items() if v["done"]))
    for k in DONE_STAGES:
        ck(st[k]["blocked_by"] is None, "%s blocked_by=None" % k)
        ck(set(st[k]) == four_keys and bool(st[k]["note"]),
           "%s 四键齐全且有 note" % k)
    for k in STAGES[len(DONE_STAGES):]:
        v = st[k]
        ck(v["done"] is False, "%s done=False" % k)
        ck(v["blocked_by"] == expect[k][1], "%s blocked_by 各自为证" % k,
           v["blocked_by"][:28] + "…")
        ck(set(v) == four_keys and bool(v["note"]),
           "%s 四键齐全且有 note" % k)

    # ---- 2) 合成 EX 能被 analyze 正确定位 ----
    raw = _mk("ex4", fmt=4, build=2425)
    a = analyze(raw)
    ck(a["kind"] == "ex4", "合成 EX4 → kind=ex4")
    ck(a["format_version"] == 4, "format_version=4", a["format_version"])
    ck(a["header_version"] == 113, "header_version=113", a["header_version"])
    ck(a["build"] == 2425, "build=2425", a["build"])
    ck(a["codepage"] == 1252, "codepage=1252", a["codepage"])
    ck(a["body_offset"] == BODY_OFFSET, "body_offset=BODY_OFFSET",
       hex(a["body_offset"]))
    ck(a["body_offset"] == getattr(mql_header, "BODY_START", mql_header.HEADER_SIZE),
       "body_offset == mql_header.BODY_START（载荷起点 0x2E8，非属性区结束 0x2D8）")
    ck(a["body_size"] == len(raw) - BODY_OFFSET, "body_size=len-BODY_OFFSET",
       a["body_size"])
    ck(a["body_head_hex"] == raw[BODY_OFFSET:BODY_OFFSET + _HEAD_HEX_LEN].hex(),
       "体起始 16 字节 hex 一致", a["body_head_hex"])
    ck(a["codec_guess"] == "unknown", "codec_guess 默认 unknown", a["codec_guess"])
    ck(a["codec_guess"] in CODEC_CANDIDATES, "codec_guess 属于候选集")
    ck(a["codec_candidates"] == list(CODEC_CANDIDATES), "候选集原文一致")
    ck(a["blocked_by"] == BLOCKER_BODY_CODEC, "analyze 报出静态阻塞点", a["blocked_by"])
    ck(a["stages_done"] == list(DONE_STAGES), "analyze 报出已完成阶段")
    e5 = analyze(_mk("ex5", build=6230))
    ck(e5["kind"] == "ex5" and e5["build"] == 6230, "合成 EX5 kind/build")
    ck(e5["body_offset"] == BODY_OFFSET, "合成 EX5 body_offset=BODY_OFFSET",
       hex(e5["body_offset"]))

    # ---- 3) decode_body 必抛，消息含「体」与「证据」 ----
    for kw in ({}, {"method": "unknown"}, {"method": "aes_ecb"},
               {"method": "custom_block", "key": b"k" * 16},
               {"method": "stream", "key": b"k" * 32},
               {"method": "totally_made_up"}):
        label = "空参" if not kw else "+".join("%s=%s" % (
            k, v if not isinstance(v, bytes) else "<%dB>" % len(v))
            for k, v in sorted(kw.items()))
        try:
            ret = decode_body(raw, **kw)
        except MqlDecodeError as ex:
            msg = str(ex)
            ck("体" in msg and "证据" in msg, "decode_body 抛 MqlDecodeError（%s）" % label,
               "len=%d" % len(msg))
            ck("RVA 混淆表" in msg and "内联解密" in msg,
               "  消息点明静态判死根因（%s）" % label)
        else:
            raise AssertionError("FAIL: decode_body(%s) 居然返回了 %r" % (label, ret))
    try:
        decode_body(raw, method="aes_ecb", key=b"k" * 16)
    except MqlDecodeError as ex:
        ck("16 字节密钥材料" in str(ex) and "k" * 8 not in str(ex).replace(
            "字节", ""), "消息只报密钥长度，不回显密钥内容")
    else:
        raise AssertionError("FAIL: 带 key 时 decode_body 未抛")

    # ---- 4) recover_strings 只取头部三个槽 ----
    ss = recover_strings(raw)
    ck([x["field"] for x in ss] == ["description", "link", "program_version"],
       "三个槽按顺序返回", len(ss))
    ck(ss[0]["text"] == "trader.lifestyle", "描述文本", ss[0]["text"])
    ck(ss[1]["text"].startswith("https://"), "链接文本", ss[1]["text"])
    ck(ss[2]["text"] == "1.00", "版本号文本", ss[2]["text"])
    ck([x["offset"] for x in ss]
       == [mql_header.OFF_DESCRIPTION, mql_header.OFF_LINK,
           mql_header.OFF_VERSION], "槽位偏移正确")
    ck(all(x["source"] == "header_slot" for x in ss), "全部标注 header_slot 来源")
    ck(recover_strings(_mk("ex5", desc=None, link=None, ver=None)) == [],
       "全空槽返回空列表")
    ck(recover_strings(b"") == [], "空数据返回空列表")

    # ---- 5) emit_mql 必抛 NotImplementedError ----
    try:
        emit_mql(raw)
    except NotImplementedError as ex:
        m = str(ex)
        ck("emit_mql" in m and "decode_bytecode" in m,
           "emit_mql 抛 NotImplementedError 并点出依赖阶段")
    else:
        raise AssertionError("FAIL: emit_mql 未抛 NotImplementedError")

    # ---- 6) 垃圾输入不崩 ----
    for label, junk in (("空", b""), ("3 字节", b"EX5"), ("短-19", b"EX-" + b"\x00" * 16),
                        ("随机", bytes(range(256)) * 2), ("全零", b"\x00" * 64)):
        g = analyze(junk)
        ck(g["kind"] is None, "垃圾输入 %s → kind=None" % label)
        ck(g["body_offset"] is None and g["body_size"] is None,
           "垃圾输入 %s 无体位置" % label)
        ck(g["codec_guess"] is None, "垃圾输入 %s codec_guess=None" % label)
        ck(recover_strings(junk) == [], "垃圾输入 %s recover_strings=[]" % label)
        txt = report(junk)
        ck("无法识别" in txt, "垃圾输入 %s report 报无法识别" % label)

    # ---- 7) report 三段小标题 ----
    txt = report(raw)
    ck(all(h in txt for h in ("已确定", "待确定", "缺什么证据")),
       "report 三段小标题齐全")
    ck(BLOCKER_BODY_CODEC in txt, "report 点出静态阻塞点")
    ck("trader.lifestyle" in txt, "report 含已提取的描述")
    ck(str(a["body_size"]) in txt and ("0x%X" % a["body_offset"]) in txt,
       "report 含体长与体起点")
    ck("无法识别" not in txt, "合规样本不误报无法识别")
    gtxt = report(b"")
    ck(all(h in gtxt for h in ("已确定", "待确定", "缺什么证据")),
       "垃圾输入 report 也有三段")

    # ---- 8) STAGES 与 stage_status()/证据表一致 ----
    ck(STAGES == tuple(stage_status().keys()), "STAGES 顺序 == stage_status() 键顺序")
    ck(STAGES[:len(DONE_STAGES)] == DONE_STAGES, "DONE_STAGES 是 STAGES 前缀")
    ck(all(s in MISSING_EVIDENCE for s in STAGES[len(DONE_STAGES):]),
       "每个未完成阶段都有证据清单")
    ck(all(len(MISSING_EVIDENCE[s]) >= 3 for s in STAGES[len(DONE_STAGES):]),
       "证据清单每项 ≥3 条")
    ck(all(isinstance(e, str) and e.strip()
           for s in STAGES[len(DONE_STAGES):] for e in MISSING_EVIDENCE[s]),
       "证据条目均为非空字符串")
    ck(not any(s in MISSING_EVIDENCE for s in DONE_STAGES),
       "已完成阶段不带证据清单（不制造假缺口）")
    ck(all((getattr(f, "__doc__") or "").strip()
           for f in (stage_status, analyze, decode_body, recover_strings,
                     emit_mql, report)),
       "每个公开函数都有 docstring（若被 % 格式化会变成 None）")

    # ---- 9) 本版新增：status 语义分叉 + 「目标物不存在」的登记 ----
    ck(st["decode_bytecode"]["status"] == "not_applicable",
       "① decode_bytecode status=not_applicable（目标物不存在）",
       st["decode_bytecode"]["status"])
    ck(st["decode_bytecode"]["done"] is False,
       "① decode_bytecode 仍 done=False（不存在 ≠ 已完成）")
    raised = []
    for arg in (raw, b"", b"EX5", bytes(range(64))):
        try:
            emit_mql(arg)
        except NotImplementedError:
            raised.append(True)
        else:
            raised.append(False)
    ck(all(raised) and len(raised) == 4,
       "② emit_mql 对 4 种输入全部抛 NotImplementedError", raised)
    try:
        emit_mql(raw)
    except NotImplementedError as ex:
        m2 = str(ex)
        ck("JIT" in m2 and "符号表" in m2 and "x64" in m2,
           "② emit_mql 原因点明 JIT/符号表/x64")
    rs_blk = st["recover_strings"]["blocked_by"]
    ck(("进程" in rs_blk or "驻留" in rs_blk) and rs_blk == BLOCKER_RUNTIME_POOL,
       "③ recover_strings blocked_by 含「进程/驻留」", rs_blk[:26] + "…")
    ck(tuple(st.values())[0] is not None and tuple(st) == STAGES,
       "④ 阶段键集合仍与 STAGES 一致", "%d 阶段" % len(st))
    ck(all(isinstance(v["note"], str) and v["note"].strip()
           for v in st.values()),
       "⑤ 每阶段 note 非空", min(len(v["note"]) for v in st.values()))
    ck(all(v["status"] in STAGE_STATUS_KINDS for v in st.values()),
       "status 取值均合法", "/".join(STAGE_STATUS_KINDS))
    ck(all(v["done"] is (v["status"] == "done") for v in st.values()),
       "done 与 status 保持一致（done ⟺ status==done）")
    ck(st["recover_strings"]["status"] == "conditional"
       and st["recover_strings"]["done"] is False,
       "recover_strings 为 conditional 而非 done")
    ck(st["recover_imports"]["status"] == "blocked",
       "recover_imports 仍为 blocked（非 conditional）",
       st["recover_imports"]["status"])
    ck(len(MISSING_EVIDENCE["decode_bytecode"]) == 4,
       "decode_bytecode 证明清单恰 4 条",
       len(MISSING_EVIDENCE["decode_bytecode"]))
    bl = " ".join(MISSING_EVIDENCE["decode_bytecode"])
    ck(all(t in bl for t in ("25s", "12ms", "9.3%", "76.6%", "96B", "4/4", "3/3")),
       "证明清单含 4 条实证数字（25s/12ms/9.3%/76.6%/96B）")
    ck("假" not in "".join(MISSING_EVIDENCE["recover_strings"]) and
       any(("进程" in e or "驻留" in e)
           for e in MISSING_EVIDENCE["recover_strings"]),
       "recover_strings 清单是取池前置条件（含进程/驻留）")
    ck("源码级还原不可达" in txt and "not_applicable" in txt,
       "report 明示「源码级还原不可达」并标出 not_applicable")
    ck(a["stage_status"] == {n: st[n]["status"] for n in STAGES}
       and a["stages_not_applicable"] == ["decode_bytecode"]
       and a["source_level_reachable"] is False,
       "analyze 暴露 status 快照 + not_applicable + 不可达标志")
    ck(SOURCE_LEVEL_REACHABLE is False and BLOCKER_BODY_CODEC != "体编码方式未知",
       "旧结论「体编码方式未知」已被实证结论替换")

    print("-" * 70)
    print("自检 %d 项通过" % ok)
    print("-" * 70)
    return ok


if __name__ == "__main__":
    import sys
    try:
        _selftest()
    except AssertionError as e:
        print("\n[FAIL] %s" % e)
        sys.exit(1)