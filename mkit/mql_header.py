# ============================================================
#  ESK  ·  Calmgh06
#  Electronic Software Kit  |  MQL4/MQL5 (EX4/EX5) 取证
# ============================================================

"""EX4 / EX5 头部解析 —— **本模块的字段已在真实样本上核实**。

与 ``mql_container`` 的区别
---------------------------
``mql_container`` 的头部/段表偏移是「ESK-L0」**自建模型**，没有真实样本支撑。
本模块相反：它只用**在真实样本上统计出来的字段**，其余一律不猜。

字段总表（偏移 = 文件绝对偏移）
-------------------------------
====================  =================  ==============================
字段                   偏移 / 宽度         实测结果
====================  =================  ==============================
魔数 EX4               ``0``, 3B          ``EX-`` —— 全样本命中
魔数 EX5               ``0``, 3B          ``EX5`` —— 全样本命中
程序类型               ``3``, u8          ``01`` 脚本 / ``02`` 专家 / ``04`` 指标
头部版本               ``4``, u16 LE      **观测集合 {112, 113}** —— 不是恒定 113（见更正 ①）
编译器 build           ``6``, u16 LE      EX4 四个值 2402/2418/2423/2425（见更正 ②）
u16@8                  ``8``, u16 LE      **平台特征**：EX4 ``0x1000`` 族 / EX5 ``0x0440`` 族（见更正 ③）
u16@10                 ``10``, u16 LE     语义未确定（随文件变化，不做解释）
u16@12                 ``12``, u16 LE     **平台特征**：EX4 步长 ``0x1000`` 网格 / EX5 恒 0（见更正 ③）
代码页                 ``16``, u32 LE     编译机器的系统 ANSI 代码页
EX4 标记               ``0x44``, u32 LE   **EX4 恒 553（78/78）/ EX5 恒 0（101/101）**（见更正 ③）
EX4 批次 nonce         ``0x78``, 8B       **EX4 独有**，两个 u32 LE（见「批次 nonce」）
编译时间               ``0xA0``, u32 LE   **EX4 / EX5 通用** Unix 时间戳（见「编译时间」）
描述 / 版权            ``0xA8``, UTF-16    槽位 256B
链接                   ``0x1A8``, UTF-16   槽位 256B，全部以 ``http`` 开头
程序版本号             ``0x2A8``, UTF-16   槽位 48B，如 ``"1.00"``
头部收尾               ``0x2D8``           16B 全零 ⇒ 载荷起点 ``0x2E8``
====================  =================  ==============================

字段槽位是等距的：``0xA8 + 0x100 = 0x1A8``，``0x1A8 + 0x100 = 0x2A8``——
两个 256 字节文本槽后紧跟一个 48 字节版本槽，再零填充到 ``0x2D8`` 收尾。

编译时间 ``u32@0xA0``（EX4 / EX5 通用）
--------------------------------------
* GT 三连：``ts@0xA0 == 文件 mtime``，精确到秒 —— **3/3**
* EX4 侧另做 15 次重编验证，累计 **18/18** 与 mtime 秒级一致
* 因此 ``analyze()`` 返回 ``compile_time = (unix_ts, iso8601)``；字段缺失或非 EX 文件返回 None
* 语义边界：只表示「编译完成时刻」，不含时区；文件被拷贝/重打包后会与 mtime 脱钩，
  此时 ``ts`` 仍然有效（它是编译机写入的，不是文件系统属性）
* 本地核对接口：``analyze(data, mtime=...)`` 可做一次秒级交叉校验，只加备注，不改结论
* 全树复核（1,098 个）：``ts`` 全部落在 2023-03 至 2026-11 的正常区间；
  ``ts == mtime`` 命中 ex4 **34/116** / ex5 **803/982**，未命中者差值为 −1 秒或整段偏移
  （拷贝/重打包所致），与「``0xA0`` 由编译机写入」一致

EX4 批次 nonce ``0x78..0x80``（8 字节 = 两个 u32 LE）
---------------------------------------------------
* **EX4 独有**。EX5 该区间恒零 —— **101/101**，全树 **403/403**
* 每个 dword 可分解为**两个 15 位整数之积**：**160/160** 可分解，随机基线 **21.1%**，
  ``p ≈ 2e-107``；log2 分箱 ``χ² ≈ 6.3``（``df ≈ 10``）
* **碰撞实验**：同一 ``~15.6 ms`` tick（``GetTickCount`` 粒度）内编译 →
  8 字节**逐字节相同**；跨 tick → **不同**
  （Δmtime 4/16/32/50/80/120/250 ms 全不同；2.0 ms / 12.9 ms 相同）。实测同一批 3 个文件同值
* PRNG 抽取流**未还原**：MSVC ``rand()`` 的 LCG、``seed = tick ± 3000``、MT19937
  三路全部 **0 命中** ⇒ **不能还原为时间**
* 用途（写进 docstring 就是为了限制误用）：
  **可用于识别同一编译批次（同 tick 产物相同）**；
  **不能用于排序 / 时间还原 / 唯一性判定**

三条事实更正（旧记录作废，勿再按旧结论使用）
------------------------------------------
① ``u16@4`` **不恒为 113**。商业 EX4 有 4 个是 **112**，**GT 三个全是 112**。
   观测集合 = ``{112, 113}``；分布：EX4 ``112×4 / 113×74``（78 个），EX5 ``113×101``。
   ⇒ 不能当固定判据；本模块**只对不在 {112,113} 的值告警**，112 不告警。
② ``build`` 有 **4 个值**（EX4 78 个）：``2402×1 / 2418×1 / 2423×7 / 2425×69``。
   早前「2418~2425」的写法把 **2402** 漏掉了。
③ **EX4 独有头部字段**（零误判，按 kind 汇总进 ``platform_specific``）：
   * ``u32@0x44``：EX4 **恒 553（78/78）**，EX5 恒 0（101/101）⇒ 合计 **185/185**
   * ``u16@8``：EX4 ``0x1000``×67 / ``0x1800``×7（另有 ``0x1040``/``0x1840`` 变体）；
     EX5 ``0x440``×91 —— **两个值域不重叠**（全树交集为空；唯一退化样本
     ``GMGSCall.ex4`` 该字段为 0，模块只留备注、不判异常）
   * ``u16@12``：EX4 共 16 个值、步长 ``0x1000``，76/78 非零；EX5 **恒 0**

已实现
------
* ``probe(data)``：``"ex4"`` / ``"ex5"`` / ``None``（只看魔数，**零误判**）
* ``analyze(data, mtime=None)``：kind / format_version / program_type / header_version /
  build / codepage / description / link / program_version / body_offset / body_size /
  **compile_time** / **ex4_build_nonce** / **platform_specific** / unknown_fields /
  verified / evidence / notes
* ``signature()``：返回本模块的魔数与证据串，便于上层标注可信度
* ``is_verified()``：恒 True —— 与 ``mql_container`` 的假设模型区分开

不实现 / 明确不做
-----------------
* **不解析段表**：段表结构在真实样本上**没有验证过**，本模块不猜
* 不解析代码 / 字符串 / 导入 / 资源段的偏移
* 不解密、不反编译
* **不把 ``0x78..0x80`` 当时间或序号**：PRNG 流未还原，任何「按 nonce 排序」的做法没有依据
* **不做唯一性判定**：nonce 只按 tick 粒度批量重复（同一批产物同值）

重要反证（真实样本实测）
------------------------
在 40 个真实文件里搜 ``OrderSend`` / ``WebRequest`` / ``MetaTrader`` /
``MQL5`` / ``MetaQuotes`` 等明文串，**命中 0 次**。说明：
1. MQL 内置 API 名**不是以明文**存在 EX4/EX5 里的（被压缩或混淆）；
2. 因此 ``mql_container`` 的「内容路径」（靠 API 明文名判定）**对真实文件无效**，
   ``mql_imports`` 的名字表扫描也**不能**直接作用于原始文件。
这两条是本轮真实样本测试推翻的乐观假设，必须转达给读报告的人。
"""

import datetime
import struct

__all__ = [
    "MAGIC_EX4", "PROGRAM_TYPES", "MAGIC_EX5", "EVIDENCE", "SAMPLE_COUNT",
    "MqlHeaderError", "probe", "analyze", "signature", "is_verified",
    "COMPILE_TIME_OFF", "EX4_NONCE_OFF", "EX4_MARK_OFF", "EX4_U32_44_MARK",
    "EX5_U32_44_MARK", "HDR_VERSION_OBSERVED", "EX4_BUILD_DIST",
    "U16_8_SETS", "U16_12_EX4_STEP", "COMPILE_TIME_RANGE",
]

MAGIC_EX4 = b"EX-"
MAGIC_EX5 = b"EX5"

# ---- 以下偏移同样来自真实样本（78 ex4 / 101 ex5）----
# 三个固定 UTF-16LE 字段，槽位宽 256/256/48 字节
OFF_DESCRIPTION = 0xA8      # 描述 / 版权，如 "trader.lifestyle"
OFF_LINK = 0x1A8            # 链接，如 "https://www.forexfactory.com/..."（全部 http 开头）
OFF_VERSION = 0x2A8         # 程序版本号，如 "1.00"
SLOT_DESCRIPTION = 256
SLOT_LINK = 256
SLOT_VERSION = 48
HEADER_SIZE = 0x2D8         # 属性区结束；0x2B8~0x2D8 全零
# 179/179：真实头数据止于 0x2AE，0x2AE~0x2E8 共 57 字节零填充；
# 0x2D8~0x2E8 恰好 16 字节全零 ⇒ **载荷起点 = 0x2E8**
# 注意：有 3 个文件在 0x2E8 处字节为 0x00，所以「首个非零字节」不能当起点，必须写死。
BODY_START = 0x2E8

# ---- 编译时间：u32 LE，EX4 / EX5 通用（GT 3/3 + EX4 重编 15 次 = 18/18 秒级吻合 mtime）----
COMPILE_TIME_OFF = 0xA0
# 合理区间：2000-01-01 ~ 2100-01-01（只用于判「明显不合理」，不作为拒绝条件）
COMPILE_TIME_RANGE = (946684800, 4102444800)

# ---- EX4 独有：批次 nonce 0x78..0x80（两个 u32 LE）----
EX4_NONCE_OFF = 0x78
EX4_NONCE_LEN = 8

# ---- EX4 独有：u32@0x44 恒 553；EX5 恒 0（合计 185/185，零误判）----
EX4_MARK_OFF = 0x44
EX4_U32_44_MARK = 553
EX5_U32_44_MARK = 0

# 第 4 字节 = **程序类型**（不是格式版本）。本条已用「把 GT 的 ex5 当 Experts 加载，
# 日志仍打 script」做跨类反证，并在 403 个真实样本上按魔数统计：
#   \x01 脚本(300) / \x02 专家(67) / \x04 指标(36)。
# 早前把它标成 format_version 属误标，语义已更正（键名保留以兼容既有调用方）。
PROGRAM_TYPES = {0x01: "script", 0x02: "expert", 0x04: "indicator"}
_BODY_TAIL_ZERO = (0x2B8, 0x2D8)

SAMPLE_COUNT = {"ex4": 77, "ex5": 101}

# ---- 更正 ①：u16@4 观测集合是 {112, 113}，不是「恒 113」----
# EX4: 112×4 / 113×74（78 个，其中 GT 三个全是 112）；EX5: 113×101
HDR_VERSION_OBSERVED = {112: 4, 113: 74}
HDR_VERSION_OBSERVED_EX5 = {113: 101}
OBSERVED_HEADER_VERSIONS = (112, 113)

# ---- 更正 ②：EX4 的 build 有 4 个值，不是「2418~2425」----
EX4_BUILD_DIST = {2402: 1, 2418: 1, 2423: 7, 2425: 69}   # 合计 78
EX5_BUILD_COMMON = 6230

# ---- 更正 ③：EX4 独有的 u16@8 / u16@12 值域（与 EX5 不重叠）----
U16_8_SETS = {
    "ex4": frozenset({0x1000, 0x1040, 0x1800, 0x1840}),   # 0x1000×67 / 0x1800×7 + 变体
    "ex5": frozenset({0x0400, 0x0440, 0x0C40, 0x8440}),   # 0x440×91 + 变体
}
U16_12_EX4_STEP = 0x1000        # EX4 共 16 个值、步长 0x1000；EX5 恒 0

EVIDENCE = (
    "字段统计自公开与本地真实样本共 179 个（78 ex4 / 101 ex5），"
    "并用本地 MetaEditor 重复编译做正控：魔数 EX- / EX5 零误判；"
    "build u16@6 与编译器版本精确吻合（MetaEditor 5.0.0.6361 → 0x18D9，"
    "MT4 metaeditor 5.0.0.2425 → 2425）；"
    "u32@16 = **编译机器的系统 ANSI 代码页**（本机 198 次编译恒 936，"
    "商业样本 101/101 = 1252），**与源文件是否含中文无关**；"
    "第 4 字节 = 程序类型（01 脚本 / 02 专家 / 04 指标，403 个真实样本统计 + 跨类加载反证）；"
    "u32@0xA0 = **编译时间**，EX4/EX5 通用，18/18 与文件 mtime 秒级一致（GT 3/3 + EX4 重编 15 次）；"
    "0x78..0x80 = **EX4 独有的 per-build nonce**（两个 u32le，每个为两个 15 位整数之积："
    "160/160 可分解 vs 随机基线 21.1%，p≈2e-107；同 tick 产物 8 字节逐字节相同、跨 tick 不同；"
    "PRNG 流未还原 ⇒ 只可识别同编译批次，不可排序/时间还原/判唯一），EX5 恒零（101/101、全树 403/403）；"
    "更正①：u16@4 观测集合 {112,113}，EX4 112×4/113×74，GT 三个全是 112，不能当固定判据；"
    "更正②：EX4 build 四值 2402×1/2418×1/2423×7/2425×69（早前漏 2402）；"
    "更正③：EX4 独有 u32@0x44 恒 553（78/78，EX5 恒 0，合计 185/185）、"
    "u16@8 EX4 0x1000/0x1800 族 vs EX5 0x440 族（值域不重叠）、u16@12 EX4 步长 0x1000 网格 76/78 非零而 EX5 恒 0。"
)

# 更正记录（勿再按旧结论使用）：早前把 u32@16 判为「源文件代码页」，并用
# 「probe_c 含中文 → 936」当正控 —— 那是错的。198 次本地编译里，纯 ASCII /
# UTF-8 / UTF-8-BOM / GBK+中文 / CRLF 全部得 936，说明该字段只反映编译机器的
# 系统 ANSI 代码页。可用它聚类「谁编译的」，不能用它判断源文件编码。
_CODEPAGE_IS_MACHINE = True

# 观测到的常量（用于校验，不作为硬性拒绝条件）
_HDR_VERSION_COMMON = 113
_CODEPAGE_COMMON = 1252

# UTF-16 解码允许的码点：ASCII 可打印、Latin-1 高位、Cyrillic
_TXT_CP = set(range(0x20, 0x7F)) | {0xA0} | set(range(0x400, 0x500))


def _utf16_field(data, off, slot):
    """读一个 UTF-16LE 槽位字段；非法或空返回 None"""
    out = []
    i = off
    end = min(len(data), off + slot)
    while i + 1 < end:
        ch = data[i] | (data[i + 1] << 8)
        if ch == 0:
            break
        if ch not in _TXT_CP:
            return None
        out.append(chr(ch))
        i += 2
    return "".join(out) if out else None


def _u16(data, off):
    """安全读 u16 LE；越界返回 None"""
    if len(data) < off + 2:
        return None
    return struct.unpack_from("<H", data, off)[0]


def _u32(data, off):
    """安全读 u32 LE；越界返回 None"""
    if len(data) < off + 4:
        return None
    return struct.unpack_from("<I", data, off)[0]


def _iso8601(ts):
    """Unix 时间戳 → 秒级 ISO-8601（UTC，带 Z）；越界返回 None"""
    try:
        return datetime.datetime.fromtimestamp(
            ts, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


def _u8_family(v):
    """u16@8 的平台族标签（EX4 / EX5 值域不重叠）"""
    if v is None:
        return "unknown"
    for kind in ("ex4", "ex5"):
        if v in U16_8_SETS[kind]:
            return "%s_%s" % (kind, "page_style" if kind == "ex4" else "small_header")
    return "unknown"


class MqlHeaderError(ValueError):
    """数据不足或不是 EX4/EX5"""


def is_verified():
    """本模块字段是否经真实样本核实 —— 恒 True"""
    return True


def signature():
    return {
        "ex4_magic": MAGIC_EX4.decode("latin1"),
        "ex5_magic": MAGIC_EX5.decode("latin1"),
        "sample_count": dict(SAMPLE_COUNT),
        "evidence": EVIDENCE,
        "verified": True,
    }


def probe(data):
    """只看魔数：'ex4' / 'ex5' / None（真实样本零误判）"""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        return None
    b = bytes(data[:3])
    if b == MAGIC_EX4:
        return "ex4"
    if b == MAGIC_EX5:
        return "ex5"
    return None


def analyze(data, mtime=None):
    """解析已核实的头部字段。

    返回固定键：
    ``{"kind","format_version","program_type","header_version","build","codepage",
       "size","description","link","program_version","body_offset","body_size",
       "compile_time","ex4_build_nonce","platform_specific","unknown_fields",
       "verified","evidence","notes"}``

    * ``compile_time``：``(unix_ts:int, iso8601:str)`` 或 None —— ``u32@0xA0``，
      **EX4/EX5 通用**，18/18 与文件 mtime 秒级一致
    * ``ex4_build_nonce``：``{"u64","nonce_lo","nonce_hi"}`` 或 None ——
      **EX4 独有**的 per-build nonce（``0x78..0x80``）。可用于识别**同一编译批次**
      （同一 ``~15.6 ms`` tick 产物 8 字节逐字节相同）；**不能用于排序 / 时间还原 /
      唯一性判定**（PRNG 抽取流未还原，且同批多文件取同值）
    * ``platform_specific``：按 kind 汇总 EX4 独有字段（``u32@0x44`` / ``u16@8`` /
      ``u16@12``）。EX5 侧这三个位置恒 0（101/101），故 ``ex4_only`` 为空
    * ``mtime``：可选。传入文件 mtime 时做一次秒级交叉校验，只写备注，不改变任何字段
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise MqlHeaderError("data 需为 bytes-like")
    data = bytes(data)
    out = {
        "kind": None,
        "format_version": None,
        "program_type": None,
        "header_version": None,
        "build": None,
        "codepage": None,
        "size": len(data),
        "description": None,
        "link": None,
        "program_version": None,
        "body_offset": None,
        "body_size": None,
        "compile_time": None,
        "ex4_build_nonce": None,
        "platform_specific": {
            "kind": None,
            "u32@0x44": None,
            "u32@0x44_marker": "unknown",
            "u16@8": None,
            "u16@8_family": "unknown",
            "u16@12": None,
            "u16@12_grid_0x1000": None,
            "ex4_only": {},
        },
        "notes": [],
        "unknown_fields": {"u16@8": None, "u16@10": None, "u16@12": None},
        "verified": True,
        "evidence": EVIDENCE,
    }
    if len(data) < 20:
        out["notes"].append("数据短于 20 字节，无法解析头部")
        return out

    kind = probe(data)
    if kind is None:
        out["notes"].append("魔数不是 EX- / EX5，非 EX4/EX5")
        return out

    out["kind"] = kind
    out["format_version"] = data[3]   # 键名保留；语义 = 程序类型，见 PROGRAM_TYPES
    out["program_type"] = PROGRAM_TYPES.get(data[3], "unknown")
    out["header_version"] = _u16(data, 4)
    out["build"] = _u16(data, 6)
    out["codepage"] = _u32(data, 16)

    # 三个固定 UTF-16LE 槽位字段（偏移已在真实样本上统计确认）
    out["description"] = _utf16_field(data, OFF_DESCRIPTION, SLOT_DESCRIPTION)
    out["link"] = _utf16_field(data, OFF_LINK, SLOT_LINK)
    out["program_version"] = _utf16_field(data, OFF_VERSION, SLOT_VERSION)
    if len(data) >= HEADER_SIZE:
        out["body_offset"] = BODY_START
        out["body_size"] = len(data) - BODY_START
        if data[_BODY_TAIL_ZERO[0]:_BODY_TAIL_ZERO[1]] != b"\x00" * (
                _BODY_TAIL_ZERO[1] - _BODY_TAIL_ZERO[0]):
            out["notes"].append(
                "0x2B8~0x2D8 不是全零（真实样本里都是全零），"
                "头部长度假设可能不适用此文件")
    else:
        out["notes"].append("文件短于 0x2D8，无法确定体起始位置")

    # ---- ① 编译时间：u32@0xA0，EX4/EX5 通用 ----
    ts = _u32(data, COMPILE_TIME_OFF)
    if ts is not None:
        iso = _iso8601(ts)
        out["compile_time"] = (ts, iso)
        lo, hi = COMPILE_TIME_RANGE
        if not (lo <= ts <= hi) or iso is None:
            out["notes"].append(
                "u32@0xA0 = %d 不在合理编译时间区间 [%d, %d]，"
                "该字段按实测是编译时刻，此处值可疑" % (ts, lo, hi))
        if mtime is not None:
            delta = ts - int(mtime)
            if delta == 0:
                out["notes"].append(
                    "u32@0xA0 与传入 mtime 秒级一致（18/18 正控同上）")
            else:
                out["notes"].append(
                    "u32@0xA0 与传入 mtime 相差 %+d 秒（拷贝/重打包的常见表现，"
                    "时间戳本身仍取自编译时刻）" % delta)

    # ---- ② EX4 独有的 per-build nonce：0x78..0x80 ----
    if kind == "ex4":
        raw = data[EX4_NONCE_OFF:EX4_NONCE_OFF + EX4_NONCE_LEN]
        if len(raw) == EX4_NONCE_LEN:
            lo32, hi32 = struct.unpack("<II", raw)
            if lo32 == 0 and hi32 == 0:
                out["notes"].append(
                    "EX4 的 0x78..0x80 全零 —— 与 EX4 实测不符（真实 EX4 该区非零），"
                    "记为 None，不当作 nonce")
            else:
                out["ex4_build_nonce"] = {
                    "u64": lo32 | (hi32 << 32),
                    "nonce_lo": lo32,
                    "nonce_hi": hi32,
                }
    else:
        if data[EX4_NONCE_OFF:EX4_NONCE_OFF + EX4_NONCE_LEN] != b"\x00" * EX4_NONCE_LEN:
            out["notes"].append(
                "EX5 的 0x78..0x80 非零（EX5 实测恒零 101/101、全树 403/403）——"
                "该区在 EX5 上不作为字段使用")

    # ---- ③ 平台特征字段：u32@0x44 / u16@8 / u16@12 ----
    u44 = _u32(data, EX4_MARK_OFF)
    u8 = _u16(data, 8)
    u10 = _u16(data, 10)
    u12 = _u16(data, 12)
    marker = "unknown"
    if u44 == EX4_U32_44_MARK:
        marker = "ex4"
    elif u44 == EX5_U32_44_MARK:
        marker = "ex5"
    ps = {
        "kind": kind,
        "u32@0x44": u44,
        "u32@0x44_marker": marker,
        "u16@8": u8,
        "u16@8_family": _u8_family(u8),
        "u16@12": u12,
        # 0x1000 网格是 EX4 的形态；EX5 恒 0，这个判据在 EX5 上不适用 ⇒ None
        "u16@12_grid_0x1000": ((u12 % U16_12_EX4_STEP == 0)
                               if (u12 is not None and kind == "ex4") else None),
        "ex4_only": {},
    }
    if kind == "ex4":
        ps["ex4_only"] = {
            "u32@0x44": u44,
            "u16@8": u8,
            "u16@12": u12,
            "u64@0x78": (out["ex4_build_nonce"]["u64"]
                         if out["ex4_build_nonce"] else None),
        }
    out["platform_specific"] = ps
    out["unknown_fields"] = {"u16@8": u8, "u16@10": u10, "u16@12": u12}

    if marker == "unknown":
        out["notes"].append(
            "u32@0x44 = %s 既不是 EX4 的 553、也不是 EX5 的 0 ——"
            "平台标记偏离实测，按未定处理" % ("None" if u44 is None else u44))
    elif marker != kind:
        out["notes"].append(
            "u32@0x44 平台标记判为 %s，但魔数判为 %s（两者不一致，需人工复核）"
            % (marker, kind))
    if ps["u16@8_family"] == "unknown":
        out["notes"].append(
            "u16@8 = %s 不在 EX4/EX5 的观测值域内（EX4 0x1000/0x1800 族，EX5 0x440 族）"
            % ("None" if u8 is None else hex(u8)))
    if kind == "ex5" and u12 not in (0, None):
        out["notes"].append(
            "EX5 的 u16@12 = %s 非零（EX5 实测恒 0）—— 该字段在 EX5 上应为零" % hex(u12))

    # 只是记录，不解释语义
    if out["header_version"] not in OBSERVED_HEADER_VERSIONS:
        out["notes"].append(
            "头部版本 %s 不在观测集合 {112, 113} 内（EX4 112×4/113×74，EX5 全 113）"
            % out["header_version"])
    if out["header_version"] == 112:
        out["notes"].append(
            "头部版本 112：**属观测集合内**（商业 EX4 4/78、GT 三个全为 112），"
            "本模块不对 112 告警")
    if out["codepage"] != _CODEPAGE_COMMON:
        out["notes"].append(
            "u32@16 = %s 与商业样本常见的 %d 不同 —— 这是**编译机器的 ANSI 代码页**，"
            "不代表源文件编码" % (out["codepage"], _CODEPAGE_COMMON))
    if out["format_version"] not in (1, 2, 4):
        out["notes"].append(
            "程序类型字节 %d 不在观测集合 {1,2,4} 内（1=脚本 2=专家 4=指标）"
            % out["format_version"])
    if kind == "ex4" and out["build"] not in EX4_BUILD_DIST:
        out["notes"].append(
            "EX4 build = %s 不在观测的四个值 %s 内"
            % (out["build"], sorted(EX4_BUILD_DIST)))
    out["notes"].append(
        "u16@10 语义未确定（随文件变化）；u16@8 / u16@12 已按平台归类，见 platform_specific")
    out["notes"].append(
        "段表未解析：真实样本上未验证，故不猜；0x78..0x80 不可还原为时间")
    return out


# ------------------------------------------------------------
# 自检
# ------------------------------------------------------------
def _mk(kind="ex4", fmt=4, hdr=113, build=2425, codepage=1252, size=0x300,
        u8=None, u10=32768, u12=None, desc="trader.lifestyle",
        link="https://example.com/ea", ver="1.00",
        ts=1795940887, mark44=None, nonce=None):
    """造一个合成样本。None 表示「按 kind 取实测默认值」"""
    if mark44 is None:
        mark44 = EX4_U32_44_MARK if kind == "ex4" else EX5_U32_44_MARK
    if u8 is None:
        u8 = 0x1000 if kind == "ex4" else 0x0440
    if u12 is None:
        u12 = 0x7000 if kind == "ex4" else 0
    if nonce is None:
        nonce = (0x18DA8509, 0x13C9750E) if kind == "ex4" else (0, 0)
    buf = bytearray(size)
    buf[0:3] = MAGIC_EX4 if kind == "ex4" else MAGIC_EX5
    buf[3] = fmt
    struct.pack_into("<H", buf, 4, hdr)
    struct.pack_into("<H", buf, 6, build)
    struct.pack_into("<H", buf, 8, u8)
    struct.pack_into("<H", buf, 10, u10)
    struct.pack_into("<H", buf, 12, u12)
    struct.pack_into("<I", buf, 16, codepage)
    struct.pack_into("<I", buf, EX4_MARK_OFF, mark44)
    struct.pack_into("<II", buf, EX4_NONCE_OFF, nonce[0], nonce[1])
    struct.pack_into("<I", buf, COMPILE_TIME_OFF, ts)

    def put(off, s, slot):
        b = s.encode("utf-16-le")[:slot - 2]
        buf[off:off + len(b)] = b
    if desc is not None:
        put(OFF_DESCRIPTION, desc, SLOT_DESCRIPTION)
    if link is not None:
        put(OFF_LINK, link, SLOT_LINK)
    if ver is not None:
        put(OFF_VERSION, ver, SLOT_VERSION)
    # 体：0x2D8 之后填伪随机
    for i in range(HEADER_SIZE, size):
        buf[i] = (i * 37 + 11) & 0xFF
    return bytes(buf)


def _selftest():
    ok = 0
    print("=" * 64)
    print(" ESK · mkit.mql_header 自检（魔数与字段按真实样本统计）")
    print("=" * 64)

    def ck(cond, label, extra=""):
        nonlocal ok
        if cond:
            ok += 1
            print("  [PASS] %-44s %s" % (label, extra))
        else:
            raise AssertionError("FAIL: %s %s" % (label, extra))

    # 1) 魔数
    ck(probe(_mk("ex4")) == "ex4", "EX- → ex4")
    ck(probe(_mk("ex5")) == "ex5", "EX5 → ex5")
    ck(probe(b"EX4\x00" + b"\x00" * 30) is None,
       "旧假设的 EX4\\0 不再算命中（真实样本里不存在）")
    ck(probe(b"MZ\x90\x00") is None, "PE 文件不误判")
    ck(probe(b"") is None and probe(b"EX") is None, "过短不崩")

    # 2) 字段
    a = analyze(_mk("ex4", fmt=2, build=2418))
    ck(a["kind"] == "ex4", "analyze ex4")
    ck(a["format_version"] == 2, "format_version=2", a["format_version"])
    ck(a["build"] == 2418, "build=2418", a["build"])
    ck(a["header_version"] == 113, "header_version=113")
    ck(a["codepage"] == 1252, "codepage=1252")

    b = analyze(_mk("ex5", fmt=4, build=6230))
    ck(b["kind"] == "ex5" and b["build"] == 6230, "analyze ex5 build=6230")
    ck(b["verified"] is True and is_verified() is True, "verified 标记为 True")

    # 3) 偏离告警
    c = analyze(_mk("ex5", codepage=936))
    ck(any("代码页" in n for n in c["notes"]), "代码页偏离有告警")
    d = analyze(_mk("ex5", fmt=9))
    ck(any("程序类型" in n for n in d["notes"]), "程序类型异常有告警")

    # 4) 未知字段被记录但不解释
    ck(set(a["unknown_fields"]) == {"u16@8", "u16@10", "u16@12"},
       "三个字段被记录（u16@10 语义未定）")
    ck(any("语义未确定" in n for n in a["notes"]), "notes 声明语义未确定")
    ck(any("不猜" in n for n in a["notes"]), "notes 声明不猜段表")

    # 5) 非 EX4/EX5
    e = analyze(b"\x00" * 64)
    ck(e["kind"] is None and e["build"] is None, "非 EX 文件 kind=None")
    ck(analyze(b"")["kind"] is None, "空数据不抛")

    # 6) 签名与证据
    sg = signature()
    ck(sg["verified"] is True and sg["sample_count"] == {"ex4": 77, "ex5": 101},
       "signature 给出样本数", sg["sample_count"])
    ck("179" in EVIDENCE and "936" in EVIDENCE and "1252" in EVIDENCE,
       "EVIDENCE 含样本数/机器代码页/商业代码页")

    # 7) bytes/bytearray/memoryview 都吃
    for obj in (_mk("ex4"), bytearray(_mk("ex4")), memoryview(_mk("ex4"))):
        ck(analyze(obj)["kind"] == "ex4", "bytes-like 支持 %s" % type(obj).__name__)

    # 8) 三个固定 UTF-16 字段 + 头部长度（真实样本统计出的偏移）
    f = analyze(_mk("ex4", desc="trader.lifestyle",
                    link="https://www.forexfactory.com/thread/1", ver="1.09"))
    ck(f["description"] == "trader.lifestyle", "描述 @0xA8", f["description"])
    ck(f["link"].startswith("https://"), "链接 @0x1A8", f["link"])
    ck(f["program_version"] == "1.09", "版本号 @0x2A8", f["program_version"])
    ck(f["body_offset"] == 0x2E8, "body_offset=0x2E8", f["body_offset"])
    ck(f["body_size"] == len(_mk("ex4")) - 0x2E8, "body_size 正确", f["body_size"])
    ck(OFF_DESCRIPTION + SLOT_DESCRIPTION == OFF_LINK, "槽位等距 0xA8→0x1A8")
    ck(OFF_LINK + SLOT_LINK == OFF_VERSION, "槽位等距 0x1A8→0x2A8")

    # 字段缺失/损坏时要返回 None 而不是乱码
    g = analyze(_mk("ex5", desc=None, link=None, ver=None))
    ck(g["description"] is None and g["link"] is None and g["program_version"] is None,
       "空槽位返回 None")
    h = analyze(_mk("ex5", link="中文链接不是ASCII"))     # 非 TXT 码点 → None
    ck(h["link"] is None, "非法码点返回 None")

    # 头部长度反证：若 0x2B8~0x2D8 被写脏，要给出告警
    dirty = bytearray(_mk("ex4"))
    dirty[0x2C0] = 0xFF
    dz = analyze(bytes(dirty))
    ck(any("0x2B8" in n for n in dz["notes"]), "0x2B8~0x2D8 非零时告警")

    # 9) 新增：compile_time = u32@0xA0（EX4/EX5 通用）
    ta, tb = analyze(_mk("ex4")), analyze(_mk("ex5"))
    ck(ta["compile_time"] is not None
       and ta["compile_time"] == (1795940887, "2026-11-29T08:28:07Z"),
       "compile_time 有值且 ISO 正确（ex4）", ta["compile_time"])
    ck(tb["compile_time"] is not None and tb["compile_time"][0] == 1795940887,
       "compile_time 对 EX5 同样可用（不是 EX4 独有）")
    lo, hi = COMPILE_TIME_RANGE
    ck(all(lo <= v["compile_time"][0] <= hi for v in (ta, tb)),
       "compile_time 落在合理 Unix 区间（2000–2100）")
    ck(analyze(_mk("ex4", ts=1))["compile_time"] is not None
       and any("合理编译时间区间" in n for n in analyze(_mk("ex4", ts=1))["notes"]),
       "compile_time 异常值只告警，不丢字段")

    # 10) 新增：EX4 独有的 0x78..0x80 批次 nonce
    ck(ta["ex4_build_nonce"] is not None
       and ta["ex4_build_nonce"]["u64"] == 0x13C9750E18DA8509,
       "EX4 nonce 的 u64 = lo | hi<<32", hex(ta["ex4_build_nonce"]["u64"]))
    ck(ta["ex4_build_nonce"]["nonce_lo"] == 0x18DA8509
       and ta["ex4_build_nonce"]["nonce_hi"] == 0x13C9750E,
       "nonce 拆出 lo/hi 两个 u32")
    ck(b["ex4_build_nonce"] is None, "EX5 的 ex4_build_nonce 恒 None")
    ck(analyze(_mk("ex4", nonce=(0, 0)))["ex4_build_nonce"] is None,
       "EX4 该区全零时判 None（不硬当 nonce）")
    ck(analyze(_mk("ex5", nonce=(1, 2)))["ex4_build_nonce"] is None,
       "EX5 该区非零也不产出 nonce")
    # 同 tick 同批 → 同值；不同批 → 不同值（只用于批次识别）
    ck(analyze(_mk("ex4", nonce=(0x1111, 0x2222)))["ex4_build_nonce"]
       == analyze(_mk("ex4", nonce=(0x1111, 0x2222)))["ex4_build_nonce"]
       != analyze(_mk("ex4", nonce=(0x1111, 0x2223)))["ex4_build_nonce"],
       "nonce 同批相同 / 跨批不同（批次识别，不排序）")

    # 11) 更正 ①：u16@4 = 112 不产生「异常」告警（本修正的重点）
    h112 = analyze(_mk("ex4", hdr=112))
    ck(h112["header_version"] == 112, "u16@4 = 112 正常解析")
    ck(not any("不在观测集合" in n for n in h112["notes"]),
       "112 不触发「不在观测集合」告警")
    ck(any("属观测集合内" in n for n in h112["notes"]),
       "112 只留一条说明，不判异常")
    ck(any("不在观测集合 {112, 113}" in n for n in analyze(_mk("ex4", hdr=7))["notes"]),
       "真正偏离（7）仍然告警")
    ck(sorted(OBSERVED_HEADER_VERSIONS) == [112, 113]
       and sum(HDR_VERSION_OBSERVED.values()) == 78,
       "观测集合 {112,113} 与 EX4 78 个分布自洽")

    # 12) 更正 ②：build 四个值
    ck(sorted(EX4_BUILD_DIST) == [2402, 2418, 2423, 2425]
       and sum(EX4_BUILD_DIST.values()) == 78,
       "EX4 build 四值 2402/2418/2423/2425 = 78 个",
       EX4_BUILD_DIST)
    ck(analyze(_mk("ex4", build=2402))["build"] == 2402
       and not any("四个值" in n for n in analyze(_mk("ex4", build=2402))["notes"]),
       "build=2402 属观测集合内，不告警")
    ck(any("四个值" in n for n in analyze(_mk("ex4", build=999))["notes"]),
       "build 偏离四值时告警")

    # 13) 更正 ③：u32@0x44 平台标记（553 vs 0）
    ck(analyze(_mk("ex4"))["platform_specific"]["u32@0x44_marker"] == "ex4",
       "u32@0x44 == 553 → 判为 ex4")
    ck(analyze(_mk("ex5"))["platform_specific"]["u32@0x44_marker"] == "ex5",
       "u32@0x44 == 0 → 判为 ex5")
    ck(analyze(_mk("ex4"))["platform_specific"]["u32@0x44"] == EX4_U32_44_MARK
       and EX4_U32_44_MARK == 553,
       "EX4 标记常量 = 553（78/78 + EX5 101/101 = 185/185）")
    ck(analyze(_mk("ex4"))["platform_specific"]["ex4_only"] != {}
       and analyze(_mk("ex5"))["platform_specific"]["ex4_only"] == {},
       "platform_specific.ex4_only 按 kind 汇总（EX5 为空）")
    ck(any("既不是 EX4 的 553" in n
           for n in analyze(_mk("ex4", mark44=12345))["notes"]),
       "平台标记偏离（12345）时告警")

    # 14) 更正 ③：u16@8 / u16@12 值域不重叠
    ck(not (U16_8_SETS["ex4"] & U16_8_SETS["ex5"]),
       "u16@8 的 EX4 / EX5 值域不重叠",
       "ex4=%s ex5=%s" % (sorted(hex(v) for v in U16_8_SETS["ex4"]),
                          sorted(hex(v) for v in U16_8_SETS["ex5"])))
    ck(min(U16_8_SETS["ex4"]) > max(v for v in U16_8_SETS["ex5"] if v < 0x1000),
       "u16@8 主体值域：EX4 全部 ≥ 0x1000，EX5 主体 < 0x1000")
    ck(_u8_family(0x1000).startswith("ex4") and _u8_family(0x0440).startswith("ex5"),
       "u16@8 族判定 ex4/ex5 分开")
    ck(analyze(_mk("ex4"))["platform_specific"]["u16@12_grid_0x1000"] is True
       and analyze(_mk("ex5"))["platform_specific"]["u16@12"] == 0,
       "u16@12：EX4 步长 0x1000 网格 / EX5 恒 0")
    ck(any("u16@12" in n and "非零" in n
           for n in analyze(_mk("ex5", u12=0x1000))["notes"]),
       "EX5 的 u16@12 非零时告警")

    # 15) mtime 交叉校验（可选参数，只写备注）
    mm = analyze(_mk("ex4"), mtime=1795940887)
    ck(any("秒级一致" in n for n in mm["notes"])
       and mm["compile_time"] == ta["compile_time"],
       "mtime 与 u32@0xA0 一致 → 备注且不改字段")
    ck(any("相差 +5 秒" in n for n in analyze(_mk("ex4"), mtime=1795940882)["notes"]),
       "mtime 偏移 → 差值备注")

    # 16) docstring 非空（防 \\\"\\\"\\\"…\\\"\\\"\\\" % x 丢 docstring 的历史 bug）
    import sys as _sys
    mod = _sys.modules[__name__]
    ck(bool(mod.__doc__) and len(mod.__doc__) > 1500,
       "模块 docstring 非空（非 % 格式化表达式）", "%d 字符" % len(mod.__doc__ or ""))
    ck(bool(analyze.__doc__) and "compile_time" in analyze.__doc__
       and "ex4_build_nonce" in analyze.__doc__,
       "analyze docstring 含新增键说明")
    ck("112" in (mod.__doc__ or "") and "2402" in (mod.__doc__ or "")
       and "553" in (mod.__doc__ or ""),
       "docstring 写明三条更正（112 / 2402 / 553）")
    ck("不能用于排序" in (mod.__doc__ or "")
       and "识别同一编译批次" in (mod.__doc__ or ""),
       "docstring 限定 nonce 用途（批次识别，不排序/不还原时间）")

    print("-" * 64)
    print("自检 %d 项通过" % ok)
    print("-" * 64)
    return ok


if __name__ == "__main__":
    import sys
    try:
        _selftest()
    except AssertionError as e:
        print("\n[FAIL] %s" % e)
        sys.exit(1)
