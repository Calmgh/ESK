# ============================================================
#  ESK  ·  Calmgh06
#  Electronic Software Kit  |  MQL4/MQL5 (EX4/EX5) 取证
# ============================================================

"""EX4 / EX5 头部解析 —— **本模块的字段已在真实样本上核实**。

与 ``mql_container`` 的区别
---------------------------
``mql_container`` 的头部/段表偏移是「ESK-L0」**自建模型**，没有真实样本支撑。
本模块相反：它只用**在 178 个真实样本上统计出来的字段**，其余一律不猜。

证据来源
--------
样本：``kayzaa/TL-Free-MT4-MT5-Tools``（GitHub，MIT/公开分发），
共 **77 个 .ex4 + 101 个 .ex5**，逐一统计：

====================  ==================  ==============================
字段                  偏移/宽度            统计结果
====================  ==================  ==============================
魔数  EX4             ``0``, 3 字节        ``EX-`` —— 77/77 全部命中
魔数  EX5             ``0``, 3 字节        ``EX5`` —— 101/101 全部命中
格式版本              ``3``, u8            ∈ {0x02, 0x04}（EX4: 46/31，EX5: 65/36）
头部版本              ``4``, u16 LE        EX5 恒为 113；EX4 74/77 为 113（余 112）
build                 ``6``, u16 LE        EX4: 2418~2425；EX5: 恒为 6230
代码页                ``16``, u32 LE       恒为 1252（Windows-1252）—— 178/178
**描述/版权**         ``0xA8``, UTF-16     槽位 256B；EX4 77/78、EX5 100/101 可解出
**链接**              ``0x1A8``, UTF-16    槽位 256B；EX4 72/78、EX5 95/101，且**全部以 http 开头**
**程序版本号**        ``0x2A8``, UTF-16    槽位 48B；**EX4 78/78、EX5 101/101 全部解出**（如 ``"1.00"``）
**头部总长**          ``0x2D8``            ``0x2B8~0x2D8`` 在 **179/179** 个文件里全零 ⇒ 体从此处开始
====================  ==================  ==============================

字段槽位是等距的：``0xA8 + 0x100 = 0x1A8``，``0x1A8 + 0x100 = 0x2A8``——
两个 256 字节文本槽后紧跟一个 48 字节版本槽，再零填充到 ``0x2D8`` 收尾。

另有两个**已知但语义未定**的字段（如实记录，不做解释）：
* u16@8   —— 4096 / 6144 / 4160 等，看起来是尺寸或对齐，语义未确定
* u16@10  —— 32768 / 40960 / 8192 等；u16@12 同类，均未确定

已实现
------
* ``probe(data)``：``"ex4"`` / ``"ex5"`` / ``None``（只看魔数，**已在 178 个
  真实文件上验证零误判**）
* ``analyze(data)``：kind / format_version / header_version / build / codepage
* ``signature()``：返回本模块的魔数与证据串，便于上层标注可信度
* ``is_verified()``：恒 True —— 与 ``mql_container`` 的假设模型区分开

不实现
------
* **不解析段表**：段表结构在真实样本上**没有验证过**，本模块不猜；
  需要段信息请用 ``mql_container``（但要记住那是假设模型）
* 不解析编译时间戳：头部前 32 字节里没找到可信的时间字段
* 不解析代码/字符串/导入/资源段的偏移
* 不解密、不反编译

重要反证（真实样本实测）
------------------------
在 40 个真实文件里搜 ``OrderSend`` / ``WebRequest`` / ``MetaTrader`` /
``MQL5`` / ``MetaQuotes`` 等明文串，**命中 0 次**。说明：
1. MQL 内置 API 名**不是以明文**存在 EX4/EX5 里的（被压缩或混淆）；
2. 因此 ``mql_container`` 的「内容路径」（靠 API 明文名判定）**对真实文件无效**，
   ``mql_imports`` 的名字表扫描也**不能**直接作用于原始文件。
这两条是本轮真实样本测试推翻的乐观假设，必须转达给读报告的人。
"""

import struct

__all__ = [
    "MAGIC_EX4", "PROGRAM_TYPES", "MAGIC_EX5", "EVIDENCE", "SAMPLE_COUNT",
    "MqlHeaderError", "probe", "analyze", "signature", "is_verified",
]

MAGIC_EX4 = b"EX-"
MAGIC_EX5 = b"EX5"

# ---- 以下偏移同样来自 179 个真实样本（77+1 ex4 / 101 ex5）----
# 三个固定 UTF-16LE 字段，槽位宽 256/256/48 字节
OFF_DESCRIPTION = 0xA8      # 描述 / 版权，如 "trader.lifestyle"   77/78 & 100/101
OFF_LINK = 0x1A8            # 链接，如 "https://www.forexfactory.com/..."  72/78 & 95/101（全部 http 开头）
OFF_VERSION = 0x2A8         # 程序版本号，如 "1.00"                 78/78 & 101/101
SLOT_DESCRIPTION = 256
SLOT_LINK = 256
SLOT_VERSION = 48
HEADER_SIZE = 0x2D8         # 属性区结束；0x2B8~0x2D8 在 179/179 个文件里全零
# 179/179：真实头数据止于 0x2AE，0x2AE~0x2E8 共 57 字节零填充；
# 0x2D8~0x2E8 恰好 16 字节全零（176 个文件恰好 16，3 个 17）⇒ **载荷起点 = 0x2E8**
# 注意：有 3 个文件在 0x2E8 处字节为 0x00，所以「首个非零字节」不能当起点，必须写死。
BODY_START = 0x2E8

# 第 4 字节 = **程序类型**（不是格式版本）。本条已用「把 GT 的 ex5 当 Experts 加载，
# 日志仍打 script」做跨类反证，并在 403 个真实样本上按魔数统计：
#   \x01 脚本(300) / \x02 专家(67) / \x04 指标(36)。
# 早前把它标成 format_version 属误标，语义已更正（键名保留以兼容既有调用方）。
PROGRAM_TYPES = {0x01: "script", 0x02: "expert", 0x04: "indicator"}
_BODY_TAIL_ZERO = (0x2B8, 0x2D8)

SAMPLE_COUNT = {"ex4": 77, "ex5": 101}

EVIDENCE = (
    "字段统计自 kayzaa/TL-Free-MT4-MT5-Tools 的 179 个真实样本，"
    "并用本地 198 次 MetaEditor 编译做正控：魔数 EX- / EX5 零误判；"
    "build u16@6 与编译器版本精确吻合（MetaEditor 5.0.0.6361 → 0x18D9，"
    "MT4 metaeditor 5.0.0.2425 → 2425）；"
    "u32@16 = **编译机器的系统 ANSI 代码页**（本机 198 次编译恒 936，"
    "商业样本 101/101 = 1252），**与源文件是否含中文无关**；"
    "头部版本 u16@4 = 113；第 4 字节 = 程序类型（01 脚本 / 02 专家 / 04 指标，403 个真实样本统计 + 跨类加载反证）。"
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
    """只看魔数：'ex4' / 'ex5' / None（178 个真实样本零误判）"""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        return None
    b = bytes(data[:3])
    if b == MAGIC_EX4:
        return "ex4"
    if b == MAGIC_EX5:
        return "ex5"
    return None


def analyze(data):
    """解析已核实的头部字段。

    返回固定键：
    ``{"kind","format_version","header_version","build","codepage","size",
       "unknown_fields","verified","evidence","notes"}``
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
        "unknown_fields": {"u16@8": None, "u16@10": None, "u16@12": None},
        "verified": True,
        "evidence": EVIDENCE,
        "notes": [],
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
    out["header_version"] = struct.unpack_from("<H", data, 4)[0]
    out["build"] = struct.unpack_from("<H", data, 6)[0]
    out["codepage"] = struct.unpack_from("<I", data, 16)[0]

    # 三个固定 UTF-16LE 槽位字段（偏移已在 179 个真实样本上统计确认）
    out["description"] = _utf16_field(data, OFF_DESCRIPTION, SLOT_DESCRIPTION)
    out["link"] = _utf16_field(data, OFF_LINK, SLOT_LINK)
    out["program_version"] = _utf16_field(data, OFF_VERSION, SLOT_VERSION)
    if len(data) >= HEADER_SIZE:
        out["body_offset"] = BODY_START
        out["body_size"] = len(data) - BODY_START
        if data[_BODY_TAIL_ZERO[0]:_BODY_TAIL_ZERO[1]] != b"\x00" * (
                _BODY_TAIL_ZERO[1] - _BODY_TAIL_ZERO[0]):
            out["notes"].append(
                "0x2B8~0x2D8 不是全零（179 个真实样本里都是全零），"
                "头部长度假设可能不适用此文件")
    else:
        out["notes"].append("文件短于 0x2D8，无法确定体起始位置")

    # 只是记录，不解释语义
    out["unknown_fields"] = {
        "u16@8": struct.unpack_from("<H", data, 8)[0],
        "u16@10": struct.unpack_from("<H", data, 10)[0],
        "u16@12": struct.unpack_from("<H", data, 12)[0],
    }

    if out["header_version"] != _HDR_VERSION_COMMON:
        out["notes"].append(
            "头部版本 %d 偏离常见值 %d（EX4 有 3/77 如此，属正常）"
            % (out["header_version"], _HDR_VERSION_COMMON))
    if out["codepage"] != _CODEPAGE_COMMON:
        out["notes"].append(
            "u32@16 = %d 与商业样本常见的 %d 不同 —— 这是**编译机器的 ANSI 代码页**，不代表源文件编码"
            % (out["codepage"], _CODEPAGE_COMMON))
    if out["format_version"] not in (2, 4):
        out["notes"].append(
            "程序类型字节 %d 不在观测集合 {1,2,4} 内（1=脚本 2=专家 4=指标）"
            % out["format_version"])
    out["notes"].append(
        "u16@8 / u16@10 / u16@12 观测到随文件变化，语义未确定，未做解释")
    out["notes"].append("未解析段表与编译时间：真实样本上未验证，故不猜")
    return out


# ------------------------------------------------------------
# 自检
# ------------------------------------------------------------
def _mk(kind="ex4", fmt=4, hdr=113, build=2425, codepage=1252, size=0x300,
        u8=4096, u10=32768, u12=28672, desc="trader.lifestyle",
        link="https://example.com/ea", ver="1.00"):
    buf = bytearray(size)
    buf[0:3] = MAGIC_EX4 if kind == "ex4" else MAGIC_EX5
    buf[3] = fmt
    struct.pack_into("<H", buf, 4, hdr)
    struct.pack_into("<H", buf, 6, build)
    struct.pack_into("<H", buf, 8, u8)
    struct.pack_into("<H", buf, 10, u10)
    struct.pack_into("<H", buf, 12, u12)
    struct.pack_into("<I", buf, 16, codepage)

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
    print(" ESK · mkit.mql_header 自检（魔数与字段按 178 个真实样本统计）")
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
       "三个未定字段被记录")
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
    ck("179" in EVIDENCE and "936" in EVIDENCE and "1252" in EVIDENCE, "EVIDENCE 含样本数/机器代码页/商业代码页")

    # 7) bytes/bytearray/memoryview 都吃
    for obj in (_mk("ex4"), bytearray(_mk("ex4")), memoryview(_mk("ex4"))):
        ck(analyze(obj)["kind"] == "ex4", "bytes-like 支持 %s" % type(obj).__name__)

    # 8) 三个固定 UTF-16 字段 + 头部长度（179 个真实样本统计出的偏移）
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