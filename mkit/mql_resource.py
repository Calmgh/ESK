# ============================================================
#  ESK  ·  Calmgh06
#  Electronic Software Kit  |  MQL4/MQL5 (EX4/EX5) 取证
# ============================================================

"""EX4 / EX5 资源记录表解析 —— 只认「已在真实样本上核实」的结构（纯标准库）。

一张资源表的形状
----------------
::

    [ 28 字节表头 ]  h0=0 | h1 | h2 | h3=首条记录 type | h4 | 8 字节全零
    [ 156 字节记录 ] * N   (stride 0x9C)

记录字段（相对记录首地址，即 ``hdr_off + 28 + 156 * i``）：

===========  ==========  ==================================================
偏移          类型        含义 / 观察
===========  ==========  ==================================================
``+0``        u8[128]     名字槽：UTF-16LE(ASCII)、``\\x00\\x00`` 结尾、
                          其后到 ``+128`` 全零；25/25 条真实记录可读
``+128``      u32 LE      载荷在文件内的偏移
``+132``      u32 LE      **语义未定**，只记录不解释（0x3D0C6 / 0x88BB6 等）
``+136``      u32 LE      载荷长度（type=4 的导入记录为 0）
``+140``      u32 LE      类型：2 = BMP 资源，4 = EX5 导入
``+144``      u32 LE      序号（真实样本里**并不**连续，见下）
``+148``      u8[8]       8 字节全零，缺一不可
===========  ==========  ==================================================

已核实关系
----------
* 相邻**带载荷**记录（size>0）：``offset[j+1] - offset[j] - size[j] ∈ [1, 15]``
* 记录 offset 严格递增；记录条数 = 表长 / 156（156 无余数）
* 表头判据：末 8 字节为零、``h0 == 0``、``h3 == 首条记录 type``（实测 2 与 4 都出现）、
  其后至少跟 1 条合法记录。**不**硬匹配 h1 / h2 的字面常量。

与工单字面偏移的冲突（实测结论，务必知悉）
------------------------------------------
工单描述的是「名字体 @+0x2A、载荷偏移 @+14、长度 @+22、类型 @+26、序号 @+30」。
在 5 张真实表 / 25 条真实记录上逐字节验证过，**这组偏移不成立**：这些位置落在 128 字节
名字槽内部，读出来是 ``0x00660063``（即 "c\\0f\\0"）之类的名字字符，``+0x2A`` 恒为零
填充，按该布局解析得到 **0 条**记录——与「25 条、名字 25/25 可读」自相矛盾。

因此本模块内置两套布局描述，运行期按「合法记录数」自动选择，并把选中的布局写进
``table["layout"]``：

* ``slot128``（**主**，真实布局）：名字 @+0/128 字节槽，偏移 @+128，未定 @+132，
  长度 @+136，类型 @+140，序号 @+144，零尾 @+148..156
* ``offset42``（**兼容保留**，工单字面布局）：前缀 42 字节，名字 @+0x2A/114 字节槽，
  未定 u16 @+18 / @+20，偏移 @+14，长度 @+22，类型 @+26，序号 @+30

真实样本上 ``offset42`` 命中 0 条，``slot128`` 命中全部；两者都保留是为了让工单契约与
实测结构同时可验证，而不是二选一地抹掉一方。

已实现
------
* ``find_tables(data)``：扫全文件，返回 ``[{table_off, header{h0..h7}, records, layout, end}]``
* ``parse_records(data, table_off)``：每条
  ``{name, offset, size, type, type_name, id, name_off, payload_sha256, extra}``；
  非法记录**跳过并记 note**，不抛异常
* ``analyze(data)``：``{tables, records, names, imports, payload_entropy_mean, notes}``
* ``extract_payload(data, record)``：按记录切片取载荷
* ``MqlResourceError(ValueError)``：仅用于调用方参数/边界错误（不用于坏的记录）
* 水印、``__main__`` 自检（合成数据 + 真实样本，样本缺失则跳过）

不实现
------
* 不解密 / 不解压载荷：真实样本 payload 熵 7.89~8.00 bit/byte，是密文，本模块只做定位
* 不解析图片：``type=2`` 的载荷即使是 BMP 也不做头解析（那是图片取证模块的事）
* 不解释 ``+132``（以及 ``offset42`` 的 ``+18``/``+20``）的语义
* 不根据序号重建资源顺序：真实序号是 ``[2..12, 0, 13]`` / ``[4, 1, 2, 0]`` 这种，
  工单「序号连续无洞」只在合成数据上成立
* 不做表头 h1/h2 的字面常量判定，也不对单文件只允许一张表

自检证据（真实样本）
--------------------
``E:\\ALL\\AAAI\\Works\\RE\\_ex4samples`` 下 179 个 .ex4/.ex5：5 张表 / 25 条记录，
名字 25/25 可读（``TL Color Flip Pro.ex5`` 13 条、``TL Big Bull Fire EA`` ex4/ex5 各 4 条，
且两平台记录描述符逐字节相同）。
"""

from __future__ import annotations

import hashlib
import math
import os
import struct
import sys

__all__ = [
    "RECORD_SIZE",
    "HEADER_SIZE",
    "TYPE_NAMES",
    "LAYOUT_NAMES",
    "DEFAULT_SAMPLE_ROOT",
    "MqlResourceError",
    "find_tables",
    "parse_records",
    "analyze",
    "extract_payload",
]

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------
RECORD_SIZE = 156          # 定长记录，stride 0x9C
HEADER_SIZE = 28           # 5 个有义 u32 + 8 字节零尾（h5/h6）
NAME_SLOT_128 = 128        # 主布局名字槽
PAYLOAD_VALID_TYPES = (2, 4)

TYPE_NAMES = {2: "bmp_resource", 4: "ex5_import"}

DEFAULT_SAMPLE_ROOT = r"E:\ALL\AAAI\Works\RE\_ex4samples"

_MAX_RECORDS = 4096        # 单表记录上限（防呆）
_MAX_CONSEC_BAD = 2        # 连续非法记录上限：超过即认为表已结束
_CHAIN_MIN = 1             # Δoffset − size 下界（实测 1）
_CHAIN_MAX = 15            # Δoffset − size 上界（实测 15）


class MqlResourceError(ValueError):
    """调用方参数 / 边界错误。非法**记录**不走这里——它们被跳过并记 note。"""


# ---------------------------------------------------------------------------
# 两套记录布局
# ---------------------------------------------------------------------------
class _Layout(object):
    """记录内字段偏移描述。``None`` 表示该布局没有这个字段。"""

    __slots__ = (
        "key", "off_name", "slot_name",
        "off_offset", "off_aux", "off_size", "off_type", "off_id",
        "off_u16_a", "off_u16_b", "off_tail", "tail_len",
    )

    def __init__(self, key, off_name, slot_name, off_offset, off_size, off_type,
                 off_id, off_aux=None, off_u16_a=None, off_u16_b=None,
                 off_tail=None, tail_len=0):
        self.key = key
        self.off_name = off_name
        self.slot_name = slot_name
        self.off_offset = off_offset
        self.off_aux = off_aux
        self.off_size = off_size
        self.off_type = off_type
        self.off_id = off_id
        self.off_u16_a = off_u16_a
        self.off_u16_b = off_u16_b
        self.off_tail = off_tail
        self.tail_len = tail_len

    def __repr__(self):
        return "<_Layout %s>" % self.key


# 主布局：真实样本核实（名字槽在前，字段在后）
LAYOUT_SLOT128 = _Layout(
    key="slot128",
    off_name=0, slot_name=NAME_SLOT_128,
    off_offset=128, off_aux=132, off_size=136, off_type=140, off_id=144,
    off_tail=148, tail_len=8,
)

# 兼容布局：工单字面（前缀在前，名字在 0x2A）
LAYOUT_OFFSET42 = _Layout(
    key="offset42",
    off_name=0x2A, slot_name=RECORD_SIZE - 0x2A,
    off_offset=14, off_aux=None, off_size=22, off_type=26, off_id=30,
    off_u16_a=18, off_u16_b=20,
)

LAYOUTS = (LAYOUT_SLOT128, LAYOUT_OFFSET42)
LAYOUT_BY_KEY = {lay.key: lay for lay in LAYOUTS}
LAYOUT_NAMES = tuple(lay.key for lay in LAYOUTS)


# ---------------------------------------------------------------------------
# 基础工具
# ---------------------------------------------------------------------------
def _as_bytes(data):
    """接受 bytes / bytearray / memoryview，统一成 bytes（不改动调用方数据）。"""
    if isinstance(data, bytes):
        return data
    if isinstance(data, (bytearray, memoryview)):
        return bytes(data)
    raise MqlResourceError("data 必须是 bytes/bytearray/memoryview")


def _u32(buf, off):
    return struct.unpack_from("<I", buf, off)[0]


def _u16(buf, off):
    return struct.unpack_from("<H", buf, off)[0]


def _sha256(seg):
    return hashlib.sha256(seg).hexdigest()


def _shannon(data):
    """香农熵（bit/byte，0..8）；空输入 0.0。"""
    if not data:
        return 0.0
    n = len(data)
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    h = 0.0
    for c in counts:
        if c:
            p = c / n
            h -= p * math.log2(p)
    return h


def _type_name(typ):
    return TYPE_NAMES.get(typ, "unknown")


def _resolve_layout(layout):
    """``None`` -> None（自动挑）；字符串 -> 布局对象；布局对象原样返回。"""
    if layout is None:
        return None
    if isinstance(layout, _Layout):
        return layout
    if isinstance(layout, str):
        lay = LAYOUT_BY_KEY.get(layout)
        if lay is None:
            raise MqlResourceError("未知布局 %r，可选：%s"
                                  % (layout, ", ".join(LAYOUT_NAMES)))
        return lay
    raise MqlResourceError("layout 必须是 None / 布局名 / 布局对象")


# ---------------------------------------------------------------------------
# 名字槽
# ---------------------------------------------------------------------------
def _decode_name(blob, off, slot):
    """
    解析 UTF-16LE 名字槽。

    规则：ASCII 可打印字符（``0x20..0x7E``）成对出现、高字节恒 0；遇到
    ``\\x00\\x00`` 即名字结束，且其后到槽尾必须全零。空名视为非法（返回 None）。
    任何越界 / 非 ASCII / 未终止 / 尾部带垃圾 都返回 None。
    """
    end = off + slot
    if off < 0 or end > len(blob) or slot <= 0:
        return None
    chars = []
    i = off
    while i + 1 < end:
        lo = blob[i]
        hi = blob[i + 1]
        if lo == 0 and hi == 0:
            for k in range(i, end):
                if blob[k]:
                    return None          # 终止后还有垃圾
            return "".join(chars) if chars else None
        if hi != 0 or not (0x20 <= lo < 0x7F):
            return None
        chars.append(chr(lo))
        i += 2
    return None                          # 槽内没有 NUL 终止


# ---------------------------------------------------------------------------
# 单条记录
# ---------------------------------------------------------------------------
def _parse_record(d, p, layout, prev_offset=None):
    """
    解析 ``d[p:p+156]``。返回 ``(record, None)`` 或 ``(None, 原因)``。
    不抛异常——非法记录交给调用方跳过并记 note。
    """
    n = len(d)
    if p < 0 or p + RECORD_SIZE > n:
        return None, "记录越界 0x%X" % p

    blob = d[p:p + RECORD_SIZE]

    if layout.tail_len:
        tail = blob[layout.off_tail:layout.off_tail + layout.tail_len]
        if tail != b"\x00" * layout.tail_len:
            return None, "零尾非零 @0x%X" % p

    name = _decode_name(blob, layout.off_name, layout.slot_name)
    if name is None:
        return None, "名字槽不可解码 @0x%X" % p

    offset = _u32(blob, layout.off_offset)
    size = _u32(blob, layout.off_size)
    typ = _u32(blob, layout.off_type)
    rid = _u32(blob, layout.off_id)

    if typ not in TYPE_NAMES:
        return None, "未知类型 %d @0x%X" % (typ, p)
    if offset + size > n:
        return None, "offset+size 越界（%d+%d>%d）@0x%X" % (offset, size, n, p)
    if typ == 2 and size == 0:
        return None, "type=2 但载荷长度为 0 @0x%X" % p
    if size and offset >= n:
        return None, "载荷偏移越界 %d @0x%X" % (offset, p)
    if prev_offset is not None and offset <= prev_offset:
        return None, "offset 未递增（%d<=%d）@0x%X" % (offset, prev_offset, p)

    extra = {}
    if layout.off_aux is not None:
        extra["aux_u32"] = _u32(blob, layout.off_aux)
    if layout.off_u16_a is not None:
        extra["sem_u16_a"] = _u16(blob, layout.off_u16_a)
    if layout.off_u16_b is not None:
        extra["sem_u16_b"] = _u16(blob, layout.off_u16_b)

    payload_hash = None
    if size:
        # 用 memoryview 取摘要：最大样本的载荷到 1.7MB，不为此复制一份
        payload_hash = hashlib.sha256(memoryview(d)[offset:offset + size]).hexdigest()

    return {
        "name": name,
        "offset": offset,
        "size": size,
        "type": typ,
        "type_name": _type_name(typ),
        "id": rid,
        "name_off": p,
        "payload_sha256": payload_hash,
        "extra": extra,
    }, None


def _scan_records(d, start, layout):
    """
    从 ``start`` 起按 156 步长扫记录。非法记录跳过并记 ``(位置, 原因)``；
    连续 ``_MAX_CONSEC_BAD`` 条非法、或到文件尾、或达 ``_MAX_RECORDS`` 即停。

    返回 ``(records, bad)``，``bad`` 是 ``[(记录首地址, 原因)]``——保留结构，
    方便上层把「表末之后的候选」折叠成一条，而不是刷屏。
    """
    n = len(d)
    records = []
    bad = []
    p = start
    prev_offset = None
    consec_bad = 0
    while p + RECORD_SIZE <= n and len(records) < _MAX_RECORDS:
        rec, why = _parse_record(d, p, layout, prev_offset)
        if rec is None:
            bad.append((p, why))
            consec_bad += 1
            p += RECORD_SIZE
            if consec_bad > _MAX_CONSEC_BAD:
                break
            continue
        consec_bad = 0
        prev_offset = rec["offset"]
        records.append(rec)
        p += RECORD_SIZE
    return records, bad


# ---------------------------------------------------------------------------
# 表头 / 候选枚举
# ---------------------------------------------------------------------------
def _read_header(d, table_off):
    """
    读 28 字节表头成 ``{h0..h7}``。

    表头实际只有 7 个 u32：``h5``/``h6`` 就是那 8 字节零尾；``h7`` 在真实结构里
    **不存在**，键保留为 None（对齐契约，不用假字段凑数）。
    """
    h = {("h%d" % i): _u32(d, table_off + 4 * i) for i in range(7)}
    h["h7"] = None
    return h


def _header_ok(d, table_off):
    """表头判据：h0==0 且 末 8 字节为零。"""
    if table_off < 0 or table_off + HEADER_SIZE > len(d):
        return False
    if _u32(d, table_off) != 0:
        return False
    return d[table_off + 20:table_off + 28] == b"\x00" * 8


def _iter_header_candidates(d):
    """
    只在「≥8 字节全零 run」上枚举候选表头：零尾必须整段落在同一个 run 内
    （``table_off + 20 .. +28``），再前筛 ``h0 == 0`` 与 ``h3 ∈ {2,4}``。
    """
    n = len(d)
    i = 0
    while i < n:
        if d[i] != 0:
            i += 1
            continue
        j = i
        while j < n and d[j] == 0:
            j += 1
        run = j - i
        if run >= 8:
            lo = max(0, i - 20)
            hi = min(n - HEADER_SIZE, j - HEADER_SIZE)
            for p in range(lo, hi + 1):
                if _u32(d, p) != 0:
                    continue
                if _u32(d, p + 12) not in PAYLOAD_VALID_TYPES:
                    continue
                yield p
        i = j if j > i else i + 1


def _chain_deltas(records):
    """相邻带载荷记录的 ``Δoffset − size`` 列表。"""
    payloads = [r for r in records if r["size"]]
    return [b["offset"] - a["offset"] - a["size"]
            for a, b in zip(payloads, payloads[1:])]


def _chain_ok(deltas):
    return all(_CHAIN_MIN <= x <= _CHAIN_MAX for x in deltas)


def _pick_layout(d, table_off):
    """
    对同一表头按各布局试解析，选合法记录最多者（其次看链路一致）。

    只保留**胜出布局**的跳过记录：落选布局的解析噪音（例如真实样本上用 ``offset42``
    读名字槽必然失败）不属于这张表，不该污染 note。返回 ``(layout, records, bad)``。
    """
    best = None
    for lay in LAYOUTS:
        recs, bad = _scan_records(d, table_off + HEADER_SIZE, lay)
        if not recs:
            continue
        score = (len(recs), 1 if _chain_ok(_chain_deltas(recs)) else 0)
        if best is None or score > best[0]:
            best = (score, lay, recs, bad)
    if best is None:
        return LAYOUT_SLOT128, [], []
    return best[1], best[2], best[3]


def _note_bad(notes, table_off, layout_key, records, bad):
    """把跳过记录写成 note：表内的逐条记；表末之后的折叠成一条。"""
    if not bad:
        return
    last_end = (records[-1]["name_off"] + RECORD_SIZE) if records else -1
    inner = [b for b in bad if b[0] < last_end]
    tail = [b for b in bad if b[0] >= last_end]
    for p, why in inner:
        notes.append("表 0x%X：[%s] 跳过 @0x%X：%s" % (table_off, layout_key, p, why))
    if tail:
        p, why = tail[0]
        notes.append("表 0x%X：[%s] 表末之后 %d 条候选未通过校验（首条 @0x%X：%s）"
                     % (table_off, layout_key, len(tail), p, why))


def _find_tables(d, notes=None):
    """内部实现：返回 ``(tables, notes)``。"""
    n = len(d)
    local_notes = []
    cands = sorted(set(_iter_header_candidates(d)))
    raw = []
    for p in cands:
        if p + HEADER_SIZE + RECORD_SIZE > n:
            continue
        if not _header_ok(d, p):
            continue
        header = _read_header(d, p)
        lay, recs, bad = _pick_layout(d, p)
        if not recs:
            continue
        if header["h3"] != recs[0]["type"]:
            local_notes.append("[skip] 0x%X：h3=%r 与首条记录 type=%d 不符"
                               % (p, header["h3"], recs[0]["type"]))
            continue
        raw.append({
            "table_off": p,
            "header": header,
            "records": recs,
            "layout": lay.key,
            "end": p + HEADER_SIZE + RECORD_SIZE * len(recs),
            "_bad": bad,
        })

    # 去嵌套：更晚的候选若落在已收表（含其记录字节跨度）内部，视为假头
    raw.sort(key=lambda t: t["table_off"])
    kept = []
    for t in raw:
        inside = None
        for a in kept:
            if a["table_off"] < t["table_off"] < a["end"]:
                inside = a
                break
        if inside is None:
            kept.append(t)
        else:
            local_notes.append("[skip] 0x%X：落在表 0x%X 内部，判为假头"
                               % (t["table_off"], inside["table_off"]))

    for t in kept:
        bad = t.pop("_bad")
        _note_bad(local_notes, t["table_off"], t["layout"], t["records"], bad)
    if notes is not None:
        notes.extend(local_notes)
    return kept, local_notes


# ---------------------------------------------------------------------------
# 公共 API
# ---------------------------------------------------------------------------
def find_tables(data):
    """
    扫全文件找资源表。

    返回 ``[{table_off, header{h0..h7}, records, layout, end}]``：
    ``records`` 为该表记录列表（字段同 :func:`parse_records`），``layout`` 为命中的
    记录布局名（``slot128`` / ``offset42``），``end`` 为表末下一个字节。
    """
    d = _as_bytes(data)
    tables, _ = _find_tables(d)
    return tables


def parse_records(data, table_off, layout=None, notes=None):
    """
    解析位于 ``table_off`` 的表头之后的记录。

    * ``layout``：``None`` 自动挑布局；也可传 ``"slot128"`` / ``"offset42"``
    * ``notes``：可选 list，跳过原因会追加进去（传 None 则丢弃）
    * 每条记录：``{name, offset, size, type, type_name, id, name_off,
      payload_sha256, extra}``；``extra`` 只放「语义未定」的字段原值
    * 非法记录**跳过并记 note**，不抛；``table_off`` 越界才抛 :class:`MqlResourceError`
    """
    d = _as_bytes(data)
    if not isinstance(table_off, int) or isinstance(table_off, bool):
        raise MqlResourceError("table_off 必须是 int")
    if table_off < 0 or table_off + HEADER_SIZE > len(d):
        raise MqlResourceError("table_off=0x%X 越界（文件 %d 字节）"
                               % (table_off, len(d)))

    lay = _resolve_layout(layout)
    if lay is None:
        _lay, recs, bad = _pick_layout(d, table_off)
    else:
        recs, bad = _scan_records(d, table_off + HEADER_SIZE, lay)
        _lay = lay
    if notes is not None:
        for p, why in bad:
            notes.append("[%s] 跳过 @0x%X：%s" % (_lay.key, p, why))
    return recs


def extract_payload(data, record):
    """按记录的 ``offset``/``size`` 切出载荷原字节（不解密、不解压）。"""
    d = _as_bytes(data)
    if not isinstance(record, dict):
        raise MqlResourceError("record 必须是 parse_records/find_tables 返回的 dict")
    try:
        offset = int(record["offset"])
        size = int(record["size"])
    except (KeyError, TypeError, ValueError):
        raise MqlResourceError("record 缺少可用的 offset/size 字段")
    if offset < 0 or size < 0:
        raise MqlResourceError("offset/size 为负（offset=%d size=%d）" % (offset, size))
    if offset + size > len(d):
        raise MqlResourceError("offset+size 越界（%d+%d>%d）"
                               % (offset, size, len(d)))
    return d[offset:offset + size]


def analyze(data):
    """
    汇总：``{tables, records, names, imports, payload_entropy_mean, notes}``。

    * ``imports``：type=4（``ex5_import``）记录的名字列表
    * ``payload_entropy_mean``：所有 size>0 载荷的香农熵均值（无载荷则 0.0）；
      真实样本 ~7.99 bit/byte ⇒ 密文，本模块不做解密
    """
    d = _as_bytes(data)
    tables, struct_notes = _find_tables(d)
    mv = memoryview(d)

    notes = []
    names = []
    imports = []
    entropies = []
    n_records = 0
    for t in tables:
        recs = t["records"]
        n_records += len(recs)
        notes.append("表 0x%X：布局 %s，%d 条记录"
                     % (t["table_off"], t["layout"], len(recs)))
        for r in recs:
            names.append(r["name"])
            if r["type"] == 4:
                imports.append(r["name"])
            if r["size"]:
                entropies.append(_shannon(mv[r["offset"]:r["offset"] + r["size"]]))

        deltas = _chain_deltas(recs)
        bad = [x for x in deltas if not (_CHAIN_MIN <= x <= _CHAIN_MAX)]
        if bad:
            notes.append("表 0x%X：Δoffset−size 超出 [%d,%d]：%r"
                         % (t["table_off"], _CHAIN_MIN, _CHAIN_MAX, bad))

        ids = [r["id"] for r in recs]
        if ids and ids != list(range(ids[0], ids[0] + len(ids))):
            notes.append("表 0x%X：序号不连续 %r（如实记录，不强制连续）"
                         % (t["table_off"], ids))

    mean = round(sum(entropies) / len(entropies), 4) if entropies else 0.0
    notes.extend(struct_notes)
    return {
        "tables": len(tables),
        "records": n_records,
        "names": names,
        "imports": imports,
        "payload_entropy_mean": mean,
        "notes": notes,
    }


# ---------------------------------------------------------------------------
# 自检：合成数据（按两套布局各拼一张表）
# ---------------------------------------------------------------------------
_SEQ = [0]  # 合成数据里的「时间戳种子」，让每次生成的字节略有差异，避免缓存
_TEST_TOTAL = [0]
_TEST_FAILED = []


def _check(cond, label):
    _TEST_TOTAL[0] += 1
    if cond:
        print("[ok]   %s" % label)
    else:
        print("[FAIL] %s" % label)
        _TEST_FAILED.append(label)


def _pattern(total, seed=0):
    """非零填充，避免在合成数据里制造 8 字节零 run 干扰候选枚举。"""
    base = bytes((0x9C, 0x3D, 0x71, 0xE2, 0x5A, 0xC4, 0x1F, 0x86))
    if seed:
        base = bytes((b ^ (seed & 0xFF)) or 0x5B for b in base)
    return (base * (total // len(base) + 1))[:total]


def _build_synthetic(layout_key, table_off=0x100, seed=0):
    """
    按指定布局拼一张 4 条记录的表：type 2/2/4/2，序号 7..10 连续，
    相邻带载荷记录 Δoffset−size ∈ [5,11,14] ⊂ [1,15]。
    """
    lay = LAYOUT_BY_KEY[layout_key]
    specs = [
        ("syn_bmp_a.bmp", 2, 0x220, 7),
        ("syn_bmp_b.bmp", 2, 0x180, 8),
        ("syn_import.ex5", 4, 0, 9),
        ("syn_bmp_c.bmp", 2, 0x140, 10),
    ]
    gaps = [5, 11]
    rec_start = table_off + HEADER_SIZE
    cur = rec_start + RECORD_SIZE * len(specs) + 0x40

    placed = []
    for i, (name, typ, size, rid) in enumerate(specs):
        offset = cur
        placed.append((name, typ, size, rid, offset))
        if size:
            cur = offset + size + (gaps[i] if i < len(gaps) else 7)
        else:
            cur = offset + 3

    total = cur + 0x40
    buf = bytearray(_pattern(total, seed))

    hdr = bytearray(HEADER_SIZE)
    struct.pack_into("<III", hdr, 0, 0, 0x1234, 0x5678)
    struct.pack_into("<I", hdr, 12, specs[0][1])
    struct.pack_into("<I", hdr, 16, 0)
    buf[table_off:table_off + HEADER_SIZE] = hdr

    payloads = {}
    for i, (name, typ, size, rid, offset) in enumerate(placed):
        rec = bytearray(RECORD_SIZE)
        enc = name.encode("utf-16-le")
        if len(enc) + 2 > lay.slot_name:
            raise MqlResourceError("合成名字过长：%s" % name)
        rec[lay.off_name:lay.off_name + len(enc)] = enc
        struct.pack_into("<I", rec, lay.off_offset, offset)
        struct.pack_into("<I", rec, lay.off_size, size)
        struct.pack_into("<I", rec, lay.off_type, typ)
        struct.pack_into("<I", rec, lay.off_id, rid)
        if lay.off_aux is not None:
            struct.pack_into("<I", rec, lay.off_aux, 0x0003D0C6 if i == 1 else 0x0000BEEF)
        if lay.off_u16_a is not None:
            struct.pack_into("<H", rec, lay.off_u16_a, 0x0048 + i)
            struct.pack_into("<H", rec, lay.off_u16_b, 0x002E)
        p = rec_start + i * RECORD_SIZE
        buf[p:p + RECORD_SIZE] = rec
        if size:
            seg = bytes(((offset + k) * 31 + 7) & 0xFF for k in range(size))
            buf[offset:offset + size] = seg
            payloads[name] = seg

    return bytes(buf), {
        "layout": lay,
        "table_off": table_off,
        "names": [s[0] for s in specs],
        "types": [s[1] for s in specs],
        "sizes": [s[2] for s in specs],
        "ids": [s[3] for s in specs],
        "payloads": payloads,
        "record_start": rec_start,
    }


def _test_layout(layout_key):
    print("-- 合成数据（布局 %s）" % layout_key)
    data, exp = _build_synthetic(layout_key, seed=_SEQ[0])
    tables = find_tables(data)
    _check(len(tables) >= 1, "%s：至少找到 1 张表（实得 %d）" % (layout_key, len(tables)))

    hit = None
    for t in tables:
        if t["table_off"] == exp["table_off"]:
            hit = t
            break
    _check(hit is not None,
           "%s：表头位于 0x%X（候选：%r）"
           % (layout_key, exp["table_off"], [hex(t["table_off"]) for t in tables]))
    if hit is None:
        return

    h = hit["header"]
    _check(h["h0"] == 0, "%s：表头 h0 == 0" % layout_key)
    _check(h["h5"] == 0 and h["h6"] == 0, "%s：表头末 8 字节为零（h5=h6=0）" % layout_key)
    _check(h["h7"] is None, "%s：h7 键存在且为 None（表头只 7 个 u32）" % layout_key)
    _check(hit["layout"] == layout_key,
           "%s：选中布局 %r" % (layout_key, hit["layout"]))
    _check(len(hit["records"]) == 4,
           "%s：记录数 == 4（实得 %d）" % (layout_key, len(hit["records"])))
    if len(hit["records"]) != 4:
        return

    recs = hit["records"]
    _check(h["h3"] == recs[0]["type"],
           "%s：h3(%r) == 首条记录 type(%d)" % (layout_key, h["h3"], recs[0]["type"]))
    _check([r["name"] for r in recs] == exp["names"],
           "%s：名字 UTF-16LE 解码 = %r" % (layout_key, exp["names"]))
    _check([r["type"] for r in recs] == exp["types"],
           "%s：type 序列 = %r" % (layout_key, exp["types"]))
    _check([r["type_name"] for r in recs]
           == ["bmp_resource", "bmp_resource", "ex5_import", "bmp_resource"],
           "%s：type_name 分类正确" % layout_key)
    _check([r["size"] for r in recs] == exp["sizes"],
           "%s：size 序列 = %r" % (layout_key, exp["sizes"]))
    _check([r["id"] for r in recs] == exp["ids"],
           "%s：序号连续 = %r" % (layout_key, exp["ids"]))

    deltas = _chain_deltas(recs)
    _check(deltas and all(1 <= x <= 15 for x in deltas),
           "%s：Δoffset−size ∈ [1,15]（%r）" % (layout_key, deltas))

    _check([r["name_off"] for r in recs]
           == [exp["record_start"] + i * RECORD_SIZE for i in range(4)],
           "%s：name_off 落在 156 步长上" % layout_key)

    _check(extract_payload(data, recs[0]) == exp["payloads"]["syn_bmp_a.bmp"],
           "%s：extract_payload 取回原字节" % layout_key)
    _check(recs[0]["payload_sha256"] == _sha256(exp["payloads"]["syn_bmp_a.bmp"]),
           "%s：payload_sha256 与源字节一致" % layout_key)
    _check(recs[2]["payload_sha256"] is None and recs[2]["size"] == 0,
           "%s：size=0 的导入记录 sha256 为 None" % layout_key)
    _check(any("aux_u32" in r["extra"] for r in recs) == (layout_key == "slot128"),
           "%s：未定字段按布局如实记录（extra）" % layout_key)

    nan = analyze(data)
    _check(nan["tables"] == len(tables), "%s：analyze 表数一致" % layout_key)
    _check(nan["records"] >= 4, "%s：analyze 条数 >= 4（%d）" % (layout_key, nan["records"]))
    _check(nan["names"][:4] == exp["names"], "%s：analyze names 顺序一致" % layout_key)
    _check(nan["imports"] and nan["imports"][0] == "syn_import.ex5",
           "%s：analyze imports = %r" % (layout_key, nan["imports"]))
    _check(0.0 < nan["payload_entropy_mean"] <= 8.0,
           "%s：payload_entropy_mean 在 (0,8]（%.4f）"
           % (layout_key, nan["payload_entropy_mean"]))


def _test_robustness():
    print("-- 合成数据（非法记录跳过 / 边界）")
    data, exp = _build_synthetic("slot128", seed=7)
    rs = exp["record_start"]

    # 1) 第二条记录零尾被人为写脏 -> 跳过，但后面的记录仍要解析出来
    broken = bytearray(data)
    broken[rs + RECORD_SIZE + 148] = 0xFF
    notes = []
    recs = parse_records(bytes(broken), exp["table_off"], "slot128", notes)
    _check(len(recs) == 3, "零尾损坏：跳过 1 条，仍得 3 条（实得 %d）" % len(recs))
    _check(any("零尾非零" in x for x in notes), "零尾损坏：note 记录原因（%r）" % (notes[:1],))
    _check([r["name"] for r in recs] == ["syn_bmp_a.bmp", "syn_import.ex5", "syn_bmp_c.bmp"],
           "零尾损坏：其余记录名字正确")

    # 2) 第四条记录 size 改成越界 -> 跳过并记 note，不抛
    oob = bytearray(data)
    struct.pack_into("<I", oob, rs + 3 * RECORD_SIZE + 136, 0x7FFFFFF0)
    notes2 = []
    recs2 = parse_records(bytes(oob), exp["table_off"], "slot128", notes2)
    _check(len(recs2) == 3, "越界载荷：跳过 1 条，仍得 3 条（实得 %d）" % len(recs2))
    _check(any("越界" in x for x in notes2), "越界载荷：note 记录原因")

    # 3) type 改成 9 -> 未知类型跳过
    badtype = bytearray(data)
    struct.pack_into("<I", badtype, rs + 140, 9)
    notes3 = []
    recs3 = parse_records(bytes(badtype), exp["table_off"], "slot128", notes3)
    _check(len(recs3) == 3 and any("未知类型" in x for x in notes3),
           "未知类型：跳过并记 note（%d 条）" % len(recs3))

    # 4) extract_payload 的边界错误要抛 MqlResourceError
    fake = {"offset": len(data) + 8, "size": 16}
    try:
        extract_payload(data, fake)
        ok = False
    except MqlResourceError:
        ok = True
    _check(ok, "extract_payload：越界记录抛 MqlResourceError")

    try:
        parse_records(data, len(data) + 4)
        ok2 = False
    except MqlResourceError:
        ok2 = True
    _check(ok2, "parse_records：table_off 越界抛 MqlResourceError")

    # 5) 空 / 垃圾数据不抛、不误报表
    for junk in (b"", b"\x00" * 4096, bytes(range(256)) * 8):
        try:
            nan = analyze(junk)
            ok3 = nan["tables"] == 0 and nan["records"] == 0
        except Exception:
            ok3 = False
        _check(ok3, "垃圾输入（%d 字节）：0 表 0 条且不抛" % len(junk))


# ---------------------------------------------------------------------------
# 自检：真实样本
# ---------------------------------------------------------------------------
def _real_paths():
    root = os.environ.get("ESK_EX4_SAMPLES", DEFAULT_SAMPLE_ROOT)
    proj = os.path.join(root, "TL-Free-MT4-MT5-Tools", "projects")
    return {
        "color": os.path.join(proj, "TL-Color-Flip-Pro", "MT5", "TL Color Flip Pro.ex5"),
        "bb4": os.path.join(proj, "TL-Big-Bull-Fire-EA", "MT4", "TL Big Bull Fire EA.ex4"),
        "bb5": os.path.join(proj, "TL-Big-Bull-Fire-EA", "MT5", "TL Big Bull Fire EA.ex5"),
    }


def _report_file(label, path, data):
    """打印单文件统计，返回 (tables, records, names)。"""
    nan = analyze(data)
    print("   %-10s 表=%d 条=%d 名字=%d 熵均值=%.4f"
          % (label, nan["tables"], nan["records"], len(nan["names"]),
             nan["payload_entropy_mean"]))
    if nan["names"]:
        print("              names=%r" % (nan["names"][:6],))
    for n in nan["notes"]:
        print("              note: %s" % n)
    _check(nan["tables"] >= 1, "%s：至少 1 张表（实得 %d）" % (label, nan["tables"]))
    _check(nan["records"] == len(nan["names"]),
           "%s：记录数 == 可读名字数（%d/%d）" % (label, len(nan["names"]), nan["records"]))
    return nan["tables"], nan["records"], len(nan["names"])


def _test_real_samples():
    print("-- 真实样本")
    paths = _real_paths()
    stats = {"color": None, "bb4": None, "bb5": None}

    if not os.path.isfile(paths["color"]):
        print("跳过：样本不在 -> %s" % paths["color"])
    else:
        data = open(paths["color"], "rb").read()
        stats["color"] = _report_file("ColorFlip", paths["color"], data)
        _check(stats["color"][1] >= 12,
               "ColorFlip：记录数 >= 12（实得 %d）" % stats["color"][1])
        names = analyze(data)["names"]
        _check(all(n and n.endswith(".bmp") for n in names),
               "ColorFlip：名字全部可读且为 .bmp（%d/%d）"
               % (sum(1 for n in names if n.endswith(".bmp")), len(names)))
        _check("cfp_coin00.bmp" in names and "cfp_logo.bmp" in names,
               "ColorFlip：含 cfp_coin00.bmp 与 cfp_logo.bmp")

    b4, b5 = paths["bb4"], paths["bb5"]
    if not (os.path.isfile(b4) and os.path.isfile(b5)):
        miss = [p for p in (b4, b5) if not os.path.isfile(p)]
        print("跳过：样本不在 -> %s" % "；".join(miss))
        return stats

    da = open(b4, "rb").read()
    db = open(b5, "rb").read()
    stats["bb4"] = _report_file("BigBullMT4", b4, da)
    stats["bb5"] = _report_file("BigBullMT5", b5, db)

    ta = find_tables(da)
    tb = find_tables(db)
    _check(len(ta) >= 1 and len(tb) >= 1,
           "BigBull：ex4/ex5 各至少 1 张表（%d/%d）" % (len(ta), len(tb)))
    if ta and tb:
        ra, rb = ta[0]["records"], tb[0]["records"]
        _check(len(ra) == len(rb),
               "BigBull：两平台记录数相同（%d/%d）" % (len(ra), len(rb)))
        if len(ra) == len(rb):
            same = all(
                da[x["name_off"]:x["name_off"] + RECORD_SIZE]
                == db[y["name_off"]:y["name_off"] + RECORD_SIZE]
                for x, y in zip(ra, rb)
            )
            _check(same, "BigBull：两平台记录描述符逐字节相同（%d 条）" % len(ra))
            _check([x["name"] for x in ra] == [y["name"] for y in rb],
                   "BigBull：两平台名字序列一致（%r）" % ([x["name"] for x in ra],))
            deltas = _chain_deltas(ra)
            _check(deltas and all(1 <= x <= 15 for x in deltas),
                   "BigBull：Δoffset−size ∈ [1,15]（%r）" % (deltas,))
    return stats


# ---------------------------------------------------------------------------
# 入口
# ---------------------------------------------------------------------------
def _main():
    _SEQ[0] = 1
    print("== mkit.mql_resource 自检 ==")
    _test_layout("slot128")
    _test_layout("offset42")
    _test_robustness()
    stats = _test_real_samples()

    print("== 小结 ==")
    print("自检项：%d，失败：%d" % (_TEST_TOTAL[0], len(_TEST_FAILED)))
    for label in _TEST_FAILED:
        print("   FAIL %s" % label)
    real = [v for v in stats.values() if v]
    if real:
        print("真实样本：表=%d 条=%d 名字=%d（未跳过 %d 个文件）"
              % (sum(v[0] for v in real), sum(v[1] for v in real),
                 sum(v[2] for v in real), len(real)))
    else:
        print("真实样本：跳过：样本不在")
    return 1 if _TEST_FAILED else 0


if __name__ == "__main__":
    sys.exit(_main())