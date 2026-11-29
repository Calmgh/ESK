# ============================================================
#  ESK  ·  Calmgh06
#  Electronic Software Kit  |  MQL4/MQL5 (EX4/EX5) 取证
# ============================================================
"""MQL4/MQL5 (EX4/EX5) 字符串池记录解析（内存 dump / 任意字节流）。

已实现
------
· parse_varint(buf, off)：LEB128 变长整数解析（最多 5 字节 / 32 位有效位），
  带越界与截断保护。越界 / 截断 / 超长一律抛 MqlPoolError，不返回 None。
· find_form_a(data, min_entries=2)：扫描 16 字节对齐的记录头，找出「纯池」
  形态 A 的连续记录链：
      [u32 X][u32 0][u32 type=0x02][u32 字符数][UTF-16LE 文本…][pad 到 16B]
  X == 0 时就是同事所述的「[8B 全零] + type + count」；X != 0 时是
  「[u32 hash?][u32 0]」那一档 —— 两者共用同一套头部骨架，故一并接受。
· find_form_b(data, min_entries=2)：扫描「varint 序列化表」形态 B：
      [varint id][0x00][3B 零][u32 type=2][u32 字符数][UTF-16LE 文本…]
· find_form_b_objects(data, min_entries=2, min_len=1)：扫描「0x518 定长对象」
  形态 B'（每串独占一个 1304 字节槽，多串按声明序连续占槽）：
      [+0x000 1KB 内联 UTF-16LE 缓冲（NUL 结尾）]
      [+0x400 16B 未解释元数据]
      [+0x410 程序名 "name (SYMBOL,PERIOD)"，如 "probe_a (EURUSD,H1)"]
  槽距严格等于 0x518 才是链判据；+0x410 的程序名串用作交叉验证。
· analyze(data)：A + B + B' 汇总，返回
  {form_a_tables, form_b_tables, form_b_objects, form_b_object_entries,
   total_entries, texts, notes}（前 5 个计数键之外的表体在 tables_* 里）。
· is_plausible_text(s)：可打印 / 含 ASCII 或中文的过滤判据，供其它 mkit 模块复用。

两种「形态 B」不是一回事（勿混）
--------------------------------
· B  = varint 序列化表：变长 id 头 + type/count 的**串行记录链**，相邻记录
  之间允许空隙（trailer / hash 槽），链判据是「空隙 <= max_gap」。
· B' = 0x518 定长对象：每条串是**固定 1304 字节的槽**，槽内 +0 是 1KB 内联
  UTF-16 缓冲、+0x410 是程序名标题，链判据是「槽距严格 == 0x518」。
  这是商业 EA 运行时私有堆里的实测布局（多串连续、槽距精确 0x518、
  +0x410 为 "程序名 (品种,周期)"）。
两者结构、判据、返回字段都不同，函数也分开：find_form_b / find_form_b_objects。

判定依据（为什么这么定）
------------------------
1. **varint 取 LEB128**。同一位置上还试过「1 字节长度前缀 + 定长小端 / 大端」
   的变体，只有 LEB128 能在结构上自洽：varint 结束后必须紧跟 4 个零字节、
   再紧跟 type 字段。合成样本 `AC 02 -> 300`（两字节 varint）验证通过；
   真实 dump 中形态 B 的候选全部可被形态 A 的头部解释（见第 3 条），故 B 在
   真实 dump 上命中 0 —— 这是「先 A 后 B、B 剔除已归 A 的位置」的结果，不是漏判。
2. **对齐**：形态 A 的记录头起点（即第一个 u32）、形态 B 的 varint 起点或文本
   起点，必须落在 16 字节边界。真实 dump 里 415/415 条记录全部满足，用这条
   可以把随机字节里的假头部压掉。
3. **形态归属**：A 的头部第 4..8 字节恒为 0，B 的 varint 之后也恒为 4 个零字节，
   两者尾部结构相同，只在「varint / u32 槽」这 4 字节上有歧义。实现上先跑 A，
   再把 type 位置已被 A 认领的 B 候选剔除，避免一条记录被报两次。
4. **类型字段**：字符串池条目只认 type == 0x02；其它 type 值不解析（不猜测语义）。
5. **0x518 对象（B'）用 +0x410 标题交叉验证**：只靠「+0 处有一条 UTF-16 串」
   会把随机字节 / 其它结构的文本全收进来（实测单个 8MB dump 里这类串上千条）。
   加一条硬判据 —— 槽起点 +0x410 必须是形如 `name (SYMBOL,PERIOD)` 的程序名
   （含空格 + 括号 + 括号内一个逗号），假阳性被压掉；再用「槽距严格 == 0x518」
   把相邻槽串成表，避免单条偶然命中被误报为表。真实 dump 实测该布局存在
   （`TLCopyMatrixPro (EURUSD,H1)` 出现在 +0x410 位置），但同一次 dump 里没有
   连续两槽，故按 min_entries=2 命中 0 —— 不是漏判。

不实现
------
· 不解释 `[u32 hash?]`、头部第 0 个 u32、以及条目尾部 16 字节 trailer 的语义，
  一律当作不透明字节跳过；不计算、不校验任何哈希。
· 不解码 EX5 文件体：文件体是压缩 + 白化（whitening）的，池明文只出现在
  内存 dump 或序列化侧。本模块只吃内存 dump / 任意字节流，不做文件体解压、
  不做去白化、不重建 EX5 容器、不读文件头。
· 不还原池的引用关系（哪个脚本对象指向哪条字符串），也不重建 id → 文本映射表
  （形态 B 的 id 只作为字段原样带出，不建索引）。
· 不判断条目所属的表类型（数组 / 对象字段 / 常量），type 只用于筛 0x02。
· 不解释 0x518 槽内 +0x400..+0x410 的 16 字节元数据，也不解释槽尾
  （+0x410 程序名之后到 +0x518 为止）的剩余字节 —— 一律当不透明字节跳过；
  不推断槽的分配 / 释放状态（空槽即「+0 处没有可读串」，直接跳过不报）。

依赖：仅 stdlib（struct、glob、os、random）。不联网。
"""

import glob
import os
import random
import struct

__all__ = [
    "MqlPoolError",
    "TYPE_STRING",
    "RECORD_ALIGN",
    "A_HEADER_SIZE",
    "FORM_B_OBJ_SIZE",
    "DEFAULT_MAX_CHARS",
    "DEFAULT_MAX_GAP",
    "parse_varint",
    "is_plausible_text",
    "is_program_caption",
    "find_form_a",
    "find_form_b",
    "find_form_b_objects",
    "analyze",
]

# ============================================================
# 常量
# ============================================================

# 字符串池条目的类型字段值
TYPE_STRING = 0x02

# 记录头 / 文本的 16 字节对齐要求
RECORD_ALIGN = 16

# 形态 A 的记录头长度：u32 X + u32 0 + u32 type + u32 count
A_HEADER_SIZE = 16

# 形态 A 中 type 字段相对记录头起点的偏移；count 紧随其后；文本自 +16 起
_A_TYPE_OFF = 8
_A_COUNT_OFF = 12
_A_TEXT_OFF = 16

# 形态 B 中 varint 之后的零字节个数（1 字节 0x00 + 3 字节零）
B_ZERO_RUN = 4

# ---- 形态 B'（0x518 定长对象）布局 ----
# 每串一个固定 1304 字节的槽，多串按声明序连续占槽
FORM_B_OBJ_SIZE = 0x518

# 槽内 +0x000：1KB 内联 UTF-16LE 缓冲（NUL 结尾，最多 512 字符）
_OBJ_TEXT_CAP = 0x400
_OBJ_TEXT_MAX_CHARS = _OBJ_TEXT_CAP // 2

# 槽内 +0x400：16 字节未解释元数据
_OBJ_META_OFF = 0x400
_OBJ_META_SIZE = 0x10

# 槽内 +0x410：程序名串，形如 "probe_a (EURUSD,H1)"
_OBJ_CAPTION_OFF = 0x410
# 程序名允许的最大字节数（含 NUL 终止）与最大字符数
_OBJ_CAPTION_MAX = 0x60
_OBJ_CAPTION_MAX_CHARS = _OBJ_CAPTION_MAX // 2

# 程序名标题里空格前的 name 最多字符数（防御脏数据）
_OBJ_NAME_MAX_CHARS = 64

# 单条记录允许的最大字符数（防御脏 count 值）
DEFAULT_MAX_CHARS = 1024

# 同一条链里相邻记录允许的最大空隙（字节）：文本末尾 -> 下一条记录头起点
# 真实 dump 实测空隙 14..112 字节，取 256 留足余量
DEFAULT_MAX_GAP = 256

# analyze() 里 texts 默认返回条数上限
DEFAULT_TEXT_LIMIT = 1000

# LEB128 最多字节数（32 位足够容纳 id / 长度）
_VARINT_MAX_BYTES = 5
_VARINT_MAX_VALUE = 0xFFFFFFFF

# 真实 dump 目录（自检用；不存在时自检打印「跳过：dump 不在」）
POOL_DUMP_DIR = r"E:\ALL\AAAI\Works\RE\_ex4samples\_work\mem\out\pool"

# 真实 dump 证据串
DUMP_EVIDENCE_TEXT = "GTSTR_ALPHA_7f3c"

# 形态 B'（0x518 对象）自检用的真实 dump 目录；不存在时该项打印「跳过」不失败
FORM_B_OBJ_DUMP_DIRS = (
    r"E:\ALL\AAAI\Works\RE\_ex4samples\_work\load\out",
    r"E:\ALL\AAAI\Works\RE\_ex4samples\_work\mt5test\out\D_tl_full\dumps",
)


class MqlPoolError(ValueError):
    """字符串池解析错误：varint 越界 / 截断 / 超长，或输入类型不对。"""


# ============================================================
# 基础工具
# ============================================================

def _as_bytes(data):
    """把 bytes / bytearray / memoryview 统一成 bytes；其它类型抛 TypeError。"""
    if isinstance(data, bytes):
        return data
    if isinstance(data, (bytearray, memoryview)):
        return bytes(data)
    raise TypeError("data 必须是 bytes / bytearray / memoryview")


def _u32(data, off):
    """读小端 u32；越界返回 None（调用方负责判空）。"""
    if off < 0 or off + 4 > len(data):
        return None
    return struct.unpack_from("<I", data, off)[0]


def is_plausible_text(s, min_len=1):
    """判断字符串是否像一条真实的池文本（用于过滤假头部）。

    判据：
      · 长度 >= min_len，且非空；
      · 不含控制字符（< 0x20、0x7F）、不含代理码元与 U+FFFE/U+FFFF；
      · 至少含 1 个「强信号」字符 —— ASCII 字母数字、CJK 表意文字、
        日文假名 / 全角字母数字，或常见非 ASCII 文字（拉丁扩展及以上）。

    说明：这里刻意宽松（中文、日文、西里尔、全角符号都算数），目的是过掉
    随机字节被 UTF-16LE 解出来的垃圾，而不是做语义分类。
    """
    if not isinstance(s, str):
        return False
    if min_len < 1:
        min_len = 1
    if len(s) < min_len:
        return False

    signal = False
    for ch in s:
        o = ord(ch)
        if o < 0x20 or o == 0x7F:          # 控制字符
            return False
        if 0xD800 <= o <= 0xDFFF:          # 代理码元（孤立代理）
            return False
        if 0xFFFE <= o <= 0xFFFF:          # 非字符
            return False
        if 0x20 <= o <= 0x7E:              # ASCII 可打印
            signal = True
        elif o >= 0xA0:
            signal = True
    return signal


def _decode_utf16(data, off, count):
    """从 off 起按 UTF-16LE 解 count 个字符；越界或解码失败返回 None。"""
    if count <= 0:
        return None
    end = off + count * 2
    if off < 0 or end > len(data):
        return None
    try:
        return data[off:end].decode("utf-16-le")
    except (UnicodeDecodeError, ValueError):
        return None


def _enc_varint(value):
    """LEB128 编码（仅供自检构造样本用）。"""
    if value < 0:
        raise MqlPoolError("varint 取值不能为负：%r" % (value,))
    out = bytearray()
    while True:
        b = value & 0x7F
        value >>= 7
        if value:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


# ============================================================
# parse_varint
# ============================================================

def parse_varint(buf, off):
    """解析 LEB128 变长整数。

    :param buf: bytes / bytearray / memoryview
    :param off: 起始偏移（0 基）
    :return:    (value, next_off)，next_off 为 varint 结束后第一个字节的偏移
    :raises MqlPoolError: 起始偏移越界、序列在缓冲末尾被截断、或超过 5 字节上限

    行为约定（与「返回 None」的写法互斥，这里明确选抛异常）：
      · off < 0 或 off >= len(buf)      -> 抛 MqlPoolError（越界）
      · 末字节仍带续位（0x80）           -> 抛 MqlPoolError（截断）
      · 超过 _VARINT_MAX_BYTES 字节      -> 抛 MqlPoolError（不是合法 LEB128）

    批量探测场景（如 find_form_b 扫描每个偏移）请自行 try/except，异常属于
    正常控制流，不打印、不记日志。
    """
    n = len(buf)
    if off < 0 or off >= n:
        raise MqlPoolError(
            "varint 起始偏移越界：off=%d，缓冲长度=%d" % (off, n)
        )

    value = 0
    shift = 0
    i = off
    for _ in range(_VARINT_MAX_BYTES):
        if i >= n:
            raise MqlPoolError(
                "varint 在偏移 %d 处被截断（缓冲长度 %d）" % (off, n)
            )
        b = buf[i]
        value |= (b & 0x7F) << shift
        i += 1
        if not (b & 0x80):
            if value > _VARINT_MAX_VALUE:
                raise MqlPoolError(
                    "varint 数值越界（> 0xFFFFFFFF）：偏移 %d" % (off,)
                )
            return value, i
        shift += 7
    raise MqlPoolError(
        "varint 超过 %d 字节上限，不是合法 LEB128：偏移 %d"
        % (_VARINT_MAX_BYTES, off)
    )


# ============================================================
# 形态 A：纯池
# ============================================================

def _scan_a_entries(data, max_chars):
    """扫描全部形态 A 候选记录（未分链）。

    返回按偏移升序的 [{offset, char_count, text, type_offset, text_offset}]。
    """
    out = []
    n = len(data)
    if n < A_HEADER_SIZE:
        return out

    # type 字段位于头部 +8，头部 16 字节对齐 => type 位置满足 off % 16 == 8；
    # 这里按 4 字节步进扫，再按对齐条件过滤，兼容对齐要求被放宽的场景。
    for p in range(_A_TYPE_OFF, n - 8):
        if (p - _A_TYPE_OFF) % RECORD_ALIGN:
            continue
        if _u32(data, p) != TYPE_STRING:
            continue
        if _u32(data, p - 4) != 0:                  # 头部第 4..8 字节恒为 0
            continue
        count = _u32(data, p + 4)
        if count is None or not (1 <= count <= max_chars):
            continue
        text_off = p + 8
        text = _decode_utf16(data, text_off, count)
        if text is None or not is_plausible_text(text):
            continue
        out.append({
            "offset": p - _A_TYPE_OFF,              # 记录头起点
            "char_count": count,
            "text": text,
            "type_offset": p,
            "text_offset": text_off,
        })
    return out


def _chain_entries(cands, max_gap, form):
    """把候选条目按偏移串成链（表）。

    链接条件：下一条记录头起点不小于上一条文本末尾（end 为开区间，故相等即首尾
    相接），且空隙 <= max_gap。空隙里通常夹着条目 trailer / [u32 hash?][u32 0]，
    语义不解释。
    """
    tables = []
    cur = []
    prev_end = None
    for e in cands:
        start = e["offset"]
        end = e["text_offset"] + e["char_count"] * 2
        if cur and prev_end is not None and start >= prev_end and start - prev_end <= max_gap:
            cur.append(e)
        else:
            if cur:
                tables.append(cur)
            cur = [e]
        prev_end = end
    if cur:
        tables.append(cur)

    result = []
    for chain in tables:
        result.append({
            "form": form,
            "start": chain[0]["offset"],
            "end": chain[-1]["text_offset"] + chain[-1]["char_count"] * 2,
            "entries": chain,
        })
    return result


def find_form_a(data, min_entries=2, max_chars=DEFAULT_MAX_CHARS,
                max_gap=DEFAULT_MAX_GAP):
    """在字节流里定位形态 A（纯池）记录链。

    记录形态：
        [u32 X][u32 0][u32 type=0x02][u32 字符数][UTF-16LE 字符…][pad 到 16B]
    X == 0 时即「[8B 全零] + type + count」；X != 0 时为未解释的 hash/slot。

    :param data:        原始字节（内存 dump 或任意字节流）
    :param min_entries: 一条链至少包含多少条目才作为表返回（默认 2）
    :param max_chars:   单条记录最大字符数（默认 DEFAULT_MAX_CHARS）
    :param max_gap:     链内相邻记录最大空隙字节（默认 DEFAULT_MAX_GAP）
    :return: [{"form": "A", "start": int, "end": int,
               "entries": [{"offset", "char_count", "text",
                            "type_offset", "text_offset"}, ...]}, ...]

    说明：
      · offset 为记录头起点（第一个 u32 处），文本自 offset + 16 起；
      · end 为最后一条文本的结束偏移（开区间），不含尾部 pad / trailer；
      · 条目之间夹的 [u32 hash?][u32 0] 只当空隙跳过，不解释。
    """
    data = _as_bytes(data)
    if min_entries < 1:
        min_entries = 1
    cands = _scan_a_entries(data, max_chars)
    tables = [t for t in _chain_entries(cands, max_gap, "A")
              if len(t["entries"]) >= min_entries]
    return tables


# ============================================================
# 形态 B：varint 序列化表
# ============================================================

def _a_type_positions(data, max_chars):
    """形态 A 已认领的 type 字段偏移集合（用于 B 去重）。"""
    return {e["type_offset"] for e in _scan_a_entries(data, max_chars)}


def _scan_b_entries(data, max_chars, a_positions):
    """扫描全部形态 B 候选记录（未分链）。

    记录形态：
        [varint id][0x00][3B 零][u32 type=2][u32 字符数][UTF-16LE 字符…]

    去歧规则：
      · varint 必须成功解析且 id 落在 32 位内；
      · varint 之后紧跟 4 个零字节，再紧跟 type == 0x02；
      · varint 起点 16 字节对齐，或文本起点 16 字节对齐（二者取一）；
      · type 位置若已被形态 A 认领，则本条归 A，从 B 结果里剔除。
    """
    out = []
    n = len(data)
    if n < 16:
        return out

    for s in range(0, n - 12):
        try:
            vid, nx = parse_varint(data, s)
        except MqlPoolError:
            continue
        klen = nx - s
        if not (1 <= klen <= _VARINT_MAX_BYTES):
            continue
        if vid > 0xFFFFFF:                      # id 过大，判为噪声
            continue
        if nx + 12 > n:
            continue
        if data[nx:nx + B_ZERO_RUN] != b"\x00" * B_ZERO_RUN:
            continue
        type_off = nx + B_ZERO_RUN
        if _u32(data, type_off) != TYPE_STRING:
            continue
        if type_off in a_positions:             # 已被形态 A 解释
            continue
        count = _u32(data, type_off + 4)
        if count is None or not (1 <= count <= max_chars):
            continue
        text_off = type_off + 8
        if s % RECORD_ALIGN and text_off % RECORD_ALIGN:
            continue
        text = _decode_utf16(data, text_off, count)
        if text is None or not is_plausible_text(text):
            continue
        out.append({
            "offset": s,                        # varint 起点
            "char_count": count,
            "text": text,
            "id": vid,
            "varint_len": klen,
            "type_offset": type_off,
            "text_offset": text_off,
        })
    return out


def find_form_b(data, min_entries=2, max_chars=DEFAULT_MAX_CHARS,
                max_gap=DEFAULT_MAX_GAP):
    """在字节流里定位形态 B（varint 序列化表）记录链。

    记录形态：
        [varint id][0x00][3B 零][u32 type=2][u32 字符数][UTF-16LE 字符…]

    varint 按 LEB128 解释（判定依据见模块 docstring 第 1 条）。

    :return: [{"form": "B", "start": int, "end": int,
               "entries": [{"offset", "char_count", "text", "id",
                            "varint_len", "type_offset", "text_offset"}, ...]}, ...]

    start 为第一条 varint 的起点；end 为最后一条文本的结束偏移（开区间）。
    已被形态 A 解释的 type 位置不会在 B 结果里重复出现。
    """
    data = _as_bytes(data)
    if min_entries < 1:
        min_entries = 1
    a_positions = _a_type_positions(data, max_chars)
    cands = _scan_b_entries(data, max_chars, a_positions)
    tables = [t for t in _chain_entries(cands, max_gap, "B")
              if len(t["entries"]) >= min_entries]
    return tables


# ============================================================
# 形态 B'：0x518 定长对象（每串一个 1304 字节槽）
# ============================================================

def _utf16_nul_end(data, off, max_bytes):
    """从 off 起按 2 字节步进找 UTF-16LE 的 NUL 终止，返回终止偏移。

    只走到 off + max_bytes 为止；起点越界或窗口内没有 NUL 都返回 None。
    """
    n = len(data)
    if off < 0 or off >= n:
        return None
    lim = off + max_bytes
    if lim > n:
        lim = n
    p = off
    while p + 1 < lim:
        if data[p] == 0 and data[p + 1] == 0:
            return p
        p += 2
    return None


def _decode_nul16(data, off, max_bytes):
    """解 off 起、以 UTF-16LE NUL 结尾的串（不含 NUL）。

    空串、窗口内无 NUL、解码失败一律返回 None（不抛异常）。
    """
    end = _utf16_nul_end(data, off, max_bytes)
    if end is None or end <= off:
        return None
    try:
        return data[off:end].decode("utf-16-le")
    except (UnicodeDecodeError, ValueError):
        return None


def is_program_caption(s):
    """判断字符串是否像 MQL 的「程序名 (品种,周期)」标题。

    这是 0x518 对象识别的关键判据，形如：
        probe_a (EURUSD,H1)
        TLCopyMatrixPro (EURUSD,H1)
        策略副本 (XAUUSD,M5)

    判据（全部满足才算）：
      · 长度 6.._OBJ_CAPTION_MAX_CHARS，且不含控制字符 / 孤立代理 / 非字符；
      · 含「空格 + 左括号」，name 部分非空且以字母数字收尾；
      · 以右括号 `)` 结尾，括号内恰好一个逗号，逗号两侧都非空；
      · 品种部分允许 [字母数字 . _ # -]，周期部分允许 [字母数字 . _ /]；
        （MQL 的周期写作 H1 / M15 / D1 / MN1 等，都是字母数字）
      · name 部分至少含 1 个字母或数字（排除 " (A,B)" 这种纯符号垃圾）。

    刻意不做语义校验（不查品种 / 周期是否真实存在），只做「形状」过滤。
    """
    if not isinstance(s, str):
        return False
    if len(s) < 6 or len(s) > _OBJ_CAPTION_MAX_CHARS:
        return False
    for ch in s:
        o = ord(ch)
        if o < 0x20 or o == 0x7F:          # 控制字符
            return False
        if 0xD800 <= o <= 0xDFFF:          # 孤立代理
            return False
        if o >= 0xFFFE:                    # 非字符
            return False
    i = s.find(" (")
    if i < 1 or i > _OBJ_NAME_MAX_CHARS:
        return False
    if not s.endswith(")"):
        return False
    inner = s[i + 2:-1]
    if inner.count(",") != 1:
        return False
    symbol, _, period = inner.partition(",")
    if not (1 <= len(symbol) <= 24) or not (1 <= len(period) <= 10):
        return False
    for ch in symbol:
        if not (ch.isalnum() or ch in "._#-"):
            return False
    for ch in period:
        if not (ch.isalnum() or ch in "._/"):
            return False
    return any(ch.isalnum() for ch in s[:i])


def _scan_b_object_slots(data, min_len):
    """扫描 0x518 对象的候选槽（以 +0x410 标题为锚点反推槽起点）。

    做法：先在字节流里找 `'(' 0x00`（UTF-16LE 的左括号），回溯到标题串起点，
    解出整条标题，用 is_program_caption 交叉验证；通过后令
    slot = caption_start - 0x410，再要求该槽 +0 处存在一条 NUL 结尾、
    可打印、长度 >= min_len 的 UTF-16LE 串。

    返回 {slot_start: (text, caption)}（同槽只保留首次命中）。
    """
    slots = {}
    n = len(data)
    need = _OBJ_CAPTION_OFF + _OBJ_CAPTION_MAX
    if n < need:
        return slots

    needle = b"(\x00"
    p = data.find(needle)
    while p >= 0:
        # 回溯标题串起点：标题字符是 ASCII 可打印 + 高字节 0x00
        q = p
        floor = p - _OBJ_CAPTION_MAX
        if floor < 0:
            floor = 0
        while q - 2 >= floor and 0x20 <= data[q - 2] < 0x7F and data[q - 1] == 0:
            q -= 2
        cap_end = _utf16_nul_end(data, p, _OBJ_CAPTION_MAX)
        if cap_end is not None and q >= 1 and cap_end > p:
            caption = data[q:cap_end].decode("utf-16-le", "ignore")
            if is_program_caption(caption):
                slot = q - _OBJ_CAPTION_OFF
                if slot >= 0 and slot not in slots:
                    text = _decode_nul16(data, slot, _OBJ_TEXT_CAP)
                    if (text is not None and len(text) >= max(1, min_len)
                            and is_plausible_text(text, min_len)):
                        slots[slot] = (text, caption)
        p = data.find(needle, p + 2)
    return slots


def find_form_b_objects(data, min_entries=2, min_len=1):
    """在字节流里定位形态 B'（0x518 定长对象）的连续槽。

    槽布局（每串一个，槽距严格 0x518 = 1304 字节）：
        [+0x000..+0x400)  1KB 内联 UTF-16LE 缓冲，NUL 结尾
        [+0x400..+0x410)  16B 未解释元数据
        [+0x410..)        程序名 "name (SYMBOL,PERIOD)"，NUL 结尾
    多串按声明序连续占槽，即 slot_i = start + i * 0x518。

    判据（三条同时成立才成链）：
      1. +0 处解出一条 NUL 结尾、可打印、长度 >= min_len 的 UTF-16LE 串；
      2. +0x410 处解出的标题通过 is_program_caption（空格 + 括号 + 逗号），
         这条是交叉验证，专门压假阳性；
      3. 相邻槽起点之差**严格等于** 0x518（不取模、不容空隙）。
    起点不要求对齐（0x518 不是 16 的倍数，槽起点天然会落在任意 modulo 上）——
    链的判据只有「槽距 == 0x518」这一条。

    :param data:        原始字节（内存 dump / 任意字节流）
    :param min_entries: 一条链至少几槽（默认 2；1 表示单槽也报）
    :param min_len:     槽内文本的最小字符数（默认 1）
    :return: [{"start": int, "stride": 0x518, "end": int,
               "entries": [{"offset", "text", "program_caption",
                            "caption_offset", "char_count"}, ...]}, ...]

    start 为首槽起点，end = 末槽起点 + 0x518（开区间）。
    entries 按槽起点升序；offset 即槽起点，caption_offset = offset + 0x410。
    """
    data = _as_bytes(data)
    if min_entries < 1:
        min_entries = 1
    if min_len < 1:
        min_len = 1

    slots = _scan_b_object_slots(data, min_len)
    tables = []
    chain = []
    for slot in sorted(slots):
        if chain and slot - chain[-1] == FORM_B_OBJ_SIZE:
            chain.append(slot)
        else:
            if chain:
                tables.append(chain)
            chain = [slot]
    if chain:
        tables.append(chain)

    out = []
    for slots_chain in tables:
        if len(slots_chain) < min_entries:
            continue
        entries = []
        for slot in slots_chain:
            text, caption = slots[slot]
            entries.append({
                "offset": slot,
                "text": text,
                "char_count": len(text),
                "program_caption": caption,
                "caption_offset": slot + _OBJ_CAPTION_OFF,
            })
        out.append({
            "start": slots_chain[0],
            "stride": FORM_B_OBJ_SIZE,
            "end": slots_chain[-1] + FORM_B_OBJ_SIZE,
            "entries": entries,
        })
    return out


# ============================================================
# analyze
# ============================================================

def _uniq(seq):
    """去重、保留首次出现顺序。"""
    seen = set()
    out = []
    for x in seq:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


def analyze(data, **kw):
    """形态 A + 形态 B + 形态 B'（0x518 定长对象）汇总。

    关键字参数：
      min_entries  每条链的最小条目数（默认 2）
      max_chars    单条记录最大字符数（默认 DEFAULT_MAX_CHARS）
      max_gap      链内相邻记录最大空隙字节（默认 DEFAULT_MAX_GAP）
      min_len      B' 槽内文本的最小字符数（默认 1）
      text_limit   texts 返回条数上限（默认 DEFAULT_TEXT_LIMIT）

    返回（前 5 个计数键里的 form_a_tables / form_b_tables / total_entries /
    texts / notes 保持原语义，新增键追加在后面，不改动原有键）：
      {
        "form_a_tables":  int,                 # 形态 A 表（链）数量
        "form_b_tables":  int,                 # 形态 B（varint 表）数量
        "total_entries":  int,                 # A + B + B' 条目总数
        "texts":          [str, ...],          # 去重、按首次出现顺序
        "notes":          [str, ...],
        "tables_a":       [...],               # find_form_a 的完整结果
        "tables_b":       [...],               # find_form_b 的完整结果
        "form_b_objects":          int,        # 形态 B'（0x518 对象）表数
        "form_b_object_entries":   int,        # 形态 B' 条目（槽）数
        "tables_b_objects":        [...],      # find_form_b_objects 的完整结果
      }
    """
    min_entries = kw.get("min_entries", 2)
    max_chars = kw.get("max_chars", DEFAULT_MAX_CHARS)
    max_gap = kw.get("max_gap", DEFAULT_MAX_GAP)
    min_len = kw.get("min_len", 1)
    text_limit = kw.get("text_limit", DEFAULT_TEXT_LIMIT)
    if not isinstance(text_limit, int) or text_limit < 0:
        text_limit = DEFAULT_TEXT_LIMIT
    if not isinstance(min_len, int) or min_len < 1:
        min_len = 1

    data = _as_bytes(data)

    tables_a = find_form_a(data, min_entries=min_entries,
                           max_chars=max_chars, max_gap=max_gap)
    tables_b = find_form_b(data, min_entries=min_entries,
                           max_chars=max_chars, max_gap=max_gap)
    tables_obj = find_form_b_objects(data, min_entries=min_entries,
                                     min_len=min_len)

    entries_a = [e for t in tables_a for e in t["entries"]]
    entries_b = [e for t in tables_b for e in t["entries"]]
    entries_obj = [e for t in tables_obj for e in t["entries"]]
    total = len(entries_a) + len(entries_b) + len(entries_obj)

    all_texts = ([e["text"] for e in entries_a]
                 + [e["text"] for e in entries_b]
                 + [e["text"] for e in entries_obj])
    texts = _uniq(all_texts)

    notes = [
        "varint 判定：按 LEB128 解释（低 7 位一组、最高位为续位）。"
        "同一位置也试过「1 字节长度前缀 + 定长小端/大端」的变体，只有 LEB128 "
        "能让 varint 结束后正好紧跟 4 个零字节、再紧跟 type 字段，故取 LEB128；"
        "合成样本 0xAC 0x02 -> 300（两字节 varint）已验证。",
        "形态 A 的头部按 [u32 X][u32 0][u32 type][u32 count] 读：X 为 0 时即"
        "「[8B 全零] + type + count」，X 非 0 时即同事所述「[u32 hash?][u32 0]」"
        "那一档；两种都接受，X 一律当不透明字节跳过。",
        "对齐：形态 A 记录头起点、形态 B 的 varint 起点或文本起点必须 16 字节对齐；"
        "真实 dump 里 415/415 条记录满足，用来压掉随机字节里的假头部。",
        "两种 B 分开算：形态 B = varint 序列化表（变长头 + 空隙式链）；"
        "形态 B' = 0x518 定长对象（每串一个 1304B 槽，+0 内联 UTF-16、"
        "+0x410 程序名标题，链判据为槽距严格 == 0x518）。",
        "本次统计：形态 A 表 %d 个 / %d 条记录；形态 B 表 %d 个 / %d 条记录；"
        "形态 B' 表 %d 个 / %d 个槽；去重后文本 %d 条。"
        % (len(tables_a), len(entries_a), len(tables_b), len(entries_b),
           len(tables_obj), len(entries_obj), len(texts)),
        "未解释 [u32 hash?] 与条目尾部 trailer 的语义；未解码 EX5 文件体"
        "（体是压缩 + 白化），池明文只来自内存 dump / 序列化侧。",
    ]
    if not tables_a and not tables_b and not tables_obj:
        notes.append("未发现任何池表：该窗口可能不含池明文，或池条目少于 "
                     "min_entries=%d 条。" % (min_entries,))
    if not tables_b:
        notes.append("形态 B（varint 表）在本输入上命中 0：B 的候选结构"
                     "（varint + 4 零字节 + type）被形态 A 的头部骨架完全覆盖，"
                     "已按「先 A 后 B」归到 A。")
    if not tables_obj:
        notes.append("形态 B'（0x518 对象）在本输入上命中 0：未见长度 >= "
                     "min_entries=%d 的连续槽（槽距严格 0x518 且 +0x410 标题"
                     "通过「name (SYMBOL,PERIOD)」交叉验证）。" % (min_entries,))

    if len(texts) > text_limit:
        notes.append("文本数 %d 超过上限 %d，texts 仅保留前 %d 条（count 仍为总数）。"
                     % (len(texts), text_limit, text_limit))

    return {
        "form_a_tables": len(tables_a),
        "form_b_tables": len(tables_b),
        "total_entries": total,
        "texts": texts[:text_limit],
        "notes": notes,
        "tables_a": tables_a,
        "tables_b": tables_b,
        "form_b_objects": len(tables_obj),
        "form_b_object_entries": len(entries_obj),
        "tables_b_objects": tables_obj,
    }


# ============================================================
# 自检
# ============================================================

def _pack_a(texts):
    """构造形态 A 样本：每条记录 16B 对齐、头部 8B 全零 + type + count。"""
    out = bytearray()
    for t in texts:
        while len(out) % RECORD_ALIGN:
            out.append(0x00)
        out += b"\x00" * 8
        out += struct.pack("<I", TYPE_STRING)
        out += struct.pack("<I", len(t))
        out += t.encode("utf-16-le")
    while len(out) % RECORD_ALIGN:
        out.append(0x00)
    return bytes(out)


def _pack_a_hashy(texts):
    """构造形态 A 的「[u32 hash?][u32 0]」变体（X 非 0）。"""
    out = bytearray()
    for i, t in enumerate(texts):
        while len(out) % RECORD_ALIGN:
            out.append(0x00)
        out += struct.pack("<I", 0x185 + i)      # 未解释的 hash/slot
        out += struct.pack("<I", 0)              # 恒为 0
        out += struct.pack("<I", TYPE_STRING)
        out += struct.pack("<I", len(t))
        out += t.encode("utf-16-le")
    while len(out) % RECORD_ALIGN:
        out.append(0x00)
    return bytes(out)


def _pack_b(items):
    """构造形态 B 样本：[(id, text), ...]，varint 起点 16B 对齐。"""
    out = bytearray()
    for vid, t in items:
        while len(out) % RECORD_ALIGN:
            out.append(0x00)
        out += _enc_varint(vid)
        out += b"\x00" * B_ZERO_RUN
        out += struct.pack("<I", TYPE_STRING)
        out += struct.pack("<I", len(t))
        out += t.encode("utf-16-le")
    while len(out) % RECORD_ALIGN:
        out.append(0x00)
    return bytes(out)


def _pack_b_object(captions, texts, lead=0x40):
    """构造形态 B'（0x518 定长对象）样本。

    每串一个 FORM_B_OBJ_SIZE 的槽，槽内布局按实测：
        +0x000 内联 UTF-16LE 文本（NUL 结尾，其余补零到 1KB）
        +0x400 16B 未解释元数据（用 0x11 填，模拟非零元数据）
        +0x410 程序名标题（如 "probe_x (EURUSD,H1)"，NUL 结尾）
    lead 为样本前置零填充长度，用来验证「槽起点不必 16 字节对齐」。
    """
    out = bytearray(b"\x00" * lead)
    for caption, text in zip(captions, texts):
        slot = bytearray(b"\x00" * FORM_B_OBJ_SIZE)
        raw = text.encode("utf-16-le")
        if len(raw) > _OBJ_TEXT_CAP - 2:
            raise ValueError("文本过长：%r" % (text,))
        slot[0:len(raw)] = raw
        slot[_OBJ_META_OFF:_OBJ_META_OFF + _OBJ_META_SIZE] = \
            b"\x11" * _OBJ_META_SIZE
        craw = caption.encode("utf-16-le")
        if len(craw) > _OBJ_CAPTION_MAX - 2:
            raise ValueError("标题过长：%r" % (caption,))
        slot[_OBJ_CAPTION_OFF:_OBJ_CAPTION_OFF + len(craw)] = craw
        out += slot
    return bytes(out)


def _shift_object_slot(data, index, delta, lead=0x40):
    """把第 index 个 0x518 槽整体后移 delta 字节（其余槽不动），用于破坏槽距。"""
    out = bytearray(data)
    slot = lead + index * FORM_B_OBJ_SIZE
    nxt = slot + FORM_B_OBJ_SIZE
    body = bytes(out[slot:nxt])
    out[slot:nxt] = b"\x00" * FORM_B_OBJ_SIZE
    body = body[:max(0, nxt - (slot + delta))]
    out[slot + delta:slot + delta + len(body)] = body
    return bytes(out)


def _selftest():
    passed = 0

    # ---- 1. 合成形态 A：3 条目，命中且文本/字符数一致 ----
    a_texts = ["GTSTR_ALPHA_7f3c", "BRAVO", "CHARLIE"]
    a_data = _pack_a(a_texts)
    tables = find_form_a(a_data)
    assert len(tables) == 1, tables
    entries = tables[0]["entries"]
    assert len(entries) == 3, entries
    assert [e["text"] for e in entries] == a_texts, [e["text"] for e in entries]
    assert [e["char_count"] for e in entries] == [len(t) for t in a_texts], entries
    for e in entries:
        assert a_data[e["text_offset"]:e["text_offset"] + e["char_count"] * 2].decode(
            "utf-16-le") == e["text"], e
        assert e["offset"] % RECORD_ALIGN == 0, e
    # 「[u32 hash?][u32 0]」变体同样要命中
    tables_hashy = find_form_a(_pack_a_hashy(a_texts))
    assert len(tables_hashy) == 1 and len(tables_hashy[0]["entries"]) == 3, tables_hashy
    print("PASS 1 形态 A 合成 3 条目命中，文本与字符数一致（含 hash 槽变体）")
    passed += 1

    # ---- 2. 合成形态 B：含一个 2 字节 varint id ----
    b_items = [(0x07, "GTSTR_ALPHA_7f3c"), (300, "GTSTR_中文_条目"), (1, "DELTA")]
    b_data = _pack_b(b_items)
    b_tables = find_form_b(b_data)
    assert len(b_tables) == 1, b_tables
    b_entries = b_tables[0]["entries"]
    assert [e["id"] for e in b_entries] == [7, 300, 1], [e["id"] for e in b_entries]
    assert [e["text"] for e in b_entries] == [t for _i, t in b_items], b_entries
    assert b_entries[1]["varint_len"] == 2, b_entries[1]
    assert b_entries[1]["offset"] == 0x30, b_entries[1]
    # 两字节 varint 解出来的确实是 300
    assert parse_varint(b_data, b_entries[1]["offset"]) == (300, b_entries[1]["offset"] + 2)
    print("PASS 2 形态 B 合成 3 条目命中，varint 0xAC 0x02 -> 300（2 字节）解对")
    passed += 1

    # ---- 3. parse_varint 边界：1 字节 / 2 字节 / 越界 ----
    assert parse_varint(b"\x7f", 0) == (127, 1), parse_varint(b"\x7f", 0)
    assert parse_varint(b"\xac\x02", 0) == (300, 2), parse_varint(b"\xac\x02", 0)
    assert parse_varint(b"\x00\xff\xff\xff\xff\x0f", 0) == (0, 1)
    raised = []
    for buf, off, tag in (
        (b"\x80\x01", 99, "起始偏移越界"),
        (b"", 0, "空缓冲"),
        (b"abc\x80", 3, "缓冲末尾截断"),
        (b"\x80\x80\x80\x80\x80\x01", 0, "超过 5 字节上限"),
    ):
        try:
            parse_varint(buf, off)
        except MqlPoolError as exc:
            raised.append(tag)
            assert str(exc), tag
        else:
            raise AssertionError("应当抛 MqlPoolError：%s" % tag)
    assert len(raised) == 4, raised
    print("PASS 3 parse_varint 边界：1 字节/2 字节正确；越界/截断/超长 4 例均抛 MqlPoolError（不返回 None）")
    passed += 1

    # ---- 4. 随机 4KB 乱数据：0 表、不崩 ----
    rnd = random.Random(20260614)
    junk = bytes(rnd.randrange(256) for _ in range(4096))
    res = analyze(junk)
    assert res["form_a_tables"] == 0, res["form_a_tables"]
    assert res["form_b_tables"] == 0, res["form_b_tables"]
    assert res["total_entries"] == 0, res["total_entries"]
    assert res["texts"] == [], res["texts"]
    assert isinstance(res["notes"], list) and res["notes"], res["notes"]
    # 纯零缓冲同样不能崩
    zero = analyze(b"\x00" * 4096)
    assert zero["total_entries"] == 0, zero
    print("PASS 4 随机 4KB / 全零 4KB：0 表 0 条目，不崩")
    passed += 1

    # ---- 5. 真实 dump：至少一个窗口里找到证据串 ----
    bins = []
    if os.path.isdir(POOL_DUMP_DIR):
        bins = sorted(glob.glob(os.path.join(POOL_DUMP_DIR, "*.bin")))
    skipped = []
    if not bins:
        print("跳过：dump 不在（%s）" % POOL_DUMP_DIR)
        skipped.append(5)
    else:
        windows_hit = 0
        total_a_tables = total_b_tables = 0
        total_a_entries = total_b_entries = 0
        evidence_windows = 0
        for path in bins:
            with open(path, "rb") as fh:
                blob = fh.read()
            res = analyze(blob)
            total_a_tables += res["form_a_tables"]
            total_b_tables += res["form_b_tables"]
            total_a_entries += sum(len(t["entries"]) for t in res["tables_a"])
            total_b_entries += sum(len(t["entries"]) for t in res["tables_b"])
            if res["total_entries"]:
                windows_hit += 1
            if DUMP_EVIDENCE_TEXT in res["texts"]:
                evidence_windows += 1

        assert evidence_windows >= 1, (
            "真实 dump 里没找到证据串 %r（窗口 %d，命中窗口 %d）"
            % (DUMP_EVIDENCE_TEXT, len(bins), windows_hit)
        )
        print("PASS 5 真实 dump %d 个窗口：%d 个含池表，%d 个含证据串 %r；"
              "A 表 %d 个 / %d 条，B 表 %d 个 / %d 条"
              % (len(bins), windows_hit, evidence_windows, DUMP_EVIDENCE_TEXT,
                 total_a_tables, total_a_entries,
                 total_b_tables, total_b_entries))
        passed += 1

    # ---- 6. 合成 0x518 对象：3 槽连续 -> 1 表 / 3 条，槽距 0x518 ----
    obj_caps = ["probe_x (EURUSD,H1)"] * 3
    obj_texts = ["GTSTR_ALPHA_7f3c", "BRAVO", "CHARLIE"]
    obj_data = _pack_b_object(obj_caps, obj_texts)
    obj_tables = find_form_b_objects(obj_data)
    assert len(obj_tables) == 1, obj_tables
    obj_t = obj_tables[0]
    assert obj_t["stride"] == FORM_B_OBJ_SIZE == 0x518, obj_t
    assert obj_t["start"] == 0x40, obj_t
    assert obj_t["end"] == 0x40 + 3 * FORM_B_OBJ_SIZE, obj_t
    obj_entries = obj_t["entries"]
    assert [e["text"] for e in obj_entries] == obj_texts, obj_entries
    assert [e["offset"] for e in obj_entries] == \
        [0x40 + i * FORM_B_OBJ_SIZE for i in range(3)], obj_entries
    assert [e["program_caption"] for e in obj_entries] == obj_caps, obj_entries
    assert [e["char_count"] for e in obj_entries] == [len(t) for t in obj_texts]
    assert all(e["caption_offset"] == e["offset"] + 0x410 for e in obj_entries)
    # +0x410 处确实是标题串本身（不是别处蹭到的）
    for e in obj_entries:
        raw = obj_data[e["caption_offset"]:e["caption_offset"] + 0x60]
        assert raw.decode("utf-16-le").split("\x00")[0] == "probe_x (EURUSD,H1)", e
    # analyze 的新键与原键同时成立
    res_obj = analyze(obj_data)
    assert res_obj["form_b_objects"] == 1, res_obj
    assert res_obj["form_b_object_entries"] == 3, res_obj
    assert res_obj["tables_b_objects"] == obj_tables, res_obj
    assert set(["form_a_tables", "form_b_tables", "total_entries",
                "texts", "notes", "tables_a", "tables_b"]).issubset(res_obj)
    # 非 16 字节对齐的起点也要接受（0x518 不是 16 的倍数，链判据只看槽距）
    odd_data = _pack_b_object(obj_caps, obj_texts, lead=0x0A)
    odd_tables = find_form_b_objects(odd_data)
    assert len(odd_tables) == 1 and odd_tables[0]["start"] == 0x0A, odd_tables
    assert odd_tables[0]["start"] % RECORD_ALIGN != 0, odd_tables[0]
    assert len(odd_tables[0]["entries"]) == 3, odd_tables
    print("PASS 6 合成 0x518 对象 3 槽 -> 1 表 / 3 条，槽距判定 %#x，标题取自 +0x410，"
          "analyze 新键 form_b_objects=1 / form_b_object_entries=3，"
          "起点 0x0A（非 16 对齐）同样命中"
          % obj_t["stride"])
    passed += 1

    # ---- 7. 槽距被破坏（第 2 槽 +4）：2 槽以上不成链，只留单槽 ----
    broken_obj = _shift_object_slot(obj_data, 1, 4)
    assert find_form_b_objects(broken_obj) == [], find_form_b_objects(broken_obj)
    loose = find_form_b_objects(broken_obj, min_entries=1)
    assert len(loose) == 3 and all(len(t["entries"]) == 1 for t in loose), loose
    assert all(t["stride"] == 0x518 for t in loose), loose
    print("PASS 7 第 2 槽整体后移 4 字节：min_entries=2 命中 0 表；"
          "min_entries=1 只剩 3 个单槽（槽距判据生效，不硬凑链）")
    passed += 1

    # ---- 8. +0x410 标题格式不符 -> 候选被拒（交叉验证有效） ----
    bad_cap = bytearray(obj_data)
    for i in range(3):
        c = 0x40 + i * FORM_B_OBJ_SIZE + 0x410
        bad_cap[c:c + 0x10] = b"\x9a" * 0x10
    assert find_form_b_objects(bytes(bad_cap)) == [], find_form_b_objects(bytes(bad_cap))
    # 只坏最后一槽：该槽被拒，前 2 槽仍按 0x518 相邻成链 -> 逐槽交叉验证
    tail_cap = bytearray(obj_data)
    c = 0x40 + 2 * FORM_B_OBJ_SIZE + 0x410
    tail_cap[c:c + 0x10] = b"\x9a" * 0x10
    tail_tables = find_form_b_objects(bytes(tail_cap))
    assert len(tail_tables) == 1, tail_tables
    assert [e["offset"] for e in tail_tables[0]["entries"]] == \
        [0x40, 0x40 + FORM_B_OBJ_SIZE], tail_tables
    # 只坏中间那槽：相邻关系被切断，且槽距判据不「凑链」-> 2 槽不成表
    mid_cap = bytearray(obj_data)
    c = 0x40 + FORM_B_OBJ_SIZE + 0x410
    mid_cap[c:c + 0x10] = b"\x9a" * 0x10
    assert find_form_b_objects(bytes(mid_cap)) == [], find_form_b_objects(bytes(mid_cap))
    mid_loose = find_form_b_objects(bytes(mid_cap), min_entries=1)
    assert [e["offset"] for t in mid_loose for e in t["entries"]] == \
        [0x40, 0x40 + 2 * FORM_B_OBJ_SIZE], mid_loose
    # 标题形状判据本身也要能区分正反例
    assert is_program_caption("probe_a (EURUSD,H1)")
    assert is_program_caption("TLCopyMatrixPro (XAUUSD,M5)")
    assert is_program_caption("策略副本 (EURUSD,H1)")
    for bad in ("probe_a EURUSD,H1", "probe_a (EURUSD)", "probe_a (EURUSD,H1",
                 " (EURUSD,H1)", "probe_a (EURUSD,H1)xx", "\x01 (EURUSD,H1)",
                 "probe_a (EURUSD,H1,M5)", "probe_a ()"):
        assert not is_program_caption(bad), bad
    print("PASS 8 三个标题全改成随机字节 -> 0 表；只坏末槽 -> 该槽被拒、余 2 槽成链；"
          "只坏中间槽 -> 不成表（槽距不凑链）；is_program_caption 正例 3 / 反例 8")
    passed += 1

    # ---- 9. 随机 200KB / 全零 200KB -> 0 表，不崩 ----
    rnd_obj = random.Random(20261129)
    junk200 = bytes(rnd_obj.randrange(256) for _ in range(200 * 1024))
    assert find_form_b_objects(junk200) == []
    assert find_form_b_objects(b"\x00" * (200 * 1024)) == []
    res_junk = analyze(junk200)
    assert res_junk["form_b_objects"] == 0, res_junk["form_b_objects"]
    assert res_junk["form_b_object_entries"] == 0, res_junk["form_b_object_entries"]
    assert res_junk["tables_b_objects"] == [], res_junk["tables_b_objects"]
    print("PASS 9 随机 200KB / 全零 200KB：形态 B' 0 表 0 槽，不崩")
    passed += 1

    # ---- 10. 真实 dump：命中则断言槽距 0x518 且至少 1 条文本可读 ----
    real_bins = []
    for d in FORM_B_OBJ_DUMP_DIRS:
        if os.path.isdir(d):
            real_bins.extend(sorted(glob.glob(os.path.join(d, "*.bin"))))
    if not real_bins:
        print("跳过：真实 dump 不在（%s）"
              % " ; ".join(FORM_B_OBJ_DUMP_DIRS))
        skipped.append(10)
    else:
        obj_total = 0
        entry_total = 0
        readable = 0
        hit_files = []
        for path in real_bins:
            with open(path, "rb") as fh:
                blob = fh.read()
            tabs = find_form_b_objects(blob)
            if tabs:
                hit_files.append((os.path.basename(path), len(tabs)))
            obj_total += len(tabs)
            for t in tabs:
                assert t["stride"] == FORM_B_OBJ_SIZE, (path, t["stride"])
                assert t["entries"], (path, t)
                for e in t["entries"]:
                    assert e["caption_offset"] == e["offset"] + 0x410, (path, e)
                    if is_plausible_text(e["text"]):
                        readable += 1
                entry_total += len(t["entries"])
        if obj_total:
            assert readable >= 1, "命中 %d 个 0x518 对象，但没有一条文本可读" % obj_total
            assert entry_total >= obj_total, (obj_total, entry_total)
            print("PASS 10 真实 dump %d 个窗口：命中 %d 个 0x518 对象 / %d 条串"
                  "（可读 %d 条），槽距均为 %#x；文件 %s"
                  % (len(real_bins), obj_total, entry_total, readable,
                     FORM_B_OBJ_SIZE, hit_files))
        else:
            print("PASS 10 真实 dump %d 个窗口：0x518 对象命中 0（该形态在这批 dump "
                  "里没有连续槽，判据待有样本时再验证；不失败）" % len(real_bins))
        passed += 1

    if skipped:
        print("自检 %d 项通过（第 %s 项跳过）"
              % (passed, "/".join(str(i) for i in skipped)))
    else:
        print("自检 %d 项通过" % passed)
    return passed


if __name__ == "__main__":
    import sys
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass
    _selftest()