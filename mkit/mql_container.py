# ============================================================
#  ESK  ·  Calmgh06
#  Electronic Software Kit  |  MQL4/MQL5 (EX4/EX5) 取证
# ============================================================
"""MQL4/MQL5 可执行容器（EX4/EX5）第 1 层：识别 + 容器骨架。

本模块只做两件事：
  1) 从**文件头特征**判断这是 EX4 还是 EX5（完全不看扩展名、不看文件名）；
  2) 在头部/段表能自洽校验时，给出段表（name/offset/size/flags）与少量头部字段。

已实现
------
- ```probe(data)```：在文件前 ```PROBE_WINDOW``` 字节内按 ```HEADER_MAGICS``` 头特征表
  找魔数，返回 ```"ex4"``` / ```"ex5"``` / ```None```。
- ```analyze(data, strict=False)```：返回键固定的 dict ——
  kind / version / build / compiled_at / size / segments / code_segment /
  string_segment / import_segment / resource_segment / encrypted_flag / notes。
- ```summarize(data)```：一行人类可读结论。
- ```parse_segment_table()```：按自建 ESK-L0 模型读段表，脏数据抛 ```MqlContainerError```。
- ```build_synthetic()```：自检专用的合成容器生成器（不是真实 MQL 二进制）。
- 截断行为（固定规则）：头特征命中、但 ESK-L0 头部/段表校验不通过时，
  ```analyze``` **不抛异常**，kind 照常返回（头特征还在），segments 清空，
  notes 里写 ```"截断或损坏：…"```；```analyze(data, strict=True)``` 在同条件下
  抛 ```MqlContainerError```。无头特征的垃圾数据一律 kind=None 且不抛。
- 纯 stdlib，import 只有 ```struct```；时间戳 -> ISO8601 用整数运算手写，不引 datetime。

不实现
------
- 不解密（EX4/EX5 常见的加密/保护头、key 派生，一概不碰）。
- 不反编译、不还原操作码、不重建 MQL 源码。
- 不提取字符串表（B/C 组同事的活）。
- 不解析导入符号名、不展开资源目录树、不做签名/哈希白名单比对。
- 不判断是否加壳/被篡改：没有样本基线，任何"像不像"的结论都是编的。

诚实声明（最重要）
------------------
**我们没有真实 EX4/EX5 样本。** 本文件里所有魔数、字段偏移、标志位含义都是
**未与真实样本核对，按公开资料推断** 的结果（详见模块常量 ```NOTES```、
```HEADER_MAGICS```、```LAYOUT_L0_NAME``` 及各处注释）。自检只用本模块自己合成的
数据，证明的是"解析逻辑自洽、边界不崩"，**不证明**任何一条格式断言对真实
EX4/EX5 成立。拿不准的字段一律返回 None，宁可少给，也不编一个像模像样的数字。
"""
import struct

__all__ = [
    "MqlContainerError",
    "probe",
    "analyze",
    "summarize",
    "parse_segment_table",
    "build_synthetic",
    "NOTES",
]

# ------------------------------------------------------------
# 头特征表（弱特征，推断）
# ------------------------------------------------------------
MIN_PROBE_LEN = 4          # 少于 4 字节连一个魔数都装不下
PROBE_WINDOW = 64          # 只在文件前 64 字节找魔数；跨窗口边界的魔数不命中

MAGIC_EX4 = b"EX4\x00"
MAGIC_EX5 = b"EX5\x00"

# (魔数, kind)，长魔数在前。b"EX4"/b"EX5" 只是兜底，命中即"像"，不是"确定"。
HEADER_MAGICS = (
    (MAGIC_EX5, "ex5"),
    (MAGIC_EX4, "ex4"),
    (b"EX5", "ex5"),
    (b"EX4", "ex4"),
)

# 文本旁证：只写进 notes，不参与 kind 判定（避免把日志/说明文件认成程序）。
TEXT_MARKERS = (
    (b"MQL5", "MQL5"),
    (b"MQL4", "MQL4"),
    (b"MetaTrader 5", "MetaTrader 5"),
    (b"MetaTrader 4", "MetaTrader 4"),
    (b"MetaQuotes", "MetaQuotes"),
    (b"mql5.com", "mql5.com"),
    (b"mql4.com", "mql4.com"),
)
MARKER_SCAN_LIMIT = 1 << 20       # 只在文件前 1 MiB 找文本旁证
MARKER_HITS_PER_MARKER = 2
MARKER_NOTE_LIMIT = 8

# "build N" 字面串：某些编译器会在属性区留下这类文本（推断），仅作退化来源。
BUILD_HINTS = (b"build ", b"Build ", b"BUILD ")
BUILD_HINT_SCAN_LIMIT = 1 << 20

# ------------------------------------------------------------
# ESK-L0 布局：**自建模型，不是真实 EX4/EX5 格式**
# ------------------------------------------------------------
LAYOUT_L0_NAME = "ESK-L0（自建模型，非真实格式）"
OFF_FLAGS = 4             # u16，位 0 推测为加密/保护标志（未核对）
OFF_VERSION = 6           # u16
OFF_BUILD = 8             # u32
OFF_COMPILED_AT = 12      # u32，unix 秒
OFF_SEG_COUNT = 16        # u16
OFF_SEG_TABLE = 32        # 段表起点：<16sIII> * count
LAYOUT_L0_HDR_SIZE = 32

SEG_ENTRY = struct.Struct("<16sIII")   # name / offset / size / flags
SEG_ENTRY_SIZE = SEG_ENTRY.size        # 28
SEG_NAME_MAX = 16
MAX_SEGMENTS = 64

FLAG_ENCRYPTED_BIT = 0x0001

VERSION_MIN, VERSION_MAX = 1, 1000
BUILD_MIN, BUILD_MAX = 1, 10_000_000
EPOCH_MIN = 946684800        # 2000-01-01T00:00:00Z
EPOCH_MAX = 4102444800       # 2100-01-01T00:00:00Z

# 段名 -> 输出字段（前缀匹配，小写）
SEG_ROLE_KEYS = (
    ("code_segment", ("code", "prog", "exec")),
    ("string_segment", ("string", "str", "text")),
    ("import_segment", ("import", "imp")),
    ("resource_segment", ("resource", "res")),
)

DEFAULT_SYNTH_SEGMENTS = (
    ("code", 64, 1),
    ("string", 128, 0),
    ("import", 32, 0),
    ("resource", 16, 0),
)

NOTES = (
    "EX4/EX5 判定与字段来源（全部未与真实样本核对，按公开资料推断）：\n"
    "1) probe 只看文件前 %d 字节内是否出现 HEADER_MAGICS 中的魔数；"
    "b'EX4\\x00'/b'EX5\\x00' 直接挪用常见说法，b'EX4'/b'EX5' 为兜底（更弱）。"
    "不看扩展名，也不因路径/文件名影响结果；命中只代表"
    "\"头特征像\"，不是格式确认。\n"
    "2) 段表、version、build、compiled_at、加密标志的偏移全部来自自建 ESK-L0 模型，"
    "仅为回环自检与后续接真实布局预留；真实 EX4/EX5 头部布局未知。文件不符合 "
    "ESK-L0 校验时这些字段一律回 None，不猜。\n"
    "3) encrypted_flag 取 L0 头部 flags 的位 0，含义推测为加密/保护标志，未核对。\n"
    "4) build 在 L0 校验失败时退化为扫描字面串 'build N'（推断：编译器可能在属性区"
    "留文本），找不到就 None。\n"
    "5) 文本标记（MQL4/MQL5/MetaQuotes/mql4.com/mql5.com 等）只作旁证写进 notes，"
    "不参与 kind 判定。\n"
) % PROBE_WINDOW


class MqlContainerError(ValueError):
    """MQL 容器结构错误：越界、段表损坏、截断、格式不自洽。"""


# ------------------------------------------------------------
# 小工具
# ------------------------------------------------------------
def _as_bytes(data):
    """只接受 bytes 系；其它类型抛 TypeError（summarize 会兜住）。"""
    if isinstance(data, bytes):
        return data
    if isinstance(data, (bytearray, memoryview)):
        return bytes(data)
    raise TypeError("data 必须是 bytes/bytearray/memoryview，收到 %s" % type(data).__name__)


def _epoch_to_iso(ts):
    """unix 秒 -> 'YYYY-MM-DDTHH:MM:SSZ'（纯整数 civil_from_days，无 datetime）。"""
    if ts is None or ts <= 0:
        return None
    days, rem = divmod(int(ts), 86400)
    z = days + 719468
    era = (z if z >= 0 else z - 146096) // 146097
    doe = z - era * 146097
    yoe = (doe - doe // 1460 + doe // 36524 - doe // 146096) // 365
    year = yoe + era * 400
    doy = doe - (365 * yoe + yoe // 4 - yoe // 100)
    mp = (5 * doy + 2) // 153
    day = doy - (153 * mp + 2) // 5 + 1
    month = mp + (3 if mp < 10 else -9)
    if month <= 2:
        year += 1
    if not (1 <= month <= 12 and 1 <= day <= 31):
        return None
    hh, rem2 = divmod(rem, 3600)
    mm, ss = divmod(rem2, 60)
    return "%04d-%02d-%02dT%02d:%02d:%02dZ" % (year, month, day, hh, mm, ss)


def _match_header(blob):
    """返回 (kind, magic, pos)；没命中返回 (None, None, -1)。"""
    if len(blob) < MIN_PROBE_LEN:
        return None, None, -1
    head = blob[:PROBE_WINDOW]
    for magic, kind in HEADER_MAGICS:
        pos = head.find(magic)
        if pos >= 0:
            return kind, magic, pos
    return None, None, -1


def _scan_markers(blob):
    """文本旁证命中列表 [(label, pos), ...]，最多 MARKER_NOTE_LIMIT 条。"""
    hits = []
    window = blob[:MARKER_SCAN_LIMIT]
    for marker, label in TEXT_MARKERS:
        start = 0
        found = 0
        while found < MARKER_HITS_PER_MARKER:
            pos = window.find(marker, start)
            if pos < 0:
                break
            hits.append((label, pos))
            start = pos + len(marker)
            found += 1
            if len(hits) >= MARKER_NOTE_LIMIT:
                return hits
    return hits


def _scan_build_hint(blob):
    """扫字面串 'build N'；返回 (int|None, pos)。推断，仅作退化来源。"""
    window = blob[:BUILD_HINT_SCAN_LIMIT]
    for token in BUILD_HINTS:
        start = 0
        while True:
            pos = window.find(token, start)
            if pos < 0:
                break
            i = pos + len(token)
            j = i
            while j < len(window) and j - i < 9 and window[j:j + 1].isdigit():
                j += 1
            digits = window[i:j]
            if digits.isdigit():
                number = int(digits)
                if BUILD_MIN <= number <= BUILD_MAX:
                    return number, pos
            start = j if j > pos else pos + 1
    return None, -1


def _seg_name(raw, index):
    """16 字节定长段名 -> str；空名给 segN，含不可打印字节直接判坏表。"""
    name = raw.split(b"\x00", 1)[0]
    if not name:
        return "seg%d" % index
    if any(ch < 0x20 or ch > 0x7E for ch in name):
        raise MqlContainerError("段名 #%d 含非可打印字节：%r" % (index, name))
    return name.decode("ascii")


# ------------------------------------------------------------
# 段表（ESK-L0）
# ------------------------------------------------------------
def parse_segment_table(blob, count, table_off=OFF_SEG_TABLE):
    """按 ESK-L0 读 count 个段；越界/脏数据抛 MqlContainerError。

    返回 [{"name": str, "offset": int, "size": int, "flags": int}, ...]。
    这些偏移来自自建模型（见 NOTES），不代表真实 EX4/EX5 段表位置。
    """
    blob = _as_bytes(blob)
    if not isinstance(count, int) or count <= 0 or count > MAX_SEGMENTS:
        raise MqlContainerError("段数非法：%r（应在 1..%d）" % (count, MAX_SEGMENTS))
    table_end = table_off + count * SEG_ENTRY_SIZE
    if table_end > len(blob):
        raise MqlContainerError(
            "段表越界：需要 %d 字节，文件只有 %d 字节" % (table_end, len(blob)))
    segments = []
    for index in range(count):
        start = table_off + index * SEG_ENTRY_SIZE
        raw_name, offset, size, flags = SEG_ENTRY.unpack(blob[start:start + SEG_ENTRY_SIZE])
        name = _seg_name(raw_name, index)
        if size <= 0:
            raise MqlContainerError("段 #%d(%s) 大小非法：%d" % (index, name, size))
        if offset < 0 or offset >= len(blob) or offset + size > len(blob):
            raise MqlContainerError(
                "段 #%d(%s) 越界：offset=%d size=%d 文件=%d"
                % (index, name, offset, size, len(blob)))
        segments.append({"name": name, "offset": offset, "size": size, "flags": flags})
    return segments


def _read_layout(blob, kind):
    """校验 ESK-L0 头部并读段表。

    返回 (header|None, segments, problems)：
      header = {"flags","version","build","compiled_at"} 仅在全部校验通过时给出；
      problems 是给 notes 的人话解释（"截断或损坏：…" / "字段超出合理区间…"）。
    """
    problems = []
    if len(blob) < LAYOUT_L0_HDR_SIZE:
        problems.append("截断或损坏：文件仅 %d 字节，不足 L0 头部 %d 字节"
                        % (len(blob), LAYOUT_L0_HDR_SIZE))
        return None, [], problems

    flags = struct.unpack_from("<H", blob, OFF_FLAGS)[0]
    version = struct.unpack_from("<H", blob, OFF_VERSION)[0]
    build = struct.unpack_from("<I", blob, OFF_BUILD)[0]
    compiled_raw = struct.unpack_from("<I", blob, OFF_COMPILED_AT)[0]
    count = struct.unpack_from("<H", blob, OFF_SEG_COUNT)[0]

    out_of_range = []
    if not (VERSION_MIN <= version <= VERSION_MAX):
        out_of_range.append("version=%d" % version)
    if not (BUILD_MIN <= build <= BUILD_MAX):
        out_of_range.append("build=%d" % build)
    if not (EPOCH_MIN <= compiled_raw <= EPOCH_MAX):
        out_of_range.append("compiled_at=%d" % compiled_raw)
    if out_of_range:
        problems.append("推断字段超出合理区间（%s）：%s 不适用，字段留空"
                        % (", ".join(out_of_range), LAYOUT_L0_NAME))
        return None, [], problems
    if count == 0:
        problems.append("段数为 0：%s 不适用，字段留空" % LAYOUT_L0_NAME)
        return None, [], problems
    if count > MAX_SEGMENTS:
        problems.append("段数 %d 超出上限 %d：%s 不适用" % (count, MAX_SEGMENTS, LAYOUT_L0_NAME))
        return None, [], problems
    table_end = OFF_SEG_TABLE + count * SEG_ENTRY_SIZE
    if table_end > len(blob):
        problems.append("截断或损坏：段表需要 %d 字节，文件只有 %d 字节"
                        % (table_end, len(blob)))
        return None, [], problems
    try:
        segments = parse_segment_table(blob, count)
    except MqlContainerError as exc:
        problems.append("截断或损坏：%s" % exc)
        return None, [], problems
    header = {
        "flags": flags,
        "version": version,
        "build": build,
        "compiled_at": _epoch_to_iso(compiled_raw),
    }
    return header, segments, problems


def _pick_segment(segments, prefixes):
    """按名字前缀挑段，返回副本；没有就 None。"""
    for seg in segments:
        name = seg["name"].lower()
        if any(name.startswith(prefix) for prefix in prefixes):
            return dict(seg)
    return None


# ------------------------------------------------------------
# 对外接口
# ------------------------------------------------------------
def probe(data):
    """判断容器类型：返回 "ex4" / "ex5" / None。

    只看文件头弱特征（HEADER_MAGICS），不看扩展名。命中不代表格式已确认，
    判定依据见模块常量 NOTES —— 未与真实样本核对，按公开资料推断。
    """
    blob = _as_bytes(data)
    kind, _magic, _pos = _match_header(blob)
    return kind


def analyze(data, strict=False):
    """分析 EX4/EX5 容器，返回键固定的 dict。

    strict=False（默认）：
      - 无头特征 -> kind=None，其余留空/空表，不抛；
      - 头特征有、ESK-L0 校验失败（含截断）-> kind 照常给，segments=[]，
        encrypted_flag=None，notes 里写明 "截断或损坏：…"。
    strict=True：上面两种情况都抛 MqlContainerError。

    键固定为 kind / version / build / compiled_at / size / segments /
    code_segment / string_segment / import_segment / resource_segment /
    encrypted_flag / notes。字段偏移全部是推断（见 NOTES）；拿不准就 None。
    """
    blob = _as_bytes(data)
    info = {
        "kind": None,
        "version": None,
        "build": None,
        "compiled_at": None,
        "size": len(blob),
        "segments": [],
        "code_segment": None,
        "string_segment": None,
        "import_segment": None,
        "resource_segment": None,
        "encrypted_flag": None,
        "notes": [],
    }
    notes = info["notes"]

    kind, magic, pos = _match_header(blob)
    if kind is None:
        notes.append(
            "未命中头特征表（窗口 %d 字节）：按本模块规则判为 None，不猜 kind" % PROBE_WINDOW)
        notes.append("本模块只做容器层：未解密、未反编译、未提取字符串")
        if strict:
            raise MqlContainerError("未识别为 EX4/EX5：文件前 %d 字节无已知头特征" % PROBE_WINDOW)
        return info

    info["kind"] = kind
    notes.append("头特征：命中 %r @%d（弱特征，未与真实样本核对，见 NOTES）"
                 % (magic, pos))
    notes.append("候选 kind=%s（仅头特征推断，非格式确认）" % kind)

    header, segments, problems = _read_layout(blob, kind)
    if header is None:
        notes.extend(problems)
        notes.append("段表/头部字段留空：%s 校验未通过" % LAYOUT_L0_NAME)
    else:
        info["version"] = header["version"]
        info["build"] = header["build"]
        info["compiled_at"] = header["compiled_at"]
        info["segments"] = segments
        info["encrypted_flag"] = bool(header["flags"] & FLAG_ENCRYPTED_BIT)
        notes.append("%s 校验通过：%d 段（自建布局，不代表真实格式）"
                     % (LAYOUT_L0_NAME, len(segments)))
        for key, prefixes in SEG_ROLE_KEYS:
            info[key] = _pick_segment(segments, prefixes)

    if info["build"] is None:
        hint, hint_pos = _scan_build_hint(blob)
        if hint is not None:
            info["build"] = hint
            notes.append("build=%d 取自字面串 @%d（推断，未经编译器输出核对）"
                         % (hint, hint_pos))

    for label, marker_pos in _scan_markers(blob):
        notes.append("文本标记 %s @0x%x（仅旁证，不参与 kind 判定）" % (label, marker_pos))

    notes.append("本模块只做容器层：未解密、未反编译、未提取字符串")

    if strict and header is None:
        raise MqlContainerError("；".join(problems) or "容器结构未通过校验")
    return info


def _fmt_enc(value):
    if value is None:
        return "unknown"
    return "true" if value else "false"


def summarize(data):
    """一行人类可读结论；任何输入都不抛（非 bytes 也只写"分析失败"）。"""
    try:
        info = analyze(data)
    except Exception as exc:  # noqa: BLE001 - summarize 明确承诺不抛
        return "分析失败：%s: %s" % (type(exc).__name__, exc)
    if info["kind"] is None:
        return "未识别为 EX4/EX5（文件前 %d 字节无已知头特征）：%d 字节；详见 analyze().notes" % (
            PROBE_WINDOW, info["size"])
    tag = "MT4" if info["kind"] == "ex4" else "MT5"
    version = "" if info["version"] is None else "v%d " % info["version"]
    return "%s 程序 %sbuild %s，编译于 %s，段 %d 个，加密标志 %s，共 %d 字节。" % (
        tag,
        version,
        "unknown" if info["build"] is None else info["build"],
        info["compiled_at"] or "unknown",
        len(info["segments"]),
        _fmt_enc(info["encrypted_flag"]),
        info["size"],
    )


# ------------------------------------------------------------
# 合成容器（自检专用；不是真实 MQL 二进制）
# ------------------------------------------------------------
def build_synthetic(kind="ex4", version=600, build=1234, compiled_at=1600000000,
                    segments=None, flags=0, pad=64):
    """造一个符合 ESK-L0 自建模型的合成容器。

    返回 (blob, segments)，segments 为写入的 [{"name","offset","size","flags"},...]，
    供往返比对。**这不是真实 EX4/EX5 的字节布局**，只用于自检与回归。
    """
    if kind not in ("ex4", "ex5"):
        raise ValueError("kind 只能是 'ex4' 或 'ex5'")
    segs = list(segments) if segments is not None else list(DEFAULT_SYNTH_SEGMENTS)
    if not segs or len(segs) > MAX_SEGMENTS:
        raise ValueError("段数必须在 1..%d" % MAX_SEGMENTS)
    magic = MAGIC_EX5 if kind == "ex5" else MAGIC_EX4

    table_end = OFF_SEG_TABLE + len(segs) * SEG_ENTRY_SIZE
    cursor = (table_end + 15) & ~15
    table = bytearray()
    want = []
    for name, size, seg_flags in segs:
        raw_name = name.encode("ascii")
        if len(raw_name) > SEG_NAME_MAX:
            raise ValueError("段名超过 %d 字节：%s" % (SEG_NAME_MAX, name))
        if size <= 0:
            raise ValueError("段大小必须为正：%s=%d" % (name, size))
        table += SEG_ENTRY.pack(raw_name.ljust(SEG_NAME_MAX, b"\x00"),
                                cursor, size, seg_flags & 0xFFFFFFFF)
        want.append({"name": name, "offset": cursor, "size": size,
                     "flags": seg_flags & 0xFFFFFFFF})
        cursor += size

    blob = bytearray(cursor + pad)
    blob[0:len(magic)] = magic
    struct.pack_into("<H", blob, OFF_FLAGS, flags & 0xFFFF)
    struct.pack_into("<H", blob, OFF_VERSION, version & 0xFFFF)
    struct.pack_into("<I", blob, OFF_BUILD, build & 0xFFFFFFFF)
    struct.pack_into("<I", blob, OFF_COMPILED_AT, compiled_at & 0xFFFFFFFF)
    struct.pack_into("<H", blob, OFF_SEG_COUNT, len(segs))
    blob[OFF_SEG_TABLE:OFF_SEG_TABLE + len(table)] = table
    for i in range(OFF_SEG_TABLE + len(table), cursor):
        blob[i] = (i * 37 + 11) & 0xFF
    return bytes(blob), want


# ------------------------------------------------------------
# 自检（合成数据；不碰真实样本，因为没有）
# ------------------------------------------------------------
EXPECT_KEYS = frozenset({
    "kind", "version", "build", "compiled_at", "size", "segments",
    "code_segment", "string_segment", "import_segment", "resource_segment",
    "encrypted_flag", "notes",
})


def _selftest():
    import random
    import sys

    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        pass

    passed = []
    failed = []

    def check(label, cond, extra=""):
        total = len(passed) + len(failed) + 1
        if cond:
            passed.append(label)
            print("PASS %02d %s%s" % (total, label, ("  -- " + str(extra)) if extra else ""))
        else:
            failed.append(label)
            print("FAIL %02d %s%s" % (total, label, ("  -- " + str(extra)) if extra else ""))

    def expect_raise(label, exc_type, fn):
        try:
            fn()
        except exc_type as exc:
            check(label, True, exc)
            return
        except Exception as exc:  # noqa: BLE001
            check(label, False, "抛了别的：%s: %s" % (type(exc).__name__, exc))
            return
        check(label, False, "没有抛异常")

    # ---- 1) 合成 EX4 ----
    blob4, want4 = build_synthetic(kind="ex4")
    info4 = analyze(blob4)
    check("合成 EX4：probe 命中 ex4", probe(blob4) == "ex4", probe(blob4))
    check("合成 EX4：kind/size 正确",
          info4["kind"] == "ex4" and info4["size"] == len(blob4),
          (info4["kind"], info4["size"]))
    check("合成 EX4：段表 4 段与写入逐字段一致", info4["segments"] == want4,
          info4["segments"])
    check("合成 EX4：code 段被挑出",
          info4["code_segment"] is not None
          and info4["code_segment"]["name"] == "code"
          and info4["code_segment"] == want4[0],
          info4["code_segment"])
    check("合成 EX4：version/build/compiled_at",
          info4["version"] == 600 and info4["build"] == 1234
          and info4["compiled_at"] == "2020-09-13T12:26:40Z",
          (info4["version"], info4["build"], info4["compiled_at"]))
    check("合成 EX4：flags=0 -> 加密标志 False",
          info4["encrypted_flag"] is False, info4["encrypted_flag"])
    check("analyze 键集合固定", set(info4) == EXPECT_KEYS, sorted(info4))

    # ---- 2) 合成 EX5 ----
    blob5, want5 = build_synthetic(kind="ex5", version=700, build=4400, flags=1)
    info5 = analyze(blob5)
    check("合成 EX5：probe 命中 ex5", probe(blob5) == "ex5", probe(blob5))
    check("合成 EX5：kind 与 encrypted_flag=True",
          info5["kind"] == "ex5" and info5["encrypted_flag"] is True
          and info5["segments"] == want5,
          (info5["kind"], info5["encrypted_flag"]))
    check("EX4/EX5 头特征互不误判",
          probe(blob4) == "ex4" and probe(blob5) == "ex5")

    # ---- 3) 垃圾输入 ----
    junk_ok = True
    junk_detail = []
    junk_cases = (
        ("空", b""),
        ("3 字节", b"EX4"),
        ("全零 4096", b"\x00" * 4096),
        ("随机 4096", random.Random(20240101).randbytes(4096)),
        ("小写 ex4", b"ex4\x00" + b"\x00" * 60),
        ("MZ 头", b"MZ" + b"\x90" * 254),
    )
    for label, blob in junk_cases:
        try:
            if probe(blob) is not None:
                junk_ok = False
                junk_detail.append("%s: probe=%r" % (label, probe(blob)))
            junk_info = analyze(blob)
            if junk_info["kind"] is not None or junk_info["segments"]:
                junk_ok = False
                junk_detail.append("%s: kind=%r" % (label, junk_info["kind"]))
            if not summarize(blob):
                junk_ok = False
                junk_detail.append("%s: summarize 空" % label)
        except Exception as exc:  # noqa: BLE001
            junk_ok = False
            junk_detail.append("%s: %s: %s" % (label, type(exc).__name__, exc))
    check("垃圾输入：probe 全 None、analyze kind=None 不崩、summarize 非空",
          junk_ok, "; ".join(junk_detail))

    # ---- 4) 段表往返 ----
    roundtrip = parse_segment_table(blob4, 4)
    check("段表往返：parse_segment_table 与写入一致", roundtrip == want4, roundtrip)
    check("段表往返：name/offset/size/flags 逐字段原样",
          [(s["name"], s["offset"], s["size"], s["flags"]) for s in roundtrip]
          == [("code", want4[0]["offset"], 64, 1),
              ("string", want4[1]["offset"], 128, 0),
              ("import", want4[2]["offset"], 32, 0),
              ("resource", want4[3]["offset"], 16, 0)],
          [(s["name"], s["offset"]) for s in roundtrip])

    # ---- 5) summarize ----
    s4 = summarize(blob4)
    check("summarize 正常输入：一行含 MT4/build/时间/段数",
          isinstance(s4, str) and "MT4" in s4 and "build 1234" in s4
          and "2020-09-13T12:26:40Z" in s4 and "段 4 个" in s4,
          s4)
    s5 = summarize(blob5)
    check("summarize EX5：含 MT5 与加密标志 true",
          "MT5" in s5 and "加密标志 true" in s5, s5)
    s_junk = summarize(b"\xff" * 7)
    check("summarize 垃圾输入不抛且非空", isinstance(s_junk, str) and bool(s_junk), s_junk)
    s_none = summarize(None)
    check("summarize 非 bytes 输入不抛", isinstance(s_none, str) and bool(s_none), s_none)

    # ---- 6) 截断 ----
    half = blob4[:len(blob4) // 2]
    tinfo = analyze(half)
    tnotes = " | ".join(tinfo["notes"])
    check("截断：kind 仍为 ex4（头特征还在）", tinfo["kind"] == "ex4", tinfo["kind"])
    check("截断：segments 清空、notes 记『截断』",
          tinfo["segments"] == [] and "截断" in tnotes, tinfo["notes"][:2])
    check("截断：字段留空不猜（version/build/加密标志）",
          tinfo["version"] is None and tinfo["build"] is None
          and tinfo["encrypted_flag"] is None)
    expect_raise("截断：analyze(strict=True) 抛 MqlContainerError",
                 MqlContainerError, lambda: analyze(half, strict=True))
    check("截断：summarize 不抛", isinstance(summarize(half), str), summarize(half))
    short20 = analyze(blob4[:20])
    check("头被砍到 20 字节：kind 仍在但记截断",
          short20["kind"] == "ex4"
          and any("截断" in n for n in short20["notes"]), short20["notes"])

    # ---- 7) 弱头 + 字面串退化 ----
    hint_blob = MAGIC_EX4 + b"\x00" * 28 + b"build 4321" + b"\x00" * 20
    hint_info = analyze(hint_blob)
    check("弱头 + 布局不通过：build 退化为 'build 4321'",
          hint_info["kind"] == "ex4" and hint_info["build"] == 4321,
          hint_info["build"])
    check("布局不通过：version/segments/加密标志留空",
          hint_info["version"] is None and hint_info["segments"] == []
          and hint_info["encrypted_flag"] is None)

    # ---- 8) 文本旁证 ----
    marked = blob4 + b" MQL5 MetaQuotes "
    marked_info = analyze(marked)
    check("文本标记 CONTAINS MQL5/MetaQuotes 进 notes",
          any("MQL5" in n for n in marked_info["notes"])
          and any("MetaQuotes" in n for n in marked_info["notes"]),
          [n for n in marked_info["notes"] if "标记" in n])
    check("文本标记不改 kind/段表", marked_info["kind"] == "ex4"
          and marked_info["segments"] == want4)

    # ---- 9) 其它契约 ----
    check("MqlContainerError 是 ValueError 子类",
          issubclass(MqlContainerError, ValueError))
    check("bytearray/memoryview 输入可用",
          analyze(bytearray(blob4))["segments"] == want4
          and analyze(memoryview(blob5))["kind"] == "ex5")
    off_blob = b"\x00\x00" + MAGIC_EX5 + b"\x00" * 60
    check("魔数在窗口内非 0 偏移也命中", probe(off_blob) == "ex5", probe(off_blob))
    straddle = b"\x00" * 62 + b"EX5\x00" + b"\x00" * 16
    check("魔数跨 64 字节窗口边界不命中（窗口行为固定）",
          probe(straddle) is None, probe(straddle))
    expect_raise("strict=True 对垃圾输入抛 MqlContainerError",
                 MqlContainerError, lambda: analyze(b"", strict=True))
    check("strict=True 对合格容器不抛",
          analyze(blob4, strict=True)["kind"] == "ex4")
    check("NOTES 写明『未与真实样本核对』", "未与真实样本核对" in NOTES)
    check("epoch 转换 1600000000 -> 2020-09-13T12:26:40Z",
          _epoch_to_iso(1600000000) == "2020-09-13T12:26:40Z",
          _epoch_to_iso(1600000000))
    check("epoch 非法值 -> None", _epoch_to_iso(0) is None and _epoch_to_iso(None) is None)

    if failed:
        print("\n自检失败 %d 项：%s" % (len(failed), "；".join(failed)))
        return 1
    print("\n自检 %d 项通过" % len(passed))
    return 0


if __name__ == "__main__":
    raise SystemExit(_selftest())