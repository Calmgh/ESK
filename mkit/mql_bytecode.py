# ============================================================
#  ESK  ·  Calmgh06
#  Electronic Software Kit  |  MQL4/MQL5 (EX4/EX5) 取证
# ============================================================
"""MQL4/MQL5（EX4/EX5）字节码通用指令流切分。

【诚实前提】
    没有任何权威的 MQL4/MQL5 opcode 表，也没有与真实样本核对过每条指令的
    操作数宽度。DEFAULT_OPERAND_BYTES 里的值是**按通用栈式 VM 假设配置的
    占位值，未与真实样本核对，仅供结构梳理参考**：它能给出可重复的切分结果
    与统计，但**不能**声称切出来的边界与真实 VM 一致。

已实现
    1. DEFAULT_OPERAND_BYTES：按「opcode 高 nibble → 操作数字节数」的假设生成
       的部分宽度表（0x00~0x7F 收录，0x80~0xFF 故意留空，当未知 opcode）。
    2. split()：从 off 到 end 逐条向前切分，每条给出
       {offset, opcode, operands, width, known}；width 是**操作数**字节数
       （不含 opcode 本身），整条指令长度 = 1 + width。
       未知 opcode 按 unknown_width 字节整条前进（默认 1，即只跳 opcode 自己；
       最小 1，不会死循环）；
       剩余字节不足一条完整指令时立刻停下，绝不越界。
    3. analyze()：在 split() 之上给段偏移/长度、条数、已知/未知条数、未知占比、
       指令明细（可截断到前 N 条，默认 500）与截断标志，并附 notes 写明假设。
    4. histogram()：opcode 频次统计。

不实现
    - 不做语义反编译：不还原成 MQL4/MQL5 源码、表达式、函数体。
    - 不做控制流重建：不识别跳转目标、基本块、调用图、栈深度。
    - 不解密：EX4/EX5 的加密/混淆段、字符串表、密钥头一概不处理。
    - 不校验 opcode 合法性、不判断指令语义；opcode 只当字节编号输出，
      不映射任何助记符。

自检：python mkit/mql_bytecode.py
"""

WATERMARK = "ESK by Calmgh06"

#: 假设说明（analyze 的 notes 统一引用这一句，便于下游溯源）
ASSUMPTION_NOTE = (
    "opcode 宽度表是按通用栈式 VM 假设配置的占位值，未与真实样本核对，"
    "仅供结构梳理参考；切分边界不代表真实 VM 的指令边界"
)

# 高 nibble → 操作数字节数的**假设**（不是从样本里读出来的）：
#   0x0_  无操作数（假设是零元栈指令）
#   0x1_  1 字节立即数
#   0x2_  4 字节立即数 / 常量池索引
#   0x3_  2 字节（短立即数 / 局部槽位）
#   0x4_  1 字节
#   0x5_  8 字节（假设是 double 常量）
#   0x6_  2 字节
#   0x7_  无操作数（假设是控制类指令）
# 0x8_~0xF_ 故意不配置：留作「未知 opcode」，让 unknown_width 分支可被触发。
_ASSUMED_NIBBLE_WIDTH = {
    0x0: 0, 0x1: 1, 0x2: 4, 0x3: 2,
    0x4: 1, 0x5: 8, 0x6: 2, 0x7: 0,
}

#: opcode → 操作数字节数（占位值，**未与真实样本核对**）
DEFAULT_OPERAND_BYTES: dict[int, int] = {}
for _hi, _w in _ASSUMED_NIBBLE_WIDTH.items():
    for _lo in range(16):
        DEFAULT_OPERAND_BYTES[_hi * 16 + _lo] = _w
del _hi, _lo, _w

#: 表中收录的 opcode 区间（开放区间，写给人看）
KNOWN_OPCODE_RANGE = (0x00, 0x7F)


def _norm(data):
    """统一成可下标取整型的 bytes/bytearray。"""
    if isinstance(data, memoryview):
        return data.tobytes()
    if isinstance(data, (bytes, bytearray)):
        return data
    raise TypeError("data 必须是 bytes / bytearray / memoryview")


def _step_width(unknown_width):
    """未知 opcode 整条前进的字节数（含 opcode 自身）：至少 1，保证循环收敛。"""
    try:
        w = int(unknown_width)
    except (TypeError, ValueError):
        w = 1
    return 1 if w < 1 else w


def split(data: bytes, off: int = 0, end=None, widths=None,
          unknown_width: int = 1) -> list:
    """按宽度表把 [off, end) 切成一串定长指令。

    返回列表，每条 ``{"offset", "opcode", "operands", "width", "known"}``：
    - ``offset``  该 opcode 在 data 中的绝对偏移
    - ``opcode``  单字节 opcode 值
    - ``operands`` 操作数字节（长度 == width，绝不短读）
    - ``width``   操作数字节数（与宽度表逐条一致；整条长度 = 1 + width）
    - ``known``   opcode 是否收录在宽度表里

    未知 opcode 以 unknown_width 字节整条前进（默认 1，即按纯 opcode 跳 1 字节，
    最小 1，不会死循环）；end/数据尾之前剩余字节不足一条完整指令则停下，
    不产生残缺条目。
    """
    buf = _norm(data)
    total = len(buf)
    table = DEFAULT_OPERAND_BYTES if widths is None else widths
    step = _step_width(unknown_width)

    start = 0 if off is None else max(int(off), 0)
    stop = total if end is None else min(max(int(end), start), total)

    out = []
    i = start
    while i < stop:
        op = buf[i]
        w = table.get(op)
        known = w is not None
        if known:
            try:
                w = int(w)
            except (TypeError, ValueError):
                w = 0
            if w < 0:
                w = 0
            adv = 1 + w           # 已知：opcode + 操作数
        else:
            adv = step            # 未知：整条按 unknown_width 字节前进
        if i + adv > stop:        # 操作数会被切出去 → 停，不越界
            break
        out.append({
            "offset": i,
            "opcode": op,
            "operands": bytes(buf[i + 1:i + adv]),
            "width": adv - 1,
            "known": known,
        })
        i += adv
    return out


def _consumed(instructions, fallback):
    """已切分部分吃掉的字节数（没有指令时回落到起始偏移）。"""
    if not instructions:
        return fallback
    last = instructions[-1]
    return last["offset"] + 1 + last["width"]


def analyze(data: bytes, off: int = 0, end=None, widths=None,
            unknown_width: int = 1, limit=None) -> dict:
    """切分 + 统计。``limit`` 为 instructions 最多返回条数（默认 500）。

    返回字段：
    - ``code_offset`` / ``code_len``  实际切分的区间
    - ``count``                       切出的指令条数（全量）
    - ``known_count`` / ``unknown_count``
    - ``unknown_ratio``               unknown_count / count，count=0 时为 0.0
    - ``instructions``                指令明细，最多 limit 条
    - ``truncated``                   instructions 被截断 **或** 字节流尾部残留
    - ``list_truncated``              instructions 是否被截到 limit 条
    - ``data_truncated``              尾部是否有不足一条完整指令的残留字节
    - ``leftover_bytes``              残留字节数
    - ``notes``                       假设与残留的说明
    """
    if limit is None:
        limit = 500
    try:
        limit = int(limit)
    except (TypeError, ValueError):
        limit = 500

    buf = _norm(data)
    total = len(buf)
    start = 0 if off is None else max(int(off), 0)
    stop = total if end is None else min(max(int(end), start), total)
    step = _step_width(unknown_width)
    if widths is not None and not isinstance(widths, dict):
        raise TypeError("widths 必须是 dict[int, int]" if widths else "widths 类型不对")

    ins = split(buf, start, stop, widths, step)
    count = len(ins)
    known_count = sum(1 for x in ins if x["known"])
    unknown_count = count - known_count
    consumed = _consumed(ins, start)
    leftover = stop - consumed if stop > consumed else 0
    data_truncated = leftover > 0

    if limit < 0:
        shown = list(ins)
    else:
        shown = ins[:limit]
    list_truncated = len(shown) < count

    notes = [ASSUMPTION_NOTE,
             "opcode 只当字节编号输出，不映射助记符，不做语义解码"]
    if unknown_count:
        notes.append("有 %d 条 opcode 不在宽度表内，按 unknown_width=%d 字节整条前进"
                     % (unknown_count, step))
    if data_truncated:
        notes.append("末尾残留 %d 字节，不足一条完整指令，已停止切分" % leftover)
    if list_truncated:
        notes.append("instructions 只给出前 %d 条，count 仍是全量 %d"
                     % (len(shown), count))

    return {
        "code_offset": start,
        "code_len": stop - start if stop > start else 0,
        "count": count,
        "known_count": known_count,
        "unknown_count": unknown_count,
        "unknown_ratio": (unknown_count / count) if count else 0.0,
        "instructions": shown,
        "truncated": list_truncated or data_truncated,
        "list_truncated": list_truncated,
        "data_truncated": data_truncated,
        "leftover_bytes": leftover,
        "notes": notes,
    }


def histogram(instructions) -> dict[int, int]:
    """opcode 频次。入参可以是 split()/analyze() 的条目，也可以直接给 opcode 整数。"""
    hist: dict[int, int] = {}
    for it in instructions:
        op = int(it["opcode"]) if isinstance(it, dict) else int(it)
        hist[op] = hist.get(op, 0) + 1
    return hist


def table_info() -> dict:
    """宽度表自述：收录多少 opcode、各区间的假设宽度。"""
    return {
        "opcodes": len(DEFAULT_OPERAND_BYTES),
        "known_range": KNOWN_OPCODE_RANGE,
        "assumed_widths": dict(_ASSUMED_NIBBLE_WIDTH),
        "note": ASSUMPTION_NOTE,
    }


# ------------------------------------------------------------------
#  自检
# ------------------------------------------------------------------
def _selftest():
    ok = 0

    def ck(cond, msg):
        nonlocal ok
        assert cond, msg
        ok += 1
        print("  [PASS] %s" % msg)

    def mk(items):
        """按 (opcode, 操作数字节) 拼数据。"""
        return b"".join(bytes([op]) + bytes(ops) for op, ops in items)

    T = DEFAULT_OPERAND_BYTES

    print("=== 1) 全已知 opcode ===")
    plan = [(0x00, b""), (0x11, b"\x01"), (0x22, b"\x02\x00\x00\x00"),
            (0x3A, b"\x01\x02"), (0x45, b"\x05"), (0x5C, b"\x00" * 8),
            (0x71, b"")]
    d1 = mk(plan)
    i1 = split(d1)
    ck(len(i1) == len(plan), "条数 = %d" % len(i1))
    ck(all(x["width"] == T[x["opcode"]] for x in i1), "每条 width 与宽度表一致")
    ck(all(x["known"] for x in i1), "known 全为 True")
    ck(all(x["operands"] == ops for x, (_, ops) in zip(i1, plan)), "operands 逐条对上")
    ck([x["offset"] for x in i1] == [0, 1, 3, 8, 11, 13, 22], "offset 累加正确")
    ck(sum(1 + x["width"] for x in i1) == len(d1), "整条长度之和 = 数据长度")

    print("\n=== 2) 混入未收录 opcode，后续继续切 ===")
    d2 = mk([(0x00, b""), (0xFF, b""), (0x11, b"\x07"),
             (0x22, b"\x01\x02\x03\x04"), (0xAB, b"")])
    i2 = split(d2)
    ck(len(i2) == 5, "未知 opcode 之后仍能继续切，共 %d 条" % len(i2))
    ck(i2[1]["opcode"] == 0xFF and not i2[1]["known"], "0xFF 标记 known=False")
    ck(i2[1]["width"] == 0 and len(i2[1]["operands"]) == 0, "未知按 1 字节整条前进")
    ck(i2[2]["opcode"] == 0x11 and i2[2]["operands"] == b"\x07", "紧随其后的 0x11 正确")
    ck(i2[3]["operands"] == b"\x01\x02\x03\x04", "之后的 0x22 四字节操作数正确")
    d2b = bytes([0xFE, 0xAA, 0xBB]) + mk([(0x11, b"\x09")])
    i2b = split(d2b, unknown_width=3)
    ck(len(i2b) == 2 and i2b[0]["width"] == 2 and i2b[0]["operands"] == b"\xAA\xBB",
       "unknown_width=3 生效：整条 3 字节，共 2 条")
    ck(i2b[1]["operands"] == b"\x09", "跳过 3 字节后仍切到 0x11")
    i2c = split(bytes([0xFF]) * 4, unknown_width=0)
    ck(len(i2c) == 4, "unknown_width=0 被抬到 1，不死循环")

    print("\n=== 3) 空输入 ===")
    ck(split(b"") == [], "split(b\"\") 返回空列表")
    a3 = analyze(b"")
    ck(a3["count"] == 0 and a3["unknown_ratio"] == 0.0, "analyze 空输入 count=0 / ratio=0.0")
    ck(a3["truncated"] is False, "空输入 truncated=False")
    ck(split(b"", 0, 0) == [], "end=0 也是空")

    print("\n=== 4) 截断在操作数中间 ===")
    d4 = mk([(0x00, b""), (0x11, b"\x05")]) + bytes([0x5C]) + b"\x00" * 3
    i4 = split(d4)
    ck(len(i4) == 2, "残缺指令不产出，只剩前 2 条")
    ck(all(x["offset"] + 1 + x["width"] <= len(d4) for x in i4), "没有任何条目越界")
    ck(i4[-1]["operands"] == b"\x05", "最后一条操作数完整")
    a4 = analyze(d4)
    ck(a4["truncated"] is True and a4["data_truncated"] is True, "analyze 报 truncated=True")
    ck(a4["leftover_bytes"] == 4, "残留 4 字节（0x5C + 3 字节）")
    a4b = analyze(mk([(0x22, b"\x01\x02")]))   # 声明 4 字节只给 2
    ck(a4b["count"] == 0 and a4b["data_truncated"] is True, "首条即残缺：count=0 且截断")

    print("\n=== 5) histogram 计数 ===")
    for d in (d1, d2, d4, mk([])):
        ins = split(d)
        ck(sum(histogram(ins).values()) == len(ins),
           "histogram 之和 == count（%d 条）" % len(ins))
    ck(histogram([0x11, 0x11, 0x22]) == {0x11: 2, 0x22: 1}, "整数入参也可统计")

    print("\n=== 6) unknown_ratio ===")
    d6 = mk([(0x11, b"\x01")] * 8 + [(0xF0, b""), (0xF1, b"")])
    a6 = analyze(d6)
    ck(a6["count"] == 10 and a6["unknown_count"] == 2, "10 条里 2 条未知")
    ck(abs(a6["unknown_ratio"] - 0.2) < 1e-12, "unknown_ratio = 0.2")

    print("\n=== 7) end 参数生效 ===")
    d7 = mk([(0x11, b"\x2A")] * 40)            # 每 2 字节一条
    a7 = analyze(d7, end=32)
    ck(a7["code_len"] == 32, "code_len = 32")
    ck(a7["count"] == 16, "32 字节切出 16 条")
    ck(all(x["offset"] + 1 + x["width"] <= 32 for x in a7["instructions"]),
       "没有指令跨过 32 字节边界")
    ck(a7["count"] < analyze(d7)["count"], "整段比 end=32 切得多")
    ck(split(d7, 0, 32) == a7["instructions"], "split(end=32) 与 analyze 一致")
    i7 = split(d7, off=10, end=20)
    ck(i7[0]["offset"] == 10 and all(x["offset"] + 1 + x["width"] <= 20 for x in i7),
       "off=10/end=20 区间正确")

    print("\n=== 8) instructions 截断而 count 全量 ===")
    d8 = mk([(0x11, b"\x01")] * 40)
    a8 = analyze(d8, limit=10)
    ck(len(a8["instructions"]) == 10, "instructions 只给 10 条")
    ck(a8["count"] == 40, "count 仍是全量 40")
    ck(a8["truncated"] is True and a8["list_truncated"] is True, "列表截断标志为真")
    ck(a8["data_truncated"] is False, "字节流没有残留")
    a8b = analyze(d8)
    ck(len(a8b["instructions"]) == 40 and a8b["truncated"] is False,
       "默认 limit=500 足够时不算截断")
    ck(a8b["count"] == len(split(d8)), "默认路径 count 与 split 一致")

    print("\n=== 9) 假设声明 ===")
    ck("未与真实样本核对" in ASSUMPTION_NOTE, "ASSUMPTION_NOTE 写明未核对")
    ck(all("未与真实样本核对" in n for n in (analyze(d2)["notes"][0],)),
       "analyze notes 首条即为假设声明")
    ti = table_info()
    ck(len(DEFAULT_OPERAND_BYTES) == 128 and ti["known_range"] == (0x00, 0x7F),
       "宽度表收录 128 个占位 opcode（0x00~0x7F）")
    ck(0xFF not in DEFAULT_OPERAND_BYTES, "0x80~0xFF 不收录，留作未知")

    print("\n" + "-" * 52)
    print("自检 %d 项通过" % ok)
    print("-" * 52)
    return ok


if __name__ == "__main__":
    import sys
    try:
        _selftest()
    except AssertionError as e:
        print("\n[FAIL] %s" % e)
        sys.exit(1)