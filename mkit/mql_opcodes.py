# ============================================================
#  ESK  ·  Calmgh06
#  Electronic Software Kit  |  MQL4/MQL5 (EX4/EX5) 取证
# ============================================================
"""EX4 / EX5 指令名占位表（**不完整、不可信、仅供人工分析时提示**）。

⚠ 诚实声明（必读）
    本表按公开资料零散信息整理，**不完整、未与任何真实 EX4/EX5 样本核对，不同 build
    可能完全不同**。仅供人工分析时作为提示，**不得作为结论依据**。未登记的 opcode
    一律返回 ``"unknown"``。

    当前状态：**真名条目 0 条**。原因不是留白偷懒，是没有出处。MQL4/MQL5 字节码的
    指令编号没有官方文档，网上流传的「opcode 表」相互矛盾，且普遍是把 MQL 语言层的
    常量枚举（OP_ADD、OP_CALL 之类）猜测性移植成「字节码 opcode」，那不能算 EX4/EX5
    指令编号的证据。按「宁缺勿滥」，没有任何一条达到可登记的门槛，所以整张表只有
    占位名。

    占位段 0x00-0x0F 登记为 ``op_0xNN``，这是**占位命名**，不是真实指令名。
    占位条目的 ``operand_bytes`` 一律记 0，那是「未知」哨兵
    （``OPERAND_BYTES_UNKNOWN``），**不表示该指令没有操作数**；拿它当真实宽度去切分
    一定会切错。看到名字以 ``op_0x`` 开头，就应当理解为「这个编号我们不知道叫什么」。

已实现
    - ``TABLE``：opcode -> {name, operand_bytes, confidence, placeholder, note}
    - ``PLACEHOLDER_RANGE``（0x00-0x0F）整段占位登记
    - ``name(op)`` / ``arity(op)`` / ``is_known(op)``
    - ``is_real(op)`` / ``is_placeholder(op)``：让上层区分真名与占位，避免把占位当真
    - ``table()``：只读副本（改副本不影响内部）；``coverage()``：覆盖率统计，
      额外给出真名条数与「宽度已核实」条数（当前都是 0）
    - ``__main__`` 自检 8 项

不实现
    - 不做字节流切分 / 指令边界判定（那是切分器模块的事）
    - 不做反编译、表达式重建、控制流恢复、常量池与字符串还原
    - 不解析、不读取任何真实 EX4/EX5 文件（本模块零 I/O、零第三方依赖、纯静态表）
    - 不提供任何「权威」编号；也不把 MQL 语言层 OP_* 常量冒充成字节码 opcode

补名流程（将来有人拿到可核对样本时）
    1) 用同 build 的编译器把已知源码编成 EX4/EX5；
    2) 人工比对确定某个编号的语义；
    3) 在 ``_register()`` 里补一条：``confidence`` 只能取 ``CONFIDENCE_LEVELS`` 里的值，
       ``note`` 写明出处（样本哈希 + 编译器 build 号）；
    4) 同步更新 ``__main__`` 自检里的期望计数，否则自检会诚实地报错。
"""

import sys

__all__ = [
    "TABLE", "OPCODE_SPACE", "CONFIDENCE_LEVELS", "OPERAND_BYTES_UNKNOWN",
    "PLACEHOLDER_RANGE", "name", "arity", "is_known", "is_real", "is_placeholder",
    "table", "coverage",
]

# 一个字节的指令空间
OPCODE_SPACE = 256

# 允许的可信度取值；默认且唯一实际使用到的就是 "low"
CONFIDENCE_LEVELS = ("low", "medium")

# operand_bytes 的「未知」哨兵：占位条目用它，表示宽度没核实，不是「零操作数」
OPERAND_BYTES_UNKNOWN = 0

# 占位命名的区间（含两端）
PLACEHOLDER_RANGE = (0x00, 0x0F)


# ------------------------------------------------------------
# 登记表
# ------------------------------------------------------------
TABLE = {}

# 登记顺序，用于自检时核对「无重复 key」这一不变量
_REGISTRY_ORDER = []


def _register(op, opname, operand_bytes, confidence="low", placeholder=False, note=""):
    """内部登记函数：拒绝非法值、拒绝重复 key（构造时即 assert）。"""
    assert isinstance(op, int) and not isinstance(op, bool), "opcode 必须是 int"
    assert 0 <= op < OPCODE_SPACE, "opcode 越界：0x%X" % op
    assert op not in TABLE, "重复登记 opcode 0x%02X" % op
    assert isinstance(opname, str) and opname, "name 必须是非空字符串"
    assert isinstance(operand_bytes, int) and operand_bytes >= 0, "operand_bytes 必须 >= 0"
    assert confidence in CONFIDENCE_LEVELS, "confidence 非法：%r" % (confidence,)
    TABLE[op] = {
        "name": opname,
        "operand_bytes": operand_bytes,
        "confidence": confidence,
        "placeholder": bool(placeholder),
        "note": note,
    }
    _REGISTRY_ORDER.append(op)


# 占位段：0x00-0x0F 全部登记为 op_0xNN。
# 注意：这是占位命名，不是真实指令名；operand_bytes 记哨兵 0，宽度未核实。
for _op in range(PLACEHOLDER_RANGE[0], PLACEHOLDER_RANGE[1] + 1):
    _register(
        _op,
        "op_0x%02X" % _op,
        OPERAND_BYTES_UNKNOWN,
        confidence="low",
        placeholder=True,
        note="占位命名，非真实指令名；操作数宽度未核实（0 为未知哨兵）",
    )
del _op

# 真名区：留空。没有可核对出处的编号，一条都不登记。
# 补名请走模块 docstring 里的「补名流程」，并写明出处与可信度。

assert len(TABLE) == len(_REGISTRY_ORDER), "登记计数不一致"
assert len(set(_REGISTRY_ORDER)) == len(_REGISTRY_ORDER), "登记表出现重复 key"


# ------------------------------------------------------------
# 查询接口
# ------------------------------------------------------------
def name(op):
    """返回指令名；未登记（或非 int）一律返回 "unknown"。"""
    if not isinstance(op, int) or isinstance(op, bool):
        return "unknown"
    entry = TABLE.get(op)
    if entry is None:
        return "unknown"
    return entry["name"]


def arity(op):
    """返回操作数字节数；未登记返回 None。

    已登记（含占位）返回 int，但占位条目的 0 是「未知」哨兵，不是真实宽度。
    """
    if not isinstance(op, int) or isinstance(op, bool):
        return None
    entry = TABLE.get(op)
    if entry is None:
        return None
    return entry["operand_bytes"]


def is_known(op):
    """是否已登记（含占位）；与 name(op) != "unknown" 严格一致。"""
    return name(op) != "unknown"


def is_real(op):
    """是否为「真名」条目（非占位）。当前恒为 False。"""
    entry = TABLE.get(op) if isinstance(op, int) and not isinstance(op, bool) else None
    if entry is None:
        return False
    return not entry["placeholder"]


def is_placeholder(op):
    """是否为占位条目。"""
    entry = TABLE.get(op) if isinstance(op, int) and not isinstance(op, bool) else None
    if entry is None:
        return False
    return bool(entry["placeholder"])


def table():
    """返回内部 TABLE 的只读副本（改副本不影响内部表）。"""
    return {op: dict(entry) for op, entry in TABLE.items()}


def coverage():
    """覆盖率统计。

    named + placeholders + unknown == total_opcodes 恒成立。
    ``named`` 只数真名条目；``operand_bytes_verified`` 只数宽度确实核实过的条目。
    """
    entries = list(TABLE.values())
    named = sum(1 for e in entries if not e["placeholder"])
    placeholders = sum(1 for e in entries if e["placeholder"])
    unknown = OPCODE_SPACE - named - placeholders
    breakdown = {level: 0 for level in CONFIDENCE_LEVELS}
    for e in entries:
        breakdown[e["confidence"]] = breakdown.get(e["confidence"], 0) + 1
    return {
        "total_opcodes": OPCODE_SPACE,
        "named": named,
        "placeholders": placeholders,
        "unknown": unknown,
        "confidence_breakdown": breakdown,
        "operand_bytes_verified": 0,
        "placeholder_range": [PLACEHOLDER_RANGE[0], PLACEHOLDER_RANGE[1]],
        "authoritative": False,
    }


# ------------------------------------------------------------
# 自检
# ------------------------------------------------------------
def _selftest():
    ok = 0

    # 1) 已登记 opcode 的 name() 必须可读
    assert TABLE, "TABLE 为空，无已登记 opcode 可验证"
    for op in TABLE:
        got = name(op)
        assert got != "unknown", "已登记 opcode 0x%02X 却返回 unknown" % op
        assert isinstance(got, str) and got, "已登记 opcode 0x%02X 的名字为空" % op
    ok += 1
    real_cnt = sum(1 for e in TABLE.values() if not e["placeholder"])
    ph_cnt = sum(1 for e in TABLE.values() if e["placeholder"])
    print("PASS 1  已登记 opcode 的 name() 均非 unknown（已登记 %d 条：真名 %d / 占位 %d）"
          % (len(TABLE), real_cnt, ph_cnt))

    # 2) 未登记 opcode -> "unknown"
    assert 0xFE not in TABLE, "0xFE 已被登记，本条用例失效（自检应改用例而不是放过）"
    assert name(0xFE) == "unknown", "未登记 0xFE 却返回 %r" % (name(0xFE),)
    assert name(0xFF) == "unknown" if 0xFF not in TABLE else True
    ok += 1
    print('PASS 2  未登记 opcode（0xFE）返回 "unknown"')

    # 3) arity(): 已登记 -> int，未登记 -> None
    for op in TABLE:
        a = arity(op)
        assert isinstance(a, int) and not isinstance(a, bool), \
            "已登记 opcode 0x%02X 的 arity 不是 int：%r" % (op, a)
        assert a >= 0, "已登记 opcode 0x%02X 的 arity 为负：%r" % (op, a)
    assert arity(0xFE) is None, "未登记 0xFE 的 arity 应为 None，实得 %r" % (arity(0xFE),)
    ok += 1
    print("PASS 3  arity() 已登记返回 int、未登记返回 None（占位条目的 0 是未知哨兵）")

    # 4) is_known() 与 name() != "unknown" 一致
    for op in range(OPCODE_SPACE):
        assert is_known(op) == (name(op) != "unknown"), \
            "is_known/name 不一致：0x%02X" % op
    for weird in (-1, 256, "0x10", None, 1.0, True):
        assert is_known(weird) == (name(weird) != "unknown"), \
            "is_known/name 对异常输入不一致：%r" % (weird,)
    assert is_known(0xFE) is False and is_real(0xFE) is False and is_placeholder(0xFE) is False
    ok += 1
    print("PASS 4  is_known() 与 name() != \"unknown\" 在 0-255 及异常输入上完全一致")

    # 5) coverage() 三项之和 == 256
    cov = coverage()
    for key in ("total_opcodes", "named", "placeholders", "unknown", "confidence_breakdown"):
        assert key in cov, "coverage() 缺少键 %s" % key
    assert cov["total_opcodes"] == OPCODE_SPACE == 256
    assert cov["named"] + cov["placeholders"] + cov["unknown"] == cov["total_opcodes"] == 256, \
        "coverage 三项之和不为 256：%r" % (cov,)
    assert cov["named"] == real_cnt and cov["placeholders"] == ph_cnt
    assert sum(cov["confidence_breakdown"].values()) == len(TABLE)
    assert set(cov["confidence_breakdown"]) == set(CONFIDENCE_LEVELS)
    assert cov["authoritative"] is False
    ok += 1
    print("PASS 5  coverage(): named %d + placeholders %d + unknown %d = %d"
          % (cov["named"], cov["placeholders"], cov["unknown"], cov["total_opcodes"]))

    # 6) 表自洽：无重复 key（构造时 assert 已保证）、字段类型、operand_bytes >= 0
    assert len(TABLE) == len(_REGISTRY_ORDER), \
        "TABLE 尺寸 %d 与登记记录 %d 不一致（疑似重复 key 覆盖）" % (len(TABLE), len(_REGISTRY_ORDER))
    assert len(set(_REGISTRY_ORDER)) == len(_REGISTRY_ORDER), "登记记录内出现重复 key"
    for op, e in TABLE.items():
        assert isinstance(op, int) and 0 <= op < OPCODE_SPACE
        assert set(e) >= {"name", "operand_bytes", "confidence"}, \
            "opcode 0x%02X 缺少必备字段" % op
        assert isinstance(e["operand_bytes"], int) and e["operand_bytes"] >= 0, \
            "opcode 0x%02X 的 operand_bytes 非法：%r" % (op, e["operand_bytes"])
        assert e["confidence"] in CONFIDENCE_LEVELS, \
            "opcode 0x%02X 的 confidence 非法：%r" % (op, e["confidence"])
        assert isinstance(e["placeholder"], bool)
    ok += 1
    print("PASS 6  表自洽：%d 条登记、无重复 key、operand_bytes 均 >= 0" % len(TABLE))

    # 7) table() 返回副本，改副本不影响内部 TABLE
    snapshot = {op: dict(e) for op, e in TABLE.items()}
    copy = table()
    assert copy is not TABLE and copy is not table()
    if copy:
        victim = next(iter(copy))
        copy[victim]["name"] = "__mutated__"
        copy[victim]["operand_bytes"] = 9999
        copy[victim]["confidence"] = "medium"
        copy[0xAA] = {"name": "injected", "operand_bytes": 0,
                      "confidence": "low", "placeholder": False, "note": ""}
        del copy[victim]
    assert TABLE == snapshot, "table() 的副本被修改后影响了内部 TABLE"
    assert name(victim) != "__mutated__" and arity(victim) != 9999
    assert 0xAA not in TABLE and name(0xAA) == "unknown"
    ok += 1
    print("PASS 7  table() 副本被修改（改字段/删除/新增）后内部 TABLE 不变")

    # 8) 每条都必须有 confidence 键（防止有人偷偷加条目却不标可信度）
    assert TABLE, "TABLE 为空"
    for op, e in TABLE.items():
        assert "confidence" in e, "opcode 0x%02X 缺少 confidence 键" % op
        assert e["confidence"] in ("low", "medium"), \
            "opcode 0x%02X 的 confidence 不在 low/medium：%r" % (op, e["confidence"])
        if e["placeholder"]:
            assert e["name"].startswith("op_0x"), \
                "占位条目 0x%02X 的名字未带 op_0x 前缀：%r" % (op, e["name"])
            assert e["confidence"] == "low", \
                "占位条目 0x%02X 不得标 medium" % op
    ok += 1
    print("PASS 8  TABLE 每条都带 confidence 键，占位条目均 low 且名字带 op_0x 前缀")

    return ok


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    print("mkit.mql_opcodes · EX4/EX5 指令名占位表（不完整、不可信、非权威）")
    print("真名条目：%d 条　占位条目：%d 条　未登记：%d 个 opcode"
          % (coverage()["named"], coverage()["placeholders"], coverage()["unknown"]))
    passed = _selftest()
    assert passed == 8, "自检项数应为 8，实得 %d" % passed
    print("自检 %d 项通过" % passed)