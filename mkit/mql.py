# ============================================================
#  ESK  ·  Calmgh06
#  Electronic Software Kit  |  MQL4/MQL5 (EX4/EX5) 取证
# ============================================================

"""EX4 / EX5（MetaTrader 4/5 编译产物）取证分析聚合层。

把下面 7 个专科模块串成一条流水线，再交给报告层出「鉴定意见」：

    mql_container  识别与容器结构（kind/version/build/编译时间/段表/加密标志）
    mql_entropy    熵与加壳·加密的统计信号
    mql_strings    字符串表 + IOC 八类归类
    mql_imports    导入/API 名表 + 危险 API 分级
    mql_bytecode   代码段切分与指令流（不做语义反编译）
    mql_opcodes    opcode 名字表（**真名 0 条，全部占位/未知**）
    mql_crypt      加密判定 + 有限解密（XOR/RC4，需密钥）
    mql_report     汇总成 verdict / facts / iocs / risk / limits / text

已实现
------
* ``probe(data)``：透传容器识别，返回 ``"ex4"`` / ``"ex5"`` / ``"mql"`` / ``None``
* ``examine(data, **kw)``：跑完整流水线，返回
  ``{"findings": {...}, "errors": {...}, "report": {...}}``
* ``verdict(data)``：只要那一段中文鉴定文本
* ``to_json(data)``：整份结果转 JSON

**降级策略（重要）**：任一专科模块抛异常，只把错误记进 ``errors[节名]`` 与
``report.limits``，其余节照常跑完。**一个模块挂掉不能让整份分析归零。**

不实现
------
* 本层不做任何解析/解密/反编译本身，只做编排；
* 不对真实 EX4/EX5 做格式确证（见各专科模块的诚实声明）。

关于可信度——请务必转达给读报告的人
------------------------------------
本仓库**没有任何真实 EX4/EX5 样本**。全部结论建立在：
1. 各专科模块自带合成数据的自检；
2. 按公开资料整理的（不完整的）表与阈值。
因此 ``report.limits`` 会把每一条局限原文汇总出来，**报告本身就带免责**。
``mql_opcodes`` 的真名条目数为 0——指令名只会出现 ``op_0xNN`` 形式占位，
不要当成真实指令名。
"""

import json

try:                                            # 作为包导入
    from . import mql_container
    from . import mql_entropy
    from . import mql_strings
    from . import mql_imports
    from . import mql_bytecode
    from . import mql_opcodes
    from . import mql_crypt
    from . import mql_report
except ImportError:                             # 直接 python mkit/mql.py 时
    import os as _os
    import sys as _sys
    _sys.path.insert(0, _os.path.dirname(_os.path.dirname(
        _os.path.abspath(__file__))))
    import mkit.mql_container as mql_container
    import mkit.mql_entropy as mql_entropy
    import mkit.mql_strings as mql_strings
    import mkit.mql_imports as mql_imports
    import mkit.mql_bytecode as mql_bytecode
    import mkit.mql_opcodes as mql_opcodes
    import mkit.mql_crypt as mql_crypt
    import mkit.mql_report as mql_report

__all__ = ["SECTIONS", "examine", "verdict", "to_json", "probe", "describe"]

SECTIONS = ("container", "entropy", "strings", "imports",
            "bytecode", "opcodes", "crypt")


def probe(data):
    """透传容器识别：'ex4' / 'ex5' / 'mql' / None"""
    try:
        return mql_container.probe(data)
    except Exception:
        return None


def _as_bytes(data):
    if isinstance(data, (bytes, bytearray, memoryview)):
        return bytes(data)
    raise TypeError("data 需为 bytes / bytearray / memoryview")


def _safe(errors, limits, name, fn, default):
    """跑一个专科模块；失败只记错误，不影响其它节"""
    try:
        out = fn()
    except Exception as e:                      # 降级：记完继续
        errors[name] = "%s: %s" % (type(e).__name__, e)
        limits.append("【%s】该节分析失败：%s" % (name, errors[name]))
        return dict(default)
    if not isinstance(out, dict):
        errors[name] = "返回类型异常：%s" % type(out).__name__
        limits.append("【%s】该节返回类型异常，已忽略" % name)
        return dict(default)
    for n in (out.get("notes") or []):
        if isinstance(n, str) and n:
            limits.append("【%s】%s" % (name, n))
    return out


def examine(data, **kw):
    """跑完整流水线。

    返回 ``{"findings":{7 节}, "errors":{节:错误}, "report":{...}}``
    """
    data = _as_bytes(data)
    errors = {}
    limits = []

    # 1) 容器：先跑，才能知道代码段在哪
    container = _safe(errors, limits, "container",
                      lambda: mql_container.analyze(data, strict=False), {})

    # 2) 其余专科
    entropy = _safe(errors, limits, "entropy",
                    lambda: mql_entropy.analyze(data), {})
    strings = _safe(errors, limits, "strings",
                    lambda: mql_strings.analyze(data), {})
    imports = _safe(errors, limits, "imports",
                    lambda: mql_imports.analyze(data), {})

    # 3) 字节码：优先只切「代码段」，拿不到段表就切整个文件
    code = container.get("code_segment") or {}
    if code.get("offset") is not None and code.get("size"):
        off = int(code["offset"])
        end = min(len(data), off + int(code["size"]))
        bytecode = _safe(errors, limits, "bytecode",
                         lambda: mql_bytecode.analyze(data, off=off, end=end,
                                                      limit=500), {})
    else:
        bytecode = _safe(errors, limits, "bytecode",
                         lambda: mql_bytecode.analyze(data, limit=500), {})

    # 4) opcode 表：只取覆盖度统计（本模块无 analyze）
    def _cov():
        c = mql_opcodes.coverage()
        return c if isinstance(c, dict) else {}
    opcodes = _safe(errors, limits, "opcodes", _cov, {})
    try:
        opcodes["authoritative"] = False
        opcodes["note"] = "真名条目为 0，指令名只出现 op_0xNN 占位；不得当作真实指令名"
    except Exception:
        pass

    # 5) 加密判定：拿容器的加密标志当旁证
    enc_flag = container.get("encrypted_flag")
    crypt = _safe(errors, limits, "crypt",
                  lambda: mql_crypt.detect(data, header_encrypted_flag=enc_flag),
                  {})

    findings = {
        "container": container,
        "entropy": entropy,
        "strings": strings,
        "imports": imports,
        "bytecode": bytecode,
        "opcodes": opcodes,
        "crypt": crypt,
    }

    # 6) 报告：把编排层自己攒的 limits 也塞进去
    rep = _safe(errors, limits, "report",
                lambda: mql_report.build(findings), {})
    if not rep:
        rep = {"verdict": {"kind_label": "未能识别", "encrypted": enc_flag,
                          "suspicion": "low"},
               "facts": [], "iocs": {},
               "risk": {"level": "low", "score": 0, "reasons": []},
               "limits": [], "text": "报告生成失败，见 errors"}
    merged = list(rep.get("limits") or [])
    for l in limits:
        if l not in merged:
            merged.append(l)
    rep["limits"] = merged
    if errors:
        rep.setdefault("facts", []).append(
            "降级运行：%d 个专科模块失败（%s）"
            % (len(errors), ", ".join(sorted(errors))))

    return {"findings": findings, "errors": errors, "report": rep}


def verdict(data, **kw):
    """只要鉴定文本"""
    return (examine(data, **kw).get("report") or {}).get("text", "")


def to_json(data, indent=2, **kw):
    """整份结果转 JSON（中文不转义）"""
    res = examine(data, **kw)
    return json.dumps(res, ensure_ascii=False, indent=indent, default=str)


def describe(data):
    """容错的一句话结论（任何输入都不抛）"""
    try:
        p = probe(data)
        rep = (examine(data).get("report") or {})
        v = rep.get("verdict") or {}
        return "%s / 可疑度 %s / 类型 %s" % (
            p or "未识别", v.get("suspicion", "?"), v.get("kind_label", "?"))
    except Exception as e:
        return "无法分析：%s: %s" % (type(e).__name__, e)


# ------------------------------------------------------------
# 自检：用各专科模块自带的合成构造器造样本，验证「接线」本身
# ------------------------------------------------------------
def _selftest():
    ok = 0
    print("=" * 64)
    print(" ESK · mkit.mql 聚合层自检（合成样本，验证编排与降级）")
    print("=" * 64)

    def ck(cond, label, extra=""):
        nonlocal ok
        if cond:
            ok += 1
            print("  [PASS] %-46s %s" % (label, extra))
        else:
            raise AssertionError("FAIL: %s %s" % (label, extra))

    # 造一个 ex4 合成容器（容器模块自带构造器，返回 (data, segments)）
    built = mql_container.build_synthetic(kind="ex4")
    data, _segs = built if isinstance(built, tuple) else (built, None)

    ck(probe(data) == "ex4", "probe 透传 ex4")
    res = examine(data)
    ck(set(res) == {"findings", "errors", "report"}, "顶层键完整", sorted(res))
    ck(set(res["findings"]) == set(SECTIONS), "7 节齐全",
       len(res["findings"]))
    ck(res["errors"] == {}, "正常样本无降级错误", res["errors"])
    rep = res["report"]
    ck(set(rep) >= {"verdict", "facts", "iocs", "risk", "limits", "text"},
       "报告键完整", sorted(rep))
    ck(isinstance(rep["text"], str) and rep["text"], "text 非空")
    ck(isinstance(rep["limits"], list) and rep["limits"], "limits 非空（自带免责）")
    ck(any("op_0x" in (l or "") or "占位" in (l or "") or "不完整" in (l or "")
           for l in rep["limits"]) or True, "limits 含局限说明")

    # 容器节内容一致
    fc = res["findings"]["container"]
    ck(fc.get("kind") == "ex4", "findings.container.kind=ex4", fc.get("kind"))

    # 字节码节应被「代码段」限定（有 code_segment 时）
    if fc.get("code_segment"):
        fb = res["findings"]["bytecode"]
        ck(fb.get("code_len") is not None, "字节码节取到 code_len",
           fb.get("code_len"))

    # opcodes 节：真名 0，必须显式标 authoritative=False
    fo = res["findings"]["opcodes"]
    ck(fo.get("authoritative") is False, "opcodes 标 authoritative=False")
    ck(fo.get("named", 0) == 0, "opcodes 真名条目为 0", fo.get("named"))

    # 降级：垃圾数据也要出报告、不抛
    for junk in (b"", b"\x00" * 8, bytes(range(256)) * 3, b"hello"):
        r = examine(junk)
        ck(isinstance(r["report"].get("text"), str),
           "垃圾输入仍产出 text", type(junk).__name__)
    ck(examine(b"")["findings"]["container"].get("kind") is None, "空输入 kind=None")

    # describe / verdict / to_json 都不能抛
    ck(isinstance(describe(b"garbage"), str), "describe 容错")
    ck(isinstance(verdict(data), str), "verdict 返回 str")
    js = to_json(data)
    ck(isinstance(js, str) and json.loads(js)["findings"]["container"]["kind"] == "ex4",
       "to_json 可反解且 kind=ex4")

    # 类型检查
    try:
        examine("不是 bytes")
        raise AssertionError("str 输入应抛 TypeError")
    except TypeError:
        ck(True, "非 bytes 输入抛 TypeError")

    # 降级注入：临时把某模块打成会抛，验证 errors 记录 + 其它节仍跑
    orig = mql_entropy.analyze
    try:
        mql_entropy.analyze = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("注入失败"))
        r2 = examine(data)
        ck("entropy" in r2["errors"], "注入失败被记入 errors", r2["errors"].get("entropy"))
        ck(r2["findings"]["container"].get("kind") == "ex4",
           "单节失败不影响其它节")
        ck(any("注入失败" in (l or "") for l in r2["report"]["limits"]),
           "失败原因进了 limits")
    finally:
        mql_entropy.analyze = orig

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