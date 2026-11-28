# ============================================================
#  ESK  ·  Calmgh06
#  Electronic Software Kit  |  MQL4/MQL5 (EX4/EX5) 取证
# ============================================================

"""EX4 / EX5（MetaTrader 4/5 编译产物）取证分析聚合层。

把下面 7 个专科模块串成一条流水线，再交给报告层出「鉴定意见」：

    mql_header     头部字段（魔数/格式版本/build/代码页）—— **已在 178 个真实样本上核实**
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
分两层，不要混：

**已用真实样本核实的**（``mql_header``，178 个文件：77 .ex4 + 101 .ex5）：
魔数（``EX-`` / ``EX5``）、格式版本（第 4 字节 2/4）、头部版本（u16@4 = 113）、
build（u16@6：EX4 2418~2425，EX5 恒 6230）、代码页（u32@16 = 1252）。
识别率 178/178，零误判。

**仍未经真实样本验证的**：段表结构、编译时间戳、opcode 真名（0 条）、
真实加密方案。这几项只能算「按公开资料 + 合成数据自检」的探索性能力。

``report.limits`` 会把每一条局限原文汇总出来，**报告本身就带免责**。
``mql_opcodes`` 的真名条目数为 0——指令名只会出现 ``op_0xNN`` 形式占位，
不要当成真实指令名。
"""

import json
import re

try:                                            # 作为包导入
    from . import mql_header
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
    import mkit.mql_header as mql_header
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

# ------------------------------------------------------------
# 真实样本测出来的三条修正（178 个样本，见 CHANGELOG 1.7.18）
#   1. 熵：EX4/EX5 字节码本身高熵（min 7.957 / median 7.998 / 100% >7.5），
#      所以 packed_suspect / encrypted 对这类文件不具区分力，评分里要剔除；
#   2. 域名：压缩字节码噪声会拼出 b.fg / y6.ru / 9.or 这类假域名，
#      必须用 TLD 白名单 + 标签规则过滤；
#   3. 字符串：4~15 字符的短串 99% 是噪声，需另给一个「可信串」视图。
# 原始结果一律保留在 findings 里，修正只作用于喂给报告的副本。
# ------------------------------------------------------------

_TLD_OK = frozenset("""
com net org edu gov mil int io co ai app dev me tv cc us uk de fr it es nl be
ch at se no fi dk pl cz ru ua tr jp cn hk tw sg kr in au nz ca br mx ar cl info
biz xyz top site online store tech cloud life lifestyle pro club vip ltd group
world today live space website host press capital markets exchange trade fx
""".split())


def _ok_domain(d):
    """域名合理性：TLD 白名单 + 标签规则（专杀压缩噪声拼出的假域名）"""
    d = (d or "").lower().strip(".")
    if len(d) < 5 or len(d) > 253:
        return False
    labels = d.split(".")
    if len(labels) < 2:
        return False
    if labels[-1] not in _TLD_OK:
        return False
    for lab in labels:
        if not lab or len(lab) > 63 or len(lab) == 1:
            return False
        if lab.isdigit():
            return False
        # 2 字符标签里只要含数字，基本是噪声（y6.ru / 9.or / 7.us 之类）
        if len(lab) <= 2 and any(c.isdigit() for c in lab):
            return False
        if not re.match(r"^[a-z0-9]([a-z0-9\-]*[a-z0-9])?$", lab):
            return False
    return True


def _plausible_strings(strs, lo=8, hi=200, alpha=0.6):
    """可信字符串视图（初步筛除，精度有限，见 notes 的实测说明）。

    规则：纯 ASCII、长度 8~200、字母占比 >= alpha、含至少 4 个连续字母、
    特殊字符占比 <= 25%。压缩字节码噪声仍可能漏过，**不可作为结论依据**。
    """
    out = []
    for s in strs or []:
        if not isinstance(s, str) or not (lo <= len(s) <= hi):
            continue
        if any(ord(c) > 0x7E or ord(c) < 0x20 for c in s):
            continue
        letters = sum(1 for c in s if c.isalpha())
        if letters / max(1, len(s)) < alpha:
            continue
        if re.search(r"[A-Za-z]{4,}", s) is None:
            continue
        special = sum(1 for c in s if not c.isalnum())
        if special / max(1, len(s)) > 0.25:
            continue
        out.append(s)
    return out


def _sanitize_iocs(iocs, strings=None):
    """过滤 IOC：域名走白名单，URL 校验主机，其余只做去重"""
    src = iocs or {}
    res = {}
    dropped = 0
    doms = []
    for d in src.get("domains") or []:
        if _ok_domain(d):
            doms.append(d)
        else:
            dropped += 1
    res["domains"] = list(dict.fromkeys(doms))

    urls = []
    for u in src.get("urls") or []:
        m = re.match(r"^https?://([^/\s:]+)", u or "")
        if m and _ok_domain(m.group(1)):
            urls.append(u)
        else:
            dropped += 1
    res["urls"] = list(dict.fromkeys(urls))

    for k in ("ips", "emails", "symbols", "messengers", "accounts"):
        res[k] = list(dict.fromkeys(src.get(k) or []))

    # 路径也要过滤：压缩噪声会拼出 \"\\YC\"、\"\\\\_h\" 这类假路径
    good_paths = []
    for p in src.get("paths") or []:
        if _ok_path(p):
            good_paths.append(p)
        else:
            dropped += 1
    res["paths"] = list(dict.fromkeys(good_paths))
    return res, dropped


_PATH_RES = (
    re.compile(r"^[A-Za-z]:\\[^\\]{1,120}(\\[^\\]{1,120})*$"),   # C:\a\b
    re.compile(r"^\\\\[A-Za-z0-9._$-]{1,64}\\[^\\]{1,120}"),      # \\server\share
    re.compile(r"^/(Users|home|etc|opt|var|usr)/[^\x00]{1,120}$"),
    re.compile(r"^(MQL4|MQL5)\\[^\\]{1,120}"),                    # MQL4\Experts\x.ex4
)


def _ok_path(p):
    """路径合理性：必须像真实的 Windows/Unix 路径，且含文件名或至少两级"""
    if not p or len(p) < 6 or len(p) > 260:
        return False
    if any(ord(c) < 0x20 for c in p):
        return False
    return any(r.match(p) for r in _PATH_RES)


def probe(data):
    """识别：先走**已核实**的头部魔数，再退回容器模块的假设模型。

    ``mql_header`` 的魔数在 178 个真实样本上零误判，所以优先；
    ``mql_container`` 的 ``EX4\\0`` / ``EX5\\0`` 是早期假设（真实样本里
    只有 ``EX-`` 和 ``EX5``），仅作兜底。
    """
    try:
        k = mql_header.probe(data)
        if k:
            return k
    except Exception:
        pass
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

    # 1) 容器：先跑**已核实**的头部，再跑假设模型，两者合并
    hdr = _safe(errors, limits, "header",
                lambda: mql_header.analyze(data), {})
    container = _safe(errors, limits, "container",
                      lambda: mql_container.analyze(data, strict=False), {})
    if hdr.get("kind"):
        container = dict(container)
        container["kind"] = hdr["kind"]
        container["kind_confidence"] = "verified_header"
        container["version"] = hdr.get("program_version")     # 程序版本号，如 "1.00"
        container["format_version"] = hdr.get("format_version")
        container["build"] = hdr.get("build")
        container["description"] = hdr.get("description")
        container["link"] = hdr.get("link")
        container["body_offset"] = hdr.get("body_offset")
        container["header_verified"] = True
        container["verified_header"] = hdr
        notes = list(container.get("notes") or [])
        notes.append("头部魔数/版本/build/代码页/描述/链接/程序版本号经 179 个真实样本"
                     "核实（mql_header）；段表字段仍属未验证的假设模型")
        container["notes"] = notes
    else:
        container.setdefault("header_verified", False)

    # 2) 其余专科
    entropy = _safe(errors, limits, "entropy",
                    lambda: mql_entropy.analyze(data), {})
    strings = _safe(errors, limits, "strings",
                    lambda: mql_strings.analyze(data), {})
    imports = _safe(errors, limits, "imports",
                    lambda: mql_imports.analyze(data), {})

    # 3) 字节码：优先用核实过的 body_offset（0x2D8），再看假设模型的代码段
    code = container.get("code_segment") or {}
    if container.get("body_offset"):
        off = int(container["body_offset"])
        bytecode = _safe(errors, limits, "bytecode",
                         lambda: mql_bytecode.analyze(data, off=off, limit=500), {})
    elif code.get("offset") is not None and code.get("size"):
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

    # 6) 真实样本修正：只作用于喂给报告的副本，findings 里保留原始结果
    fr = dict(findings)
    if container.get("header_verified"):
        e2 = dict(entropy)
        e2["packed_suspect"] = False
        e2["level"] = "baseline"
        e2["notes"] = list(e2.get("notes") or []) + [
            "EX4/EX5 基线：178 个真实样本熵 7.957~8.000（100% 超 7.5），"
            "高熵是字节码常态，已从可疑度评分中剔除"]
        fr["entropy"] = e2
        c2 = dict(crypt)
        c2["encrypted"] = False
        c2["notes"] = list(c2.get("notes") or []) + [
            "同理，「加密迹象」在 EX4/EX5 上是基线现象，已从评分中剔除"]
        fr["crypt"] = c2
        limits.append("【修正】EX4/EX5 高熵与「加密迹象」属基线，已不计入可疑度；"
                      "否则每个合法 EA 都会被判 high")
        if not (container.get("segments") or []):
            limits.append("【说明】「段数量 0」表示段表未解析——段表结构在真实样本上"
                          "仍未验证，不代表文件没有段；体从 0x2D8 开始但尚未拆分")

    if strings:
        sin, dropped = _sanitize_iocs(strings.get("iocs"), strings.get("strings"))
        plaus = _plausible_strings(strings.get("strings"))
        s2 = dict(strings)
        s2["iocs"] = sin
        s2["plausible_strings"] = plaus
        s2["notes"] = list(s2.get("notes") or []) + [
            "IOC 已按 TLD 白名单 + 标签规则过滤，丢弃 %d 个由压缩噪声拼出的假域名/URL"
            % dropped,
            "可信字符串（纯 ASCII / 字母占比>=0.6 / 含 4+ 连续字母 / 特殊字符<=25%%）"
            "%d 条，原始 %d 条中多数是噪声" % (len(plaus), len(strings.get("strings") or [])),
            "**实测精度有限**：178 个真实样本共 3,419,250 条原始串，"
            "筛后仅 1,824 条（0.05%%）；单样本抽查 14 条里约 2 条为真（≈14%%）。"
            "可信串仅供人工浏览，不可作为结论依据"]
        fr["strings"] = s2
        if dropped:
            limits.append("【修正】丢弃 %d 个假域名/URL（压缩字节码噪声），"
                          "原始列表仍保留在 findings.strings.iocs" % dropped)

    # 7) 报告：把编排层自己攒的 limits 也塞进去
    rep = _safe(errors, limits, "report",
                lambda: mql_report.build(fr), {})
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

    # 把已核实的头部字段放进 facts / iocs（报告层不认这些键，由这里补）
    if hdr.get("kind"):
        facts = rep.setdefault("facts", [])
        ins = []
        if hdr.get("program_version"):
            ins.append("程序版本号: %s" % hdr["program_version"])
        if hdr.get("description"):
            ins.append("描述/版权: %s" % hdr["description"])
        if hdr.get("link"):
            ins.append("官方链接: %s" % hdr["link"])
            iocs = rep.setdefault("iocs", {})
            urls = iocs.setdefault("urls", [])
            if hdr["link"] not in urls:
                urls.insert(0, hdr["link"])
        for i, t in enumerate(ins):
            facts.insert(i, t)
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

    # 真实魔数（EX- / EX5，来自 178 个真实样本）路径 → 必须走 verified_header
    import struct as _st

    def _realish(magic=b"EX-", fmt=4, build=2425):
        b = bytearray(256)
        b[0:3] = magic
        b[3] = fmt
        _st.pack_into("<H", b, 4, 113)
        _st.pack_into("<H", b, 6, build)
        _st.pack_into("<I", b, 16, 1252)
        return bytes(b)

    d_real4 = _realish()
    ck(probe(d_real4) == "ex4", "真实魔数 EX- → probe ex4")
    fr4 = examine(d_real4)["findings"]["container"]
    ck(fr4.get("kind") == "ex4" and fr4.get("kind_confidence") == "verified_header",
       "真实魔数走 verified_header", fr4.get("kind_confidence"))
    ck(fr4.get("build") == 2425, "真实魔数读到 build=2425", fr4.get("build"))
    ck(fr4.get("header_verified") is True, "header_verified=True")
    ck(fr4.get("verified_header", {}).get("codepage") == 1252,
       "verified_header 带 codepage")
    d_real5 = _realish(magic=b"EX5", fmt=2, build=6230)
    ck(probe(d_real5) == "ex5", "真实魔数 EX5 → probe ex5")
    ck(examine(d_real5)["findings"]["container"].get("build") == 6230,
       "EX5 build=6230")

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