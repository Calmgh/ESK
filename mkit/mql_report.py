# ============================================================
#  ESK  ·  Calmgh06
#  Electronic Software Kit  |  MQL4/MQL5 (EX4/EX5) 取证
# ============================================================
"""MQL4/MQL5（EX4/EX5）鉴定意见汇总器 —— 只汇总，不解析。

本模块把 lead 聚合层收集到各子模块的结论（container / entropy / strings /
imports / bytecode / opcodes / crypt），合并成一份可直接贴进鉴定书的
「鉴定意见」，包含：结论（verdict）、关键事实（facts）、IOC 汇总、风险评分
（risk）、局限性与声明（limits）以及成段中文文本（text）。

已实现
------
- build(findings) -> dict：按 dict 契约汇总，缺键/错类型全部容错。
- to_json(findings, **kw) -> str：ensure_ascii=False + indent=2 的 JSON。
- IOC 合并去重：同一桶内相同值只保留首次出现，跨子模块的 iocs 也会合并。
- 启发式可疑度评分：见下方权重常量与评分规则。
- 局限性与声明：汇总所有子模块的 notes，并补齐「证据不足」「未实现项」等提示。

不实现
------
- 不进行任何解析、解密、反编译、脱壳或字节码解释——本模块只做结论汇总。
- 不与真实样本核对，不生成 docx / pdf，不联网。
- 不 import 任何 mkit.mql_* 子模块（并行编写中），只按 dict 契约工作。

可疑度评分规则（经验值，权重可调）
--------------------------------
常量：
    W_DANGEROUS_API      = 3   # imports.dangerous 中存在 risk == 3 的 API（可外传 / 加载代码）
    W_ENCRYPTED          = 2   # crypt.encrypted 为 True
    W_PACKED             = 2   # entropy.packed_suspect 为 True
    W_URL_IOC            = 1   # 存在 url 或 domain 类 IOC
    W_MESSENGER_ACCOUNT  = 1   # 存在 messengers 或 accounts 类 IOC
分档：
    score >= THRESHOLD_HIGH(5)   -> high
    score >= THRESHOLD_MEDIUM(2) -> medium
    其余                          -> low
说明：以上分值与阈值均为经验设定，用于排序与提示，不代表真实恶意概率。

输出契约
--------
    {
      "verdict": {"kind_label": str, "encrypted": bool|None,
                  "suspicion": "low"|"medium"|"high"},
      "facts":   [str, ...],
      "iocs":    {桶名: [str, ...], ...},
      "risk":    {"level": str, "score": int, "reasons": [str, ...]},
      "limits":  [str, ...],
      "text":    str,
    }
"""

import json
import sys

__all__ = ["build", "to_json", "score_findings"]

# ------------------------------------------------------------
# 评分权重与阈值（经验值）
# ------------------------------------------------------------
W_DANGEROUS_API = 3
W_ENCRYPTED = 2
W_PACKED = 2
W_URL_IOC = 1
W_MESSENGER_ACCOUNT = 1

THRESHOLD_HIGH = 5
THRESHOLD_MEDIUM = 2

# IOC 标准桶（固定顺序，保证输出结构稳定）
IOC_BUCKETS = ("urls", "domains", "ips", "emails", "symbols",
               "messengers", "accounts", "paths")

# 子模块名称 -> 中文标签（用于「证据不足」提示）
MODULE_LABELS = {
    "container": "容器结构",
    "entropy": "熵值",
    "strings": "字符串",
    "imports": "导入表",
    "bytecode": "字节码",
    "opcodes": "操作码",
    "crypt": "加密",
}

KIND_LABELS = {
    "ex4": "EX4（MQL4 编译程序）",
    "ex5": "EX5（MQL5 编译程序）",
    "mql4": "MQL4 源码",
    "mql5": "MQL5 源码",
}

SUSPICION_CN = {"low": "低", "medium": "中", "high": "高"}


# ------------------------------------------------------------
# 容错小工具
# ------------------------------------------------------------
def _as_dict(obj):
    return obj if isinstance(obj, dict) else {}


def _as_list(obj):
    if isinstance(obj, (list, tuple, set)):
        return list(obj)
    if obj is None:
        return []
    return [obj]


def _as_str(obj):
    if obj is None:
        return ""
    try:
        return str(obj)
    except Exception:
        return ""


def _present(obj):
    return obj is not None and obj != ""


def _kind_label(kind):
    if not _present(kind):
        return "未能识别（未提供容器信息）"
    raw = _as_str(kind).strip()
    hit = KIND_LABELS.get(raw.lower())
    if hit:
        return hit
    return "{}（未知容器类型）".format(raw)


def _resolve_encrypted(container, crypt):
    """bool | None：优先 container.encrypted_flag，其次 crypt.encrypted。"""
    flag = container.get("encrypted_flag")
    if isinstance(flag, bool):
        return flag
    enc = crypt.get("encrypted")
    if isinstance(enc, bool):
        return enc
    return None


def _enc_label(encrypted):
    if encrypted is True:
        return "是（检出加密迹象）"
    if encrypted is False:
        return "否"
    return "未知"


def _merge_iocs(findings):
    """合并所有子模块里的 iocs 字典，按桶去重（保留首次出现顺序）。"""
    out = {bucket: [] for bucket in IOC_BUCKETS}
    seen = {bucket: set() for bucket in IOC_BUCKETS}

    for section in findings.values():
        if not isinstance(section, dict):
            continue
        iocs = section.get("iocs")
        if not isinstance(iocs, dict):
            continue
        for bucket, values in iocs.items():
            bname = _as_str(bucket)
            if bname not in out:
                out[bname] = []
                seen[bname] = set()
            for value in _as_list(values):
                if value is None:
                    continue
                token = _as_str(value)
                if token in seen[bname]:
                    continue
                seen[bname].add(token)
                out[bname].append(token)
    return out


def _ioc_total(iocs):
    return sum(len(v) for v in iocs.values())


# ------------------------------------------------------------
# 评分
# ------------------------------------------------------------
def score_findings(findings):
    """返回 (score:int, level:str, reasons:[str], extra:dict)。"""
    findings = _as_dict(findings)
    container = _as_dict(findings.get("container"))
    entropy = _as_dict(findings.get("entropy"))
    imports = _as_dict(findings.get("imports"))
    crypt = _as_dict(findings.get("crypt"))
    iocs = _merge_iocs(findings)

    encrypted = _resolve_encrypted(container, crypt)

    score = 0
    reasons = []

    dangerous = [d for d in _as_list(imports.get("dangerous")) if isinstance(d, dict)]
    risk3 = [d for d in dangerous if d.get("risk") == 3]
    if risk3:
        score += W_DANGEROUS_API
        names = ", ".join(_as_str(d.get("name")) or "<未命名>" for d in risk3)
        reasons.append("存在高危 API（risk=3，可外传/加载代码）：" + names)

    if encrypted is True:
        score += W_ENCRYPTED
        reasons.append("检测到代码/数据加密迹象")

    if bool(entropy.get("packed_suspect")):
        score += W_PACKED
        reasons.append("熵值分布提示疑似加壳/压缩")

    if iocs.get("urls") or iocs.get("domains"):
        score += W_URL_IOC
        reasons.append("存在 URL/域名网络指示器")

    if iocs.get("messengers") or iocs.get("accounts"):
        score += W_MESSENGER_ACCOUNT
        reasons.append("存在即时通讯/账号类指示器")

    if score >= THRESHOLD_HIGH:
        level = "high"
    elif score >= THRESHOLD_MEDIUM:
        level = "medium"
    else:
        level = "low"

    extra = {"encrypted": encrypted, "iocs": iocs}
    return score, level, reasons, extra


# ------------------------------------------------------------
# 事实抽取
# ------------------------------------------------------------
def _build_facts(findings, kind_label, iocs, encrypted):
    container = _as_dict(findings.get("container"))
    strings = _as_dict(findings.get("strings"))
    bytecode = _as_dict(findings.get("bytecode"))
    opcodes = _as_dict(findings.get("opcodes"))

    facts = ["容器类型：" + kind_label]

    version = container.get("version")
    if _present(version):
        facts.append("容器版本：" + _as_str(version))

    build = container.get("build")
    if _present(build):
        facts.append("构建号：" + _as_str(build))

    compiled = container.get("compiled_at")
    if _present(compiled):
        facts.append("编译时间：" + _as_str(compiled))

    segments = container.get("segments")
    if isinstance(segments, (list, tuple)):
        facts.append("段数量：{}".format(len(segments)))

    if _present(container.get("code_segment")):
        facts.append("代码段：" + _as_str(container.get("code_segment")))
    if _present(container.get("string_segment")):
        facts.append("字符串段：" + _as_str(container.get("string_segment")))

    str_count = strings.get("count")
    if str_count is not None:
        facts.append("字符串数量：{}".format(str_count))

    total_op = opcodes.get("total_opcodes")
    if total_op is not None:
        facts.append("指令数量：{}".format(total_op))
    elif bytecode.get("count") is not None:
        facts.append("指令数量：{}".format(bytecode.get("count")))

    facts.append("IOC 数量：{}".format(_ioc_total(iocs)))
    facts.append("是否加密：" + _enc_label(encrypted))
    return facts


# ------------------------------------------------------------
# 局限性与声明
# ------------------------------------------------------------
def _build_limits(findings):
    limits = []

    # 1) 原样汇总所有子模块的 notes
    for section in findings.values():
        if not isinstance(section, dict):
            continue
        note = section.get("notes")
        if not note:
            continue
        for item in _as_list(note):
            text = _as_str(item).strip()
            if text:
                limits.append(text)

    # 2) 缺失子模块 -> 证据不足提示
    for key, label in MODULE_LABELS.items():
        if not isinstance(findings.get(key), dict):
            limits.append(
                "证据不足：缺少「{}」子模块数据，相关结论按空处理。".format(label)
            )

    # 3) 固定的未实现项 / 方法论局限
    limits.append("opcode 表不完整，指令名仅供提示，不作为唯一判据。")
    limits.append("加密判定为启发式，可能存在误判，需人工确认。")
    limits.append("未与真实样本核对，全部结论需结合人工复核。")
    limits.append("本报告只做结论汇总，不进行任何解析、解密或反编译。")
    return limits


# ------------------------------------------------------------
# 主函数
# ------------------------------------------------------------
def build(findings):
    """把各子模块结论汇总成鉴定意见，返回固定结构的 dict。"""
    findings = _as_dict(findings)

    container = _as_dict(findings.get("container"))
    kind_label = _kind_label(container.get("kind"))

    score, level, reasons, extra = score_findings(findings)
    encrypted = extra["encrypted"]
    iocs = extra["iocs"]

    suspicion = level  # low / medium / high 与风险等级同档

    facts = _build_facts(findings, kind_label, iocs, encrypted)
    limits = _build_limits(findings)

    # ---- 成段文本 ----
    lines = [
        "鉴定意见（自动汇总）",
        "=" * 28,
        "样本类型：{}".format(kind_label),
        "是否加密：{}".format(_enc_label(encrypted)),
        "可疑度：{}（评分 {}，等级 {}）".format(
            SUSPICION_CN.get(suspicion, suspicion), score, level
        ),
        "",
        "一、关键事实",
    ]
    for item in facts:
        lines.append("  - " + item)

    lines.append("")
    lines.append("二、网络与账号指示器（IOC 共 {} 条）".format(_ioc_total(iocs)))
    has_ioc = False
    for bucket, values in iocs.items():
        if values:
            has_ioc = True
            lines.append("  - {}：{}".format(bucket, "、".join(values)))
    if not has_ioc:
        lines.append("  - 未发现明显的外部网络或账号指示器。")

    lines.append("")
    lines.append("三、风险理由")
    if reasons:
        for item in reasons:
            lines.append("  - " + item)
    else:
        lines.append("  - 暂未发现明显风险特征。")

    lines.append("")
    lines.append("四、局限性与声明")
    for item in limits:
        lines.append("  - " + item)

    lines.append("")
    lines.append("说明：本意见由各子模块结论自动汇总而成，仅作取证参考，须结合人工复核。")
    text = "\n".join(lines)

    return {
        "verdict": {
            "kind_label": kind_label,
            "encrypted": encrypted,
            "suspicion": suspicion,
        },
        "facts": facts,
        "iocs": iocs,
        "risk": {"level": level, "score": score, "reasons": reasons},
        "limits": limits,
        "text": text,
    }


def to_json(findings, **kw):
    """build(...) 的 JSON 序列化（ensure_ascii=False, indent=2）。"""
    opts = {"ensure_ascii": False, "indent": 2}
    opts.update(kw)
    return json.dumps(build(findings), **opts)


# ------------------------------------------------------------
# 自检
# ------------------------------------------------------------
def _selftest():
    checks = []

    def check(name):
        def deco(fn):
            checks.append((name, fn))
            return fn
        return deco

    @check("1 干净样本型：suspicion/risk 均 low，score==0")
    def _c1():
        findings = {
            "container": {
                "kind": "ex4", "version": "1.2", "build": 100,
                "compiled_at": "2020-01-01 10:00", "segments": [1, 2, 3],
                "encrypted_flag": False,
            },
            "entropy": {"packed_suspect": False, "notes": "熵值处于常规区间"},
            "strings": {"count": 42, "iocs": {}},
            "imports": {"imports": [], "dangerous": []},
            "bytecode": {"count": 120},
            "opcodes": {"total_opcodes": 120},
            "crypt": {"encrypted": False},
        }
        r = build(findings)
        assert r["verdict"]["suspicion"] == "low", r["verdict"]
        assert r["risk"]["level"] == "low", r["risk"]
        assert r["risk"]["score"] == 0, r["risk"]["score"]

    @check("2 高危型：score>=5 / risk high / suspicion high")
    def _c2():
        findings = {
            "container": {"kind": "ex5", "encrypted_flag": True, "segments": [1]},
            "entropy": {"packed_suspect": True},
            "strings": {
                "count": 10,
                "iocs": {
                    "urls": ["http://evil.example/x"],
                    "messengers": ["telegram:@op"],
                },
            },
            "imports": {"dangerous": [
                {"name": "WebRequest", "risk": 3, "why": "可外传数据"},
            ]},
            "crypt": {"encrypted": True},
        }
        r = build(findings)
        assert r["risk"]["score"] >= 5, r["risk"]["score"]
        assert r["risk"]["level"] == "high", r["risk"]["level"]
        assert r["verdict"]["suspicion"] == "high", r["verdict"]["suspicion"]

    @check("3 缺键容错：仅 container.kind 不崩，limits 含「证据不足」")
    def _c3():
        r = build({"container": {"kind": "ex5"}})
        joined = "".join(r["limits"])
        assert "证据不足" in joined, joined
        assert r["verdict"]["kind_label"].startswith("EX5"), r["verdict"]

    @check("4 空 findings：kind_label 明确「未能识别」")
    def _c4():
        r = build({})
        assert "未能识别" in r["verdict"]["kind_label"], r["verdict"]["kind_label"]
        assert r["verdict"]["encrypted"] is None
        assert r["risk"]["score"] == 0

    @check("5 IOC 去重：同 url 出现两次仅保留 1 条")
    def _c5():
        findings = {"strings": {"iocs": {"urls": ["http://a", "http://a"]}}}
        r = build(findings)
        assert r["iocs"]["urls"] == ["http://a"], r["iocs"]["urls"]

    @check("6 limits 非空且含子模块 notes 原文")
    def _c6():
        note = "熵值统计基于分块香农熵，仅供参考"
        findings = {"entropy": {"packed_suspect": False, "notes": note}}
        r = build(findings)
        assert r["limits"], "limits 为空"
        assert any(note in x for x in r["limits"]), r["limits"]

    @check("7 text 非空且含 verdict 与 limits 关键词")
    def _c7():
        findings = {
            "container": {"kind": "ex4"},
            "entropy": {"notes": "熵值启发式"},
        }
        r = build(findings)
        text = r["text"]
        assert text.strip(), "text 为空"
        assert "EX4" in text or "低" in text, text
        assert "局限" in text, "text 缺少局限关键词"

    @check("8 to_json 可 json.loads 反解且结构一致")
    def _c8():
        findings = {
            "container": {"kind": "ex5", "build": 7},
            "crypt": {"encrypted": True},
        }
        parsed = json.loads(to_json(findings))
        direct = build(findings)
        assert set(parsed.keys()) == set(direct.keys()) == {
            "verdict", "facts", "iocs", "risk", "limits", "text"
        }
        assert parsed["risk"] == direct["risk"]
        assert parsed["verdict"] == direct["verdict"]

    passed = 0
    for name, fn in checks:
        try:
            fn()
            print("[PASS] " + name)
            passed += 1
        except AssertionError as exc:
            print("[FAIL] {}: {}".format(name, exc))
        except Exception as exc:  # noqa: BLE001 - 自检要报告任何异常
            print("[FAIL] {}: {!r}".format(name, exc))

    print("自检 {} 项通过".format(passed))
    return 0 if passed == len(checks) else 1


if __name__ == "__main__":
    sys.exit(_selftest())
