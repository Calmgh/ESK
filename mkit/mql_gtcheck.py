# ============================================================
#  ESK  ·  Calmgh06
#  Electronic Software Kit  |  MQL4/MQL5 (EX4/EX5) 取证
# ============================================================
"""MQL4/MQL5 (EX4/EX5) ground truth 闭环校验器 —— 验收解码器/提取器是否真的还原出正确内容。

核心判据
--------
不比对字节、不比对哈希：同一份源码重复编译出来的 .ex4/.ex5，字节和文件大小
每次都会变（随机填充 / 不稳定的代码生成元数据），字节相等必然误判。
本模块只用一件事验收：manifest 里记录的已知字面量，能不能在解出来的内容里
被命中。命中率达标即 PASS，不达标即 FAIL。

已实现
------
· load_manifest(path)：读 _gt/ex5 或 _gt/ex4 的 manifest.json，抽出
  [(字面量, 行号)] 列表。字段容错：缺 line 记 None 保留，缺 text 跳过并记
  warning；兼容 ex5 的 probes[].string_constants[]（literal/value）与
  ex4 的 sources[].string_literals[]（line/text）；重复字面量去重。
· check(needles, haystack, encodings=("ascii","utf-16-le"))：在 haystack
  （bytes 或 str）里按给定编码逐个找 needle，返回 total / hit / miss /
  rate / hits[{text,encoding,offset}] / misses[str]。
· verdict(res, threshold=0.8)：一句话 PASS/FAIL，并写明判定依据是「GT 已知
  字面量命中率」而不是字节相等（编译输出非确定性）。
· compare_files(ex5_path, dump_path, manifest_path)：便利函数，把「GT 字面量
  vs 内存 dump」一次跑完；ex5 只取 size 与 SHA-256 作凭据，不解析体内部。
· find_default_manifest()：从当前目录或模块上级按常见相对位置找真实 manifest。

不实现
------
· 不做解码：不还原池记录、不认 A/B 两种形态、不做 XOR/解压/解密还原。
· 不读文件体内部：不解析 .ex4/.ex5 的头/段/池/字节码；compare_files 里的
  ex5 只用于取 size 与 sha256 记账。
· 不判定算法：不猜是哪种加密，也不解释提取器为什么失败，只报命中/未命中。
· 不判定「看起来像不像源码」——那是人的判断，不是本模块的验收口径。

口径提醒
--------
命中率反映的是 manifest 记录的原样文本能否按 ascii 或 utf-16-le 在 haystack
里找到。manifest 自身若编码错乱（例如中文被错误的码页记录），这些 needle
命中不了属于 manifest 的问题，会如实计入 miss，不会静默丢弃。

依赖：仅 stdlib（json、hashlib、pathlib）。不联网。
"""

import hashlib
import json
from pathlib import Path

__all__ = [
    "MqlGtError",
    "DEFAULT_ENCODINGS",
    "DEFAULT_THRESHOLD",
    "load_manifest",
    "check",
    "verdict",
    "compare_files",
    "find_default_manifest",
]

DEFAULT_ENCODINGS = ("ascii", "utf-16-le")
DEFAULT_THRESHOLD = 0.8

# manifest 里可能出现的容器键（按优先级探测）
_CONTAINER_KEYS = ("probes", "sources", "samples", "items", "files", "programs", "targets")

# 容器条目里可能出现的字面量表键（按优先级取第一个非空列表）
_STRING_KEYS = (
    "string_constants",
    "string_literals",
    "strings",
    "literals",
    "constants",
    "string_table",
    "plaintext_strings_in_ex5",
)

# 单条字面量的文本/行号字段名
_TEXT_KEYS = ("value", "text", "literal", "string", "s")
_LINE_KEYS = ("line", "line_no", "lineno", "line_number", "source_line")


class MqlGtError(ValueError):
    """manifest / 入参 / 文件不可用时的显式错误（不静默返回假结果）。"""


# ============================================================
# 内部工具
# ============================================================


def _decode_literal(raw):
    """把 manifest 记的一等字面量还原成纯文本：去掉包裹引号并解转义。

    只做「引号 + JSON 转义」这一层，不猜编码、不修乱码。
    """
    if not isinstance(raw, str):
        return ""
    text = raw.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ("'", '"'):
        if text[0] == '"':
            try:
                val = json.loads(text)
            except ValueError:
                val = text[1:-1]
        else:
            val = text[1:-1]
        if isinstance(val, str):
            return val
        return text[1:-1]
    return text


def _entry_line(entry):
    """从字面量条目里取行号；取不到返回 None（容错，不中断）。"""
    if not isinstance(entry, dict):
        return None
    for key in _LINE_KEYS:
        val = entry.get(key)
        if isinstance(val, bool):
            continue
        if isinstance(val, int):
            return val
        if isinstance(val, str) and val.strip().isdigit():
            return int(val.strip())
    return None


def _entry_text(entry):
    """从字面量条目里取文本；字符串条目直接当文本，取不到返回空串。"""
    if isinstance(entry, str):
        return _decode_literal(entry)
    if isinstance(entry, dict):
        for key in _TEXT_KEYS:
            val = entry.get(key)
            if isinstance(val, str) and val.strip():
                return _decode_literal(val)
    return ""


def _probe_strings(probe):
    """取一个探针条目里的字面量列表；没有则返回空列表。"""
    if not isinstance(probe, dict):
        return []
    for key in _STRING_KEYS:
        val = probe.get(key)
        if isinstance(val, list) and val:
            return val
    return []


def _probe_name(probe, index):
    """给探针起一个可读名字，用于 hits/警告里溯源。"""
    if isinstance(probe, dict):
        for key in ("probe", "source", "file", "name", "path", "id"):
            val = probe.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    return "probe#%d" % index


def _iter_probes(doc, warnings):
    """遍历 manifest 里的探针条目（probes / sources / 顶层单条）。"""
    if isinstance(doc, list):
        for entry in doc:
            if isinstance(entry, dict):
                yield entry
        return

    containers = []
    for key in _CONTAINER_KEYS:
        val = doc.get(key)
        if isinstance(val, list) and val:
            containers.append((key, val))

    for key, val in containers:
        if any(_probe_strings(entry) for entry in val if isinstance(entry, dict)):
            for entry in val:
                if isinstance(entry, dict):
                    yield entry
            return

    if containers:
        key, val = containers[0]
        warnings.append("容器 %s 里的条目都没有字面量表，已按空表处理" % key)
        for entry in val:
            if isinstance(entry, dict):
                yield entry
        return

    if any(isinstance(doc.get(key), list) for key in _STRING_KEYS):
        yield doc
        return

    warnings.append("manifest 里既无 probes/sources 容器，也无顶层字面量表")


def _needle_texts(needles):
    """把各种入参形态归一成去空的 needle 文本列表（保序、保留重复）。"""
    if isinstance(needles, dict):
        picked = []
        for key in ("needles", "items", "needle", "texts"):
            if isinstance(needles.get(key), (list, tuple)):
                needles = needles[key]
                picked = needles
                break
        if not picked and needles is not None:
            needles = []
    if needles is None:
        return []
    if isinstance(needles, str):
        needles = [needles]
    if not isinstance(needles, (list, tuple)):
        raise MqlGtError("needles 需要字符串序列或 load_manifest() 结果，收到 %s"
                         % type(needles).__name__)

    texts = []
    for entry in needles:
        text = ""
        if isinstance(entry, str):
            text = entry
        elif isinstance(entry, dict):
            for key in ("text", "needle", "value", "literal"):
                if isinstance(entry.get(key), str):
                    text = entry[key]
                    break
        elif isinstance(entry, (list, tuple)) and entry:
            text = entry[0] if isinstance(entry[0], str) else ""
        if isinstance(text, str) and text.strip():
            texts.append(text)
    return texts


def _norm_encodings(encodings):
    """规范编码列表；空表或非字符串直接报错，不静默兜底。"""
    if isinstance(encodings, str):
        encodings = (encodings,)
    if not isinstance(encodings, (list, tuple)) or not encodings:
        raise MqlGtError("encodings 需要非空字符串序列，收到 %r" % (encodings,))
    out = []
    for enc in encodings:
        if not isinstance(enc, str) or not enc.strip():
            raise MqlGtError("encodings 里有非字符串项：%r" % (enc,))
        out.append(enc.strip())
    return tuple(out)


def _sha256_file(path):
    """流式算文件 SHA-256，只记账，不解析内容。"""
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _as_int(value):
    """宽松取整：None / 非数值 / 布尔返回 None，不抛。"""
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _as_float(value):
    """宽松取浮点：None / 非数值 / 布尔返回 None，不抛。"""
    if value is None or isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


# ============================================================
# 公开接口
# ============================================================


def find_default_manifest(start=None):
    """按常见相对位置找真实 manifest；找不到返回 None（调用方自行跳过）。

    从 start（默认当前目录 + 模块所在目录）逐级上溯，依次探测
    _ex4samples/_gt/ex5/manifest.json、_ex4samples/_gt/ex4/manifest.json、
    _gt/ex5/manifest.json、_gt/ex4/manifest.json。
    """
    roots = []
    if start is not None:
        roots.append(Path(start))
    else:
        try:
            roots.append(Path.cwd())
        except OSError:
            pass
        roots.append(Path(__file__).resolve().parent)

    rels = (
        Path("_ex4samples") / "_gt" / "ex5" / "manifest.json",
        Path("_ex4samples") / "_gt" / "ex4" / "manifest.json",
        Path("_gt") / "ex5" / "manifest.json",
        Path("_gt") / "ex4" / "manifest.json",
    )
    for root in roots:
        try:
            cur = root.resolve()
        except OSError:
            continue
        for _ in range(6):
            for rel in rels:
                cand = cur / rel
                if cand.is_file():
                    return cand
            if cur.parent == cur:
                break
            cur = cur.parent
    return None


def load_manifest(path):
    """读 GT manifest，抽出 [(字面量, 行号)] 列表（缺字段容错）。

    返回 dict：
        path / platform / generated_at / probe_count / raw_count / count /
        needles[(text,line)] / items[{text,line,probe}] / by_probe{} / warnings[]

    兼容两种真实形态：
      · ex5：probes[].string_constants[] = {line, literal, value}（优先取 value）
      · ex4：sources[].string_literals[]  = {line, text}
    缺 line → 行号记 None；缺 text → 跳过并计入 warnings；重复字面量去重
    （保留首次出现的行号）。needle 为空时返回 count=0，不抛。
    """
    p = Path(path)
    if not p.is_file():
        raise MqlGtError("manifest 不存在：%s" % p)
    try:
        raw = p.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise MqlGtError("manifest 读取失败：%s（%s）" % (p, exc))
    try:
        doc = json.loads(raw)
    except ValueError as exc:
        raise MqlGtError("manifest 不是合法 JSON：%s（%s）" % (p, exc))
    if not isinstance(doc, (dict, list)):
        raise MqlGtError("manifest 顶层既不是对象也不是数组：%s" % p)

    warnings = []
    items = []
    by_probe = {}
    probes = list(_iter_probes(doc, warnings))
    missing_line = 0
    missing_text = 0

    for index, probe in enumerate(probes, 1):
        name = _probe_name(probe, index)
        entries = _probe_strings(probe)
        if not entries:
            warnings.append("条目 %s 没有字面量表，已跳过" % name)
        kept = 0
        for entry in entries:
            text = _entry_text(entry)
            if not text.strip():
                missing_text += 1
                continue
            line = _entry_line(entry)
            if line is None:
                missing_line += 1
            items.append({"text": text, "line": line, "probe": name})
            kept += 1
        by_probe[name] = by_probe.get(name, 0) + kept

    raw_count = len(items)
    needles = []
    seen = set()
    duplicates = 0
    for item in items:
        text = item["text"]
        if text in seen:
            duplicates += 1
            continue
        seen.add(text)
        needles.append((text, item["line"]))

    if missing_line:
        warnings.append("%d 条字面量缺行号，行号按 None 保留" % missing_line)
    if missing_text:
        warnings.append("%d 条字面量缺文本字段，已跳过" % missing_text)
    if duplicates:
        warnings.append("%d 条重复字面量已去重（保留首条行号）" % duplicates)
    if not needles:
        warnings.append("manifest 未抽出任何字面量：check 结果恒为 total=0 / rate=0.0")

    meta = doc if isinstance(doc, dict) else {}
    platform = meta.get("platform") or meta.get("description") or meta.get("host_os")
    return {
        "path": str(p.resolve()),
        "platform": platform,
        "generated_at": meta.get("generated_at"),
        "probe_count": len(probes),
        "raw_count": raw_count,
        "count": len(needles),
        "needles": needles,
        "items": items,
        "by_probe": by_probe,
        "warnings": warnings,
    }


def check(needles, haystack, encodings=DEFAULT_ENCODINGS):
    """按给定编码在 haystack 里逐条找 GT 字面量，返回命中率账本。

    needles：字符串序列、load_manifest() 结果（取其 needles/items），或
             [(text, line)] 形式的列表。
    haystack：bytes / bytearray / memoryview / str（str 会先按 utf-8 编码）。
             不接受路径 —— 文件请用 compare_files()。

    返回 dict（固定 6 键）：
        total  int   参与校验的 needle 条数（空文本自动剔除）
        hit    int   命中的 needle 条数（多编码命中只计一次）
        miss   int   未命中条数
        rate   float hit / total（total=0 时为 0.0，不抛）
        hits   [{"text": str, "encoding": str, "offset": int}]  首次命中的编码与字节偏移
        misses [str] 未命中的 needle 文本（保序）
    """
    texts = _needle_texts(needles)
    if isinstance(haystack, str):
        hay = haystack.encode("utf-8", "surrogatepass")
    elif isinstance(haystack, (bytes, bytearray, memoryview)):
        hay = bytes(haystack)
    else:
        raise MqlGtError("haystack 只接受 bytes / bytearray / memoryview / str，收到 %s"
                         % type(haystack).__name__)

    enc_list = _norm_encodings(encodings)
    hits = []
    misses = []
    for text in texts:
        found = None
        for enc in enc_list:
            try:
                needle = text.encode(enc)
            except (UnicodeEncodeError, LookupError):
                continue
            if not needle:
                continue
            offset = hay.find(needle)
            if offset >= 0:
                found = (enc, offset)
                break
        if found is None:
            misses.append(text)
        else:
            hits.append({"text": text, "encoding": found[0], "offset": found[1]})

    total = len(texts)
    hit = len(hits)
    rate = (hit / total) if total else 0.0
    return {
        "total": total,
        "hit": hit,
        "miss": len(misses),
        "rate": rate,
        "hits": hits,
        "misses": misses,
    }


def verdict(res, threshold=DEFAULT_THRESHOLD):
    """给一句话 PASS/FAIL 结论，并写明用的是命中率而不是字节相等。

    res：check() 返回的 dict；也容忍直接传命中率数值，或只带 rate 的 dict
    （此时只说命中率，不编造 hit/total 数字）。
    有 total 时：total=0 → FAIL（无从验收，需先修 manifest）；rate ≥ threshold → PASS。
    结论里固定带上「编译输出非确定性」这个理由，避免后人拿字节/哈希相等验收。
    """
    if isinstance(res, (int, float)) and not isinstance(res, bool):
        res = {"rate": float(res)}
    if not isinstance(res, dict):
        raise MqlGtError("verdict 需要 check() 返回的 dict 或命中率数值，收到 %s"
                         % type(res).__name__)
    try:
        thr = float(threshold)
    except (TypeError, ValueError):
        raise MqlGtError("threshold 不是数值：%r" % (threshold,))

    rate = _as_float(res.get("rate"))
    total = _as_int(res.get("total"))
    hit = _as_int(res.get("hit"))
    miss = _as_int(res.get("miss"))
    if rate is None:
        if hit is None or miss is None:
            raise MqlGtError("res 里没有可用的 rate，也没有可推算的 hit/miss：%r" % (res,))
        rate = (hit / (hit + miss)) if (hit + miss) else 0.0

    basis = ("判定口径是 GT 已知字面量命中率而非字节相等：同一源码重复编译的字节与大小都会变"
             "（编译输出非确定性）")
    if total is None:
        if rate >= thr:
            return ("PASS · 命中率 %.4f ≥ 阈值 %.2f → 已还原 GT 已知内容；%s。"
                    % (rate, thr, basis))
        return ("FAIL · 命中率 %.4f < 阈值 %.2f → 未还原 GT 已知内容；%s。"
                % (rate, thr, basis))
    if total <= 0:
        return ("FAIL · 无可校验字面量（total=0，hit=%d，命中率 0.0000，阈值 %.2f）"
                " → 无从验收，需先修 manifest；%s。" % (hit or 0, thr, basis))
    if hit is None:
        hit = int(round(rate * total))
    if miss is None:
        miss = max(0, total - hit)
    if rate >= thr:
        return ("PASS · 命中 %d/%d，命中率 %.4f ≥ 阈值 %.2f → 已还原 GT 已知内容；%s。"
                % (hit, total, rate, thr, basis))
    return ("FAIL · 命中 %d/%d，命中率 %.4f < 阈值 %.2f，未命中 %d 条"
            " → 未还原 GT 已知内容；%s。" % (hit, total, rate, thr, miss, basis))


def compare_files(ex5_path, dump_path, manifest_path,
                  threshold=DEFAULT_THRESHOLD, encodings=DEFAULT_ENCODINGS):
    """便利函数：GT 字面量 vs 内存 dump 一次跑完，顺带记 ex5 凭据。

    ex5 只取 size 与 sha256 记账（不解析体内部），验收结论只来自 dump 的
    命中率。返回 dict：ex5/dump 路径与哈希、manifest 元信息、needle_count、
    check 结果（同 check()）、total/hit/miss/rate、threshold、verdict、note。
    """
    man = load_manifest(manifest_path)
    ex5 = Path(ex5_path)
    dump = Path(dump_path)
    if not ex5.is_file():
        raise MqlGtError("ex5 不存在：%s" % ex5)
    if not dump.is_file():
        raise MqlGtError("dump 不存在：%s" % dump)
    try:
        dump_bytes = dump.read_bytes()
    except OSError as exc:
        raise MqlGtError("dump 读取失败：%s（%s）" % (dump, exc))
    try:
        ex5_size = ex5.stat().st_size
        ex5_sha = _sha256_file(ex5)
    except OSError as exc:
        raise MqlGtError("ex5 记账失败（size/sha256）：%s（%s）" % (ex5, exc))

    res = check(man["needles"], dump_bytes, encodings)
    return {
        "ex5_path": str(ex5.resolve()),
        "ex5_size": ex5_size,
        "ex5_sha256": ex5_sha,
        "dump_path": str(dump.resolve()),
        "dump_size": len(dump_bytes),
        "dump_sha256": hashlib.sha256(dump_bytes).hexdigest(),
        "manifest_path": man["path"],
        "platform": man["platform"],
        "probe_count": man["probe_count"],
        "needle_count": man["count"],
        "check": res,
        "total": res["total"],
        "hit": res["hit"],
        "miss": res["miss"],
        "rate": res["rate"],
        "threshold": float(threshold),
        "verdict": verdict(res, threshold),
        "ex5_body_trust": "ex5 只取 size 与 sha256 记账，未解析体内部",
        "note": "不接受字节/哈希相等当验收：同一源码重复编译的字节与大小都会变。",
        "manifest_warnings": man["warnings"],
    }


# ============================================================
# 自检
# ============================================================


def _selftest():
    """跑 7 项自检（6 项硬性 + 1 项真实文件冒烟），全过返回 True。"""
    results = []

    def record(status, label, detail=""):
        results.append((status, label, detail))
        line = "[%s] %s" % (status, label)
        if detail:
            line += " — " + detail
        print(line)

    # ---- 1. load_manifest 读真实 manifest ----
    manifest_path = find_default_manifest()
    if manifest_path is None:
        record("SKIP", "1 load_manifest 真实 manifest",
               "未找到 _ex4samples/_gt/{ex5,ex4}/manifest.json，按约定跳过不失败")
        man = None
    else:
        try:
            man = load_manifest(manifest_path)
            ok = man["count"] > 5
            record("OK" if ok else "FAIL", "1 load_manifest 真实 manifest",
                   "%s → needles=%d（>5: %s），raw=%d，probe=%d，warn=%d，首条=%r"
                   % (manifest_path, man["count"], ok, man["raw_count"],
                      man["probe_count"], len(man["warnings"]),
                      man["needles"][0] if man["needles"] else None))
        except MqlGtError as exc:
            man = None
            record("FAIL", "1 load_manifest 真实 manifest", str(exc))

    # ---- 2. 合成 haystack 命中 3/5 ----
    needles = ["GT_NEEDLE_A1", "GT_NEEDLE_B2", "GT_NEEDLE_C3",
               "GT_NEEDLE_D4", "GT_NEEDLE_E5"]
    haystack = (b"HDR\x00\x01" + b"GT_NEEDLE_A1" + b"\x00"
                + "GT_NEEDLE_C3".encode("utf-16-le") + b"pad"
                + "GT_NEEDLE_E5".encode("utf-16-le") + b"\x00\x00")
    res = check(needles, haystack)
    encs = sorted({hit["encoding"] for hit in res["hits"]})
    ok2 = (res["total"] == 5 and res["hit"] == 3 and res["miss"] == 2
           and abs(res["rate"] - 0.6) < 1e-12
           and res["misses"] == ["GT_NEEDLE_B2", "GT_NEEDLE_D4"]
           and encs == ["ascii", "utf-16-le"])
    record("OK" if ok2 else "FAIL", "2 check 合成 3/5 命中",
           "total=%d hit=%d miss=%d rate=%.4f enc=%s misses=%r"
           % (res["total"], res["hit"], res["miss"], res["rate"], encs, res["misses"]))

    # ---- 3. verdict 阈值语义（0.6 → FAIL，1.0 → PASS）----
    v_fail = verdict(res)
    full = check(needles, haystack + b"GT_NEEDLE_B2" + "GT_NEEDLE_D4".encode("utf-16-le"))
    v_pass = verdict(full)
    ok3 = (v_fail.startswith("FAIL") and "0.6000" in v_fail and "0.80" in v_fail
           and "字节相等" in v_fail and "非确定性" in v_fail
           and full["rate"] == 1.0 and v_pass.startswith("PASS") and "1.0000" in v_pass)
    record("OK" if ok3 else "FAIL", "3 verdict 0.6→FAIL / 1.0→PASS",
           "FAIL=%r | PASS=%r" % (v_fail, v_pass))

    # ---- 4. 空 needles：total=0 / rate=0.0 / 不抛 ----
    empty = check([], b"anything")
    ok4 = (empty["total"] == 0 and empty["hit"] == 0 and empty["miss"] == 0
           and empty["rate"] == 0.0 and empty["hits"] == [] and empty["misses"] == [])
    record("OK" if ok4 else "FAIL", "4 空 needles 不抛",
           "total=%d hit=%d rate=%s" % (empty["total"], empty["hit"], empty["rate"]))

    # ---- 5. 空 haystack：全 miss / 不抛 ----
    dry = check(needles, b"")
    dry_str = check(needles, "")
    ok5 = (dry["total"] == 5 and dry["hit"] == 0 and dry["miss"] == 5
           and dry["rate"] == 0.0 and dry["misses"] == needles
           and dry_str["miss"] == 5)
    record("OK" if ok5 else "FAIL", "5 空 haystack 全 miss 不抛",
           "bytes: miss=%d rate=%s | str: miss=%d"
           % (dry["miss"], dry["rate"], dry_str["miss"]))

    # ---- 6. docstring 必须非空（防 `"""…""" % x` 丢 docstring）----
    missing = []
    for name in __all__:
        obj = globals().get(name)
        if callable(obj) and not (getattr(obj, "__doc__", None) or "").strip():
            missing.append(name)
    ok6 = not missing
    record("OK" if ok6 else "FAIL", "6 公开对象 docstring 非空",
           "缺失: %s" % missing if missing else "全部 callable 公开对象都有 docstring")

    # ---- 7. compare_files 真实文件冒烟（结构断言，rate 不参与判定）----
    if man is None:
        record("SKIP", "7 compare_files 冒烟", "无真实 manifest，跳过")
    else:
        ex5 = Path(manifest_path).parent / "probe_a.ex5"
        if not ex5.is_file():
            record("SKIP", "7 compare_files 冒烟", "缺 %s，跳过" % ex5)
        else:
            try:
                rep = compare_files(ex5, ex5, manifest_path)
                ok7 = (isinstance(rep, dict)
                       and 0.0 <= rep["rate"] <= 1.0
                       and rep["check"]["total"] == rep["needle_count"]
                       and rep["verdict"][:4] in ("PASS", "FAIL")
                       and len(rep["ex5_sha256"]) == 64)
                record("OK" if ok7 else "FAIL", "7 compare_files 冒烟",
                       "needle=%d，文件体命中率=%.4f（GT 事实：文件体近乎零明文），verdict=%s"
                       % (rep["needle_count"], rep["rate"], rep["verdict"].split(" · ")[0]))
            except MqlGtError as exc:
                record("FAIL", "7 compare_files 冒烟", str(exc))

    n_ok = sum(1 for status, _, _ in results if status == "OK")
    n_fail = sum(1 for status, _, _ in results if status == "FAIL")
    n_skip = sum(1 for status, _, _ in results if status == "SKIP")
    print("自检 %d 项：OK %d / FAIL %d / SKIP %d" % (len(results), n_ok, n_fail, n_skip))
    return n_fail == 0


if __name__ == "__main__":
    import sys

    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass
    sys.exit(0 if _selftest() else 1)