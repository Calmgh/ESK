# ============================================================
#  ESK  ·  Calmgh06
#  Electronic Software Kit  |  MQL4/MQL5 (EX4/EX5) 取证
# ============================================================

"""MQL 风格「源码骨架」输出 —— 只把已确证的信息排成文件轮廓（纯标准库）。

本模块做什么
------------
把上游专科模块（``mql_header`` / ``mql_pool`` / ``mql_resource`` / ``mql_imports``）
**实测产出**的 findings 组织成一份 MQL 风格（``.mq5`` / ``.mq4``）的**文件骨架**：

* 头注释块：声明这是骨架、列出生成依据、列出缺什么
* ``#property`` 段：描述 / 链接 / 版本号（有就写，没有就注释说明「未取到」）
* 资源与依赖：``// #resource "..."`` 与 ``// iCustom(...)`` 的**注释行**
* 常量区：运行时串池里形如标识符 / 路径 / URL 的串，写成注释常量并稳定编号
* 代码区：``OnInit`` / ``OnTick`` / ``OnStart`` 三个空壳 + 显式 ``TODO``
* 结尾：不可达声明（VM 字节码不存在 / 符号表不存在 / JIT）并给依据编号

本模块**不做什么**（这一节比上一节重要）
----------------------------------------
1. **不反编译出源码**。metaeditor 装入即 JIT 成原生 x64，源码级符号与类型信息在
   编译后不存在（见 ``docs/MQL_FINDINGS.md`` E7 / F11）。生成器写出「可读 MQ5 源码」
   属于不可交付项，本模块不假装能做。
2. **不伪造任何可执行语句**。骨架里的 ``OnInit`` / ``OnTick`` / ``OnStart`` 只有函数
   签名与空函数体，体内是注释形式的 ``TODO``。输出里不会出现可执行的赋值、调用、
   声明——连 ``void x(){}`` 这种「看着合法」的空定义都不写，避免被误当成还原结果。
3. **不猜函数名 / 变量名 / 参数表 / 枚举值**。骨架里所有「本该由反编译给出」的东西
   一律留空或留注释。
4. **不做控制流重建**：不生成 ``if`` / ``for`` / ``while`` 结构，不推测基本块顺序——
   没有字节码（E1）就没有可重建的对象。
5. **不追加磁盘上没有的证据**。字符串只取 ``pool.texts``（运行期池），资源名只取
   ``resource.names``，导入只取 ``imports.imports``；取不到的项如实记为缺失。

骨架的合法性
------------
MQL4/MQL5 源码里 ``//`` 是行注释，所以骨架的**全部**内容都是注释行。这样做是有意的：
一份「只有注释」的文件在任何 MQL 编译器/编辑器里都能当占位文件打开，而不会让人误以为
它是某个 EA 的真实源码。需要真正的可编译外壳时，请人工在空壳位置补实现。

输入约定（只消费，不重造）
--------------------------
``findings`` 由上游聚合层给出，本模块只读这四个键::

    {
      "header":   {"kind", "program_type", "build", "description", "link",
                   "program_version", "codepage"},
      "pool":     {"texts": [...]},                 # 运行时取到的解码串（可空）
      "resource": {"records": [{"name", "type_name", "size"}], "names": [...]},
      "imports":  {"imports": [...]},               # 静态导入名（多半为空）
    }

缺节、缺键、类型不对、内容为空都**不算错误**：一律进 ``missing``，骨架照出。
真正会抛 :class:`MqlEmitError` 的只有三种调用方错误（见下）。

公共 API
--------
* ``basis(findings)``            —— 逐项报告「基于什么 / 缺什么」
* ``emit_skeleton(findings, style="mq5")`` —— 出骨架文本
* ``emit_report(findings)``      —— 出结构化自述（字数 / 节 / 缺失 / 诚实说明）
* ``refs()``                     —— 本模块引用的依据编号（A1–F11）
* ``MqlEmitError(ValueError)``   —— 调用方错误：findings 非 dict / style 非法 / style 非法

编号稳定性
----------
常量区编号是 ``S_`` + **内容哈希前 8 位**（内容寻址），另附 ``T_nnn`` 记录该串在池里的
首次出现序号。据此：

* 同一输入两次调用，输出逐字节相同；
* 输入里追加/删除**任何**其它串，某条串的 ``S_`` 编号都不变（所以两版骨架 diff 起来
  只显示「新增/删除的那几行」）；
* 只依赖 ``hashlib.sha256``（stdlib），跨进程、跨机器一致。

早期版本用的是「按 (长度, 内容) 排序后的位置」当编号，插入一条更长的串会把后面所有
编号推开；已弃用，理由写在 ``_const_table`` 的 docstring 里。
"""

from __future__ import annotations

import hashlib
import re

__all__ = [
    "STYLES",
    "BASIS_ITEMS",
    "REF_ITEMS",
    "DEFAULT_IMPORT_WRAPPER",
    "MqlEmitError",
    "basis",
    "emit_skeleton",
    "emit_report",
    "refs",
]

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------
STYLES = ("mq5", "mq4")

#: ``basis()`` 的固定条目顺序（不可变，缺项也占位——缺项必须显式列出）
BASIS_ITEMS = (
    "header", "program_identity", "pool", "resource", "imports", "bytecode", "symbols",
)

#: 依据编号（与 docs/MQL_FINDINGS.md 对齐）；只在骨架结尾与 basis 里引用，不另造编号
REF_ITEMS = (
    ("A1", "魔数/类型字节：EX- (EX4) / EX5 (EX5)，0x03 字节 = 程序类型 01/02/04"),
    ("A3", "u16@0x06 = 编译器 build"),
    ("A4", "u32@0x10 = 编译机 ANSI 代码页，与源文件编码无关"),
    ("A7", "0xA8/0x1A8/0x2A8 = 描述/链接/程序版本号，UTF-16LE，槽 256/256/48"),
    ("A8", "0x20 起 16B = 源码+文件名哈希（位置强、构成推断）"),
    ("A9", "0x80..0xA0 = 每次编译重新生成的 32B 随机盐"),
    ("A10", "0xA0 起 4B = Unix 编译时间戳"),
    ("A5", "属性区止于 0x2D8，载荷起点固定 0x2E8"),
    ("D1", "脚本型 EX5 装入后串池以明文驻留私有堆（GT 4/4，独立复现 5 次）"),
    ("D3", "商业 EA 串池同样驻留（936 条记录 / 8 池 / 509 条 distinct）"),
    ("D4", "同进程内可见 405,504 B 原生 x64 代码镜像（熵 6.10）"),
    ("B4", "同源重复编译体互不相同：99 次 → 99 个唯一 sha256"),
    ("B7", "体不是 ECB、无固定周期、不是标准压缩容器"),
    ("C4", "序列化/白化/压缩的机器码不在磁盘明文里"),
    ("E1", "装入产物是原生 x64 模块，不是 VM 字节码"),
    ("E6", "opcode 真名 0 条——目标物不存在"),
    ("E7", "还原可读 MQ5 源码不可达：装入即 JIT，符号与类型信息编译后不存在"),
    ("F10", "不可交付：VM 字节码 / opcode 表"),
    ("F11", "不可交付：可读 MQ5 源码"),
)

#: 资源 → ``iCustom`` 的写法模板。真实参数表不可知，这里只用占位符。
DEFAULT_IMPORT_WRAPPER = 'iCustom(NULL, 0, "{name}", 0)'

#: 池串判定：标识符 / 路径 / URL / 资源文件
_TEXT_RE = {
    "identifier": re.compile(r"^[A-Za-z_][A-Za-z0-9_]{1,63}$"),   # 至少 2 字符
    "path": re.compile(r"^[A-Za-z0-9_\-\.\\/:]{3,260}$"),
    "url": re.compile(r"^https?://[A-Za-z0-9\-\._~:/?#\[\]@!$&'()*+,;=%]{3,300}$"),
    "resfile": re.compile(r"^[A-Za-z0-9_\\/\.\- ]{1,260}\.(ex5|ex4|mq5|mq4|dll|bmp|png|ico|wav|dat|csv|set|ini)$",
                          re.IGNORECASE),
}

#: 标识符收录下限：短于它的串当噪声（与压缩噪声不可区分），不收进常量区
_MIN_IDENT_LEN = 4

#: 骨架结束语（不可达声明）——自检第 5 项断言这三个词都在
_UNREACHABLE_WORDS = ("骨架", "不可达", "JIT")


class MqlEmitError(ValueError):
    """调用方错误。**缺数据不是错误**——缺数据进 ``missing``，骨架照出。"""


# ---------------------------------------------------------------------------
# 小工具
# ---------------------------------------------------------------------------
def _as_findings(findings):
    if not isinstance(findings, dict):
        raise MqlEmitError("findings 必须是 dict（收到 %s）" % type(findings).__name__)
    return findings


def _section(findings, key):
    """取一节；不是 dict 就当空 dict（缺节不算错）。"""
    sec = findings.get(key)
    return sec if isinstance(sec, dict) else {}


def _str_list(value):
    """把任意值收敛成「非空字符串列表」（保序、不去重——去重由调用方决定）。"""
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, (list, tuple)):
        return []
    out = []
    for x in value:
        if isinstance(x, str) and x.strip():
            out.append(x)
    return out


def _txt(value):
    """取单个字符串字段；None / 非字符串 / 空白 → None。"""
    if isinstance(value, str) and value.strip():
        return value
    return None


def _num(value):
    """取单个数值字段；bool 不算数。"""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    return None


def _q(text):
    """放进 ``"..."`` 里的安全形式：只转义反斜杠与双引号，其余原样（中文不转义）。"""
    return text.replace("\\", "\\\\").replace('"', '\\"')


def _clip(text, limit=120):
    """注释行里的长串截断，保留可读性。"""
    if len(text) <= limit:
        return text
    return text[:limit] + "…(%d 字符)" % len(text)


# ---------------------------------------------------------------------------
# basis：先报告「基于什么 / 缺什么」
# ---------------------------------------------------------------------------
def basis(findings):
    """逐项报告骨架的证据基础。

    :param findings: 上游 ``examine()["findings"]`` 或任何同形状 dict
    :returns: ``{"items": {what: {what, present, count, note}}, "present_count",
                "missing_count", "missing": [what, ...], "order": [...]}``
    :raises MqlEmitError: ``findings`` 不是 dict

    ``items`` 固定 7 项（见 :data:`BASIS_ITEMS`），**缺项也占位**——读报告的人必须能
    一眼看到「哪些是骨架里没有的」，而不是看到一个「只剩有数据的项」的漂亮清单。
    """
    findings = _as_findings(findings)

    header = _section(findings, "header")
    pool = _section(findings, "pool")
    resource = _section(findings, "resource")
    imports = _section(findings, "imports")

    description = _txt(header.get("description"))
    link = _txt(header.get("link"))
    version = _txt(header.get("program_version"))
    kind = _txt(header.get("kind"))
    ptype = _txt(header.get("program_type"))
    build = _num(header.get("build"))
    codepage = _num(header.get("codepage"))

    texts = _str_list(pool.get("texts"))
    names = _str_list(resource.get("names"))
    records = resource.get("records")
    records = records if isinstance(records, (list, tuple)) else []
    import_names = _str_list(imports.get("imports"))

    items = {}

    # 1) header —— 属性区元数据
    hdr_present = bool([x for x in (description, link, version, kind, ptype) if x])
    items["header"] = {
        "what": "header（属性区元数据：description / link / program_version）",
        "present": hdr_present,
        "count": sum(1 for x in (description, link, version) if x),
        "note": ("description/link/program_version 取自 A7 的 UTF-16LE 槽位（0xA8/0x1A8/0x2A8）；"
                 "缺哪个就在 #property 段里注释说明「未取到」，不猜"
                 if hdr_present else
                 "未取到任何属性区字段：头槽可能是空串、非 ASCII 码点（mql_header 返回 None）"
                 "或此文件不是 EX4/EX5 —— #property 段将全部以注释形式说明缺失"),
    }

    # 2) program_identity —— 能对上的「这是谁编的」
    ident = []
    if kind:
        ident.append("kind=%s" % kind)
    if ptype:
        ident.append("报出的程序类型=%s（为字符串，仅转述，未用 A1 的类型字节独立核对）" % ptype)
    if build is not None:
        ident.append("build=%d" % build)
    if codepage is not None:
        ident.append("codepage=%d（A4：编译机 ANSI 代码页，不能当源文件编码）" % codepage)
    items["program_identity"] = {
        "what": "program_identity（kind / 程序类型 / build / 编译机代码页）",
        "present": bool(ident),
        "count": len(ident),
        "note": ("；".join(ident) if ident else
                 "未取到 kind/build/codepage：无法声明这份骨架对应哪个编译器产物"),
    }

    # 3) pool —— 运行期串池（唯一能给出「代码里有什么字面量」的来源）
    if texts:
        pool_note = ("%d 条去重串来自运行期池（D1/D3）；骨架常量区只收录形如标识符/路径/URL"
                     "的项，其余进跳过计数；字面量的**用法**（出现在哪条语句）无从得知"
                     % len(texts))
    else:
        pool_note = ("未取到运行时池：代码里的字面量无法还原。"
                     "池是内存驻留结构（D1/D3），静态面取不到；本骨架的常量区将为空")
    items["pool"] = {
        "what": "pool（运行时串池 texts）",
        "present": bool(texts),
        "count": len(texts),
        "note": pool_note,
    }

    # 4) resource —— 资源清单
    if names or records:
        items["resource"] = {
            "what": "resource（资源表 names / records）",
            "present": True,
            "count": len(names) if names else len(records),
            "note": ("来自 156 B 定长资源表（明文名，A5 载荷起点 0x2E8）；"
                     "载荷本体是密文（熵 ~8），本骨架只声明名字，不展开内容"),
        }
    else:
        items["resource"] = {
            "what": "resource（资源表 names / records）",
            "present": False,
            "count": 0,
            "note": "未发现资源表：// #resource 段将为空（本文件可能确实无资源，或资源表未被识别）",
        }

    # 5) imports —— 静态导入名
    if import_names:
        items["imports"] = {
            "what": "imports（静态导入名）",
            "present": True,
            "count": len(import_names),
            "note": ("导入名取自资源表 type=4 记录；MQL 内置 API 名在 EX4/EX5 里不是明文"
                     "（mql_header 的实测反证），所以清单只可能不完整"),
        }
    else:
        items["imports"] = {
            "what": "imports（静态导入名）",
            "present": False,
            "count": 0,
            "note": ("未取到导入名：MQL 内置 API 在文件里不是明文（实测命中 0 次），"
                     "静态导入清单为空是**预期**结果，不是解析失败"),
        }

    # 6) bytecode —— 负数项，永远 present=False
    items["bytecode"] = {
        "what": "bytecode（可读的 VM 指令流）",
        "present": False,
        "count": 0,
        "note": ("不存在：装入即编译成原生 x64（E1），opcode 真名 0 条（E6），"
                 "不交付 VM 字节码/opcode 表（F10）——骨架的代码区因此只能是空壳"),
    }

    # 7) symbols —— 负数项，永远 present=False
    items["symbols"] = {
        "what": "symbols（函数名 / 变量名 / 类型信息 / 参数表）",
        "present": False,
        "count": 0,
        "note": ("不存在：符号表 JIT 后不留存（E7），可读 MQ5 源码不可交付（F11）——"
                 "骨架不猜任何标识符"),
    }

    missing = [k for k in BASIS_ITEMS if not items[k]["present"]]
    return {
        "items": items,
        "order": list(BASIS_ITEMS),
        "present_count": len(BASIS_ITEMS) - len(missing),
        "missing_count": len(missing),
        "missing": missing,
    }


# ---------------------------------------------------------------------------
# 常量区：池串 → 注释常量（编号只由内容决定）
# ---------------------------------------------------------------------------
def _classify(text):
    """池串归类；不像标识符/路径/URL/资源文件的返回 None（噪声丢弃）。

    ``abc`` 这类 3 字母的短串**不**当标识符：在 MQL 池里它与压缩噪声不可区分，
    收进常量区只会让人觉得「还原出了变量名」。
    """
    t = text.strip()
    if not t:
        return None
    if _TEXT_RE["url"].match(t):
        return "url"
    if _TEXT_RE["resfile"].match(t):
        return "resfile"
    # 路径：必须带分隔符，否则退回标识符判定
    if ("\\" in t or "/" in t) and _TEXT_RE["path"].match(t) and not t.startswith(("http://", "https://")):
        return "path"
    if len(t) >= _MIN_IDENT_LEN and _TEXT_RE["identifier"].match(t):
        return "identifier"
    return None


def _const_table(texts):
    """返回 ``(rows, skipped)``。

    ``rows`` 是 ``[{"id", "text", "kind", "anchor"}, ...]``：

    * ``id`` = ``S_`` + 内容哈希前 8 位（**内容寻址**，见下）
    * ``anchor`` = ``T_`` + 首次出现序号（回溯池顺序用）

    编号为什么这么算
    ----------------
    排序编号解决不了「序列稳定性」：插入一条更长的串会把后面所有串的位置推开，
    ``S_002`` 就换了主人——那份「骨架」与上一版 diff 起来全红，diff 一乱，读者就
    不再逐行核对，误读的概率反而上升。所以编号取内容哈希：同一串永远是同一个
    ``S_`` 编号，输入增删**任何**其它串都不会改动它；显示顺序仍按
    ``(长度降序, 内容)``，长得像 URL 的排在前面，便于阅读。哈希碰撞在这里是可以
    接受的（4 字节 = 43 亿个槽对几百条串），真撞上也只会让两条串共用编号——可见、
    可发现，而不是静默错位；``anchor`` 用来在池顺序里把两条分开。
    """
    uniq = []
    seen = set()
    for t in texts:
        s = t.strip()
        if s and s not in seen:
            seen.add(s)
            uniq.append(s)

    picked = []
    skipped = 0
    for idx, s in enumerate(uniq):
        kind = _classify(s)
        if kind is None:
            skipped += 1
        else:
            picked.append((s, kind, idx))

    picked.sort(key=lambda p: (-len(p[0]), p[0]))

    rows = []
    used = {}
    for s, k, idx in picked:
        sid = _content_id(s)
        if sid in used and used[sid] != s:
            # 碰撞：把较晚的那条加后缀，宁可难看也不静默共用编号
            n = 2
            while ("%s_%d" % (sid, n)) in used:
                n += 1
            sid = "%s_%d" % (sid, n)
        used[sid] = s
        rows.append({"id": sid, "text": s, "kind": k, "anchor": "T_%03d" % (idx + 1)})
    return rows, skipped


def _content_id(text):
    """``S_`` + sha256(utf-8) 前 8 位 HEX 大写（内容寻址，跨运行稳定）。"""
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()[:8].upper()
    return "S_" + digest


# ---------------------------------------------------------------------------
# 骨架输出
# ---------------------------------------------------------------------------
def _header_block(findings, b, style):
    """1) 头注释块：说明这是骨架 + 依据 + 缺失项。"""
    header = _section(findings, "header")
    items = b["items"]
    out = []
    add = out.append

    add("// " + "=" * 76)
    add("//  MQL 风格源码骨架（skeleton）—— style=%s" % style)
    add("// " + "=" * 76)
    add("//")
    add("//  【本文件是骨架，不是反编译输出】")
    add("//  它是把已确证的元数据排成 MQL 风格文件轮廓的**占位物**，")
    add("//  通篇只含注释：没有一行可执行语句，也不能代表任何程序的真实源码。")
    add("//")
    add("//  为什么不能给出真实源码（依据编号见文末）：")
    add("//    E7  还原可读 MQ5 源码不可达：metaeditor 装入即 JIT，符号与类型信息编译后不存在")
    add("//    F11 不可交付项：可读 MQ5 源码")
    add("//    E1  装入产物是原生 x64 模块，不存在一层待解释的 VM 字节码")
    add("//")
    add("//  生成依据（本次实际取到的部分）：")
    if items["header"]["present"]:
        add("//    header      描述/链接/版本号 %d/3 项" % items["header"]["count"])
    else:
        add("//    header      未取到")
    add("//    identity    %s" % ("有：%d 项" % items["program_identity"]["count"]
                                if items["program_identity"]["present"] else "未取到"))
    add("//    pool        %d 条（运行期串池，D1/D3）" % items["pool"]["count"]
        if items["pool"]["present"] else "//    pool        未取到")
    add("//    resource    %d 项（资源表明文名）" % items["resource"]["count"]
        if items["resource"]["present"] else "//    resource    未取到")
    add("//    imports     %d 项（静态导入名）" % items["imports"]["count"]
        if items["imports"]["present"] else "//    imports     未取到")
    add("//")
    add("//  缺失项（骨架里没有这些东西，原因逐条如下）：")
    if not b["missing"]:
        add("//    （无：本输入的 7 项基础里没有缺项——但注意 bytecode/symbols 始终为缺失，"
            "见下一行）")
    for key in b["missing"]:
        item = items[key]
        add("//    [缺] %s —— %s" % (key, item["note"]))
    add("//")
    add("//  不做的四件事：不伪造可执行语句；不猜函数名/变量名；不做控制流重建；")
    add("//  不把磁盘上取不到的东西写成「已还原」。")
    add("//")
    kind = _txt(header.get("kind"))
    if kind:
        add("//  源文件类型：%s" % kind)
    return out


def _property_block(findings):
    """2) ``#property`` 段：有则写，无则注释说明。"""
    header = _section(findings, "header")
    out = []
    add = out.append
    add("")
    add("// " + "-" * 76)
    add("//  2) #property 段 —— 取自 A7 的三个 UTF-16LE 槽位（0xA8 / 0x1A8 / 0x2A8）")
    add("//     形态照 MQL 惯例，但整段注释掉：见段末说明。")
    add("// " + "-" * 76)

    mapping = (
        ("description", header.get("description"), "#property description"),
        ("link", header.get("link"), "#property link"),
        ("program_version", header.get("program_version"), "#property version"),
    )
    written = []
    for key, raw, prop in mapping:
        val = _txt(raw)
        if val is None:
            add("// %s \"\" —— 未取到（%s 槽为空 / 非 ASCII 码点 / 非 EX 文件）" % (prop, key))
            continue
        written.append(key)
        if key == "link":
            add("// %s \"%s\"       // A7：链接槽整串，原样转述，未做 URL 规范化" % (prop, _q(val)))
        elif key == "program_version":
            add("// %s \"%s\"            // A7：程序版本号槽（如 \"1.00\"）" % (prop, _q(val)))
        else:
            add("// %s \"%s\"    // A7：描述/版权槽，原样转述" % (prop, _q(_clip(val, 100))))

    if written:
        add("// 以上三行刻意**注释掉**：写成真的 #property 会让这份骨架在 MQL 编辑器里")
        add("// 冒充一个「有作者、有链接、有版本」的真实程序，而我们对程序行为一无所知。")
        add("// 这三行只是对属性区字节的转述；版本号/链接由编译者填写，与行为无关，")
        add("// 不可当作版本比对或作者认定的依据。")
    return out


def _resource_block(findings):
    """3) 资源 / 依赖：全部写成注释行，避免伪造可执行声明。"""
    resource = _section(findings, "resource")
    imports = _section(findings, "imports")
    names = _str_list(resource.get("names"))
    records = resource.get("records")
    records = records if isinstance(records, (list, tuple)) else []
    import_names = _str_list(imports.get("imports"))

    out = []
    add = out.append
    add("")
    add("// " + "-" * 76)
    add("//  3) 资源 / 依赖声明（一律注释行：真写成 #resource / iCustom 就是伪造可执行声明）")
    add("// " + "-" * 76)

    # 3a) 资源名
    if names:
        add("// 资源表明文名 %d 项（156 B 定长记录，名字槽 @+0/128 字节，UTF-16LE）：" % len(names))
        sized = []
        for rec in records:
            if not isinstance(rec, dict):
                continue
            nm = _txt(rec.get("name"))
            if nm is None:
                continue
            sized.append((nm, _num(rec.get("size")), _txt(rec.get("type_name"))))
        size_map = {nm: (sz, tn) for nm, sz, tn in sized}
        for i, nm in enumerate(names, 1):
            sz, tn = size_map.get(nm, (None, None))
            extra = []
            if sz is not None:
                extra.append("size=%d" % sz)
            if tn:
                extra.append("type=%s" % tn)
            tail = ("    // " + " ".join(extra)) if extra else ""
            add("// #resource \"%s\"%s" % (_q(nm), tail))
    elif records:
        add("// 未提供 names，但 records 有 %d 条：只列名字，不推断类型" % len(records))
        for i, rec in enumerate(records, 1):
            nm = _txt(rec.get("name")) if isinstance(rec, dict) else None
            if nm:
                add("// #resource \"%s\"" % _q(nm))
    else:
        add("// 未取到资源：本骨架不写任何 #resource 行 —— 空与「没有资源」在证据上不可区分。")

    # 3b) 依赖
    add("//")
    if import_names:
        add("// 静态导入名 %d 项（资源表 type=4 记录；MQL 内置 API 不以明文存在，故必然不完整）："
            % len(import_names))
        for nm in import_names:
            add("// iCustom 占位：%s" % DEFAULT_IMPORT_WRAPPER.format(name=_q(nm)))
    else:
        add("// 未取到静态导入名：不写任何 iCustom(...) 行。")
        add("// 原因不是解析失败，而是实测结论——OrderSend/WebRequest/MetaTrader/MQL5 等明文串")
        add("// 在 40 个真实文件里命中 0 次，导入名被压缩/混淆掉了。")
    return out


def _const_block(rows, skipped):
    """4) 常量区：形如标识符 / 路径 / URL 的池串，编号稳定可回溯。"""
    out = []
    add = out.append
    add("")
    add("// " + "-" * 76)
    add("//  4) 常量区 —— 池串里的标识符/路径/URL，写成注释常量")
    add("//     编号 = S_ + 内容哈希前 8 位：同一串永远同一编号，增删别的串不会改动它；")
    add("//     T_nnn = 该串在池里的首次出现序号（回溯池记录用）；显示按长度降序。")
    add("// " + "-" * 76)
    if not rows:
        add("// 未取到符合形状的池串：常量区为空（未取到运行时池 ≠ 代码里没有字面量）。")
        if skipped:
            add("// （另有 %d 条串因形状不符被跳过——见 emit_report().honest_notes）" % skipped)
        return out

    add("// 共 %d 条可收录；另有 %d 条因形状不符被跳过。" % (len(rows), skipped))
    for r in rows:
        add("// const string %s = \"%s\";    // %s  %s"
            % (r["id"], _q(_clip(r["text"], 160)), r["kind"], r["anchor"]))
    add("// 注意：这里只记录「串本身」，不表示它出现在哪条语句、传给了谁 ——")
    add("//       用法信息在 JIT 后的镜像里，没有源码级对应（E7）。")
    return out


def _code_block(style):
    """5) 代码区：三个空壳 + TODO。空壳体内只有注释，不留可执行语句。"""
    out = []
    add = out.append
    add("")
    add("// " + "-" * 76)
    add("//  5) 代码区 —— 三个入口空壳。函数体为空，原因是逻辑未还原，不是「逻辑是空的」")
    add("// " + "-" * 76)
    entries = (
        ("OnInit", "初始化：参数读取、指标/对象创建、首次校验"),
        ("OnTick", "每笔行情到达时的主逻辑（EA/指标型）"),
        ("OnStart", "脚本型入口，只跑一次"),
    )
    for name, purpose in entries:
        add("//")
        add("// %s —— 常见用途：%s" % (name, purpose))
        add("// %s()" % name)
        add("// {")
        add("//     // TODO: 逻辑未还原（原因：E7 装入即 JIT，符号表与类型信息不存在；"
            "E1 无 VM 字节码可解释）")
        add("//     // TODO: 参数表未知（不猜入参/返回类型）")
        add("//     // TODO: 分支与循环未知（不做控制流重建）")
        add("//     return 0;   // 占位返回值也不写真代码：此处仅为可读提示，取消注释前请先补实现")
        add("// }")
    add("//")
    add("// 三个入口只是「风格上的」入口名：%s 模板里必有它们，"
        "但本程序是否真的实现了这些入口无法从骨架判断。"
        % ("MQ5" if style == "mq5" else "MQ4"))
    return out


def _tail_block(b):
    """6) 结尾：不可达声明 + 依据编号。"""
    out = []
    add = out.append
    add("")
    add("// " + "=" * 76)
    add("//  6) 不可达声明（本骨架到此为止，以下内容在本文件中永远为空）")
    add("// " + "=" * 76)
    add("//")
    add("//  1. VM 字节码不存在：build 6361 装入时直接编译成原生 x64 模块")
    add("//     （4 KiB 代码页 + ~60 KiB 常量/UNWIND 段，页属性 EXECUTE_READ），")
    add("//     不存在一层待解释的中间字节码。依据：E1、E6；不可交付项：F10。")
    add("//  2. 符号表不存在：编译后函数名/变量名/类型信息不留存，故「还原可读源码」")
    add("//     不可达 —— 这也是本文件只能是骨架的**根本原因**。依据：E7、F11。")
    add("//  3. 装入即 JIT：metaeditor 在装入时把程序编译为原生代码，磁盘上的体是")
    add("//     『压缩 + 逐文件盐白化』的结果（B4/B7/C4），没有任何「源码」可解。")
    add("//")
    add("//  缺失项复核（与文件头一致）：%s"
        % ("、".join(b["missing"]) if b["missing"] else "无"))
    add("//")
    add("//  依据索引（编号对齐 docs/MQL_FINDINGS.md，本模块只引用不新造）：")
    for code, desc in REF_ITEMS:
        add("//    %-4s %s" % (code, desc))
    add("//")
    add("//  —— 骨架结束。若需要可编译的 EA，请从源码开始，而不是从本文件开始。")
    add("// " + "=" * 76)
    return out


def emit_skeleton(findings, style="mq5"):
    """输出 MQL 风格骨架文本。

    :param findings: 上游 findings（缺节/缺键都行，不会抛）
    :param style: ``"mq5"``（默认）或 ``"mq4"``，影响入口说明与 #property 口味
    :returns: 骨架全文（``\\n`` 连接、以换行结尾）
    :raises MqlEmitError: findings 非 dict，或 style 不在 :data:`STYLES`

    六段固定结构：头注释块 / #property / 资源与依赖 / 常量区 / 代码空壳 / 不可达声明。
    """
    findings = _as_findings(findings)
    if not isinstance(style, str):
        raise MqlEmitError("style 必须是字符串（mq5 / mq4）")
    style = style.strip().lower()
    if style not in STYLES:
        raise MqlEmitError("未知 style %r，可选：%s" % (style, ", ".join(STYLES)))

    b = basis(findings)
    texts = _str_list(_section(findings, "pool").get("texts"))
    rows, skipped = _const_table(texts)

    lines = []
    lines.extend(_header_block(findings, b, style))
    lines.extend(_property_block(findings))
    lines.extend(_resource_block(findings))
    lines.extend(_const_block(rows, skipped))
    lines.extend(_code_block(style))
    lines.extend(_tail_block(b))
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# emit_report：结构化自述
# ---------------------------------------------------------------------------
def emit_report(findings):
    """出骨架的结构化自述。

    :returns: ``{"skeleton_chars": int, "sections": [...], "missing": [...],
                 "honest_notes": [...], "basis": {...}, "counts": {...},
                 "style": str}``
    :raises MqlEmitError: ``findings`` 不是 dict

    ``skeleton_chars`` 按 ``emit_skeleton(findings)`` 的默认 style 计算——它就是
    「别人拿到手会看到多大的文件」，用字符数而非字节数，避免 UTF-8 中文造成的误读。
    """
    findings = _as_findings(findings)
    b = basis(findings)
    text = emit_skeleton(findings, "mq5")

    sections = []
    for name in ("header_block", "property", "resource", "constants", "code", "unreachable"):
        sections.append(name)
    # 段序与 emit_skeleton 一致；再加一行「各段行数」给报告用
    line_counts = _section_line_counts(text)

    texts = _str_list(_section(findings, "pool").get("texts"))
    rows, skipped = _const_table(texts)

    notes = []
    if not b["items"]["pool"]["present"]:
        notes.append("未取到运行时池：代码里的字面量无法还原，常量区为空（D1/D3：池是内存驻留结构）。")
    else:
        notes.append("池串共 %d 条，收录 %d 条（标识符/路径/URL），%d 条因形状不符跳过；"
                     "串的**用法**不可知（E7）。" % (len(texts), len(rows), skipped))
    if not b["items"]["resource"]["present"]:
        notes.append("未取到资源：不写任何 #resource 行——「没有资源」与「没识别到」在证据上不可区分。")
    if not b["items"]["imports"]["present"]:
        notes.append("未取到导入名：这是实测预期（内置 API 名在文件里命中 0 次），不是解析失败。")
    if not b["items"]["header"]["present"]:
        notes.append("未取到属性区字段：#property 段全部改成注释说明「未取到」，一个字都没猜。")
    notes.append("bytecode / symbols 恒为缺失项：JIT 后不存在（E1/E6/E7），与输入好坏无关。")
    notes.append("骨架全文是注释：不产生可执行语句、不猜标识符、不做控制流重建。")
    notes.append("常量编号 S_xxx 取内容哈希前 8 位（内容寻址）：同串永远同号，增删别的串"
                 "不改动它；显示顺序按 (长度降序, 内容)，与输入顺序无关。")

    return {
        "skeleton_chars": len(text),
        "style": "mq5",
        "sections": sections,
        "section_line_counts": line_counts,
        "missing": list(b["missing"]),
        "honest_notes": notes,
        "basis": b,
        "counts": {
            "pool_texts": len(texts),
            "constants": len(rows),
            "constants_skipped": skipped,
            "resources": b["items"]["resource"]["count"],
            "imports": b["items"]["imports"]["count"],
        },
    }


#: 各段在骨架里的识别前缀（与 _xxx_block 的首行对齐）
_SECTION_MARKS = (
    ("header_block", "//  MQL 风格源码骨架"),
    ("property", "//  2) #property 段"),
    ("resource", "//  3) 资源 / 依赖声明"),
    ("constants", "//  4) 常量区"),
    ("code", "//  5) 代码区"),
    ("unreachable", "//  6) 不可达声明"),
)


def _section_line_counts(text):
    """按段起点切分，统计每段行数（报告用；段缺失记 0）。"""
    lines = text.split("\n")
    starts = {}
    for name, mark in _SECTION_MARKS:
        idx = None
        for i, ln in enumerate(lines):
            if ln.startswith(mark):
                idx = i
                break
        starts[name] = idx
    order = [n for n, _ in _SECTION_MARKS]
    counts = {}
    for pos, name in enumerate(order):
        idx = starts[name]
        if idx is None:
            counts[name] = 0
            continue
        end = None
        for later in order[pos + 1:]:
            if starts[later] is not None:
                end = starts[later]
                break
        if end is None:
            end = len(lines)
        counts[name] = max(0, end - idx)
    return counts


def refs():
    """本模块引用的依据编号清单（只引用，不新造）。"""
    return [{"code": c, "note": n} for c, n in REF_ITEMS]


# ---------------------------------------------------------------------------
# 自检
# ---------------------------------------------------------------------------
def _fixture_empty():
    return {}


def _fixture_header_only():
    return {
        "header": {
            "kind": "ex5", "program_type": "expert", "build": 6230,
            "description": "TL Color Flip Pro", "link": "https://www.example.com/ea",
            "program_version": "1.09", "codepage": 1252,
        },
    }


def _fixture_full():
    return {
        "header": {
            "kind": "ex4", "program_type": "expert", "build": 2425,
            "description": "中文描述 · 指标", "link": "https://example.com/中文页面",
            "program_version": "1.00", "codepage": 936,
        },
        "pool": {"texts": [
            "Indicators\\X.ex5",
            "https://example.com/api/v1/quote",
            "TradeConfirmDialog",
            "????",                      # 形状不符：跳过
            "   ",                       # 空白：跳过
            "abc",                       # 太短：跳过（标识符要求 >=2 位）
        ]},
        "resource": {
            "records": [
                {"name": "cfp_logo.bmp", "type_name": "bmp_resource", "size": 3350},
                {"name": "中文资源.bmp", "type_name": "bmp_resource", "size": 2000},
            ],
            "names": ["cfp_logo.bmp", "中文资源.bmp"],
        },
        "imports": {"imports": []},
    }


def _selftest():
    """6 项自检，返回通过项数；失败抛 AssertionError。"""
    total = 0

    def ck(cond, label, extra=""):
        nonlocal total
        if not cond:
            raise AssertionError("FAIL: %s %s" % (label, extra))
        total += 1
        print("  [PASS] %-52s %s" % (label, extra))

    print("=" * 72)
    print(" ESK · mkit.mql_emit 自检（骨架输出，不伪造可执行语句）")
    print("=" * 72)

    # --- 1) 空 findings：仍出骨架，missing 列全，不崩 ---------------------
    print("-- 1) 空 findings")
    t0 = emit_skeleton({})
    r0 = emit_report({})
    b0 = basis({})
    ck(isinstance(t0, str) and len(t0) > 200, "空 findings 仍产出骨架", "%d 字符" % len(t0))
    ck(r0["missing"] == list(BASIS_ITEMS), "missing 列出全部 7 项", r0["missing"])
    ck(b0["present_count"] == 0 and b0["missing_count"] == 7,
       "basis 记 0 项 present / 7 项 missing")
    ck(set(b0["items"]) == set(BASIS_ITEMS), "basis.items 固定 7 键（缺项也占位）")
    ck("未取到运行时池" in t0, "空池有显式「未取到运行时池」说明")
    ck(r0["skeleton_chars"] == len(t0), "emit_report 字数 == 骨架字符数")

    # --- 2) 只给 header：#property 段在，其余记缺失 -----------------------
    print("-- 2) 只给 header")
    t1 = emit_skeleton(_fixture_header_only())
    b1 = basis(_fixture_header_only())
    ck("#property description" in t1 and "#property link" in t1
       and "#property version" in t1, "#property 段三行俱在")
    ck('"https://www.example.com/ea"' in t1, "链接原样写入")
    ck(b1["items"]["header"]["present"] is True, "header 记 present")
    for key in ("pool", "resource", "imports"):
        ck(b1["items"][key]["present"] is False and key in b1["missing"],
           "%s 记为缺失" % key)

    # --- 3) header + 3 路串 + 2 资源：条数与编号稳定 ----------------------
    print("-- 3) 常量与资源条数、编号稳定")
    fx = _fixture_full()
    t2 = emit_skeleton(fx)
    r2 = emit_report(fx)
    const_lines = [ln for ln in t2.split("\n") if ln.startswith("// const string S_")]
    res_lines = [ln for ln in t2.split("\n") if ln.startswith('// #resource "')]
    ck(len(const_lines) == 3, "常量区 3 条注释", const_lines)
    ck(len(res_lines) == 2, "资源区 2 条注释", res_lines)
    ck(r2["counts"]["constants"] == 3 and r2["counts"]["constants_skipped"] == 2,
       "报告计数：收录 3 / 跳过 2（???? 与空白）", r2["counts"])
    ck(r2["counts"]["pool_texts"] == 5, "报告计数：池串 5 条（去重后）", r2["counts"])
    t2b = emit_skeleton(_fixture_full())
    ck(t2 == t2b, "同输入两次输出逐字节一致")
    ids_a = [ln.split()[3] for ln in const_lines]
    ids_b = [ln.split()[3] for ln in t2b.split("\n")
             if ln.startswith("// const string S_")]
    ck(ids_a == ids_b, "两次输出编号完全一致", ids_a)
    ck(all(re.match(r"^S_[0-9A-F]{8}$", x) for x in ids_a),
       "编号形如 S_ + 8 位内容哈希", ids_a)
    # 换顺序输入：编号不变（内容寻址），行的先后可能变
    fx_shuf = _fixture_full()
    fx_shuf["pool"]["texts"] = list(reversed(fx_shuf["pool"]["texts"]))
    t_shuf = emit_skeleton(fx_shuf)
    ids_shuf = [ln.split()[3] for ln in t_shuf.split("\n")
                if ln.startswith("// const string S_")]
    ck(ids_shuf == ids_a, "打乱池顺序后编号集合与顺序都不变（排序键只含内容）", ids_shuf)
    # 追加一条更长的串后，旧串编号不变
    fx2 = _fixture_full()
    fx2["pool"]["texts"] = list(fx2["pool"]["texts"]) + [
        "https://example.com/a-very-long-endpoint-name"]
    t3 = emit_skeleton(fx2)

    def _map_id(text):
        out = {}
        for ln in text.split("\n"):
            if ln.startswith("// const string S_"):
                out[ln.split('"', 1)[1].rsplit('";', 1)[0]] = ln.split()[3]
        return out

    m2, m3 = _map_id(t2), _map_id(t3)
    ck(len(m3) == 4 and m2["Indicators\\\\X.ex5"] in m3.values(),
       "追加串后旧串仍在输出里", sorted(m3.values()))
    ck(all(m3.get(body) == sid for body, sid in m2.items()),
       "追加新串不改变旧串编号", m3)
    ck(m2["Indicators\\\\X.ex5"] != m3["https://example.com/a-very-long-endpoint-name"],
       "新串拿到自己的编号")

    # --- 4) 注释齐全，且无非注释的可执行语句 ------------------------------
    print("-- 4) 全是注释，不伪造可执行语句")
    for label, text in (("空输入", t0), ("仅 header", t1), ("完整输入", t2), ("追加输入", t3)):
        bad = [ln for ln in text.split("\n")
               if ln.strip() and not ln.lstrip().startswith("//")]
        ck(not bad, "%s：无任何非注释行" % label, bad[:2])
        bad2 = [ln for ln in text.split("\n")
                if ln.lstrip().startswith(("void ", "int ", "double ", "bool ", "string "))]
        ck(not bad2, "%s：无以类型关键字开头的行" % label, bad2[:2])
        ck(not any(ln.lstrip().startswith(("if ", "for ", "while ", "switch "))
                   for ln in text.split("\n")), "%s：无控制流语句行" % label)
    ck(t2.count("TODO") >= 9, "三个空壳各有 3 条 TODO", t2.count("TODO"))
    ck(t2.count("TODO: 逻辑未还原") == 3, "每个入口都注明逻辑未还原")
    ck("OnInit" in t2 and "OnTick" in t2 and "OnStart" in t2, "三个入口都出现")

    # --- 5) 三个关键词 ----------------------------------------------------
    print("-- 5) 关键词")
    for kw in _UNREACHABLE_WORDS:
        ck(kw in t2, "输出含关键词 %r" % kw)
    ck(all(kw in t0 for kw in _UNREACHABLE_WORDS), "空输入的骨架也含这三个关键词")

    # --- 6) 中文串正确写入且不被转义破坏 ---------------------------------
    print("-- 6) 中文与 Windows 路径")
    ck("中文描述 · 指标" in t2, "中文描述原样在输出里（#property 段）")
    ck("中文资源.bmp" in t2, "中文资源名原样在输出里（资源区）")
    ck("中文" in t2 and "\\u4e2d" not in t2, "中文未被 \\u 转义")
    # 常量区的 Windows 路径在引号串里必须只做一层转义，且能还原
    const_cn = [ln for ln in t2.split("\n")
                if ln.startswith("// const string S_") and "Indicators" in ln]
    ck(const_cn, "Windows 路径进了常量区", const_cn[:1])
    lit = const_cn[0].split('"', 1)[1].rsplit('";', 1)[0]
    ck(lit == "Indicators\\\\X.ex5", "引号串里只有一层反斜杠转义", lit)
    ck(lit.replace("\\\\", "\\") == "Indicators\\X.ex5", "转义后能还原成原串", lit)
    ck("\\\\\\\\" not in t2, "没有双重转义被写进文件")
    # round-trip：把注释常量里的字符串解出来应与池串一致
    import codecs  # noqa: F401  （仅证明 stdlib only，不引入第三方）
    for line in t2.split("\n"):
        if line.startswith('// #resource "'):
            raw = line.split('"', 1)[1].split('"', 1)[0]
            ck(raw.replace("\\\\", "\\") in ("cfp_logo.bmp", "中文资源.bmp"),
               "资源名可还原", raw)

    # --- 附加：MQ4 口味与错误分支 ---------------------------------------
    print("-- 附加：style 与错误分支")
    t4 = emit_skeleton(_fixture_full(), style="mq4")
    ck("style=mq4" in t4 and "MQ4 模板" in t4, "style=mq4 生效")
    for bad_args, label in (
        ((None,), "findings 非 dict"),
        (({}, "mq9"), "未知 style"),
        (({}, 5), "style 非字符串"),
    ):
        try:
            emit_skeleton(*bad_args)
            ok = False
        except MqlEmitError:
            ok = True
        ck(ok, "%s 抛 MqlEmitError" % label)
    ck(issubclass(MqlEmitError, ValueError), "MqlEmitError 继承 ValueError")
    ck(len(refs()) == len(REF_ITEMS) and refs()[0]["code"].startswith("A"),
       "refs() 给出依据编号清单")

    print("-" * 72)
    print("自检 %d 项通过" % total)
    print("-" * 72)
    return total


if __name__ == "__main__":
    import sys
    try:
        _selftest()
    except AssertionError as e:
        print("\n[FAIL] %s" % e)
        sys.exit(1)
