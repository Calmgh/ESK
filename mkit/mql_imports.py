# ============================================================
#  ESK  ·  Calmgh06
#  Electronic Software Kit  |  MQL4/MQL5 (EX4/EX5) 取证
# ============================================================
"""MQL4/MQL5 (EX4/EX5) 导入 / API 名表解析 + 危险 API 标注。

定位
----
EX4/EX5 是编译后的 MetaTrader 程序。取证或应急时，常需要从样本里
把「调用了哪些内置 API / 外部导入」这张名字清单抠出来，再判断风险。
本模块只做「名字 -> 分类/风险」的查表与一张「长度前缀字符串表」的
通用解析，不解密、不反编译、不还原文件布局。

已实现
------
* ``MQL_API``：模块级 ``dict[name -> {"category","risk","why"}]``，覆盖一批
  常见 MQL4/MQL5 内置函数名，含交易、文件、网络、系统、UI 分类与 0~3 风险。
* ``parse_table(data, off=0, count=None, len_size=4)``：解析「长度前缀字符串
  表」这种通用形态（``u32 len + bytes``，``len_size=2`` 时为 ``u16``），
  按出现顺序去重保序。
* ``flag_dangerous(names)``：单独可用的危险标注器，输入名字列表，输出
  ``[{"name","risk","why"}]``。
* ``analyze(data, **kw)``：一站式入口，返回
  ``{"imports","known","unknown_names","dangerous","risk_total","notes"}``。
  也支持直接传 ``names=[...]`` 跳过表解析（当调用方已自行解析出名字清单时）。

不实现
------
* **不解密 / 不脱壳 / 不反编译** EX4/EX5，不执行样本。
* **不定位导入表在文件里的真实偏移**：本模块不知道 EX4/EX5 的节区布局，
  要求调用方自行给出偏移（``off``）或已解析好的名字列表（``names``）。
* 不做语义分析（参数、调用点、控制流），只按名字查表。

诚实声明（重要）
----------------
``MQL_API`` 里的名字清单是**按公开文档（MQL4/MQL5 Reference）整理的常见
内置函数名**，**并非从真实样本逐字节核对出来的**。因此：

* 若样本用的是**别名 / 封装名 / SDK 自定义导入名**（例如把 WebRequest
  包一层成 ``MyHttp``），本表会**漏标**——查不到的名字只会落进
  ``unknown_names``，不会被提升为危险项。
* 风险分级是**基于函数能力的人为判断**（3=可外传数据/加载代码，
  2=落盘/发信，1=可观测/交易，0=无害工具），不是签名库结论。
* 表结构（``u32/u16 长度前缀``）同样**是推断的通用形态**，不是从
  真实 EX4/EX5 逆向确认的布局；具体样本可能前缀位宽、字节序、对齐都不同，
  需调用方按需传 ``len_size`` / ``endian``。

截断行为（parse_table）
-----------------------
当某条记录的长度字段声称的字节数超出剩余数据时：

* ``on_truncated="raise"``（默认）：抛 ``MqlImportError``（继承 ``ValueError``）。
* ``on_truncated="skip"``：停止解析，返回已解析出的名字；若传了 ``notes``
  列表，会向其中追加一条中文说明。``analyze`` 内部使用 ``skip`` 模式，
  把截断信息收进返回的 ``notes``。
"""

import struct


class MqlImportError(ValueError):
    """MQL 导入名表解析错误（继承 ValueError，便于上层统一捕获）。"""


# 合法分类（仅作提示，不强制校验）
CATEGORIES = ("交易", "文件", "网络", "系统", "UI", "其他")

# ------------------------------------------------------------------
# 内置 API 名字表
# risk: 3=可外传数据/加载代码, 2=落盘/发信, 1=可观测/交易, 0=无害工具
# 来源：按公开 MQL4/MQL5 文档整理的常见函数名，非真实样本核对（见模块 docstring）
# ------------------------------------------------------------------
MQL_API = {
    # ---- 交易（1 = 可观测/交易） ----
    "OrderSend": {"category": "交易", "risk": 1, "why": "下单，可驱动真实交易动作"},
    "OrderSendAsync": {"category": "交易", "risk": 1, "why": "异步下单，可驱动真实交易动作"},
    "OrderClose": {"category": "交易", "risk": 1, "why": "平仓，直接改变持仓"},
    "OrderModify": {"category": "交易", "risk": 1, "why": "改单/改止损止盈"},
    "OrderDelete": {"category": "交易", "risk": 1, "why": "删除挂单"},
    "OrdersTotal": {"category": "交易", "risk": 1, "why": "枚举挂单数量，交易上下文观测"},
    "OrderSelect": {"category": "交易", "risk": 1, "why": "选择订单，交易上下文观测"},
    "PositionsTotal": {"category": "交易", "risk": 1, "why": "枚举持仓数量，交易上下文观测"},
    "PositionSelect": {"category": "交易", "risk": 1, "why": "选择持仓，交易上下文观测"},

    # ---- 网络（3 = 可外传数据/加载代码） ----
    "WebRequest": {"category": "网络", "risk": 3, "why": "发起 HTTP 请求，可外传数据/回连 C2"},
    "URLDownloadToFile": {"category": "网络", "risk": 3, "why": "下载远端文件落盘，可拉取载荷"},
    "InternetOpenW": {"category": "网络", "risk": 3, "why": "WinINet 初始化，配合读取实现外传"},
    "InternetOpenUrlW": {"category": "网络", "risk": 3, "why": "打开远端 URL，可回连/外传"},
    "InternetReadFile": {"category": "网络", "risk": 3, "why": "读取网络响应体，可用于外传/拉取"},
    "WinHttpOpen": {"category": "网络", "risk": 3, "why": "WinHTTP 会话，可外传数据/回连"},

    # ---- 文件（2 = 落盘；读为 1） ----
    "FileOpen": {"category": "文件", "risk": 2, "why": "打开本地文件，可读写落盘"},
    "FileWrite": {"category": "文件", "risk": 2, "why": "写二进制文件落盘"},
    "FileWriteString": {"category": "文件", "risk": 2, "why": "写文本文件落盘"},
    "FileRead": {"category": "文件", "risk": 1, "why": "读取本地文件，可为外传准备数据"},
    "FileDelete": {"category": "文件", "risk": 2, "why": "删除本地文件，可清除痕迹"},
    "FolderCreate": {"category": "文件", "risk": 2, "why": "创建目录，为落盘铺路"},

    # ---- 发信 / 通知（2 = 发信） ----
    "SendMail": {"category": "网络", "risk": 2, "why": "发送邮件，可外发采集到的数据"},
    "SendNotification": {"category": "网络", "risk": 2, "why": "推送通知到移动端，可外发数据"},

    # ---- 系统（1 = 可观测；0 = 无害） ----
    "GlobalVariableSet": {"category": "系统", "risk": 1, "why": "写终端全局变量，跨 EA 通信/状态留存"},
    "TerminalInfoInteger": {"category": "系统", "risk": 1, "why": "探测终端环境信息"},
    "AccountInfoDouble": {"category": "系统", "risk": 1, "why": "探测账户资金信息"},
    "SymbolInfoDouble": {"category": "系统", "risk": 1, "why": "探测品种行情信息"},

    # ---- UI（0 = 无害工具） ----
    "MessageBox": {"category": "UI", "risk": 0, "why": "弹窗提示，无可外传/落盘能力"},

    # ---- 代码加载 / 原生调用（3 = 加载代码） ----
    "DllCall": {"category": "系统", "risk": 3, "why": "直接调用 DLL 导出，可执行任意原生代码"},
    "Import": {"category": "系统", "risk": 3, "why": "#import 声明外部 DLL，可加载外部代码"},
    "LoadLibraryW": {"category": "系统", "risk": 3, "why": "加载任意 DLL，可注入/执行外部代码"},
    "GetProcAddress": {"category": "系统", "risk": 3, "why": "取 DLL 导出地址，配合执行任意函数"},
    "WinExec": {"category": "系统", "risk": 3, "why": "启动外部进程，可执行任意程序"},

    # ---- Win32 文件原语（经 DLL 调用，2 = 落盘） ----
    "CreateFileW": {"category": "文件", "risk": 2, "why": "Win32 打开/创建文件，可落盘"},
    "WriteFile": {"category": "文件", "risk": 2, "why": "Win32 写文件落盘"},
}


def _as_name(obj):
    """把 bytes/str/其它 转成 str 名字（bytes 按 utf-8，失败回退 latin-1）。"""
    if isinstance(obj, str):
        return obj
    if isinstance(obj, (bytes, bytearray)):
        try:
            return bytes(obj).decode("utf-8")
        except UnicodeDecodeError:
            return bytes(obj).decode("latin-1")
    return str(obj)


def _dedupe(names):
    """去重且保持首次出现顺序。"""
    out = []
    seen = set()
    for nm in names:
        if nm in seen:
            continue
        seen.add(nm)
        out.append(nm)
    return out


def parse_table(data, off=0, count=None, len_size=4,
                *, endian="<", on_truncated="raise", notes=None):
    """解析「长度前缀字符串表」（``u32 len + bytes``，``len_size=2`` 时 ``u16``）。

    参数
    ----
    data : bytes
        原始字节。可为空（返回 ``[]``，不抛）。
    off : int
        表起始偏移，默认 0。
    count : int | None
        最多读取多少条**原始记录**（含重复），``None`` 表示读到数据末尾。
    len_size : int
        长度字段位宽，只接受 4（默认）或 2。
    endian : str
        字节序前缀，``"<"`` 小端（默认）或 ``">"`` 大端。
    on_truncated : str
        ``"raise"``（默认）截断即抛 ``MqlImportError``；
        ``"skip"`` 停止解析、返回已解析部分，并向 ``notes`` 追加一条说明。
    notes : list | None
        传入列表时，``skip`` 模式下会追加中文说明（不改动返回结构）。

    返回
    ----
    list[str]：按出现顺序**去重保序**后的名字列表。

    备注
    ----
    * 表结构是**推断的通用形态**，非真实 EX4/EX5 逆向确认的布局；
      前缀位宽/字节序/对齐因样本而异，请按需传 ``len_size`` / ``endian``。
    * 名字按 utf-8 解码，失败回退 latin-1（MQL 标识符基本为 ASCII）。
    """
    if len_size not in (2, 4):
        raise MqlImportError("len_size 只支持 2 或 4，收到 %r" % (len_size,))
    if on_truncated not in ("raise", "skip"):
        raise MqlImportError("on_truncated 只支持 'raise' / 'skip'，收到 %r" % (on_truncated,))
    if endian not in ("<", ">"):
        raise MqlImportError("endian 只支持 '<' / '>'，收到 %r" % (endian,))

    fmt = endian + ("H" if len_size == 2 else "I")
    out = []
    seen = set()
    n = len(data)
    if off < 0 or off > n:
        raise MqlImportError("off 越界：off=%d len=%d" % (off, n))

    pos = off
    read = 0

    def _trunc(msg):
        """处理截断：raise 或 skip(+note)。返回 True 表示应停止（skip）。"""
        if on_truncated == "skip":
            if notes is not None:
                notes.append(msg)
            return True
        raise MqlImportError(msg)

    while pos < n:
        if count is not None and read >= count:
            break
        # 连长度字段都不完整
        if pos + len_size > n:
            msg = ("表在偏移 %d 处截断：剩余 %d 字节不足 %d 字节长度字段"
                   % (pos, n - pos, len_size))
            if _trunc(msg):
                break
        (ln,) = struct.unpack_from(fmt, data, pos)
        rec_off = pos
        pos += len_size
        # 声明长度超过剩余数据
        if ln > n - pos:
            msg = ("表在偏移 %d 处截断：长度字段声称 %d 字节，实际剩余 %d 字节"
                   % (rec_off, ln, n - pos))
            if _trunc(msg):
                break
        raw = data[pos:pos + ln]
        pos += ln
        read += 1
        name = _as_name(raw)
        if name not in seen:
            seen.add(name)
            out.append(name)

    return out


def flag_dangerous(names):
    """对名字列表做危险标注，返回 ``[{"name","risk","why"}]``。

    * 只保留 ``MQL_API`` 中 ``risk > 0`` 的名字；查不到（别名/封装名）的忽略。
    * 去重保序；输出顺序与输入首次出现顺序一致。
    """
    out = []
    seen = set()
    for nm in names:
        nm = _as_name(nm)
        if nm in seen:
            continue
        seen.add(nm)
        info = MQL_API.get(nm)
        if info and info["risk"] > 0:
            out.append({"name": nm, "risk": info["risk"], "why": info["why"]})
    return out


def analyze(data=b"", **kw):
    """一站式入口：解析名字表并分类/标危。

    关键字参数
    ----------
    names : list[str]
        若给出，则**直接用这批名字**，跳过 ``parse_table``（调用方已自行解析时用）。
    off, count, len_size, endian, on_truncated :
        透传给 ``parse_table``（``on_truncated`` 默认在 analyze 内为 ``"skip"``）。
        其余未知关键字忽略。

    返回
    ----
    dict:
        ``imports``      去重保序后的全部名字
        ``known``        命中 ``MQL_API`` 的名字
        ``unknown_names`` 未命中的名字（别名/封装名会落这里，可能漏标）
        ``dangerous``    ``flag_dangerous`` 结果（risk>0）
        ``risk_total``   ``dangerous`` 各项 risk 之和
        ``notes``        解析过程说明（如截断）
    """
    notes = []

    if "names" in kw and kw["names"] is not None:
        names = [_as_name(x) for x in kw["names"]]
        imports = _dedupe(names)
    else:
        imports = parse_table(
            data,
            off=kw.get("off", 0),
            count=kw.get("count", None),
            len_size=kw.get("len_size", 4),
            endian=kw.get("endian", "<"),
            on_truncated=kw.get("on_truncated", "skip"),
            notes=notes,
        )

    known = [n for n in imports if n in MQL_API]
    unknown_names = [n for n in imports if n not in MQL_API]
    dangerous = flag_dangerous(imports)
    risk_total = sum(d["risk"] for d in dangerous)

    return {
        "imports": imports,
        "known": known,
        "unknown_names": unknown_names,
        "dangerous": dangerous,
        "risk_total": risk_total,
        "notes": notes,
    }


# ============================================================
# 自检
# ============================================================
def _pack_table(names, len_size=4):
    """构造一张 ``len + name`` 合成表。"""
    fmt = "<H" if len_size == 2 else "<I"
    buf = bytearray()
    for nm in names:
        payload = nm.encode("utf-8")
        buf += struct.pack(fmt, len(payload))
        buf += payload
    return bytes(buf)


def _selftest():
    passed = 0

    def check(label, cond, extra=""):
        nonlocal passed
        if cond:
            passed += 1
            print("PASS  %s%s" % (label, ("  " + extra) if extra else ""))
        else:
            raise SystemExit("FAIL  %s  %s" % (label, extra))

    # 1. u32 表解析 + analyze 分类
    data = _pack_table(["OrderSend", "WebRequest", "FileWrite", "MyCustomFunc"])
    names = parse_table(data)
    check("1a parse_table 全解出 4 个", names == ["OrderSend", "WebRequest", "FileWrite", "MyCustomFunc"], str(names))
    res = analyze(data)
    check("1b analyze known=3", len(res["known"]) == 3, str(res["known"]))
    check("1c analyze unknown 含 MyCustomFunc", "MyCustomFunc" in res["unknown_names"], str(res["unknown_names"]))

    # 2. WebRequest -> risk3 且有 why
    d = flag_dangerous(["WebRequest"])
    check("2 WebRequest risk3 + why", len(d) == 1 and d[0]["risk"] == 3 and bool(d[0]["why"]), str(d))

    # 3. OrderSend -> risk1
    d = flag_dangerous(["OrderSend"])
    check("3 OrderSend risk1", len(d) == 1 and d[0]["risk"] == 1, str(d))

    # 4. 混合输入 risk_total = 各 risk 之和
    mix = analyze(names=["WebRequest", "FileWrite", "OrderSend", "MyCustomFunc", "MessageBox"])
    expect = MQL_API["WebRequest"]["risk"] + MQL_API["FileWrite"]["risk"] + MQL_API["OrderSend"]["risk"]
    check("4 risk_total 求和", mix["risk_total"] == expect, "%d == %d" % (mix["risk_total"], expect))

    # 5. len_size=2 合成表
    data2 = _pack_table(["FileOpen", "SendMail"], len_size=2)
    n2 = parse_table(data2, len_size=2)
    check("5 len_size=2 解析", n2 == ["FileOpen", "SendMail"], str(n2))

    # 6. 截断：raise + skip(note)
    truncated = struct.pack("<I", 100) + b"abcde"
    raised = False
    try:
        parse_table(truncated)
    except MqlImportError:
        raised = True
    check("6a 截断默认抛 MqlImportError", raised)
    notes = []
    got = parse_table(truncated, on_truncated="skip", notes=notes)
    check("6b 截断 skip 返回空并记 note", got == [] and len(notes) == 1, str(notes))

    # 7. 空数据不抛
    empty = analyze(b"")
    check("7 空数据 imports 空且不抛", empty["imports"] == [] and empty["risk_total"] == 0 and empty["dangerous"] == [])

    # 8. 重复名字去重保序
    dup = _pack_table(["OrderSend", "WebRequest", "OrderSend", "FileWrite", "WebRequest"])
    dn = parse_table(dup)
    check("8 重复去重保序", dn == ["OrderSend", "WebRequest", "FileWrite"], str(dn))

    print("自检 %d 项通过" % passed)


if __name__ == "__main__":
    _selftest()
