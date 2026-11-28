# ============================================================
#  ESK  ·  Calmgh06
#  Electronic Software Kit  |  MQL4/MQL5 (EX4/EX5) 取证
# ============================================================
"""MQL4/MQL5 (EX4/EX5) 字符串表提取与 IOC 归类。

已实现
------
· extract()：在原始字节里同时提取 ASCII 与 UTF-16LE 字符串，
  去重并按首次出现顺序保留；UTF-16LE 分支能捞出中文（CJK）串。
· classify()：把字符串列表切成 8 个固定桶 —— urls / domains / ips /
  emails / symbols / messengers / accounts / paths。
· analyze()：extract + classify 的组合封装，返回 count / strings /
  iocs / notes，并对超限、私网地址等给出提示。

不实现
------
· 不解密：不识别也解不开加密/压缩后的字符串段。
· 不判定字符串是否来自加密段 —— 若为加密段，提出来的多半是垃圾，
  结果不可信（analyze 会在 notes 里提醒）。
· 不做反混淆、不做 EX4/EX5 结构解析，只对给定字节做字符串层面取证。

依赖：仅 stdlib（re、struct）。不联网。
"""

import re

__all__ = [
    "CURRENCIES",
    "extract",
    "classify",
    "analyze",
    "is_valid_ipv4",
    "is_private_ip",
]


# ============================================================
# 常量
# ============================================================

# 常见外汇 / 贵金属 / 加密 / 指数报价货币代码（用于品种符号判定）
CURRENCIES = frozenset({
    # 法币
    "USD", "EUR", "GBP", "JPY", "AUD", "CAD", "CHF", "NZD", "CNY", "CNH",
    "HKD", "SGD", "SEK", "NOK", "DKK", "RUB", "ZAR", "TRY", "MXN", "BRL",
    "INR", "KRW", "THB", "PLN", "CZK", "HUF", "ILS", "AED", "SAR", "IDR",
    "MYR", "PHP", "TWD", "VND", "NGN", "ARS", "CLP", "COP", "PEN", "UAH",
    # 贵金属
    "XAU", "XAG", "XPT", "XPD",
    # 加密
    "BTC", "ETH", "LTC", "XRP", "BCH", "EOS", "XMR", "DOGE", "ADA", "SOL",
    "DOT", "TRX", "BNB", "USDT", "USDC",
})

# UTF-16LE 里“像文字”的码点范围（用于宽松地拼出码元序列，
# 之后再靠“强信号”过滤掉纯 ASCII 被误读成宽字符的垃圾）
_UTF16_TEXT_RANGES = (
    (0x00A0, 0x024F),   # Latin-1 补充 / 拉丁扩展
    (0x0300, 0x04FF),   # 组合符 / 希腊 / 西里尔
    (0x2000, 0x206F),   # 通用标点
    (0x3000, 0x30FF),   # CJK 标点 + 日文假名
    (0x3400, 0x4DBF),   # CJK 扩展 A
    (0x4E00, 0x9FFF),   # CJK 统一表意文字（含中文）
    (0xAC00, 0xD7AF),   # 韩文
    (0xF900, 0xFAFF),   # CJK 兼容表意
    (0xFE30, 0xFE4F),   # CJK 兼容形式
    (0xFF00, 0xFFEF),   # 全角字符
)

_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_IPV4_RE = re.compile(r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)")
_DOMAIN_RE = re.compile(
    r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}\b"
)
_SYMBOL_TOKEN_RE = re.compile(r"\b[A-Z]{6}\b")

# accounts：keyword:value 形式，或 keyword 附近出现 5~12 位纯数字
_ACCT_KV_RE = re.compile(
    r"(?i)\b(?:login|logon|account|acct|user(?:name)?|pass(?:word)?)\b\s*[:=]\s*\S+"
)
_ACCT_DIGIT_RE = re.compile(
    r"(?i)\b(?:login|logon|account|acct)\b[^\r\n]{0,12}?\b\d{5,12}\b"
)

_MESSENGER_KEYS = (
    "t.me/", "telegram", "wa.me/", "api.whatsapp",
    "qq.com", "weixin", "wechat",
)

# paths 判定标记（均为字符串中的真实内容）
_PATH_MARKERS = ("C:\\", "\\\\", "/Users/", "MQL4\\", "MQL5\\")


# ============================================================
# 内部工具
# ============================================================

def _is_ascii_printable(b):
    """单个字节是否可打印 ASCII（0x20..0x7E）。"""
    return 0x20 <= b <= 0x7E


def _is_text_cp(u):
    """码点是否落在“像文字”的区间里。"""
    for lo, hi in _UTF16_TEXT_RANGES:
        if lo <= u <= hi:
            return True
    return False


def _is_printable_u16(u):
    """UTF-16LE 单个码元是否“可打印”，兼顾 ASCII、Latin-1 与 CJK。"""
    if u == 0:
        return False
    # 纯 ASCII 可打印区（含 UTF-16LE 里的 ASCII，即高字节 0x00）
    if 0x20 <= u <= 0x7E:
        return True
    return _is_text_cp(u)


def _utf16_has_signal(units):
    """一段码元里是否含“宽字强信号”。

    强信号 = 存在高字节 0x00 的 ASCII 码元（正常 UTF-16LE ASCII 文本），
    或存在某个码元的原始字节里至少有一个不是可打印 ASCII（>=0x80 或 <0x20）。
    纯 ASCII 数据被错读成宽码元时，其每个字节都落在 0x20..0x7E，不会有强信号，
    因而可被过滤掉。
    """
    for u in units:
        if u <= 0xFF and 0x20 <= u <= 0x7E:      # 高字节 0x00 的 ASCII
            return True
        low = u & 0xFF
        high = (u >> 8) & 0xFF
        if not (0x20 <= low <= 0x7E) or not (0x20 <= high <= 0x7E):
            return True
    return False


def _looks_like_ascii_misread(units):
    """判断一段宽码元是否更像“纯 ASCII 被错读”。

    纯 ASCII 数据按 UTF-16LE 解码时，绝大部分码元的两个字节都落在可打印
    ASCII 区；真正的 CJK 串里这种码元只占少数。占比过半即判为误读。
    """
    wide = [u for u in units if u > 0x7E]
    if not wide:
        return False
    weak = 0
    for u in wide:
        low = u & 0xFF
        high = (u >> 8) & 0xFF
        if 0x20 <= low <= 0x7E and 0x20 <= high <= 0x7E:
            weak += 1
    return weak * 2 > len(wide)


def _trim_weak_edges(units):
    """去掉两端“疑似 ASCII 残渣”的码元。

    疑似残渣包括：
      · 宽码元但两个字节都在可打印 ASCII 区（如 '_' '_' -> 0x5F5F）；
      · 低字节为 0x00、高字节是可打印 ASCII 的“空字节错位”单元（如 0x7400）。
    """
    def _weak(u):
        if 0x20 <= u <= 0x7E:           # 正常 UTF-16LE ASCII，保留
            return False
        low = u & 0xFF
        high = (u >> 8) & 0xFF
        if low == 0x00 and 0x20 <= high <= 0x7E:
            return True
        if u > 0x7E and (0x20 <= low <= 0x7E) and (0x20 <= high <= 0x7E):
            return True
        return False

    i, j = 0, len(units)
    while i < j and _weak(units[i]):
        i += 1
    while j > i and _weak(units[j - 1]):
        j -= 1
    return units[i:j]


def _trim_ascii_edges_if_wide(units):
    """若序列中确实含宽字符，则剪掉两端的纯 ASCII 码元（多为边界粘连）。

    纯 ASCII 的 UTF-16LE 文本不会命中此分支（没有宽字符）。
    """
    if not any(u > 0x7E for u in units):
        return units
    i, j = 0, len(units)
    while i < j and units[i] <= 0x7E:
        i += 1
    while j > i and units[j - 1] <= 0x7E:
        j -= 1
    return units[i:j]


def _uniq(seq):
    """去重、保留首次出现顺序。"""
    seen = set()
    out = []
    for x in seq:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


def _scan_ascii(data, min_len, max_len):
    """扫描 ASCII 可打印串，返回 [(起始偏移, 文本), ...]。"""
    out = []
    n = len(data)
    i = 0
    while i < n:
        if _is_ascii_printable(data[i]):
            start = i
            while i < n and _is_ascii_printable(data[i]):
                i += 1
            run = data[start:i]
            for off in range(0, len(run), max_len):
                chunk = run[off:off + max_len]
                if len(chunk) >= min_len:
                    out.append((start + off, chunk.decode("ascii")))
        else:
            i += 1
    return out


def _emit_utf16(units, start, min_len, max_len, out):
    """把一段 UTF-16LE 码元按 max_len 切块后写入 out。"""
    units = _trim_weak_edges(units)
    units = _trim_ascii_edges_if_wide(units)
    if len(units) < min_len:
        return
    if not _utf16_has_signal(units):
        return
    if _looks_like_ascii_misread(units):
        return
    for off in range(0, len(units), max_len):
        chunk = units[off:off + max_len]
        if len(chunk) < min_len:
            continue
        try:
            s = "".join(chr(u) for u in chunk)
        except (ValueError, OverflowError):
            continue
        out.append((start + off * 2, s))


def _scan_utf16(data, min_len, max_len):
    """扫描 UTF-16LE 串，返回 [(起始偏移, 文本), ...]。

    分别从偏移 0 与偏移 1 两个相位扫描，以兼容任意对齐。
    """
    out = []
    n = len(data)
    for phase in (0, 1):
        i = phase
        run_start = None
        units = []
        while i + 1 < n:
            u = data[i] | (data[i + 1] << 8)
            if _is_printable_u16(u):
                if run_start is None:
                    run_start = i
                units.append(u)
                i += 2
            else:
                if run_start is not None:
                    _emit_utf16(units, run_start, min_len, max_len, out)
                    run_start = None
                    units = []
                i += 2
        if run_start is not None:
            _emit_utf16(units, run_start, min_len, max_len, out)
    return out


# ============================================================
# extract
# ============================================================

def extract(data, min_len=4, max_len=512):
    """从字节中同时提取 ASCII 与 UTF-16LE 字符串。

    :param data:    原始字节（bytes / bytearray）。
    :param min_len: 字符串最小长度（字符数），小于此值丢弃。
    :param max_len: 字符串最大长度，超长串按 max_len 切块。
    :return:        去重、按首次出现顺序排列的字符串列表。

    提取范围涵盖：
      · ASCII 可打印串（0x20..0x7E）
      · UTF-16LE 串（英文/中文/全角/CJK 标点）
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("data 必须是 bytes 类")
    data = bytes(data)
    if min_len < 1:
        min_len = 1
    if max_len < min_len:
        max_len = min_len
    if not data:
        return []

    cands = []
    cands.extend(_scan_ascii(data, min_len, max_len))
    cands.extend(_scan_utf16(data, min_len, max_len))

    # 按出现位置排序（同位置保持 ASCII 先于 UTF-16 的稳定顺序）
    cands.sort(key=lambda t: t[0])

    result = []
    seen = set()
    for _pos, s in cands:
        if s not in seen:
            seen.add(s)
            result.append(s)
    return result


# ============================================================
# IP 工具
# ============================================================

def is_valid_ipv4(s):
    """判断字符串是否为合法 IPv4 点分十进制。"""
    parts = s.split(".")
    if len(parts) != 4:
        return False
    for p in parts:
        if not p.isdigit() or len(p) > 3:
            return False
        if int(p) > 255:
            return False
    return True


def is_private_ip(s):
    """是否为私网/保留地址（RFC1918、link-local、CGNAT、loopback）。"""
    if not is_valid_ipv4(s):
        return False
    a, b = int(s.split(".")[0]), int(s.split(".")[1])
    if a == 10:                       # 10.0.0.0/8
        return True
    if a == 172 and 16 <= b <= 31:    # 172.16.0.0/12
        return True
    if a == 192 and b == 168:         # 192.168.0.0/16
        return True
    if a == 169 and b == 254:         # 169.254.0.0/16 link-local
        return True
    if a == 100 and 64 <= b <= 127:   # 100.64.0.0/10 CGNAT
        return True
    if a == 127:                      # 127.0.0.0/8 loopback
        return True
    return False


# ============================================================
# classify
# ============================================================

def _url_host(url):
    """从 URL 中抽出主机名（去 userinfo 与端口），失败返回 None。"""
    m = re.match(r"https?://([^/?#]*)", url, re.IGNORECASE)
    if not m:
        return None
    auth = m.group(1)
    if "@" in auth:
        auth = auth.split("@")[-1]
    host = re.sub(r":\d+$", "", auth)
    return host or None


def classify(strings):
    """把字符串列表归类为 8 个 IOC 桶。

    返回 dict，键固定为：
      urls / domains / ips / emails / symbols / messengers / accounts / paths

    说明：
      · domains 从 url 主机名与裸域名中抽取，剔除 IP 形式；
        url / email / 路径 / 即时通讯链接会先从裸域名扫描里屏蔽，
        避免把 panel.php、ea.dll、t.me 之类碎片误当域名。
      · ips 为合法 IPv4（排除 0.0.0.0 与 127.0.0.1）；
        其中的私网地址由 analyze() 在 notes 里提示“含私网地址”。
      · symbols 判据：6 位大写字母，前 3 / 后 3 均为已知货币码。
    """
    if not strings:
        return {k: [] for k in (
            "urls", "domains", "ips", "emails", "symbols",
            "messengers", "accounts", "paths",
        )}

    joined = "\n".join(strings)

    # ---- urls ----
    urls = []
    for m in _URL_RE.finditer(joined):
        u = m.group(0).rstrip(".,;:!?)\"]'")
        if u:
            urls.append(u)
    urls = _uniq(urls)

    # ---- emails ----
    emails = _uniq(_EMAIL_RE.findall(joined))

    # ---- ips ----
    ips = []
    for m in _IPV4_RE.finditer(joined):
        ip = m.group(0)
        if not is_valid_ipv4(ip):
            continue
        if ip in ("0.0.0.0", "127.0.0.1"):
            continue
        ips.append(ip)
    ips = _uniq(ips)

    # ---- domains ----
    domains = []
    dom_seen = set()

    def _add_domain(d):
        if not d:
            return
        d = d.lower().strip(".")
        if not d or d in dom_seen:
            return
        if is_valid_ipv4(d):
            return
        dom_seen.add(d)
        domains.append(d)

    for u in urls:
        _add_domain(_url_host(u))

    # 裸域名扫描：先屏蔽 url / email / 路径 / 即时通讯链接
    masked = joined
    for u in urls:
        masked = masked.replace(u, " ")
    for e in emails:
        masked = masked.replace(e, " ")
    masked = re.sub(r"[A-Za-z]:\\[^\s]*", " ", masked)     # C:\...
    masked = re.sub(r"\\\\[^\s]*", " ", masked)           # UNC \\host\share
    masked = re.sub(r"/Users/[^\s]*", " ", masked)        # /Users/...
    masked = re.sub(r"MQL[45]\\[^\s]*", " ", masked)      # MQL4\MQL5\
    masked = re.sub(
        r"(?:t\.me|wa\.me|telegram|api\.whatsapp|qq\.com|weixin|wechat)\S*",
        " ", masked, flags=re.IGNORECASE,
    )
    for m in _DOMAIN_RE.finditer(masked):
        _add_domain(m.group(0))

    # ---- symbols ----
    symbols = []
    for tok in _SYMBOL_TOKEN_RE.findall(joined):
        if tok[:3] in CURRENCIES and tok[3:] in CURRENCIES:
            symbols.append(tok)
    symbols = _uniq(symbols)

    # ---- messengers / accounts / paths（按整串判定）----
    messengers = []
    accounts = []
    paths = []
    for s in strings:
        low = s.lower()
        if any(k in low for k in _MESSENGER_KEYS):
            messengers.append(s)
        if _ACCT_KV_RE.search(s) or _ACCT_DIGIT_RE.search(s):
            accounts.append(s)
        if any(mark in s for mark in _PATH_MARKERS):
            paths.append(s)

    return {
        "urls": urls,
        "domains": domains,
        "ips": ips,
        "emails": emails,
        "symbols": symbols,
        "messengers": _uniq(messengers),
        "accounts": _uniq(accounts),
        "paths": _uniq(paths),
    }


# ============================================================
# analyze
# ============================================================

def analyze(data, **kw):
    """extract + classify 组合封装。

    关键字参数：
      min_len   提取最小长度（默认 4）
      max_len   单串最大长度（默认 512）
      limit     strings 返回条数上限（默认 5000，超出记 note）

    返回：{"count": int, "strings": [...], "iocs": {...}, "notes": [...]}
    """
    min_len = kw.get("min_len", 4)
    max_len = kw.get("max_len", 512)
    limit = kw.get("limit", 5000)
    if not isinstance(limit, int) or limit < 0:
        limit = 5000

    all_strings = extract(data, min_len=min_len, max_len=max_len)
    total = len(all_strings)
    shown = all_strings[:limit]

    iocs = classify(all_strings)

    notes = []
    if total > limit:
        notes.append(
            "字符串数量 %d 超过上限 %d，strings 仅保留前 %d 条（count 仍为总数）。"
            % (total, limit, limit)
        )
    if any(is_private_ip(ip) for ip in iocs["ips"]):
        notes.append("ips 中含私网地址（如 10/8、172.16/12、192.168/16 等），已照常列出。")
    notes.append("未判定字符串是否来自加密段：若为加密段，结果不可信。")

    return {
        "count": total,
        "strings": shown,
        "iocs": iocs,
        "notes": notes,
    }


# ============================================================
# 自检
# ============================================================

def _selftest():
    passed = 0

    # ---- 1. 合成数据：8 桶各取对应项，且不串桶 ----
    parts = [
        b"http://45.32.1.9:8080/panel.php",
        b"evil-forex.com",
        b"boss@mail.ru",
        b"EURUSD XAUUSD",
        b"t.me/scam_group",
        b"login:87654321",
        b"C:\\Users\\Public\\ea.dll",
        "交易账号".encode("utf-16-le"),
        b"HELLOXYZ ABCDEF",
    ]
    data = b"\x00".join(parts)
    strs = extract(data)
    iocs = classify(strs)
    assert "http://45.32.1.9:8080/panel.php" in iocs["urls"], iocs["urls"]
    assert "evil-forex.com" in iocs["domains"], iocs["domains"]
    assert "45.32.1.9" in iocs["ips"], iocs["ips"]
    assert "boss@mail.ru" in iocs["emails"], iocs["emails"]
    assert "EURUSD" in iocs["symbols"] and "XAUUSD" in iocs["symbols"], iocs["symbols"]
    assert "t.me/scam_group" in iocs["messengers"], iocs["messengers"]
    assert "login:87654321" in iocs["accounts"], iocs["accounts"]
    assert "C:\\Users\\Public\\ea.dll" in iocs["paths"], iocs["paths"]
    # 不串桶：域名不应出现在 urls 桶
    assert "evil-forex.com" not in iocs["urls"], iocs["urls"]
    print("PASS 1 合成数据 8 桶归类正确、不串桶")
    passed += 1

    # ---- 2. UTF-16LE 中文提取 ----
    zh = "交易账号"
    zh_data = b"__" + zh.encode("utf-16-le") + b"__"
    got = extract(zh_data)
    assert zh in got, got
    print("PASS 2 UTF-16LE 中文可提取且解码正确: %r" % zh)
    passed += 1

    # ---- 3. ASCII 与 UTF-16LE 混排 ----
    mixed = b"plain_ascii_token" + b"\x00" + "中文串内容".encode("utf-16-le") + b"\x00tail_ascii"
    got = extract(mixed)
    assert "plain_ascii_token" in got, got
    assert "中文串内容" in got, got
    assert "tail_ascii" in got, got
    print("PASS 3 ASCII 与 UTF-16LE 混排两类都能拿到")
    passed += 1

    # ---- 4. min_len 生效 ----
    got = extract(b"abc\x00defg", min_len=4)
    assert "abc" not in got, got
    assert "defg" in got, got
    print("PASS 4 min_len 生效（3 字节串被过滤）")
    passed += 1

    # ---- 5. 空数据 ----
    res = analyze(b"")
    assert res["count"] == 0, res
    for k, v in res["iocs"].items():
        assert v == [], (k, v)
    print("PASS 5 空数据 count=0、各桶为空、不抛异常")
    passed += 1

    # ---- 6. 私网 IP 进 ips 且 notes 提到“含私网” ----
    res = analyze(b"host=192.168.1.10")
    assert "192.168.1.10" in res["iocs"]["ips"], res["iocs"]["ips"]
    assert any("含私网" in n for n in res["notes"]), res["notes"]
    print("PASS 6 私网 IP 进 ips 且 notes 提示含私网")
    passed += 1

    # ---- 7. symbols 不误收非货币 6 字母乱串 ----
    iocs = classify(["HELLOXYZ", "ABCDEF", "EURUSD"])
    assert "HELLOXYZ" not in iocs["symbols"], iocs["symbols"]
    assert "ABCDEF" not in iocs["symbols"], iocs["symbols"]
    assert "EURUSD" in iocs["symbols"], iocs["symbols"]
    print("PASS 7 symbols 不误收非货币 6 字母乱串")
    passed += 1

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
