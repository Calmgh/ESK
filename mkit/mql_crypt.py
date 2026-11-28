# ============================================================
#  ESK  ·  Calmgh06
#  Electronic Software Kit  |  MQL4/MQL5 (EX4/EX5) 取证
# ============================================================
"""MQL4/MQL5（EX4/EX5）代码段加密的**启发式判定**与「有密钥才解」的解密。

已实现
------
* ``xor``：重复密钥异或（单字节或多字节密钥，对称运算）
* ``rc4``：标准 RC4（自研 KSA + PRGA，零依赖，已对公开测试向量）
* ``single_byte_xor_crack``：单字节 XOR 的频率启发式候选（**猜测**，不是确证）
* ``detect``：加密迹象启发式判定（整体熵、分块熵、高熵块占比、可打印比例、
  明文特征串、外部传入的表头加密标志）
* ``try_decrypt``：仅在 ``scheme`` 属于 ``{"xor","rc4"}`` 且**提供了密钥**时才真正
  运算；否则 ``ok=False, decrypted=None`` 并写清原因

不实现
------
* EX4/EX5 真实保护方案（AES/RSA、自定义虚拟机、字节码重排、授权绑定等）——
  没有资料，也没有样本可供核对，因此一条都不做
* 密钥派生（KDF）、口令爆破、保护方案自动识别

诚实声明
--------
真实 EX4/EX5 的加密方案**未经样本核对**；本模块的判定是启发式。
``detect()["encrypted"]`` 只表示「数据形态看起来像密文」，**不是**已证实的加密结论；
没有密钥或方案不认识时，绝不伪称解开、绝不输出伪造明文。
高熵也可能来自压缩、资源打包或字节码本身，``scheme`` 恒为 ``"unknown"``。
"""

import binascii
import hashlib

__all__ = [
    "MqlCryptoError",
    "xor",
    "rc4",
    "single_byte_xor_crack",
    "detect",
    "try_decrypt",
]


# --------------------------------------------------------------------------
# 异常
# --------------------------------------------------------------------------
class MqlCryptoError(ValueError):
    """本模块的参数/语义错误：空密钥、非 bytes 输入、非法 topn、log2 定义域越界等。"""


# --------------------------------------------------------------------------
# 常量与内部工具
# --------------------------------------------------------------------------
#: 计入「可打印」的字节：可见 ASCII + \t \n \r
_PRINTABLE = frozenset(range(0x20, 0x7F)) | frozenset((0x09, 0x0A, 0x0D))

#: 明文特征串（MQL 源码、可执行映像、资源容器）。命中即倾向「未加密」。
_PLAINTEXT_MARKERS = (
    b"MQL",
    b"#property",
    b"OnInit",
    b"OnTick",
    b"OnDeinit",
    b"void On",
    b"input int",
    b"input double",
    b"double ",
    b"return(",
    b"EX4",
    b"EX5",
    b"MZ",
    b"\x7fELF",
    b"PK\x03\x04",
    b"http://",
    b"https://",
)

#: 单字节 XOR 打分用的英文/代码常见片段
_TEXT_FEATURES = (
    b" the ",
    b" and ",
    b" of ",
    b" to ",
    b"ing",
    b"tion",
    b"this",
    b"that",
    b"with",
    b"for",
    b"int ",
    b"void ",
    b"return",
    b"property",
    b"MZ",
    b"http",
)

#: 分块熵的块大小与「高熵」阈值（字节级熵上限 8.0 bit）
_BLOCK_SIZE = 4096
_HIGH_ENTROPY = 7.2


def _check_key(key):
    """校验并归一化密钥；空密钥 → MqlCryptoError。"""
    if not isinstance(key, (bytes, bytearray, memoryview)):
        raise MqlCryptoError(
            "key 必须是 bytes/bytearray/memoryview，收到 %s" % type(key).__name__
        )
    kb = bytes(key)
    if not kb:
        raise MqlCryptoError("key 不能为空（空密钥没有意义，也不允许静默返回原数据）")
    return kb


def _check_bytes(data, name="data"):
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise MqlCryptoError(
            "%s 必须是 bytes/bytearray/memoryview，收到 %s" % (name, type(data).__name__)
        )
    return bytes(data)


def _log2(x):
    """自研 log2，只为熵计算服务，不依赖 math。

    作用域 (0, 1]：先把 x 归一到 [1, 2)，得到 2 的指数 e；
    再用「逐次平方 + 累加 2^-k」的二进制对数算法求尾数部分。
    24 步迭代，精度约 1e-7，对熵的四位小数足够。
    """
    if not isinstance(x, (int, float)) or isinstance(x, bool):
        raise MqlCryptoError("log2 需要数值")
    x = float(x)
    if x <= 0.0 or x > 1.0:
        raise MqlCryptoError("log2 定义域要求 0 < x <= 1，收到 %r" % (x,))
    e = 0
    while x < 1.0:
        x *= 2.0
        e -= 1
    while x >= 2.0:
        x *= 0.5
        e += 1
    frac = 0.0
    scale = 0.5
    for _ in range(24):
        x *= x
        if x >= 2.0:
            x *= 0.5
            frac += scale
        scale *= 0.5
    return e + frac


def _entropy(data):
    """字节级 Shannon 熵（bit/byte，0.0 ~ 8.0）。"""
    n = len(data)
    if n == 0:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * _log2(p)
    return ent


def _block_entropies(data, size=_BLOCK_SIZE):
    """按块切分并逐块求熵；末块可以短于 size。"""
    if size <= 0:
        raise MqlCryptoError("分块大小必须为正")
    return [_entropy(data[i:i + size]) for i in range(0, len(data), size)]


def _printable_ratio(data):
    n = len(data)
    if n == 0:
        return 0.0
    return sum(1 for b in data if b in _PRINTABLE) / n


def _find_markers(data):
    """返回命中的明文特征串（可打印形式，按定义顺序）。"""
    return [m.decode("ascii", "replace") for m in _PLAINTEXT_MARKERS if m in data]


def _preview(dec, limit=64):
    """解密候选的可读预览：不可打印字节显示为 '·'。"""
    out = []
    for b in dec[:limit]:
        out.append(chr(b) if 0x20 <= b <= 0x7E else "\u00b7")
    return "".join(out)


# --------------------------------------------------------------------------
# 1) 重复密钥异或
# --------------------------------------------------------------------------
def xor(data, key):
    """重复密钥异或。

    ``out[i] = data[i] ^ key[i % len(key)]``；运算是自反的，
    ``xor(xor(d, k), k) == d``。
    key 为空 → ``MqlCryptoError``（不允许「空密钥原样返回」这种假解密）。
    """
    db = _check_bytes(data)
    kb = _check_key(key)
    n = len(kb)
    return bytes(b ^ kb[i % n] for i, b in enumerate(db))


# --------------------------------------------------------------------------
# 2) RC4（自研 KSA + PRGA）
# --------------------------------------------------------------------------
def rc4(data, key):
    """标准 RC4（ARCFOUR），纯标准库实现。

    KSA 之后执行 PRGA；与公开向量 ``rc4(b"Plaintext", b"Key") ==
    BBF316E8D940AF0AD3`` 一致（见 ``__main__`` 自检 2）。
    key 为空 → ``MqlCryptoError``。
    """
    db = _check_bytes(data)
    kb = _check_key(key)
    klen = len(kb)

    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + kb[i % klen]) & 0xFF
        s[i], s[j] = s[j], s[i]

    out = bytearray(len(db))
    i = j = 0
    for k, b in enumerate(db):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out[k] = b ^ s[(s[i] + s[j]) & 0xFF]
    return bytes(out)


# --------------------------------------------------------------------------
# 3) 单字节 XOR 频率启发式
# --------------------------------------------------------------------------
def _single_byte_score(dec):
    """对单字节 XOR 解出的字节流打分（越高越像文本/代码）。

    组成：可打印比例、字母比例、空格比例（有上限）、常见英文/代码片段命中，
    并惩罚 NUL（错误密钥常把字节打成 0x00）。
    """
    n = len(dec)
    if n == 0:
        return 0.0
    printable = sum(1 for b in dec if b in _PRINTABLE) / n
    letters = sum(1 for b in dec if 0x41 <= b <= 0x5A or 0x61 <= b <= 0x7A) / n
    spaces = dec.count(0x20) / n
    nul = dec.count(0x00) / n
    hits = sum(1 for w in _TEXT_FEATURES if w in dec)
    return (
        printable * 50.0
        + letters * 15.0
        + min(spaces, 0.25) * 100.0
        + hits * 6.0
        - nul * 60.0
    )


def single_byte_xor_crack(data, topn=5):
    """单字节 XOR 的频率启发式候选，返回 ``[{"key","score","preview"}]`` 按 score 降序。

    **这是启发式猜测，不是确证**：只凭可打印比例、字母/空格频率与常见英文/PE/文本
    片段打分排序。正确密钥未必排第一，也可能根本不在 topn 内；结果只能当作
    「下一步人工/样本核对的候选清单」。
    """
    db = _check_bytes(data)
    if not isinstance(topn, int) or isinstance(topn, bool):
        raise MqlCryptoError("topn 必须是 int")
    if topn <= 0:
        raise MqlCryptoError("topn 必须 >= 1")
    if not db:
        return []

    cands = []
    for key in range(256):
        dec = bytes(b ^ key for b in db)
        cands.append(
            {
                "key": key,
                "score": round(_single_byte_score(dec), 4),
                "preview": _preview(dec),
            }
        )
    # score 降序；同分时按 key 升序，保证结果稳定可复现
    cands.sort(key=lambda c: (-c["score"], c["key"]))
    return cands[: min(topn, 256)]


# --------------------------------------------------------------------------
# 4) 加密迹象启发式判定
# --------------------------------------------------------------------------
def detect(data, header_encrypted_flag=None):
    """启发式判定数据段是否像密文（**不是**解密，也不是方案识别）。

    返回固定结构::

        {"encrypted": bool|None,
         "confidence": "low"|"medium"|"high",
         "evidence": [str, ...],
         "scheme": "unknown",
         "notes": [str, ...]}

    证据来源：外部传入的表头加密标志、整体熵、分块熵与高熵块占比、可打印比例、
    明文特征串命中、头部十六进制快照。
    ``encrypted=None`` 表示数据处于灰区、给不出倾向。
    """
    db = _check_bytes(data)
    n = len(db)
    evidence = []
    notes = []

    evidence.append("size=%d" % n)
    if header_encrypted_flag is not None:
        evidence.append(
            "header_encrypted_flag=%s" % ("True" if header_encrypted_flag else "False")
        )
        notes.append(
            "表头加密标志由调用方/表头解析传入；其位位置与版本语义未经 EX4/EX5 样本核对"
        )

    notes.append(
        "真实 EX4/EX5 加密方案未经样本核对；本判定是启发式，"
        "encrypted=True 只表示数据形态像密文"
    )
    notes.append("高熵也可能来自压缩、资源打包或字节码本身，不等于加密")
    notes.append("scheme 固定为 unknown：本模块不做保护方案的自动识别")

    if n == 0:
        notes.append("输入为空，没有可判定的字节")
        return {
            "encrypted": None,
            "confidence": "low",
            "evidence": evidence,
            "scheme": "unknown",
            "notes": notes,
        }

    if n < 16:
        notes.append("数据仅 %d 字节，统计量无意义" % n)
        return {
            "encrypted": None,
            "confidence": "medium" if header_encrypted_flag is True else "low",
            "evidence": evidence,
            "scheme": "unknown",
            "notes": notes,
        }

    ent = _entropy(db)
    blocks = _block_entropies(db)
    hi = sum(1 for e in blocks if e >= _HIGH_ENTROPY)
    ratio = hi / len(blocks) if blocks else 0.0
    pr = _printable_ratio(db)
    marks = _find_markers(db)

    evidence.append("entropy=%.3f/8.000" % ent)
    evidence.append("high_entropy_blocks=%d/%d(%.2f)" % (hi, len(blocks), ratio))
    evidence.append("printable_ratio=%.3f" % pr)
    evidence.append("head_hex=%s" % binascii.hexlify(db[:16]).decode("ascii"))
    if marks:
        evidence.append("plaintext_markers=%s" % ",".join(marks[:8]))
    else:
        evidence.append("plaintext_markers=none")

    # ---- 数据本身的启发式打分（只用于排序/取舍，不当作概率） ----
    score = 0
    if ent >= 7.2:
        score += 3
    elif ent >= 6.5:
        score += 1
    elif ent <= 3.0:
        score -= 3
    elif ent <= 5.0:
        score -= 1

    if ratio >= 0.9:
        score += 2
    elif ratio >= 0.5 and ent >= 6.0:
        score += 1

    if pr <= 0.30:
        score += 2
    elif pr <= 0.55:
        score += 1
    elif pr >= 0.85:
        score -= 2

    if marks:
        score -= 2

    evidence.append("heuristic_score=%d" % score)

    if header_encrypted_flag is True:
        if ent < 1.5:
            encrypted, confidence = None, "medium"
            notes.append(
                "表头标志称加密，但数据熵极低（可能是预留/填充/仅签名段）；"
                "数据本身不支持该标志，故不给 True"
            )
        else:
            encrypted = True
            confidence = "high" if (ent >= 7.0 and ratio >= 0.5) else "medium"
            notes.append("表头标志与数据形态共同指向加密")
    elif header_encrypted_flag is False:
        if ent >= 7.5 and pr <= 0.45 and not marks:
            encrypted, confidence = None, "low"
            notes.append(
                "表头标志称未加密，但数据高熵且几无可读文本；标志与数据矛盾，不做结论"
            )
        else:
            encrypted, confidence = False, "medium"
    else:
        if score >= 3:
            encrypted = True
            confidence = "high" if score >= 5 else "medium"
        elif score <= -1:
            encrypted = False
            confidence = "medium" if score <= -3 else "low"
        else:
            encrypted, confidence = None, "low"
            notes.append("数据处于灰区（熵与可打印比例都居中），无法给出倾向")

    if encrypted is True:
        notes.append(
            "若确为加密：本模块只有 xor/rc4 两种「有密钥」方案可试；"
            "EX4/EX5 真实保护方案未实现"
        )

    return {
        "encrypted": encrypted,
        "confidence": confidence,
        "evidence": evidence,
        "scheme": "unknown",
        "notes": notes,
    }


# --------------------------------------------------------------------------
# 5) 有密钥才解
# --------------------------------------------------------------------------
def try_decrypt(data, key=None, scheme=None):
    """在**已知方案 + 已知密钥**时尝试解密；否则明确返回未解。

    返回固定结构::

        {"ok": bool, "scheme": str|None, "decrypted": bytes|None, "reason": str}

    规则：
      * ``scheme in {"xor","rc4"}`` 且给了非空 key → 真正运算，``ok=True``；
      * 没 key → ``ok=False, decrypted=None``，reason 说明缺密钥；
      * scheme 不认识/未指定 → ``ok=False, decrypted=None``，reason 说明不识别方案。
    **任何分支都不返回伪造明文。**
    """
    db = _check_bytes(data)

    s = None
    if isinstance(scheme, str) and scheme.strip():
        s = scheme.strip().lower()

    if s is None:
        return {
            "ok": False,
            "scheme": None,
            "decrypted": None,
            "reason": "未指定 scheme：本模块不做保护方案自动识别，无从选择算法",
        }
    if s not in ("xor", "rc4"):
        return {
            "ok": False,
            "scheme": s,
            "decrypted": None,
            "reason": (
                "不支持的 scheme=%r：本模块仅实现 xor/rc4；"
                "真实 EX4/EX5 保护方案（AES/RSA/自定义虚拟机等）未实现，无资料无样本"
            )
            % s,
        }
    if key is None:
        return {
            "ok": False,
            "scheme": s,
            "decrypted": None,
            "reason": "缺少密钥：没有密钥就不解，绝不返回伪造的明文",
        }

    kb = _check_key(key)
    if not db:
        return {
            "ok": False,
            "scheme": s,
            "decrypted": None,
            "reason": "输入为空，无可解密内容",
        }

    dec = xor(db, kb) if s == "xor" else rc4(db, kb)
    return {
        "ok": True,
        "scheme": s,
        "decrypted": dec,
        "reason": (
            "已按 %s 用给定密钥解密；结果未经 EX4/EX5 样本验证，"
            "需自行用明文特征/可加载性核对，不可直接宣称「解开」" % s
        ),
    }


# --------------------------------------------------------------------------
# 自检
# --------------------------------------------------------------------------
def _self_check():
    results = []  # [(name, ok, detail)]

    def check(name, fn):
        try:
            detail = fn()
        except AssertionError as exc:
            results.append((name, False, str(exc) or "断言失败"))
        except Exception as exc:  # noqa: BLE001 - 自检需要把异常收成 FAIL
            results.append((name, False, "%s: %s" % (type(exc).__name__, exc)))
        else:
            results.append((name, True, detail or ""))

    # 1. XOR 往返
    def c1():
        e = xor(b"hello", b"\x5a")
        assert e == bytes(b ^ 0x5A for b in b"hello"), "xor 结果与逐字节手算不符"
        assert xor(e, b"\x5a") == b"hello", "单字节密钥往返不一致"
        e2 = xor(b"hello world", b"\x01\x02\x03")
        assert xor(e2, b"\x01\x02\x03") == b"hello world", "多字节密钥往返不一致"
        return "单/多字节密钥均自反"

    # 2. RC4 标准向量
    def c2():
        got = rc4(b"Plaintext", b"Key")
        want = binascii.unhexlify("BBF316E8D940AF0AD3")
        assert got == want, "RC4(BBF316E8D940AF0AD3) 不符，实得 %s" % binascii.hexlify(
            got
        ).decode("ascii").upper()
        assert rc4(rc4(b"attack at dawn", b"key"), b"key") == b"attack at dawn", "RC4 不解回原文"
        return "RC4 Key/Plaintext = BBF316E8D940AF0AD3"

    # 3. 单字节 XOR 启发式：0x5A 加密的英文
    def c3():
        text = (
            b"The quick brown fox jumps over the lazy dog. "
            b"Linux kernel notes and the security patch with return code. "
            b"The password is in the file and the user must change it now. "
        ) * 4
        enc = xor(text, b"\x5a")
        cands = single_byte_xor_crack(enc, topn=5)
        assert len(cands) == 5, "topn=5 应返回 5 个候选"
        assert all(set(c) == {"key", "score", "preview"} for c in cands), "候选键不固定"
        scores = [c["score"] for c in cands]
        assert scores == sorted(scores, reverse=True), "未按 score 降序"
        keys = [c["key"] for c in cands]
        assert 0x5A in keys, "0x5A 未进入 top5，实际 %r" % (keys,)
        rank = keys.index(0x5A) + 1
        top_preview = cands[0]["preview"].strip()
        assert top_preview, "top1 preview 为空"
        return "0x5A 排名 %d/5，top5 keys=%r，top1 预览=%r" % (rank, keys, top_preview[:40])

    # 4. detect：全零 vs 高熵随机 64KB
    def c4():
        zeros = b"\x00" * 4096
        r = detect(zeros)
        assert set(r) == {"encrypted", "confidence", "evidence", "scheme", "notes"}, (
            "detect 返回键不固定：%r" % (sorted(r),)
        )
        assert r["scheme"] == "unknown", "scheme 必须是 unknown"
        assert r["encrypted"] is False, "全零数据应倾向 False，实得 %r" % (r["encrypted"],)
        assert r["confidence"] == "low", "全零数据 confidence 应为 low，实得 %r" % (
            r["confidence"],
        )

        stream = bytearray()
        seed = b"esk-mql-crypt-selfcheck"
        while len(stream) < 65536:
            seed = hashlib.sha256(seed).digest()
            stream.extend(seed)
        rand = bytes(stream[:65536])
        r2 = detect(rand)
        assert r2["encrypted"] is True, "高熵 64KB 应倾向 True，实得 %r" % (
            r2["encrypted"],
        )
        assert r2["confidence"] in ("medium", "high"), "confidence 取值越界"
        assert r2["scheme"] == "unknown", "scheme 必须是 unknown"
        return "全零→False/low，高熵64KB→True/%s" % r2["confidence"]

    # 5. 无密钥 → 不解，且 reason 非空
    def c5():
        r = try_decrypt(b"\x01\x02\x03\x04", key=None, scheme="xor")
        assert set(r) == {"ok", "scheme", "decrypted", "reason"}, "try_decrypt 键不固定"
        assert r["ok"] is False, "无密钥时 ok 必须 False"
        assert r["decrypted"] is None, "无密钥时 decrypted 必须 None"
        assert isinstance(r["reason"], str) and r["reason"].strip(), "reason 不能为空"
        return "reason=%r" % r["reason"][:36]

    # 6. 未知方案 → 不返回假明文
    def c6():
        r = try_decrypt(b"\x01\x02\x03\x04", key=b"k", scheme="aes")
        assert r["ok"] is False, "未知 scheme 时 ok 必须 False"
        assert r["decrypted"] is None, "未知 scheme 时绝不能返回 decrypted"
        assert "aes" in r["reason"].lower() or "不支持" in r["reason"], "reason 未说明方案"
        return "scheme=%r ok=False decrypted=None" % (r["scheme"],)

    # 7. 空 key → 抛 MqlCryptoError
    def c7():
        for fn in (xor, rc4):
            for bad in (b"", bytearray()):
                try:
                    fn(b"abc", bad)
                except MqlCryptoError:
                    pass
                else:
                    raise AssertionError("%s 对空密钥未抛 MqlCryptoError" % fn.__name__)
        return "xor/rc4 均拒绝空密钥"

    # 8. 表头标志 → evidence 条目 + 至少 medium
    def c8():
        data = bytes(range(256)) * 8  # 8192 字节，熵 8.0
        r = detect(data, header_encrypted_flag=True)
        assert any(
            "header_encrypted_flag=True" in e for e in r["evidence"]
        ), "evidence 缺少表头加密标志条目：%r" % (r["evidence"],)
        assert r["confidence"] in ("medium", "high"), "带 True 标志时 confidence 至少 medium"
        assert r["encrypted"] is True, "熵 8.0 + 标志 True 应判 True"
        r2 = detect(data)
        assert not any(
            "header_encrypted_flag" in e for e in r2["evidence"]
        ), "未传标志时不应出现该条目"
        return "evidence 含标志条目，confidence=%s" % r["confidence"]

    check("XOR 往返一致（单字节/多字节密钥）", c1)
    check("RC4 公开测试向量 BBF316E8D940AF0AD3", c2)
    check("单字节 XOR 启发式命中 0x5A（topn 内）", c3)
    check("detect：全零→False/low；高熵 64KB→True", c4)
    check("try_decrypt 无密钥 → ok=False/decrypted=None", c5)
    check("try_decrypt 未知方案 aes → 不返回假明文", c6)
    check("空密钥 → MqlCryptoError", c7)
    check("detect 表头标志 True → evidence + 至少 medium", c8)

    print("=" * 68)
    print(" mkit.mql_crypt 自检（EX4/EX5 代码段加密：启发式判定 + 有密钥才解）")
    print("=" * 68)
    failed = 0
    for idx, (name, ok, detail) in enumerate(results, 1):
        print("[%s] %d. %s" % ("PASS" if ok else "FAIL", idx, name))
        if detail:
            print("       └─ %s" % detail)
        if not ok:
            failed += 1
    print("-" * 68)
    if failed:
        print("自检失败 %d 项 / 共 %d 项" % (failed, len(results)))
        raise SystemExit(1)
    print("说明：detect 为启发式判定，scheme 恒为 unknown；真实 EX4/EX5 加密方案未实现。")
    print("自检 %d 项通过" % len(results))


if __name__ == "__main__":
    _self_check()