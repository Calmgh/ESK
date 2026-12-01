#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# ============================================================
#  ESK  路  Calmgh06
#  Electronic Software Kit  |  EFS / "$EFS" 属性解析
# ============================================================

"""Windows EFS（Encrypting File System）``$EFS`` 属性解析。

输入边界
--------
本模块只接受 **已经是 ``$EFS`` 属性内容的那段字节**，即 NTFS 里类型
``0x100 LOGGED_UTILITY_STREAM``、名字为 ``$EFS`` 的流数据本身。
在 MFT / 属性列表里定位这个流 **不是本模块的职责**，那是
``mkit/ntfs.py`` 的事。所以调用方应当先取出属性内容再交给这里，
不要直接把整个文件或整个 MFT 记录传进来。

结构来源（逐条核对过）
----------------------
* ntfs-3g ``include/ntfs-3g/layout.h`` 里 ``$EFS Data Structure`` 注释段，
  定义了 ``EFS_ATTR_HEADER`` / ``EFS_DF_ARRAY_HEADER`` / ``EFS_DF_HEADER`` /
  ``EFS_DF_CREDENTIAL_HEADER`` / ``EFS_DF_CERTIFICATE_THUMBPRINT_HEADER``。
  **本文件的字段偏移全部以这份定义为准。**
* libfsntfs 文档 ``New Technologies File System (NTFS).asciidoc`` 只在属性
  类型表里列出 ``$EFS``，不含内部结构，参考价值仅限属性名与类型号 0x100。
* MS-EFSR 描述的是 ``\\pipe\\efsrpc`` 上的 RPC 接口（EfsRpcOpenFileRaw 等），
  不是磁盘上的属性格式，与本模块无关。

与任务书的差异（以 ntfs-3g 为准，如实记录）
-------------------------------------------
任务书写的头部 ``header_len / state / type / data_len`` 与真实结构不符。
``$EFS`` 头里 **没有** 独立的 ``type`` 与 ``data_len`` 字段，实际是：

    0x00 u32 length              整个 EFS 属性长度（字节）
    0x04 u32 state               状态位（ntfs-3g 注为 "Always 0?"）
    0x08 u32 version             EFS 版本（通常 2）
    0x0C u32 crypto_api_version  CryptoAPI 版本
    0x10 16B  file GUID          （UuidCreate 生成的文件 GUID）
    0x20 16B  ddf_digest         DDF 的 MD5（语义为推断）
    0x30 16B  drf_digest         DRF 的 MD5（语义为推断）
    0x40 u32 offset_to_ddf_array 0 = 无 DDF
    0x44 u32 offset_to_drf_array 0 = 无 DRF
    0x48 u32 reserved            合计 0x4C 字节

``info()`` 用真实字段名，同时保留 ``header_len`` 作为 ``length`` 的别名，
避免调用方按任务书写的字段名取不到值。

能力边界（重要，不夸大）
------------------------
能做到：
  * 识别 ``$EFS`` 属性（头部长度 / 版本 / 偏移一致性 + 数组可解析性）。
  * 枚举 DDF（数据解密字段）与 DRF（数据恢复字段），逐字段给出偏移与长度。
  * 从凭据里取二进制 SID（转成 ``S-1-5-21-...`` 字符串）、用户名、容器名、
    提供者名、证书指纹、公钥 blob 的长度 / 前 16 字节 / 算法 OID 前缀。
  * 取出被 RSA 加密的 FEK 原始字节。
  * **解析 RSA 私钥**：手写 DER TLV（标准库没有 ASN.1 解析器），支持
    ``RSAPrivateKey``（PKCS#1：``SEQUENCE{version,n,e,d,p,q,dp,dq,qinv}``）
    与 ``PrivateKeyInfo``（PKCS#8：``SEQUENCE{version, AlgorithmIdentifier,
    OCTET STRING -> RSAPrivateKey}``）；输入可以是 DER 字节或 PEM
    （``RSA PRIVATE KEY`` / ``PRIVATE KEY``，PEM 只做标签识别 + base64）。
    不认识的结构抛错误并点名它是哪种结构，绝不返回残缺密钥。
  * **RSA 解密 + PKCS#1 v1.5 去填充**：``m = pow(c, d, n)`` 后按
    ``00 02 || PS(非零) || 00 || M`` 校验；EM[0]/块类型/PS 长度(>=8)/分隔符
    任一不符都抛错，不返回半截垃圾。
  * **完整 FEK 解密链**（``decrypt_file()``）：私钥解出 FEK →
    按 ``EFS_HEADER``（algid / 链模式 / IV / checksum）对称解密 →
    校验 checksum。解出的明文与 checksum 结果都在返回值里。
  * 给定 **已解出的明文 FEK** 时，用 AES 解密文件数据
    （``decrypt_with_fek``，支持 CBC / ECB / CFB128）。

对称算法子集（明确边界，其余一律报错）
--------------------------------------
实现：``CALG_AES_128``(0x660E) / ``CALG_AES_192``(0x660F) /
``CALG_AES_256``(0x6610)，链模式 CBC / ECB / CFB128 —— 因为
``mkit/aes.py`` 只有 AES。
**未实现并明确报错**：``CALG_3DES``(0x6602)、``CALG_3DES_112``(0x6603)、
``CALG_RC4``(0x6801)，以及 DES / DES-X / Twofish / Camellia 这类 EFS 历史上
出现过或社区工具里出现过的组合。错误消息里写清算法名 + 原因（缺原语），
不返回垃圾明文。

``EFS_HEADER`` 的出处（诚实标注）
--------------------------------
本模块解析的文件头是 **ESK profile**（8 字节魔数 ``ESKEFSH2`` 保护，
固定 0x40 字节 + 变长 checksum）：``magic / version / algid / mode /
checksum_id / plaintext_len / checksum_len / IV / flags / header_len``。
真实 EFS2 文件头的字段表没有可引用的公开权威定义（ntfs-3g 只定义
``$EFS`` 属性，不含文件数据头），所以这里 **不猜**：魔数不符直接抛错，
返回值里 ``layout_verified=False`` 如实标注。要解析自家容器或用真实样本
对照，请显式调 ``parse_efs_file_header()`` 并自备字段表。

小密钥对的用途与免责
--------------------
自检里的 512 位 RSA 密钥对 **只为验证流程**：硬编码在 ``_TEST_RSA_*``，
避免每次自检都跑素数生成拖时间。``RsaPrivateKey.decrypt_raw()`` 直接用
``pow(c, d, n)``（无 CRT 优化、无盲化、无常数时间保证），**不建议**用它
处理真实 2048/4096 位密钥的敏感数据 —— 侧信道不在本模块防护范围内，
生产环境请用平台 CNG / OpenSSL。

做不到（本模块明确不实现，绝不返回假数据）：
  * 不验证 X.509 证书链，也不判断 FEK 究竟由哪张证书加密：只用调用方给
    的私钥去解，靠 PKCS#1 v1.5 填充自证（填充不合法即判失败）。
  * 不解析 PKCS#12 / PFX（容器 MAC + 多证书 + 加密语义），不做私钥爆破、
    不做 DPAPI 主密钥恢复。
  * 不处理 CNG / KSP 私有 blob（``Microsoft Software Key Storage Provider``
    的容器格式）、不碰 TPM / 硬件密钥。
  * 不实现 DES / 3DES / DES-X / RC4 / Twofish 对称原语（见上）。
  * 不解析 X.509 证书内部（只报长度与算法 OID 前缀）。
  * 不实现 NTFS ADS 定位（见上文「输入边界」）。

推断部分（返回值里都带 ``inferred`` / ``notes`` 标注）
------------------------------------------------------
1. ``EFS_KEY_INFO`` 前缀：真实 Windows SDK 里有 ``EFS_KEY_INFO``，但
   ntfs-3g 文档没有给出它相对 FEK 的精确位置。本模块按
   ``version / entropy_size / algid / key_size``（各 u32）猜测 FEK 开头
   16 字节，**只有在取值落在已知 CALG 集合内时才采用**，否则报 ``None``。
2. 字符串编码：按 UTF-16LE 读（EFS 的显示名/容器名是宽字符串），
   解不出可打印字符时回退单字节 UTF-8 / latin-1。
3. ``0x20`` / ``0x30`` 两段 16 字节是 DDF / DRF 摘要，仅沿用 ntfs-3g
   注释里 "MD5 hash of DDFs/DRFs?" 的猜测。

以上三条都有合成数据自检覆盖，但自检只证明解析自洽，
**不证明与真实 EFS 样本逐字节一致**。
"""

import base64
import hashlib
import os
import struct

try:  # 包内导入
    from .aes import AES, cbc_decrypt, cbc_encrypt
except ImportError:  # 直接以脚本运行 mkit/efs.py
    import os as _os
    import sys as _sys

    _sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
    from mkit.aes import AES, cbc_decrypt, cbc_encrypt

__all__ = [
    "EfsError",
    "EfsKeyError",
    "EfsAttribute",
    "is_efs_attribute",
    "describe",
    # 对称侧
    "symmetric_algorithm",
    "supported_symmetric_algorithms",
    "decrypt_with_fek",
    # RSA 私钥：DER/PEM 解析
    "RsaPrivateKey",
    "RsaPublicKey",
    "parse_private_key_der",
    "load_private_key",
    "decode_pem_key",
    "der_structure_kind",
    # PKCS#1 v1.5
    "pkcs1v15_encrypt",
    "pkcs1v15_unpad",
    # FEK 解密链
    "split_fek",
    "decrypt_fek",
    "decrypt_fek_from_efs",
    "parse_efs_file_header",
    "build_efs_file_container",
    "decrypt_file",
]


# --------------------------------------------------------------------------
# 常量
# --------------------------------------------------------------------------
EFS_HEADER_SIZE = 0x4C      # EFS_ATTR_HEADER
DF_HEADER_SIZE = 0x14       # EFS_DF_HEADER
DF_ARRAY_HEADER_SIZE = 0x04  # EFS_DF_ARRAY_HEADER（只有 df_count）
CRED_HEADER_SIZE = 0x1C     # EFS_DF_CREDENTIAL_HEADER
THUMBPRINT_HEADER_SIZE = 0x14  # EFS_DF_CERTIFICATE_THUMBPRINT_HEADER

# ntfs.sys 会 BSOD 的长度：<= 0x54 或 > 0x40000 视为非法属性。
MIN_EFS_LENGTH = 0x54
MAX_EFS_LENGTH = 0x40000

MAX_DF_COUNT = 256          # 防御：字段数上限

CRED_TYPE_NAMES = {
    0: "unknown",
    1: "cryptoapi-container",
    2: "unexpected",
    3: "certificate-thumbprint",
}

# CALG_* 里 EFS 可能用到的对称算法 ID（用于判断 EFS_KEY_INFO 猜测是否可信）
KNOWN_ALGIDS = {
    0x00000000: "CALG_NONE",
    0x00006602: "CALG_3DES",
    0x00006603: "CALG_3DES_112",
    0x0000660E: "CALG_AES_128",
    0x0000660F: "CALG_AES_192",
    0x00006610: "CALG_AES_256",
    0x00006801: "CALG_RC4",
}

# 常见公钥算法 OID（只做字符串匹配，不解析证书语义）
KNOWN_OIDS = {
    "1.2.840.113549.1.1.1": "rsaEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.10045.2.1": "id-ecPublicKey",
    "1.3.14.3.2.26": "sha1",
}


class EfsError(ValueError):
    """``$EFS`` 属性格式错误（长度/偏移越界、结构不自洽等）。"""


class EfsKeyError(EfsError):
    """私钥 / RSA / 填充 / FEK 相关错误（区别于属性结构错误，便于调用方分类）。

    继承 :class:`EfsError`，所以只捕获 ``EfsError`` 的调用方行为不变。
    """


# --------------------------------------------------------------------------
# 基础读取
# --------------------------------------------------------------------------
def _u32(buf, off):
    if off < 0 or off + 4 > len(buf):
        raise EfsError("读取 u32 越界：偏移 0x%X，缓冲区 %d 字节" % (off, len(buf)))
    return struct.unpack_from("<I", buf, off)[0]


def _slice(buf, off, size, what="数据"):
    if off < 0 or size < 0 or off + size > len(buf):
        raise EfsError(
            "%s 越界：偏移 0x%X + 长度 0x%X，缓冲区 %d 字节"
            % (what, off, size, len(buf))
        )
    return bytes(buf[off:off + size])


def _sid_to_str(raw):
    """二进制 SID -> ``S-1-5-21-...``；格式不对返回 None。"""
    if not raw or len(raw) < 8:
        return None
    rev = raw[0]
    count = raw[1]
    if rev != 1:
        return None
    if len(raw) < 8 + 4 * count:
        return None
    auth = int.from_bytes(raw[2:8], "big")
    parts = ["S", str(rev), str(auth)]
    for i in range(count):
        parts.append(str(int.from_bytes(raw[8 + 4 * i:12 + 4 * i], "little")))
    return "-".join(parts)


def _read_string(buf, off, limit=None):
    """读 NUL 结尾字符串。

    EFS 里容器名 / 提供者名 / 用户名（lpDisplayInformation）是 UTF-16LE
    宽字符串，所以先按两字节步进扫 ``00 00`` 终止符并按 UTF-16LE 解码；
    解不出可打印字符时再回退单字节 UTF-8 / latin-1。
    编码判定属推断，见模块 docstring「推断部分」第 2 条。
    """
    n = len(buf) if limit is None else min(limit, len(buf))
    if off <= 0 or off >= n:
        return ""
    end = off
    while end + 1 < n and not (buf[end] == 0 and buf[end + 1] == 0):
        end += 2
    raw = bytes(buf[off:end])
    if raw:
        try:
            cand = raw.decode("utf-16-le")
        except UnicodeDecodeError:
            cand = ""
        if cand and all(ch.isprintable() for ch in cand):
            return cand
    end = off
    while end < n and buf[end] != 0:
        end += 1
    raw = bytes(buf[off:end])
    for enc in ("utf-8", "latin-1"):
        try:
            s = raw.decode(enc).strip()
        except UnicodeDecodeError:
            continue
        if s and all(ch.isprintable() for ch in s):
            return s
    return ""


def _oid_to_str(body):
    """DER OBJECT IDENTIFIER 内容字节 -> 点分 OID 字符串。"""
    if not body:
        return None
    first = body[0]
    if first < 40:
        arcs = [0, first]
    elif first < 80:
        arcs = [1, first - 40]
    else:
        arcs = [2, first - 80]
    val = 0
    pending = False
    for byte in body[1:]:
        val = (val << 7) | (byte & 0x7F)
        pending = bool(byte & 0x80)
        if not pending:
            arcs.append(val)
            val = 0
    if pending:  # 截断的 OID
        return None
    return ".".join(str(a) for a in arcs)


def _der_prefix_oid(blob, max_scan=64):
    """在 DER 前缀里找第一个 OBJECT IDENTIFIER 并解出点分 OID。

    只做浅层 tag 扫描，不解析 X.509 语义（本模块刻意不碰证书内部）。
    """
    limit = min(len(blob), max_scan)
    i = 0
    while i + 1 < limit:
        if blob[i] == 0x06:
            ln = blob[i + 1]
            if 0 < ln < 0x80 and i + 2 + ln <= limit:
                oid = _oid_to_str(blob[i + 2:i + 2 + ln])
                if oid:
                    return oid
        i += 1
    return None


def _guess_key_info(fek_blob):
    """猜测 FEK 开头的 ``EFS_KEY_INFO``（version/entropy_size/algid/key_size）。

    推断项，见模块 docstring「推断部分」第 1 条。只有在 algid 落在已知
    CALG 集合、且各字段取值合理时才返回，否则返回 None。
    """
    if len(fek_blob) < 16:
        return None
    version, entropy_size, algid, key_size = struct.unpack_from("<IIII", fek_blob, 0)
    if version not in (0, 1, 2):
        return None
    if entropy_size > 0x100:
        return None
    if algid not in KNOWN_ALGIDS:
        return None
    return {
        "version": version,
        "entropy_size": entropy_size,
        "algid": algid,
        "algid_name": KNOWN_ALGIDS[algid],
        "key_size": key_size,
        "inferred": True,
    }


# --------------------------------------------------------------------------
# 主体
# --------------------------------------------------------------------------
class EfsAttribute:
    """一个 ``$EFS`` 属性（NTFS 0x100 命名流 ``$EFS``）的解析器。

    构造时严格校验头部，校验不过抛 :class:`EfsError`。
    解析结果全部缓存在实例上，重复调用不会重复解析。
    """

    def __init__(self, data):
        if isinstance(data, memoryview):
            data = data.tobytes()
        if not isinstance(data, (bytes, bytearray)):
            raise EfsError("需要 bytes/bytearray，收到 %r" % type(data).__name__)
        self.data = bytes(data)
        self.header = self._parse_header()
        self.ddfs = self._parse_df_array(self.header["offset_to_ddf_array"], "ddf")
        self.drfs = self._parse_df_array(self.header["offset_to_drf_array"], "drf")

    # -- 头部 --------------------------------------------------------------
    def _parse_header(self):
        buf = self.data
        if len(buf) < EFS_HEADER_SIZE:
            raise EfsError(
                "缓冲区只有 %d 字节，放不下 %d 字节的 $EFS 头"
                % (len(buf), EFS_HEADER_SIZE)
            )
        length, state, version, crypto_api_version = struct.unpack_from("<IIII", buf, 0)
        if length < MIN_EFS_LENGTH or length > MAX_EFS_LENGTH:
            raise EfsError(
                "$EFS 头 length=0x%X 越界（合法区间 0x%X..0x%X）"
                % (length, MIN_EFS_LENGTH, MAX_EFS_LENGTH)
            )
        if length > len(buf):
            raise EfsError(
                "$EFS 头 length=0x%X 超过缓冲区 %d 字节" % (length, len(buf))
            )
        if state > 0xFF:
            raise EfsError("$EFS 头 state=0x%X 不合理" % state)
        if version > 8:
            raise EfsError("$EFS 头 version=0x%X 不合理" % version)
        if crypto_api_version > 8:
            raise EfsError(
                "$EFS 头 crypto_api_version=0x%X 不合理" % crypto_api_version
            )
        ddf_off, drf_off, reserved = struct.unpack_from("<III", buf, 0x40)
        for name, off in (
            ("offset_to_ddf_array", ddf_off),
            ("offset_to_drf_array", drf_off),
        ):
            if off and not (EFS_HEADER_SIZE <= off < length):
                raise EfsError(
                    "$EFS 头 %s=0x%X 落在合法区间 [0x%X, 0x%X) 之外"
                    % (name, off, EFS_HEADER_SIZE, length)
                )
        return {
            "length": length,
            "header_len": length,  # 别名，兼容任务书里的字段名
            "state": state,
            "version": version,
            "crypto_api_version": crypto_api_version,
            "file_guid": self._guid(buf[0x10:0x20]),
            "ddf_digest": buf[0x20:0x30].hex(),
            "drf_digest": buf[0x30:0x40].hex(),
            "offset_to_ddf_array": ddf_off,
            "offset_to_drf_array": drf_off,
            "reserved": reserved,
        }

    @staticmethod
    def _guid(raw):
        if len(raw) != 16:
            return ""
        d1, d2, d3 = struct.unpack_from("<IHH", raw, 0)
        rest = raw[8:16]
        return "{%08X-%04X-%04X-%s-%s}" % (
            d1, d2, d3, rest[:2].hex().upper(), rest[2:].hex().upper()
        )

    # -- DDF / DRF 数组 ----------------------------------------------------
    def _parse_df_array(self, offset, kind):
        if not offset:
            return []
        buf = self.data
        limit = self.header["length"]
        if offset + DF_ARRAY_HEADER_SIZE > limit:
            raise EfsError(
                "%s 数组头偏移 0x%X 越界（属性长度 0x%X）" % (kind, offset, limit)
            )
        count = _u32(buf, offset)
        if count > MAX_DF_COUNT:
            raise EfsError("%s 数组字段数 %d 超过上限 %d" % (kind, count, MAX_DF_COUNT))
        out = []
        pos = offset + DF_ARRAY_HEADER_SIZE
        for i in range(count):
            if pos + DF_HEADER_SIZE > limit:
                raise EfsError(
                    "%s[%d] 偏移 0x%X 越界（属性长度 0x%X）" % (kind, i, pos, limit)
                )
            field = self._parse_df(pos, i, kind)
            out.append(field)
            pos += field["length"]
        return out

    def _parse_df(self, offset, index, kind):
        buf = self.data
        limit = self.header["length"]
        df_length, cred_offset, fek_size, fek_offset, unknown1 = struct.unpack_from(
            "<IIIII", buf, offset
        )
        if df_length < DF_HEADER_SIZE:
            raise EfsError(
                "%s[%d] df_length=0x%X 小于头部大小 0x%X"
                % (kind, index, df_length, DF_HEADER_SIZE)
            )
        if offset + df_length > limit:
            raise EfsError(
                "%s[%d] df_length=0x%X 超出属性长度 0x%X（起点 0x%X）"
                % (kind, index, df_length, limit, offset)
            )
        fek = b""
        fek_abs = 0
        if fek_size:
            fek_abs = offset + fek_offset
            if fek_offset < DF_HEADER_SIZE or fek_abs + fek_size > offset + df_length:
                raise EfsError(
                    "%s[%d] FEK 越界：偏移 0x%X + 长度 0x%X 超出字段长度 0x%X"
                    % (kind, index, fek_offset, fek_size, df_length)
                )
            fek = _slice(buf, fek_abs, fek_size, "加密 FEK")
        credential = None
        if cred_offset:
            if cred_offset < DF_HEADER_SIZE or offset + cred_offset >= offset + df_length:
                raise EfsError(
                    "%s[%d] cred_header_offset=0x%X 越界（字段长度 0x%X）"
                    % (kind, index, cred_offset, df_length)
                )
            credential = self._parse_credential(
                offset + cred_offset, offset + df_length, kind, index
            )
        return {
            "source": kind,
            "index": index,
            "offset": offset,
            "length": df_length,
            "cred_header_offset": cred_offset,
            "fek_size": fek_size,
            "fek_offset": fek_offset,
            "fek_abs_offset": fek_abs,
            "unknown1": unknown1,
            "encrypted_fek": fek,
            "credential": credential,
        }

    # -- 凭据 --------------------------------------------------------------
    def _parse_credential(self, base, limit, kind, index):
        buf = self.data
        if base + CRED_HEADER_SIZE > limit:
            raise EfsError(
                "%s[%d] 凭据头偏移 0x%X 越界（字段结束 0x%X）"
                % (kind, index, base, limit)
            )
        cred_length, sid_offset, cred_type = struct.unpack_from("<III", buf, base)
        if cred_length < CRED_HEADER_SIZE:
            raise EfsError(
                "%s[%d] cred_length=0x%X 小于头部大小 0x%X"
                % (kind, index, cred_length, CRED_HEADER_SIZE)
            )
        if base + cred_length > limit:
            raise EfsError(
                "%s[%d] cred_length=0x%X 超出所属字段（结束 0x%X）"
                % (kind, index, cred_length, limit)
            )
        sid = None
        if sid_offset:
            if sid_offset < CRED_HEADER_SIZE or sid_offset >= cred_length:
                raise EfsError(
                    "%s[%d] sid_offset=0x%X 越界（cred_length=0x%X）"
                    % (kind, index, sid_offset, cred_length)
                )
            sid = _sid_to_str(buf[base + sid_offset:base + cred_length])

        out = {
            "source": kind,
            "field_index": index,
            "type": cred_type,
            "type_name": CRED_TYPE_NAMES.get(cred_type, "unknown"),
            "cred_length": cred_length,
            "sid_offset": sid_offset,
            "sid": sid,
            "user_name": "",
            "container_name": "",
            "provider_name": "",
            "certificate": None,
            "public_key": None,
            "thumbprint": None,
        }

        if cred_type == 1:
            # CryptoAPI 容器
            cont_off, prov_off, pk_off, pk_size = struct.unpack_from(
                "<IIII", buf, base + 0x0C
            )
            out["container_name"] = _read_string(buf, base + cont_off if cont_off else 0, base + cred_length)
            out["provider_name"] = _read_string(buf, base + prov_off if prov_off else 0, base + cred_length)
            if pk_off and pk_size:
                if pk_off >= cred_length or pk_off + pk_size > cred_length:
                    raise EfsError(
                        "%s[%d] 公钥 blob 越界：偏移 0x%X + 长度 0x%X > cred_length 0x%X"
                        % (kind, index, pk_off, pk_size, cred_length)
                    )
                blob = _slice(buf, base + pk_off, pk_size, "公钥 blob")
                oid = _der_prefix_oid(blob)
                out["public_key"] = {
                    "length": pk_size,
                    "offset": pk_off,
                    "prefix_hex": blob[:16].hex(),
                    "algorithm_oid": oid,
                    "algorithm_name": KNOWN_OIDS.get(oid),
                    "sha1": hashlib.sha1(blob).hexdigest(),
                }
                out["certificate"] = out["public_key"]
        elif cred_type == 3:
            # 证书指纹
            tp_hdr_size, tp_hdr_off = struct.unpack_from("<II", buf, base + 0x0C)
            if tp_hdr_off:
                if tp_hdr_off < CRED_HEADER_SIZE or tp_hdr_off + THUMBPRINT_HEADER_SIZE > cred_length:
                    raise EfsError(
                        "%s[%d] 证书指纹头越界：偏移 0x%X（cred_length=0x%X）"
                        % (kind, index, tp_hdr_off, cred_length)
                    )
                tbase = base + tp_hdr_off
                t_off, t_size, tc_off, tp_off, tu_off = struct.unpack_from(
                    "<IIIII", buf, tbase
                )
                if t_size:
                    if t_off + t_size > cred_length:
                        raise EfsError(
                            "%s[%d] 证书指纹越界：偏移 0x%X + 长度 0x%X > cred_length 0x%X"
                            % (kind, index, t_off, t_size, cred_length)
                        )
                    thumb = _slice(buf, tbase + t_off, t_size, "证书指纹")
                    out["thumbprint"] = {
                        "length": t_size,
                        "offset": t_off,
                        "hex": thumb.hex(),
                    }
                out["thumbprint_header_size"] = tp_hdr_size
                out["thumbprint_header_offset"] = tp_hdr_off
                out["container_name"] = _read_string(
                    buf, tbase + tc_off if tc_off else 0, base + cred_length
                )
                out["provider_name"] = _read_string(
                    buf, tbase + tp_off if tp_off else 0, base + cred_length
                )
                out["user_name"] = _read_string(
                    buf, tbase + tu_off if tu_off else 0, base + cred_length
                )
        return out

    # -- 公开接口 ----------------------------------------------------------
    def info(self):
        """结构化摘要（只含头部与计数，不含大块字节）。"""
        h = dict(self.header)
        h["is_efs"] = True
        h["buffer_len"] = len(self.data)
        h["trailing_bytes"] = len(self.data) - self.header["length"]
        h["ddf_count"] = len(self.ddfs)
        h["drf_count"] = len(self.drfs)
        creds = self.credentials()
        h["credential_count"] = len(creds)
        h["user_sids"] = [c["sid"] for c in creds if c["sid"]]
        h["user_names"] = [c["user_name"] for c in creds if c["user_name"]]
        h["key_info_count"] = len(self.key_infos())
        h["notes"] = [
            "字段名以 ntfs-3g layout.h 的 EFS_ATTR_HEADER 为准；"
            "任务书里的 type/data_len 实为 version/crypto_api_version。",
            "file_guid 之外的 0x20/0x30 两段 16 字节语义（DDF/DRF 摘要）为推断。",
            "FEK 由用户证书公钥 RSA 加密：给私钥时 decrypt_fek_from_efs() / "
            "decrypt_file() 可解出（本模块已实现 RSA + PKCS#1 v1.5）。",
        ]
        return h

    def credentials(self):
        """DDF / DRF 里的凭据列表（每项含 SID、用户名、容器名、公钥 blob 摘要）。"""
        out = []
        for field in self.ddfs + self.drfs:
            if field["credential"] is not None:
                out.append(dict(field["credential"]))
        return out

    def recovery_fields(self):
        """DRF（数据恢复字段）列表。"""
        return [self._public_field(f) for f in self.drfs]

    def key_infos(self):
        """每个 DDF/DRF 的 FEK 信息（含加密后的 FEK 原始字节）。"""
        out = []
        for field in self.ddfs + self.drfs:
            fek = field["encrypted_fek"]
            guess = _guess_key_info(fek)
            out.append({
                "source": field["source"],
                "index": field["index"],
                "fek_size": field["fek_size"],
                "fek_offset": field["fek_offset"],
                "fek_abs_offset": field["fek_abs_offset"],
                "encrypted_fek": fek,
                "encrypted_fek_hex": fek.hex(),
                "encrypted_fek_len": len(fek),
                "key_info": guess,
                "inferred": guess is not None,
                "note": "FEK 由用户证书公钥 RSA 加密；私钥 + decrypt_fek() 可解出",
            })
        return out

    @staticmethod
    def _public_field(field):
        out = dict(field)
        out.pop("encrypted_fek", None)
        if out.get("credential"):
            out["credential"] = dict(out["credential"])
        return out

    def __repr__(self):
        return "<EfsAttribute len=%d ddf=%d drf=%d creds=%d>" % (
            self.header["length"],
            len(self.ddfs),
            len(self.drfs),
            len(self.credentials()),
        )


# --------------------------------------------------------------------------
# 模块级函数
# --------------------------------------------------------------------------
def is_efs_attribute(data):
    """判断一段字节是否是合法的 ``$EFS`` 属性内容。

    判定依据：头部 length/state/version 合理性 + DDF/DRF 偏移可解析，
    并要求至少两个正向信号（数组可解析 / 长度吻合 / state+version 正常）。
    """
    try:
        attr = EfsAttribute(data)
    except Exception:
        return False
    score = 0
    if attr.header["offset_to_ddf_array"]:
        if not attr.ddfs:
            return False
        score += 2
    if attr.header["offset_to_drf_array"]:
        if not attr.drfs:
            return False
        score += 2
    if attr.header["length"] == len(attr.data):
        score += 1
    if attr.header["version"] in (1, 2) and attr.header["state"] in (0, 1):
        score += 1
    return score >= 2


def describe(data):
    """容错版摘要：不是 ``$EFS`` 时返回 ``{"is_efs": False, ...}``，不抛异常。"""
    try:
        attr = EfsAttribute(data)
    except Exception as exc:
        size = None
        try:
            size = len(data)
        except TypeError:
            pass
        return {"is_efs": False, "error": str(exc), "buffer_len": size}
    out = attr.info()
    out["credentials"] = attr.credentials()
    out["recovery_fields"] = attr.recovery_fields()
    out["key_infos"] = [
        {k: v for k, v in ki.items() if k != "encrypted_fek"}
        for ki in attr.key_infos()
    ]
    return out


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def _cfb128_decrypt(key, iv, data):
    cipher = AES(key)
    out = bytearray(len(data))
    prev = bytes(iv)
    for off in range(0, len(data), 16):
        blk = data[off:off + 16]
        keystream = cipher.encrypt_block(prev)
        out[off:off + len(blk)] = _xor(blk, keystream[:len(blk)])
        prev = blk + prev[len(blk):] if len(blk) < 16 else blk
    return bytes(out)


def _cfb128_encrypt(key, iv, data):
    """CFB128 加密（与 :func:`_cfb128_decrypt` 同一反馈结构），供容器构造用。"""
    cipher = AES(key)
    out = bytearray(len(data))
    prev = bytes(iv)
    for off in range(0, len(data), 16):
        blk = bytes(data[off:off + 16])
        keystream = cipher.encrypt_block(prev)
        enc = _xor(blk, keystream[:len(blk)])
        out[off:off + len(enc)] = enc
        prev = (enc + prev[len(enc):])[:16] if len(enc) < 16 else enc
    return bytes(out)


def _strip_pkcs7(data):
    if not data:
        return data
    pad = data[-1]
    if 0 < pad <= 16 and data[-pad:] == bytes([pad]) * pad:
        return data[:-pad]
    return data


def decrypt_with_fek(fek, data, algorithm="aes-cbc", iv=None, unpad=False):
    """用 **已解出的明文 FEK** 解文件数据。

    参数
    ----
    fek : bytes
        16 / 24 / 32 字节的 AES 密钥（明文 FEK，来自用户私钥解密后的结果）。
    data : bytes
        密文。``aes-cbc`` / ``aes-cfb`` 且未给 ``iv`` 时，把前 16 字节当 IV。
    algorithm : str
        ``"aes-cbc"`` / ``"aes-ecb"`` / ``"aes-cfb"``（CFB128）。
    iv : bytes | None
        显式 IV，给了就不再从 ``data`` 头部切。
    unpad : bool
        是否剥离 PKCS#7 填充。

    说明
    ----
    EFS 在文件数据层面用什么组合（CBC 的 IV 是否前置、是否带填充）没有在
    ntfs-3g 文档里确认，所以这里把 IV 与填充都做成显式参数，不做猜测。
    """
    if not isinstance(fek, (bytes, bytearray)):
        raise EfsError("fek 需要 bytes/bytearray")
    fek = bytes(fek)
    if len(fek) not in (16, 24, 32):
        raise EfsError("FEK 长度 %d 字节不合法（只支持 16/24/32）" % len(fek))
    if not isinstance(data, (bytes, bytearray)):
        raise EfsError("data 需要 bytes/bytearray")
    data = bytes(data)
    alg = (algorithm or "").strip().lower().replace("_", "-").replace(" ", "")

    if alg in ("aes-cbc", "aes-cfb", "aes-cfb128", "cbc", "cfb"):
        if iv is None:
            if len(data) < 16:
                raise EfsError("密文不足 16 字节，无法从中取 IV")
            iv = data[:16]
            data = data[16:]
        iv = bytes(iv)
        if len(iv) != 16:
            raise EfsError("IV 必须是 16 字节")
        if len(data) % 16:
            raise EfsError("密文长度 %d 不是 16 的倍数" % len(data))
        if alg in ("aes-cbc", "cbc"):
            out = cbc_decrypt(fek, iv, data)
        else:
            out = _cfb128_decrypt(fek, iv, data)
    elif alg in ("aes-ecb", "ecb"):
        if len(data) % 16:
            raise EfsError("密文长度 %d 不是 16 的倍数" % len(data))
        cipher = AES(fek)
        out = b"".join(cipher.decrypt_block(data[o:o + 16]) for o in range(0, len(data), 16))
    else:
        raise EfsError("不支持的算法 %r（支持 aes-cbc / aes-ecb / aes-cfb）" % algorithm)

    return _strip_pkcs7(out) if unpad else out


# --------------------------------------------------------------------------
# DER TLV（PKCS#1 / PKCS#8 私钥用；标准库没有 ASN.1 解析器，自己写）
# --------------------------------------------------------------------------
DER_INTEGER = 0x02
DER_BIT_STRING = 0x03
DER_OCTET_STRING = 0x04
DER_NULL = 0x05
DER_OID = 0x06
DER_SEQUENCE = 0x30
DER_CONTEXT_0 = 0xA0

OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1"
OID_RSASSA_PSS = "1.2.840.113549.1.1.10"
OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1"

# PKCS#12 / PKCS#5 的 PBE 算法 OID：出现在 PKCS#8 的 AlgorithmIdentifier 里
# 就说明整个私钥是「口令加密」的 EncryptedPrivateKeyInfo，不是明文私钥。
PBE_OIDS = {
    "1.2.840.113549.1.5.3": "pbeWithMD5AndDES-CBC",
    "1.2.840.113549.1.5.6": "pbeWithMD5AndRC2-CBC",
    "1.2.840.113549.1.5.10": "pbeWithSHA1AndDES-CBC",
    "1.2.840.113549.1.5.11": "pbeWithSHA1AndRC2-CBC",
    "1.2.840.113549.1.5.13": "PBES2",
    "1.2.840.113549.1.12.1.3": "pbeWithSHAAnd3-KeyTripleDES-CBC",
    "1.2.840.113549.1.12.1.4": "pbeWithSHAAnd40BitRC2-CBC",
    "1.2.840.113549.1.12.1.6": "pbeWithSHAAndTwofish-CBC",
}


def _as_bytes(value, what="数据"):
    """memoryview / bytearray -> bytes；其它类型给明确错误。"""
    if isinstance(value, memoryview):
        return value.tobytes()
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    raise EfsKeyError("%s 需要 bytes/bytearray，收到 %s" % (what, type(value).__name__))


def _der_tlv(buf, pos, limit=None):
    """读一个 DER TLV，返回 ``{tag, constructed, cls, start, header_len,
    length, body_off, end}``。

    只接受定长编码（DER 禁止不定长 ``0x80``），长度域最多 4 字节。
    """
    if limit is None:
        limit = len(buf)
    if pos < 0 or pos + 2 > limit:
        raise EfsKeyError(
            "DER 结构截断：偏移 %d 处不足一个 tag+length 头（上限 %d）" % (pos, limit)
        )
    tag = buf[pos]
    if (tag & 0x1F) == 0x1F:
        raise EfsKeyError(
            "DER 0x%02X 处使用高位 tag 号（多字节 tag），本解析器不支持" % tag
        )
    ln_byte = buf[pos + 1]
    if ln_byte < 0x80:
        length = ln_byte
        hdr = 2
    elif ln_byte == 0x80:
        raise EfsKeyError(
            "DER 偏移 %d 处是不定长编码（0x80），DER 不允许" % pos
        )
    else:
        nbytes = ln_byte & 0x7F
        if nbytes > 4:
            raise EfsKeyError("DER 偏移 %d 处长度域 %d 字节，超出支持的 4 字节" % (pos, nbytes))
        if pos + 2 + nbytes > limit:
            raise EfsKeyError("DER 偏移 %d 处长度域被截断" % pos)
        length = int.from_bytes(buf[pos + 2:pos + 2 + nbytes], "big")
        hdr = 2 + nbytes
    body_off = pos + hdr
    end = body_off + length
    if end > limit:
        raise EfsKeyError(
            "DER 长度越界：tag 0x%02X 声明 %d 字节，起点 %d，但缓冲区只到 %d"
            % (tag, length, body_off, limit)
        )
    return {
        "tag": tag,
        "constructed": bool(tag & 0x20),
        "cls": tag >> 6,
        "start": pos,
        "header_len": hdr,
        "length": length,
        "body_off": body_off,
        "end": end,
    }


def _der_children(buf, tlv):
    """遍历 constructed TLV 的直接子元素。"""
    out = []
    pos = tlv["body_off"]
    while pos < tlv["end"]:
        child = _der_tlv(buf, pos, tlv["end"])
        out.append(child)
        pos = child["end"]
    return out


def _der_body(buf, tlv):
    return bytes(buf[tlv["body_off"]:tlv["end"]])


def _der_uint(buf, tlv, what="INTEGER"):
    """DER INTEGER -> 非负 Python int（剥离 DER 的符号前导 0x00）。"""
    if tlv["tag"] != DER_INTEGER:
        raise EfsKeyError(
            "%s 期望 INTEGER(tag 0x02)，实际 tag 0x%02X" % (what, tlv["tag"])
        )
    raw = _der_body(buf, tlv)
    if not raw:
        raise EfsKeyError("%s 长度为 0" % what)
    if raw[0] & 0x80:
        raise EfsKeyError(
            "%s 最高位为 1（DER 里等于负数），私钥参数不接受负值" % what
        )
    return int.from_bytes(raw, "big")


def _der_oid_str(buf, tlv, what="OBJECT IDENTIFIER"):
    if tlv["tag"] != DER_OID:
        raise EfsKeyError("%s 期望 OID(tag 0x06)，实际 tag 0x%02X" % (what, tlv["tag"]))
    oid = _oid_to_str(_der_body(buf, tlv))
    if not oid:
        raise EfsKeyError("%s 内容为空或编码截断" % what)
    return oid


def der_structure_kind(data):
    """猜一个 DER blob 的最外层结构名，**只用于报错**，不做语义解析。"""
    buf = _as_bytes(data, "DER 字节")
    try:
        top = _der_tlv(buf, 0)
    except EfsKeyError as exc:
        return "not-DER(%s)" % exc
    if top["tag"] != DER_SEQUENCE:
        return "tag-0x%02X" % top["tag"]
    try:
        kids = _der_children(buf, top)
    except EfsKeyError:
        return "SEQUENCE(子元素不可遍历)"
    tags = [k["tag"] for k in kids]
    if len(kids) >= 9 and tags[:9] == [DER_INTEGER] * 9:
        return "RSAPrivateKey(PKCS#1)"
    if len(tags) >= 2 and tags[0] == DER_INTEGER and tags[1] == DER_SEQUENCE:
        try:
            alg_kids = _der_children(buf, kids[1])
            oid = _der_oid_str(buf, alg_kids[0])
        except (EfsKeyError, IndexError):
            return "PrivateKeyInfo(PKCS#8, AlgorithmIdentifier 不可读)"
        if oid in PBE_OIDS:
            return "EncryptedPrivateKeyInfo(PKCS#8 加密, %s)" % PBE_OIDS[oid]
        return "PrivateKeyInfo(PKCS#8, algid=%s)" % oid
    return "SEQUENCE[%d](tags=%s)" % (
        len(kids),
        ",".join("0x%02X" % t for t in tags[:5]),
    )


# --------------------------------------------------------------------------
# RSA 私钥 / 公钥
# --------------------------------------------------------------------------
class RsaPublicKey:
    """RSA 公钥（只要 n, e）。只提供「加密一块 EM」的能力，用于构造与自检。

    ``encrypt_block`` 是把一段**已经编码好的** EM 当作整数加密（``m^e mod n``），
    主要用途是造非常规填充块来验证解密侧的校验分支。
    """

    __slots__ = ("n", "e")

    def __init__(self, n, e):
        if not isinstance(n, int) or not isinstance(e, int):
            raise EfsKeyError("RSA 公钥参数必须是整数")
        if n < 5 or n % 2 == 0:
            raise EfsKeyError("RSA 模数 n 必须是大于 4 的奇数")
        if e < 3 or e % 2 == 0:
            raise EfsKeyError("RSA 公钥指数 e 必须是 >= 3 的奇数")
        self.n = n
        self.e = e

    @property
    def bit_size(self):
        return self.n.bit_length()

    @property
    def byte_len(self):
        return (self.n.bit_length() + 7) // 8

    def encrypt_block(self, em):
        """EM（长度必须等于模长）-> 密文。不自证 EM 合法性，只为构造/自检。"""
        em = _as_bytes(em, "EM")
        k = self.byte_len
        if len(em) != k:
            raise EfsKeyError(
                "EM 长度 %d 字节 ≠ 模长 %d 字节（n 为 %d 位）"
                % (len(em), k, self.bit_size)
            )
        m = int.from_bytes(em, "big")
        if m >= self.n:
            raise EfsKeyError("EM 整数值 ≥ n，无法作为 RSA 代表元")
        return pow(m, self.e, self.n).to_bytes(k, "big")

    def encrypt_pkcs1v15(self, message, ps=None):
        return pkcs1v15_encrypt(self, message, ps=ps)

    def __repr__(self):
        return "<RsaPublicKey %d bit>" % self.bit_size


class RsaPrivateKey:
    """RSA 私钥。

    参数来自 PKCS#1 ``RSAPrivateKey``（或 PKCS#8 内层同结构）：
    ``n, e, d, p, q, dp, dq, qinv``。

    解密直接用 ``pow(c, d, n)``：没有 CRT 加速、没有盲化、没有常数时间保证，
    所以 **只适合取证/自检/离线小数据**，不适合当作生产级密码库。
    """

    __slots__ = ("n", "e", "d", "p", "q", "dp", "dq", "qinv", "source")

    def __init__(self, n, e, d, p=None, q=None, dp=None, dq=None, qinv=None,
                 source="unknown"):
        if not all(isinstance(v, int) for v in (n, e, d)):
            raise EfsKeyError("RSA 私钥的 n/e/d 必须是整数")
        if n < 5 or n % 2 == 0:
            raise EfsKeyError("RSA 模数 n 必须是大于 4 的奇数")
        if e < 3 or e % 2 == 0:
            raise EfsKeyError("RSA 公钥指数 e 必须是 >= 3 的奇数")
        if d <= 0:
            raise EfsKeyError("RSA 私钥指数 d 必须为正")
        if d >= n:
            raise EfsKeyError("RSA 私钥指数 d 必须小于 n")
        if p is not None and q is not None:
            if p * q != n:
                raise EfsKeyError(
                    "RSA 参数自相矛盾：p*q != n（p=%d 位, q=%d 位）"
                    % (p.bit_length(), q.bit_length())
                )
        self.n = n
        self.e = e
        self.d = d
        self.p = p
        self.q = q
        self.dp = dp
        self.dq = dq
        self.qinv = qinv
        self.source = source

    @property
    def bit_size(self):
        return self.n.bit_length()

    @property
    def byte_len(self):
        return (self.n.bit_length() + 7) // 8

    def public_key(self):
        return RsaPublicKey(self.n, self.e)

    def decrypt_raw(self, ciphertext):
        """裸 RSA 解密：返回 k 字节的 EM（大端、左侧补齐）。"""
        ct = _as_bytes(ciphertext, "RSA 密文")
        k = self.byte_len
        if len(ct) != k:
            raise EfsKeyError(
                "RSA 密文长度 %d 字节 ≠ 模长 %d 字节（n 为 %d 位）"
                % (len(ct), k, self.bit_size)
            )
        c = int.from_bytes(ct, "big")
        if c >= self.n:
            raise EfsKeyError("RSA 密文整数值 ≥ n，不是合法代表元")
        return pow(c, self.d, self.n).to_bytes(k, "big")

    def decrypt_pkcs1v15(self, ciphertext):
        """裸解密 + PKCS#1 v1.5 去填充。填充不合规抛 :class:`EfsKeyError`。"""
        return pkcs1v15_unpad(self.decrypt_raw(ciphertext))

    def as_dict(self, private=False):
        out = {"n": self.n, "e": self.e, "n_bits": self.bit_size,
               "byte_len": self.byte_len, "source": self.source,
               "has_crt_params": self.p is not None and self.q is not None}
        if private:
            out.update({"d": self.d, "p": self.p, "q": self.q})
        return out

    def __repr__(self):
        return "<RsaPrivateKey %d bit source=%s>" % (self.bit_size, self.source)


def pkcs1v15_unpad(em):
    """PKCS#1 v1.5 加密块 ``00 02 || PS || 00 || M`` -> ``M``。

    每一处不合规都抛错，绝不把半截数据当成功结果返回。
    """
    em = _as_bytes(em, "EM")
    if len(em) < 11:
        raise EfsKeyError("PKCS#1 v1.5 块只有 %d 字节，最少 11 字节" % len(em))
    if em[0] != 0x00:
        raise EfsKeyError(
            "PKCS#1 v1.5 填充错误：EM[0]=0x%02X，应为 0x00"
            "（私钥与密文不匹配，或 RSA 结果超出模长）" % em[0]
        )
    if em[1] != 0x02:
        raise EfsKeyError(
            "PKCS#1 v1.5 填充错误：块类型 0x%02X，应为 0x02"
            "（0x01 是签名块，0x00 是未填充；通常是私钥不对）" % em[1]
        )
    sep = em.find(b"\x00", 2)
    if sep < 0:
        raise EfsKeyError("PKCS#1 v1.5 填充错误：找不到 PS 与 M 之间的 0x00 分隔符")
    ps_len = sep - 2
    if ps_len < 8:
        raise EfsKeyError(
            "PKCS#1 v1.5 填充错误：PS 只有 %d 字节，规定最少 8 字节" % ps_len
        )
    return bytes(em[sep + 1:])


def pkcs1v15_encrypt(pub, message, ps=None):
    """PKCS#1 v1.5 加密（``00 02 || PS || 00 || M``）。

    ``ps`` 只在自检里显式给出以保证可复现；不给就用 ``os.urandom`` 生成
    非零填充字节。
    """
    pub = _as_public_key(pub)
    msg = _as_bytes(message, "明文")
    k = pub.byte_len
    if k < 11:
        raise EfsKeyError("模长只有 %d 字节，放不下 PKCS#1 v1.5 的最小块（11）" % k)
    max_len = k - 11
    if len(msg) > max_len:
        raise EfsKeyError(
            "PKCS#1 v1.5 明文 %d 字节超过上限 %d（模长 %d - PS 最少 8 - 3）"
            % (len(msg), max_len, k)
        )
    ps_len = k - 3 - len(msg)
    if ps is None:
        # os.urandom 可能出 0x00，按 %255+1 映射到 1..255，保持非零
        ps = bytes((b % 255) + 1 for b in os.urandom(ps_len))
    else:
        ps = _as_bytes(ps, "PS")
        if len(ps) != ps_len:
            raise EfsKeyError("PS 长度 %d 与所需 %d 不符" % (len(ps), ps_len))
        if 0x00 in ps:
            raise EfsKeyError("PKCS#1 v1.5 的 PS 不得含 0x00")
    return pub.encrypt_block(b"\x00\x02" + ps + b"\x00" + msg)


def _as_public_key(value):
    if isinstance(value, RsaPublicKey):
        return value
    if isinstance(value, RsaPrivateKey):
        return value.public_key()
    raise EfsKeyError("需要 RsaPublicKey / RsaPrivateKey，收到 %s" % type(value).__name__)


# --------------------------------------------------------------------------
# 私钥解析：PKCS#1 / PKCS#8 / PEM
# --------------------------------------------------------------------------
def _parse_pkcs1(buf, kids, source="pkcs1"):
    """``RSAPrivateKey ::= SEQUENCE { version, n, e, d, p, q, dp, dq, qinv,
    otherPrimeInfos OPTIONAL }``"""
    ints = []
    for i, kid in enumerate(kids):
        if kid["tag"] == DER_INTEGER:
            ints.append(_der_uint(buf, kid, "RSAPrivateKey 第 %d 个 INTEGER" % (i + 1)))
        elif kid["tag"] == DER_CONTEXT_0:
            raise EfsKeyError(
                "RSAPrivateKey 是 multi-prime 形式（version=1 + otherPrimeInfos），"
                "本模块只支持两素数版本"
            )
        else:
            raise EfsKeyError(
                "RSAPrivateKey 第 %d 个元素 tag 0x%02X 不是 INTEGER" % (i + 1, kid["tag"])
            )
    if len(ints) != 9:
        raise EfsKeyError(
            "RSAPrivateKey 需要 9 个 INTEGER（version,n,e,d,p,q,dp,dq,qinv），实际 %d 个"
            % len(ints)
        )
    version = ints[0]
    if version != 0:
        raise EfsKeyError(
            "RSAPrivateKey.version=%d：只支持 0（两素数），1 是 multi-prime" % version
        )
    return RsaPrivateKey(
        n=ints[1], e=ints[2], d=ints[3],
        p=ints[4], q=ints[5], dp=ints[6], dq=ints[7], qinv=ints[8],
        source=source,
    )


def _parse_pkcs8(buf, kids):
    """``PrivateKeyInfo ::= SEQUENCE { version, AlgorithmIdentifier,
    OCTET STRING privateKey, attributes OPTIONAL }``"""
    version = _der_uint(buf, kids[0], "PrivateKeyInfo.version")
    if version not in (0, 1):
        raise EfsKeyError("PrivateKeyInfo.version=%d 不合理（应为 0 或 1）" % version)
    alg = kids[1]
    if alg["tag"] != DER_SEQUENCE:
        raise EfsKeyError(
            "PrivateKeyInfo 第 2 个元素应为 AlgorithmIdentifier SEQUENCE，实际 tag 0x%02X"
            % alg["tag"]
        )
    alg_kids = _der_children(buf, alg)
    if not alg_kids:
        raise EfsKeyError("AlgorithmIdentifier 为空")
    oid = _der_oid_str(buf, alg_kids[0], "AlgorithmIdentifier.algorithm")
    if oid in PBE_OIDS:
        raise EfsKeyError(
            "这是加密的 PKCS#8（EncryptedPrivateKeyInfo，算法 %s / %s），"
            "需要口令解密，本模块不做" % (PBE_OIDS[oid], oid)
        )
    if oid == OID_RSASSA_PSS:
        raise EfsKeyError(
            "PKCS#8 的 AlgorithmIdentifier 是 RSASSA-PSS（%s），"
            "只支持 rsaEncryption（%s）" % (OID_RSASSA_PSS, OID_RSA_ENCRYPTION)
        )
    if oid != OID_RSA_ENCRYPTION:
        name = KNOWN_OIDS.get(oid) or "未知 OID"
        raise EfsKeyError(
            "PKCS#8 的 AlgorithmIdentifier 是 %s（%s），不是 rsaEncryption："
            "本模块只解析 RSA 私钥" % (oid, name)
        )
    inner = None
    for kid in kids[2:]:
        if kid["tag"] == DER_OCTET_STRING:
            inner = _der_body(buf, kid)
            break
    if inner is None:
        raise EfsKeyError("PrivateKeyInfo 缺少 privateKey OCTET STRING")
    nested = _der_tlv(inner, 0)
    if nested["tag"] != DER_SEQUENCE:
        raise EfsKeyError(
            "OCTET STRING 里的 privateKey 最外层不是 SEQUENCE（tag 0x%02X）"
            % nested["tag"]
        )
    if nested["end"] != len(inner):
        raise EfsKeyError(
            "OCTET STRING 里的 RSAPrivateKey 末尾多出 %d 字节"
            % (len(inner) - nested["end"])
        )
    return _parse_pkcs1(inner, _der_children(inner, nested), source="pkcs8")


def parse_private_key_der(data):
    """DER 字节 -> :class:`RsaPrivateKey`。

    自动区分 ``RSAPrivateKey``（PKCS#1，子元素全 INTEGER）与
    ``PrivateKeyInfo``（PKCS#8，第 2 个子元素是 SEQUENCE）。不认识的结构
    抛 :class:`EfsKeyError` 并在消息里点名它是哪种结构。
    """
    buf = _as_bytes(data, "私钥 DER")
    if not buf:
        raise EfsKeyError("私钥 DER 为空")
    top = _der_tlv(buf, 0)
    if top["tag"] != DER_SEQUENCE:
        raise EfsKeyError(
            "私钥 DER 最外层不是 SEQUENCE（tag 0x%02X），识别为 %s"
            % (top["tag"], der_structure_kind(buf))
        )
    if top["end"] != len(buf):
        raise EfsKeyError(
            "私钥 DER 末尾多出 %d 字节（TLV 结束于 %d，缓冲区 %d）"
            % (len(buf) - top["end"], top["end"], len(buf))
        )
    kids = _der_children(buf, top)
    if not kids:
        raise EfsKeyError("私钥 DER 的 SEQUENCE 是空的")
    if len(kids) >= 2 and kids[0]["tag"] == DER_INTEGER and kids[1]["tag"] == DER_SEQUENCE:
        return _parse_pkcs8(buf, kids)
    if len(kids) >= 2 and kids[0]["tag"] == DER_INTEGER:
        return _parse_pkcs1(buf, kids)
    raise EfsKeyError(
        "SEQUENCE 里既不是 RSAPrivateKey（9 个 INTEGER）也不是 PrivateKeyInfo"
        "（INTEGER + AlgorithmIdentifier）；实际结构 %s" % der_structure_kind(buf)
    )


PEM_LABELS = {
    "RSA PRIVATE KEY": "pkcs1",
    "PRIVATE KEY": "pkcs8",
}


def decode_pem_key(pem):
    """PEM 文本 -> ``(label, DER 字节)``。

    只做「标签识别 + base64 解码」，不做任何口令解密：
    ``ENCRYPTED PRIVATE KEY`` / ``EC PRIVATE KEY`` / ``DSA PRIVATE KEY`` /
    ``OPENSSH PRIVATE KEY`` 以及带 ``Proc-Type: 4,ENCRYPTED`` 的传统 PEM
    都会抛 :class:`EfsKeyError` 并说明原因。
    """
    if isinstance(pem, (bytes, bytearray, memoryview)):
        try:
            text = _as_bytes(pem, "PEM").decode("ascii")
        except UnicodeDecodeError:
            raise EfsKeyError("PEM 里有非 ASCII 字节，不是文本 PEM")
    elif isinstance(pem, str):
        text = pem
    else:
        raise EfsKeyError("PEM 需要 str 或 bytes，收到 %s" % type(pem).__name__)

    begin = text.find("-----BEGIN ")
    if begin < 0:
        raise EfsKeyError("不是 PEM：找不到 ``-----BEGIN ...-----`` 标记")
    label_end = text.find("-----", begin + 11)
    if label_end < 0:
        raise EfsKeyError("PEM 的 BEGIN 行不完整（缺少结尾 ``-----``）")
    label = text[begin + 11:label_end].strip().upper()
    end_marker = "-----END %s-----" % label
    end_pos = text.find(end_marker, label_end)
    if end_pos < 0:
        raise EfsKeyError("PEM 缺少 %s" % end_marker)

    body = text[label_end + 5:end_pos]
    headers = []
    b64_lines = []
    for line in body.splitlines():
        line = line.strip()
        if not line:
            continue
        if ":" in line:          # Proc-Type / DEK-Info 之类的 PEM 头
            headers.append(line)
        else:
            b64_lines.append(line)
    if headers:
        raise EfsKeyError(
            "PEM 是传统口令加密格式（%s），需要口令解密，本模块不做"
            % "; ".join(headers)[:80]
        )
    if label not in PEM_LABELS:
        raise EfsKeyError(
            "PEM 标签 %r 不支持：只支持 'RSA PRIVATE KEY'（PKCS#1）与 "
            "'PRIVATE KEY'（PKCS#8）；EC/DSA/OpenSSH/加密私钥不在此列" % label
        )
    if not b64_lines:
        raise EfsKeyError("PEM 内容为空（BEGIN/END 之间没有 base64）")
    b64 = "".join(b64_lines)
    try:
        der = base64.b64decode(b64, validate=True)
    except Exception as exc:
        raise EfsKeyError("PEM base64 解码失败：%s" % exc)
    if not der:
        raise EfsKeyError("PEM base64 解出 0 字节")
    return label, der


def load_private_key(src):
    """统一入口：接受 :class:`RsaPrivateKey` / DER bytes / PEM bytes / PEM str。"""
    if isinstance(src, RsaPrivateKey):
        return src
    if isinstance(src, RsaPublicKey):
        raise EfsKeyError("这里需要私钥，收到的是公钥")
    if isinstance(src, str):
        label, der = decode_pem_key(src)
        key = parse_private_key_der(der)
        key.source = "pem-" + PEM_LABELS[label]
        return key
    if isinstance(src, (bytes, bytearray, memoryview)):
        blob = _as_bytes(src, "私钥")
        stripped = blob.lstrip()
        if stripped.startswith(b"-----BEGIN "):
            label, der = decode_pem_key(blob)
            key = parse_private_key_der(der)
            key.source = "pem-" + PEM_LABELS[label]
            return key
        return parse_private_key_der(blob)
    raise EfsKeyError(
        "私钥需要 RsaPrivateKey / bytes / str，收到 %s" % type(src).__name__
    )


# --------------------------------------------------------------------------
# FEK 解密链：RSA -> EFS_KEY_INFO -> 对称密钥
# --------------------------------------------------------------------------
FEK_KEY_INFO_SIZE = 16


def split_fek(blob):
    """解出的 FEK blob -> ``{"key", "key_info", "inferred", "trailing"}``。

    EFS 的 FEK 通常是 ``EFS_KEY_INFO{version, entropy_size, algid, key_size}``
    16 字节前缀 + 密钥本体，但这一点 ntfs-3g 没写死，属推断（见模块
    docstring）。所以：先按 KEY_INFO 尝试，字段自洽才采用；否则整段当裸密钥
    （只接受 16/24/32 字节），两条路都不成立就抛错，不硬凑。
    """
    raw = _as_bytes(blob, "FEK")
    guess = _guess_key_info(raw)
    if guess is not None and guess["key_size"] in (128, 192, 256):
        need = guess["key_size"] // 8
        if len(raw) >= FEK_KEY_INFO_SIZE + need:
            return {
                "key": raw[FEK_KEY_INFO_SIZE:FEK_KEY_INFO_SIZE + need],
                "key_info": guess,
                "inferred": True,
                "trailing": len(raw) - FEK_KEY_INFO_SIZE - need,
            }
    if len(raw) in (16, 24, 32):
        return {"key": raw, "key_info": None, "inferred": True, "trailing": 0}
    raise EfsKeyError(
        "解出的 FEK %d 字节无法解释：既不是 16 字节 EFS_KEY_INFO + "
        "128/192/256 位密钥，也不是裸 16/24/32 字节密钥" % len(raw)
    )


def decrypt_fek(private_key, encrypted_fek):
    """RSA 解出 FEK 并切出对称密钥。

    返回 ``fek_blob``（RSA 那句的原文）、``key``（对称密钥）、``key_info``
    （能认出来时的 ``EFS_KEY_INFO``）、``key_source``（私钥来源标签）。
    """
    key = load_private_key(private_key)
    ct = _as_bytes(encrypted_fek, "加密 FEK")
    if not ct:
        raise EfsKeyError("加密 FEK 为空（$EFS 里 fek_size=0？）")
    try:
        fek_blob = key.decrypt_pkcs1v15(ct)
    except EfsKeyError as exc:
        raise EfsKeyError(
            "%s（私钥 %s，密文 %d 字节；FEK 必须由同一把私钥对应的证书公钥按 "
            "PKCS#1 v1.5 加密）" % (exc, key.source, len(ct))
        )
    split = split_fek(fek_blob)
    return {
        "fek_blob": fek_blob,
        "fek_blob_len": len(fek_blob),
        "key": split["key"],
        "key_bits": len(split["key"]) * 8,
        "key_info": split["key_info"],
        "inferred": split["inferred"],
        "trailing": split["trailing"],
        "encrypted_len": len(ct),
        "key_source": key.source,
        "key_bit_size": key.bit_size,
    }


def decrypt_fek_from_efs(private_key, efs_data, source="ddf", index=0):
    """从 ``$EFS`` 属性里取第 ``index`` 个 DDF/DRF 的加密 FEK 并解出。"""
    attr = efs_data if isinstance(efs_data, EfsAttribute) else EfsAttribute(efs_data)
    if source == "ddf":
        fields = attr.ddfs
    elif source == "drf":
        fields = attr.drfs
    elif source == "any":
        fields = attr.ddfs + attr.drfs
    else:
        raise EfsError("source 只能是 'ddf' / 'drf' / 'any'，收到 %r" % (source,))
    if not fields:
        raise EfsError("$EFS 里没有 %s 字段，拿不到加密 FEK" % source)
    if not (0 <= index < len(fields)):
        raise EfsError(
            "%s 字段共 %d 个，index=%d 越界" % (source, len(fields), index)
        )
    field = fields[index]
    if not field["encrypted_fek"]:
        raise EfsError("%s[%d] 的 fek_size=0，没有加密 FEK" % (source, index))
    out = decrypt_fek(private_key, field["encrypted_fek"])
    out["source"] = source
    out["index"] = index
    out["fek_abs_offset"] = field["fek_abs_offset"]
    out["credential"] = dict(field["credential"]) if field["credential"] else {}
    return out


# --------------------------------------------------------------------------
# EFS_HEADER（ESK profile）+ 对称算法子集
# --------------------------------------------------------------------------
EFS_FILE_MAGIC = b"ESKEFSH2"
EFS_FILE_HEADER_SIZE = 0x40

# checksum_id -> (hashlib 名称, 摘要长度)
CHECKSUM_ALGORITHMS = {
    1: ("sha256", 32),
    2: ("sha1", 20),
}

# mode -> (decrypt_with_fek 的算法名, 显示名)
CIPHER_MODES = {
    0: ("aes-cbc", "CBC"),
    1: ("aes-ecb", "ECB"),
    2: ("aes-cfb", "CFB128"),
}

SYMMETRIC_ALGORITHMS = {
    0x660E: {"name": "CALG_AES_128", "key_len": 16, "implemented": True},
    0x660F: {"name": "CALG_AES_192", "key_len": 24, "implemented": True},
    0x6610: {"name": "CALG_AES_256", "key_len": 32, "implemented": True},
    0x6602: {
        "name": "CALG_3DES", "key_len": 24, "implemented": False,
        "reason": "mkit.aes 只有 AES，没有 DES/3DES 原语",
    },
    0x6603: {
        "name": "CALG_3DES_112", "key_len": 16, "implemented": False,
        "reason": "mkit.aes 只有 AES，没有 DES/3DES 原语",
    },
    0x6801: {
        "name": "CALG_RC4", "key_len": None, "implemented": False,
        "reason": "mkit.aes 没有 RC4 流密码；且 RC4 无 IV 语义，链模式不同",
    },
}


def symmetric_algorithm(algid):
    """algid -> 算法描述；已知但未实现 / 完全未知都抛明确错误。"""
    info = SYMMETRIC_ALGORITHMS.get(algid)
    if info is None:
        raise EfsError(
            "未知对称算法 algid 0x%X：不在本模块已知 CALG 集合内（%s）"
            % (
                algid,
                ", ".join(
                    "%s(0x%X)" % (v["name"], k)
                    for k, v in sorted(SYMMETRIC_ALGORITHMS.items())
                ),
            )
        )
    if not info["implemented"]:
        raise EfsError(
            "对称算法 %s(0x%X) 未实现：%s；本模块支持的子集只有 "
            "CALG_AES_128/192/256 的 CBC/ECB/CFB128" % (info["name"], algid, info["reason"])
        )
    return dict(info, algid=algid)


def supported_symmetric_algorithms():
    """返回已实现的对称算法列表（按 algid 升序），不含未实现的。"""
    return [
        dict(v, algid=k)
        for k, v in sorted(SYMMETRIC_ALGORITHMS.items())
        if v["implemented"]
    ]


def _digest(name, data):
    if name == "sha256":
        return hashlib.sha256(data).digest()
    if name == "sha1":
        return hashlib.sha1(data).digest()
    raise EfsError("校验和算法 %r 未实现（只支持 sha256 / sha1）" % (name,))


def _pkcs7_pad(data, block=16):
    pad = block - (len(data) % block)
    return bytes(data) + bytes([pad]) * pad


def _encrypt_symmetric(fek, cipher_name, iv, data):
    """对称加密（CBC/ECB/CFB128），供容器构造与自检使用。"""
    if len(data) % 16:
        raise EfsError("待加密数据 %d 字节不是 16 的倍数" % len(data))
    if cipher_name == "aes-cbc":
        return cbc_encrypt(fek, iv, data)
    if cipher_name == "aes-ecb":
        cipher = AES(fek)
        return b"".join(
            cipher.encrypt_block(data[o:o + 16]) for o in range(0, len(data), 16)
        )
    if cipher_name == "aes-cfb":
        return _cfb128_encrypt(fek, iv, data)
    raise EfsError("不支持的链模式 %r（支持 aes-cbc / aes-ecb / aes-cfb）" % cipher_name)


def parse_efs_file_header(data):
    """解析 ESK profile 的 ``EFS_HEADER``（0x40 字节 + checksum）。

    布局（全部小端）::

        0x00  8   magic          b"ESKEFSH2"
        0x08  u32 version        固定 2
        0x0C  u32 algid          CALG_*（见 SYMMETRIC_ALGORITHMS）
        0x10  u32 mode           0=CBC 1=ECB 2=CFB128
        0x14  u32 checksum_id    1=SHA-256 2=SHA-1
        0x18  u32 plaintext_len  声明明文长度（0 表示不校验）
        0x1C  u32 checksum_len   必须等于摘要长度
        0x20  16  iv             链 IV（ECB 忽略）
        0x30  u32 flags          bit0=去 PKCS#7 填充，bit1=checksum 覆盖密文
        0x34  u32 reserved
        0x38  u32 header_len     固定 0x40
        0x3C  u32 reserved2
        0x40  N   checksum       摘要（N = checksum_len）
        之后       ciphertext
    """
    buf = _as_bytes(data, "容器")
    if len(buf) < EFS_FILE_HEADER_SIZE:
        raise EfsError(
            "容器只有 %d 字节，放不下 %d 字节的 EFS_HEADER"
            % (len(buf), EFS_FILE_HEADER_SIZE)
        )
    magic = bytes(buf[:8])
    if magic != EFS_FILE_MAGIC:
        raise EfsError(
            "EFS_HEADER 魔数不符：%r（期望 %r）。本模块只解析 ESK 自定的 "
            "EFS_HEADER profile —— 真实 EFS2 文件头没有公开权威字段表，"
            "不在此猜测" % (magic, EFS_FILE_MAGIC)
        )
    version, algid, mode, checksum_id, plaintext_len, checksum_len = (
        struct.unpack_from("<6I", buf, 0x08)
    )
    if version != 2:
        raise EfsError("EFS_HEADER version=%d，只支持 2" % version)
    if mode not in CIPHER_MODES:
        raise EfsError(
            "未知链模式 mode=%d（0=CBC, 1=ECB, 2=CFB128）" % mode
        )
    if checksum_id not in CHECKSUM_ALGORITHMS:
        raise EfsError(
            "未知校验和算法 checksum_id=%d（已知 1=SHA-256, 2=SHA-1），不猜"
            % checksum_id
        )
    cname, csize = CHECKSUM_ALGORITHMS[checksum_id]
    if checksum_len != csize:
        raise EfsError(
            "checksum_len=%d 与 %s 的摘要长度 %d 不符" % (checksum_len, cname, csize)
        )
    iv = bytes(buf[0x20:0x30])
    flags, reserved, header_len, reserved2 = struct.unpack_from("<4I", buf, 0x30)
    if header_len != EFS_FILE_HEADER_SIZE:
        raise EfsError(
            "header_len=%d，期望 %d" % (header_len, EFS_FILE_HEADER_SIZE)
        )
    data_off = EFS_FILE_HEADER_SIZE + checksum_len
    if data_off > len(buf):
        raise EfsError(
            "容器在 checksum 之后没有密文（数据起点 %d，缓冲区 %d 字节）"
            % (data_off, len(buf))
        )
    checksum = bytes(buf[EFS_FILE_HEADER_SIZE:data_off])
    alg = symmetric_algorithm(algid)     # 不支持/未知的算法在这里就报错
    if alg["key_len"] is None:
        raise EfsError("算法 %s 没有固定密钥长度，本模块不支持" % alg["name"])
    return {
        "valid": True,
        "layout_verified": False,
        "magic": magic.decode("ascii", "replace"),
        "version": version,
        "algid": algid,
        "algorithm": alg["name"],
        "key_len": alg["key_len"],
        "mode": mode,
        "cipher": CIPHER_MODES[mode][0],
        "mode_name": CIPHER_MODES[mode][1],
        "checksum_id": checksum_id,
        "checksum_algorithm": cname,
        "checksum_len": checksum_len,
        "checksum": checksum,
        "checksum_hex": checksum.hex(),
        "checksum_over": "ciphertext" if flags & 2 else "plaintext",
        "unpad": bool(flags & 1),
        "plaintext_len": plaintext_len,
        "iv": iv,
        "flags": flags,
        "reserved": (reserved, reserved2),
        "data_offset": data_off,
        "ciphertext_len": len(buf) - data_off,
    }


def build_efs_file_container(plaintext, fek, algid=0x6610, mode=0, iv=None,
                             checksum_id=1, checksum_over="plaintext", pad=True,
                             checksum_payload=None, cipher_plaintext=None):
    """合成一个 ``EFS_HEADER`` + 密文容器（自检/演示/回归用）。

    ``checksum_payload`` 默认取 ``plaintext``；``cipher_plaintext`` 默认取
    ``plaintext``。两者单独覆盖是为了构造「checksum 与密文不一致」「密文
    被篡改」这类负样本，不改变正常路径的语义。
    """
    alg = symmetric_algorithm(algid)
    key = _as_bytes(fek, "FEK")
    if len(key) != alg["key_len"]:
        raise EfsError(
            "FEK %d 字节与 %s 要求的 %d 字节不符"
            % (len(key), alg["name"], alg["key_len"])
        )
    if mode not in CIPHER_MODES:
        raise EfsError("未知链模式 mode=%d" % mode)
    if checksum_over not in ("plaintext", "ciphertext"):
        raise EfsError("checksum_over 只能是 'plaintext' / 'ciphertext'")
    pt = _as_bytes(plaintext, "明文")
    if iv is None:
        iv = bytes((i * 7 + 3) & 0xFF for i in range(16))   # 确定性 IV，便于复现
    iv = _as_bytes(iv, "IV")
    if len(iv) != 16:
        raise EfsError("IV 必须 16 字节，收到 %d" % len(iv))
    to_encrypt = pt if cipher_plaintext is None else _as_bytes(cipher_plaintext, "待加密明文")
    body = _pkcs7_pad(to_encrypt) if pad else to_encrypt
    if len(body) % 16:
        raise EfsError("pad=False 时待加密长度必须是 16 的倍数")
    ct = _encrypt_symmetric(key, CIPHER_MODES[mode][0], iv, body)
    cname, csize = CHECKSUM_ALGORITHMS[checksum_id]
    target = pt if checksum_payload is None else _as_bytes(checksum_payload, "checksum 输入")
    digest = _digest(cname, ct if checksum_over == "ciphertext" else target)
    flags = (1 if pad else 0) | (2 if checksum_over == "ciphertext" else 0)
    head = (
        EFS_FILE_MAGIC
        + struct.pack("<6I", 2, algid, mode, checksum_id, len(pt), len(digest))
        + iv
        + struct.pack("<4I", flags, 0, EFS_FILE_HEADER_SIZE, 0)
    )
    if len(head) != EFS_FILE_HEADER_SIZE:
        raise EfsError("内部错误：构造出的头部 %d 字节" % len(head))
    return head + digest + ct


def decrypt_file(container, private_key=None, efs_data=None, *,
                 fek=None, header=None, header_offset=0,
                 verify_checksum=True, strict=True):
    """**完整 FEK 链路**：RSA 解 FEK -> EFS_HEADER -> 对称解密 -> 校验 checksum。

    参数
    ----
    container : bytes
        从 ``header_offset`` 起的加密文件数据（``EFS_HEADER`` + checksum + 密文）。
    private_key : RsaPrivateKey | bytes | str
        私钥（DER / PEM 均可）。给了它就必须同时给 ``efs_data``（否则拿不到
        被加密的 FEK）。
    efs_data : bytes | EfsAttribute
        ``$EFS`` 属性内容。默认取 ``ddf[0]`` 的加密 FEK。
    fek : bytes
        已解出的 FEK（裸 16/24/32 字节，或 ``EFS_KEY_INFO`` + 密钥）——绕过
        RSA 那一段，便于调试。
    header : dict
        已经 ``parse_efs_file_header()`` 过的头；给了就不再解析。
    header_offset : int
        ``EFS_HEADER`` 在 ``container`` 里的起点（默认 0）。
    verify_checksum : bool
        是否校验摘要（``False`` 时只解不解验，返回值里 ``ok`` 为 ``None``）。
    strict : bool
        校验失败是否抛错。``True``（默认）抛 :class:`EfsError`；
        ``False`` 时返回 ``plaintext`` 但 ``checksum.ok=False``，调用方自行
        决定（取证场景常需要看「错成什么样」）。

    返回
    ----
    dict：``plaintext`` / ``plaintext_len`` / ``header`` / ``fek`` /
    ``algorithm`` / ``checksum``。**明文与 checksum 结果同时给出**，
    不把「解出了东西」当成「解对了」。

    说明
    ----
    ``EFS_HEADER`` 的字段表见 :func:`parse_efs_file_header`：它是 ESK profile
    （魔数 ``ESKEFSH2`` 保护），真实 EFS2 文件头的同一性未验证
    （``layout_verified=False``）。密钥不对/算法不对时，PKCS#1 v1.5 填充或
    checksum 会先失败，不会安静地返回垃圾明文。
    """
    buf = _as_bytes(container, "容器")
    if not isinstance(header_offset, int) or header_offset < 0:
        raise EfsError("header_offset 必须是非负整数")
    if header_offset >= len(buf):
        raise EfsError(
            "header_offset=%d 已到缓冲区末尾（%d 字节）" % (header_offset, len(buf))
        )
    view = buf[header_offset:]
    hdr = header if header is not None else parse_efs_file_header(view)
    if not isinstance(hdr, dict):
        raise EfsError("header 需要 parse_efs_file_header() 返回的 dict")
    for field in ("cipher", "key_len", "data_offset", "checksum", "checksum_algorithm"):
        if field not in hdr:
            raise EfsError("header 缺少字段 %r" % field)

    # --- 1. 拿 FEK ------------------------------------------------------
    if fek is not None:
        split = split_fek(fek)
        fek_info = {
            "origin": "explicit",
            "key": split["key"],
            "key_info": split["key_info"],
            "inferred": split["inferred"],
            "encrypted_len": None,
            "key_source": None,
        }
    elif private_key is None:
        raise EfsError(
            "缺少 FEK：需要 (private_key + efs_data) 从 $EFS 里 RSA 解出，"
            "或直接用 fek= 传明文 FEK"
        )
    elif efs_data is None:
        raise EfsError(
            "给了 private_key 但没有 $EFS 内容：拿不到被加密的 FEK。"
            "请传 efs_data=（$EFS 属性字节/ EfsAttribute），或显式传 fek="
        )
    else:
        chain = decrypt_fek_from_efs(private_key, efs_data)
        fek_info = {
            "origin": "efs-rsa",
            "key": chain["key"],
            "key_info": chain["key_info"],
            "inferred": chain["inferred"],
            "encrypted_len": chain["encrypted_len"],
            "key_source": chain["key_source"],
            "field_source": chain.get("source"),
            "fek_blob_len": chain["fek_blob_len"],
            "credential": chain.get("credential") or {},
        }

    key = fek_info["key"]
    if len(key) != hdr["key_len"]:
        raise EfsError(
            "FEK %d 字节与 EFS_HEADER 声明的 %s（%d 字节）不符"
            % (len(key), hdr["algorithm"], hdr["key_len"])
        )

    # --- 2. 对称解密 ----------------------------------------------------
    ct = view[hdr["data_offset"]:]
    if not ct:
        raise EfsError("EFS_HEADER 之后没有密文")
    iv = None if hdr["cipher"] == "aes-ecb" else hdr["iv"]
    pt = decrypt_with_fek(key, ct, hdr["cipher"], iv=iv, unpad=hdr["unpad"])

    if hdr["plaintext_len"] and len(pt) != hdr["plaintext_len"]:
        raise EfsError(
            "解出 %d 字节，EFS_HEADER 声明 %d 字节：长度不符"
            "（密钥/算法错，或密文被截断）" % (len(pt), hdr["plaintext_len"])
        )

    result = {
        "plaintext": pt,
        "plaintext_len": len(pt),
        "ciphertext_len": len(ct),
        "algorithm": hdr["cipher"],
        "symmetric_algorithm": hdr["algorithm"],
        "algid": hdr.get("algid"),
        "mode": hdr.get("mode"),
        "iv": hdr["iv"],
        "header": hdr,
        "fek": fek_info,
        "checksum": {
            "algorithm": hdr["checksum_algorithm"],
            "over": hdr.get("checksum_over", "plaintext"),
            "expected": hdr["checksum"].hex(),
            "actual": None,
            "ok": None,
        },
    }

    # --- 3. 校验 checksum ----------------------------------------------
    if verify_checksum:
        target = ct if hdr.get("checksum_over") == "ciphertext" else pt
        actual = _digest(hdr["checksum_algorithm"], target)
        ok = actual == hdr["checksum"]
        result["checksum"]["actual"] = actual.hex()
        result["checksum"]["ok"] = ok
        if not ok and strict:
            raise EfsError(
                "校验和失败：%s(%s) 期望 %s，实算 %s —— 解密结果不可信"
                "（密钥错、算法错，或数据被篡改）"
                % (
                    hdr["checksum_algorithm"],
                    result["checksum"]["over"],
                    hdr["checksum"].hex()[:32],
                    actual.hex()[:32],
                )
            )
    return result


# --------------------------------------------------------------------------
# 自检（全部合成数据）
# --------------------------------------------------------------------------
def _sid_bytes(subs, authority=5, revision=1):
    raw = bytes([revision, len(subs)]) + int(authority).to_bytes(6, "big")
    for s in subs:
        raw += int(s).to_bytes(4, "little")
    return raw


def _wide(text):
    return text.encode("utf-16-le") + b"\x00\x00"


def _der_len(n):
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def _der(tag, payload):
    return bytes([tag]) + _der_len(len(payload)) + payload


def _fake_cert():
    """合成一个 DER 结构，前缀是 rsaEncryption 的 AlgorithmIdentifier。"""
    oid = bytes.fromhex("06092A864886F70D010101")
    alg_id = _der(0x30, oid + b"\x05\x00")
    bit_string = _der(0x03, b"\x00" + bytes(range(64)))
    return _der(0x30, _der(0x30, alg_id + bit_string))


def _build_cred_type3(sid_raw, user, thumb, container, provider):
    """凭据类型 3（证书指纹）。返回 (cred_bytes, 参考字段)。"""
    off_thumb = CRED_HEADER_SIZE + THUMBPRINT_HEADER_SIZE
    off_cont = off_thumb + len(thumb)
    off_prov = off_cont + len(container)
    off_user = off_prov + len(provider)
    off_sid = off_user + len(user)
    total = off_sid + len(sid_raw)

    t_off = THUMBPRINT_HEADER_SIZE
    t_cont = t_off + len(thumb)
    t_prov = t_cont + len(container)
    t_user = t_prov + len(provider)
    thumb_hdr = struct.pack("<IIIII", t_off, len(thumb), t_cont, t_prov, t_user)

    cred_hdr = struct.pack(
        "<IIIIIII",
        total,            # cred_length
        off_sid,          # sid_offset
        3,                # type = certificate thumbprint
        THUMBPRINT_HEADER_SIZE,  # cert_thumbprint_header_size
        CRED_HEADER_SIZE,        # cert_thumbprint_header_offset
        0,                # unknown1
        0,                # unknown2
    )
    body = cred_hdr + thumb_hdr + thumb + container + provider + user + sid_raw
    assert len(body) == total, (len(body), total)
    return body


def _build_cred_type1(sid_raw, container, provider, pubkey):
    """凭据类型 1（CryptoAPI 容器）。返回 cred_bytes。"""
    off_cont = CRED_HEADER_SIZE
    off_prov = off_cont + len(container)
    off_pk = off_prov + len(provider)
    off_sid = off_pk + len(pubkey)
    total = off_sid + len(sid_raw)
    cred_hdr = struct.pack(
        "<IIIIIII",
        total,            # cred_length
        off_sid,          # sid_offset
        1,                # type = CryptoAPI container
        off_cont,         # container_name_offset
        off_prov,         # provider_name_offset
        off_pk,           # public_key_blob_offset
        len(pubkey),      # public_key_blob_size
    )
    body = cred_hdr + container + provider + pubkey + sid_raw
    assert len(body) == total, (len(body), total)
    return body


def _build_df(cred_bytes, fek_blob):
    """EFS_DF_HEADER + 凭据 + 加密 FEK。"""
    cred_off = DF_HEADER_SIZE
    fek_off = cred_off + len(cred_bytes)
    df_len = fek_off + len(fek_blob)
    head = struct.pack("<IIIII", df_len, cred_off, len(fek_blob), fek_off, 0)
    return head + cred_bytes + fek_blob


def _build_efs(dfs, state=0, version=2, capi=1, drfs=None, guid=b"\xAA" * 16):
    """组装完整 ``$EFS`` 属性；返回 (bytes, 参考字典)。"""
    ddf_off = EFS_HEADER_SIZE
    ddf_array = struct.pack("<I", len(dfs)) + b"".join(dfs)
    body = ddf_array
    drf_off = 0
    if drfs:
        drf_off = EFS_HEADER_SIZE + len(ddf_array)
        body += struct.pack("<I", len(drfs)) + b"".join(drfs)
    total = EFS_HEADER_SIZE + len(body)
    head = struct.pack("<IIII", total, state, version, capi)
    head += guid
    head += bytes(range(16))       # ddf_digest 占位
    head += bytes(range(16, 32))   # drf_digest 占位
    head += struct.pack("<III", ddf_off, drf_off, 0)
    assert len(head) == EFS_HEADER_SIZE, len(head)
    return head + body


def _sample():
    """构造固定样本：2 个 DDF 凭据（类型 3 中文用户名 + 类型 1 公钥）。"""
    sid3 = _sid_bytes([21, 1111111111, 2222222222, 3333333333, 1001])
    cred3 = _build_cred_type3(
        sid3,
        _wide("CORP\\张三"),
        b"\x11" * 20,
        _wide("EFS-Container-A"),
        _wide("Microsoft Enhanced RSA and AES Cryptographic Provider"),
    )
    cert = _fake_cert()
    sid1 = _sid_bytes([21, 1111111111, 2222222222, 3333333333, 1002])
    cred1 = _build_cred_type1(
        sid1,
        _wide("EFS-Container-B"),
        _wide("Microsoft Software Key Storage Provider"),
        cert,
    )
    fek3 = struct.pack("<IIII", 1, 0, 0x6610, 256) + b"\x5A" * 128
    fek1 = struct.pack("<IIII", 1, 0, 0x660E, 128) + b"\x5B" * 128
    df3 = _build_df(cred3, fek3)
    df1 = _build_df(cred1, fek1)
    return _build_efs([df3, df1]), {
        "sid3": "S-1-5-21-1111111111-2222222222-3333333333-1001",
        "sid1": "S-1-5-21-1111111111-2222222222-3333333333-1002",
        "user3": "CORP\\张三",
        "cert_len": len(cert),
        "fek3_len": len(fek3),
        "df3_len": len(df3),
    }


# --------------------------------------------------------------------------
# 自检用：硬编码 512 位 RSA 密钥对
#
# 为什么硬编码：自检要验的是「DER 解析 + RSA 解密 + PKCS#1 v1.5 去填充 +
# 对称解密 + checksum」这条链，不是素数生成速度；每次跑 Miller-Rabin 生成
# 512 位素数只会让自检变慢且不可复现。
# 为什么只有 512 位：够 k=64 字节，放得下 48 字节 FEK（上限 k-11=53）。
# 免责：RsaPrivateKey 用 pow(c, d, n)，无 CRT/盲化/常数时间保证，
# **不要**拿它处理真实 2048/4096 位密钥的敏感数据，见模块 docstring。
# --------------------------------------------------------------------------
_TEST_RSA_N = 0xFCD730429BD97E8C0C917A3AC337055879EBA68FBF29B5687938C3833969B441160A640820CEDA5896793011B5E3643805F42DA21BF78F1B08EF5CAFF3B8AE71
_TEST_RSA_E = 0x10001
_TEST_RSA_D = 0x57EE5E924BB1301974A58364BC4F7E446EE24D62E09098CE649A212499EAF10CA0AF8759B2ADDFF17C40138BE2E4166A369F947E13F29EBED122B9977ED13201
_TEST_RSA_P = 0xFF59D5E69814CC16F2414B1865B06A86B2CF0D5F2CA7EE20BEA3B0BCDAB638F9
_TEST_RSA_Q = 0xFD7BB82B7C3DD8599600E7A0038D5B1DA277C2355C91768CAAC8A18058CCB739
_TEST_RSA_DP = 0x7309B0E0EB00EB9526DC9D8D473ABC3324D93CE7F4C14EF977895D3527BF5259
_TEST_RSA_DQ = 0xAB69A48B538306F0DDED52B4F471FCB1B79240B4911A950E5ED739CF6F3D5091
_TEST_RSA_QINV = 0x98DFCF2B977B6F1439428B8F950F1E11896C29C450C44E53FA4B98AAC9903989


def _test_key_params():
    return {
        "n": _TEST_RSA_N, "e": _TEST_RSA_E, "d": _TEST_RSA_D,
        "p": _TEST_RSA_P, "q": _TEST_RSA_Q,
        "dp": _TEST_RSA_DP, "dq": _TEST_RSA_DQ, "qinv": _TEST_RSA_QINV,
    }


def _test_private_key():
    return RsaPrivateKey(source="hardcoded-test-512", **_test_key_params())


def _int_der(value):
    """Python int -> DER INTEGER（补 0x00 避免被读成负数）。"""
    raw = value.to_bytes((value.bit_length() + 7) // 8 or 1, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return _der(DER_INTEGER, raw)


def _rsa_alg_id_der(oid_hex="06092A864886F70D010101"):
    return _der(DER_SEQUENCE, bytes.fromhex(oid_hex) + b"\x05\x00")


def _pkcs1_der(version=0, **over):
    """手工构造 RSAPrivateKey（PKCS#1）DER。``over`` 可替换任何整数参数。"""
    params = _test_key_params()
    params.update(over)
    parts = [_int_der(version)]
    for name in ("n", "e", "d", "p", "q", "dp", "dq", "qinv"):
        parts.append(_int_der(params[name]))
    return _der(DER_SEQUENCE, b"".join(parts))


def _pkcs8_der(oid_hex="06092A864886F70D010101", inner=None):
    """手工构造 PrivateKeyInfo（PKCS#8）DER，内层 OCTET STRING 包 RSAPrivateKey。"""
    if inner is None:
        inner = _pkcs1_der()
    return _der(
        DER_SEQUENCE,
        _int_der(0) + _rsa_alg_id_der(oid_hex) + _der(DER_OCTET_STRING, inner),
    )


def _pem_wrap(der, label, crlf=True):
    """DER -> PEM 文本（64 列 base64，默认 CRLF 行尾）。"""
    b64 = base64.b64encode(der).decode("ascii")
    nl = "\r\n" if crlf else "\n"
    body = nl.join(b64[i:i + 64] for i in range(0, len(b64), 64))
    return "-----BEGIN %s-----%s%s%s-----END %s-----%s" % (label, nl, body, nl, label, nl)


def self_test():
    import os
    import random

    passed = []
    failed = []

    def check(name, cond, extra=""):
        if cond:
            passed.append(name)
            print("  [OK]   %s%s" % (name, (" | " + extra) if extra else ""))
        else:
            failed.append(name)
            print("  [FAIL] %s%s" % (name, (" | " + extra) if extra else ""))

    def raises(name, fn, exc_type, needle=None):
        """断言 ``fn()`` 抛出 ``exc_type``，且消息里含 ``needle``。"""
        try:
            fn()
        except exc_type as exc:
            msg = str(exc)
            ok = needle is None or needle in msg
            check(name, ok, msg[:78])
        except Exception as exc:  # 抛错类型不对
            check(name, False, "抛了 %s: %s" % (type(exc).__name__, str(exc)[:52]))
        else:
            check(name, False, "未抛异常（应抛 %s）" % exc_type.__name__)

    raw, ref = _sample()

    print("[1] 合法 $EFS 属性识别")
    check("is_efs_attribute(合成样本)", is_efs_attribute(raw), "len=%d" % len(raw))
    attr = EfsAttribute(raw)
    check("EfsAttribute 可构造", attr is not None)

    print("[2] 随机 / 全零 / 过短 必须为 False")
    check("全零 512B", is_efs_attribute(b"\x00" * 512) is False)
    check("空字节串", is_efs_attribute(b"") is False)
    check("4 字节", is_efs_attribute(b"\x01\x02\x03\x04") is False)
    rnd_bad = 0
    for _ in range(200):
        blob = bytes(random.randrange(256) for _ in range(random.choice((64, 200, 1024))))
        if is_efs_attribute(blob):
            rnd_bad += 1
    check("200 组随机数据无假阳性", rnd_bad == 0, "假阳性=%d" % rnd_bad)

    print("[3] info() 字段与预置值一致；凭据 SID / 中文用户名")
    info = attr.info()
    check("length == 缓冲区长度", info["length"] == len(raw))
    check("header_len 别名", info["header_len"] == info["length"])
    check("state=0", info["state"] == 0)
    check("version=2", info["version"] == 2)
    check("crypto_api_version=1", info["crypto_api_version"] == 1)
    check("offset_to_ddf_array=0x4C", info["offset_to_ddf_array"] == EFS_HEADER_SIZE)
    check("ddf_count=2", info["ddf_count"] == 2, str(info["ddf_count"]))
    check("drf_count=0", info["drf_count"] == 0)
    check("credential_count=2", info["credential_count"] == 2)
    check("trailing_bytes=0", info["trailing_bytes"] == 0)

    print("[4] 凭据解析（2 条）")
    creds = attr.credentials()
    check("credentials() 返回 2 条", len(creds) == 2, str(len(creds)))
    check("第 1 条 type=3", creds[0]["type"] == 3 and creds[0]["type_name"] == "certificate-thumbprint")
    check("第 1 条 SID", creds[0]["sid"] == ref["sid3"], str(creds[0]["sid"]))
    check("第 1 条中文用户名", creds[0]["user_name"] == ref["user3"], repr(creds[0]["user_name"]))
    check("第 1 条容器名", creds[0]["container_name"] == "EFS-Container-A")
    check("第 2 条 type=1", creds[1]["type"] == 1 and creds[1]["type_name"] == "cryptoapi-container")
    check("第 2 条 SID", creds[1]["sid"] == ref["sid1"], str(creds[1]["sid"]))
    check("第 2 条提供者名", creds[1]["provider_name"] == "Microsoft Software Key Storage Provider")
    pk = creds[1]["public_key"]
    check("公钥 blob 长度", pk and pk["length"] == ref["cert_len"], str(pk and pk["length"]))
    check("公钥算法 OID", pk and pk["algorithm_oid"] == "1.2.840.113549.1.1.1", str(pk and pk["algorithm_oid"]))
    check("公钥算法名", pk and pk["algorithm_name"] == "rsaEncryption")
    check("证书指纹长度 20", creds[0]["thumbprint"]["length"] == 20)

    print("[5] key_infos()")
    kis = attr.key_infos()
    check("key_infos 2 条", len(kis) == 2)
    check("第 1 条 fek_size", kis[0]["fek_size"] == ref["fek3_len"], str(kis[0]["fek_size"]))
    check("第 1 条加密 FEK 字节可取出", len(kis[0]["encrypted_fek"]) == ref["fek3_len"])
    check("第 1 条 EFS_KEY_INFO 猜测", kis[0]["key_info"] and kis[0]["key_info"]["algid"] == 0x6610)
    check("推断标记为 True", kis[0]["inferred"] is True)

    print("[6] recovery_fields()")
    check("无 DRF 时为空列表", attr.recovery_fields() == [])

    print("[7] 篡改 header_len -> EfsError")
    bad = bytearray(raw)
    struct.pack_into("<I", bad, 0, len(raw) + 0x1000)
    try:
        EfsAttribute(bytes(bad))
        check("篡改 length 抛 EfsError", False, "未抛异常")
    except EfsError as exc:
        check("篡改 length 抛 EfsError", True, str(exc)[:56])
    except Exception as exc:
        check("篡改 length 抛 EfsError", False, "抛了 %s" % type(exc).__name__)
    check("篡改后 is_efs_attribute=False", is_efs_attribute(bytes(bad)) is False)

    bad2 = bytearray(raw)
    struct.pack_into("<I", bad2, 0x40, 0x7FFFFFF0)  # offset_to_ddf_array 越界
    try:
        EfsAttribute(bytes(bad2))
        check("篡改 DDF 偏移抛 EfsError", False, "未抛异常")
    except EfsError:
        check("篡改 DDF 偏移抛 EfsError", True)

    bad3 = bytearray(raw)
    struct.pack_into("<I", bad3, 0x04, 0xFFFFFFFF)  # state 不合理
    try:
        EfsAttribute(bytes(bad3))
        check("篡改 state 抛 EfsError", False, "未抛异常")
    except EfsError:
        check("篡改 state 抛 EfsError", True)

    print("[8] 尾部填充容忍 / describe()")
    padded = raw + b"\x00" * 8
    check("尾部 8 字节填充仍可解析", EfsAttribute(padded).info()["trailing_bytes"] == 8)
    d_bad = describe(b"\x00" * 64)
    check("describe(垃圾) is_efs=False", d_bad["is_efs"] is False and "error" in d_bad)
    d_ok = describe(raw)
    check("describe(样本) is_efs=True", d_ok["is_efs"] is True)
    check("describe 含 2 条凭据", len(d_ok["credentials"]) == 2)

    print("[9] decrypt_file 入口校验（旧版在此抛 NotImplementedError，现已实现）")
    raises("空容器 -> EfsError", lambda: decrypt_file(b""), EfsError)
    raises("32 字节容器 -> EfsError", lambda: decrypt_file(b"\x00" * 32), EfsError, "放不下")
    raises("垃圾容器 -> 魔数错误", lambda: decrypt_file(b"\x00" * 128, fek=bytes(32)), EfsError, "魔数")
    raises("旧式 decrypt_file(b, b) 调用 -> EfsError（不再 NotImplementedError）",
           lambda: decrypt_file(b"\x00" * 32, b"\x00" * 64), EfsError)

    print("[10] decrypt_with_fek 往返")
    key = bytes(range(32))
    iv = bytes(range(16, 32))
    plain = b"ESK self-test payload 0123456789abcdef" * 3
    pad = 16 - (len(plain) % 16)
    pt = plain + bytes([pad]) * pad
    ct = cbc_encrypt(key, iv, pt)
    check("AES-CBC 往返（IV 显式）", decrypt_with_fek(key, ct, "aes-cbc", iv=iv) == pt)
    check("AES-CBC 往返（IV 前置）", decrypt_with_fek(key, iv + ct) == pt)
    check("AES-CBC + PKCS#7 去填充", decrypt_with_fek(key, ct, iv=iv, unpad=True) == plain)

    cipher = AES(key)
    ecb = b"".join(cipher.encrypt_block(pt[o:o + 16]) for o in range(0, len(pt), 16))
    check("AES-ECB 往返", decrypt_with_fek(key, ecb, "aes-ecb") == pt)

    # CFB128：用同一反馈逻辑自造密文
    cfb_ct = bytearray()
    prev = iv
    for o in range(0, len(pt), 16):
        blk = pt[o:o + 16]
        ks = cipher.encrypt_block(prev)
        enc = _xor(blk, ks)
        cfb_ct += enc
        prev = enc
    check("AES-CFB128 往返", decrypt_with_fek(key, iv + bytes(cfb_ct), "aes-cfb") == pt)

    try:
        decrypt_with_fek(b"\x00" * 7, pt)
        check("非法 FEK 长度抛 EfsError", False, "未抛异常")
    except EfsError:
        check("非法 FEK 长度抛 EfsError", True)
    try:
        decrypt_with_fek(key, pt, "aes-xts")
        check("未知算法抛 EfsError", False, "未抛异常")
    except EfsError:
        check("未知算法抛 EfsError", True)

    print("[11] 单凭据 / DRF 变体")
    one = _build_efs([_build_df(cred3_only(), struct.pack("<IIII", 1, 0, 0x6610, 256) + b"\x5A" * 128)])
    check("单凭据 is_efs=True", is_efs_attribute(one))
    check("单凭据 credentials=1", len(EfsAttribute(one).credentials()) == 1)

    drf = _build_df(cred3_only(), struct.pack("<IIII", 1, 0, 0x6610, 256) + b"\x5C" * 128)
    with_drf = _build_efs(
        [_build_df(cred3_only(), struct.pack("<IIII", 1, 0, 0x6610, 256) + b"\x5A" * 128)],
        drfs=[drf],
    )
    a2 = EfsAttribute(with_drf)
    check("DRF 计数=1", a2.info()["drf_count"] == 1)
    check("recovery_fields 1 条", len(a2.recovery_fields()) == 1)
    check("DRF 凭据可读", a2.recovery_fields()[0]["credential"]["sid"] == ref["sid3"])

    print("[12] DER / PKCS#1 / PKCS#8 / PEM 私钥解析")
    priv = _test_private_key()
    check("硬编码密钥自洽（p*q==n）", priv.p * priv.q == priv.n)
    check("位数 512 / 模长 64 字节", priv.bit_size == 512 and priv.byte_len == 64,
          "%d 位 / %d 字节" % (priv.bit_size, priv.byte_len))

    der1 = _pkcs1_der()
    check("结构识别 = RSAPrivateKey(PKCS#1)",
          der_structure_kind(der1) == "RSAPrivateKey(PKCS#1)", der_structure_kind(der1))
    k1 = parse_private_key_der(der1)
    check("PKCS#1 -> (n,e,d) 与硬编码一致",
          (k1.n, k1.e, k1.d) == (priv.n, priv.e, priv.d))
    check("PKCS#1 -> (p,q,dp,dq,qinv) 一致",
          (k1.p, k1.q, k1.dp, k1.dq, k1.qinv)
          == (priv.p, priv.q, priv.dp, priv.dq, priv.qinv))
    check("PKCS#1 source=pkcs1", k1.source == "pkcs1", k1.source)

    der8 = _pkcs8_der()
    check("结构识别 = PrivateKeyInfo(PKCS#8)",
          der_structure_kind(der8).startswith("PrivateKeyInfo(PKCS#8,"),
          der_structure_kind(der8))
    k2 = parse_private_key_der(der8)
    check("PKCS#8 -> (n,e,d) 与硬编码一致",
          (k2.n, k2.e, k2.d) == (priv.n, priv.e, priv.d))
    check("PKCS#8 source=pkcs8", k2.source == "pkcs8", k2.source)

    pem1 = _pem_wrap(der1, "RSA PRIVATE KEY")
    k3 = load_private_key(pem1)
    check("PEM(RSA PRIVATE KEY, CRLF) -> (n,e,d) 一致",
          (k3.n, k3.e, k3.d) == (priv.n, priv.e, priv.d))
    check("PEM 标签记为 pem-pkcs1", k3.source == "pem-pkcs1", k3.source)

    pem8 = _pem_wrap(der8, "PRIVATE KEY", crlf=False)
    k4 = load_private_key(pem8.encode("ascii"))
    check("PEM(PRIVATE KEY, LF, bytes) -> (n,e,d) 一致",
          (k4.n, k4.e, k4.d) == (priv.n, priv.e, priv.d))
    check("PEM 标签记为 pem-pkcs8", k4.source == "pem-pkcs8", k4.source)

    noisy = "subject=/CN=esk-test\n" + pem1.replace("-----BEGIN", "  -----BEGIN")
    check("PEM 前有噪声+缩进仍可解析", load_private_key(noisy).d == priv.d)
    check("DER 直传 load_private_key(bytes)", load_private_key(der1).d == priv.d)
    check("RsaPrivateKey 直通不变", load_private_key(priv) is priv)

    raises("PEM 标签 EC PRIVATE KEY -> 点名标签",
           lambda: load_private_key(_pem_wrap(der1, "EC PRIVATE KEY")),
           EfsKeyError, "EC PRIVATE KEY")
    raises("PEM 标签 ENCRYPTED PRIVATE KEY -> 点名标签",
           lambda: load_private_key(_pem_wrap(der8, "ENCRYPTED PRIVATE KEY")),
           EfsKeyError, "ENCRYPTED PRIVATE KEY")
    raises("传统口令 PEM（Proc-Type）-> 报口令加密",
           lambda: load_private_key(
               "-----BEGIN RSA PRIVATE KEY-----\n"
               "Proc-Type: 4,ENCRYPTED\n"
               "DEK-Info: DES-EDE3-CBC,0011223344556677\n\n"
               "AAAA\n-----END RSA PRIVATE KEY-----\n"),
           EfsKeyError, "口令")
    raises("PKCS#8 + EC OID -> 点名 id-ecPublicKey",
           lambda: parse_private_key_der(_pkcs8_der(oid_hex="06072A8648CE3D0201")),
           EfsKeyError, "id-ecPublicKey")
    raises("PKCS#8 + PBES2 OID -> 报加密私钥",
           lambda: parse_private_key_der(_pkcs8_der(oid_hex="06092A864886F70D01050D")),
           EfsKeyError, "PBES2")
    raises("DER 截断 -> EfsKeyError",
           lambda: parse_private_key_der(der1[:-40]), EfsKeyError)
    raises("DER 尾部多余字节 -> EfsKeyError",
           lambda: parse_private_key_der(der1 + b"\x00\x00"), EfsKeyError, "末尾多出")
    raises("version=1 multi-prime -> 明确不支持",
           lambda: parse_private_key_der(_pkcs1_der(version=1)), EfsKeyError, "multi-prime")
    raises("p*q != n -> 参数自相矛盾",
           lambda: parse_private_key_der(_pkcs1_der(p=_TEST_RSA_P - 2)),
           EfsKeyError, "p*q")
    raises("非 SEQUENCE 的 DER -> EfsKeyError",
           lambda: parse_private_key_der(b"\x04\x02ab"), EfsKeyError, "SEQUENCE")
    raises("空 DER -> EfsKeyError", lambda: parse_private_key_der(b""), EfsKeyError, "为空")
    raises("把公钥当私钥传 -> EfsKeyError",
           lambda: load_private_key(priv.public_key()), EfsKeyError, "公钥")

    print("[13] RSA PKCS#1 v1.5 加解密 / 填充校验")
    pub = priv.public_key()
    fek_blob = struct.pack("<IIII", 1, 0, 0x6610, 256) + bytes(range(0x20, 0x40))
    ps_len = priv.byte_len - 3 - len(fek_blob)
    ct = pkcs1v15_encrypt(pub, fek_blob, ps=bytes(range(1, 1 + ps_len)))
    check("公钥加密 -> 私钥解密还原 48 字节 FEK blob",
          priv.decrypt_pkcs1v15(ct) == fek_blob, "PS=%d 字节" % ps_len)

    maxlen = priv.byte_len - 11
    check("k-11 上限内可加密",
          len(pkcs1v15_encrypt(pub, b"M" * maxlen)) == priv.byte_len,
          "上限 %d 字节" % maxlen)
    raises("明文超过 k-11 -> EfsKeyError",
           lambda: pkcs1v15_encrypt(pub, b"M" * (maxlen + 1)), EfsKeyError, "上限")
    raises("PS 里含 0x00 -> EfsKeyError",
           lambda: pkcs1v15_encrypt(pub, b"M" * 48, ps=b"\x00" * ps_len),
           EfsKeyError, "PS")

    tampered_ct = bytearray(ct)
    tampered_ct[17] ^= 0x01
    raises("篡改 1 字节密文 -> 填充错误（不返回垃圾）",
           lambda: priv.decrypt_pkcs1v15(bytes(tampered_ct)), EfsKeyError)
    raises("密文 63 字节 != 模长 -> EfsKeyError",
           lambda: priv.decrypt_raw(b"\x00" * 63), EfsKeyError, "模长")
    raises("密文整数 >= n -> EfsKeyError",
           lambda: priv.decrypt_raw(b"\xFF" * 64), EfsKeyError)

    em_sig = b"\x00\x01" + b"\xFF" * (64 - 3 - 4) + b"\x00" + b"ABCD"
    raises("块类型 0x01（签名块）-> 点名块类型",
           lambda: priv.decrypt_pkcs1v15(pub.encrypt_block(em_sig)),
           EfsKeyError, "0x01")
    em_ps4 = b"\x00\x02" + b"\xAA" * 4 + b"\x00" + b"M" * (64 - 2 - 4 - 1)
    raises("PS 只有 4 字节 -> 报 PS 长度",
           lambda: priv.decrypt_pkcs1v15(pub.encrypt_block(em_ps4)),
           EfsKeyError, "PS 只有 4")
    em_nosep = b"\x00\x02" + b"\xAA" * 62
    raises("缺 0x00 分隔符 -> 报分隔符",
           lambda: priv.decrypt_pkcs1v15(pub.encrypt_block(em_nosep)),
           EfsKeyError, "分隔符")
    em_bad0 = b"\x05\x02" + b"\xAA" * 62
    raises("EM[0] != 0 -> 报首字节",
           lambda: priv.decrypt_pkcs1v15(pub.encrypt_block(em_bad0)),
           EfsKeyError, "EM[0]")
    check("em_sig/em_ps4/em_nosep/em_bad0 都是 64 字节",
          all(len(x) == 64 for x in (em_sig, em_ps4, em_nosep, em_bad0)))

    print("[14] FEK 解密链（RSA -> EFS_KEY_INFO -> AES 密钥）")
    fek_key = bytes(range(0x80, 0xA0))            # 32 字节 = AES-256
    fek_full = struct.pack("<IIII", 1, 0, 0x6610, 256) + fek_key
    enc_fek = pkcs1v15_encrypt(pub, fek_full, ps=b"\x11" * 13)
    res = decrypt_fek(priv, enc_fek)
    check("解出的 FEK 密钥 == 合成 FEK", res["key"] == fek_key, res["key"].hex())
    check("EFS_KEY_INFO 识别为 CALG_AES_256 / 256 位",
          bool(res["key_info"]) and res["key_info"]["algid"] == 0x6610
          and res["key_info"]["key_size"] == 256)
    check("FEK blob 长度 48", res["fek_blob_len"] == 48, "%d" % res["fek_blob_len"])

    bare_ct = pkcs1v15_encrypt(pub, fek_key, ps=b"\x22" * 29)
    check("裸 32 字节 FEK 也能认（无 KEY_INFO）",
          decrypt_fek(priv, bare_ct)["key"] == fek_key)

    broken_fek = bytearray(enc_fek)
    broken_fek[3] ^= 0x40
    raises("篡改加密 FEK -> EfsKeyError",
           lambda: decrypt_fek(priv, bytes(broken_fek)), EfsKeyError)

    efs_raw = _build_efs([_build_df(cred3_only(), enc_fek)])
    chain = decrypt_fek_from_efs(priv, efs_raw)
    check("从 $EFS DDF[0] 解出同一 FEK", chain["key"] == fek_key)
    check("链路带出凭据 SID",
          chain["credential"].get("sid")
          == "S-1-5-21-1111111111-2222222222-3333333333-1001",
          str(chain["credential"].get("sid")))
    check("链路带出 FEK 绝对偏移", chain["fek_abs_offset"] > 0,
          "0x%X" % chain["fek_abs_offset"])
    raises("$EFS 字段 index 越界 -> EfsError",
           lambda: decrypt_fek_from_efs(priv, efs_raw, source="any", index=5),
           EfsError, "越界")
    raises("拿的不是 $EFS 数据 -> EfsError",
           lambda: decrypt_fek_from_efs(priv, b"\x00" * 16), EfsError)

    print("[15] decrypt_file() 端到端：EFS_HEADER + AES-256-CBC + SHA-256")
    plain = ("EFS 端到端自检：中文、标点、混合 ASCII 0123456789。"
             + "abcdefghij" * 3).encode("utf-8")
    container = build_efs_file_container(plain, fek_key, algid=0x6610, mode=0,
                                         iv=bytes(range(16)))
    out = decrypt_file(container, priv, efs_raw)
    check("明文逐字节相等", out["plaintext"] == plain, "%d 字节" % out["plaintext_len"])
    check("plaintext_len == 声明", out["plaintext_len"] == len(plain),
          "%d/%d" % (out["plaintext_len"], len(plain)))
    check("checksum 校验通过", out["checksum"]["ok"] is True,
          out["checksum"]["actual"][:16])
    check("算法 = aes-cbc / CALG_AES_256",
          out["algorithm"] == "aes-cbc"
          and out["symmetric_algorithm"] == "CALG_AES_256")
    check("FEK 来源 = efs-rsa（走完 RSA 那一步）",
          out["fek"]["origin"] == "efs-rsa" and out["fek"]["key"] == fek_key,
          out["fek"]["origin"])
    check("链上记录了私钥来源", out["fek"]["key_source"] == "hardcoded-test-512",
          str(out["fek"]["key_source"]))

    out_direct = decrypt_file(container, fek=fek_key)
    check("fek= 直传路径解出同一明文",
          out_direct["plaintext"] == plain and out_direct["fek"]["origin"] == "explicit",
          out_direct["fek"]["origin"])

    tampered_pt = bytearray(plain)
    tampered_pt[5] ^= 0xFF
    bad_ct = build_efs_file_container(plain, fek_key,
                                      cipher_plaintext=bytes(tampered_pt))
    out_bad = decrypt_file(bad_ct, fek=fek_key, strict=False)
    check("篡改明文 -> checksum ok=False（strict=False 不抛）",
          out_bad["checksum"]["ok"] is False,
          out_bad["checksum"]["expected"][:12] + " != "
          + out_bad["checksum"]["actual"][:12])
    check("篡改明文后仍返回明文（长度相同）",
          len(out_bad["plaintext"]) == len(plain))
    raises("篡改明文 + strict=True -> EfsError(校验和)",
           lambda: decrypt_file(bad_ct, fek=fek_key), EfsError, "校验和")

    c_ecb = build_efs_file_container(plain, fek_key, mode=1)
    check("ECB 模式往返", decrypt_file(c_ecb, fek=fek_key)["plaintext"] == plain)
    c_cfb = build_efs_file_container(plain, fek_key, mode=2, iv=bytes(range(16, 32)))
    check("CFB128 模式往返", decrypt_file(c_cfb, fek=fek_key)["plaintext"] == plain)
    c_sha1 = build_efs_file_container(plain, fek_key, checksum_id=2)
    check("SHA-1 checksum 通过",
          decrypt_file(c_sha1, fek=fek_key)["checksum"]["ok"] is True)
    c_over = build_efs_file_container(plain, fek_key, checksum_over="ciphertext")
    out_over = decrypt_file(c_over, fek=fek_key)
    check("checksum 覆盖密文（flags bit1）",
          out_over["checksum"]["ok"] is True
          and out_over["checksum"]["over"] == "ciphertext")

    k128 = bytes(range(16))
    fek128 = struct.pack("<IIII", 1, 0, 0x660E, 128) + k128
    enc128 = pkcs1v15_encrypt(pub, fek128, ps=b"\x33" * 29)
    efs128 = _build_efs([_build_df(cred3_only(), enc128)])
    c128 = build_efs_file_container(plain[:16], k128, algid=0x660E)
    out128 = decrypt_file(c128, priv, efs128)
    check("AES-128 全链路（16 字节 FEK）",
          out128["plaintext"] == plain[:16] and out128["fek"]["key"] == k128)

    bad_alg = bytearray(container)
    struct.pack_into("<I", bad_alg, 0x0C, 0x6801)
    raises("头里 algid=CALG_RC4 -> 点名未实现",
           lambda: decrypt_file(bytes(bad_alg), fek=fek_key), EfsError, "CALG_RC4")
    bad_ckl = bytearray(container)
    struct.pack_into("<I", bad_ckl, 0x1C, 20)
    raises("checksum_len 与 SHA-256 不符 -> EfsError",
           lambda: decrypt_file(bytes(bad_ckl), fek=fek_key), EfsError, "checksum_len")
    bad_ptl = bytearray(container)
    struct.pack_into("<I", bad_ptl, 0x18, len(plain) + 1)
    raises("plaintext_len 不符 -> EfsError",
           lambda: decrypt_file(bytes(bad_ptl), fek=fek_key), EfsError, "长度不符")
    bad_klen = bytearray(container)
    struct.pack_into("<I", bad_klen, 0x0C, 0x660E)
    raises("头声明 AES-128 但 FEK 32 字节 -> EfsError",
           lambda: decrypt_file(bytes(bad_klen), fek=fek_key), EfsError, "不符")

    short_ct = container[:EFS_FILE_HEADER_SIZE + 32 + 8]
    raises("密文被截断（非 16 倍数）-> EfsError",
           lambda: decrypt_file(short_ct, fek=fek_key), EfsError, "16")
    raises("魔数不符 -> EfsError",
           lambda: decrypt_file(b"BOGUSFMT" + container[8:], fek=fek_key),
           EfsError, "魔数")
    raises("无 fek 无私钥 -> EfsError(缺少 FEK)",
           lambda: decrypt_file(container), EfsError, "缺少 FEK")
    raises("只有私钥没有 $EFS -> EfsError($EFS)",
           lambda: decrypt_file(container, priv), EfsError, "$EFS")

    tamper_efs = bytearray(efs_raw)
    fek_at = EfsAttribute(efs_raw).ddfs[0]["fek_abs_offset"]
    tamper_efs[fek_at + 5] ^= 0xFF
    raises("$EFS 里加密 FEK 被篡改 -> EfsKeyError",
           lambda: decrypt_file(container, priv, bytes(tamper_efs)), EfsKeyError)
    check("$EFS 定位到的 FEK 偏移确实落在属性内",
          EFS_HEADER_SIZE < fek_at < len(efs_raw), "0x%X" % fek_at)

    print("[16] 对称算法子集 / 不支持的报错")
    names = [a["name"] for a in supported_symmetric_algorithms()]
    check("已实现子集 = AES-128/192/256",
          names == ["CALG_AES_128", "CALG_AES_192", "CALG_AES_256"],
          ",".join(names))
    check("AES-192 密钥长度 24", symmetric_algorithm(0x660F)["key_len"] == 24)
    check("子集里没有任何 DES/3DES/RC4",
          all("DES" not in n and "RC4" not in n for n in names))
    raises("CALG_3DES -> 点名未实现", lambda: symmetric_algorithm(0x6602),
           EfsError, "CALG_3DES")
    raises("CALG_3DES_112 -> 点名未实现", lambda: symmetric_algorithm(0x6603),
           EfsError, "CALG_3DES_112")
    raises("CALG_RC4 -> 点名未实现", lambda: symmetric_algorithm(0x6801),
           EfsError, "CALG_RC4")
    raises("未知 algid 0x1234 -> 报已知集合",
           lambda: symmetric_algorithm(0x1234), EfsError, "未知对称算法")
    raises("decrypt_with_fek('aes-xts') -> EfsError",
           lambda: decrypt_with_fek(fek_key, b"\x00" * 16, "aes-xts"),
           EfsError, "不支持")
    raises("构造 3DES 容器 -> EfsError",
           lambda: build_efs_file_container(b"x", b"\x00" * 24, algid=0x6602),
           EfsError, "3DES")
    raises("容器明文长度不足整块且 pad=False -> EfsError",
           lambda: build_efs_file_container(b"x", fek_key, pad=False),
           EfsError, "16")

    total = len(passed) + len(failed)
    print("\n自检结果：%d/%d 通过，%d 失败" % (len(passed), total, len(failed)))
    if failed:
        print("失败项：")
        for name in failed:
            print("  - " + name)
    return len(failed) == 0


def cred3_only():
    """自检辅助：只构造一个类型 3 凭据（SID + 中文用户名）。"""
    sid = _sid_bytes([21, 1111111111, 2222222222, 3333333333, 1001])
    return _build_cred_type3(
        sid,
        _wide("CORP\\张三"),
        b"\x11" * 20,
        _wide("EFS-Container-A"),
        _wide("Microsoft Enhanced RSA and AES Cryptographic Provider"),
    )


if __name__ == "__main__":
    import sys

    print("mkit.efs 自检（全部合成数据）")
    print("=" * 60)
    sys.exit(0 if self_test() else 1)
