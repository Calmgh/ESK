# ============================================================
#  ESK  ·  Calmgh06
#  Electronic Software Kit  |  EWF / NTFS / ext4 / APFS / VMDK / LVM2 / RAID5
# ============================================================
"""VeraCrypt / TrueCrypt 卷头解析与口令解锁

对应 LovelyCarve 的「加密与快照」里的 VeraCrypt / TrueCrypt 部分。

格式依据 VeraCrypt《Volume Format Specification》、TrueCrypt 7.1a 的
同名文档，以及 cryptsetup `lib/tcrypt/tcrypt.c` / `tcrypt.h`
（迭代次数与 PIM 公式以 cryptsetup 的表为准，它是逐行对着 VeraCrypt 源码核的）。

只依赖可读对象 sub.read(offset, size) / sub.size，不依赖第三方库；
AES 原语来自 mkit.aes，Whirlpool / Stribog / Serpent / Twofish 是本文件里的
纯 Python 实现；标准库有摘要的 PRF 用 hashlib.pbkdf2_hmac，其余走自研
HMAC-PBKDF2（RFC 8018）。

============================================================================
1. 卷头物理布局
============================================================================
· 卷头区各 64 KiB，其中有效头部 512 字节：前 **64 字节 salt 不加密**，
  其后 **448 字节是 AES-XTS 密文**（`TCRYPT_HDR_LEN = 448` = 28 × 16）
    偏移 0                     主头（outer / normal volume）
    偏移 65536                 隐藏卷主头（hidden volume）
    偏移 size-131072           主头备份
    偏移 size-65536-131072     隐藏卷头备份
· 隐藏卷头用**不同 salt、不同口令**，只有解出来才知道是隐藏卷；
  同一位置不可能同时解出两个头
· 解密：对 salt 之后 448 字节整体做 AES-XTS，tweak 全零——即按 512 字节
  数据单元的第 0 个单元处理（448 < 512，单元内 α 递推 28 个分组）
· PBKDF2 派生 **192 字节**（`TCRYPT_HDR_KEY_LEN`）；AES-256-XTS 取前 64：
  [0:32] 数据密钥、[32:64] tweak 密钥（级联算法才用后 128 字节）

============================================================================
2. 解密后的 448 字节（**大端**；偏移是「解密区相对偏移」= 卷内偏移 − 64）
============================================================================
    0x00  magic            "VERA"(VeraCrypt) / "TRUE"(TrueCrypt)   ← 卷内 64
    0x04  header version   u16                                     ← 卷内 68
    0x06  required version u16（打包该卷的最低程序版本）
    0x08  key area CRC-32  u32  （覆盖 0xC0..0x1BF 共 256 B，卷内 0x100..0x1FF）
    0x0C  reserved[16]
    0x1C  hidden volume size      u64（外层卷头记录隐藏卷大小，挂载时保护用）
    0x24  volume size             u64
    0x2C  encrypted area start    u64
    0x34  encrypted area length   u64
    0x3C  flags                   u32（bit0 系统卷 / bit1 非系统就地加密）
    0x40  sector size             u32
    0x44  reserved[120]
    0xBC  header CRC-32           u32 ← 卷内 252，覆盖解密区 0x00..0xBB
    0xC0  master key area 256 B        ← 卷内 256..511

  **常见资料的坑**：密钥区常被写成 0x100、头 CRC 常被写成 0xFC，那是
  「卷内绝对偏移」；解密区相对偏移分别是 0xC0 和 0xBC（448 − 256 = 192，
  0xBC + 4 = 0xC0 自洽）。两者相差正好 64 字节的 salt。

============================================================================
3. 已实现
============================================================================
· 识别：VeraCrypt 卷头**没有明文特征**（salt 是随机数），只能结构启发：
  salt/头区熵、明文文件系统签名排除、卷尺寸下限、备份头区熵。
  probe() 对全零、ASCII、NTFS/FAT/ext/APFS/LUKS/BitLocker 明文一律 False
· headers()：四个头槽的偏移、随机性判定、当前解锁状态（短镜像跳过越界槽）
· unlock()：PBKDF2-HMAC 逐 (头槽 × PRF × 迭代数) 试解，以 magic + 两个
  CRC-32 三重校验判定成功，绝不「解出乱码也算成功」
    迭代次数：TrueCrypt  ripemd160 2000 / 系统 1000 / sha512 1000 / whirlpool 1000
              VeraCrypt  sha512、whirlpool、sha256、blake2s-256、stribog512 = 500000
                         ripemd160 655331；系统 sha256/blake2s/stribog 200000、
                         ripemd160 327661
    PIM     ：非系统 15000 + PIM*1000；系统（sha256/blake2s/stribog）PIM*2048
· 密钥文件：复刻 TrueCrypt/VeraCrypt 的 64 字节 keyfile pool（CRC-32 四字节
  逐段累加，写指针跨文件连续），与口令拼接后参与 PBKDF2
· PRF（全部纯 Python / 标准库，零第三方）：
    sha512 / sha256 / ripemd160 / blake2s-256 → hashlib；
    **whirlpool、stribog512（GOST R 34.11-2012）→ 本文件自研实现**，
    再用自研 HMAC-PBKDF2 走同样的迭代（RFC 8018），结果与 C 实现一致。
    纯 Python PRF 慢，自动扫描对超过 SLOW_PRF_ITER_LIMIT（默认 20000）轮的
    组合跳过并写进 notes；显式 prf= 不受该上限限制
· 分组密码（全部纯 Python，零第三方）：**AES / Serpent / Twofish**，
  XTS 逐层施加；支持 8 种标准组合（AES、Serpent、Twofish、AES-Twofish、
  AES-Twofish-Serpent、Serpent-AES、Serpent-Twofish-AES、Twofish-Serpent）。
  层序按 VeraCrypt 文档：名字最左 = 最外层（最后加密、最先解密）；密钥槽按
  名字顺序分配（前 32×n 字节是各密码的 primary key，后 32×n 是 XTS tweak key）
· 扇区解密：XTS（IEEE 1619），tweak = 卷内绝对扇区号（16 字节小端，高 8 字节零）
· 取证记录：magic 命中但 CRC 不符 → 写进 notes 并标 crc-mismatch；
  跳过的 PRF、越界头槽、读失败偏移都显式记录，不静默

============================================================================
4. 不实现（明确边界，绝不假装能解）
============================================================================
· Argon2 / Argon2id 作 PRF：VeraCrypt 卷不用它（Argon2 在 mkit/luks.py 里
  给 LUKS2 keyslot 用），这里没有把它接进 PRF 表
· TrueCrypt 4.x 及更早的遗留卷头（PBKDF2 与字段位置不同）：不实现
· 系统加密卷头的自动定位（第一个逻辑磁道末 512 字节）：可用
  header_offset= 显式指定，不自动探测
· 写回 / 建卷 / 改口令 / 整卷批量解密（只给扇区原语，编排交给调用方）
· **真实卷回归：没有**。自检全部基于自造的合成镜像，unlock() 返回值里
  reals_volume_verified 恒为 False；未验证项见文件末尾清单
· **级联接线未在真实卷上验证**：层序与密钥槽分配按 VeraCrypt 文档语义实现，
  合成镜像上只能验自洽往返；单密码（AES/Serpent/Twofish）本身有官方向量背书
"""

import binascii
import hashlib
import math
import os
import struct

try:                                            # 作为包导入
    from .aes import AES, cbc_encrypt, cbc_decrypt
except ImportError:                             # 直接以脚本运行（自检）
    import sys
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from mkit.aes import AES, cbc_encrypt, cbc_decrypt

__all__ = [
    "VeraCrypt", "VeraCryptError", "probe", "describe", "parse_header",
    "build_header", "seal_header", "pim_iterations", "prf_iterations",
    "keyfile_pool", "require_cipher", "prf_available", "available_prfs",
    "unavailable_prfs", "xts_decrypt", "xts_encrypt", "xts_alpha", "crc32",
    # 纯 Python 密码原语
    "Whirlpool", "whirlpool", "Stribog", "stribog",
    "serpent_keys", "serpent_encrypt_block", "serpent_decrypt_block",
    "twofish_keys", "twofish_encrypt_block", "twofish_decrypt_block",
    "xts_cipher", "cascade_crypt", "cipher_key_slots", "canonical_cipher",
    "CASCADES",
    "VERA_MAGIC", "TRUE_MAGIC", "SALT_LEN", "HDR_LEN", "KEY_LEN",
    "KEY_AREA_OFF", "KEY_AREA_LEN", "HDR_CRC_OFF", "PRF_TABLE",
    "DEFAULT_ITERATIONS", "SUPPORTED_CIPHERS", "MAGICS",
]

# ------------------------------------------------------------
# 常量
# ------------------------------------------------------------
VERA_MAGIC = b"VERA"
TRUE_MAGIC = b"TRUE"
MAGICS = {VERA_MAGIC: "VeraCrypt", TRUE_MAGIC: "TrueCrypt"}

SALT_LEN = 64                                   # PKCS5_SALT_SIZE
HDR_LEN = 448                                   # TCRYPT_HDR_LEN（加密区）
KEY_LEN = 192                                   # TCRYPT_HDR_KEY_LEN（PBKDF2 输出）
HEADER_SIZE = SALT_LEN + HDR_LEN                # 磁盘上有效头部 512 字节
KEY_AREA_LEN = 256                              # MASTER_KEYDATA_SIZE
KEY_AREA_OFF = HDR_LEN - KEY_AREA_LEN           # 0xC0（卷内 0x100）
HDR_CRC_OFF = 0xBC                              # 卷内 252
HDR_CRC_LEN = HDR_CRC_OFF                       # 覆盖 0x00..0xBB
KEY_CRC_OFF = 0x08
DATA_UNIT = 512                                 # ENCRYPTION_DATA_UNIT_SIZE

HEADER_AREA = 0x10000                           # 每个卷头区 64 KiB
HIDDEN_HDR_OFFSET = HEADER_AREA                 # 65536
BACKUP_HDR_DELTA = -131072                      # 备份头距卷尾
HIDDEN_BACKUP_DELTA = -65536                    # 隐藏卷备份头相对备份头再回退
SYSTEM_HDR_OFFSET = 31744                       # 首个逻辑磁道末 512B（不自动探测）

FLAG_SYSTEM = 1 << 0
FLAG_NONSYSTEM_INPLACE = 1 << 1

SUPPORTED_CIPHERS = ("AES",)

# (族, prf) -> 迭代次数；"-system" 后缀为系统加密档
DEFAULT_ITERATIONS = {
    ("truecrypt", "ripemd160"): 2000,
    ("truecrypt", "ripemd160-system"): 1000,
    ("truecrypt", "sha512"): 1000,
    ("truecrypt", "sha512-system"): 1000,
    ("truecrypt", "whirlpool"): 1000,
    ("truecrypt", "whirlpool-system"): 1000,
    ("veracrypt", "sha512"): 500000,
    ("veracrypt", "sha512-system"): 200000,
    ("veracrypt", "whirlpool"): 500000,
    ("veracrypt", "whirlpool-system"): 500000,
    ("veracrypt", "sha256"): 500000,
    ("veracrypt", "sha256-system"): 200000,
    ("veracrypt", "blake2s"): 500000,
    ("veracrypt", "blake2s-system"): 200000,
    ("veracrypt", "ripemd160"): 655331,
    ("veracrypt", "ripemd160-system"): 327661,
    ("veracrypt", "stribog512"): 500000,
    ("veracrypt", "stribog512-system"): 200000,
}

# 自动扫描顺序：sha512 在首（VeraCrypt 默认），ripemd160 紧随
# （TrueCrypt 默认，非系统只有 2000 轮，命中成本毫秒级）
PRF_TABLE = ["sha512", "ripemd160", "sha256", "blake2s", "whirlpool", "stribog512"]

PIM_NONSYSTEM_BASE = 15000
PIM_NONSYSTEM_MULT = 1000
PIM_SYSTEM_MULT = 2048
PIM_SYSTEM_PRFS = ("sha256", "blake2s", "stribog512")

_PRF_ALIASES = {
    "sha-512": "sha512", "sha2-512": "sha512",
    "sha-256": "sha256", "sha2-256": "sha256",
    "rmd160": "ripemd160", "ripemd-160": "ripemd160", "ripemd": "ripemd160",
    "blake2s-256": "blake2s", "blake2s256": "blake2s",
    "streebog512": "stribog512", "gost3411-2012-512": "stribog512",
}

_CIPHER_ALIASES = {
    "aes": "AES", "aes-256": "AES", "aes256": "AES", "aes-xts": "AES",
    "aes-256-xts": "AES", "aes256-xts": "AES", "aes-128": "AES",
}


class VeraCryptError(ValueError):
    """VeraCrypt 卷头解析 / 解锁错误"""


# ------------------------------------------------------------
# 基础工具：CRC-32 / 熵
# ------------------------------------------------------------
def crc32(data):
    """标准 CRC-32（IEEE，reflected，init/final 0xFFFFFFFF），同 zlib.crc32"""
    return binascii.crc32(bytes(data)) & 0xFFFFFFFF


def entropy(data):
    """字节熵（bit/byte）；全零 = 0，随机 512 字节 ≈ 7.6~7.9"""
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    total = float(len(data))
    value = 0.0
    for c in counts:
        if c:
            p = c / total
            value -= p * math.log(p, 2)
    return value


# ============================================================
# 纯 Python 密码原语（零第三方依赖）
# ============================================================
# · Whirlpool（ISO/IEC 10118-3，512 位，10 轮）——VeraCrypt/TrueCrypt 的 PRF
# · Stribog-256/512（GOST R 34.11-2012）——VeraCrypt 的 PRF（stribog512）
# · Serpent（128 位块，32 轮）· Twofish（128 位块，16 轮）——级联里的分组密码
#
# 验证方式一律是**官方向量**，不是「自己加密自己解」：
#   Whirlpool  ← Botan 的 whirlpool.vec（含空串向量 19FA61D7…）
#   Stribog    ← RFC 6986 §10 的 M1/M2（256/512 各两条）
#   Serpent    ← Botan 的 serpent.vec（1047 条，128/192/256 位密钥）
#   Twofish    ← Botan 的 twofish.vec（723 条，128/192/256 位密钥）
# ============================================================
_M32 = 0xFFFFFFFF
_M64 = (1 << 64) - 1


def _gf_mul(a, b, poly):
    """GF(2^8) 乘法；poly 是 9 位模多项式（0x11D / 0x169 / 0x14D）"""
    r = 0
    a &= 0xFF
    b &= 0xFF
    while b:
        if b & 1:
            r ^= a
        b >>= 1
        a <<= 1
        if a & 0x100:
            a ^= poly
    return r & 0xFF


def _rotl32(x, n):
    n &= 31
    return ((x << n) | (x >> (32 - n))) & _M32


def _rotr32(x, n):
    n &= 31
    return ((x >> n) | (x << (32 - n))) & _M32


# ---- Whirlpool ------------------------------------------------------------
_WP_E = (1, 11, 9, 12, 13, 6, 15, 3, 14, 8, 7, 4, 10, 2, 5, 0)
_WP_R = (7, 12, 11, 13, 14, 4, 9, 15, 6, 3, 8, 10, 2, 5, 1, 0)


def _wp_sbox():
    """Whirlpool 的 S 盒由 E / R 两个 4 位 mini-box 生成（规范定义，不是魔术表）"""
    einv = [0] * 16
    for i, v in enumerate(_WP_E):
        einv[v] = i
    table = bytearray(256)
    for i in range(256):
        lo = _WP_E[i >> 4]
        hi = einv[i & 0x0F]
        t = _WP_R[lo ^ hi]
        table[i] = (_WP_E[lo ^ t] << 4) | einv[hi ^ t]
    return bytes(table)


_WP_S = _wp_sbox()
# S 盒前 80 字节切成 10 个大端 64 位字 = 10 个轮常数
_WP_RC = tuple(int.from_bytes(_WP_S[8 * r:8 * r + 8], "big") for r in range(10))
# MDS 循环矩阵首行 (1,1,4,1,8,5,2,9)：T[x] = 把 S[x] 展开成一个 64 位字
_WP_MDS = (1, 1, 4, 1, 8, 5, 2, 9)
_WP_T = tuple(
    int.from_bytes(bytes(_gf_mul(_WP_MDS[k], _WP_S[x], 0x11D) for k in range(8)), "big")
    for x in range(256))


def _wp_ror(x, n):
    return ((x >> n) | (x << (64 - n))) & _M64


def _wp_byte(w, i):
    return (w >> (8 * (7 - i))) & 0xFF          # i = 0 是最高位字节


def _wp_round8(x0, x1, x2, x3, x4, x5, x6, x7):
    T = _WP_T
    return (T[_wp_byte(x0, 0)] ^ _wp_ror(T[_wp_byte(x1, 1)], 8)
            ^ _wp_ror(T[_wp_byte(x2, 2)], 16) ^ _wp_ror(T[_wp_byte(x3, 3)], 24)
            ^ _wp_ror(T[_wp_byte(x4, 4)], 32) ^ _wp_ror(T[_wp_byte(x5, 5)], 40)
            ^ _wp_ror(T[_wp_byte(x6, 6)], 48) ^ _wp_ror(T[_wp_byte(x7, 7)], 56))


class Whirlpool(object):
    """Whirlpool 哈希对象（接口与 hashlib 一致：update / digest / hexdigest / copy）"""

    name = "whirlpool"
    digest_size = 64
    block_size = 64

    __slots__ = ("_h", "_buf", "_len")

    def __init__(self, data=b""):
        self._h = [0] * 8
        self._buf = b""
        self._len = 0
        if data:
            self.update(data)

    def copy(self):
        other = Whirlpool()
        other._h = list(self._h)
        other._buf = self._buf
        other._len = self._len
        return other

    def _compress(self, block):
        M = list(struct.unpack(">8Q", block))
        K = list(self._h)
        B = [M[i] ^ K[i] for i in range(8)]
        for r in range(10):
            rc = _WP_RC[r]
            K0 = _wp_round8(K[0], K[7], K[6], K[5], K[4], K[3], K[2], K[1]) ^ rc
            K1 = _wp_round8(K[1], K[0], K[7], K[6], K[5], K[4], K[3], K[2])
            K2 = _wp_round8(K[2], K[1], K[0], K[7], K[6], K[5], K[4], K[3])
            K3 = _wp_round8(K[3], K[2], K[1], K[0], K[7], K[6], K[5], K[4])
            K4 = _wp_round8(K[4], K[3], K[2], K[1], K[0], K[7], K[6], K[5])
            K5 = _wp_round8(K[5], K[4], K[3], K[2], K[1], K[0], K[7], K[6])
            K6 = _wp_round8(K[6], K[5], K[4], K[3], K[2], K[1], K[0], K[7])
            K7 = _wp_round8(K[7], K[6], K[5], K[4], K[3], K[2], K[1], K[0])
            T0 = _wp_round8(B[0], B[7], B[6], B[5], B[4], B[3], B[2], B[1]) ^ K0
            T1 = _wp_round8(B[1], B[0], B[7], B[6], B[5], B[4], B[3], B[2]) ^ K1
            T2 = _wp_round8(B[2], B[1], B[0], B[7], B[6], B[5], B[4], B[3]) ^ K2
            T3 = _wp_round8(B[3], B[2], B[1], B[0], B[7], B[6], B[5], B[4]) ^ K3
            T4 = _wp_round8(B[4], B[3], B[2], B[1], B[0], B[7], B[6], B[5]) ^ K4
            T5 = _wp_round8(B[5], B[4], B[3], B[2], B[1], B[0], B[7], B[6]) ^ K5
            T6 = _wp_round8(B[6], B[5], B[4], B[3], B[2], B[1], B[0], B[7]) ^ K6
            T7 = _wp_round8(B[7], B[6], B[5], B[4], B[3], B[2], B[1], B[0]) ^ K7
            K = [K0, K1, K2, K3, K4, K5, K6, K7]
            B = [T0, T1, T2, T3, T4, T5, T6, T7]
        self._h = [self._h[i] ^ B[i] ^ M[i] for i in range(8)]

    def update(self, data):
        data = bytes(data)
        self._len += len(data)
        if self._buf:
            data = self._buf + data
            self._buf = b""
        off = 0
        while off + 64 <= len(data):
            self._compress(data[off:off + 64])
            off += 64
        self._buf = data[off:]
        return self

    def digest(self):
        clone = self.copy()
        bitlen = self._len * 8
        # 填充分到 32 字节边界，尾部跟 256 位（32 字节）大端长度
        pad = (b"\x80" + b"\x00" * ((32 - (clone._len + 1) % 64) % 64)
               + struct.pack(">QQQQ", 0, 0, 0, bitlen))
        clone._len = 0
        clone.update(pad)
        return b"".join(struct.pack(">Q", v) for v in clone._h)

    def hexdigest(self):
        return self.digest().hex()


def whirlpool(data):
    """Whirlpool-512 一次性哈希"""
    return Whirlpool(data).digest()


# ---- Stribog（GOST R 34.11-2012）------------------------------------------
# 全部按「大端字节串」表示 512 位向量：下标 0 = 最高位字节
_STREEBOG_PI = bytes((
    0xFC, 0xEE, 0xDD, 0x11, 0xCF, 0x6E, 0x31, 0x16, 0xFB, 0xC4, 0xFA, 0xDA, 0x23, 0xC5, 0x04, 0x4D,
    0xE9, 0x77, 0xF0, 0xDB, 0x93, 0x2E, 0x99, 0xBA, 0x17, 0x36, 0xF1, 0xBB, 0x14, 0xCD, 0x5F, 0xC1,
    0xF9, 0x18, 0x65, 0x5A, 0xE2, 0x5C, 0xEF, 0x21, 0x81, 0x1C, 0x3C, 0x42, 0x8B, 0x01, 0x8E, 0x4F,
    0x05, 0x84, 0x02, 0xAE, 0xE3, 0x6A, 0x8F, 0xA0, 0x06, 0x0B, 0xED, 0x98, 0x7F, 0xD4, 0xD3, 0x1F,
    0xEB, 0x34, 0x2C, 0x51, 0xEA, 0xC8, 0x48, 0xAB, 0xF2, 0x2A, 0x68, 0xA2, 0xFD, 0x3A, 0xCE, 0xCC,
    0xB5, 0x70, 0x0E, 0x56, 0x08, 0x0C, 0x76, 0x12, 0xBF, 0x72, 0x13, 0x47, 0x9C, 0xB7, 0x5D, 0x87,
    0x15, 0xA1, 0x96, 0x29, 0x10, 0x7B, 0x9A, 0xC7, 0xF3, 0x91, 0x78, 0x6F, 0x9D, 0x9E, 0xB2, 0xB1,
    0x32, 0x75, 0x19, 0x3D, 0xFF, 0x35, 0x8A, 0x7E, 0x6D, 0x54, 0xC6, 0x80, 0xC3, 0xBD, 0x0D, 0x57,
    0xDF, 0xF5, 0x24, 0xA9, 0x3E, 0xA8, 0x43, 0xC9, 0xD7, 0x79, 0xD6, 0xF6, 0x7C, 0x22, 0xB9, 0x03,
    0xE0, 0x0F, 0xEC, 0xDE, 0x7A, 0x94, 0xB0, 0xBC, 0xDC, 0xE8, 0x28, 0x50, 0x4E, 0x33, 0x0A, 0x4A,
    0xA7, 0x97, 0x60, 0x73, 0x1E, 0x00, 0x62, 0x44, 0x1A, 0xB8, 0x38, 0x82, 0x64, 0x9F, 0x26, 0x41,
    0xAD, 0x45, 0x46, 0x92, 0x27, 0x5E, 0x55, 0x2F, 0x8C, 0xA3, 0xA5, 0x7D, 0x69, 0xD5, 0x95, 0x3B,
    0x07, 0x58, 0xB3, 0x40, 0x86, 0xAC, 0x1D, 0xF7, 0x30, 0x37, 0x6B, 0xE4, 0x88, 0xD9, 0xE7, 0x89,
    0xE1, 0x1B, 0x83, 0x49, 0x4C, 0x3F, 0xF8, 0xFE, 0x8D, 0x53, 0xAA, 0x90, 0xCA, 0xD8, 0x85, 0x61,
    0x20, 0x71, 0x67, 0xA4, 0x2D, 0x2B, 0x09, 0x5B, 0xCB, 0x9B, 0x25, 0xD0, 0xBE, 0xE5, 0x6C, 0x52,
    0x59, 0xA6, 0x74, 0xD2, 0xE6, 0xF4, 0xB4, 0xC0, 0xD1, 0x66, 0xAF, 0xC2, 0x39, 0x4B, 0x63, 0xB6,
))
_STREEBOG_TAU = (
    0, 8, 16, 24, 32, 40, 48, 56, 1, 9, 17, 25, 33, 41, 49, 57,
    2, 10, 18, 26, 34, 42, 50, 58, 3, 11, 19, 27, 35, 43, 51, 59,
    4, 12, 20, 28, 36, 44, 52, 60, 5, 13, 21, 29, 37, 45, 53, 61,
    6, 14, 22, 30, 38, 46, 54, 62, 7, 15, 23, 31, 39, 47, 55, 63,
)
# A 矩阵的 64 行（RFC 6986 §6.4）
_STREEBOG_A = (
    0x8E20FAA72BA0B470, 0x47107DDD9B505A38, 0xAD08B0E0C3282D1C, 0xD8045870EF14980E,
    0x6C022C38F90A4C07, 0x3601161CF205268D, 0x1B8E0B0E798C13C8, 0x83478B07B2468764,
    0xA011D380818E8F40, 0x5086E740CE47C920, 0x2843FD2067ADEA10, 0x14AFF010BDD87508,
    0x0AD97808D06CB404, 0x05E23C0468365A02, 0x8C711E02341B2D01, 0x46B60F011A83988E,
    0x90DAB52A387AE76F, 0x486DD4151C3DFDB9, 0x24B86A840E90F0D2, 0x125C354207487869,
    0x092E94218D243CBA, 0x8A174A9EC8121E5D, 0x4585254F64090FA0, 0xACCC9CA9328A8950,
    0x9D4DF05D5F661451, 0xC0A878A0A1330AA6, 0x60543C50DE970553, 0x302A1E286FC58CA7,
    0x18150F14B9EC46DD, 0x0C84890AD27623E0, 0x0642CA05693B9F70, 0x0321658CBA93C138,
    0x86275DF09CE8AAA8, 0x439DA0784E745554, 0xAFC0503C273AA42A, 0xD960281E9D1D5215,
    0xE230140FC0802984, 0x71180A8960409A42, 0xB60C05CA30204D21, 0x5B068C651810A89E,
    0x456C34887A3805B9, 0xAC361A443D1C8CD2, 0x561B0D22900E4669, 0x2B838811480723BA,
    0x9BCF4486248D9F5D, 0xC3E9224312C8C1A0, 0xEFFA11AF0964EE50, 0xF97D86D98A327728,
    0xE4FA2054A80B329C, 0x727D102A548B194E, 0x39B008152ACB8227, 0x9258048415EB419D,
    0x492C024284FBAEC0, 0xAA16012142F35760, 0x550B8E9E21F7A530, 0xA48B474F9EF5DC18,
    0x70A6A56E2440598E, 0x3853DC371220A247, 0x1CA76E95091051AD, 0x0EDD37C48A08A6D8,
    0x07E095624504536C, 0x8D70C431AC02A736, 0xC83862965601DD1B, 0x641C314B2B8EE083,
)
# 12 个迭代常数（RFC 6986 §6.5）
_STREEBOG_C = (
    bytes.fromhex("b1085bda1ecadae9ebcb2f81c0657c1f2f6a76432e45d016714eb88d7585c4fc"
                  "4b7ce09192676901a2422a08a460d31505767436cc744d23dd806559f2a64507"),
    bytes.fromhex("6fa3b58aa99d2f1a4fe39d460f70b5d7f3feea720a232b9861d55e0f16b50131"
                  "9ab5176b12d699585cb561c2db0aa7ca55dda21bd7cbcd56e679047021b19bb7"),
    bytes.fromhex("f574dcac2bce2fc70a39fc286a3d843506f15e5f529c1f8bf2ea7514b1297b7b"
                  "d3e20fe490359eb1c1c93a376062db09c2b6f443867adb31991e96f50aba0ab2"),
    bytes.fromhex("ef1fdfb3e81566d2f948e1a05d71e4dd488e857e335c3c7d9d721cad685e353f"
                  "a9d72c82ed03d675d8b71333935203be3453eaa193e837f1220cbebc84e3d12e"),
    bytes.fromhex("4bea6bacad4747999a3f410c6ca923637f151c1f1686104a359e35d7800fffbd"
                  "bfcd1747253af5a3dfff00b723271a167a56a27ea9ea63f5601758fd7c6cfe57"),
    bytes.fromhex("ae4faeae1d3ad3d96fa4c33b7a3039c02d66c4f95142a46c187f9ab49af08ec6"
                  "cffaa6b71c9ab7b40af21f66c2bec6b6bf71c57236904f35fa68407a46647d6e"),
    bytes.fromhex("f4c70e16eeaac5ec51ac86febf240954399ec6c7e6bf87c9d3473e33197a93c9"
                  "0992abc52d822c3706476983284a05043517454ca23c4af38886564d3a14d493"),
    bytes.fromhex("9b1f5b424d93c9a703e7aa020c6e41414eb7f8719c36de1e89b4443b4ddbc49a"
                  "f4892bcb929b069069d18d2bd1a5c42f36acc2355951a8d9a47f0dd4bf02e71e"),
    bytes.fromhex("378f5a541631229b944c9ad8ec165fde3a7d3a1b258942243cd955b7e00d0984"
                  "800a440bdbb2ceb17b2b8a9aa6079c540e38dc92cb1f2a607261445183235adb"),
    bytes.fromhex("abbedea680056f52382ae548b2e4f3f38941e71cff8a78db1fffe18a1b336103"
                  "9fe76702af69334b7a1e6c303b7652f43698fad1153bb6c374b4c7fb98459ced"),
    bytes.fromhex("7bcd9ed0efc889fb3002c6cd635afe94d8fa6bbbebab07612001802114846679"
                  "8a1d71efea48b9caefbacd1d7d476e98dea2594ac06fd85d6bcaa4cd81f32d1b"),
    bytes.fromhex("378ee767f11631bad21380b00449b17acda43c32bcdf1d77f82012d430219f9b"
                  "5d80ef9d1891cc86e71da4aa88e12852faf417d5d9b21b9948bc924af11bd720"),
)
# L 变换的查表：第 k 个字节（0 = 最高位字节）取 x 时对 64 位结果的贡献
_STREEBOG_LA = []
for _k in range(8):
    _row = [0] * 256
    for _x in range(256):
        _acc = 0
        for _t in range(8):
            if _x & (1 << _t):
                _acc ^= _STREEBOG_A[63 - ((7 - _k) * 8 + _t)]
        _row[_x] = _acc
    _STREEBOG_LA.append(_row)
del _k, _row, _x, _acc, _t


def _streebog_lps(v):
    """S → P → L；v 是 64 字节大端串"""
    s = bytes(_STREEBOG_PI[b] for b in v)
    # P：结果第 j 个字节取输入的 a_{Tau(63-j)}（大端下标换算）
    p = bytes(s[63 - _STREEBOG_TAU[63 - j]] for j in range(64))
    out = bytearray(64)
    for j in range(8):
        acc = 0
        base = 8 * j
        for k in range(8):
            acc ^= _STREEBOG_LA[k][p[base + k]]
        out[base:base + 8] = acc.to_bytes(8, "big")
    return bytes(out)


def _streebog_xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def _streebog_e(key, msg):
    """E(K, m) = X[K13] LPS X[K12] … LPS X[K1]"""
    k = key
    state = msg
    for i in range(12):
        state = _streebog_lps(_streebog_xor(state, k))
        k = _streebog_lps(_streebog_xor(k, _STREEBOG_C[i]))
    return _streebog_xor(state, k)


def _streebog_g(n, h, m):
    """g_N(h, m) = E(LPS(h ⊕ N), m) ⊕ h ⊕ m"""
    return _streebog_xor(_streebog_xor(_streebog_e(_streebog_lps(_streebog_xor(h, n)), m), h), m)


def _add512(a, b):
    n = (int.from_bytes(a, "big") + int.from_bytes(b, "big")) & ((1 << 512) - 1)
    return n.to_bytes(64, "big")


def _stribog_bytes(data, size):
    """一次性 Stribog：块从**消息尾部**对齐（GOST 的 M = M'||m 语义）"""
    data = bytes(data)
    h = b"\x00" * 64 if size == 512 else b"\x01" * 64
    n = b"\x00" * 64
    sigma = b"\x00" * 64
    pos = len(data)
    while pos >= 64:
        m = data[pos - 64:pos]
        h = _streebog_g(n, h, m)
        n = _add512(n, (512).to_bytes(64, "big"))
        sigma = _add512(sigma, m)
        pos -= 64
    tail = data[:pos]
    m = b"\x00" * (63 - len(tail)) + b"\x01" + tail
    h = _streebog_g(n, h, m)
    n = _add512(n, (pos * 8).to_bytes(64, "big"))
    sigma = _add512(sigma, m)
    h = _streebog_g(b"\x00" * 64, h, n)
    h = _streebog_g(b"\x00" * 64, h, sigma)
    return h[:32] if size == 256 else h


class Stribog(object):
    """Stribog（GOST R 34.11-2012）；size = 256 或 512

    注意：GOST 的 512 位块是从**消息尾部**对齐的，所以流式累积时没法边收边算，
    这里把数据全部缓冲到 digest() 再算（PBKDF2 的消息都很短，代价可以忽略）。
    """

    name = "stribog"
    block_size = 64

    __slots__ = ("_size", "_data", "digest_size")

    def __init__(self, data=b"", size=512):
        if size not in (256, 512):
            raise VeraCryptError("Stribog 只有 256 / 512 位，收到 %r" % (size,))
        self._size = int(size)
        self.digest_size = self._size // 8
        self._data = bytes(data)

    def copy(self):
        return Stribog(self._data, self._size)

    def update(self, data):
        self._data += bytes(data)
        return self

    def digest(self):
        return _stribog_bytes(self._data, self._size)

    def hexdigest(self):
        return self.digest().hex()


def stribog(data, size=512):
    """Stribog 一次性哈希"""
    return _stribog_bytes(data, 512 if size not in (256, 512) else size)


# ---- Serpent --------------------------------------------------------------
_SERPENT_SBOX = (
    (3, 8, 15, 1, 10, 6, 5, 11, 14, 13, 4, 2, 7, 0, 9, 12),
    (15, 12, 2, 7, 9, 0, 5, 10, 1, 11, 14, 8, 6, 13, 3, 4),
    (8, 6, 7, 9, 3, 12, 10, 15, 13, 1, 14, 4, 0, 11, 5, 2),
    (0, 15, 11, 8, 12, 9, 6, 3, 13, 1, 2, 4, 10, 7, 5, 14),
    (1, 15, 8, 3, 12, 0, 11, 6, 2, 5, 4, 10, 9, 14, 7, 13),
    (15, 5, 2, 11, 4, 10, 9, 12, 0, 3, 14, 8, 13, 6, 7, 1),
    (7, 2, 12, 5, 8, 4, 6, 11, 14, 9, 1, 15, 13, 3, 10, 0),
    (1, 13, 15, 0, 14, 8, 2, 11, 7, 4, 12, 10, 9, 3, 5, 6),
)
_SERPENT_ISBOX = tuple(tuple(b.index(v) for v in range(16)) for b in _SERPENT_SBOX)


def _serpent_sbox4(box, x0, x1, x2, x3):
    """S 盒作用在 128 位状态上：同一位号 p 的 4 个 32 位字拼成 4 位输入"""
    y0 = y1 = y2 = y3 = 0
    for p in range(32):
        n = (((x0 >> p) & 1) | (((x1 >> p) & 1) << 1)
             | (((x2 >> p) & 1) << 2) | (((x3 >> p) & 1) << 3))
        o = box[n]
        y0 |= (o & 1) << p
        y1 |= ((o >> 1) & 1) << p
        y2 |= ((o >> 2) & 1) << p
        y3 |= ((o >> 3) & 1) << p
    return y0, y1, y2, y3


def _serpent_lt(x0, x1, x2, x3):
    x0 = _rotl32(x0, 13)
    x2 = _rotl32(x2, 3)
    x1 ^= x0 ^ x2
    x3 ^= x2 ^ ((x0 << 3) & _M32)
    x1 = _rotl32(x1, 1)
    x3 = _rotl32(x3, 7)
    x0 ^= x1 ^ x3
    x2 ^= x3 ^ ((x1 << 7) & _M32)
    x0 = _rotl32(x0, 5)
    x2 = _rotl32(x2, 22)
    return x0, x1, x2, x3


def _serpent_ilt(x0, x1, x2, x3):
    x2 = _rotr32(x2, 22)
    x0 = _rotr32(x0, 5)
    x2 ^= x3 ^ ((x1 << 7) & _M32)
    x0 ^= x1 ^ x3
    x3 = _rotr32(x3, 7)
    x1 = _rotr32(x1, 1)
    x3 ^= x2 ^ ((x0 << 3) & _M32)
    x1 ^= x0 ^ x2
    x2 = _rotr32(x2, 3)
    x0 = _rotr32(x0, 13)
    return x0, x1, x2, x3


def serpent_keys(key):
    """Serpent 子密钥：33 组 × 4 个 32 位字"""
    key = bytes(key)
    if len(key) not in (16, 24, 32):
        raise VeraCryptError("Serpent 密钥 16/24/32 字节，收到 %d" % len(key))
    padded = key + (b"\x01" if len(key) < 32 else b"")
    padded = padded.ljust(32, b"\x00")
    w = list(struct.unpack("<8I", padded))
    for i in range(8, 140):
        w.append(_rotl32(w[i - 8] ^ w[i - 5] ^ w[i - 3] ^ w[i - 1]
                        ^ 0x9E3779B9 ^ (i - 8), 11))
    keys = []
    for i in range(33):
        box = _SERPENT_SBOX[(3 - i) % 8]
        keys.append(_serpent_sbox4(box, *w[8 + 4 * i:12 + 4 * i]))
    return keys


def serpent_encrypt_block(keys, block):
    x = list(struct.unpack("<4I", block))
    for r in range(32):
        k = keys[r]
        s = _serpent_sbox4(_SERPENT_SBOX[r % 8],
                           x[0] ^ k[0], x[1] ^ k[1], x[2] ^ k[2], x[3] ^ k[3])
        if r < 31:
            x = list(_serpent_lt(*s))
        else:
            k32 = keys[32]
            x = [s[0] ^ k32[0], s[1] ^ k32[1], s[2] ^ k32[2], s[3] ^ k32[3]]
    return struct.pack("<4I", *x)


def serpent_decrypt_block(keys, block):
    x = list(struct.unpack("<4I", block))
    for r in range(31, -1, -1):
        if r == 31:
            k32 = keys[32]
            x = [x[0] ^ k32[0], x[1] ^ k32[1], x[2] ^ k32[2], x[3] ^ k32[3]]
        else:
            x = list(_serpent_ilt(*x))
        x = list(_serpent_sbox4(_SERPENT_ISBOX[r % 8], *x))
        k = keys[r]
        x = [x[0] ^ k[0], x[1] ^ k[1], x[2] ^ k[2], x[3] ^ k[3]]
    return struct.pack("<4I", *x)


class _SerpentCipher(object):
    """与 mkit.aes.AES 同接口：encrypt_block / decrypt_block（256 位密钥）"""

    block_size = 16

    def __init__(self, key):
        self._k = serpent_keys(key)

    def encrypt_block(self, block):
        return serpent_encrypt_block(self._k, block)

    def decrypt_block(self, block):
        return serpent_decrypt_block(self._k, block)


# ---- Twofish --------------------------------------------------------------
def _tf_qperm(t0, t1, t2, t3):
    """由 4 个 4 位 S 盒生成 Twofish 的 q 置换（规范 4.3.5）"""
    q = [0] * 256
    for x in range(256):
        a0 = (x >> 4) & 0xF
        b0 = x & 0xF
        a1 = a0 ^ b0
        b1 = a0 ^ (((b0 >> 1) | ((b0 & 1) << 3)) & 0xF) ^ ((8 * a0) & 0xF)
        a2 = t0[a1]
        b2 = t1[b1]
        a3 = a2 ^ b2
        b3 = a2 ^ (((b2 >> 1) | ((b2 & 1) << 3)) & 0xF) ^ ((8 * a2) & 0xF)
        q[x] = ((t3[b3] << 4) | t2[a3]) & 0xFF
    return q


_TF_Q0 = _tf_qperm((8, 1, 7, 13, 6, 15, 3, 2, 0, 11, 5, 9, 14, 12, 10, 4),
                   (14, 12, 11, 8, 1, 2, 3, 5, 15, 4, 10, 6, 7, 0, 9, 13),
                   (11, 10, 5, 14, 6, 13, 9, 0, 12, 8, 15, 3, 2, 4, 7, 1),
                   (13, 7, 15, 4, 1, 2, 6, 14, 9, 11, 3, 0, 8, 5, 12, 10))
_TF_Q1 = _tf_qperm((2, 8, 11, 13, 15, 7, 6, 14, 3, 1, 9, 4, 0, 10, 12, 5),
                   (1, 14, 2, 11, 4, 12, 3, 7, 6, 13, 10, 5, 15, 9, 0, 8),
                   (4, 12, 7, 5, 1, 6, 9, 10, 0, 14, 13, 8, 2, 11, 3, 15),
                   (11, 9, 5, 1, 12, 3, 13, 14, 6, 4, 7, 15, 2, 0, 8, 10))
_TF_M02 = [_gf_mul(0x5B, v, 0x169) for v in range(256)]
_TF_M03 = [_gf_mul(0xEF, v, 0x169) for v in range(256)]
# RS 矩阵（12,8 Reed-Solomon，模多项式 0x14D）
_TF_RS = ((0x01, 0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E),
          (0xA4, 0x56, 0x82, 0xF3, 0x1E, 0xC6, 0x68, 0xE5),
          (0x02, 0xA1, 0xFC, 0xC1, 0x47, 0xAE, 0x3D, 0x19),
          (0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E, 0x03))


def _tf_mds(y0, y1, y2, y3):
    z0 = y0 ^ _TF_M03[y1] ^ _TF_M02[y2] ^ _TF_M02[y3]
    z1 = _TF_M02[y0] ^ _TF_M03[y1] ^ _TF_M03[y2] ^ y3
    z2 = _TF_M03[y0] ^ _TF_M02[y1] ^ y2 ^ _TF_M03[y3]
    z3 = _TF_M03[y0] ^ y1 ^ _TF_M03[y2] ^ _TF_M02[y3]
    return (z0 | (z1 << 8) | (z2 << 16) | (z3 << 24)) & _M32


def _tf_h(x, l, k):
    """Twofish 的 h 函数（明文规范 §4.3.5）"""
    b0 = x & 0xFF
    b1 = (x >> 8) & 0xFF
    b2 = (x >> 16) & 0xFF
    b3 = (x >> 24) & 0xFF
    if k == 4:
        l3 = l[3]
        b0 = _TF_Q1[b0] ^ (l3 & 0xFF)
        b1 = _TF_Q0[b1] ^ ((l3 >> 8) & 0xFF)
        b2 = _TF_Q0[b2] ^ ((l3 >> 16) & 0xFF)
        b3 = _TF_Q1[b3] ^ ((l3 >> 24) & 0xFF)
    if k >= 3:
        l2 = l[2]
        b0 = _TF_Q1[b0] ^ (l2 & 0xFF)
        b1 = _TF_Q1[b1] ^ ((l2 >> 8) & 0xFF)
        b2 = _TF_Q0[b2] ^ ((l2 >> 16) & 0xFF)
        b3 = _TF_Q0[b3] ^ ((l2 >> 24) & 0xFF)
    l1, l0 = l[1], l[0]
    b0 = _TF_Q1[_TF_Q0[_TF_Q0[b0] ^ (l1 & 0xFF)] ^ (l0 & 0xFF)]
    b1 = _TF_Q0[_TF_Q0[_TF_Q1[b1] ^ ((l1 >> 8) & 0xFF)] ^ ((l0 >> 8) & 0xFF)]
    b2 = _TF_Q1[_TF_Q1[_TF_Q0[b2] ^ ((l1 >> 16) & 0xFF)] ^ ((l0 >> 16) & 0xFF)]
    b3 = _TF_Q0[_TF_Q1[_TF_Q1[b3] ^ ((l1 >> 24) & 0xFF)] ^ ((l0 >> 24) & 0xFF)]
    return _tf_mds(b0, b1, b2, b3)


def twofish_keys(key):
    """Twofish 密钥编排 → (k, S 字, 40 个子密钥)"""
    key = bytes(key)
    if len(key) not in (16, 24, 32):
        raise VeraCryptError("Twofish 密钥 16/24/32 字节，收到 %d" % len(key))
    k = len(key) // 8
    words = list(struct.unpack("<%dI" % (len(key) // 4), key))
    me = [words[2 * i] for i in range(k)]
    mo = [words[2 * i + 1] for i in range(k)]
    svec = []
    for i in range(k - 1, -1, -1):              # S 字反序：第 0 块在最外层
        chunk = key[8 * i:8 * i + 8]
        w = 0
        for r in range(4):
            v = 0
            for c in range(8):
                v ^= _gf_mul(_TF_RS[r][c], chunk[c], 0x14D)
            w |= v << (8 * r)
        svec.append(w)
    subkeys = []
    for i in range(20):
        a = _tf_h((2 * i * 0x01010101) & _M32, me, k)
        b = _rotl32(_tf_h(((2 * i + 1) * 0x01010101) & _M32, mo, k), 8)
        subkeys.append((a + b) & _M32)
        subkeys.append(_rotl32((a + 2 * b) & _M32, 9))
    return k, svec, subkeys


def twofish_encrypt_block(ctx, block):
    k, svec, sub = ctx
    r0, r1, r2, r3 = struct.unpack("<4I", block)
    r0 ^= sub[0]
    r1 ^= sub[1]
    r2 ^= sub[2]
    r3 ^= sub[3]
    for r in range(16):
        t0 = _tf_h(r0, svec, k)
        t1 = _tf_h(_rotl32(r1, 8), svec, k)
        f0 = (t0 + t1 + sub[2 * r + 8]) & _M32
        f1 = (t0 + 2 * t1 + sub[2 * r + 9]) & _M32
        n2 = _rotr32(r2 ^ f0, 1)
        n3 = _rotl32(r3, 1) ^ f1
        r0, r1, r2, r3 = n2, n3, r0, r1
    return struct.pack("<4I", r2 ^ sub[4], r3 ^ sub[5], r0 ^ sub[6], r1 ^ sub[7])


def twofish_decrypt_block(ctx, block):
    k, svec, sub = ctx
    c0, c1, c2, c3 = struct.unpack("<4I", block)
    r2 = c0 ^ sub[4]
    r3 = c1 ^ sub[5]
    r0 = c2 ^ sub[6]
    r1 = c3 ^ sub[7]
    for r in range(15, -1, -1):
        r0, r1, r2, r3 = r2, r3, r0, r1
        t0 = _tf_h(r0, svec, k)
        t1 = _tf_h(_rotl32(r1, 8), svec, k)
        f0 = (t0 + t1 + sub[2 * r + 8]) & _M32
        f1 = (t0 + 2 * t1 + sub[2 * r + 9]) & _M32
        r2 = _rotl32(r2, 1) ^ f0
        r3 = _rotr32(r3 ^ f1, 1)
    return struct.pack("<4I", r0 ^ sub[0], r1 ^ sub[1], r2 ^ sub[2], r3 ^ sub[3])


class _TwofishCipher(object):
    """与 mkit.aes.AES 同接口（256 位密钥）"""

    block_size = 16

    def __init__(self, key):
        self._ctx = twofish_keys(key)

    def encrypt_block(self, block):
        return twofish_encrypt_block(self._ctx, block)

    def decrypt_block(self, block):
        return twofish_decrypt_block(self._ctx, block)


# ------------------------------------------------------------
# XTS（IEEE 1619，128 位小端 tweak）
# ------------------------------------------------------------
_M128 = (1 << 128) - 1


def xts_alpha(t):
    """GF(2^128) 乘 x（小端表示，多项式 0x87）"""
    carry = t >> 127
    t = (t << 1) & _M128
    if carry:
        t ^= 0x87
    return t


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def xts_crypt(key, tweak, data, encrypt):
    """单数据单元 XTS 加解密；key = 数据密钥 ‖ tweak 密钥"""
    if len(key) not in (32, 64):
        raise VeraCryptError("XTS 密钥必须 32 或 64 字节，收到 %d" % len(key))
    if len(tweak) != 16:
        raise VeraCryptError("tweak 必须是 16 字节")
    if len(data) % 16:
        raise VeraCryptError("XTS 数据长度必须是 16 的倍数（实际 %d）" % len(data))
    half = len(key) // 2
    data_cipher = AES(key[:half])
    tweak_cipher = AES(key[half:])
    t = int.from_bytes(tweak_cipher.encrypt_block(bytes(tweak)), "little")
    out = bytearray(len(data))
    for off in range(0, len(data), 16):
        tb = t.to_bytes(16, "little")
        blk = _xor(data[off:off + 16], tb)
        blk = data_cipher.encrypt_block(blk) if encrypt else data_cipher.decrypt_block(blk)
        out[off:off + 16] = _xor(blk, tb)
        t = xts_alpha(t)
    return bytes(out)


def xts_encrypt(key, tweak, data):
    return xts_crypt(key, tweak, data, True)


def xts_decrypt(key, tweak, data):
    return xts_crypt(key, tweak, data, False)


def xts_cipher(cipher, key, tweak, data, encrypt):
    """任意分组密码的 XTS；key = 数据密钥 ‖ tweak 密钥（各一半，各 32 字节）"""
    if len(key) != 64:
        raise VeraCryptError("XTS 级联密钥必须 64 字节（32+32），收到 %d" % len(key))
    if len(tweak) != 16:
        raise VeraCryptError("tweak 必须是 16 字节")
    if len(data) % 16:
        raise VeraCryptError("XTS 数据长度必须是 16 的倍数（实际 %d）" % len(data))
    data_cipher = _cipher_factory(cipher, key[:32])
    tweak_cipher = _cipher_factory(cipher, key[32:])
    t = int.from_bytes(tweak_cipher.encrypt_block(bytes(tweak)), "little")
    out = bytearray(len(data))
    for off in range(0, len(data), 16):
        tb = t.to_bytes(16, "little")
        blk = _xor(data[off:off + 16], tb)
        blk = data_cipher.encrypt_block(blk) if encrypt else data_cipher.decrypt_block(blk)
        out[off:off + 16] = _xor(blk, tb)
        t = xts_alpha(t)
    return bytes(out)


def cipher_key_slots(key_area, count, index):
    """从密钥区取出第 index 个密码的 (数据密钥, tweak 密钥)

    VeraCrypt/TrueCrypt 的布局：先放全部 primary key（每密码 32 字节），
    再放全部 secondary（XTS tweak）key。
    """
    off = 32 * index
    return key_area[off:off + 32], key_area[32 * count + off:32 * count + off + 32]


def cascade_crypt(cascade, key_area, tweak, data, encrypt):
    """按级联顺序施加多层 XTS；cascade 是 CASCADES 里的名字"""
    name = require_cipher(cascade)
    ciphers = CASCADES[name]
    order = list(reversed(ciphers)) if encrypt else list(ciphers)
    key_area = bytes(key_area)
    need = 64 * len(ciphers)
    if len(key_area) < need:
        raise VeraCryptError("级联 %s 需要 %d 字节密钥，密钥区只有 %d"
                             % (name, need, len(key_area)))
    out = bytes(data)
    for cipher in order:
        index = ciphers.index(cipher)
        data_key, tweak_key = cipher_key_slots(key_area, len(ciphers), index)
        out = xts_cipher(cipher, data_key + tweak_key, tweak, out, encrypt)
    return out


def _unit_tweak(unit_no):
    """数据单元号 → 16 字节 tweak（低 8 字节小端，余零）；卷头即 unit 0"""
    return struct.pack("<Q", int(unit_no) & 0xFFFFFFFFFFFFFFFF) + b"\x00" * 8


# ------------------------------------------------------------
# PRF：名称 / 可用性 / 迭代数 / PIM / PBKDF2
# ------------------------------------------------------------
def canonical_prf(name):
    """PRF 名称规范化；无法识别时返回小写原名"""
    if not name:
        return ""
    key = str(name).strip().lower()
    key = _PRF_ALIASES.get(key, key)
    key = key.replace("_", "-")
    if key in PRF_TABLE:
        return key
    flat = key.replace("-", "")
    for known in PRF_TABLE:
        if known == flat:
            return known
    return key


def prf_available(name):
    """该 PRF 是否可用：标准库有的走 hashlib，whirlpool / stribog512 走本文件实现"""
    key = canonical_prf(name)
    if key not in PRF_TABLE:
        return False
    if key in _PRF_FACTORIES:
        return True
    try:
        hashlib.new(key)
        return True
    except Exception:
        return False


def available_prfs():
    return [n for n in PRF_TABLE if prf_available(n)]


def unavailable_prfs():
    return [n for n in PRF_TABLE if not prf_available(n)]


def _require_prf(name):
    """返回可用于 PBKDF2 的摘要名；确实不存在的 → NotImplementedError"""
    key = canonical_prf(name)
    if key not in PRF_TABLE:
        raise NotImplementedError(
            "未知 PRF %r：本文件支持 %s" % (name, ", ".join(PRF_TABLE)))
    if not prf_available(key):
        raise NotImplementedError(
            "PRF %s 不可用：本机 hashlib/OpenSSL（%s）没有 %s，本文件也没有它的"
            "纯 Python 实现；可用的 PRF 是 %s"
            % (key, _openssl_version(), key, ", ".join(available_prfs()) or "无"))
    return key


def _openssl_version():
    try:
        import ssl
        return ssl.OPENSSL_VERSION
    except Exception:                            # pragma: no cover
        return "未知版本"


# 纯 Python 的 PRF：标准库/OpenSSL 3.0 不带 legacy provider 时由本文件提供
def _stribog512(data=b""):
    return Stribog(data, 512)


_stribog512.block_size = 64
_PRF_FACTORIES = {
    "whirlpool": Whirlpool,
    "stribog512": _stribog512,
}

# 纯 Python PRF 的自动扫描上限：whirlpool/stribog512 的 50 万轮要跑几十分钟，
# 自动扫描不该闷头撞上去；显式 prf="whirlpool" 仍然照跑（有上限判断豁免）
SLOW_PRF_ITER_LIMIT = 20000


def _hmac_digest(factory, block_size, key, msg):
    """HMAC（RFC 2104）；factory(data) → 有 update/digest 的对象"""
    if len(key) > block_size:
        key = factory(key).digest()
    key = bytes(key).ljust(block_size, b"\x00")
    inner = factory(bytes(b ^ 0x36 for b in key))
    inner.update(msg)
    outer = factory(bytes(b ^ 0x5C for b in key))
    outer.update(inner.digest())
    return outer.digest()


def _pbkdf2_hmac_py(factory, block_size, password, salt, iterations, dklen):
    """PBKDF2-HMAC 的纯 Python 实现（RFC 8018）；只在没有 C 实现时使用"""
    if dklen <= 0:
        raise VeraCryptError("dklen 必须 > 0")
    password = bytes(password)
    salt = bytes(salt)
    out = bytearray()
    block = 1
    while len(out) < dklen:
        u = _hmac_digest(factory, block_size, password, salt + struct.pack(">I", block))
        acc = bytearray(u)
        for _ in range(iterations - 1):
            u = _hmac_digest(factory, block_size, password, u)
            for i, byte in enumerate(u):
                acc[i] ^= byte
        out += acc
        block += 1
    return bytes(out[:dklen])


def pim_iterations(prf, pim, system=False):
    """PIM → 迭代数

    非系统：15000 + PIM*1000（全 PRF）
    系统  ：sha256 / blake2s / stribog512 → PIM*2048
            ripemd160 / sha512 / whirlpool → 15000 + PIM*1000（VeraCrypt 行为）
    """
    key = canonical_prf(prf)
    if pim is None:
        return None
    pim = int(pim)
    if pim <= 0:
        return None
    if system and key in PIM_SYSTEM_PRFS:
        return pim * PIM_SYSTEM_MULT
    return PIM_NONSYSTEM_BASE + pim * PIM_NONSYSTEM_MULT


def prf_iterations(family, prf, pim=None, system=False):
    """取某族 / 某 PRF 的迭代数（显式 PIM 优先）；不支持时返回 None"""
    key = canonical_prf(prf)
    if pim:
        value = pim_iterations(key, pim, system=system)
        if value:
            return value
    if system:
        value = DEFAULT_ITERATIONS.get((family, key + "-system"))
        if value:
            return value
    return DEFAULT_ITERATIONS.get((family, key))


def iteration_candidates(family, prf, iterations=None, pim=None, system=None):
    """某 (族, PRF) 下应尝试的迭代数（去重保序）

    iterations 显式 → 只用它；pim 显式 → PIM 公式（system 未知时两种都试）；
    都给 None → 默认表，非系统档在前（TrueCrypt 的 1000/2000 秒级命中）
    """
    if iterations:
        value = int(iterations)
        if value <= 0:
            raise VeraCryptError("iterations 必须 > 0，收到 %d" % value)
        return [value]
    order = []
    if system is not True:
        order.append(prf_iterations(family, prf, pim=pim, system=False))
    if system is not False:
        order.append(prf_iterations(family, prf, pim=pim, system=True))
    seen = set()
    out = []
    for value in order:
        if not value or value in seen:
            continue
        seen.add(value)
        out.append(int(value))
    return out


def pbkdf2(prf, password, salt, iterations, dklen=KEY_LEN):
    """PBKDF2-HMAC；标准库有摘要的走 C 实现，whirlpool / stribog512 走纯 Python 版"""
    name = _require_prf(prf)
    if iterations <= 0:
        raise VeraCryptError("iterations 必须 > 0")
    raw = password.encode("utf-8") if isinstance(password, str) else bytes(password)
    salt = bytes(salt)
    factory = _PRF_FACTORIES.get(name)
    if factory is None:
        return hashlib.pbkdf2_hmac(name, raw, salt, int(iterations), dklen)
    return _pbkdf2_hmac_py(factory, factory.block_size, raw, salt,
                           int(iterations), int(dklen))


# ------------------------------------------------------------
# 算法名 / 级联
# ------------------------------------------------------------
# 名字顺序 = 卷头里的密文层顺序（VeraCrypt 文档：AES-Twofish-Serpent 表示
# 「每个数据单元先用 Serpent 加密，再用 Twofish，最后用 AES」），因此
# 加密按名字反序施加，解密按名字正序施加。
CASCADES = {
    "AES": ("AES",),
    "SERPENT": ("SERPENT",),
    "TWOFISH": ("TWOFISH",),
    "AES-TWOFISH": ("AES", "TWOFISH"),
    "AES-TWOFISH-SERPENT": ("AES", "TWOFISH", "SERPENT"),
    "SERPENT-AES": ("SERPENT", "AES"),
    "SERPENT-TWOFISH-AES": ("SERPENT", "TWOFISH", "AES"),
    "TWOFISH-SERPENT": ("TWOFISH", "SERPENT"),
}
SUPPORTED_CIPHERS = tuple(CASCADES)


def canonical_cipher(name):
    if not name:
        return "AES"
    key = str(name).strip().lower().replace("_", "-").replace(" ", "")
    alias = _CIPHER_ALIASES.get(key)
    if alias:
        return alias
    flat = key.upper()
    if flat in CASCADES:
        return flat
    # 允许任意顺序写级联（如 "serpent-twofish-aes"）
    parts = [p for p in key.split("-") if p]
    if len(parts) > 1:
        for cand in CASCADES:
            if sorted(cand.split("-")) == sorted(p.upper() for p in parts):
                return cand
    return flat


def require_cipher(name="AES"):
    """接受 AES / Serpent / Twofish 与 8 种标准级联；其余 → NotImplementedError"""
    cipher = canonical_cipher(name)
    if cipher not in CASCADES:
        raise NotImplementedError(
            "未知/未实现的加密算法 %r：本文件支持 %s。VeraCrypt 卷头**不保存**"
            "加密算法（设计如此，避免给攻击者提示），只能靠试"
            % (name, ", ".join(CASCADES)))
    return cipher


def _cipher_factory(name, key):
    """按名字造分组密码对象（接口：encrypt_block / decrypt_block）"""
    if name == "AES":
        return AES(key)
    if name == "SERPENT":
        return _SerpentCipher(key)
    if name == "TWOFISH":
        return _TwofishCipher(key)
    raise NotImplementedError("未实现的分组密码 %r" % (name,))


# ------------------------------------------------------------
# 密钥文件池（TrueCrypt / VeraCrypt 的 64 字节混池算法）
# ------------------------------------------------------------
_CRC_TABLE = []
for _n in range(256):
    _c = _n
    for _ in range(8):
        _c = (0xEDB88320 ^ (_c >> 1)) if (_c & 1) else (_c >> 1)
    _CRC_TABLE.append(_c)
del _n, _c


def expand_keyfiles(keyfiles):
    """展开密钥文件参数：字符串 / 路径对象 / 序列；目录递归收集（按名排序）"""
    if keyfiles is None:
        return []
    if isinstance(keyfiles, (str, bytes, os.PathLike)):
        keyfiles = [keyfiles]
    out = []
    for item in keyfiles:
        path = os.fspath(item)
        if os.path.isdir(path):
            for root, dirs, files in os.walk(path):
                dirs.sort()
                for name in sorted(files):
                    out.append(os.path.join(root, name))
        else:
            out.append(path)
    return out


def keyfile_pool(keyfiles):
    """按 TrueCrypt/VeraCrypt 算法把密钥文件混成 64 字节池

    逐文件逐字节：crc = UPDC32(byte, crc)，再把 crc 的 4 个字节依次累加进
    pool（写指针跨文件连续、回绕到 0），与口令拼接后参与 PBKDF2。
    返回 (pool, 总字节数)。未在真实卷上验证（见文件末尾清单）。
    """
    pool = bytearray(SALT_LEN)
    pos = 0
    total = 0
    for path in expand_keyfiles(keyfiles):
        crc = 0xFFFFFFFF
        with open(path, "rb") as handle:
            while True:
                chunk = handle.read(1 << 20)
                if not chunk:
                    break
                total += len(chunk)
                for byte in chunk:
                    crc = _CRC_TABLE[(crc ^ byte) & 0xFF] ^ (crc >> 8)
                    for shift in (24, 16, 8, 0):
                        pool[pos] = (pool[pos] + ((crc >> shift) & 0xFF)) & 0xFF
                        pos = (pos + 1) % SALT_LEN
    return bytes(pool), total


def password_with_keyfiles(password, keyfiles=None):
    """口令字节 + 64 字节 keyfile 池（VC 的拼接方式）"""
    raw = password.encode("utf-8") if isinstance(password, str) else bytes(password)
    if keyfiles:
        pool, _ = keyfile_pool(keyfiles)
        raw = raw + pool
    return raw


# ------------------------------------------------------------
# 卷头明文解析 / 构造
# ------------------------------------------------------------
def parse_header(plain, kind="primary", offset=0):
    """解析 448 字节解密后的卷头（**大端**），返回字段 dict（含两个 CRC 结果）"""
    plain = bytes(plain)
    if len(plain) < HDR_LEN:
        raise VeraCryptError("卷头明文至少 %d 字节，收到 %d" % (HDR_LEN, len(plain)))
    magic = plain[0:4]
    header_version, required_version = struct.unpack_from(">HH", plain, 0x04)
    (key_crc,) = struct.unpack_from(">I", plain, KEY_CRC_OFF)
    hidden_size, volume_size, area_start, area_len = struct.unpack_from(">QQQQ", plain, 0x1C)
    (flags,) = struct.unpack_from(">I", plain, 0x3C)
    (sector_size,) = struct.unpack_from(">I", plain, 0x40)
    (header_crc,) = struct.unpack_from(">I", plain, HDR_CRC_OFF)
    key_area = plain[KEY_AREA_OFF:KEY_AREA_OFF + KEY_AREA_LEN]
    key_crc_calc = crc32(key_area)
    header_crc_calc = crc32(plain[:HDR_CRC_LEN])
    return {
        "kind": kind,
        "offset": offset,
        "magic": magic.decode("latin-1"),
        "magic_raw": magic,
        "product": MAGICS.get(magic),
        "header_version": header_version,
        "required_version": required_version,
        "required_version_text": "%d.%d" % (required_version >> 8, required_version & 0xFF),
        "key_crc": key_crc,
        "key_crc_calc": key_crc_calc,
        "key_crc_ok": key_crc == key_crc_calc,
        "header_crc": header_crc,
        "header_crc_calc": header_crc_calc,
        "header_crc_ok": header_crc == header_crc_calc,
        "hidden_volume_size": hidden_size,
        "volume_size": volume_size,
        "encrypted_area_start": area_start,
        "encrypted_area_length": area_len,
        "flags": flags,
        "is_system": bool(flags & FLAG_SYSTEM),
        "inplace_encryption": bool(flags & FLAG_NONSYSTEM_INPLACE),
        "sector_size": sector_size,
        "key_area": key_area,
        "master_key": key_area[:64],             # AES-256-XTS：数据密钥 ‖ tweak 密钥
        "master_key_hex": key_area[:64].hex(),
    }


def build_header(magic=VERA_MAGIC, master_key=b"", volume_size=0,
                 encrypted_area_start=0x20000, encrypted_area_length=0,
                 hidden_volume_size=0, flags=0, sector_size=DATA_UNIT,
                 header_version=5, required_version=0x010C):
    """构造 448 字节卷头明文（自检 / 合成镜像用，写工具可复用）"""
    if magic not in MAGICS:
        raise VeraCryptError("magic 必须是 VERA 或 TRUE")
    plain = bytearray(HDR_LEN)
    plain[0:4] = magic
    struct.pack_into(">HH", plain, 0x04, header_version, required_version)
    struct.pack_into(">QQQQ", plain, 0x1C, hidden_volume_size, volume_size,
                     encrypted_area_start, encrypted_area_length)
    struct.pack_into(">II", plain, 0x3C, flags, sector_size)
    key = bytes(master_key)[:KEY_AREA_LEN]
    plain[KEY_AREA_OFF:KEY_AREA_OFF + len(key)] = key
    struct.pack_into(">I", plain, KEY_CRC_OFF,
                     crc32(plain[KEY_AREA_OFF:KEY_AREA_OFF + KEY_AREA_LEN]))
    struct.pack_into(">I", plain, HDR_CRC_OFF, crc32(plain[:HDR_CRC_LEN]))
    return bytes(plain)


def seal_header(plain, password, salt, prf="sha512", iterations=1000,
                keyfile_data=None, cipher="AES"):
    """把 448 字节明文封装成 512 字节磁盘卷头（salt ‖ XTS 密文）

    cipher 可以是 AES / Serpent / Twofish 或任一标准级联（见 CASCADES）；
    级联时按名字反序逐层做 XTS，密钥槽按名字顺序分配。
    """
    if len(salt) != SALT_LEN:
        raise VeraCryptError("salt 必须 %d 字节，收到 %d" % (SALT_LEN, len(salt)))
    if len(plain) != HDR_LEN:
        raise VeraCryptError("明文必须 %d 字节，收到 %d" % (HDR_LEN, len(plain)))
    cascade = require_cipher(cipher)
    raw = password.encode("utf-8") if isinstance(password, str) else bytes(password)
    if keyfile_data:
        raw = raw + bytes(keyfile_data)
    derived = pbkdf2(prf, raw, salt, iterations, KEY_LEN)
    return bytes(salt) + cascade_crypt(cascade, derived, _unit_tweak(0), bytes(plain), True)


# ------------------------------------------------------------
# 主类
# ------------------------------------------------------------
class VeraCrypt(object):
    """VeraCrypt / TrueCrypt 卷：卷头枚举 + 口令解锁 + 扇区级解密（只读）"""

    def __init__(self, sub):
        """sub: 有 read(offset, size) 与 size 的对象（分区或镜像）"""
        self.sub = sub
        self.size = int(getattr(sub, "size", 0) or 0)
        self.notes = []
        self.header_status = {}                  # offset → {"kind", "state", "hint"}
        self.unlocked_headers = []               # 解出过的头偏移
        self.state = None                        # 解锁后的运行态
        self.last_attempt = None
        self.slots = self._scan_headers()

    # ---- 卷头槽位 ----
    def candidate_offsets(self):
        """(kind, offset) 列表；越界 / 重复槽位跳过"""
        raw = [("main", 0), ("hidden", HIDDEN_HDR_OFFSET)]
        if self.size:
            raw.append(("backup", self.size + BACKUP_HDR_DELTA))
            raw.append(("hidden_backup", self.size + BACKUP_HDR_DELTA + HIDDEN_BACKUP_DELTA))
        seen = set()
        out = []
        for name, off in raw:
            if off < 0 or (self.size and off + HEADER_SIZE > self.size):
                continue
            if off in seen:
                continue
            seen.add(off)
            out.append((name, off))
        return out

    def _read_header_area(self, off):
        try:
            raw = self.sub.read(off, HEADER_SIZE)
        except Exception as exc:                 # 坏镜像不该让解析器炸掉
            self.notes.append("读偏移 0x%X 失败：%s" % (off, exc))
            return None
        if raw is None or len(raw) < HEADER_SIZE:
            return None
        return raw[:SALT_LEN], raw[SALT_LEN:HEADER_SIZE]

    def _scan_headers(self):
        """枚举四个头槽，记录 salt / 头区熵（不需要口令）"""
        slots = []
        for name, off in self.candidate_offsets():
            got = self._read_header_area(off)
            info = {"name": name, "kind": name, "offset": off,
                    "offset_hex": "0x%X" % off, "readable": got is not None,
                    "salt_entropy": 0.0, "header_entropy": 0.0,
                    "random": False, "state": "unknown", "hint": "",
                    "salt_hex": None}
            if got is None:
                info["state"] = "unreadable"
                info["hint"] = "偏移 0x%X 读不到完整 %d 字节" % (off, HEADER_SIZE)
            else:
                salt, body = got
                info["salt_entropy"] = round(entropy(salt), 3)
                info["header_entropy"] = round(entropy(salt + body), 3)
                info["salt_hex"] = salt[:8].hex() + "…"
                info["random"] = (info["salt_entropy"] >= 4.5
                                  and info["header_entropy"] >= 7.0)
                info["state"] = "locked" if info["random"] else "non-random"
                if not info["random"]:
                    info["hint"] = "salt / 头区熵低，不像加密卷头"
            slots.append(info)
            self.header_status[off] = {"kind": name, "state": info["state"],
                                       "hint": info["hint"]}
        return slots

    # ---- 识别 ----
    def detect(self):
        """结构判定：是否像 VeraCrypt / TrueCrypt（无明文特征，只能启发式）"""
        possible = any(s["random"] for s in self.slots)
        return {
            "possible": possible,
            "looks_like_veracrypt": possible,
            "size": self.size,
            "signature": "none（卷头整体加密，无明文魔数）",
            "header_slots": len(self.slots),
            "readable_headers": sum(1 for s in self.slots if s["readable"]),
            "random_headers": sum(1 for s in self.slots if s["random"]),
            "solvable_headers": len(self.unlocked_headers) or None,
            "solvable_note": ("需口令才能确定有几个头可解；已解出的头会计入 "
                              "unlocked_headers"),
            "headers": [dict(s) for s in self.slots],
            "prfs_available": available_prfs(),
            "prfs_unavailable": unavailable_prfs(),
            "ciphers": list(SUPPORTED_CIPHERS),
            "cipher_note": "卷头不存算法，只能试；本实现含 %s" % ", ".join(SUPPORTED_CIPHERS),
            "keyfile_note": "keyfile 池按 TrueCrypt 算法实现，未在真实卷上验证",
            "real_volume_verified": False,
            "notes": list(self.notes),
        }

    def headers(self):
        """主头 / 隐藏头 / 备份头 / 隐藏头备份：偏移、状态、熵"""
        return [dict(s) for s in self.slots]

    def summary(self):
        """精简版：适合打印成表"""
        rows = []
        for slot in self.slots:
            status = self.header_status.get(slot["offset"], {})
            rows.append({"name": slot["name"],
                         "offset": slot["offset"],
                         "offset_hex": slot["offset_hex"],
                         "random": slot["random"],
                         "state": status.get("state", slot["state"]),
                         "hint": status.get("hint", slot["hint"])})
        return rows

    # ---- 口令解锁 ----
    def _candidates(self, prf=None, iterations=None, pim=None, system=None):
        """(族, PRF, 迭代数) 候选序列；显式 PRF 不可用 → NotImplementedError"""
        families = ["veracrypt", "truecrypt"]
        names = [canonical_prf(prf)] if prf else list(PRF_TABLE)
        out = []
        for name in names:
            if not prf_available(name):
                if prf:
                    _require_prf(name)        # 显式指定 → 抛 NotImplementedError
                self.notes.append(
                    "PRF %s 本机不可用（%s），自动扫描已跳过：显式指定可复现该错误"
                    % (name, _openssl_version()))
                continue
            for family in families:
                for count in iteration_candidates(family, name, iterations, pim, system):
                    if not prf and name in _PRF_FACTORIES and count > SLOW_PRF_ITER_LIMIT:
                        self.notes.append(
                            "PRF %s 是纯 Python 实现，%d 轮在自动扫描里太慢，已跳过；"
                            "显式 prf=%r 仍会照跑（可能需要几十分钟）"
                            % (name, count, name))
                        continue
                    item = (family, name, count)
                    if item not in out:
                        out.append(item)
        if not out:
            raise NotImplementedError(
                "没有任何可用 PRF：本机只有 %s" % (", ".join(available_prfs()) or "无"))
        return out

    def unlock(self, password, keyfiles=None, prf=None, iterations=None,
               pim=None, header_offset=None, system=None, cipher="AES"):
        """用口令（可带密钥文件）解卷头；成功返回 dict，失败 None

        password      : str / bytes
        keyfiles      : 路径或序列（目录递归），按 TrueCrypt 混池算法处理
        prf           : 指定 PRF（whirlpool / stribog512 → NotImplementedError）
        iterations    : 指定迭代数，覆盖默认表与 PIM
        pim           : 指定 PIM（非系统 15000+PIM*1000；系统 sha256/blake2s 为 PIM*2048）
        header_offset : 只试该偏移；None 则四个头槽全试
        system        : True/False 限定迭代数档；None 两档都试
        cipher        : 只接受 AES（其它 → NotImplementedError）
        """
        family_hint = require_cipher(cipher)
        password_bytes = password_with_keyfiles(password, keyfiles)

        targets = self.candidate_offsets()
        if header_offset is not None:
            off = int(header_offset)
            name = next((n for n, o in targets if o == off), "manual")
            targets = [(name, off)]

        candidates = self._candidates(prf, iterations, pim, system)

        attempted = 0
        magic_hits = []
        for name, off in targets:
            got = self._read_header_area(off)
            if got is None:
                self.header_status[off] = {"kind": name, "state": "unreadable",
                                           "hint": "读不到完整 %d 字节" % HEADER_SIZE}
                continue
            salt, body = got
            for family, prf_name, count in candidates:
                attempted += 1
                derived = pbkdf2(prf_name, password_bytes, salt, count, KEY_LEN)
                plain = cascade_crypt(family_hint, derived, _unit_tweak(0), body, False)
                if plain[0:4] not in MAGICS:
                    continue
                parsed = parse_header(plain, kind=name, offset=off)
                magic_hits.append({"offset": off, "name": name, "family": family,
                                   "prf": prf_name, "iterations": count})
                if not (parsed["key_crc_ok"] and parsed["header_crc_ok"]):
                    bad = []
                    if not parsed["key_crc_ok"]:
                        bad.append("key CRC 0x%08X≠0x%08X"
                                   % (parsed["key_crc"], parsed["key_crc_calc"]))
                    if not parsed["header_crc_ok"]:
                        bad.append("header CRC 0x%08X≠0x%08X"
                                   % (parsed["header_crc"], parsed["header_crc_calc"]))
                    self.notes.append(
                        "偏移 0x%X（%s）解出 magic %s 但 CRC 不符：%s——头被篡改/损坏，"
                        "或密钥恰好命中 magic（概率极低）；按损坏处理，不返回主密钥"
                        % (off, name, parsed["magic"], "；".join(bad)))
                    self.header_status[off] = {"kind": name, "state": "crc-mismatch",
                                               "hint": "magic 命中但 CRC 失败"}
                    continue
                result = self._make_result(parsed, family, prf_name, count,
                                           pim, system, family_hint, password_bytes)
                self.unlocked_headers.append(off)
                self.header_status[off] = {
                    "kind": name, "state": "unlocked",
                    "hint": "%s / %s / %d 轮" % (result["product"], prf_name, count)}
                self.state = {
                    "cipher": family_hint,
                    "master_key": parsed["master_key"],
                    "key_area": parsed["key_area"],
                    "sector_size": parsed["sector_size"] or DATA_UNIT,
                    "volume_size": parsed["volume_size"],
                    "encrypted_area_start": parsed["encrypted_area_start"],
                    "encrypted_area_length": parsed["encrypted_area_length"],
                    "header_offset": off,
                    "header": parsed,
                }
                self.last_attempt = {"targets": targets, "attempts": attempted,
                                     "magic_hits": magic_hits}
                return result

        self.last_attempt = {"targets": targets, "attempts": attempted,
                             "magic_hits": magic_hits}
        if not magic_hits:
            self.notes.append(
                "试了 %d 个 (头槽 × 族 × PRF × 迭代数) 组合，无一次命中 magic："
                "口令错 / 卷不是 AES-XTS（算法不存于头，需显式指定）/ 头已损坏"
                % attempted)
        return None

    def _make_result(self, parsed, family, prf, iterations, pim, system,
                     cipher, password_bytes):
        """组装成功返回值（含取证需要的字段与诚实标记）"""
        hidden = parsed["kind"].startswith("hidden") or bool(parsed["hidden_volume_size"])
        return {
            "product": parsed["product"],
            "family": family,
            "magic": parsed["magic"],
            "header": parsed["kind"],
            "header_kind": parsed["kind"],
            "header_offset": parsed["offset"],
            "prf": prf,
            "iterations": iterations,
            "pim": pim,
            "system": parsed["is_system"] if system is None else bool(system),
            "cipher": cipher,
            "cipher_key_size": 32,
            "cipher_mode": "XTS",
            "algorithm": "%s-XTS" % cipher,
            "cascade": list(CASCADES.get(cipher, (cipher,))),
            "algorithm_verified": False,
            "cipher_note": "卷头不保存算法；此处是「用 AES 解开了」的结论，非头部字段",
            "master_key": parsed["master_key"],
            "master_key_hex": parsed["master_key_hex"],
            "secondary_key": parsed["key_area"][32:64],
            "secondary_key_hex": parsed["key_area"][32:64].hex(),
            "xts_key_hex": parsed["master_key_hex"],
            "key_area_hex": parsed["key_area"].hex(),
            "hidden_volume": hidden,
            "hidden_volume_size": parsed["hidden_volume_size"],
            "volume_size": parsed["volume_size"],
            "encrypted_area_start": parsed["encrypted_area_start"],
            "encrypted_area_length": parsed["encrypted_area_length"],
            "sector_size": parsed["sector_size"] or DATA_UNIT,
            "flags": parsed["flags"],
            "flags_text": "0x%08X" % parsed["flags"],
            "header_version": parsed["header_version"],
            "required_version": parsed["required_version_text"],
            "header_crc_ok": parsed["header_crc_ok"],
            "key_crc_ok": parsed["key_crc_ok"],
            "password_bytes": len(password_bytes),
            "keyfiles_supported": True,
            "verified_on_real_volume": False,
            "real_volume_verified": False,
            "header_fields": parsed,
            "notes": list(self.notes),
        }

    # ---- 扇区解密 ----
    def _require_state(self):
        if self.state is None:
            raise VeraCryptError("卷未解锁：请先调用 unlock(password=...)")
        require_cipher(self.state["cipher"])
        return self.state

    def decrypt_sector(self, sector, data):
        """解密一个或多个 512 字节数据单元；sector = 卷内绝对扇区号"""
        state = self._require_state()
        data = bytes(data)
        if not data:
            return b""
        if len(data) % DATA_UNIT:
            raise VeraCryptError("XTS 数据单元 %d 字节，长度必须是其整数倍（收到 %d）"
                                 % (DATA_UNIT, len(data)))
        cascade = state["cipher"]
        key_area = state["key_area"]
        out = bytearray()
        for index in range(len(data) // DATA_UNIT):
            chunk = data[index * DATA_UNIT:(index + 1) * DATA_UNIT]
            out += cascade_crypt(cascade, key_area, _unit_tweak(sector + index), chunk, False)
        return bytes(out)

    def encrypt_sector(self, sector, data):
        """加密（自检 / 回写验证用，与 decrypt_sector 严格互逆）"""
        state = self._require_state()
        data = bytes(data)
        if not data:
            return b""
        if len(data) % DATA_UNIT:
            raise VeraCryptError("长度必须是 %d 的整数倍（收到 %d）"
                                 % (DATA_UNIT, len(data)))
        cascade = state["cipher"]
        key_area = state["key_area"]
        out = bytearray()
        for index in range(len(data) // DATA_UNIT):
            chunk = data[index * DATA_UNIT:(index + 1) * DATA_UNIT]
            out += cascade_crypt(cascade, key_area, _unit_tweak(sector + index), chunk, True)
        return bytes(out)

    def read_decrypted(self, offset, size, sector_size=None):
        """按扇区对齐读并解密；offset/size 是卷内绝对字节偏移"""
        state = self._require_state()
        if size <= 0:
            return b""
        unit = sector_size or state["sector_size"] or DATA_UNIT
        first = (offset // unit) * unit
        last = ((offset + size + unit - 1) // unit) * unit
        out = bytearray()
        pos = first
        while pos < last:
            raw = self.sub.read(pos, unit)
            if not raw:
                break                            # 镜像到底：少读就少给，不补零
            out += self.decrypt_sector(pos // unit, raw + b"\x00" * (-len(raw) % DATA_UNIT))
            pos += unit
            if len(raw) < unit:
                break
        begin = offset - first
        return bytes(out[begin:begin + size])


# ------------------------------------------------------------
# 模块级便捷函数
# ------------------------------------------------------------
def _plaintext_signature(head):
    """明文文件系统 / 容器签名（命中即「不是 VeraCrypt 头」）"""
    if head[0:4] in MAGICS:
        return MAGICS[head[0:4]] + "-plaintext"
    if head[3:11] == b"NTFS    ":
        return "NTFS"
    if head[3:11] == b"-FVE-FS-":
        return "BitLocker"
    if head[54:62] in (b"FAT12   ", b"FAT16   ") or head[82:90] == b"FAT32   ":
        return "FAT"
    if head[0:6] == b"LUKS\xba\xbe":
        return "LUKS"
    if head[0:4] == b"\x10\x20\xf5\xf2" or head[32:36] == b"NXSB":
        return "APFS"
    if head[0:4] == b"_BHR" or head[0:4] == b"XFSB":
        return "btrfs/XFS"
    if len(head) > 1082 and head[1080:1082] == b"\x53\xef":
        return "ext"
    if head[0:2] == b"PK" or head[0:2] == b"\x1f\x8b" or head[0:3] == b"BZh":
        return "archive"
    if head[510:512] == b"\x55\xaa":
        return "MBR/boot sector"
    return None


def probe(sub):
    """结构上是否像 VeraCrypt / TrueCrypt 卷（无明文特征，只能启发式）

    返回 False 的判据：太短、命中明文文件系统/容器签名、salt 或头区熵低
    （全零、文本、重复填充都在这里被排除）、卷尺寸小于最小卷、
    备份头区 salt 熵低。返回 True 仅表示「结构上像」，确认仍需 unlock()。
    """
    try:
        head = sub.read(0, HEADER_SIZE)
    except Exception:
        return False
    if head is None or len(head) < HEADER_SIZE:
        return False
    if _plaintext_signature(head):
        return False
    size = int(getattr(sub, "size", 0) or 0)
    if size and size < 2 * HEADER_AREA + abs(BACKUP_HDR_DELTA):   # 最小卷 296 KiB 级
        return False

    primary_ok = (entropy(head[:SALT_LEN]) >= 4.5 and entropy(head) >= 7.0)
    if primary_ok:
        if not size:
            return True
        try:
            tail = sub.read(size + BACKUP_HDR_DELTA, SALT_LEN)
        except Exception:
            tail = b""
        # 备份头区是随机数：随机卷正常，明文卷/全零镜像会露馅
        if tail and len(tail) == SALT_LEN and entropy(tail) < 4.5:
            return False
        return True

    # 主头被抹掉（全零 / 随机填充）但备份头仍在：仍算「像」，靠 unlock 的
    # header_offset=size-131072 或自动回落去救
    if not size:
        return False
    try:
        backup = sub.read(size + BACKUP_HDR_DELTA, HEADER_SIZE)
    except Exception:
        return False
    if backup is None or len(backup) < HEADER_SIZE:
        return False
    return entropy(backup[:SALT_LEN]) >= 4.5 and entropy(backup) >= 7.0


def describe(sub):
    """一行摘要（批量扫描时打印用）；非 VeraCrypt 数据返回「非…」"""
    try:
        volume = VeraCrypt(sub)
        info = volume.detect()
    except Exception as exc:
        return "非 VeraCrypt/TrueCrypt（解析失败：%s）" % exc
    if not info["possible"]:
        return "非 VeraCrypt/TrueCrypt（头区熵低或无随机 salt）"
    names = ",".join(s["name"] for s in info["headers"] if s["random"])
    return ("VeraCrypt/TrueCrypt 疑似  size=%d  随机头 %d/%d [%s]  "
            "PRF 可用 %s  算法头内不存（支持 %d 种）"
            % (info["size"], info["random_headers"], info["header_slots"],
               names or "-", "/".join(info["prfs_available"]),
               len(SUPPORTED_CIPHERS)))


# ------------------------------------------------------------
# 自检：合成镜像，全部离线
# ------------------------------------------------------------
if __name__ == "__main__":
    import io
    import sys

    if hasattr(sys.stdout, "buffer"):
        sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8")

    PASS = [0]
    FAIL = [0]

    def chk(label, cond, extra=""):
        if cond:
            PASS[0] += 1
            print("  [PASS] %s %s" % (label, extra))
        else:
            FAIL[0] += 1
            print("  [FAIL] %s %s" % (label, extra))

    class MemSub(object):
        """最小 sub 接口：read(offset, size) + size"""

        def __init__(self, data):
            self.data = bytes(data)
            self.size = len(self.data)

        def read(self, off, n):
            off = max(0, int(off))
            n = max(0, int(n))
            return self.data[off:off + n]

    def prng(count, seed=b"esk-veracrypt"):
        """确定性伪随机（自检可复现，不依赖 os.urandom）"""
        out = bytearray()
        counter = 0
        while len(out) < count:
            out += hashlib.sha512(seed + struct.pack(">I", counter)).digest()
            counter += 1
        return bytes(out[:count])

    def put(img, offset, blob):
        img[offset:offset + len(blob)] = blob

    IMAGE_SIZE = 1 << 20                            # 1 MiB
    PASSWORD = "correct horse battery staple"
    HIDDEN_PASSWORD = "battery staple, hidden"
    ITERS = 1000                                    # 自检把迭代数调小
    MASTER = bytes((0x10 + i) & 0xFF for i in range(64))
    HIDDEN_MASTER = bytes((0xA0 + i) & 0xFF for i in range(64))
    SALT = prng(64, b"esk-vc-salt-main")
    HIDDEN_SALT = prng(64, b"esk-vc-salt-hidden")
    BACKUP_OFF = IMAGE_SIZE + BACKUP_HDR_DELTA
    HIDDEN_OFF = HIDDEN_HDR_OFFSET
    HIDDEN_BACKUP_OFF = IMAGE_SIZE + BACKUP_HDR_DELTA + HIDDEN_BACKUP_DELTA

    print("=" * 74)
    print("VeraCrypt / TrueCrypt 自检（合成镜像，未使用真实卷）")
    print("=" * 74)

    # ---- 合成卷头 ----
    main_plain = build_header(VERA_MAGIC, MASTER, volume_size=IMAGE_SIZE,
                              encrypted_area_start=abs(BACKUP_HDR_DELTA),
                              encrypted_area_length=IMAGE_SIZE - abs(BACKUP_HDR_DELTA))
    hidden_plain = build_header(VERA_MAGIC, HIDDEN_MASTER, volume_size=IMAGE_SIZE // 4,
                                encrypted_area_start=HIDDEN_BACKUP_OFF - IMAGE_SIZE // 4,
                                encrypted_area_length=IMAGE_SIZE // 4,
                                hidden_volume_size=IMAGE_SIZE // 4)

    main_hdr = seal_header(main_plain, PASSWORD, SALT, "sha512", ITERS)
    backup_hdr = seal_header(main_plain, PASSWORD, SALT, "sha512", ITERS)
    hidden_hdr = seal_header(hidden_plain, HIDDEN_PASSWORD, HIDDEN_SALT, "sha512", ITERS)

    image = bytearray(prng(IMAGE_SIZE, b"esk-vc-image"))
    put(image, 0, main_hdr)
    put(image, BACKUP_OFF, backup_hdr)
    put(image, HIDDEN_OFF, hidden_hdr)
    image = bytes(image)

    # ==== 1) 正确口令 → 主密钥 ====
    print("\n=== 1) 正确口令解出主密钥 ===")
    vol = VeraCrypt(MemSub(image))
    got = vol.unlock(PASSWORD, prf="sha512", iterations=ITERS)
    chk("unlock 返回 dict", got is not None)
    chk("主密钥 64 字节一致", got and got["master_key"] == MASTER,
        got and got["master_key_hex"][:16])
    chk("product = VeraCrypt", got and got["product"] == "VeraCrypt")
    chk("头槽 = main / 偏移 0", got and got["header"] == "main" and got["header_offset"] == 0)
    chk("PRF / 迭代数记录正确", got and got["prf"] == "sha512" and got["iterations"] == ITERS)
    chk("volume_size 大端解析正确", got and got["volume_size"] == IMAGE_SIZE,
        got and got["volume_size"])
    chk("两个 CRC 都通过", got and got["header_crc_ok"] and got["key_crc_ok"])
    chk("算法标为 AES-XTS 且未验证", got and got["algorithm"] == "AES-XTS"
        and got["algorithm_verified"] is False)

    # ==== 2) 错口令 → None ====
    print("\n=== 2) 错口令返回 None ===")
    vol2 = VeraCrypt(MemSub(image))
    chk("错口令 → None", vol2.unlock("wrong", prf="sha512", iterations=ITERS) is None)
    chk("state 仍为空", vol2.state is None)
    chk("notes 记录尝试次数", any("无一次命中 magic" in n for n in vol2.notes))

    # ==== 3) 篡改 → CRC 失败进 notes ====
    print("\n=== 3) 篡改一字节 → CRC 失败被记录 ===")
    tampered = bytearray(main_plain)
    tampered[0x24] ^= 0x01                      # 改 volume size，CRC 不再匹配
    tamper_img = bytearray(image)
    put(tamper_img, 0, seal_header(bytes(tampered), PASSWORD, SALT, "sha512", ITERS))
    vol3 = VeraCrypt(MemSub(bytes(tamper_img)))
    chk("篡改头单独解 → None（不返回主密钥）",
        vol3.unlock(PASSWORD, prf="sha512", iterations=ITERS,
                    header_offset=0) is None)
    crc_notes = [n for n in vol3.notes if "CRC 不符" in n]
    chk("notes 记录 CRC 不符", bool(crc_notes), crc_notes[0][:42] + "…" if crc_notes else "")
    chk("头状态标 crc-mismatch", vol3.header_status[0]["state"] == "crc-mismatch")
    chk("last_attempt 记录 magic 命中", bool(vol3.last_attempt["magic_hits"]))
    chk("不指定偏移时备份头仍能救回（篡改不掩盖真相）",
        VeraCrypt(MemSub(bytes(tamper_img))).unlock(
            PASSWORD, prf="sha512", iterations=ITERS)["header"] == "backup")

    # ==== 4) 备份头 ====
    print("\n=== 4) 备份头 size-131072 ===")
    vol4 = VeraCrypt(MemSub(image))
    got4 = vol4.unlock(PASSWORD, prf="sha512", iterations=ITERS, header_offset=BACKUP_OFF)
    chk("备份头可解", got4 is not None)
    chk("备份头主密钥相同", got4 and got4["master_key"] == MASTER)
    chk("头槽标 backup", got4 and got4["header"] == "backup")
    names = {s["name"]: s["offset"] for s in vol4.headers()}
    chk("headers() 列出四个槽",
        names.get("backup") == BACKUP_OFF and names.get("hidden") == HIDDEN_OFF
        and names.get("hidden_backup") == HIDDEN_BACKUP_OFF, len(names))
    broken = bytearray(image)
    put(broken, 0, prng(HEADER_SIZE, b"esk-vc-broken"))
    got4b = VeraCrypt(MemSub(bytes(broken))).unlock(PASSWORD, prf="sha512",
                                                    iterations=ITERS)
    chk("主头损坏时回落到备份头", got4b is not None and got4b["header_offset"] == BACKUP_OFF)

    # ==== 5) 隐藏卷头 ====
    print("\n=== 5) 隐藏卷头 65536 ===")
    vol5 = VeraCrypt(MemSub(image))
    got5 = vol5.unlock(HIDDEN_PASSWORD, prf="sha512", iterations=ITERS,
                       header_offset=HIDDEN_OFF)
    chk("隐藏头用独立口令可解", got5 is not None)
    chk("隐藏头主密钥正确", got5 and got5["master_key"] == HIDDEN_MASTER)
    chk("标记 hidden_volume", got5 and got5["hidden_volume"] is True)
    chk("hidden_volume_size 解出", got5 and got5["hidden_volume_size"] == IMAGE_SIZE // 4)
    chk("主口令解不开隐藏头",
        VeraCrypt(MemSub(image)).unlock(PASSWORD, prf="sha512", iterations=ITERS,
                                        header_offset=HIDDEN_OFF) is None)

    # ==== 6) 纯 Python PRF：whirlpool / stribog512 ====
    print("\n=== 6) 纯 Python PRF（whirlpool / stribog512）+ 官方向量 ===")
    chk("Whirlpool('') 官方值",
        whirlpool(b"").hex().upper() ==
        "19FA61D75522A4669B44E39C1D2E1726C530232130D407F89AFEE0964997F7A7"
        "3E83BE698B288FEBCF88E3E03C4F0757EA8964E59B63D93708B138CC42A66EB3",
        whirlpool(b"").hex().upper()[:16] + "…")
    chk("Whirlpool('abc') 官方值",
        whirlpool(b"abc").hex().upper() ==
        "4E2448A4C6F486BB16B6562C73B4020BF3043E3A731BCE721AE1B303D97E6D4"
        "C7181EEBDB6C57E277D0E34957114CBD6C797FC9D95D8B582D225292076D4EEF5",
        whirlpool(b"abc").hex().upper()[:16] + "…")

    m1 = bytes.fromhex("3231303938373635343332313039383736353433323130393837363534333231"
                       "30393837363534333231303938373635343332313039383736353433323130")
    chk("Stribog-512(M1) RFC 6986",
        stribog(m1, 512).hex() ==
        "486f64c1917879417fef082b3381a4e211c324f074654c38823a7b76f830ad00"
        "fa1fbae42b1285c0352f227524bc9ab16254288dd6863dccd5b9f54a1ad0541b",
        stribog(m1, 512).hex()[:16] + "…")
    chk("Stribog-256(M1) RFC 6986",
        stribog(m1, 256).hex() ==
        "00557be5e584fd52a449b16b0251d05d27f94ab76cbaa6da890b59d8ef1e159d",
        stribog(m1, 256).hex()[:16] + "…")
    # M2 是 72 字节（576 位）：跨块路径，块要从消息尾部对齐，这条必须单独验
    m2 = bytes.fromhex("fbe2e5f0eee3c820fbeafaebef20fffbf0e1e0f0f520e0ed20e8ece0ebe5f0f2"
                       "f120fff0eeec20f120faf2fee5e2202ce8f6f3ede220e8e6eee1e8f0f2d1202c"
                       "e8f0f2e5e220e5d1")
    chk("Stribog-512(M2, 72 字节跨块) RFC 6986",
        stribog(m2, 512).hex() ==
        "28fbc9bada033b1460642bdcddb90c3fb3e56c497ccd0f62b8a2ad4935e85f03"
        "7613966de4ee00531ae60f3b5a47f8dae06915d5f2f194996fcabf2622e6881e",
        stribog(m2, 512).hex()[:16] + "…")
    chk("Stribog-256(M2, 72 字节跨块) RFC 6986",
        stribog(m2, 256).hex() ==
        "508f7e553c06501d749a66fc28c6cac0b005746d97537fa85d9e40904efed29d",
        stribog(m2, 256).hex()[:16] + "…")

    # HMAC-PBKDF2 的公式自校：同一段代码换标准库摘要，必须与 hashlib 的 C 实现一致
    py_pbkdf2 = _pbkdf2_hmac_py(hashlib.sha512, 128, b"password", b"salt", 1000, 64)
    chk("自研 HMAC-PBKDF2 与 hashlib.pbkdf2_hmac(sha512) 一致",
        py_pbkdf2 == hashlib.pbkdf2_hmac("sha512", b"password", b"salt", 1000, 64))
    chk("whirlpool / stribog512 都在可用 PRF 里",
        "whirlpool" in available_prfs() and "stribog512" in available_prfs(),
        "/".join(available_prfs()))

    # 用 whirlpool / stribog512 各自封一个合成卷头再解回来
    wp_iters = 200
    for prf_name in ("whirlpool", "stribog512"):
        sealed = seal_header(main_plain, PASSWORD, SALT, prf_name, wp_iters)
        img = bytearray(image)
        put(img, 0, sealed)
        got = VeraCrypt(MemSub(bytes(img))).unlock(
            PASSWORD, prf=prf_name, iterations=wp_iters, header_offset=0)
        chk("PRF=%s 封头 → 解锁回同一主密钥" % prf_name,
            got is not None and got["master_key"] == MASTER,
            "" if got is None else got["prf"])
    vol6 = VeraCrypt(MemSub(image))
    auto = vol6._candidates(None, iterations=ITERS)
    chk("自动扫描第一个仍是 sha512", auto[0][1] == "sha512", auto[0])
    chk("自动扫描现在包含 whirlpool 与 stribog512",
        any(p == "whirlpool" for _, p, _ in auto)
        and any(p == "stribog512" for _, p, _ in auto), len(auto))
    chk("不再有「本机不可用」的 PRF 记录",
        not any("不可用" in n for n in vol6.notes))
    for bad in ("streebog512x", "no-such-prf"):
        try:
            VeraCrypt(MemSub(image)).unlock(PASSWORD, prf=bad, iterations=ITERS)
        except NotImplementedError as exc:
            chk("%s 抛 NotImplementedError" % bad, "未知" in str(exc), str(exc)[:32])
        else:
            chk("%s 抛 NotImplementedError" % bad, False, "静默通过")

    # ==== 7) Serpent / Twofish 官方向量 + 级联 ====
    print("\n=== 7) Serpent / Twofish 官方向量 + 级联 ===")
    s_cases = [
        (bytes(16), "D29D576FCEA3A3A7ED9099F29273D78E", "B2288B968AE8B08648D1CE9606FD992D"),
        (bytes(24), "D29D576FCEABA3A7ED9899F2927BD78E", "130E353E1037C22405E8FAEFB2C3C3E9"),
        (bytes(32), "D095576FCEA3E3A7ED98D9F29073D78E", "B90EE5862DE69168F2BDD5125B45472B"),
    ]
    for key, pt, ct in s_cases:
        keys = serpent_keys(key)
        gotct = serpent_encrypt_block(keys, bytes.fromhex(pt))
        back = serpent_decrypt_block(keys, gotct)
        chk("Serpent-%d 向量" % (len(key) * 8), gotct.hex().upper() == ct,
            gotct.hex().upper()[:16] + "…")
        chk("Serpent-%d 解密回原文" % (len(key) * 8), back.hex().upper() == pt.upper())

    tf_cases = [
        (bytes(16), "00000000000000000000000000000000", "9F589F5CF6122C32B6BFEC2F2AE8C35A"),
        (bytes(24), "00000000000000000000000000000000", "EFA71F788965BD4453F860178FC19101"),
        (bytes(32), "00000000000000000000000000000000", "57FF739D4DC92C1BD7FC01700CC8216F"),
        (bytes.fromhex("9F589F5CF6122C32B6BFEC2F2AE8C35A"),
         "D491DB16E7B1C39E86CB086B789F5419", "019F9809DE1711858FAAC3A3BA20FBC3"),
    ]
    for key, pt, ct in tf_cases:
        ctx = twofish_keys(key)
        gotct = twofish_encrypt_block(ctx, bytes.fromhex(pt))
        back = twofish_decrypt_block(ctx, gotct)
        chk("Twofish-%d 向量" % (len(key) * 8), gotct.hex().upper() == ct,
            gotct.hex().upper()[:16] + "…")
        chk("Twofish-%d 解密回原文" % (len(key) * 8), back.hex().upper() == pt.upper())

    for cascade in ("Serpent", "Twofish", "AES-Twofish", "AES-Twofish-Serpent",
                    "Serpent-TWOFISH-Aes", "tw ofish-serpent".replace(" ", "")):
        name = require_cipher(cascade)
        sealed = seal_header(main_plain, PASSWORD, SALT, "sha512", ITERS, cipher=name)
        img = bytearray(image)
        put(img, 0, sealed)
        got = VeraCrypt(MemSub(bytes(img))).unlock(
            PASSWORD, prf="sha512", iterations=ITERS, header_offset=0, cipher=name)
        chk("级联 %s 封头 → 解锁" % name,
            got is not None and got["master_key"] == MASTER,
            "" if got is None else got["algorithm"])
        other = "SERPENT" if name.startswith("TWOFISH") else "TWOFISH"
        chk("级联 %s 用 %s 解不开（不静默）" % (name, other),
            VeraCrypt(MemSub(bytes(img))).unlock(
                PASSWORD, prf="sha512", iterations=ITERS,
                header_offset=0, cipher=other) is None)

    cas_img = bytearray(image)
    put(cas_img, 0, seal_header(main_plain, PASSWORD, SALT, "sha512", ITERS,
                                cipher="Serpent-AES"))
    vol7 = VeraCrypt(MemSub(bytes(cas_img)))
    got7 = vol7.unlock(PASSWORD, prf="sha512", iterations=ITERS,
                       header_offset=0, cipher="Serpent-AES")
    chk("Serpent-AES 卷头解锁后再做扇区往返", got7 is not None)
    pt_sector = prng(DATA_UNIT, b"esk-vc-cascade-sector")
    ct_sector = vol7.encrypt_sector(5, pt_sector)
    chk("级联扇区加解密往返", vol7.decrypt_sector(5, ct_sector) == pt_sector)
    chk("换扇区号结果不同", vol7.decrypt_sector(6, ct_sector) != pt_sector)
    try:
        requirement = require_cipher("Blowfish")
    except NotImplementedError as exc:
        chk("未知算法 Blowfish 仍抛 NotImplementedError", "未实现" in str(exc),
            str(exc)[:34])
    else:
        chk("未知算法 Blowfish 仍抛 NotImplementedError", False, requirement)

    # ==== 8) probe ====
    print("\n=== 8) 非 VeraCrypt 数据 probe() 为 False ===")
    ntfs = bytearray(IMAGE_SIZE)
    ntfs[3:11] = b"NTFS    "
    ntfs[510:512] = b"\x55\xaa"
    cases = [("全零", MemSub(b"\x00" * IMAGE_SIZE), False),
             ("ASCII 文本", MemSub(b"ESK forensic notes\n" * (IMAGE_SIZE // 19)), False),
             ("NTFS 引导扇区", MemSub(bytes(ntfs)), False),
             ("过短输入", MemSub(prng(1024)), False),
             ("合成 VeraCrypt 卷", MemSub(image), True)]
    for label, sub, expect in cases:
        chk("probe(%s) = %s" % (label, expect), probe(sub) is expect)
    chk("describe 对全零返回非 VeraCrypt",
        describe(cases[0][1]).startswith("非 VeraCrypt"), describe(cases[0][1])[:22])
    chk("describe 对合成卷给出「疑似」", "疑似" in describe(cases[4][1]))
    wiped = bytearray(image)
    put(wiped, 0, b"\x00" * HEADER_SIZE)          # 主头被抹掉，备份头还在
    chk("probe(主头被抹/备份完好) = True", probe(MemSub(bytes(wiped))) is True)
    print("    已知局限：纯随机数据也会被判 True（卷头无明文特征，只能靠熵）")
    print("    describe: %s" % describe(cases[4][1]))

    # ==== 9) PIM ====
    print("\n=== 9) PIM 公式与实解 ===")
    chk("15000 + 5*1000 = 20000", 15000 + 5 * 1000 == 20000, 15000 + 5 * 1000)
    chk("pim_iterations(sha512, 5) = 20000", pim_iterations("sha512", 5) == 20000,
        pim_iterations("sha512", 5))
    chk("系统 sha256 PIM 5 = 5*2048 = 10240",
        pim_iterations("sha256", 5, system=True) == 5 * 2048 == 10240)
    chk("系统 ripemd160 仍走 15000+5000",
        pim_iterations("ripemd160", 5, system=True) == 20000)
    pim = 1
    pim_iters = pim_iterations("sha512", pim)
    chk("PIM=1 → 16000 轮", pim_iters == 16000, pim_iters)
    pim_img = bytearray(image)
    put(pim_img, 0, seal_header(main_plain, PASSWORD, SALT, "sha512", pim_iters))
    got9 = VeraCrypt(MemSub(bytes(pim_img))).unlock(PASSWORD, prf="sha512", pim=pim)
    chk("PIM=1 实解成功", got9 is not None and got9["master_key"] == MASTER)
    chk("返回值带 PIM 与迭代数", got9 and got9["pim"] == pim and got9["iterations"] == 16000)

    # ==== 10) decrypt_sector 往返 ====
    print("\n=== 10) decrypt_sector / read_decrypted 往返 ===")
    vol10 = VeraCrypt(MemSub(image))
    vol10.unlock(PASSWORD, prf="sha512", iterations=ITERS)
    plain_sector = prng(DATA_UNIT, b"esk-vc-sector-7")
    ct = vol10.encrypt_sector(7, plain_sector)
    chk("密文 ≠ 明文", ct != plain_sector)
    chk("sector 7 往返一致", vol10.decrypt_sector(7, ct) == plain_sector)
    chk("换 sector 号结果不同（tweak 生效）",
        vol10.decrypt_sector(8, ct) != plain_sector)
    data_off = 2 * 1024                               # 备份头之前的普通数据区
    sec = data_off // DATA_UNIT
    rt_img = bytearray(image)
    put(rt_img, data_off, vol10.encrypt_sector(sec, plain_sector))
    vol10b = VeraCrypt(MemSub(bytes(rt_img)))
    vol10b.unlock(PASSWORD, prf="sha512", iterations=ITERS)
    chk("read_decrypted 整扇区", vol10b.read_decrypted(data_off, DATA_UNIT) == plain_sector)
    chk("read_decrypted 偏移 100/400",
        vol10b.read_decrypted(data_off + 100, 400) == plain_sector[100:500])
    try:
        VeraCrypt(MemSub(image)).decrypt_sector(0, b"\x00" * 16)
    except VeraCryptError:
        chk("未解锁读扇区报错", True)
    else:
        chk("未解锁读扇区报错", False)

    # ==== 附加：TrueCrypt 族 / keyfile / XTS 互校 ====
    print("\n=== 附加) TrueCrypt 族 / keyfile 池 / XTS 互校 ===")
    tc_plain = build_header(TRUE_MAGIC, MASTER, volume_size=IMAGE_SIZE,
                            header_version=3, required_version=0x0700)
    tc_img = bytearray(prng(IMAGE_SIZE, b"esk-vc-tc"))
    put(tc_img, 0, seal_header(tc_plain, PASSWORD, SALT, "ripemd160", 2000))
    got_tc = VeraCrypt(MemSub(bytes(tc_img))).unlock(PASSWORD)
    chk("TrueCrypt magic + ripemd160 2000 轮自动命中",
        got_tc is not None and got_tc["product"] == "TrueCrypt"
        and got_tc["prf"] == "ripemd160", got_tc and got_tc["prf"])
    kf = os.path.join(os.environ.get("TEMP", "."), "_esk_vc_keyfile.bin")
    with open(kf, "wb") as fh:
        fh.write(prng(4096, b"esk-vc-keyfile"))
    pool, total = keyfile_pool([kf])
    chk("keyfile 池 64 字节", len(pool) == 64 and total == 4096, total)
    put(tc_img, 0, seal_header(tc_plain, PASSWORD, SALT, "sha512", 2000,
                               keyfile_data=pool))
    got_kf = VeraCrypt(MemSub(bytes(tc_img))).unlock(PASSWORD, keyfiles=[kf],
                                                     prf="sha512", iterations=2000)
    chk("keyfile 参与派生后可解", got_kf is not None and got_kf["master_key"] == MASTER)
    os.remove(kf)
    try:
        from mkit.bitlocker import xts_encrypt as ref_xts
        chk("与 bitlocker.xts_encrypt 逐字节一致",
            ref_xts(MASTER, b"\x00" * 16, main_plain) == xts_encrypt(MASTER, b"\x00" * 16, main_plain))
    except ImportError:
        print("  [SKIP] 缺少 mkit.bitlocker，跳过 XTS 互校")

    print("\n" + "=" * 74)
    print("VeraCrypt：卷头定位 / 大端字段 / PBKDF2 与迭代表 / 解锁与 CRC /")
    print("错口令与篡改 / 备份头与隐藏头 / 纯 Python PRF（whirlpool+stribog512）/")
    print("Serpent·Twofish 官方向量 / 8 种级联与层序 / PIM / 扇区往返 /")
    print("TrueCrypt 族 / keyfile 池 / XTS 互校")
    print("通过 %d 项，失败 %d 项" % (PASS[0], FAIL[0]))
    print("PRF 可用  : %s" % ", ".join(available_prfs()))
    print("PRF 不可用: %s" % (", ".join(unavailable_prfs()) or "无"))
    print("算法      : %s（均为纯 Python 实现）" % " / ".join(SUPPORTED_CIPHERS))
    print("未在真实卷上验证：口令→主密钥完整链路（含 keyfile 混池、PIM）、")
    print("                  系统加密头、TrueCrypt 4.x 遗留布局、非 512 字节扇区、")
    print("                  级联的密钥槽分配与层序（只有合成镜像自洽往返）")
    if FAIL[0]:
        print("FAILED: %d 项未通过" % FAIL[0])
        raise SystemExit(1)
    print("veracrypt 模块自检全部通过")
    print("=" * 74)
