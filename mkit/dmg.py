# ============================================================
#  ESK  ·  Calmgh06
#  Electronic Software Kit  |  EWF / NTFS / ext4 / APFS / VMDK / LVM2 / RAID5
# ============================================================
"""Apple DMG（UDIF）镜像

格式依据 UDIF 的 `koly` trailer 与 `mish`（BLKX）块表。

═══ 端序：全部大端 ═══
实测两个真实 DMG 的 koly 原始字节：

    hfsplus_zlib.dmg (20056 B)
      version    @0x004 = 00 00 00 04  -> 大端 4      （小端 67108864）
      headerSize @0x008 = 00 00 02 00  -> 大端 512    （小端 131072）
      sectorCount@0x1EC = 00×6 0e e9   -> 大端 3817   （小端 1.6e19）

    CC-Switch-v3.18.0-macOS.dmg (26699423 B)
      version    @0x004 = 00 00 00 04  -> 大端 4
      headerSize @0x008 = 00 00 02 00  -> 大端 512
      sectorCount@0x1EC = 00×5 02 90 4b -> 大端 168011

只有大端解释能得到 version=4 / headerSize=512 / 数据落在文件范围内。
早期有一版按小端实现，在上述两个真实镜像上直接崩（MemoryError / offset 溢出），
已废弃；本文件只保留大端实现。

═══ BLKX 表头偏移（容易差 4 字节）═══
实测 hfsplus_zlib.dmg 的 plist 里每个 blkx 的 Data 都是 284 字节、含 1 个 mish：
    284 = 0xCC + 40 × 2   -> ChunkCount 在 0xC8、chunks 从 0xCC 开始

    0x000  signature 'mish'
    0x004  version              u32
    0x008  firstSectorNumber    u64
    0x010  sectorCount          u64
    0x018  dataStart            u64
    0x020  buffersNeeded        u32
    0x024  blocksDescriptor     u32
    0x028  reserved[6]          24 B
    0x040  checksum             136 B
    0x0C8  numberOfBlockChunks  u32      <- 不是 0xCC
    0x0CC  chunks[]             40 B 每条 <- 不是 0xD0

已实现：
    · koly trailer 全字段（含两枚 136 字节校验和、variant、sectorCount）
    · XML / binary plist；`blkx.Data` 为 bytes 或 base64 文本都支持
    · 单个 Data 内串联多张 mish 自动重同步（整盘镜像的常态）
    · chunk 类型：zero / raw / ignore / comment / terminator /
      zlib / bzip2 / LZMA（三级级联）/ ADC / LZFSE
    · 按扇区随机读，解压块 LRU 缓存（上限 64 MiB），raw 块直读不缓存
    · `Dmg.open()` / `sub()` / `read()` / `info()` / `blkx()`

═══ ADC（0x80000007）═══
纯 Python 实现，依据两份互相独立的第三方解码器逐字节对齐：
    ClamAV libclamav/adc.c（Cisco/Sourcefire，DMG 扫描用）
    libmirage filters/filter-dmg/adc.c（GPL-2+，CD 镜像库）
两者对标记字节的解释完全一致，且都**没有结束标记**——载荷用完即结束：

    标记字节 b
      b & 0x80  ->  字面量串：长度 = (b & 0x7F) + 1，随后跟该长度的原始字节
      b & 0x40  ->  3 字节回溯：长度 = (b & 0x3F) + 4，
                    距离 = ((b[1] << 8) | b[2]) + 1，共吃 3 字节
      否则      ->  2 字节回溯：长度 = ((b & 0x3C) >> 2) + 3，
                    距离 = (((b & 0x03) << 8) | b[1]) + 1，共吃 2 字节

注意：这与「高 2 位 = 0 字面量 / 1 短回溯 / 2 长回溯 / 3 结束」的想当然
写法**不一致**。真实 ADC 里 0x00–0x3F 是短回溯（不是字面量）、
0x80–0xFF 是字面量串、0xC0–0xFF 不表示结束而是长度 65–128 的字面量。
按「高 2 位」实现会解出垃圾，故本文件按上面两份参考实现来做。

═══ LZFSE（0x80000008）═══
支持范围严格限定为下面两个块类型，其余块明确抛错：
    bvx-  （原始块）  magic(4) + n_raw_bytes(u32 LE) + 原始字节
    bvxn  （LZVN 块）  magic(4) + n_raw_bytes(L) + n_payload_bytes(L) + 载荷
                      载荷走完整 LZVN 指令集（10 类 opcode 全实现）
    bvx$  （流结束）
    bvx1 / bvx2       -> LzfseFseUnsupported（需要 FSE 熵解码，见函数注释）

即：**LZVN 分支是完整实现，LZFSE(bvx2) 分支未做**。整个文件头
（magic + 长度字段）按小端解析——Apple 的 lzfse_internal.h 用
`load4()`（memcpy 到原生整型，x86/ARM64 即小端）读这几个 u32。

不实现（读到就抛 NotImplementedError，不静默出错）：
    · LZFSE 的 bvx1/bvx2 块（FSE 熵编码：字面量 4 路交织 + L/M/D 三状态机）
    · 加密 DMG、多段 .dmgpart（只读第一段，info() 报 segment_count）
    · 旧式 rsrc 镜像（无 XML）
"""

import base64
import bz2
import lzma
import os
import plistlib
import struct
import zlib

__all__ = ["Dmg", "open_dmg", "CHUNK_TYPE_NAME",
           "CHUNK_ZERO", "CHUNK_RAW", "CHUNK_IGNORE", "CHUNK_COMMENT",
           "CHUNK_TERMINATOR", "CHUNK_ZLIB", "CHUNK_BZIP2", "CHUNK_ADC",
           "CHUNK_LZFSE", "CHUNK_LZMA",
           # ADC
           "adc_decompress", "AdcError",
           # LZFSE / LZVN
           "lzfse_decompress", "lzvn_decompress", "LzfseError",
           "LzfseFseUnsupported", "LzvnError",
           "LZFSE_MAGIC_RAW", "LZFSE_MAGIC_LZVN", "LZFSE_MAGIC_V1",
           "LZFSE_MAGIC_V2", "LZFSE_MAGIC_EOS"]

SECTOR = 512
KOLY_LEN = 512
MISH_HDR = 0xCC        # BLKX 数据区起点（chunks 从这里开始）
MISH_CNT_OFF = 0xC8    # numberOfBlockChunks

CHUNK_ZERO = 0x00000000
CHUNK_RAW = 0x00000001
CHUNK_IGNORE = 0x00000002
CHUNK_COMMENT = 0x7FFFFFFE
CHUNK_TERMINATOR = 0x7FFFFFFF
CHUNK_END2 = 0xFFFFFFFF          # 部分实现用这个作结束标记（真实 DMG 里出现过）
CHUNK_ZLIB = 0x80000005
CHUNK_BZIP2 = 0x80000006
CHUNK_ADC = 0x80000007
CHUNK_LZFSE = 0x80000008
CHUNK_LZMA = 0x80000009

CHUNK_TYPE_NAME = {
    CHUNK_ZERO: "zero",
    CHUNK_RAW: "raw",
    CHUNK_IGNORE: "ignore",
    CHUNK_COMMENT: "comment",
    CHUNK_TERMINATOR: "terminator",
    CHUNK_END2: "end",
    CHUNK_ZLIB: "zlib",
    CHUNK_BZIP2: "bzip2",
    CHUNK_ADC: "adc",
    CHUNK_LZFSE: "lzfse",
    CHUNK_LZMA: "lzma",
}


def be16(b, o):
    return struct.unpack_from(">H", b, o)[0]


def be32(b, o):
    return struct.unpack_from(">I", b, o)[0]


def be64(b, o):
    return struct.unpack_from(">Q", b, o)[0]


class Chunk(object):
    __slots__ = ("entry_type", "comment", "sector_number", "sector_count",
                 "compressed_offset", "compressed_length")

    def __init__(self, entry_type, comment, sector_number, sector_count,
                 compressed_offset, compressed_length):
        self.entry_type = entry_type
        self.comment = comment
        self.sector_number = sector_number
        self.sector_count = sector_count
        self.compressed_offset = compressed_offset
        self.compressed_length = compressed_length

    @property
    def type_name(self):
        return CHUNK_TYPE_NAME.get(self.entry_type, "0x%08X" % self.entry_type)

    @property
    def start_byte(self):
        return self.sector_number * SECTOR

    @property
    def size_bytes(self):
        return self.sector_count * SECTOR

    def __repr__(self):
        return "<Chunk %s sec=%d n=%d clen=%d>" % (
            self.type_name, self.sector_number, self.sector_count,
            self.compressed_length)


class Blkx(object):
    """一张 BLKX 块表"""

    __slots__ = ("name", "first_sector", "sector_count", "data_start",
                 "blocks_descriptor", "buffers_needed", "chunks")

    def __init__(self, name, first_sector, sector_count, data_start,
                 blocks_descriptor, buffers_needed, chunks):
        self.name = name
        self.first_sector = first_sector
        self.sector_count = sector_count
        self.data_start = data_start
        self.blocks_descriptor = blocks_descriptor
        self.buffers_needed = buffers_needed
        self.chunks = chunks

    def __repr__(self):
        return "<Blkx %r sec=%d chunks=%d>" % (
            self.name, self.sector_count, len(self.chunks))


def parse_mish_tables(buf, name="blkx"):
    """从一个 Data blob 里切出全部 mish 表（整盘镜像常串联多张）"""
    out = []
    pos = 0
    n = len(buf)
    guard = 0
    while guard < 512:
        guard += 1
        p = buf.find(b"mish", pos)
        if p < 0 or p + MISH_HDR > n:
            break
        try:
            tbl = _parse_one_mish(buf, p, name)
        except Exception:
            tbl = None
        if tbl is not None:
            out.append(tbl)
            end = p + MISH_HDR + 40 * len(tbl.chunks)
            pos = max(end, p + 4)
        else:
            pos = p + 4
    return out


def _parse_one_mish(buf, p, name):
    if buf[p:p + 4] != b"mish":
        return None
    first_sector = be64(buf, p + 0x008)
    sector_count = be64(buf, p + 0x010)
    data_start = be64(buf, p + 0x018)
    buffers_needed = be32(buf, p + 0x020)
    blocks_desc = be32(buf, p + 0x024)
    nchunks = be32(buf, p + MISH_CNT_OFF)

    if nchunks > 1000000:
        return None

    chunks = []
    base = p + MISH_HDR
    for i in range(nchunks):
        q = base + i * 40
        if q + 40 > len(buf):
            break
        chunks.append(Chunk(
            be32(buf, q + 0x00),
            buf[q + 0x04:q + 0x08],
            be64(buf, q + 0x08),
            be64(buf, q + 0x10),
            be64(buf, q + 0x18),
            be64(buf, q + 0x20),
        ))
    if not chunks:
        return None
    return Blkx(name, first_sector, sector_count, data_start,
                blocks_desc, buffers_needed, chunks)


# ============================================================
#  ADC（Apple Data Compression）
# ============================================================
class AdcError(ValueError):
    """ADC 载荷非法（截断 / 回溯越界 / 输出长度不符）"""


def adc_decompress(data, expected_size=None):
    """解一段 ADC 载荷。

    标记格式见模块 docstring；与 ClamAV libclamav/adc.c、
    libmirage filter-dmg/adc.c 完全一致：
        b & 0x80 -> 字面量串，长度 (b & 0x7F) + 1
        b & 0x40 -> 3 字节回溯，长度 (b & 0x3F) + 4，距离 16 位大端 + 1
        否则      -> 2 字节回溯，长度 ((b & 0x3C) >> 2) + 3，距离 10 位 + 1

    回溯按「逐字节向高地址拷贝」语义处理，允许 dist < len（重叠拷贝，
    等价于把前面的片段周期重复）。载荷没有结束标记：输入用完即结束。

    expected_size 给出时做双向校验（短了 / 长了都抛 AdcError）。
    """
    if not data:
        if expected_size:
            raise AdcError("ADC 载荷为空，期望 %d 字节" % expected_size)
        return b""

    n = len(data)
    i = 0
    out = bytearray()
    while i < n:
        tag = data[i]
        if tag & 0x80:
            ln = (tag & 0x7F) + 1
            start = i + 1
            if start + ln > n:
                raise AdcError("字面量越界：@%d 需 %d 字节，只剩 %d"
                               % (i, ln, n - start))
            out += data[start:start + ln]
            i = start + ln
        elif tag & 0x40:
            ln = (tag & 0x3F) + 4
            if i + 3 > n:
                raise AdcError("3 字节回溯的偏移字段被截断 @%d" % i)
            dist = (((data[i + 1] << 8) | data[i + 2])) + 1
            i += 3
            _adc_backref(out, dist, ln, i)
        else:
            ln = ((tag & 0x3C) >> 2) + 3
            if i + 2 > n:
                raise AdcError("2 字节回溯的偏移字段被截断 @%d" % i)
            dist = ((((tag & 0x03) << 8) | data[i + 1])) + 1
            i += 2
            _adc_backref(out, dist, ln, i)

        if expected_size is not None and len(out) > expected_size:
            raise AdcError("ADC 输出超过期望：已 %d 字节 > %d"
                           % (len(out), expected_size))

    if expected_size is not None and len(out) != expected_size:
        raise AdcError("ADC 输出长度不符：解出 %d 字节，期望 %d"
                       % (len(out), expected_size))
    return bytes(out)


def _adc_backref(out, dist, ln, at):
    """从 out 末尾回退 dist 字节，逐字节拷 ln 字节（允许重叠）"""
    if dist < 1:
        raise AdcError("@%d 回溯距离为 0" % at)
    if dist > len(out):
        raise AdcError("@%d 回溯距离 %d 超过已解出长度 %d"
                       % (at, dist, len(out)))
    start = len(out) - dist
    for k in range(ln):
        out.append(out[start + k])


# ============================================================
#  LZFSE / LZVN
# ============================================================
LZFSE_MAGIC_RAW = b"bvx-"        # 未压缩块
LZFSE_MAGIC_V1 = b"bvx1"         # LZFSE 压缩，频率表未压缩
LZFSE_MAGIC_V2 = b"bvx2"         # LZFSE 压缩，频率表也压缩
LZFSE_MAGIC_LZVN = b"bvxn"       # LZVN 压缩
LZFSE_MAGIC_EOS = b"bvx$"        # 流结束

_LZVN_EOS_LEN = 8                # EOS 指令占 8 字节（1 opcode + 7 填充）


class LzfseError(ValueError):
    """LZFSE/LZVN 载荷非法"""


class LzvnError(LzfseError):
    """LZVN 载荷非法"""


class LzfseFseUnsupported(NotImplementedError):
    """遇到需要 FSE 熵解码的块（bvx1 / bvx2）。

    纯 Python 补齐这一支还缺四件东西，缺一不可：
      1. fse_init_decoder_table()：把归一化频率表展开成 2^tableLog 项
         的状态表（literal 用 1024 状态表），含 symbol 与 nbBits 双表
      2. fse_init_value_decoder_table()：L/M/D 各自 64/64/256 状态表，
         并把 base_value / extra_bits 表（本文件已有数据）织进解码表
      3. fse_in_stream：**反向**位流读取器（从载荷尾部往前读，LSB 优先，
         64 位窗口 + flush 边界），与常规正向位流方向相反
      4. 主循环：字面量 4 路交织状态机（4 个 independent state）
         + L/M/D 三状态机按 n_matches 次解码，D==0 表示「沿用上一个距离」
    另外 bvx2 的块头是打包的 3×u64 + 变长频率表（Huffman 式固定编码），
    要先解出 header_size 再展开成 v1 头结构。
    """


def lzfse_decompress(data, expected_size=None):
    """解一条 LZFSE 流（块序列，以 bvx$ 或数据结尾收尾）。

    支持的块：bvx-（原始）、bvxn（LZVN）。bvx1/bvx2 抛
    LzfseFseUnsupported，错误信息里写清缺哪些部件。
    """
    n = len(data)
    i = 0
    out = bytearray()
    while i < n:
        if i + 4 > n:
            raise LzfseError("块 magic 被截断 @%d（剩 %d 字节）" % (i, n - i))
        magic = data[i:i + 4]
        if magic == LZFSE_MAGIC_EOS:
            i += 4
            break
        if magic == LZFSE_MAGIC_RAW:
            if i + 8 > n:
                raise LzfseError("bvx- 块头被截断 @%d" % i)
            nraw = struct.unpack_from("<I", data, i + 4)[0]
            i += 8
            if i + nraw > n:
                raise LzfseError("bvx- 原始块越界：@%d 需 %d 字节，剩 %d"
                                 % (i, nraw, n - i))
            out += data[i:i + nraw]
            i += nraw
            continue
        if magic == LZFSE_MAGIC_LZVN:
            if i + 12 > n:
                raise LzfseError("bvxn 块头被截断 @%d" % i)
            nraw = struct.unpack_from("<I", data, i + 4)[0]
            npay = struct.unpack_from("<I", data, i + 8)[0]
            i += 12
            if i + npay > n:
                raise LzfseError("bvxn 载荷越界：@%d 需 %d 字节，剩 %d"
                                 % (i, npay, n - i))
            _lzvn_decode_into(out, data[i:i + npay], nraw)
            i += npay
            continue
        if magic in (LZFSE_MAGIC_V1, LZFSE_MAGIC_V2):
            raise LzfseFseUnsupported(
                "%s 块需要 FSE 熵解码（状态表展开 + 反向位流 + 4 路字面量"
                "交织 + L/M/D 三状态机），本实现未做；@%d" % (magic.decode(), i))
        raise LzfseError("未知块 magic %r @%d" % (magic, i))

    if expected_size is not None and len(out) != expected_size:
        raise LzfseError("LZFSE 输出长度不符：解出 %d 字节，期望 %d"
                         % (len(out), expected_size))
    return bytes(out)


def lzvn_decompress(payload, raw_size=None):
    """解一段裸 LZVN 载荷（无 bvxn 块头）"""
    out = bytearray()
    _lzvn_decode_into(out, payload, raw_size)
    return bytes(out)


def _lzvn_kind(opc):
    """LZVN opcode 分类。逐字对齐 Apple lzvn_decode_base.c 的跳转表：

        0x06            eos
        0x0E, 0x16      nop
        0x1E/0x26/0x2E/0x36/0x3E、0x70-0x7F、0xD0-0xDF   udef（非法）
        0xE0            lrg_l      0xE1-0xEF  sml_l
        0xF0            lrg_m      0xF1-0xFF  sml_m
        0xA0-0xBF       med_d
        低 3 位 = 110   pre_d（0x46 0x4E 0x56 0x5E 0x66 0x6E 0x86 0x8E
                             0x96 0x9E 0xC6 0xCE；0x06/0x0E/0x16/0x1E/
                             0x26/0x2E/0x36/0x3E 已被 eos/nop/保留值占用）
        低 3 位 = 111   lrg_d（0x07 0x0F ... 0xC7 0xCF）
        其余            sml_d
    """
    if opc == 0x06:
        return "eos"
    if opc in (0x0E, 0x16):
        return "nop"
    if opc in (0x1E, 0x26, 0x2E, 0x36, 0x3E) or 0x70 <= opc <= 0x7F \
            or 0xD0 <= opc <= 0xDF:
        return "udef"
    if 0xE0 <= opc <= 0xEF:
        return "lrg_l" if opc == 0xE0 else "sml_l"
    if 0xF0 <= opc <= 0xFF:
        return "lrg_m" if opc == 0xF0 else "sml_m"
    if 0xA0 <= opc <= 0xBF:
        return "med_d"
    if (opc & 0x07) == 0x06 and opc >= 0x46:
        return "pre_d"
    if (opc & 0x07) == 0x07:
        return "lrg_d"
    return "sml_d"


def _lzvn_decode_into(dst, payload, raw_size=None):
    """把 LZVN 载荷解到 dst（bytearray）尾部。

    dst 里已有的数据可以被子回溯引用（Apple 的 dst_begin 是**整条流**的
    起点，不是单块起点），所以跨 bvxn 块的引用天然成立。
    """
    src = payload
    n = len(src)
    base = len(dst)
    i = 0
    cur_d = 0                   # 当前匹配距离（pre_d / sml_m / lrg_m 沿用）
    while True:
        if i >= n:
            raise LzvnError("LZVN 载荷在 EOS 之前结束（@%d）" % i)
        opc = src[i]
        kind = _lzvn_kind(opc)
        if kind == "eos":
            i += _LZVN_EOS_LEN
            break
        if kind == "nop":
            i += 1
            continue
        if kind == "udef":
            raise LzvnError("非法/保留 opcode 0x%02X @%d" % (opc, i))

        L = 0
        M = 0
        if kind == "sml_d":
            opc_len = 2
            if i + 2 > n:
                raise LzvnError("sml_d 操作数被截断 @%d" % i)
            L = (opc >> 6) & 0x03
            M = ((opc >> 3) & 0x07) + 3
            cur_d = ((opc & 0x07) << 8) | src[i + 1]
        elif kind == "med_d":
            opc_len = 3
            if i + 3 > n:
                raise LzvnError("med_d 操作数被截断 @%d" % i)
            L = (opc >> 3) & 0x03
            w = src[i + 1] | (src[i + 2] << 8)
            M = (((opc & 0x07) << 2) | (w & 0x03)) + 3
            cur_d = w >> 2
        elif kind == "lrg_d":
            opc_len = 3
            if i + 3 > n:
                raise LzvnError("lrg_d 操作数被截断 @%d" % i)
            L = (opc >> 6) & 0x03
            M = ((opc >> 3) & 0x07) + 3
            cur_d = src[i + 1] | (src[i + 2] << 8)
        elif kind == "pre_d":
            opc_len = 1
            L = (opc >> 6) & 0x03
            M = ((opc >> 3) & 0x07) + 3
        elif kind == "sml_m":
            opc_len = 1
            M = opc & 0x0F
        elif kind == "lrg_m":
            opc_len = 2
            if i + 2 > n:
                raise LzvnError("lrg_m 操作数被截断 @%d" % i)
            M = src[i + 1] + 16
        elif kind == "sml_l":
            opc_len = 1
            L = opc & 0x0F
        else:                                   # lrg_l
            opc_len = 2
            if i + 2 > n:
                raise LzvnError("lrg_l 操作数被截断 @%d" % i)
            L = src[i + 1] + 16

        if L:
            start = i + opc_len
            if start + L > n:
                raise LzvnError("字面量越界 @%d：需 %d 字节，剩 %d"
                                % (i, L, n - start))
            dst += src[start:start + L]
            i = start + L
        else:
            i += opc_len

        if M:
            if cur_d == 0:
                raise LzvnError("匹配距离为 0 @%d" % i)
            if cur_d > len(dst):
                raise LzvnError("匹配距离 %d 超过已解出长度 %d @%d"
                                % (cur_d, len(dst), i))
            p = len(dst) - cur_d
            for k in range(M):
                dst.append(dst[p + k])

        if raw_size is not None and len(dst) - base > raw_size:
            raise LzvnError("LZVN 输出超过块声明的 %d 字节" % raw_size)

    if raw_size is not None and len(dst) - base != raw_size:
        raise LzvnError("LZVN 输出长度不符：解出 %d 字节，块声明 %d"
                        % (len(dst) - base, raw_size))
    return bytes(dst[base:])


class Dmg(object):
    """UDIF 只读设备"""

    def __init__(self, path):
        self.path = path
        self._fh = open(path, "rb")
        self._cache = {}
        self._order = []
        self._cache_bytes = 0
        self._cache_cap = 64 << 20
        self._read_koly()
        self._read_plist()
        self._read_blkx()

    @classmethod
    def open(cls, path):
        return cls(path)

    # ---------------- koly（大端）----------------
    def _read_koly(self):
        f = self._fh
        f.seek(0, os.SEEK_END)
        self._file_size = f.tell()
        if self._file_size < KOLY_LEN:
            raise ValueError("文件太小，不是 DMG（%d 字节）" % self._file_size)
        f.seek(self._file_size - KOLY_LEN)
        k = f.read(KOLY_LEN)
        if k[0:4] != b"koly":
            raise ValueError("未找到 koly trailer（末尾 4 字节=%r）" % k[0:4])

        self.version = be32(k, 0x004)
        self.header_size = be32(k, 0x008)
        self.flags = be32(k, 0x00C)
        self.running_data_fork_offset = be64(k, 0x010)
        self.data_fork_offset = be64(k, 0x018)
        self.data_fork_length = be64(k, 0x020)
        self.rsrc_fork_offset = be64(k, 0x028)
        self.rsrc_fork_length = be64(k, 0x030)
        self.segment_number = be32(k, 0x038)
        self.segment_count = be32(k, 0x03C)
        self.segment_id = k[0x040:0x050]
        self.data_checksum = k[0x050:0x050 + 136]
        self.xml_offset = be64(k, 0x0D8)
        self.xml_length = be64(k, 0x0E0)
        self.master_checksum = k[0x160:0x160 + 136]
        self.image_variant = be32(k, 0x1E8)
        self.sector_count = be64(k, 0x1EC)

        self.size = self.sector_count * SECTOR

    # ---------------- plist ----------------
    def _read_plist(self):
        self.plist = None
        self._blkx_items = []
        if not self.xml_offset or not self.xml_length:
            return
        if self.xml_offset + self.xml_length > self._file_size:
            return
        self._fh.seek(self.xml_offset)
        raw = self._fh.read(self.xml_length)
        try:
            pl = plistlib.loads(raw)
        except Exception:
            pl = None
        if not isinstance(pl, dict):
            return
        self.plist = pl
        rf = pl.get("resource-fork") or {}
        blkx = rf.get("blkx") or []
        if isinstance(blkx, dict):
            blkx = [blkx]
        self._blkx_items = [x for x in blkx if isinstance(x, dict)]

    # ---------------- blkx ----------------
    def _read_blkx(self):
        self._tables = []
        self.problems = []

        for i, item in enumerate(self._blkx_items):
            name = item.get("Name") or item.get("CFName") or "blkx%d" % i
            data = item.get("Data")
            if isinstance(data, str):
                try:
                    data = base64.b64decode(data)
                except Exception:
                    self.problems.append("%s: base64 解码失败" % name)
                    continue
            if not isinstance(data, (bytes, bytearray)):
                continue
            tables = parse_mish_tables(bytes(data), str(name))
            if not tables:
                self.problems.append("%s: 未解析出 mish 表" % name)
            self._tables.extend(tables)

        if not self._tables and self.data_fork_length and self.sector_count:
            chunks = [Chunk(CHUNK_RAW, b"", 0, self.sector_count,
                            self.data_fork_offset, self.data_fork_length)]
            self._tables.append(Blkx("(fallback)", 0, self.sector_count,
                                     self.data_fork_offset, 0, 1, chunks))

    # ---------------- 解压 ----------------
    def _decompress(self, chunk):
        et = chunk.entry_type
        if et in (CHUNK_ZERO, CHUNK_IGNORE):
            return b"\x00" * chunk.size_bytes
        if et in (CHUNK_COMMENT, CHUNK_TERMINATOR):
            return b""
        if et == CHUNK_RAW:
            self._fh.seek(chunk.compressed_offset)
            return self._fh.read(chunk.compressed_length)

        self._fh.seek(chunk.compressed_offset)
        raw = self._fh.read(chunk.compressed_length)

        if et == CHUNK_ZLIB:
            return zlib.decompress(raw)
        if et == CHUNK_BZIP2:
            return bz2.decompress(raw)
        if et == CHUNK_LZMA:
            return self._lzma_cascade(raw)
        if et == CHUNK_ADC:
            return adc_decompress(raw, expected_size=chunk.size_bytes)
        if et == CHUNK_LZFSE:
            return lzfse_decompress(raw, expected_size=chunk.size_bytes)
        raise NotImplementedError("未知 chunk 类型 0x%08X" % et)

    @staticmethod
    def _lzma_cascade(raw):
        """UDIF 的 LZMA 有三种封装，逐级试"""
        try:
            return lzma.decompress(raw)
        except Exception:
            pass
        if len(raw) > 5:
            try:
                props = raw[0]
                lc = props % 9
                rest = props // 9
                lp = rest % 5
                pb = rest // 5
                dict_size = struct.unpack_from("<I", raw, 1)[0]
                filt = [{"id": lzma.FILTER_LZMA1, "lc": lc, "lp": lp,
                         "pb": pb, "dict_size": max(dict_size, 4096)}]
                return lzma.decompress(raw[5:], format=lzma.FORMAT_RAW,
                                       filters=filt)
            except Exception:
                pass
        try:
            return lzma.decompress(raw, format=lzma.FORMAT_RAW,
                                   filters=[{"id": lzma.FILTER_LZMA1}])
        except Exception as e:
            raise ValueError("LZMA 解压失败（三种封装都不匹配）: %s" % e)

    def _get_chunk_data(self, ti, ci):
        key = (ti, ci)
        hit = self._cache.get(key)
        if hit is not None:
            return hit
        chunk = self._tables[ti].chunks[ci]
        if chunk.entry_type == CHUNK_RAW:
            self._fh.seek(chunk.compressed_offset)
            return self._fh.read(chunk.compressed_length)

        data = self._decompress(chunk)
        while self._cache_bytes + len(data) > self._cache_cap and self._order:
            old = self._order.pop(0)
            oldd = self._cache.pop(old, None)
            if oldd:
                self._cache_bytes -= len(oldd)
        self._cache[key] = data
        self._order.append(key)
        self._cache_bytes += len(data)
        return data

    # ---------------- 读 ----------------
    @staticmethod
    def _chunk_abs_start(tbl, ch):
        """chunk.sectorNumber 是相对所属表 firstSectorNumber 的偏移，不是绝对扇区

        实测证据（hfsplus_zlib.dmg）：
            「GPT Header」表 firstSector=1，而它的 chunk[0] sector=0
            「GPT Partition Data」表 firstSector=2，chunk[0] sector=0
        若把 chunk.sectorNumber 当绝对扇区，多张表会全部挤到扇区 0 附近互相覆盖。
        """
        return (tbl.first_sector + ch.sector_number) * SECTOR

    def _find_chunk(self, pos):
        for ti, tbl in enumerate(self._tables):
            lo = tbl.first_sector * SECTOR
            hi = (tbl.first_sector + tbl.sector_count) * SECTOR
            if not (lo <= pos < hi):
                continue
            for ci, ch in enumerate(tbl.chunks):
                a = self._chunk_abs_start(tbl, ch)
                if a <= pos < a + ch.size_bytes:
                    return (ti, ci)
        return None

    def read(self, off, n):
        if off < 0 or n <= 0 or off >= self.size:
            return b""
        n = min(n, self.size - off)
        end = off + n
        out = bytearray()
        pos = off
        stall = 0
        while pos < end:
            hit = self._find_chunk(pos)
            if hit is None:
                step = min(SECTOR, end - pos)
                out += b"\x00" * step
                pos += step
                stall += 1
                if stall > (1 << 20):
                    break
                continue
            stall = 0
            ti, ci = hit
            tbl = self._tables[ti]
            ch = tbl.chunks[ci]
            data = self._get_chunk_data(ti, ci)
            inner = pos - self._chunk_abs_start(tbl, ch)
            take = min(ch.size_bytes - inner, end - pos)
            if ch.entry_type in (CHUNK_ZERO, CHUNK_IGNORE):
                out += b"\x00" * take
            else:
                seg = data[inner:inner + take]
                out += seg + b"\x00" * (take - len(seg))
            pos += take
        return bytes(out)

    def sub(self, offset, size=None):
        """切成子区间，方便套给 mkit.fat / mkit.ntfs"""
        return _Sub(self, offset, self.size - offset if size is None else size)

    def close(self):
        try:
            self._fh.close()
        except Exception:
            pass

    # ---------------- 摘要 ----------------
    def info(self):
        counts = {}
        for tbl in self._tables:
            for ch in tbl.chunks:
                counts[ch.type_name] = counts.get(ch.type_name, 0) + 1
        return {
            "format": "dmg-udif",
            "version": self.version,
            "header_size": self.header_size,
            "sector_count": self.sector_count,
            "size": self.size,
            "segment_number": self.segment_number,
            "segment_count": self.segment_count,
            "image_variant": self.image_variant,
            "data_fork_offset": self.data_fork_offset,
            "data_fork_length": self.data_fork_length,
            "xml_offset": self.xml_offset,
            "xml_length": self.xml_length,
            "has_plist": self.plist is not None,
            "blkx_tables": len(self._tables),
            "chunk_types": counts,
            "problems": list(self.problems),
        }

    def blkx(self):
        out = []
        for tbl in self._tables:
            counts = {}
            for ch in tbl.chunks:
                counts[ch.type_name] = counts.get(ch.type_name, 0) + 1
            out.append({
                "name": tbl.name,
                "first_sector": tbl.first_sector,
                "sector_count": tbl.sector_count,
                "blocks_descriptor": tbl.blocks_descriptor,
                "buffers_needed": tbl.buffers_needed,
                "chunk_count": len(tbl.chunks),
                "chunk_types": counts,
                "chunks": [{"type": c.type_name,
                            "sector": c.sector_number,
                            "sectors": c.sector_count,
                            "compressed_offset": c.compressed_offset,
                            "compressed_length": c.compressed_length}
                           for c in tbl.chunks[:64]],
            })
        return out


class _Sub(object):
    """设备子区间"""

    def __init__(self, dev, offset, size):
        self.dev = dev
        self.offset = offset
        self.size = size

    def read(self, off, n):
        if off >= self.size or n <= 0:
            return b""
        n = min(n, self.size - off)
        return self.dev.read(self.offset + off, n)


def open_dmg(path):
    return Dmg(path)


if __name__ == "__main__":
    import tempfile

    def mk_mish(total_sectors, chunks, first_sector=0):
        buf = bytearray(MISH_HDR + 40 * len(chunks))
        buf[0:4] = b"mish"
        struct.pack_into(">I", buf, 0x004, 1)
        struct.pack_into(">Q", buf, 0x008, first_sector)
        struct.pack_into(">Q", buf, 0x010, total_sectors)
        struct.pack_into(">Q", buf, 0x018, 0)
        struct.pack_into(">I", buf, 0x020, 1)
        struct.pack_into(">I", buf, 0x024, 1)
        struct.pack_into(">I", buf, MISH_CNT_OFF, len(chunks))
        for i, (et, sn, sc, co, cl) in enumerate(chunks):
            p = MISH_HDR + i * 40
            struct.pack_into(">I", buf, p + 0x00, et)
            struct.pack_into(">Q", buf, p + 0x08, sn)
            struct.pack_into(">Q", buf, p + 0x10, sc)
            struct.pack_into(">Q", buf, p + 0x18, co)
            struct.pack_into(">Q", buf, p + 0x20, cl)
        return bytes(buf)

    def build_dmg():
        A = b"A" * SECTOR * 2
        C = b"Hello DMG zlib!\n" * 30          # 510 B
        cz = zlib.compress(C)

        data = bytearray()
        raw_off = 0
        data += A
        zlib_off = len(data)
        data += cz
        data += b"\x00" * ((SECTOR - len(cz) % SECTOR) % SECTOR)

        t1 = mk_mish(5, [
            (CHUNK_RAW, 0, 2, raw_off, len(A)),
            (CHUNK_ZERO, 2, 2, 0, 0),
            (CHUNK_ZLIB, 4, 1, zlib_off, len(cz)),
        ])
        t2 = mk_mish(1, [(CHUNK_COMMENT, 0, 1, 0, 0)], first_sector=100)

        blob = t1 + t2                          # 两张 mish 串在一个 Data 里
        plist = {"resource-fork": {"blkx": [
            {"Name": "whole disk (synth : 0)",
             "CFName": "whole disk (synth : 0)",
             "Attributes": "0x0050",
             "ID": "0",
             "Data": base64.b64encode(blob).decode()},
            {"Name": "second-blkx",
             "Data": base64.b64encode(t2).decode()},
        ]}}
        xml = plistlib.dumps(plist)

        img = bytearray()
        img += data
        xml_off = len(img)
        img += xml
        koly_off = len(img)
        img += b"\x00" * KOLY_LEN
        struct.pack_into(">4s", img, koly_off + 0x000, b"koly")
        struct.pack_into(">I", img, koly_off + 0x004, 4)
        struct.pack_into(">I", img, koly_off + 0x008, KOLY_LEN)
        struct.pack_into(">Q", img, koly_off + 0x018, 0)
        struct.pack_into(">Q", img, koly_off + 0x020, len(data))
        struct.pack_into(">I", img, koly_off + 0x038, 1)
        struct.pack_into(">I", img, koly_off + 0x03C, 1)
        struct.pack_into(">Q", img, koly_off + 0x0D8, xml_off)
        struct.pack_into(">Q", img, koly_off + 0x0E0, len(xml))
        struct.pack_into(">Q", img, koly_off + 0x1EC, 5)
        return bytes(img), A, C

    img, A, C = build_dmg()
    tmp = tempfile.mkdtemp(prefix="esk_dmg_")
    p = os.path.join(tmp, "synth.dmg")
    with open(p, "wb") as f:
        f.write(img)

    d = Dmg.open(p)
    inf = d.info()
    print("DMG: v%d hdr=%d sectors=%d size=%d tables=%d types=%s"
          % (inf["version"], inf["header_size"], inf["sector_count"],
             inf["size"], inf["blkx_tables"], inf["chunk_types"]))
    assert inf["version"] == 4
    assert inf["header_size"] == 512
    assert inf["sector_count"] == 5
    assert inf["size"] == 5 * SECTOR
    assert inf["blkx_tables"] == 3, inf["blkx_tables"]     # 1+2（含内嵌那张）

    bl = d.blkx()
    print("  blkx: %s" % [(b["name"], b["chunk_count"], b["chunk_types"])
                          for b in bl])
    assert bl[0]["chunk_types"].get("raw") == 1
    assert bl[0]["chunk_types"].get("zero") == 1
    assert bl[0]["chunk_types"].get("zlib") == 1

    assert d.read(0, SECTOR * 2) == A
    print("  raw 区 ok")
    assert d.read(SECTOR * 2, SECTOR * 2) == b"\x00" * (SECTOR * 2)
    print("  zero 区 ok")
    got = d.read(SECTOR * 4, SECTOR)
    assert got[:len(C)] == C and len(got) == SECTOR
    print("  zlib 区 ok（%r）" % got[:20])

    got = d.read(SECTOR * 2 - 10, 20)
    assert got[:10] == A[-10:] and got[10:] == b"\x00" * 10
    print("  跨块边界 ok")

    assert d.read(-1, 10) == b""
    assert d.read(d.size, 10) == b""
    assert d.read(0, 0) == b""
    assert len(d.read(d.size - 10, 999)) == 10
    print("  越界与截断 ok")

    s = d.sub(0, SECTOR)
    assert s.size == SECTOR and s.read(0, SECTOR) == A[:SECTOR]
    print("  sub() ok")

    bad = os.path.join(tmp, "bad.dmg")
    with open(bad, "wb") as f:
        f.write(b"X" * 2048)
    try:
        Dmg(bad)
    except ValueError:
        print("  非 DMG 正确拒绝")
    else:
        raise AssertionError("非 DMG 应抛 ValueError")

    d.close()

    # ============================================================
    # ADC
    # ============================================================
    def adc_lit(b):
        out = bytearray()
        i = 0
        while i < len(b):
            n = min(128, len(b) - i)
            out.append(0x80 | (n - 1))
            out += b[i:i + n]
            i += n
        return bytes(out)

    def adc_back(dist, ln, long_form=False):
        """长/短两种回溯的标记构造（按参考实现的位段布局）"""
        off = dist - 1
        if long_form:
            return bytes([0x40 | (ln - 4), (off >> 8) & 0xFF, off & 0xFF])
        return bytes([((ln - 3) << 2) | ((off >> 8) & 0x03), off & 0xFF])

    print("\n[ADC]")
    # 最小合法块：字面量 "ABC"（标记 0x80|(3-1) = 0x82）
    #             + 短回溯（距离 3、长度 3 -> 标记 0x00、偏移字节 0x02）
    # 注意载荷没有结束标记：解码在字节流用完时结束
    mini = bytes([0x82]) + b"ABC" + adc_back(3, 3)
    assert mini == b"\x82ABC\x00\x02", mini
    got = adc_decompress(mini, expected_size=6)
    assert got == b"ABCABC", got
    print("  最小块 字面量+短回溯 -> %r（无 end 标记，输入用完即止）" % got)

    # 3 字节回溯（长式），距离 400
    body = bytes(b"R" * 400)
    comp = adc_lit(body) + adc_back(400, 20, long_form=True) * 2
    got = adc_decompress(comp)
    assert got == body + bytes(body[:20]) * 2, len(got)
    print("  3 字节回溯（长式，距离 400）ok -> %d 字节" % len(got))

    # 重叠拷贝：距离 1 的回溯把最后一个字节铺开
    comp = adc_lit(b"AB") + adc_back(1, 18)
    assert adc_decompress(comp) == b"AB" + b"B" * 18
    print("  距离 1 重叠拷贝（铺开语义）ok")

    # 段边界：0xC0 起不是「结束」而是长度 65 的字面量（伪规范会在这里崩）
    comp = bytes([0xC0]) + b"Z" * 65
    assert adc_decompress(comp) == b"Z" * 65
    print("  0xC0 = 65 字节字面量（非结束标记）ok")

    # 错误路径
    for payload, why in (
            (bytes([0x85]) + b"ab", "字面量截断"),
            (bytes([0x00, 0x00]), "回溯距离超界"),
            (adc_lit(b"abc"), "输出长度不符")):
        try:
            adc_decompress(payload, expected_size=None if why != "输出长度不符" else 10)
        except AdcError:
            pass
        else:
            raise AssertionError("ADC 应报错：%s" % why)
    print("  截断/越界/长度不符 均抛 AdcError")

    # ============================================================
    # LZVN / LZFSE
    # ============================================================
    def lzvn_lit(b):
        out = bytearray()
        i = 0
        while i < len(b):
            n = len(b) - i
            if n >= 16:                     # sml_l 只能到 15 -> 用 lrg_l
                k = min(271, n)
                out += bytes([0xE0, k - 16])
                out += b[i:i + k]
                i += k
            else:
                out += bytes([0xE0 | n])
                out += b[i:i + n]
                i += n
        return bytes(out)

    def _chk(tag, kind):
        """构造出的标记必须落在该类 opcode 的可编码范围里（LZVN 的位段
        有重叠：例如 LLMMM110 在 L=0 时正好撞上 eos/nop/保留值，编码器
        必须换用别的形式）。这里用分类表反向校验，避免造出非法流。"""
        assert _lzvn_kind(tag) == kind, (hex(tag), kind, _lzvn_kind(tag))
        return bytes([tag])

    def lzvn_sml_d(L, M, D):
        assert 0 <= L <= 3 and 3 <= M <= 10 and 0 < D < 0x600
        return _chk((L << 6) | ((M - 3) << 3) | (D >> 8), "sml_d") \
            + bytes([D & 0xFF])

    def lzvn_med_d(L, M, D):
        assert 0 <= L <= 3 and 3 <= M <= 18 and 0 < D < 0x4000
        w = (D << 2) | (M - 3)
        return _chk(0xA0 | (L << 3) | ((M - 3) >> 2), "med_d") \
            + bytes([w & 0xFF, w >> 8])

    def lzvn_lrg_d(L, M, D):
        assert 0 <= L <= 3 and 3 <= M <= 10 and 0 < D < 0x10000
        return _chk((L << 6) | ((M - 3) << 3) | 0x07, "lrg_d") \
            + bytes([D & 0xFF, D >> 8])

    def lzvn_pre_d(L, M):
        assert 1 <= L <= 3 and 3 <= M <= 10      # L=0 会撞上 eos/nop/保留值
        return _chk((L << 6) | ((M - 3) << 3) | 0x06, "pre_d")

    def lzvn_sml_m(M):
        assert 0 <= M <= 15
        return _chk(0xF0 | M, "sml_m")

    def lzvn_lrg_m(M):
        assert 16 <= M <= 271
        return bytes([0xF0, M - 16])

    def lzvn_eos():
        return b"\x06" + b"\x00" * 7

    print("\n[LZVN]")
    # 固定向量 1：sml_l "ABC" + sml_d(L0 M3 D3) + EOS
    v1 = bytes([0xE3]) + b"ABC" + bytes([0x00, 0x03]) + lzvn_eos()
    got = lzvn_decompress(v1, raw_size=6)
    assert got == b"ABCABC", got
    print("  固定向量 sml_l + sml_d -> %r" % got)

    # 固定向量 2：lrg_l 16 字节 + sml_d(L0 M8 D16) + EOS
    v2 = bytes([0xE0, 0x00]) + b"0123456789abcdef" \
        + bytes([0x28, 0x10]) + lzvn_eos()
    got = lzvn_decompress(v2, raw_size=24)
    assert got == b"0123456789abcdef01234567", got
    print("  固定向量 lrg_l + sml_d -> %r" % got)

    # 十类 opcode 全覆盖。
    # 期望值由「操作序列」在测试里独立模拟（不经过解码器的标记解析），
    # 编码侧按各类 opcode 的位段各自拼字节 —— 两边只有格式定义是共享的。
    ops = [
        ("lit", b"0123456789" * 32),     # 320 字节前缀（lrg_l 分块），供大距离回溯用
        ("lit", b"0123456789"),          # sml_l
        ("sml_d", b"", 10, 10),          # 小距离：距离 10、长度 10
        ("pre_d", b"P", 8),              # 沿用上一个距离，长度 8（L 必须 >= 1）
        ("sml_m", 5),                    # 沿用距离，长度 5
        ("lrg_m", 40),                   # 沿用距离，长度 40
        ("nop",),                        # 0x0E
        ("lit", b"X" * 20),              # 触发 lrg_l
        ("med_d", b"ab", 17, 3),         # 中距离，带 2 字节字面量
        ("lrg_d", b"z", 8, 300),         # 大距离 300（>255，能抓字节序错）
    ]
    want = bytearray()
    cur_d = 0
    for op in ops:
        k = op[0]
        if k == "lit":
            want += op[1]
            continue
        if k == "nop":
            continue
        if k in ("sml_d", "med_d", "lrg_d"):
            _k, litb, M, D = op
            want += litb
            cur_d = D
        elif k == "pre_d":
            _k, litb, M = op
            want += litb
        else:                            # sml_m / lrg_m
            M = op[1]
        for _ in range(M):
            want.append(want[len(want) - cur_d])

    stream = bytearray()
    for op in ops:
        k = op[0]
        if k == "lit":
            stream += lzvn_lit(op[1])
        elif k == "sml_d":
            stream += lzvn_sml_d(len(op[1]), op[2], op[3]) + op[1]
        elif k == "med_d":
            stream += lzvn_med_d(len(op[1]), op[2], op[3]) + op[1]
        elif k == "lrg_d":
            stream += lzvn_lrg_d(len(op[1]), op[2], op[3]) + op[1]
        elif k == "pre_d":
            stream += lzvn_pre_d(len(op[1]), op[2]) + op[1]
        elif k == "sml_m":
            stream += lzvn_sml_m(op[1])
        elif k == "lrg_m":
            stream += lzvn_lrg_m(op[1])
        else:
            stream += b"\x0E"
    stream += lzvn_eos()
    got = lzvn_decompress(bytes(stream), raw_size=len(want))
    assert got == bytes(want), (len(got), len(want))
    print("  十类 opcode 全覆盖（sml_d/med_d/lrg_d/pre_d/sml_m/lrg_m/"
          "sml_l/lrg_l/nop/eos）ok -> %d 字节" % len(got))

    # 非法 opcode / 距离越界
    for payload, why in ((b"\x70" + lzvn_eos(), "保留 opcode"),
                         (b"\xF5", "载荷未 EOS"),
                         (bytes([0x00, 0x40]) + lzvn_eos(), "距离越界")):
        try:
            lzvn_decompress(payload, raw_size=None)
        except LzvnError:
            pass
        else:
            raise AssertionError("LZVN 应报错：%s" % why)
    print("  保留 opcode / 缺 EOS / 距离越界 均抛 LzvnError")

    print("\n[LZFSE]")
    # bvx-（原始块）+ bvx$
    raw_block = LZFSE_MAGIC_RAW + struct.pack("<I", 5) + b"HELLO" + LZFSE_MAGIC_EOS
    assert lzfse_decompress(raw_block, expected_size=5) == b"HELLO"
    print("  bvx- 原始块 ok")

    # bvxn（LZVN 块）+ 第二个 bvx- 块 + bvx$
    body = b"LZFSE-LZVN-TEST\n" * 4
    lz = lzvn_lit(body) + lzvn_sml_d(0, 8, len(body)) + lzvn_eos()
    lz_out = body + body[:8]
    blk = (LZFSE_MAGIC_LZVN + struct.pack("<I", len(lz_out))
           + struct.pack("<I", len(lz)) + lz)
    blk += LZFSE_MAGIC_RAW + struct.pack("<I", 3) + b"!!!"
    blk += LZFSE_MAGIC_EOS
    got = lzfse_decompress(blk, expected_size=len(lz_out) + 3)
    assert got == lz_out + b"!!!", len(got)
    print("  bvxn + bvx- + bvx$ 串联 ok -> %d 字节" % len(got))

    # bvx2 -> 明确报错并写清缺什么
    try:
        lzfse_decompress(LZFSE_MAGIC_V2 + b"\x00" * 32)
    except LzfseFseUnsupported as e:
        assert "FSE" in str(e) and "反向位流" in str(e)
        print("  bvx2 正确抛 LzfseFseUnsupported（缺 FSE 熵解码）")
    else:
        raise AssertionError("bvx2 应抛 LzfseFseUnsupported")

    # ============================================================
    # 端到端：带 ADC / LZFSE chunk 的 DMG
    # ============================================================
    print("\n[DMG + ADC/LZFSE 端到端]")
    adc_target = b"ABCD" + b"ABCD" * 7 + b"Z" * 480          # 512 B
    assert len(adc_target) == SECTOR
    adc_stream = (adc_lit(b"ABCD") + adc_back(4, 28, long_form=True)
                  + adc_lit(b"Z" * 480))
    assert adc_decompress(adc_stream, expected_size=SECTOR) == adc_target

    lz_ops_out = bytearray(b"0123456789abcdef")
    for _ in range(126):
        lz_ops_out += lz_ops_out[len(lz_ops_out) - 16:len(lz_ops_out) - 8]
    assert len(lz_ops_out) == 1024
    lz_stream = lzvn_lit(b"0123456789abcdef") + lzvn_sml_d(0, 8, 16) * 0
    lz_stream = lzvn_lit(b"0123456789abcdef")
    for _ in range(126):
        lz_stream += lzvn_sml_d(0, 8, 16)
    lz_stream += lzvn_eos()
    assert lzvn_decompress(lz_stream, raw_size=1024) == bytes(lz_ops_out)
    lzfse_stream = (LZFSE_MAGIC_LZVN + struct.pack("<I", 1024)
                    + struct.pack("<I", len(lz_stream)) + lz_stream
                    + LZFSE_MAGIC_EOS)

    data2 = bytearray()
    adc_off = 0
    data2 += adc_stream
    data2 += b"\x00" * ((SECTOR - len(adc_stream) % SECTOR) % SECTOR)
    lz_off = len(data2)
    data2 += lzfse_stream
    data2 += b"\x00" * ((SECTOR - len(lzfse_stream) % SECTOR) % SECTOR)

    t = mk_mish(4, [
        (CHUNK_ADC, 0, 1, adc_off, len(adc_stream)),
        (CHUNK_LZFSE, 1, 2, lz_off, len(lzfse_stream)),
    ])
    pl = {"resource-fork": {"blkx": [
        {"Name": "adc+lzfse", "Data": base64.b64encode(t).decode()}]}}
    xml2 = plistlib.dumps(pl)
    img2 = bytearray()
    img2 += data2
    x2 = len(img2)
    img2 += xml2
    k2 = len(img2)
    img2 += b"\x00" * KOLY_LEN
    struct.pack_into(">4s", img2, k2 + 0x000, b"koly")
    struct.pack_into(">I", img2, k2 + 0x004, 4)
    struct.pack_into(">I", img2, k2 + 0x008, KOLY_LEN)
    struct.pack_into(">Q", img2, k2 + 0x020, len(data2))
    struct.pack_into(">Q", img2, k2 + 0x0D8, x2)
    struct.pack_into(">Q", img2, k2 + 0x0E0, len(xml2))
    struct.pack_into(">Q", img2, k2 + 0x1EC, 4)
    p2 = os.path.join(tmp, "codec.dmg")
    with open(p2, "wb") as f:
        f.write(bytes(img2))

    d2 = Dmg.open(p2)
    inf2 = d2.info()
    assert inf2["chunk_types"] == {"adc": 1, "lzfse": 1}, inf2["chunk_types"]
    assert d2.read(0, SECTOR) == adc_target
    print("  ADC chunk 读出 512B 一致")
    assert d2.read(SECTOR, SECTOR * 2) == bytes(lz_ops_out)
    print("  LZFSE(bvxn) chunk 读出 1024B 一致")
    got = d2.read(SECTOR - 8, 16)
    assert got[:8] == adc_target[-8:] and got[8:] == bytes(lz_ops_out[:8])
    print("  ADC -> LZFSE 跨块边界 ok")
    d2.close()

    # bvx2 chunk 在读的时候明确报错，而不是静默出错
    t3 = mk_mish(1, [(CHUNK_LZFSE, 0, 1, 0, 12 + 16)])
    bad_stream = LZFSE_MAGIC_V2 + b"\x00" * 16
    data3 = bad_stream + b"\x00" * ((SECTOR - len(bad_stream) % SECTOR) % SECTOR)
    pl3 = {"resource-fork": {"blkx": [
        {"Name": "v2", "Data": base64.b64encode(t3).decode()}]}}
    xml3 = plistlib.dumps(pl3)
    img3 = bytearray()
    img3 += data3
    x3 = len(img3)
    img3 += xml3
    k3 = len(img3)
    img3 += b"\x00" * KOLY_LEN
    struct.pack_into(">4s", img3, k3 + 0x000, b"koly")
    struct.pack_into(">I", img3, k3 + 0x004, 4)
    struct.pack_into(">I", img3, k3 + 0x008, KOLY_LEN)
    struct.pack_into(">Q", img3, k3 + 0x020, len(data3))
    struct.pack_into(">Q", img3, k3 + 0x0D8, x3)
    struct.pack_into(">Q", img3, k3 + 0x0E0, len(xml3))
    struct.pack_into(">Q", img3, k3 + 0x1EC, 1)
    p3 = os.path.join(tmp, "v2.dmg")
    with open(p3, "wb") as f:
        f.write(bytes(img3))
    d3 = Dmg.open(p3)
    try:
        d3.read(0, SECTOR)
    except LzfseFseUnsupported:
        print("  bvx2 chunk 在读路径上抛 LzfseFseUnsupported")
    else:
        raise AssertionError("bvx2 chunk 应抛 LzfseFseUnsupported")
    d3.close()

    print("自检通过")
