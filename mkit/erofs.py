# ============================================================
#  ESK · Calmgh06
#  Electronic Software Kit  |  EWF / NTFS / ext4 / APFS / VMDK / LVM2 / RAID5
# ============================================================
"""EROFS (Enhanced Read-Only File System) 只读解析

格式依据 Linux `fs/erofs/erofs_fs.h`（on-disk 结构，全部小端）。

已实现：
    · 超级块：偏移 1024，magic 0xE0F5E1E2，144 字节（base 128 + extslots）
    · inode：compact 32 B / extended 64 B，由 i_format bit0 判定；
      数据布局 i_format>>1：0=FLAT_PLAIN / 1=COMPRESSED_FULL /
      2=FLAT_INLINE / 3=COMPRESSED_COMPACT / 4=CHUNK_BASED
    · nid → 偏移：(nid & 0xFFFFFFFF) << 5，再加 meta_blkaddr << blkszbits
    · 目录：erofs_dirent 12 B（nid le64@0 / nameoff le16@8 / file_type u8@0xA），
      名字紧跟 dirent 数组连续存放；一个目录可跨多个 dir block
    · 读文件：FLAT_PLAIN（raw_blkaddr 起连续块）、FLAT_INLINE（尾部内联在 inode 之后）
    · LZ4 block 解压（自实现，含 0padding 尾部零填充的宽容停止）
    · COMPRESSED_COMPACT / COMPRESSED_FULL 的 lcluster 索引（每逻辑簇一条 8 B 记录），
      单算法、clusterofs=0、无 fragment 的常见情形可以读通
    · CHUNK_BASED（chunk 映射到整块，不做压缩）：
        - chunk 表起点 = ALIGN(inode 末尾, unit)，unit = 4（块映射表）或 8（chunk 索引）
        - chunknr = 逻辑偏移 >> chunkbits，chunkbits = blkszbits + format & 0x1F
        - 4 种寻址形态见 CHUNK_INDEX_*：块映射表 / 索引 32 BIT / 索引 48 BIT /
          索引 16 BIT（该变体 on-disk 不存在，仅 API 占位并抛错）
        - EROFS_NULL_ADDR(-1) 的 chunk 视为空洞，读成零
    · 压缩算法：LZ4（自实现）、LZMA（裸 LZMA1 / microLZMA，标准库 lzma）、
      DEFLATE（raw inflate，标准库 zlib）、ZSTD（子集，见下）
    · lookup_path / walk / find / listdir / read_file / chunk_map / chunk_geometry

ZSTD 的支持边界（重要，别当成通用 zstd 解码器）：
    解释器标准库没有 zstd，本项目零第三方依赖，因此只做实现量最小的子集——
    完整 frame 头解析 + 单帧 + Raw/RLE block + 无字典：
        · 支持：带 magic 的标准帧、magicless 帧（推断：无 magic 时按 FHD 解析）、
          多 block 帧、Raw block（原样拷贝）、RLE block（单字节重复）
        · NotImplementedError（写明原因，不做假支持）：Compressed block
          （需要 Huffman 权重解码 + FSE 表构造 + 序列执行）、frame 字典
          （dict_id != 0）、content checksum 校验、跨 frame 拼接（只解第一帧）
    纯 Python 补齐 Compressed block 的预估工作量：约 700~900 行
      Huffman 权重表（直接/ FSE 压缩）+ 规范码构造 + 4 流字面量解码  ~250 行
      FSE 归一化计数读取 + 解码表构造 + 反向 bitstream 读取           ~150 行
      序列段（LL/OF/ML 三表 predef/RLE/FSE/repeat + extra bits +
      repeat offset 语义）                                          ~200 行
      block 组装、match 拷贝、跨 block 输出窗口                      ~120 行
      自检夹具（含与真实 zstd 编码器的对照）                          ~80 行
    现阶段不写：未经验证的解码器比明确报错更危险。

未实现（明确抛 NotImplementedError，不做假支持）：
    · CHUNK_BASED 的多设备读路径：chunk 索引的 device_id 命中非零设备时没有
      extra_devices 的镜像可读
    · CHUNK_INDEX_16BIT：on-disk 格式里没有这个变体（寻址宽度只由 INDEXES/48BIT
      两位决定：32 bit 或 48 bit），只保留常量和显式请求入口，请求即抛
    · 压缩：fragment（packed inode）、HEAD2（1 MiB 处第二算法头）、
      clusterofs != 0 的 partial lcluster、新式 extent 索引（z_erofs_extent）、
      COMPACTED_2B 紧凑索引（advise bit0）、inline pcluster（h_idata_size 内联）、
      partial-ref pcluster、ZSTD 的 Compressed block
    · 压缩配置槽（superblock ext slots 里的 z_erofs_*_cfgs）未解析：LZMA 的
      dict_size 用 8 MiB 上限兜底（只抬高窗口上限，不影响解码正确性）
    · 硬链接父目录回溯（lookup_path 中 ".." 直接忽略）
    · xattr 内容解析（只按 icount 跳过 inline xattr 区域）
    · 写操作

关键格式点（易踩坑，已记录）：
    * 超级块 0x18 是 epoch（u64，compact inode 的时间基准），build_time 在 0x6C（u32）；
      两者都不是同一个字段，别混用
    * i_format 的 bit0 只表示 compact/extended，布局位从 bit1 起，共 3 bit
    * dirent 的名字不跨块：每块最后一个条目的名字用 strnlen 语义（到块尾、去 NUL）
    * lcluster 类型值取自 erofs_fs.h 枚举：0=PLAIN / 1=HEAD1 / 2=NONHEAD / 3=HEAD2。
      旧版本把 HEAD 当 0、PLAIN 当 2，结果把 PLAIN 簇当压缩簇解压、把 NONHEAD
      当明文拷贝，已按头文件改正
    * CHUNK_BASED 的 i_u 不是 startblk，而是 erofs_inode_chunk_info{le16 format, le16 reserved}
    * chunk 表起点要 ALIGN 到 unit，不是紧跟 inode
    * EROFS 的 LZMA 是裸 LZMA1（microLZMA）流：无 .lzma 的 13 字节头，
      lc/lp/pb 固定 3/0/2。用 FORMAT_ALONE 解真实 EROFS 流会失败
      （实测 _lzma.LZMAError: Corrupt input data），必须走 FORMAT_RAW + FILTER_LZMA1
"""

import fnmatch
import lzma
import struct
import zlib

__all__ = [
    "Erofs", "ErofsError", "ErofsTruncated", "ErofsInode", "ErofsDirEntry",
    "EROFS_SUPER_MAGIC", "EROFS_SUPER_OFFSET",
    "lz4_decode_block", "lzma_decode_stream", "deflate_decode_stream",
    "zstd_decode_frame", "zstd_frame_info",
    "CHUNK_INDEX_BITMAP", "CHUNK_INDEX_16BIT", "CHUNK_INDEX_32BIT",
    "CHUNK_INDEX_48BIT", "CHUNK_KIND_NAMES", "CHUNK_KIND_TOOLS",
    "EROFS_NULL_ADDR", "ZSTD_MAGIC", "ZSTD_BLOCK_TYPE_NAMES",
    "probe", "open_fs",
]

# ---------------------------------------------------------------- 常量

EROFS_SUPER_OFFSET = 1024
EROFS_SUPER_MAGIC = 0xE0F5E1E2
EROFS_SB_BASE = 128              # 基础超级块长度
EROFS_SB_EXTSLOT = 16            # 每个扩展槽 16 字节
EROFS_ISLOTBITS = 5              # nid 以 32 字节为槽
EROFS_ISLOTSIZE = 1 << EROFS_ISLOTBITS
EROFS_NAME_LEN = 255
EROFS_DIRENT_SIZE = 12
EROFS_DIRENT_NID_METABOX_BIT = 63
EROFS_DIRENT_NID_MASK = (1 << EROFS_DIRENT_NID_METABOX_BIT) - 1

# feature_compat
EROFS_FEATURE_COMPAT_SB_CHKSUM = 0x00000001
EROFS_FEATURE_COMPAT_MTIME = 0x00000002
EROFS_FEATURE_COMPAT_XATTR_FILTER = 0x00000004
EROFS_FEATURE_COMPAT_SHARED_EA_IN_METABOX = 0x00000008
EROFS_FEATURE_COMPAT_PLAIN_XATTR_PFX = 0x00000010
EROFS_FEATURE_COMPAT_ISHARE_XATTRS = 0x00000020

# feature_incompat
EROFS_FEATURE_INCOMPAT_LZ4_0PADDING = 0x00000001
EROFS_FEATURE_INCOMPAT_COMPR_CFGS = 0x00000002
EROFS_FEATURE_INCOMPAT_BIG_PCLUSTER = 0x00000002
EROFS_FEATURE_INCOMPAT_CHUNKED_FILE = 0x00000004
EROFS_FEATURE_INCOMPAT_DEVICE_TABLE = 0x00000008
EROFS_FEATURE_INCOMPAT_COMPR_HEAD2 = 0x00000008
EROFS_FEATURE_INCOMPAT_ZTAILPACKING = 0x00000010
EROFS_FEATURE_INCOMPAT_FRAGMENTS = 0x00000020
EROFS_FEATURE_INCOMPAT_DEDUPE = 0x00000020
EROFS_FEATURE_INCOMPAT_XATTR_PREFIXES = 0x00000040
EROFS_FEATURE_INCOMPAT_48BIT = 0x00000080
EROFS_FEATURE_INCOMPAT_METABOX = 0x00000100

COMPAT_FEATURE_NAMES = (
    (EROFS_FEATURE_COMPAT_SB_CHKSUM, "SB_CHKSUM"),
    (EROFS_FEATURE_COMPAT_MTIME, "MTIME"),
    (EROFS_FEATURE_COMPAT_XATTR_FILTER, "XATTR_FILTER"),
    (EROFS_FEATURE_COMPAT_SHARED_EA_IN_METABOX, "SHARED_EA_IN_METABOX"),
    (EROFS_FEATURE_COMPAT_PLAIN_XATTR_PFX, "PLAIN_XATTR_PFX"),
    (EROFS_FEATURE_COMPAT_ISHARE_XATTRS, "ISHARE_XATTRS"),
)

INCOMPAT_FEATURE_NAMES = (
    (EROFS_FEATURE_INCOMPAT_LZ4_0PADDING, "LZ4_0PADDING"),
    (EROFS_FEATURE_INCOMPAT_COMPR_CFGS, "COMPR_CFGS"),
    (EROFS_FEATURE_INCOMPAT_CHUNKED_FILE, "CHUNKED_FILE"),
    (EROFS_FEATURE_INCOMPAT_DEVICE_TABLE, "DEVICE_TABLE"),
    (EROFS_FEATURE_INCOMPAT_ZTAILPACKING, "ZTAILPACKING"),
    (EROFS_FEATURE_INCOMPAT_FRAGMENTS, "FRAGMENTS"),
    (EROFS_FEATURE_INCOMPAT_XATTR_PREFIXES, "XATTR_PREFIXES"),
    (EROFS_FEATURE_INCOMPAT_48BIT, "48BIT"),
    (EROFS_FEATURE_INCOMPAT_METABOX, "METABOX"),
)

# 数据布局（i_format >> 1）
FLAT_PLAIN = 0
COMPRESSED_FULL = 1
FLAT_INLINE = 2
COMPRESSED_COMPACT = 3
CHUNK_BASED = 4

LAYOUT_NAMES = {
    FLAT_PLAIN: "flat_plain",
    COMPRESSED_FULL: "compressed_full",
    FLAT_INLINE: "flat_inline",
    COMPRESSED_COMPACT: "compressed_compact",
    CHUNK_BASED: "chunk_based",
}

COMPRESSED_LAYOUTS = (COMPRESSED_FULL, COMPRESSED_COMPACT)

# z_erofs_lcluster_index.di_advise 低 2 位（erofs_fs.h 的枚举值，顺序别改）
LCLUSTER_PLAIN = 0
LCLUSTER_HEAD = 1
LCLUSTER_HEAD1 = 1
LCLUSTER_NONHEAD = 2
LCLUSTER_HEAD2 = 3
LCLUSTER_TYPE_MASK = 3

# di_advise 的其它标志位（非 compact 索引才用）
Z_EROFS_LI_PARTIAL_REF = 1 << 15
Z_EROFS_LI_HOLE = 1 << 14
Z_EROFS_LI_D0_CBLKCNT = 1 << 11

# z_erofs_map_header.h_advise
Z_EROFS_ADVISE_COMPACTED_2B = 0x0001       # COMPACT inode 的 2 B 紧凑索引
Z_EROFS_ADVISE_EXTENTS = 0x0001            # FULL inode 的 extent 元数据
Z_EROFS_ADVISE_BIG_PCLUSTER_1 = 0x0002
Z_EROFS_ADVISE_BIG_PCLUSTER_2 = 0x0004
Z_EROFS_ADVISE_INLINE_PCLUSTER = 0x0008    # 尾部 pcluster 内联（h_idata_size）
Z_EROFS_ADVISE_INTERLACED_PCLUSTER = 0x0010
Z_EROFS_ADVISE_FRAGMENT_PCLUSTER = 0x0020

# ---------------------------------------------------------------- chunk-based

# i_u 是 erofs_inode_chunk_info{__le16 format; __le16 reserved}
CHUNK_FORMAT_BLKBITS_MASK = 0x001F     # chunksize = blocksize << (format & 0x1F)
CHUNK_FORMAT_INDEXES = 0x0020          # 置位=chunk 索引(8 B)，清零=块映射表(4 B)
CHUNK_FORMAT_48BIT = 0x0040            # chunk 索引里的 startblk 用 48 bit
CHUNK_FORMAT_ALL = (CHUNK_FORMAT_48BIT << 1) - 1
EROFS_BLOCK_MAP_ENTRY_SIZE = 4         # sizeof(__le32)
EROFS_INODE_CHUNK_INDEX_SIZE = 8       # sizeof(struct erofs_inode_chunk_index)
EROFS_NULL_ADDR = 0xFFFFFFFF           # EROFS_NULL_ADDR = -1：该 chunk 是空洞

# 4 种 chunk 寻址形态
CHUNK_INDEX_BITMAP = "block_map"       # 块映射表：每 chunk 一条 le32 blkaddr，无 device_id
CHUNK_INDEX_32BIT = "index_32"         # 索引：le16 startblk_hi(~) + le16 device_id + le32 lo
CHUNK_INDEX_48BIT = "index_48"         # 索引：startblk = hi<<32 | lo，addrmask 48 bit
CHUNK_INDEX_16BIT = "index_16"         # 推断：16 bit 寻址；on-disk 无对应标志位

CHUNK_KIND_NAMES = {
    CHUNK_INDEX_BITMAP: "chunk 块映射表（每 chunk 一条 le32，最紧凑）",
    CHUNK_INDEX_32BIT: "chunk 索引 32 BIT（addrmask 0xFFFFFFFF，startblk_hi 作保留）",
    CHUNK_INDEX_48BIT: "chunk 索引 48 BIT（addrmask 0xFFFF_FFFFFFFF）",
    CHUNK_INDEX_16BIT: "chunk 索引 16 BIT（on-disk 无此变体，仅 API 占位）",
}

CHUNK_KIND_TOOLS = {
    CHUNK_INDEX_BITMAP: ("__le32 blkaddr", 4),
    CHUNK_INDEX_32BIT: ("__le16 startblk_hi | __le16 device_id | __le32 startblk_lo", 8),
    CHUNK_INDEX_48BIT: ("__le16 startblk_hi | __le16 device_id | __le32 startblk_lo", 8),
    CHUNK_INDEX_16BIT: ("__le16（推断，on-disk 未定义）", 4),
}

# ---------------------------------------------------------------- LZMA

# struct z_erofs_lzma_cfgs：format 必须为 0（内核只认 0），dict_size 4096..8 MiB
LZMA_MIN_DICT_SIZE = 4096
LZMA_MAX_DICT_SIZE = 8 << 20           # Z_EROFS_LZMA_MAX_DICT_SIZE
LZMA_PROPS_LC = 3                      # microLZMA / LZMA_Alone 的固定 lc
LZMA_PROPS_LP = 0
LZMA_PROPS_PB = 2
LZMA_ALONE_PROPS_BYTE = (LZMA_PROPS_PB * 5 + LZMA_PROPS_LP) * 9 + LZMA_PROPS_LC   # 0x5D
LZMA_ALONE_HEADER_SIZE = 13            # 1 B props + 4 B dict_size + 8 B size
# dict_size 只限制窗口上限，解一个更小的编码流用更大的窗口是安全的，
# 所以拿不到 cfgs 时直接按上限兜底；下面这串只在 raw 解码失败后逐个回退
LZMA_DICT_LADDER = (LZMA_MAX_DICT_SIZE, 4 << 20, 1 << 20, 1 << 18, 1 << 16,
                    1 << 14, 1 << 12, LZMA_MIN_DICT_SIZE)

# ---------------------------------------------------------------- ZSTD

ZSTD_MAGIC = 0xFD2FB528
ZSTD_BLOCK_TYPE_RAW = 0
ZSTD_BLOCK_TYPE_RLE = 1
ZSTD_BLOCK_TYPE_COMPRESSED = 2
ZSTD_BLOCK_TYPE_RESERVED = 3

ZSTD_BLOCK_TYPE_NAMES = {
    ZSTD_BLOCK_TYPE_RAW: "raw",
    ZSTD_BLOCK_TYPE_RLE: "rle",
    ZSTD_BLOCK_TYPE_COMPRESSED: "compressed",
    ZSTD_BLOCK_TYPE_RESERVED: "reserved",
}

# 压缩算法（h_algorithmtype 半字节）
Z_COMPRESSION_LZ4 = 0
Z_COMPRESSION_LZMA = 1
Z_COMPRESSION_DEFLATE = 2
Z_COMPRESSION_ZSTD = 3

Z_COMPRESSION_NAMES = {
    Z_COMPRESSION_LZ4: "lz4",
    Z_COMPRESSION_LZMA: "lzma",
    Z_COMPRESSION_DEFLATE: "deflate",
    Z_COMPRESSION_ZSTD: "zstd",
}

# 文件类型（dirent.file_type，与内核 FT_* 对齐）
FT_UNKNOWN = 0
FT_REG_FILE = 1
FT_DIR = 2
FT_CHRDEV = 3
FT_BLKDEV = 4
FT_FIFO = 5
FT_SOCK = 6
FT_SYMLINK = 7

FILE_TYPE_NAMES = {
    FT_UNKNOWN: "unknown",
    FT_REG_FILE: "file",
    FT_DIR: "dir",
    FT_CHRDEV: "chrdev",
    FT_BLKDEV: "blkdev",
    FT_FIFO: "fifo",
    FT_SOCK: "socket",
    FT_SYMLINK: "symlink",
}

# 文件类型（i_mode 高位）
S_IFMT = 0o170000
S_IFSOCK = 0o140000
S_IFLNK = 0o120000
S_IFREG = 0o100000
S_IFBLK = 0o060000
S_IFDIR = 0o040000
S_IFCHR = 0o020000
S_IFIFO = 0o010000

MODE_TYPE_NAMES = (
    (S_IFREG, "file"),
    (S_IFDIR, "dir"),
    (S_IFLNK, "symlink"),
    (S_IFCHR, "chrdev"),
    (S_IFBLK, "blkdev"),
    (S_IFIFO, "fifo"),
    (S_IFSOCK, "socket"),
)


class ErofsError(Exception):
    """EROFS 结构非法或不可读。"""


class ErofsTruncated(ErofsError):
    """输入在需要的偏移处提前结束（镜像被截断）。"""


def _align(value, alignment):
    return (value + alignment - 1) & ~(alignment - 1)


def _uuid_str(raw):
    h = raw.hex()
    return "%s-%s-%s-%s-%s" % (h[0:8], h[8:12], h[12:16], h[16:20], h[20:32])


# ---------------------------------------------------------------- LZ4

def lz4_decode_block(src, max_out=None):
    """解一个 LZ4 block（不是 frame，无 magic/帧头）。

    EROFS 的物理簇就是裸 LZ4 block。序列格式：
        token: 高 4 位=字面量长度，低 4 位=匹配长度-4
        长度 15 时紧跟 255 累加的扩展字节
        [字面量][offset le16][扩展]
    最后一个序列只有字面量，没有 offset。

    max_out 给定时输出到达该长度即停（EROFS 需要按逻辑簇截断）。
    遇到 offset==0 或 offset>已输出长度时视为 0padding 尾部零填充，停止并
    返回已解出的数据（EROFS 常见：编码流补零到块尾）。
    """
    n = len(src)
    out = bytearray()
    i = 0
    while i < n:
        token = src[i]
        i += 1
        litlen = token >> 4
        if litlen == 15:
            while True:
                if i >= n:
                    return bytes(out)
                b = src[i]
                i += 1
                litlen += b
                if b != 255:
                    break
        if litlen:
            if i + litlen > n:            # 输入结束在字面量中：截断，返回已有内容
                out += src[i:]
                return bytes(out)
            out += src[i:i + litlen]
            i += litlen
        if max_out is not None and len(out) >= max_out:
            break
        if i + 2 > n:                     # 没有 offset：正常结束
            break
        offset = src[i] | (src[i + 1] << 8)
        i += 2
        if offset == 0 or offset > len(out):
            # 零填充或损坏；0padding 镜像在此之后全是补齐字节
            break
        matchlen = token & 0x0F
        if matchlen == 15:
            while True:
                if i >= n:
                    return bytes(out)
                b = src[i]
                i += 1
                matchlen += b
                if b != 255:
                    break
        matchlen += 4
        if max_out is not None:
            matchlen = min(matchlen, max_out - len(out))
        start = len(out) - offset
        if offset >= matchlen:
            out += out[start:start + matchlen]
        else:
            chunk = bytes(out[start:])
            while len(chunk) < matchlen:
                chunk += chunk
            out += chunk[:matchlen]
        if max_out is not None and len(out) >= max_out:
            break
    return bytes(out)


# ---------------------------------------------------------------- LZMA

def _lzma_filters(dict_size):
    return [{"id": lzma.FILTER_LZMA1, "dict_size": int(dict_size),
             "lc": LZMA_PROPS_LC, "lp": LZMA_PROPS_LP, "pb": LZMA_PROPS_PB}]


def _lzma_attempt_name(method, value):
    if method == "alone":
        return "alone(FORMAT_ALONE)"
    return "raw(FORMAT_RAW,FILTER_LZMA1,dict=%d)" % value


def lzma_decode_stream(src, out_size, dict_size=None, tried=None):
    """解一个 EROFS LZMA 物理簇（裸 LZMA1 / microLZMA 流）。

    EROFS 的 LZMA 不是 .lzma(Alone) 容器：没有「1 B props + 4 B dict_size +
    8 B 未压缩长度」组成的 13 字节头，lc/lp/pb 固定 3/0/2，编码长度由 pcluster
    的物理块数给出、解码长度由 i_size 与 lcluster 边界给出。这正是 liblzma 的
    raw LZMA1，也就是 xz 的 microLZMA（内核走 xz_dec_microlzma_*）。

    所以主路径是 FORMAT_RAW + FILTER_LZMA1；FORMAT_ALONE 只作兜底——它要求
    13 字节头且流内含 end marker，真实 EROFS 流会直接抛
    `_lzma.LZMAError: Corrupt input data`（已实测）。

    dict_size 只限制窗口上限：用一个比编码端更大的窗口是安全的，拿不到
    z_erofs_lzma_cfgs 时按 8 MiB 上限兜底，失败再沿 LZMA_DICT_LADDER 回退。

    tried 传入 list 时会把每次尝试的 (方法, 结果) 追加进去，便于上层报告
    「哪种成功」。返回 (data, method)。
    """
    if out_size <= 0:
        return b"", "empty"

    attempts = []
    # 撞见 0x5D（lc=3/lp=0/pb=2 的 props 字节）说明有人写了 .lzma 头，先试 ALONE
    if len(src) >= LZMA_ALONE_HEADER_SIZE and src[0] == LZMA_ALONE_PROPS_BYTE:
        attempts.append(("alone", None))
    seen = []
    for value in ((dict_size,) if dict_size else ()) + LZMA_DICT_LADDER:
        value = int(value)
        if value < LZMA_MIN_DICT_SIZE or value in seen:
            continue
        seen.append(value)
        attempts.append(("raw", value))
    attempts.append(("alone", None))

    errors = []
    for method, value in attempts:
        label = _lzma_attempt_name(method, value)
        try:
            if method == "alone":
                dec = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
            else:
                dec = lzma.LZMADecompressor(format=lzma.FORMAT_RAW,
                                           filters=_lzma_filters(value))
            data = dec.decompress(src, max_length=out_size)
        except Exception as exc:            # LZMAError / ValueError / EOFError
            note = "%s -> %s: %s" % (label, type(exc).__name__, exc)
            errors.append(note)
            if tried is not None:
                tried.append((label, note))
            continue
        if tried is not None:
            tried.append((label, "ok：%d/%d B，eof=%s" % (len(data), out_size, dec.eof)))
        return data, label

    raise ErofsError("LZMA 解压失败（试过 %d 种组合）：%s"
                     % (len(errors), "；".join(errors[:4])))


# ---------------------------------------------------------------- DEFLATE

def deflate_decode_stream(src, out_size):
    """解一个 EROFS DEFLATE 物理簇（raw deflate，无 zlib/gzip 头）。

    内核在 decompressor_deflate.c 里用 zlib_inflateInit2(-MAX_WBITS)，
    等价于标准库的 zlib.decompressobj(-15)。返回 (data, method)。
    """
    if out_size <= 0:
        return b"", "deflate"
    try:
        obj = zlib.decompressobj(-15)
        data = obj.decompress(src, out_size)
    except zlib.error as exc:
        raise ErofsError("DEFLATE 解压失败：%s" % exc)
    return data, "deflate"


# ---------------------------------------------------------------- ZSTD

def _zstd_read_frame_header(src, pos, magicless):
    """解析 zstd frame 头（RFC 8878 / Zstandard 格式规范），返回 dict。"""
    info = {"magicless": bool(magicless)}
    if not magicless:
        if len(src) < 4:
            raise ErofsTruncated("zstd frame 头被截断：只有 %d 字节" % len(src))
        magic, = struct.unpack_from("<I", src, 0)
        if magic != ZSTD_MAGIC:
            raise ErofsError("不是 zstd frame：magic=0x%08X，期望 0x%08X"
                             % (magic, ZSTD_MAGIC))
        pos = 4
    if pos >= len(src):
        raise ErofsTruncated("zstd Frame_Header_Descriptor 缺字节（偏移 %d）" % pos)
    fhd = src[pos]
    pos += 1
    fcs_flag = fhd >> 6
    single_segment = (fhd >> 5) & 1
    unused = (fhd >> 4) & 1
    reserved = (fhd >> 3) & 1
    checksum = (fhd >> 2) & 1
    dict_flag = fhd & 0x03
    if unused or reserved:
        raise ErofsError(
            "zstd frame 头保留位非零（FHD=0x%02X，unused=%d reserved=%d）："
            "不是合法的 frame 头（magicless 误判？）" % (fhd, unused, reserved))

    window_log = None
    window_size = None
    if not single_segment:
        if pos >= len(src):
            raise ErofsTruncated("zstd Window_Descriptor 缺字节（偏移 %d）" % pos)
        wd = src[pos]
        pos += 1
        exponent = wd >> 3
        mantissa = wd & 0x07
        window_log = 10 + exponent
        window_base = 1 << window_log
        window_size = window_base + (window_base >> 3) * mantissa
        if mantissa:
            window_log = None                 # 非 2 的幂，只给字节数

    dict_bytes = (0, 1, 2, 4)[dict_flag]
    dict_id = 0
    if dict_bytes:
        if pos + dict_bytes > len(src):
            raise ErofsTruncated("zstd Dictionary_ID 被截断（偏移 %d 需要 %d 字节）"
                                 % (pos, dict_bytes))
        dict_id = int.from_bytes(src[pos:pos + dict_bytes], "little")
        pos += dict_bytes

    if fcs_flag == 0:
        fcs_size = 1 if single_segment else 0
    else:
        fcs_size = 1 << fcs_flag
    fcs = None
    if fcs_size:
        if pos + fcs_size > len(src):
            raise ErofsTruncated("zstd Frame_Content_Size 被截断（偏移 %d 需要 %d 字节）"
                                 % (pos, fcs_size))
        fcs = int.from_bytes(src[pos:pos + fcs_size], "little")
        if fcs_size == 2:
            fcs += 256                        # 2 B 形式固定加 256
        pos += fcs_size

    info.update(fhd=fhd, fcs_flag=fcs_flag, single_segment=bool(single_segment),
                checksum=bool(checksum), dict_id=dict_id, window_log=window_log,
                window_size=window_size, fcs=fcs, header_size=pos, body_pos=pos)
    return info


def _zstd_walk_blocks(src, pos):
    """遍历 block 头，返回 (blocks, 帧尾偏移)。每个 block 只记头部信息。"""
    blocks = []
    index = 0
    while True:
        if pos + 3 > len(src):
            raise ErofsTruncated("zstd 第 %d 块的 block 头被截断（偏移 %d）"
                                 % (index, pos))
        hdr = src[pos] | (src[pos + 1] << 8) | (src[pos + 2] << 16)
        pos += 3
        last = hdr & 0x01
        btype = (hdr >> 1) & 0x03
        bsize = hdr >> 3
        body = pos
        # RLE block 的 Block_Size 是重复次数，载荷只有 1 字节
        payload = 1 if btype == ZSTD_BLOCK_TYPE_RLE else bsize
        if body + payload > len(src):
            raise ErofsTruncated(
                "zstd 第 %d 块被截断：类型 %s，size=%d，偏移 %d 只剩 %d 字节"
                % (index, ZSTD_BLOCK_TYPE_NAMES[btype], bsize, body,
                   len(src) - body))
        blocks.append({"index": index, "last": bool(last), "type": btype,
                       "type_name": ZSTD_BLOCK_TYPE_NAMES[btype],
                       "size": bsize, "body": body, "payload": payload})
        pos = body + payload
        index += 1
        if last:
            break
        if index > 4096:
            raise ErofsError("zstd block 数量超过 4096，帧不可信")
    return blocks, pos


def zstd_frame_info(src):
    """解析 zstd 单帧的头与块清单（不解压），返回 dict。

    magic 命中 0xFD2FB528 时按标准帧解析；否则按 magicless 帧解析（推断：
    EROFS 的 pcluster 不带 magic 时，第 1 字节就是 Frame_Header_Descriptor）。
    """
    magicless = True
    if len(src) >= 4 and struct.unpack_from("<I", src, 0)[0] == ZSTD_MAGIC:
        magicless = False
    info = _zstd_read_frame_header(src, 0, magicless)
    blocks, end = _zstd_walk_blocks(src, info["body_pos"])
    if info["checksum"]:
        # 帧尾 4 B 是 content checksum（XXH64 低 32 位），只记账不校验
        if end + 4 > len(src):
            raise ErofsTruncated("zstd content checksum 被截断（偏移 %d）" % end)
        info["checksum_value"] = struct.unpack_from("<I", src, end)[0]
        end += 4
    info["blocks"] = blocks
    info["end_offset"] = end
    info["trailing"] = len(src) - end
    info["block_types"] = [b["type_name"] for b in blocks]
    total = 0
    for block in blocks:
        total += 1 if block["type"] == ZSTD_BLOCK_TYPE_RLE else block["size"]
    info["decoded_size"] = total
    return info


def zstd_decode_frame(src, out_size=None):
    """解一个 zstd frame（只做 Raw/RLE block 子集，见模块 docstring）。

    支持：单帧、带 magic 或 magicless、多 block、无字典。
    NotImplementedError：Compressed block、frame 字典（dict_id != 0）。
    out_size 只是截断提示，长度校验交给调用方（最后一个 lcluster 可能不满）。
    """
    info = zstd_frame_info(src)
    if info["dict_id"]:
        raise NotImplementedError(
            "zstd frame 引用了字典（dict_id=%d）：frame 字典解压未实现"
            % info["dict_id"])
    out = bytearray()
    for block in info["blocks"]:
        btype = block["type"]
        body = block["body"]
        if btype == ZSTD_BLOCK_TYPE_RAW:
            out += src[body:body + block["size"]]
        elif btype == ZSTD_BLOCK_TYPE_RLE:
            out += bytes((src[body],)) * block["size"]
        elif btype == ZSTD_BLOCK_TYPE_COMPRESSED:
            raise NotImplementedError(
                "zstd 第 %d 块是 Compressed block（%d B）：需要 Huffman 权重解码 + "
                "FSE 表构造 + 序列执行，纯 Python 约 700~900 行，本模块未实现"
                % (block["index"], block["size"]))
        else:
            raise ErofsError("zstd 第 %d 块的 block_type=3（reserved），帧损坏"
                             % block["index"])
    if out_size is not None and len(out) > out_size:
        return bytes(out[:out_size])
    return bytes(out)


# ---------------------------------------------------------------- 记录对象

class ErofsDirEntry(object):
    """目录项（erofs_dirent）。"""

    __slots__ = ("nid", "name", "file_type")

    def __init__(self, nid, name, file_type):
        self.nid = nid
        self.name = name
        self.file_type = file_type

    @property
    def type_name(self):
        return FILE_TYPE_NAMES.get(self.file_type, "ft%d" % self.file_type)

    @property
    def is_dir(self):
        return self.file_type == FT_DIR

    @property
    def is_file(self):
        return self.file_type == FT_REG_FILE

    def __repr__(self):
        return "<ErofsDirEntry %r nid=%d %s>" % (self.name, self.nid, self.type_name)


class ErofsInode(object):
    """已解析的 on-disk inode。"""

    __slots__ = (
        "nid", "off", "extended", "format", "layout", "layout_name",
        "xattr_icount", "xattr_isize", "inode_isize", "mode", "size",
        "nlink", "mtime", "mtime_nsec", "uid", "gid", "ino", "raw_blkaddr",
        "rdev", "data_off", "name", "chunk_format",
    )

    def __init__(self, **kw):
        for key, value in kw.items():
            setattr(self, key, value)

    @property
    def type_name(self):
        mt = self.mode & S_IFMT
        for bit, name in MODE_TYPE_NAMES:
            if mt == bit:
                return name
        return "mode%o" % mt

    @property
    def is_dir(self):
        return (self.mode & S_IFMT) == S_IFDIR

    @property
    def is_file(self):
        return (self.mode & S_IFMT) == S_IFREG

    @property
    def is_symlink(self):
        return (self.mode & S_IFMT) == S_IFLNK

    @property
    def is_compressed(self):
        return self.layout in COMPRESSED_LAYOUTS

    @property
    def is_chunk_based(self):
        return self.layout == CHUNK_BASED

    @property
    def chunk_kind(self):
        """chunk 寻址形态（CHUNK_INDEX_*）；非 chunk-based inode 返回 None。"""
        if self.layout != CHUNK_BASED:
            return None
        fmt = self.chunk_format or 0
        if not fmt & CHUNK_FORMAT_INDEXES:
            return CHUNK_INDEX_BITMAP
        if fmt & CHUNK_FORMAT_48BIT:
            return CHUNK_INDEX_48BIT
        return CHUNK_INDEX_32BIT

    @property
    def disk_blocks(self):
        """压缩 inode 的 i_u 存的是物理块数；平坦 inode 无此信息。"""
        return self.raw_blkaddr if self.layout in COMPRESSED_LAYOUTS else None

    def __repr__(self):
        return "<ErofsInode nid=%d %s %s size=%d>" % (
            self.nid, self.type_name, self.layout_name, self.size)


# ---------------------------------------------------------------- 主体

class Erofs(object):
    """EROFS 只读视图。sub 需提供 read(offset, size) 与 size。"""

    def __init__(self, sub):
        self.sub = sub
        self._inode_cache = {}
        self._dir_cache = {}
        # 解压路径统计：{方法名: 次数}，便于报告「LZMA 走的是 raw 还是 alone」
        self.decode_stats = {}
        self.last_decompress_method = None
        # 拿不到 z_erofs_lzma_cfgs 时按上限兜底（只抬高窗口上限，不影响正确性）
        self.lzma_dict_size = LZMA_MAX_DICT_SIZE
        # 最近一次 LZMA 解码的尝试轨迹 [(方法, 结果)]，用于报告「哪种成功」
        self.lzma_attempts = []
        self._load_super()

    # ------------------------------------------------------------ 超级块

    def _load_super(self):
        raw = self.sub.read(EROFS_SUPER_OFFSET, EROFS_SB_BASE)
        if len(raw) < EROFS_SB_BASE:
            raise ErofsTruncated(
                "超级块被截断：偏移 %d 处只有 %d 字节，需要 %d（镜像大小 %s）"
                % (EROFS_SUPER_OFFSET, len(raw), EROFS_SB_BASE,
                   getattr(self.sub, "size", "?")))
        magic, checksum, feat_compat = struct.unpack_from("<III", raw, 0)
        if magic != EROFS_SUPER_MAGIC:
            raise ErofsError("不是 EROFS：magic=0x%08X，期望 0x%08X"
                             % (magic, EROFS_SUPER_MAGIC))
        self.magic = magic
        self.checksum = checksum
        self.feature_compat = feat_compat
        self.blkszbits = raw[0x0C]
        self.sb_extslots = raw[0x0D]
        self.root_nid_2b = struct.unpack_from("<H", raw, 0x0E)[0]
        self.inos = struct.unpack_from("<Q", raw, 0x10)[0]
        self.epoch = struct.unpack_from("<Q", raw, 0x18)[0]
        self.fixed_nsec = struct.unpack_from("<I", raw, 0x20)[0]
        self.blocks_lo = struct.unpack_from("<I", raw, 0x24)[0]
        self.meta_blkaddr = struct.unpack_from("<I", raw, 0x28)[0]
        self.xattr_blkaddr = struct.unpack_from("<I", raw, 0x2C)[0]
        self.uuid_raw = bytes(raw[0x30:0x40])
        self.volume_name_raw = bytes(raw[0x40:0x50])
        self.feature_incompat = struct.unpack_from("<I", raw, 0x50)[0]
        self.u1 = struct.unpack_from("<H", raw, 0x54)[0]
        self.extra_devices = struct.unpack_from("<H", raw, 0x56)[0]
        self.devt_slotoff = struct.unpack_from("<H", raw, 0x58)[0]
        self.dirblkbits = raw[0x5A]
        self.build_time = struct.unpack_from("<I", raw, 0x6C)[0]

        if not 9 <= self.blkszbits <= 20:
            raise ErofsError("blkszbits=%d 非法（应在 9..20）" % self.blkszbits)
        self.blocksize = 1 << self.blkszbits

        # 0x70 起在 128 字节基础块之外，按可用长度可选解析
        tail = self.sub.read(EROFS_SUPER_OFFSET + 0x70, 16)
        self.root_nid_8b = struct.unpack_from("<Q", tail, 0)[0] if len(tail) >= 8 else 0
        self.metabox_nid = struct.unpack_from("<Q", tail, 8)[0] if len(tail) >= 16 else 0

        if self.feature_incompat & EROFS_FEATURE_INCOMPAT_48BIT:
            self.blocks = self.blocks_lo | (self.root_nid_2b << 32)
            self.root_nid = self.root_nid_8b or self.root_nid_2b
        else:
            self.blocks = self.blocks_lo
            self.root_nid = self.root_nid_2b

        self.meta_off = self.meta_blkaddr * self.blocksize
        self.xattr_off = self.xattr_blkaddr * self.blocksize
        self.dir_blkbits = self.dirblkbits or self.blkszbits
        if self.dir_blkbits < self.blkszbits or self.dir_blkbits > 20:
            self.dir_blkbits = self.blkszbits
        self.dir_block_size = 1 << self.dir_blkbits
        self.sb_size = EROFS_SB_BASE + self.sb_extslots * EROFS_SB_EXTSLOT

        # device_id 的有效位：内核按 roundup_pow_of_two(extra_devices + 1) - 1 掩码。
        # 单设备镜像（extra_devices=0）掩成 0，chunk 索引里的 device_id 直接被忽略。
        devices = self.extra_devices + 1
        mask = 0
        while mask + 1 < devices:
            mask = (mask << 1) | 1
        self.device_id_mask = mask

    def _compat_names(self):
        return [n for bit, n in COMPAT_FEATURE_NAMES if self.feature_compat & bit]

    def _incompat_names(self):
        return [n for bit, n in INCOMPAT_FEATURE_NAMES if self.feature_incompat & bit]

    @property
    def volume_name(self):
        return self.volume_name_raw.rstrip(b"\x00").decode("utf-8", "replace")

    @property
    def uuid(self):
        return _uuid_str(self.uuid_raw)

    def info(self):
        return {
            "magic": "0x%08X" % self.magic,
            "checksum": "0x%08X" % self.checksum,
            "blkszbits": self.blkszbits,
            "blocksize": self.blocksize,
            "dir_blkbits": self.dir_blkbits,
            "blocks": self.blocks,
            "inos": self.inos,
            "root_nid": self.root_nid,
            "meta_blkaddr": self.meta_blkaddr,
            "meta_offset": self.meta_off,
            "xattr_blkaddr": self.xattr_blkaddr,
            "uuid": self.uuid,
            "volume_name": self.volume_name,
            "epoch": self.epoch,
            "build_time": self.build_time,
            "build_time_abs": (self.epoch + self.build_time) if self.build_time else None,
            "fixed_nsec": self.fixed_nsec,
            "sb_size": self.sb_size,
            "sb_extslots": self.sb_extslots,
            "feature_compat": "0x%08X" % self.feature_compat,
            "feature_incompat": "0x%08X" % self.feature_incompat,
            "compat_features": self._compat_names(),
            "incompat_features": self._incompat_names(),
            "extra_devices": self.extra_devices,
            "lz4_max_distance": self.u1,
            "image_size": getattr(self.sub, "size", None),
        }

    # ------------------------------------------------------------ 读取助手

    def _read_exact(self, offset, size):
        data = self.sub.read(offset, size)
        if len(data) != size:
            raise ErofsTruncated(
                "读取越界：偏移 %d 需要 %d 字节，只得到 %d（镜像 %s）"
                % (offset, size, len(data), getattr(self.sub, "size", "?")))
        return data

    def nid_to_offset(self, nid):
        return self.meta_off + ((int(nid) & 0xFFFFFFFF) << EROFS_ISLOTBITS)

    # ------------------------------------------------------------ inode

    def inode(self, nid):
        nid = int(nid) & 0xFFFFFFFF
        cached = self._inode_cache.get(nid)
        if cached is not None:
            return cached
        off = self.nid_to_offset(nid)
        head = self.sub.read(off, EROFS_ISLOTSIZE)
        if len(head) < EROFS_ISLOTSIZE:
            raise ErofsTruncated(
                "inode nid=%d 越界：偏移 %d 只剩 %d 字节" % (nid, off, len(head)))
        i_format = struct.unpack_from("<H", head, 0)[0]
        extended = bool(i_format & 0x01)
        layout = (i_format >> 1) & 0x07
        if layout not in LAYOUT_NAMES:
            raise ErofsError("nid=%d 数据布局 %d 为保留值" % (nid, layout))

        if extended:
            raw = self._read_exact(off, 64)
            xattr_icount = struct.unpack_from("<H", raw, 2)[0]
            mode = struct.unpack_from("<H", raw, 4)[0]
            size = struct.unpack_from("<Q", raw, 8)[0]
            u = struct.unpack_from("<I", raw, 16)[0]
            ino = struct.unpack_from("<I", raw, 20)[0]
            uid = struct.unpack_from("<I", raw, 24)[0]
            gid = struct.unpack_from("<I", raw, 28)[0]
            mtime = struct.unpack_from("<Q", raw, 32)[0]
            mtime_nsec = struct.unpack_from("<I", raw, 40)[0]
            nlink = struct.unpack_from("<I", raw, 44)[0]
            inode_isize = 64
        else:
            fmt, xattr_icount, mode, nlink, size, mtime, u, ino, uid, gid = \
                struct.unpack_from("<HHHHIIIIHH", head, 0)
            mtime_nsec = 0
            inode_isize = 32

        if xattr_icount:
            xattr_isize = 12 + 4 * (xattr_icount - 1)
            if xattr_isize > self.blocksize:
                raise ErofsError("nid=%d inline xattr 长度 %d 超出块大小"
                                 % (nid, xattr_isize))
        else:
            xattr_isize = 0

        ino_obj = ErofsInode(
            nid=nid, off=off, extended=extended, format=i_format,
            layout=layout, layout_name=LAYOUT_NAMES[layout],
            xattr_icount=xattr_icount, xattr_isize=xattr_isize,
            inode_isize=inode_isize, mode=mode, size=size, nlink=nlink,
            mtime=mtime, mtime_nsec=mtime_nsec, uid=uid, gid=gid, ino=ino,
            raw_blkaddr=u, rdev=u,
            data_off=off + inode_isize + xattr_isize, name=None,
            # CHUNK_BASED 的 i_u 是 erofs_inode_chunk_info{le16 format; le16 reserved}
            chunk_format=(u & 0xFFFF) if layout == CHUNK_BASED else None,
        )
        if ino_obj.size > getattr(self.sub, "size", 0) * 4 + 0x100000 and ino_obj.is_file:
            # 明显不合理的 i_size（防止在损坏镜像上做巨额分配）
            raise ErofsError("nid=%d i_size=%d 与镜像大小不符，疑似损坏"
                             % (nid, ino_obj.size))
        self._inode_cache[nid] = ino_obj
        return ino_obj

    # ------------------------------------------------------------ 目录

    def _parse_dir(self, ino):
        cached = self._dir_cache.get(ino.nid)
        if cached is not None:
            return cached
        entries = []
        total = ino.size
        base = ino.raw_blkaddr * self.blocksize
        dbs = self.dir_block_size
        pos = 0
        while pos < total:
            want = min(dbs, total - pos)
            if want < EROFS_DIRENT_SIZE:
                break
            blk = self._read_exact(base + pos, want)
            first_nameoff = struct.unpack_from("<H", blk, 8)[0]
            count = first_nameoff // EROFS_DIRENT_SIZE
            if count == 0:
                break
            if count > len(blk) // EROFS_DIRENT_SIZE:
                raise ErofsError(
                    "目录 nid=%d 块内 dirent 数 %d 超出块容量" % (ino.nid, count))
            items = []
            for index in range(count):
                nid, nameoff, file_type = struct.unpack_from(
                    "<QHB", blk, index * EROFS_DIRENT_SIZE)
                items.append((nid, nameoff, file_type))
            for index, (nid, nameoff, file_type) in enumerate(items):
                if nameoff < first_nameoff or nameoff > len(blk):
                    raise ErofsError(
                        "目录 nid=%d 第 %d 个 dirent 的 nameoff=%d 非法"
                        % (ino.nid, index, nameoff))
                if index + 1 < count:
                    end = items[index + 1][1]
                    if end < nameoff:
                        raise ErofsError(
                            "目录 nid=%d 第 %d 个 nameoff 递减" % (ino.nid, index))
                else:
                    end = len(blk)
                raw_name = blk[nameoff:end]
                if index + 1 == count:
                    # 每块最后一个条目：名字到块尾，去 NUL 填充（strnlen 语义）
                    raw_name = raw_name.rstrip(b"\x00")
                if not raw_name or len(raw_name) > EROFS_NAME_LEN:
                    raise ErofsError(
                        "目录 nid=%d 第 %d 个条目名字长度 %d 非法"
                        % (ino.nid, index, len(raw_name)))
                entries.append(ErofsDirEntry(
                    nid=nid & EROFS_DIRENT_NID_MASK,
                    name=raw_name.decode("utf-8", "surrogateescape"),
                    file_type=file_type,
                ))
            pos += want
        self._dir_cache[ino.nid] = entries
        return entries

    def listdir(self, nid=None, names_only=False):
        ino = self._as_inode(nid if nid is not None else self.root_nid)
        if not ino.is_dir:
            raise ErofsError("nid=%d 不是目录（%s）" % (ino.nid, ino.type_name))
        entries = self._parse_dir(ino)
        return [e.name for e in entries] if names_only else list(entries)

    def _as_inode(self, obj):
        if isinstance(obj, ErofsInode):
            return obj
        if isinstance(obj, ErofsDirEntry):
            return self.inode(obj.nid)
        if isinstance(obj, int):
            return self.inode(obj)
        if isinstance(obj, str):
            return self.lookup_path(obj)
        raise TypeError("需要 nid / ErofsInode / ErofsDirEntry / 路径，得到 %r" % (obj,))

    # ------------------------------------------------------------ 文件数据

    def _read_blocks(self, ino):
        if ino.size == 0:
            return b""
        return self._read_exact(ino.raw_blkaddr * self.blocksize, ino.size)

    def _read_inline(self, ino):
        """FLAT_INLINE：尾部（i_size % blocksize）内联在 inode 之后，其余在块区。"""
        size = ino.size
        if size == 0:
            return b""
        inline_off = ino.data_off
        room = self.blocksize - (inline_off % self.blocksize)
        if size <= self.blocksize:
            tail = size
        else:
            tail = size % self.blocksize
            if tail == 0:
                tail = 0
            elif tail > room:
                # mkfs 可能把尾部缩小到块尾剩余空间
                tail = room
        head_len = size - tail
        out = bytearray()
        if head_len:
            out += self._read_exact(ino.raw_blkaddr * self.blocksize, head_len)
        if tail:
            out += self._read_exact(inline_off, tail)
        return bytes(out)

    # ------------------------------------------------------------ chunk-based

    def chunk_geometry(self, nid_or_entry, kind=None):
        """解析一个 CHUNK_BASED inode 的 chunk 几何，返回 dict。

        on-disk 依据（erofs_fs.h）：
            i_u = struct erofs_inode_chunk_info { __le16 format; __le16 reserved; }
            format bit0-4 : chunk blkbits，chunksize = blocksize << 该值
            format bit5   : EROFS_CHUNK_FORMAT_INDEXES（chunk 索引 8 B / 块映射表 4 B）
            format bit6   : EROFS_CHUNK_FORMAT_48BIT（startblk 用 48 bit）
            format bit7-15: 保留，必须为 0

        chunk 表本身在 inode（含 inline xattr）之后，起点对齐到 unit：
            table_off = ALIGN(inode_off + inode_isize + xattr_isize, unit)
            chunknr   = 逻辑偏移 >> chunkbits
            addrmask  = 48BIT ? 0xFFFF_FFFFFFFF : 0xFFFFFFFF

        kind 用于显式指定寻址形态；None 表示按 format 自动判定。
        """
        ino = self._as_inode(nid_or_entry)
        if ino.layout != CHUNK_BASED:
            raise ErofsError("nid=%d 不是 chunk-based（布局 %s）"
                             % (ino.nid, ino.layout_name))
        if kind is not None and kind not in CHUNK_KIND_TOOLS:
            raise ErofsError("未知的 chunk 寻址形态 %r" % (kind,))
        if kind == CHUNK_INDEX_16BIT:
            raise NotImplementedError(
                "CHUNK_INDEX_16BIT 在 on-disk 格式里不存在：erofs_fs.h 只用 format 的 "
                "bit5(INDEXES) 与 bit6(48BIT) 决定寻址宽度，非 32 即 48 bit。"
                "本模块保留该常量只为显式声明不支持")

        fmt = int(ino.chunk_format or 0)
        if fmt & ~CHUNK_FORMAT_ALL:
            raise ErofsError(
                "nid=%d chunk format=0x%04X 含保留位（合法掩码 0x%02X）"
                % (ino.nid, fmt, CHUNK_FORMAT_ALL))
        blkbits = fmt & CHUNK_FORMAT_BLKBITS_MASK
        chunkbits = self.blkszbits + blkbits
        if chunkbits > 40:
            raise ErofsError("nid=%d chunkbits=%d 过大（format=0x%04X）"
                             % (ino.nid, chunkbits, fmt))
        chunksize = 1 << chunkbits
        has_indexes = bool(fmt & CHUNK_FORMAT_INDEXES)
        is_48bit = bool(fmt & CHUNK_FORMAT_48BIT)
        if has_indexes:
            detected = CHUNK_INDEX_48BIT if is_48bit else CHUNK_INDEX_32BIT
        else:
            detected = CHUNK_INDEX_BITMAP
        if kind is None:
            kind = detected
        elif kind != detected:
            raise ErofsError(
                "nid=%d 显式要求 %s，但 format=0x%04X 表明是 %s"
                % (ino.nid, kind, fmt, detected))

        unit = CHUNK_KIND_TOOLS[kind][1]
        addrmask = ((1 << 48) - 1) if kind == CHUNK_INDEX_48BIT else ((1 << 32) - 1)
        nchunks = (ino.size + chunksize - 1) // chunksize if ino.size else 0
        table_off = _align(ino.data_off, unit)

        image_size = getattr(self.sub, "size", None)
        if image_size is not None and nchunks and table_off + nchunks * unit > image_size:
            raise ErofsTruncated(
                "nid=%d chunk 表越界：起点 %d + %d 条 x %d B > 镜像 %d B"
                % (ino.nid, table_off, nchunks, unit, image_size))

        return {
            "nid": ino.nid, "size": ino.size, "format": fmt, "blkbits": blkbits,
            "chunkbits": chunkbits, "chunksize": chunksize, "kind": kind,
            "kind_name": CHUNK_KIND_NAMES[kind], "tool": CHUNK_KIND_TOOLS[kind][0],
            "unit": unit, "addrmask": addrmask, "has_indexes": has_indexes,
            "is_48bit": is_48bit, "nchunks": nchunks, "table_off": table_off,
            "device_id_mask": self.device_id_mask,
            "layout": "index" if has_indexes else "block_map",
        }

    def chunk_index(self, nid_or_entry, chunknr, kind=None):
        """取第 chunknr 个 chunk 的映射，返回 dict。"""
        ino = self._as_inode(nid_or_entry)
        geo = self.chunk_geometry(ino, kind=kind)
        chunknr = int(chunknr)
        if chunknr < 0 or chunknr >= geo["nchunks"]:
            raise ErofsError("nid=%d 的 chunk#%d 越界（共 %d 个 chunk）"
                             % (ino.nid, chunknr, geo["nchunks"]))
        rec_off = geo["table_off"] + chunknr * geo["unit"]
        raw = self._read_exact(rec_off, geo["unit"])
        if geo["kind"] == CHUNK_INDEX_BITMAP:
            startblk = struct.unpack_from("<I", raw, 0)[0]
            device_id = 0
            is_hole = startblk == EROFS_NULL_ADDR
        else:
            startblk_hi, device_id, startblk_lo = struct.unpack_from("<HHI", raw, 0)
            startblk = ((startblk_hi << 32) | startblk_lo) & geo["addrmask"]
            # 32 BIT 形态下 startblk_hi 被 addrmask 掩掉；48 BIT 形态下才参与寻址
            is_hole = not ((startblk ^ EROFS_NULL_ADDR) & geo["addrmask"])
            device_id &= self.device_id_mask
        return {
            "chunknr": chunknr,
            "logical": chunknr * geo["chunksize"],
            "record_offset": rec_off,
            "startblk": startblk,
            "device_id": device_id,
            "is_hole": is_hole,
            "length": min(geo["chunksize"], ino.size - chunknr * geo["chunksize"]),
        }

    def chunk_map(self, nid_or_entry, limit=None, kind=None):
        """列出全部 chunk 映射，便于取证/校验偏移。返回 [dict]。"""
        ino = self._as_inode(nid_or_entry)
        geo = self.chunk_geometry(ino, kind=kind)
        out = []
        for chunknr in range(geo["nchunks"]):
            out.append(self.chunk_index(ino, chunknr))
            if limit is not None and len(out) >= int(limit):
                break
        return out

    def _read_chunk_based(self, ino):
        """CHUNK_BASED 读取：chunk 索引/块映射表 → 整块，不压缩。"""
        if ino.size == 0:
            return b""
        geo = self.chunk_geometry(ino)
        chunksize = geo["chunksize"]
        out = bytearray()
        for chunknr in range(geo["nchunks"]):
            want = min(chunksize, ino.size - len(out))
            entry = self.chunk_index(ino, chunknr)
            if entry["is_hole"]:
                out += b"\x00" * want
                continue
            if entry["device_id"]:
                raise NotImplementedError(
                    "nid=%d chunk#%d 落在设备 %d：多设备 chunk 读路径未实现"
                    % (ino.nid, chunknr, entry["device_id"]))
            data = self.sub.read(entry["startblk"] * self.blocksize,
                                 _align(want, self.blocksize))
            if len(data) < want:
                if chunknr + 1 < geo["nchunks"]:
                    raise ErofsTruncated(
                        "nid=%d chunk#%d：块 %d 起只读到 %d 字节，需要 %d"
                        % (ino.nid, chunknr, entry["startblk"], len(data), want))
                out += data + b"\x00" * (want - len(data))
                continue
            out += data[:want]
        return bytes(out)

    # ------------------------------------------------------------ 压缩读取

    def _pcluster_block_count(self, idx_off, lcn, span):
        """一个 pcluster 占多少物理块。

        HEAD 后面第一个 NONHEAD 若带 Z_EROFS_LI_D0_CBLKCNT，delta[0] 存的就是
        物理块数（BIG_PCLUSTER）；否则按 1 块计。span 是逻辑簇数，只作上界。
        """
        if span <= 1:
            return 1
        rec = self._read_exact(idx_off + (lcn + 1) * 8, 8)
        di_advise = struct.unpack_from("<H", rec, 0)[0]
        if di_advise & Z_EROFS_LI_D0_CBLKCNT:
            delta0 = struct.unpack_from("<H", rec, 4)[0]
            if delta0:
                return delta0
        return 1

    def _decompress_pcluster(self, alg, src, want):
        """按 h_algorithmtype 选解压器，返回解出的字节。"""
        if alg == Z_COMPRESSION_LZ4:
            data = lz4_decode_block(src, want)
            method = "lz4"
        elif alg == Z_COMPRESSION_LZMA:
            data, method = lzma_decode_stream(src, want, self.lzma_dict_size,
                                              tried=self.lzma_attempts)
        elif alg == Z_COMPRESSION_DEFLATE:
            data, method = deflate_decode_stream(src, want)
        elif alg == Z_COMPRESSION_ZSTD:
            data = zstd_decode_frame(src, want)
            method = "zstd"
        else:
            raise NotImplementedError(
                "压缩算法编号 %d（%s）未实现"
                % (alg, Z_COMPRESSION_NAMES.get(alg, "unknown")))
        self.decode_stats[method] = self.decode_stats.get(method, 0) + 1
        self.last_decompress_method = method
        return data

    def _read_compressed(self, ino):
        base = ino.data_off
        hdr_off = _align(base, 8)
        raw = self._read_exact(hdr_off, 8)
        _fragmentoff = struct.unpack_from("<I", raw, 0)[0]
        advise = struct.unpack_from("<H", raw, 4)[0]
        algtypes = raw[6]
        clusterbits = raw[7]

        if clusterbits & 0x80:
            raise NotImplementedError(
                "nid=%d：fragment（整文件打包进 packed inode）未实现" % ino.nid)
        lclusterbits = self.blkszbits + (clusterbits & 0x07)
        lclustersize = 1 << lclusterbits
        alg0 = algtypes & 0x0F
        alg1 = (algtypes >> 4) & 0x0F
        for alg in (alg0, alg1):
            if alg not in Z_COMPRESSION_NAMES:
                raise NotImplementedError(
                    "nid=%d：压缩算法编号 %d 未定义（h_algorithmtype=0x%02X）"
                    % (ino.nid, alg, algtypes))
        if ino.layout == COMPRESSED_COMPACT and advise & Z_EROFS_ADVISE_COMPACTED_2B:
            raise NotImplementedError(
                "nid=%d：COMPACTED_2B 紧凑索引（h_advise bit0）未实现" % ino.nid)
        if ino.layout == COMPRESSED_FULL and advise & Z_EROFS_ADVISE_EXTENTS:
            raise NotImplementedError(
                "nid=%d：新式 extent 索引（z_erofs_extent，h_advise bit0）未实现"
                % ino.nid)
        if advise & Z_EROFS_ADVISE_INLINE_PCLUSTER:
            raise NotImplementedError(
                "nid=%d：inline pcluster（尾部压缩数据内联在索引之后）未实现" % ino.nid)

        if ino.layout == COMPRESSED_COMPACT:
            idx_off = hdr_off + 8
        else:
            idx_off = hdr_off + 16

        ncluster = (ino.size + lclustersize - 1) // lclustersize
        out = bytearray()
        lcn = 0
        while lcn < ncluster:
            rec = self._read_exact(idx_off + lcn * 8, 8)
            di_advise, clusterofs = struct.unpack_from("<HH", rec, 0)
            blkaddr = struct.unpack_from("<I", rec, 4)[0]
            ltype = di_advise & LCLUSTER_TYPE_MASK
            remaining = ino.size - len(out)

            if ltype == LCLUSTER_NONHEAD:
                # 由前一个 HEAD 的物理簇一并产出
                lcn += 1
                continue
            if ltype == LCLUSTER_HEAD2:
                raise NotImplementedError(
                    "nid=%d 逻辑簇 %d：HEAD2（多算法 1 MiB 边界）未实现"
                    % (ino.nid, lcn))
            if ltype == LCLUSTER_PLAIN:
                want = min(lclustersize, remaining)
                out += self._read_exact(blkaddr * self.blocksize, want)
                lcn += 1
                continue
            if di_advise & Z_EROFS_LI_PARTIAL_REF:
                raise NotImplementedError(
                    "nid=%d 逻辑簇 %d：partial-ref pcluster（参照前一个 pcluster "
                    "的部分解压结果）未实现" % (ino.nid, lcn))
            if di_advise & Z_EROFS_LI_HOLE:
                out += b"\x00" * min(lclustersize, remaining)
                lcn += 1
                continue
            if clusterofs != 0:
                raise NotImplementedError(
                    "nid=%d 逻辑簇 %d：partial lcluster（clusterofs=%d）未实现"
                    % (ino.nid, lcn, clusterofs))

            span = 1
            while lcn + span < ncluster:
                nxt = self._read_exact(idx_off + (lcn + span) * 8, 8)
                if (struct.unpack_from("<H", nxt, 0)[0] & LCLUSTER_TYPE_MASK) != LCLUSTER_NONHEAD:
                    break
                span += 1
            want = min(lclustersize * span, remaining)
            pblkcnt = max(self._pcluster_block_count(idx_off, lcn, span), span)
            src = self.sub.read(blkaddr * self.blocksize, self.blocksize * pblkcnt)
            if not src:
                raise ErofsTruncated(
                    "nid=%d 逻辑簇 %d：物理块 %d 越界" % (ino.nid, lcn, blkaddr))
            data = self._decompress_pcluster(alg0, src, want)
            if len(data) < want:
                if lcn + span < ncluster:
                    raise ErofsError(
                        "nid=%d 逻辑簇 %d：%s 只解出 %d 字节，需要 %d"
                        % (ino.nid, lcn, self.last_decompress_method, len(data), want))
                out += data
                out += b"\x00" * (want - len(data))   # 末尾簇补齐
            else:
                out += data[:want]
            lcn += span
        return bytes(out)

    def read_file(self, nid_or_entry):
        ino = self._as_inode(nid_or_entry)
        if ino.is_dir:
            raise ErofsError("nid=%d 是目录，请用 listdir()" % ino.nid)
        if ino.layout == FLAT_PLAIN:
            return self._read_blocks(ino)
        if ino.layout == FLAT_INLINE:
            return self._read_inline(ino)
        if ino.layout in COMPRESSED_LAYOUTS:
            return self._read_compressed(ino)
        if ino.layout == CHUNK_BASED:
            return self._read_chunk_based(ino)
        raise ErofsError("nid=%d 未知布局 %d" % (ino.nid, ino.layout))

    def read_symlink(self, nid_or_entry):
        ino = self._as_inode(nid_or_entry)
        return self.read_file(ino).decode("utf-8", "surrogateescape")

    # ------------------------------------------------------------ 路径

    def lookup_path(self, path):
        """按路径查 inode。忽略 ""/"."/".."（无父指针，不做上溯）。"""
        ino = self.inode(self.root_nid)
        text = str(path).replace("\\", "/")
        for part in text.split("/"):
            if part in ("", "."):
                continue
            if part == "..":
                continue
            if not ino.is_dir:
                raise ErofsError("%r 的 %r 不是目录" % (path, part))
            found = None
            for entry in self._parse_dir(ino):
                if entry.name == part:
                    found = entry
                    break
            if found is None:
                raise ErofsError("找不到路径：%r（缺少 %r）" % (path, part))
            ino = self.inode(found.nid)
            ino.name = found.name
        return ino

    def walk(self, nid=None, root="/"):
        """深度优先产出 (路径, inode)。"""
        start = self._as_inode(nid if nid is not None else self.root_nid)
        seen = set()
        stack = [(root, start)]
        while stack:
            path, ino = stack.pop()
            yield path, ino
            if not ino.is_dir or ino.nid in seen:
                continue
            seen.add(ino.nid)
            children = self._parse_dir(ino)
            for entry in reversed(children):
                child_path = ("/" + entry.name) if path == "/" else (path + "/" + entry.name)
                child = self.inode(entry.nid)
                child.name = entry.name
                stack.append((child_path, child))

    def find(self, pattern):
        """按 fnmatch 通配匹配路径，返回 [(路径, inode)]。"""
        return [(path, ino) for path, ino in self.walk()
                if fnmatch.fnmatch(path, pattern)]

    def tree(self, nid=None):
        """[(路径, 类型名, 大小)]，便于终端展示。"""
        out = []
        for path, ino in self.walk(nid):
            out.append((path, ino.type_name, ino.size))
        return out


# ---------------------------------------------------------------- 模块级接口

def probe(sub):
    """magic + blkszbits 合法性检查。"""
    try:
        raw = sub.read(EROFS_SUPER_OFFSET, EROFS_SB_BASE)
    except Exception:
        return False
    if len(raw) < 16:
        return False
    magic, = struct.unpack_from("<I", raw, 0)
    if magic != EROFS_SUPER_MAGIC:
        return False
    if len(raw) >= 0x0D:
        bits = raw[0x0C]
        if not 9 <= bits <= 20:
            return False
    return True


def open_fs(sub):
    return Erofs(sub)


# ---------------------------------------------------------------- 自检

def _selftest():
    BS = 4096
    BITS = 12
    UUID = bytes(range(0x10, 0x20))
    ROOT_NID = 36
    HELLO_NID = 40
    CNFILE_NID = 44
    SUB_NID = 48
    BIG_NID = 52
    COMP_NID = 56
    THING_NID = 60
    SFULL_NID = 64
    CHUNK_NID = 72
    LZMA_NID = 76
    SPLIT_NID = 80
    # split.bin 的内联尾数据占 6720..7624，之后的 nid 从 112 起才不打架；
    # 元数据区给 2 个块（nid 0..255）
    CHUNK32_NID = 112
    CHUNK48_NID = 116
    ALONE_NID = 120
    ZSTD_NID = 124
    DEFLATE_NID = 128
    PLAIN_NID = 132

    BLK_ROOT = 3
    BLK_HELLO = 4
    BLK_SUB = 5
    BLK_BIG0 = 6
    BLK_BIG1 = 7
    BLK_COMP = 8
    BLK_SPLIT = 9
    BLK_CHUNK_A = 10
    BLK_CHUNK_B = 11
    BLK_CHUNK_C = 12
    BLK_CHUNK32_0 = 13
    BLK_CHUNK32_1 = 14
    BLK_CHUNK32_2 = 15
    BLK_CHUNK48_0 = 16
    BLK_CHUNK48_1 = 17
    BLK_CHUNK48_2 = 18
    BLK_LZMA = 19
    BLK_ALONE = 20
    BLK_ZSTD = 21
    BLK_DEFLATE = 22
    BLK_PLAIN = 23
    TOTAL_BLOCKS = 24

    class Mem(object):
        def __init__(self, data):
            self.data = data
            self.size = len(data)

        def read(self, off, size):
            if size <= 0 or off < 0 or off >= self.size:
                return b""
            return self.data[off:off + size]

    def cmp_inode(mode, size, blkaddr, layout=FLAT_PLAIN, nlink=1, ino=1):
        fmt = layout << 1
        body = struct.pack("<HHHHIIIIHH", fmt, 0, mode, nlink & 0xFFFF,
                           size & 0xFFFFFFFF, 0x5F5E1000, blkaddr, ino, 0, 0)
        return body + b"\x00" * 4

    def ext_inode(mode, size, blkaddr, layout=FLAT_INLINE, nlink=1, ino=2):
        raw = struct.pack("<HHHH", (layout << 1) | 1, 0, mode, nlink & 0xFFFF)
        raw += struct.pack("<Q", size)
        raw += struct.pack("<I", blkaddr)
        raw += struct.pack("<II", ino, 1000)
        raw += struct.pack("<I", 1000)
        raw += struct.pack("<Q", 0x65000000)
        raw += struct.pack("<II", 123456789, nlink)
        raw += b"\x00" * 16
        assert len(raw) == 64, len(raw)
        return raw

    def pack_dir(items):
        """items=[(name_bytes, nid, ftype)] → 每块独立打包的目录数据列表。"""
        blocks = []
        cursor = 0
        while cursor < len(items):
            chosen = []
            used_names = 0
            while cursor < len(items):
                name = items[cursor][0]
                need = EROFS_DIRENT_SIZE * (len(chosen) + 1) + used_names + len(name)
                if need > BS and chosen:
                    break
                if need > BS:
                    raise AssertionError("单个名字放不进块：%r" % (name,))
                chosen.append(items[cursor])
                used_names += len(name)
                cursor += 1
            nameoff = EROFS_DIRENT_SIZE * len(chosen)
            head = bytearray()
            names = bytearray()
            for name, nid, ftype in chosen:
                head += struct.pack("<QHBB", nid, nameoff + len(names), ftype, 0)
                names += name
            block = bytes(head) + bytes(names)
            blocks.append(block + b"\x00" * (BS - len(block)))
        return blocks

    # ---- 内容
    hello_data = b"hello erofs!\n"
    cn_data = "内联数据：中文内容 ✓".encode("utf-8")
    thing_data = b"thing"
    comp_data = bytes((i * 7) & 0xFF for i in range(3000))
    split_data = bytes(((i * 13) + 5) & 0xFF for i in range(5000))

    def lz4_literals(data):
        """只发字面量的合法 LZ4 block（末尾无 offset）。"""
        out = bytearray()
        n = len(data)
        if n < 15:
            out.append(n << 4)
        else:
            out.append(0xF0)
            extra = n - 15
            while extra >= 255:
                out.append(255)
                extra -= 255
            out.append(extra)
        out += data
        return bytes(out)

    comp_encoded = lz4_literals(comp_data)
    assert len(comp_encoded) <= BS, len(comp_encoded)

    # ---- CHUNK_BASED 夹具：4 种寻址形态各一份
    # block map（chunk 位图/块映射表）：chunksize = BS（chunk blkbits=0），中间留一个空洞
    chunk_a = bytes(((i * 3) + 1) & 0xFF for i in range(BS))
    chunk_b = bytes(((i * 5) + 7) & 0xFF for i in range(BS))
    chunk_c = bytes(((i * 9) + 2) & 0xFF for i in range(BS))
    chunkmap_data = chunk_a + (b"\x00" * BS) + chunk_c[:1000]      # 中间 chunk 是空洞

    # chunk 索引 32/48 BIT：chunksize = 2 * BS（chunk blkbits=1），每 chunk 占 2 块
    chunk32_data = (chunk_a + chunk_b) + chunk_c[:512]
    chunk48_data = (chunk_b + chunk_c) + chunk_a[:512]

    # ---- LZMA 夹具：裸 LZMA1（microLZMA）与带 13 B .lzma 头两种
    lzma_data = bytes(((i * 11) + 3) & 0xFF for i in range(4000))
    lzma_raw = lzma.compress(lzma_data, format=lzma.FORMAT_RAW,
                             filters=_lzma_filters(1 << 16))
    assert lzma_raw[:1] == b"\x00", lzma_raw[:4]      # 裸 LZMA1 以 range coder 0x00 起头
    assert len(lzma_raw) <= BS, len(lzma_raw)
    # 带 13 B .lzma 头的整段流（props=0x5D + dict_size + 未压缩长度 0xFFFF.. + EOS），
    # 只有这种「非标准」pcluster 才走 FORMAT_ALONE
    alone_payload = lzma.compress(lzma_data, format=lzma.FORMAT_ALONE)
    assert alone_payload[0] == LZMA_ALONE_PROPS_BYTE, alone_payload[:4]
    assert len(alone_payload) <= BS, len(alone_payload)

    # ---- DEFLATE 夹具：raw deflate（无 zlib 头），窗口 -15
    deflate_data = bytes(((i * 17) + 9) & 0xFF for i in range(3000))
    deflate_raw = zlib.compressobj(9, zlib.DEFLATED, -15)
    deflate_payload = deflate_raw.compress(deflate_data) + deflate_raw.flush()
    assert len(deflate_payload) <= BS, len(deflate_payload)

    # ---- ZSTD 夹具：真实 zstd 编码器（zstandard 1.x, level=1）对一个 LCG 伪随机
    # 序列产出的单帧——不可压缩数据会被编码成 Raw block，正好落在本模块支持的子集里
    lcg_data = bytes.fromhex(
        "dc0465aa1fad1d5adae5ac1b1e5f1370796cfd10ff19af601d04acb41d022b46"
        "78733af2df5faeb70859d1ee3910cb4895b5cc892911ff06b6622edf3cf935fd"
        "4b9428ca097c44b3025e965fb3ea6dacd42d816e69afe0e6874c9c04e7d2365d"
        "2c60c9eaf479f686a0eb9326e46212d50dcbb377156a6a3a68ba8edb7408469e"
        "f3ceb30af8d0dd68bbf85ffa24f2d2fc1887fb5c87bab43832a59b1b3d107cf7"
        "78d67fe26df81191297e9395cb12c557ce5af1d41618d719bc045b7e9965f1a2"
        "9471c42aac6aa938c475c7ad3238021f053b2c991afceb15decf68bae07cbcd6"
        "1e971b9a0b9dbe9763d392fcafdfa28c97234562ebdd076570ff58896acff7ca"
        "ee3f1ce9e40a68e5de938d389c7dbdd75b09d4e7e233443f4a8cc4a190d6b8b8"
        "dc615fd18e28be590eaa501b")
    zstd_raw_frame = bytes.fromhex(
        "28b52ffd602c00610900dc0465aa1fad1d5adae5ac1b1e5f1370796cfd10ff19"
        "af601d04acb41d022b4678733af2df5faeb70859d1ee3910cb4895b5cc892911ff"
        "06b6622edf3cf935fd4b9428ca097c44b3025e965fb3ea6dacd42d816e69afe0"
        "e6874c9c04e7d2365d2c60c9eaf479f686a0eb9326e46212d50dcbb377156a6a"
        "3a68ba8edb7408469ef3ceb30af8d0dd68bbf85ffa24f2d2fc1887fb5c87bab4"
        "3832a59b1b3d107cf778d67fe26df81191297e9395cb12c557ce5af1d41618d7"
        "19bc045b7e9965f1a29471c42aac6aa938c475c7ad3238021f053b2c991afceb"
        "15decf68bae07cbcd61e971b9a0b9dbe9763d392fcafdfa28c97234562ebdd07"
        "6570ff58896acff7caee3f1ce9e40a68e5de938d389c7dbdd75b09d4e7e23344"
        "3f4a8cc4a190d6b8b8dc615fd18e28be590eaa501b")
    # 同一编码器对可压缩数据产出的帧：含 Compressed block，必须明确拒绝
    zstd_comp_frame = bytes.fromhex(
        "28b52ffd601700050300740545524f4653207a73746420626c6f636b20746573"
        "743a20202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c"
        "3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c"
        "5d5e5f0100576fa04214")

    # ---- PLAIN 簇 + LI_HOLE 簇：验证 lcluster 类型编号（0=PLAIN / 1=HEAD）
    plain_block = bytes(((i * 6) + 4) & 0xFF for i in range(BS))
    plain_data = plain_block + (b"\x00" * 500)      # 第 2 个逻辑簇是 HOLE

    # ---- 目录布局
    root_items = [
        (b"big", BIG_NID, FT_DIR),
        (b"c.bin", COMP_NID, FT_REG_FILE),
        (b"chunk32.bin", CHUNK32_NID, FT_REG_FILE),
        (b"chunk48.bin", CHUNK48_NID, FT_REG_FILE),
        (b"chunkmap.bin", CHUNK_NID, FT_REG_FILE),
        (b"deflate.bin", DEFLATE_NID, FT_REG_FILE),
        (b"full.bin", SFULL_NID, FT_REG_FILE),
        (b"hello.txt", HELLO_NID, FT_REG_FILE),
        (b"lzma.bin", LZMA_NID, FT_REG_FILE),
        (b"lzma_alone.bin", ALONE_NID, FT_REG_FILE),
        (b"plain.bin", PLAIN_NID, FT_REG_FILE),
        (b"split.bin", SPLIT_NID, FT_REG_FILE),
        (b"sub", SUB_NID, FT_DIR),
        (b"zstd.bin", ZSTD_NID, FT_REG_FILE),
        ("中文名.txt".encode("utf-8"), CNFILE_NID, FT_REG_FILE),
    ]
    root_blocks = pack_dir(root_items)
    assert len(root_blocks) == 1

    sub_items = [(b"thing", THING_NID, FT_REG_FILE)]
    sub_blocks = pack_dir(sub_items)

    big_items = [(("entry_%03d_padpadpad" % i).encode(), THING_NID, FT_REG_FILE)
                 for i in range(150)]
    big_items.append(("跨块中文名称.txt".encode("utf-8"), THING_NID, FT_REG_FILE))
    big_blocks = pack_dir(big_items)
    assert len(big_blocks) == 2, len(big_blocks)          # 必须跨 dirent 块

    # ---- 组装镜像
    img = bytearray(BS * TOTAL_BLOCKS)

    def put(off, data):
        img[off:off + len(data)] = data

    sb = bytearray(144)
    struct.pack_into("<I", sb, 0x00, EROFS_SUPER_MAGIC)
    struct.pack_into("<I", sb, 0x04, 0xDEADBEEF)          # checksum
    struct.pack_into("<I", sb, 0x08, 0)                   # feature_compat
    sb[0x0C] = BITS
    sb[0x0D] = 1                                          # sb_extslots
    struct.pack_into("<H", sb, 0x0E, ROOT_NID)
    struct.pack_into("<Q", sb, 0x10, 7)                    # inos
    struct.pack_into("<Q", sb, 0x18, 0x60000000)           # epoch
    struct.pack_into("<I", sb, 0x20, 0)                    # fixed_nsec
    struct.pack_into("<I", sb, 0x24, TOTAL_BLOCKS)         # blocks_lo
    struct.pack_into("<I", sb, 0x28, 1)                    # meta_blkaddr
    struct.pack_into("<I", sb, 0x2C, 0)                    # xattr_blkaddr
    sb[0x30:0x40] = UUID
    sb[0x40:0x50] = b"ESK_EROFS_TEST".ljust(16, b"\x00")
    struct.pack_into("<I", sb, 0x50,
                     EROFS_FEATURE_INCOMPAT_CHUNKED_FILE
                     | EROFS_FEATURE_INCOMPAT_COMPR_CFGS)   # feature_incompat
    struct.pack_into("<I", sb, 0x6C, 0)                    # build_time
    put(EROFS_SUPER_OFFSET, bytes(sb))

    meta = 1 * BS
    put(meta + ROOT_NID * 32,
        cmp_inode(S_IFDIR | 0o755, BS * len(root_blocks), BLK_ROOT, layout=FLAT_PLAIN, nlink=2))
    put(meta + HELLO_NID * 32,
        cmp_inode(S_IFREG | 0o644, len(hello_data), BLK_HELLO, layout=FLAT_PLAIN))
    put(meta + SUB_NID * 32,
        cmp_inode(S_IFDIR | 0o755, BS * len(sub_blocks), BLK_SUB, layout=FLAT_PLAIN, nlink=2))
    put(meta + BIG_NID * 32,
        cmp_inode(S_IFDIR | 0o755, BS * len(big_blocks), BLK_BIG0, layout=FLAT_PLAIN, nlink=2))
    put(meta + THING_NID * 32,
        cmp_inode(S_IFREG | 0o644, len(thing_data), 0, layout=FLAT_INLINE))
    put(meta + THING_NID * 32 + 32, thing_data)   # 内联数据紧跟 32B compact inode

    # 中文名.txt：extended inode + FLAT_INLINE，内容紧跟 inode
    cn_off = meta + CNFILE_NID * 32
    put(cn_off, ext_inode(S_IFREG | 0o644, len(cn_data), 0, layout=FLAT_INLINE, nlink=1))
    put(cn_off + 64, cn_data)

    # c.bin：extended + COMPRESSED_COMPACT（map header 8B + 一条 lcluster 索引）
    comp_off = meta + COMP_NID * 32
    put(comp_off, ext_inode(S_IFREG | 0o644, len(comp_data), 1,
                            layout=COMPRESSED_COMPACT, nlink=1, ino=3))
    hdr_off = _align(comp_off + 64, 8)
    hdr = bytearray(8)
    struct.pack_into("<I", hdr, 0, 0)      # h_fragmentoff / h_idata_size
    struct.pack_into("<H", hdr, 4, 0)      # h_advise
    hdr[6] = Z_COMPRESSION_LZ4             # h_algorithmtype
    hdr[7] = 0                             # h_clusterbits（= blkszbits）
    put(hdr_off, bytes(hdr))
    lcluster = struct.pack("<HHI", LCLUSTER_HEAD, 0, BLK_COMP)
    put(hdr_off + 8, lcluster)

    # full.bin：extended + COMPRESSED_FULL（索引在 map header 之后再隔 8 B）
    full_off = meta + SFULL_NID * 32
    put(full_off, ext_inode(S_IFREG | 0o644, len(comp_data), 1,
                            layout=COMPRESSED_FULL, nlink=1, ino=4))
    full_hdr = _align(full_off + 64, 8)
    put(full_hdr, bytes(hdr))
    put(full_hdr + 16, struct.pack("<HHI", LCLUSTER_HEAD, 0, BLK_COMP))

    # chunkmap.bin：CHUNK_BASED + 块映射表（4 B/chunk，INDEXES 未置位），中间 chunk 是空洞
    chunkmap_off = meta + CHUNK_NID * 32
    put(chunkmap_off, ext_inode(S_IFREG | 0o644, len(chunkmap_data), 0,
                                layout=CHUNK_BASED, nlink=1, ino=5))
    chunkmap_tab = _align(chunkmap_off + 64, EROFS_BLOCK_MAP_ENTRY_SIZE)
    put(chunkmap_tab, struct.pack("<III", BLK_CHUNK_A, EROFS_NULL_ADDR, BLK_CHUNK_C))

    # chunk32.bin：索引 32 BIT，startblk_hi 里塞垃圾 + device_id=0xFFFF，
    # 两者都必须被 addrmask / device_id_mask 掩掉（单设备镜像 extra_devices=0）
    c32_off = meta + CHUNK32_NID * 32
    put(c32_off, ext_inode(S_IFREG | 0o644, len(chunk32_data),
                           CHUNK_FORMAT_INDEXES | 1, layout=CHUNK_BASED, nlink=1, ino=6))
    c32_tab = _align(c32_off + 64, EROFS_INODE_CHUNK_INDEX_SIZE)
    put(c32_tab, struct.pack("<HHIHHI", 0x1234, 0xFFFF, BLK_CHUNK32_0,
                             0x1234, 0xFFFF, BLK_CHUNK32_2))

    # chunk48.bin：索引 48 BIT（startblk_hi 参与寻址，这里为 0）
    c48_off = meta + CHUNK48_NID * 32
    put(c48_off, ext_inode(S_IFREG | 0o644, len(chunk48_data),
                           CHUNK_FORMAT_INDEXES | CHUNK_FORMAT_48BIT | 1,
                           layout=CHUNK_BASED, nlink=1, ino=7))
    c48_tab = _align(c48_off + 64, EROFS_INODE_CHUNK_INDEX_SIZE)
    put(c48_tab, struct.pack("<HHIHHI", 0, 0, BLK_CHUNK48_0, 0, 0, BLK_CHUNK48_2))

    # 压缩夹具的 map header：h_algorithmtype 按算法改，h_clusterbits=0（lcluster=blocksize）
    def comp_hdr(alg):
        out = bytearray(hdr)
        out[6] = alg | (alg << 4)              # HEAD1 与 HEAD2 用同一算法
        out[7] = 0
        return bytes(out)

    # lzma.bin：COMPRESSED_COMPACT + 裸 LZMA1（microLZMA，无 13 B 头）
    lzr_off = meta + LZMA_NID * 32
    put(lzr_off, ext_inode(S_IFREG | 0o644, len(lzma_data), 1,
                           layout=COMPRESSED_COMPACT, nlink=1, ino=8))
    lzr_hdr = _align(lzr_off + 64, 8)
    put(lzr_hdr, comp_hdr(Z_COMPRESSION_LZMA))
    put(lzr_hdr + 8, struct.pack("<HHI", LCLUSTER_HEAD, 0, BLK_LZMA))

    # lzma_alone.bin：COMPRESSED_FULL + 整段 .lzma（带 13 B 头），走 FORMAT_ALONE 兜底
    alone_off = meta + ALONE_NID * 32
    put(alone_off, ext_inode(S_IFREG | 0o644, len(lzma_data), 1,
                             layout=COMPRESSED_FULL, nlink=1, ino=9))
    alone_hdr = _align(alone_off + 64, 8)
    put(alone_hdr, comp_hdr(Z_COMPRESSION_LZMA))
    put(alone_hdr + 16, struct.pack("<HHI", LCLUSTER_HEAD, 0, BLK_ALONE))

    # zstd.bin：COMPRESSED_COMPACT + 真实 zstd 帧（Raw block 子集）
    zst_off = meta + ZSTD_NID * 32
    put(zst_off, ext_inode(S_IFREG | 0o644, len(lcg_data), 1,
                           layout=COMPRESSED_COMPACT, nlink=1, ino=10))
    zst_hdr = _align(zst_off + 64, 8)
    put(zst_hdr, comp_hdr(Z_COMPRESSION_ZSTD))
    put(zst_hdr + 8, struct.pack("<HHI", LCLUSTER_HEAD, 0, BLK_ZSTD))

    # deflate.bin：COMPRESSED_COMPACT + raw deflate
    dfl_off = meta + DEFLATE_NID * 32
    put(dfl_off, ext_inode(S_IFREG | 0o644, len(deflate_data), 1,
                           layout=COMPRESSED_COMPACT, nlink=1, ino=11))
    dfl_hdr = _align(dfl_off + 64, 8)
    put(dfl_hdr, comp_hdr(Z_COMPRESSION_DEFLATE))
    put(dfl_hdr + 8, struct.pack("<HHI", LCLUSTER_HEAD, 0, BLK_DEFLATE))

    # plain.bin：COMPRESSED_COMPACT，簇 0 是 PLAIN（明文簇，不压缩）、簇 1 带 LI_HOLE
    pl_off = meta + PLAIN_NID * 32
    put(pl_off, ext_inode(S_IFREG | 0o644, len(plain_data), 1,
                          layout=COMPRESSED_COMPACT, nlink=1, ino=12))
    pl_hdr = _align(pl_off + 64, 8)
    put(pl_hdr, comp_hdr(Z_COMPRESSION_LZ4))
    put(pl_hdr + 8, struct.pack("<HHI", LCLUSTER_PLAIN, 0, BLK_PLAIN))
    put(pl_hdr + 16, struct.pack("<HHI", LCLUSTER_HEAD | Z_EROFS_LI_HOLE, 0, 0))

    # split.bin：FLAT_INLINE 且 i_size > blocksize（4096 B 在块区 + 904 B 内联）
    split_off = meta + SPLIT_NID * 32
    put(split_off, ext_inode(S_IFREG | 0o644, len(split_data), BLK_SPLIT,
                             layout=FLAT_INLINE, nlink=1, ino=7))
    put(split_off + 64, split_data[BS:])

    for index, blk in enumerate(root_blocks):
        put(BLK_ROOT * BS + index * BS, blk)
    put(BLK_HELLO * BS, hello_data)
    for index, blk in enumerate(sub_blocks):
        put(BLK_SUB * BS + index * BS, blk)
    for index, blk in enumerate(big_blocks):
        put((BLK_BIG0 + index) * BS, blk)
    put(BLK_COMP * BS, comp_encoded)
    put(BLK_SPLIT * BS, split_data[:BS])
    # chunk-based 的数据块
    put(BLK_CHUNK_A * BS, chunk_a)
    put(BLK_CHUNK_B * BS, chunk_b)
    put(BLK_CHUNK_C * BS, chunk_c)
    put(BLK_CHUNK32_0 * BS, chunk_a)
    put(BLK_CHUNK32_1 * BS, chunk_b)
    put(BLK_CHUNK32_2 * BS, chunk_c)
    put(BLK_CHUNK48_0 * BS, chunk_b)
    put(BLK_CHUNK48_1 * BS, chunk_c)
    put(BLK_CHUNK48_2 * BS, chunk_a)
    # 压缩夹具的 pcluster
    put(BLK_LZMA * BS, lzma_raw)
    put(BLK_ALONE * BS, alone_payload)
    put(BLK_ZSTD * BS, zstd_raw_frame)
    put(BLK_DEFLATE * BS, deflate_payload)
    put(BLK_PLAIN * BS, plain_block)

    image = bytes(img)
    checks = []

    def ok(cond, label):
        if not cond:
            raise AssertionError("自检失败：" + label)
        checks.append(label)

    # 1. probe
    sub = Mem(image)
    ok(probe(sub) is True, "probe 命中 EROFS")
    ok(probe(Mem(b"\x00" * 8192)) is False, "probe 拒绝全零输入")
    ok(probe(Mem(b"hsqs" + b"\x00" * 8188)) is False, "probe 拒绝 squashfs 魔数")
    ok(probe(Mem(image[:600])) is False, "probe 拒绝过短输入")

    # 2. 超级块字段
    fs = open_fs(sub)
    inf = fs.info()
    ok(inf["blkszbits"] == BITS, "blkszbits=%d" % inf["blkszbits"])
    ok(inf["blocksize"] == BS, "blocksize=%d" % inf["blocksize"])
    ok(inf["blocks"] == TOTAL_BLOCKS, "blocks=%d" % inf["blocks"])
    ok(inf["root_nid"] == ROOT_NID, "root_nid=%d" % inf["root_nid"])
    ok(inf["volume_name"] == "ESK_EROFS_TEST", "volume_name=%r" % inf["volume_name"])
    ok(inf["uuid"] == _uuid_str(UUID), "uuid=%s" % inf["uuid"])
    ok(inf["meta_blkaddr"] == 1 and inf["meta_offset"] == BS, "meta_blkaddr/meta_offset")
    ok(inf["sb_size"] == 144, "sb_size=%d" % inf["sb_size"])
    ok(inf["checksum"] == "0xDEADBEEF", "checksum 保留原值")

    # 3. compact / extended inode
    hello_ino = fs.inode(HELLO_NID)
    ok(hello_ino.extended is False, "hello.txt 走 compact 32B")
    ok(hello_ino.size == len(hello_data), "hello.txt size=%d" % hello_ino.size)
    ok(hello_ino.layout == FLAT_PLAIN, "hello.txt 布局 flat_plain")
    cn_ino = fs.inode(CNFILE_NID)
    ok(cn_ino.extended is True, "中文名.txt 走 extended 64B")
    ok(cn_ino.uid == 1000 and cn_ino.gid == 1000, "extended uid/gid")
    ok(cn_ino.mtime == 0x65000000 and cn_ino.mtime_nsec == 123456789, "extended mtime/nsec")
    ok(cn_ino.is_file, "extended inode 类型为 file")

    # 4. listdir / read_file / lookup_path
    names = fs.listdir(names_only=True)
    expect = [it[0].decode("utf-8") for it in root_items]
    ok(names == expect, "listdir(根) = %r" % names)
    ok(fs.read_file(HELLO_NID) == hello_data, "read_file(flat_plain) 内容一致")
    ok(fs.read_file(fs.lookup_path("/hello.txt")) == hello_data, "lookup_path + read_file")
    ok(fs.read_file("/hello.txt") == hello_data, "read_file 接受路径")
    ok(fs.lookup_path("/sub/thing").nid == THING_NID, "lookup_path 两级")
    ok(fs.read_file("/sub/thing") == thing_data, "子目录文件内容")
    entry_sub = [e for e in fs.listdir() if e.name == "sub"][0]
    ok(entry_sub.is_dir and entry_sub.type_name == "dir", "dirent.file_type=dir")
    try:
        fs.read_file(ROOT_NID)
        raise AssertionError("自检失败：读目录应报错")
    except ErofsError:
        checks.append("read_file(目录) 抛 ErofsError")

    # 5. 中文名 + 跨 dirent 块
    ok("中文名.txt" in names, "根目录中文名")
    big_names = fs.listdir(BIG_NID, names_only=True)
    ok(len(big_names) == 151, "big 目录 151 项（实测 %d）" % len(big_names))
    ok("跨块中文名称.txt" in big_names, "第二个 dirent 块中的中文名")
    ok(fs.read_file("/big/跨块中文名称.txt") == thing_data, "跨块目录项可读")
    ok(len(big_blocks) == 2, "big 目录确实跨 2 个 dirent 块")

    # 6. FLAT_INLINE
    ok(fs.read_file(CNFILE_NID) == cn_data, "FLAT_INLINE 内容一致（extended）")
    ok(fs.read_file(THING_NID) == thing_data, "FLAT_INLINE 内容一致（compact）")

    # 7. LZ4 + 压缩布局
    ok(lz4_decode_block(b"\x62abcdef\x06\x00") == b"abcdefabcdef", "LZ4 offset 匹配解压")
    ok(lz4_decode_block(b"\x10A\x01\x00" + b"\x00" * 8) == b"AAAAA", "LZ4 重叠匹配 + 尾零填充")
    ok(fs.read_file(COMP_NID) == comp_data, "COMPRESSED_COMPACT(LZ4) 内容一致")
    ok(fs.inode(COMP_NID).layout == COMPRESSED_COMPACT, "压缩 inode 布局判定")
    ok(fs.read_file(SFULL_NID) == comp_data, "COMPRESSED_FULL(LZ4) 内容一致")
    ok(fs.inode(SFULL_NID).layout == COMPRESSED_FULL, "COMPRESSED_FULL 布局判定")
    ok(fs.read_file(SPLIT_NID) == split_data, "FLAT_INLINE 跨块 %d B 内容一致" % len(split_data))
    ok(fs.inode(SPLIT_NID).size == len(split_data), "split.bin i_size=%d"
       % fs.inode(SPLIT_NID).size)
    ok("CHUNKED_FILE" in fs.info()["incompat_features"], "feature_incompat 含 CHUNKED_FILE")

    # 8. CHUNK_BASED：4 种 chunk 寻址形态
    def expect_error(exc_type, fn, label):
        try:
            fn()
        except exc_type as exc:
            checks.append("%s（%s）" % (label, str(exc).split("：")[0]))
            return
        raise AssertionError("自检失败：%s 没有抛 %s" % (label, exc_type.__name__))

    # 8.1 块映射表（4 B/chunk，INDEXES 未置位；任务里叫 chunk 位图的那一档）
    ino_map = fs.inode(CHUNK_NID)
    ok(ino_map.layout == CHUNK_BASED, "chunkmap.bin 布局判定 chunk_based")
    ok(ino_map.is_chunk_based and ino_map.chunk_kind == CHUNK_INDEX_BITMAP,
       "chunk_format=0x%04X → 块映射表" % ino_map.chunk_format)
    geo_map = fs.chunk_geometry(CHUNK_NID)
    ok(geo_map["chunksize"] == BS and geo_map["unit"] == 4,
       "块映射表 chunksize=%d unit=%d" % (geo_map["chunksize"], geo_map["unit"]))
    ok(geo_map["nchunks"] == 3, "块映射表 3 个 chunk")
    ok(geo_map["table_off"] == _align(ino_map.data_off, 4),
       "块映射表起点 = ALIGN(inode 末尾, 4) = %d" % geo_map["table_off"])
    cmap = fs.chunk_map(CHUNK_NID)
    ok([e["startblk"] for e in cmap] == [BLK_CHUNK_A, EROFS_NULL_ADDR, BLK_CHUNK_C],
       "块映射表 startblk 映射 %r" % [e["startblk"] for e in cmap])
    ok([e["is_hole"] for e in cmap] == [False, True, False], "EROFS_NULL_ADDR 识别为空洞")
    ok([e["logical"] for e in cmap] == [0, BS, 2 * BS], "chunk 逻辑偏移 = chunknr << chunkbits")
    ok([e["length"] for e in cmap] == [BS, BS, len(chunkmap_data) - 2 * BS],
       "chunk 长度按 i_size 截断：%r" % [e["length"] for e in cmap])
    ok(fs.read_file(CHUNK_NID) == chunkmap_data,
       "块映射表读出的 %d B 一致（含空洞补零）" % len(chunkmap_data))
    ok(fs.read_file("/chunkmap.bin") == chunkmap_data, "块映射表可按路径读")

    # 8.2 索引 32 BIT
    geo32 = fs.chunk_geometry(CHUNK32_NID)
    ok(geo32["kind"] == CHUNK_INDEX_32BIT, "chunk32.bin 判定为索引 32 BIT")
    ok(geo32["unit"] == 8 and geo32["addrmask"] == 0xFFFFFFFF,
       "32 BIT unit=%d addrmask=0x%X" % (geo32["unit"], geo32["addrmask"]))
    ok(geo32["chunksize"] == 2 * BS and geo32["nchunks"] == 2,
       "chunk blkbits=1 → chunksize=%d，%d 个 chunk"
       % (geo32["chunksize"], geo32["nchunks"]))
    c32 = fs.chunk_map(CHUNK32_NID)
    ok([e["startblk"] for e in c32] == [BLK_CHUNK32_0, BLK_CHUNK32_2],
       "32 BIT 把 startblk_hi 的垃圾位 0x1234 掩掉")
    ok([e["device_id"] for e in c32] == [0, 0],
       "32 BIT device_id 0xFFFF 被 device_id_mask=0 掩成 0")
    ok(fs.read_file(CHUNK32_NID) == chunk32_data,
       "索引 32 BIT 读出 %d B 一致（chunk 跨 2 个物理块）" % len(chunk32_data))

    # 8.3 索引 48 BIT
    geo48 = fs.chunk_geometry(CHUNK48_NID)
    ok(geo48["kind"] == CHUNK_INDEX_48BIT, "chunk48.bin 判定为索引 48 BIT")
    ok(geo48["addrmask"] == (1 << 48) - 1, "48 BIT addrmask=0x%X" % geo48["addrmask"])
    ok(geo48["addrmask"] != geo32["addrmask"], "32/48 BIT 的 addrmask 不同")
    c48 = fs.chunk_map(CHUNK48_NID)
    ok([e["startblk"] for e in c48] == [BLK_CHUNK48_0, BLK_CHUNK48_2], "48 BIT startblk 解析")
    ok([r["record_offset"] for r in c32][1] - [r["record_offset"] for r in c32][0] == 8,
       "索引形态每条记录 8 B（48 BIT 同布局）")
    ok(fs.read_file(CHUNK48_NID) == chunk48_data,
       "索引 48 BIT 读出 %d B 一致" % len(chunk48_data))

    # 8.4 索引 16 BIT：on-disk 没有这个变体，显式请求必须被拒绝
    expect_error(NotImplementedError,
                 lambda: fs.chunk_geometry(CHUNK32_NID, kind=CHUNK_INDEX_16BIT),
                 "CHUNK_INDEX_16BIT 显式请求 → NotImplementedError")
    ok(CHUNK_KIND_NAMES[CHUNK_INDEX_16BIT].startswith("chunk 索引 16 BIT"),
       "CHUNK_INDEX_16BIT 常量仍在（只为声明不支持）")

    # 8.5 形态不一致 / 保留位 / 多设备
    expect_error(ErofsError,
                 lambda: fs.chunk_geometry(CHUNK48_NID, kind=CHUNK_INDEX_32BIT),
                 "显式 kind 与 format 矛盾 → ErofsError")
    fake_ino = ErofsInode(nid=999, layout=CHUNK_BASED, layout_name="chunk_based",
                          chunk_format=0x0080, size=BS, data_off=0)
    expect_error(ErofsError, lambda: fs.chunk_geometry(fake_ino),
                 "chunk format 含保留位 bit7 → ErofsError")
    saved_mask = fs.device_id_mask
    try:
        fs.device_id_mask = 0xFFFF
        expect_error(NotImplementedError, lambda: fs.read_file(CHUNK32_NID),
                     "chunk 落在非零设备 → NotImplementedError")
    finally:
        fs.device_id_mask = saved_mask
    ok(fs.read_file(CHUNK32_NID) == chunk32_data, "恢复单设备后 chunk32.bin 仍可读")

    # 8.6 边界：chunksize = blocksize << blkbits，nchunks 向上取整
    for size, blkbits, want_n in ((0, 0, 0), (1, 0, 1), (BS, 0, 1), (BS + 1, 0, 2),
                                  (2 * BS, 0, 2), (BS * 3, 3, 1), (BS * 9, 3, 2)):
        probe_ino = ErofsInode(nid=1000, layout=CHUNK_BASED, layout_name="chunk_based",
                               chunk_format=blkbits, size=size, data_off=0)
        geo_b = fs.chunk_geometry(probe_ino)
        ok(geo_b["nchunks"] == want_n and geo_b["chunksize"] == (BS << blkbits),
           "size=%d blkbits=%d → chunksize=%d nchunks=%d"
           % (size, blkbits, geo_b["chunksize"], geo_b["nchunks"]))

    # 9. LZMA：裸 LZMA1（microLZMA）走 FORMAT_RAW，整段 .lzma 走 FORMAT_ALONE
    ok(fs.inode(LZMA_NID).layout == COMPRESSED_COMPACT, "lzma.bin 布局 compressed_compact")
    ok(fs.read_file(LZMA_NID) == lzma_data, "裸 LZMA1 解出 %d B 一致" % len(lzma_data))
    ok("raw(FORMAT_RAW" in fs.last_decompress_method,
       "裸流走 %s" % fs.last_decompress_method)
    ok(fs.read_file(ALONE_NID) == lzma_data, "带 13 B 头的 .lzma 解出 %d B 一致"
       % len(lzma_data))
    ok(fs.last_decompress_method == "alone(FORMAT_ALONE)",
       "带头的流走 %s" % fs.last_decompress_method)
    ok(fs.inode(ALONE_NID).layout == COMPRESSED_FULL, "lzma_alone.bin 布局 compressed_full")
    tried = []
    data, method = lzma_decode_stream(lzma_raw, len(lzma_data), tried=tried)
    ok(data == lzma_data and method.startswith("raw("), "lzma_decode_stream 直接调用可用")
    ok(tried and tried[-1][1].startswith("ok"), "trace 末条是成功记录：%r" % (tried[-1][0],))
    expect_error(lzma.LZMAError,
                 lambda: lzma.LZMADecompressor(format=lzma.FORMAT_ALONE).decompress(
                     lzma_raw, max_length=64),
                 "FORMAT_ALONE 解裸 LZMA1 流 → LZMAError（实测结论）")
    expect_error(ErofsError,
                 lambda: lzma_decode_stream(b"\xff" * 64, 512),
                 "全垃圾输入 → ErofsError（两种格式都失败）")
    ok(fs.decode_stats.get(method, 0) == 1,
       "decode_stats 记到 %d 次 %s" % (fs.decode_stats.get(method, 0),
                                      method.split("(")[0]))

    # 10. ZSTD 子集（raw/RLE block + 单帧 + 无字典）与 DEFLATE
    zinfo = zstd_frame_info(zstd_raw_frame)
    ok(zinfo["magicless"] is False and zinfo["block_types"] == ["raw"],
       "真实 zstd 帧：%r" % (zinfo["block_types"],))
    ok(zinfo["fcs"] == len(lcg_data) and zinfo["decoded_size"] == len(lcg_data),
       "zstd FCS 与 raw block 长度都是 %d" % len(lcg_data))
    ok(zinfo["trailing"] == 0, "真实 zstd 帧无尾部多余字节")
    ok(zstd_decode_frame(zstd_raw_frame) == lcg_data, "真实 zstd raw-block 帧解出原始字节")
    ok(fs.read_file(ZSTD_NID) == lcg_data, "COMPRESSED_COMPACT(ZSTD) 内容一致")
    ok(fs.last_decompress_method == "zstd", "ZSTD 解压记账正常")
    expect_error(NotImplementedError, lambda: zstd_decode_frame(zstd_comp_frame),
                 "zstd Compressed block → NotImplementedError")

    def hand_zstd(body, btype, size, magic=True, dict_id=None, checksum=None):
        """手搓单 block zstd 帧（FHD 用 single_segment=1，FCS 只占 1 B）。"""
        out = bytearray()
        if magic:
            out += struct.pack("<I", ZSTD_MAGIC)
        fhd = 0x20                                  # single_segment=1, fcs_flag=0
        if dict_id is not None:
            fhd |= 0x01                             # Dictionary_ID_flag=1 → 1 B
        if checksum is not None:
            fhd |= 0x04                             # Content_Checksum_flag
        out.append(fhd)
        if dict_id is not None:
            out.append(dict_id)
        out.append(size & 0xFF)
        hdr = 1 | (btype << 1) | (size << 3)        # last=1 / type / Block_Size
        out += bytes((hdr & 0xFF, (hdr >> 8) & 0xFF, (hdr >> 16) & 0xFF))
        out += body
        if checksum is not None:
            out += struct.pack("<I", checksum)
        return bytes(out)

    def hand_zstd_multi(chunks):
        """手搓多 block raw 帧，覆盖跨 block 拼接。"""
        out = bytearray(struct.pack("<I", ZSTD_MAGIC))
        out.append(0x20)
        out.append(sum(len(c) for c in chunks) & 0xFF)
        for index, chunk in enumerate(chunks):
            last = 1 if index + 1 == len(chunks) else 0
            hdr = last | (ZSTD_BLOCK_TYPE_RAW << 1) | (len(chunk) << 3)
            out += bytes((hdr & 0xFF, (hdr >> 8) & 0xFF, (hdr >> 16) & 0xFF))
            out += chunk
        return bytes(out)

    rle_frame = hand_zstd(b"Z", ZSTD_BLOCK_TYPE_RLE, 200)
    ok(zstd_decode_frame(rle_frame) == b"Z" * 200, "RLE block 解出 200 个重复字节")
    ok(zstd_frame_info(rle_frame)["block_types"] == ["rle"], "RLE block 类型判定")
    tiny = b"magicless zstd frame body"
    ok(zstd_decode_frame(hand_zstd(tiny, ZSTD_BLOCK_TYPE_RAW, len(tiny), magic=False)) == tiny,
       "magicless 帧（推断识别）可解")
    multi = hand_zstd_multi([b"block-one|", b"block-two|", b"block-three"])
    ok(zstd_decode_frame(multi) == b"block-one|block-two|block-three",
       "多 block raw 帧按序拼接")
    ok(len(zstd_frame_info(multi)["blocks"]) == 3
       and zstd_frame_info(multi)["block_types"] == ["raw"] * 3, "多 block 帧识别 3 个 raw block")
    expect_error(NotImplementedError,
                 lambda: zstd_decode_frame(hand_zstd(tiny, ZSTD_BLOCK_TYPE_RAW, len(tiny), dict_id=7)),
                 "dict_id!=0 → NotImplementedError")
    expect_error(ErofsTruncated, lambda: zstd_frame_info(zstd_raw_frame[:-8]),
                 "截断 zstd 帧 → ErofsTruncated")
    expect_error(ErofsError, lambda: zstd_frame_info(b"\x18" + b"\x00" * 8),
                 "FHD 保留位非零 → ErofsError")

    # 带 content checksum 的帧：帧尾 4 B 只记账，不参与解压也不校验摘要
    cks_frame = hand_zstd(tiny, ZSTD_BLOCK_TYPE_RAW, len(tiny), checksum=0x1234ABCD)
    cks_info = zstd_frame_info(cks_frame)
    ok(cks_info["checksum"] is True and cks_info["trailing"] == 0
       and cks_info["checksum_value"] == 0x1234ABCD
       and cks_info["fcs"] == len(tiny),
       "content checksum 定位在帧尾（0x%08X）" % cks_info["checksum_value"])
    ok(zstd_decode_frame(cks_frame) == tiny, "带 checksum 的 raw 帧仍可解（不校验摘要）")
    ok(fs.read_file(DEFLATE_NID) == deflate_data,
       "DEFLATE(raw inflate) 解出 %d B 一致" % len(deflate_data))
    # 修正后的 lcluster 类型编号：0=PLAIN / 1=HEAD1 / 2=NONHEAD / 3=HEAD2
    ok((LCLUSTER_PLAIN, LCLUSTER_HEAD, LCLUSTER_NONHEAD, LCLUSTER_HEAD2) == (0, 1, 2, 3),
       "lcluster 类型编号与 erofs_fs.h 枚举一致")
    ok(fs.read_file(PLAIN_NID) == plain_data,
       "PLAIN 簇明文拷贝 + LI_HOLE 簇补零（%d B）" % len(plain_data))

    # 11. 遍历 / 查找
    paths = [p for p, _ in fs.walk()]
    ok("/hello.txt" in paths and "/sub/thing" in paths, "walk 覆盖已知路径")
    ok(any(p == "/中文名.txt" for p in paths), "walk 含中文路径")
    found = fs.find("*.txt")
    ok(len(found) >= 3, "find('*.txt') 命中 %d 项" % len(found))

    # 12. 截断
    try:
        Erofs(Mem(image[:1100]))
        raise AssertionError("自检失败：截断镜像应抛异常")
    except ErofsTruncated as exc:
        checks.append("截断超级块 → ErofsTruncated（%s）" % str(exc).split("：")[0])
    try:
        Erofs(Mem(image[:BS + ROOT_NID * 32 + 8])).inode(ROOT_NID)
        raise AssertionError("自检失败：截断 inode 应抛异常")
    except ErofsTruncated:
        checks.append("截断 inode → ErofsTruncated")
    try:
        Erofs(Mem(image[:BLK_HELLO * BS + 4])).read_file(HELLO_NID)
        raise AssertionError("自检失败：截断文件数据应抛异常")
    except ErofsTruncated:
        checks.append("截断文件数据 → ErofsTruncated")

    print("EROFS 自检通过：%d 项" % len(checks))
    for index, label in enumerate(checks, 1):
        print("  %2d. %s" % (index, label))
    return True


if __name__ == "__main__":
    _selftest()
