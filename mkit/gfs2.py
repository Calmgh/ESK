# ============================================================
#  ESK  路  Calmgh06
#  Electronic Software Kit  |  GFS2 只读解析
# ============================================================
"""GFS2（Red Hat Global File System 2）只读解析 — 纯标准库。

覆盖层级（CAPS 里如实标注）：
  L1 超级块（主份 + 末尾镜像回退）
  L2 资源组头 rgrp（rindex 文件优先，rg_skip 链 / 顺序扫描回退，位图读取）
  L3 dinode（232 B，逐字段核对 gfs2_ondisk.h）
  L4 目录（stuffed 线性目录 + exhash 哈希树，含叶子溢出链）
  L5 读文件（height==0 内联 extent，height>0 元树）
  L6 符号链接（stuffed 内联目标 / 元树目标）+ rindex 与哈希表块链枚举

字段偏移核对来源：include/uapi/linux/gfs2_ondisk.h（torvalds/linux，
拉取日期 2026-11）。全部为 __attribute__((packed)) 大端结构，偏移逐条手算，
关键处（dinode=232、leaf=104、dirent=40、meta_header=24、sb=272、
rindex=96）均与 sizeof 注释一致。行为对照 fs/gfs2/{dir,inode,rgrp,
ops_fstype}.c 与 fs/gfs2/inode.h 的同版本源码。

------------------------------------------------------------------
关于「rindex」的两个不同东西 —— 必须先分清（否则会把不存在的东西写成已支持）
------------------------------------------------------------------
本模块里 rindex 相关 API 对应两件事，二者互不相干：

A) **资源组索引文件**（真正的 rindex）：master 目录下名为 ``rindex`` 的普通
   文件，内容是 ``struct gfs2_rindex`` 的**扁平数组**，无 meta header，
   每条 96 B，条目从文件偏移 0 起连续排列。内核用
   ``read_rindex_entry()`` 以 ``sdp->sd_rgrps * sizeof(struct gfs2_rindex)``
   为偏移顺序读，``gfs2_ri_total()`` 同法累加 ``ri_data``。这是资源组元数据的
   权威来源 —— ``rg_skip`` 只是"到下一个 rgrp 的距离"的冗余快捷值。
   本模块用 ``Gfs2.rindex()`` 解析它，``rgrps()`` 优先采用。

B) **目录 EXHASH 哈希表块链**：``di_flags & GFS2_DIF_EXHASH`` 的目录，
   其"文件内容"就是一张 ``__be64[1 << di_depth]`` 的叶子指针表。
   ``Gfs2.rindex_scan(ino)`` / ``Gfs2.exhash_scan(ino)`` 枚举这张表占用的
   物理块。

**重要更正（与任务描述相反，以源码为准）**：GFS2 **没有**"用
``GFS2_METATYPE_RIN`` 资源组索引项扩展哈希表深度"的机制。
``gfs2_ondisk.h`` 里 ``GFS2_METATYPE_RIN`` 这个符号**并不存在**；metatype 13
在 gfs2-utils 的旧头文件里被称为 ``GFS2_METATYPE_RI``（RIN 是 gfs1 的拼写），
且 ``fs/gfs2/`` 全树**没有任何一处**引用它（既不读也不写）。哈希表扩展走的是
完全不同的路径：

  * 表本身是**平坦**的 ``1 << di_depth`` 个 ``__be64``，可跨多个 JD 数据块
    （``gfs2_dir_read_data`` 按 ``sd_jbsize`` 步进分块读），但**不存在**
    "表外再接一层 rindex 项"的结构。
  * 扩容时 ``dir_double_exhash()`` 把 ``di_depth`` 加一并把表**整表重写**成
    每项复制两遍（新表长度翻倍），``i_size`` 同步等于 ``8 << di_depth``
    （``gfs2_dir_get_hash_table()`` 里 ``hsize != i_size`` 即判 consist）。
  * 到 ``GFS2_DIR_MAX_DEPTH = 17`` 后不再扩表，改为把叶子用 ``lf_next``
    串成链（``dir_new_leaf()``），链长记在 ``lf_dist``。

所以：把"读了 ``di_flags`` 的 EXHASH 位"说成"支持 rindex"是错的；
把"哈希表跨块"说成"需要 RIN 索引项"同样是错的。本模块把 A 与 B 都**真正实现**，
并在 ``CAPS["dir_rindex_extend"] = False`` 里显式标注那个不存在的机制。

------------------------------------------------------------------
L4 EXHASH 目录遍历的覆盖缺陷（本次修正，含实测数字）
------------------------------------------------------------------
修正前 ``_bmap()`` 的元树 radix 下降算错了下标：
``idx = lblock // inptrs ** (level - 1)`` 在降到最低层时**没有取模**，
于是 ``idx`` 直接等于 ``lblock``，一旦 ``lblock >= inptrs`` 就越界返回 0（空洞）。
后果是哈希表**只有前 ``inptrs`` 个逻辑块能被读到**，其后的桶指针被当成 0 跳过，
``listdir`` 静默漏条目（不报错、不告警）。

正确算法对照 ``fs/gfs2/bmap.c::find_metapath()``：自底向上
``mp_list[i-1] = lblock % inptrs``、最后 ``mp_list[0] = 剩余 % diptrs``，
即顶层用 ``diptrs``、其余层用 ``inptrs``，每层都要取模。

实测（bsize=512、depth=12、height=2、表 32768 B / 68 个 JD 块、4096 个桶，
每桶一个叶子一个条目）：

  修正前 ``listdir``  = 3721 / 4096 条目（漏 375 条 = 9.16%，缺失区间
                        e3721..e4095）；``_bmap`` 错映射 7/68 个逻辑块，
                        首个错块 lblock=61（= inptrs）
  修正后 ``listdir``  = 4096 / 4096 条目（漏 0 条）；``_bmap`` 错映射 0/68

注意漏读的**不是** rindex 覆盖的部分 —— 那部分本来就不存在；漏的是同一张
平坦哈希表的后段。修正后 ``walk()`` / ``lookup_path()`` / ``find()`` 一并受益。

未做（原因见 CAPS 注释）：扩展属性(eattr)、日志(journal) 重放、
符号链接目标的多段跨越校验（> 1 个数据块的畸形目标仅按 di_size 读满）。
"""
import datetime
import re
import struct

# ---------------------------------------------------------------- 常量

GFS2_MAGIC = 0x01161970
GFS2_BASIC_BLOCK = 512
GFS2_SB_ADDR = 128                       # 以 512 B 基本块计
SB_OFFSET = GFS2_SB_ADDR * GFS2_BASIC_BLOCK   # 0x10000 = 64 KiB

# mh_type（逐条核对 gfs2_ondisk.h 的 GFS2_METATYPE_*）
MT_NONE = 0
MT_SB = 1
MT_RG = 2
MT_RB = 3
MT_DI = 4
MT_IN = 5
MT_LF = 6
MT_JD = 7
MT_LH = 8
MT_LD = 9
MT_EA = 10
MT_ED = 11
MT_LB = 12
# 13：gfs2-utils 旧头文件里叫 GFS2_METATYPE_RI（gfs1 拼作 RIN）。内核 uapi
# 头文件**没有**这个符号，fs/gfs2/ 也不引用它。此处仅为诊断时能把该值显示成
# 名字，切勿据此推断"哈希表扩展靠 RIN 项"——见模块 docstring 的更正说明。
MT_RI = 13
MT_QC = 14

MT_NAME = {
    MT_NONE: "none", MT_SB: "superblock", MT_RG: "rgrp", MT_RB: "rg bitmap",
    MT_DI: "dinode", MT_IN: "indirect", MT_LF: "leaf", MT_JD: "jdata",
    MT_LH: "log header", MT_LD: "log desc", MT_EA: "eattr", MT_ED: "eattr data",
    MT_LB: "log block", MT_RI: "reserved 13 (gfs2-utils: GFS2_METATYPE_RI)",
    MT_QC: "quota change",
}

# mh_format
FMT_NONE = 0
FMT_SB = 100
FMT_RG = 200
FMT_RB = 300
FMT_DI = 400
FMT_IN = 500
FMT_LF = 600
FMT_JD = 700
FMT_EA = 1600
FMT_ED = 1700
FMT_DE = 1200
FMT_FS = 1802
FMT_MULTI = 1900

# 结构尺寸（sizeof，全部来自 packed 结构累加）
META_HDR_SIZE = 24
SB_SIZE = 272
RGRP_SIZE = 128
DINODE_SIZE = 232
DIRENT_HDR_SIZE = 40
LEAF_HDR_SIZE = 104
EXTENT_SIZE = 16
# struct gfs2_rindex：8 + 4 + 4(pad) + 8 + 4 + 4 + 64 = 96
RINDEX_SIZE = 96
# GFS2_DIR_MAX_DEPTH / GFS2_MAX_META_HEIGHT（gfs2_ondisk.h）
DIR_MAX_DEPTH = 17
MAX_META_HEIGHT = 10

# dinode 标志
DIF_JDATA = 0x00000001
DIF_EXHASH = 0x00000002
DIF_EA_INDIRECT = 0x00000008
DIF_SYSTEM = 0x00000200
DIF_TOPDIR = 0x00000400
DIF_TRUNC_IN_PROG = 0x20000000

# 目录项类型（DT_*）
DT_UNKNOWN = 0
DT_FIFO = 1
DT_CHR = 2
DT_DIR = 4
DT_BLK = 6
DT_REG = 8
DT_LNK = 10
DT_SOCK = 12
DT_NAME = {
    DT_UNKNOWN: "unknown", DT_FIFO: "fifo", DT_CHR: "chr", DT_DIR: "dir",
    DT_BLK: "blk", DT_REG: "reg", DT_LNK: "lnk", DT_SOCK: "sock",
}

S_IFMT = 0o170000
S_IFDIR = 0o040000
S_IFREG = 0o100000
S_IFLNK = 0o120000
S_IFCHR = 0o020000
S_IFBLK = 0o060000
S_IFIFO = 0o010000
S_IFSOCK = 0o140000

# 每块可容纳的指针数（推导自 fs/gfs2 内核代码）
#   sd_diptrs = (bsize - sizeof(dinode)) / 8
#   sd_inptrs = (bsize - sizeof(meta_header)) / 8
#   sd_jbsize = bsize - sizeof(meta_header)   （目录/日志数据块的载荷尺寸）
DIRENT_MAX_NAME = 255

# 实现了什么 / 没实现什么 —— 自检与调用方都应以此为准
CAPS = {
    "superblock": True,          # 含末尾镜像回退
    "rgrp": True,                # 头字段 + 位图读取；优先走 rindex 文件
    "rgrp_rindex": True,         # master/rindex 扁平数组解析（权威资源组表）
    "inode": True,
    "dir_linear": True,          # stuffed / 无 EXHASH
    "dir_exhash": True,          # 哈希表（stuffed 或 JD 块）+ 叶子溢出链
    # 哈希表跨多块时的元树定位：修正前算错下标导致只读到前 inptrs 个逻辑块，
    # 修正后按 bmap.c 的 find_metapath 逐层取模。见模块 docstring 的实测数字。
    "dir_exhash_multiblock": True,
    "dir_hashblocks": True,      # exhash_scan / rindex_scan：枚举哈希表物理块
    # GFS2 里**不存在**「用 METATYPE_RIN 资源组索引项扩展哈希表深度」的机制，
    # 因此该能力恒为 False（不是"待做"，是"无此结构"）。哈希表扩容走
    # dir_double_exhash()（整表翻倍重写）+ dir_new_leaf()（lf_next 链）。
    "dir_rindex_extend": False,
    "extent_inline": True,       # height == 0
    "metatree": True,            # height > 0，radix 下降（已按 bmap.c 校正）
    "eattr": False,
    "journal": False,
    "readlink": True,            # stuffed 内联目标 + 元树目标
    "readlink_stuffed": True,
    "readlink_block": True,
}


class Gfs2Error(Exception):
    """结构损坏或无法解析。"""


class TruncatedError(Gfs2Error):
    """输入被截断，读不到需要的字节。"""


# ---------------------------------------------------------------- 字节读取


def _u16(buf, off):
    if off < 0 or off + 2 > len(buf):
        raise TruncatedError("读 u16 越界：偏移 %d，长度 %d" % (off, len(buf)))
    return struct.unpack_from(">H", buf, off)[0]


def _u32(buf, off):
    if off < 0 or off + 4 > len(buf):
        raise TruncatedError("读 u32 越界：偏移 %d，长度 %d" % (off, len(buf)))
    return struct.unpack_from(">I", buf, off)[0]


def _u64(buf, off):
    if off < 0 or off + 8 > len(buf):
        raise TruncatedError("读 u64 越界：偏移 %d，长度 %d" % (off, len(buf)))
    return struct.unpack_from(">Q", buf, off)[0]


def _cstr(buf, off, size):
    raw = buf[off:off + size]
    end = raw.find(b"\0")
    if end >= 0:
        raw = raw[:end]
    return raw.decode("utf-8", "replace")


def _ts(sec, nsec=0):
    try:
        return datetime.datetime.fromtimestamp(sec, datetime.timezone.utc) \
            .replace(microsecond=min(max(int(nsec), 0), 999999))
    except Exception:
        return None


def _mode_type(mode):
    return mode & S_IFMT


def _mode_name(mode):
    t = _mode_type(mode)
    return {S_IFDIR: "dir", S_IFREG: "file", S_IFLNK: "symlink",
            S_IFCHR: "chrdev", S_IFBLK: "blkdev", S_IFIFO: "fifo",
            S_IFSOCK: "socket"}.get(t, "unknown")


def _mode_str(mode):
    t = _mode_type(mode)
    ch = {S_IFDIR: "d", S_IFREG: "-", S_IFLNK: "l", S_IFCHR: "c",
          S_IFBLK: "b", S_IFIFO: "p", S_IFSOCK: "s"}.get(t, "?")
    bits = ("r" if mode & 0o400 else "-") + ("w" if mode & 0o200 else "-") + \
           ("x" if mode & 0o100 else "-") + ("r" if mode & 0o040 else "-") + \
           ("w" if mode & 0o020 else "-") + ("x" if mode & 0o010 else "-") + \
           ("r" if mode & 0o004 else "-") + ("w" if mode & 0o002 else "-") + \
           ("x" if mode & 0o001 else "-")
    return ch + bits


# ---------------------------------------------------------------- inode


class Dinode(object):
    """struct gfs2_dinode（232 B）+ di_data[]（从 232 起，到块尾）。"""

    __slots__ = ("fs", "block", "raw", "formal", "addr", "mode", "uid", "gid",
                 "nlink", "size", "blocks", "atime", "mtime", "ctime",
                 "atime_nsec", "mtime_nsec", "ctime_nsec", "major", "minor",
                 "goal_meta", "goal_data", "generation", "flags",
                 "payload_format", "height", "depth", "entries", "eattr",
                 "hdr_magic", "hdr_type", "hdr_format")

    def __init__(self, fs, block, raw):
        self.fs = fs
        self.block = block
        self.raw = raw
        if len(raw) < DINODE_SIZE:
            raise TruncatedError(
                "块 %d 的 dinode 只有 %d 字节，需要 %d 字节"
                % (block, len(raw), DINODE_SIZE))

        # di_header: magic@0 type@4 (__pad0@8) format@16 jid@20
        self.hdr_magic = _u32(raw, 0)
        self.hdr_type = _u32(raw, 4)
        self.hdr_format = _u32(raw, 16)
        if self.hdr_magic != GFS2_MAGIC:
            raise Gfs2Error("块 %d 缺 GFS2 magic（读到 0x%08X）"
                            % (block, self.hdr_magic))
        if self.hdr_type != MT_DI:
            raise Gfs2Error("块 %d 的 mh_type=%d（%s），不是 dinode"
                            % (block, self.hdr_type,
                               MT_NAME.get(self.hdr_type, "?")))

        # di_num: no_formal_ino@24 no_addr@32
        self.formal = _u64(raw, 24)
        self.addr = _u64(raw, 32)
        self.mode = _u32(raw, 40)
        self.uid = _u32(raw, 44)
        self.gid = _u32(raw, 48)
        self.nlink = _u32(raw, 52)
        self.size = _u64(raw, 56)
        self.blocks = _u64(raw, 64)
        self.atime = _u64(raw, 72)
        self.mtime = _u64(raw, 80)
        self.ctime = _u64(raw, 88)
        self.major = _u32(raw, 96)
        self.minor = _u32(raw, 100)
        self.goal_meta = _u64(raw, 104)
        self.goal_data = _u64(raw, 112)
        self.generation = _u64(raw, 120)
        self.flags = _u32(raw, 128)
        self.payload_format = _u32(raw, 132)
        # __pad1@136(u16), di_height@138, __pad2@140(u32),
        # __pad3@144(u16), di_depth@146, di_entries@148, __pad4@152(16)
        self.height = _u16(raw, 138)
        self.depth = _u16(raw, 146)
        self.entries = _u32(raw, 148)
        self.eattr = _u64(raw, 168)
        self.atime_nsec = _u32(raw, 176)
        self.mtime_nsec = _u32(raw, 180)
        self.ctime_nsec = _u32(raw, 184)

    # ---- 便捷属性 ----
    @property
    def is_dir(self):
        return _mode_type(self.mode) == S_IFDIR

    @property
    def is_file(self):
        return _mode_type(self.mode) == S_IFREG

    @property
    def is_symlink(self):
        return _mode_type(self.mode) == S_IFLNK

    @property
    def type_name(self):
        return _mode_name(self.mode)

    @property
    def mode_str(self):
        return _mode_str(self.mode)

    @property
    def exhash(self):
        return bool(self.flags & DIF_EXHASH)

    @property
    def jdata(self):
        return bool(self.flags & DIF_JDATA)

    @property
    def stuffed(self):
        """数据是否内联在 dinode 块内（无独立数据块）。"""
        bs = self.fs.bsize
        return (self.height == 0 and not self.jdata
                and self.size <= bs - DINODE_SIZE)

    @property
    def atime_dt(self):
        return _ts(self.atime, self.atime_nsec)

    @property
    def mtime_dt(self):
        return _ts(self.mtime, self.mtime_nsec)

    @property
    def ctime_dt(self):
        return _ts(self.ctime, self.ctime_nsec)

    @property
    def di_data(self):
        return self.raw[DINODE_SIZE:]

    def extents(self):
        """height==0 时的内联 extent 列表 [(addr, len)]。

        布局（推断 + 与内核 __be64 双槽读取一致）：每槽 16 B，
        ext_addr=be64@+0，ext_len=be32@+8，+12 为保留。ext_len==0 结束。
        """
        return self.fs.inline_extents(self)

    def to_dict(self):
        return {
            "block": self.block, "no_formal_ino": self.formal,
            "no_addr": self.addr, "mode": "0o%o" % self.mode,
            "mode_str": self.mode_str, "type": self.type_name,
            "uid": self.uid, "gid": self.gid, "nlink": self.nlink,
            "size": self.size, "blocks": self.blocks,
            "atime": self.atime, "mtime": self.mtime, "ctime": self.ctime,
            "atime_utc": self.atime_dt.isoformat() if self.atime_dt else None,
            "mtime_utc": self.mtime_dt.isoformat() if self.mtime_dt else None,
            "ctime_utc": self.ctime_dt.isoformat() if self.ctime_dt else None,
            "height": self.height, "depth": self.depth, "entries": self.entries,
            "flags": "0x%08X" % self.flags, "exhash": self.exhash,
            "jdata": self.jdata, "eattr": self.eattr,
            "goal_meta": self.goal_meta, "goal_data": self.goal_data,
            "generation": self.generation,
        }

    def __repr__(self):
        return "<Dinode blk=%d ino=%d %s %s size=%d>" % (
            self.block, self.formal, self.mode_str, self.type_name, self.size)


class DirEntry(object):
    """struct gfs2_dirent（40 B 头 + 名字，按 8 字节对齐）。"""

    __slots__ = ("name", "raw_name", "formal", "addr", "hash", "dtype",
                 "block", "offset")

    def __init__(self, name, raw_name, formal, addr, de_hash, dtype, block,
                 offset):
        self.name = name
        self.raw_name = raw_name
        self.formal = formal
        self.addr = addr
        self.hash = de_hash
        self.dtype = dtype
        self.block = block
        self.offset = offset

    @property
    def type_name(self):
        return DT_NAME.get(self.dtype, "type%d" % self.dtype)

    def to_dict(self):
        return {"name": self.name, "no_formal_ino": self.formal,
                "no_addr": self.addr, "hash": "0x%08X" % self.hash,
                "type": self.type_name, "type_id": self.dtype,
                "block": self.block, "offset": self.offset}

    def __repr__(self):
        return "<DirEntry %r ino=%d blk=%d %s>" % (
            self.name, self.formal, self.addr, self.type_name)


# ---------------------------------------------------------------- 主体


class Gfs2(object):
    """GFS2 只读视图。sub 需提供 read(offset, size) 与 size。"""

    def __init__(self, sub):
        self.sub = sub
        try:
            self.size = int(getattr(sub, "size", 0) or 0)
        except Exception:
            self.size = 0
        self._inodes = {}
        self._rgrps = None
        self._rindex_cache = None
        self._exhash_cache = {}
        self.sb_offset = None
        self.sb_source = None
        self.sb = None
        self._load_super()

    # ---------------- L1 超级块 ----------------

    def _read(self, off, n):
        off = int(off)
        n = int(n)
        if off < 0 or n < 0:
            raise Gfs2Error("非法读取：偏移 %d 长度 %d" % (off, n))
        data = self.sub.read(off, n)
        if data is None:
            data = b""
        data = bytes(data)
        if len(data) < n:
            raise TruncatedError(
                "偏移 0x%X 处需要 %d 字节，只读到 %d 字节（输入被截断？）"
                % (off, n, len(data)))
        return data

    def _parse_sb(self, off):
        raw = self._read(off, SB_SIZE)
        magic = _u32(raw, 0)
        mtype = _u32(raw, 4)
        mformat = _u32(raw, 16)
        if magic != GFS2_MAGIC or mtype != MT_SB:
            return None
        sb = {
            "offset": off,
            "mh_magic": magic,
            "mh_type": mtype,
            "mh_format": mformat,
            "sb_fs_format": _u32(raw, 24),
            "sb_multihost_format": _u32(raw, 28),
            "sb_bsize": _u32(raw, 36),
            "sb_bsize_shift": _u32(raw, 40),
            "sb_master_dir": {"no_formal_ino": _u64(raw, 48),
                              "no_addr": _u64(raw, 56)},
            "sb_root_dir": {"no_formal_ino": _u64(raw, 64 + 16),
                            "no_addr": _u64(raw, 88)},
            "sb_lockproto": _cstr(raw, 96, 64),
            "sb_locktable": _cstr(raw, 160, 64),
            "sb_uuid": raw[256:272].hex(),
            "raw": raw,
        }
        return sb

    def _sb_read_soft(self, off):
        """容错读取，失败返回 (None, 原因)。"""
        if self.size and off >= self.size:
            return None, "偏移 0x%X 超出镜像末尾 0x%X" % (off, self.size)
        try:
            sb = self._parse_sb(off)
        except TruncatedError as exc:
            return None, "截断：%s" % exc
        except Gfs2Error as exc:
            return None, str(exc)
        if sb is None:
            return None, "magic/mh_type 不匹配"
        return sb, None

    def _sb_candidates(self):
        """主份 + 末尾镜像。GFS2 的备份惯例是「距末尾 64 KiB」。"""
        cands = [SB_OFFSET]
        if self.size:
            for off in (self.size - SB_OFFSET, self.size - 4096,
                        self.size - self.size % 4096):
                if off > 0 and off + SB_SIZE <= self.size and off not in cands:
                    cands.append(off)
        return cands

    def _load_super(self):
        chosen = None
        reason = None
        for idx, off in enumerate(self._sb_candidates()):
            sb, err = self._sb_read_soft(off)
            if sb is None:
                if idx == 0:
                    reason = err
                continue
            bs = sb["sb_bsize"]
            if bs < 512 or bs > 65536 or (bs & (bs - 1)):
                reason = "偏移 0x%X 的 sb_bsize=%d 不合法" % (off, bs)
                continue
            chosen = sb
            break
        if chosen is None:
            msg = ("未找到 GFS2 超级块（主份偏移 0x%X）：%s"
                   % (SB_OFFSET, reason or "无有效副本"))
            if reason and reason.startswith("截断"):
                raise TruncatedError(msg)
            raise Gfs2Error(msg)
        self.sb = chosen
        self.sb_offset = chosen["offset"]
        self.sb_source = "primary" if chosen["offset"] == SB_OFFSET else "backup"
        self.bsize = chosen["sb_bsize"]
        self.bsize_shift = chosen["sb_bsize_shift"]
        if self.bsize_shift != self.bsize.bit_length() - 1:
            # 不致命，但记下来
            self.shift_mismatch = True
        else:
            self.shift_mismatch = False
        self.nblocks = (self.size // self.bsize) if self.size else 0
        self.diptrs = (self.bsize - DINODE_SIZE) // 8
        self.inptrs = (self.bsize - META_HDR_SIZE) // 8
        self.jbsize = self.bsize - META_HDR_SIZE
        self.root_block = chosen["sb_root_dir"]["no_addr"]
        self.master_block = chosen["sb_master_dir"]["no_addr"]

    def superblocks(self):
        """列出主份与所有候选副本的解析结果。"""
        out = []
        for off in self._sb_candidates():
            sb, err = self._sb_read_soft(off)
            item = {
                "offset": off,
                "source": "primary" if off == SB_OFFSET else "backup",
                "valid": sb is not None,
                "error": err,
            }
            if sb is not None:
                item.update({k: v for k, v in sb.items() if k != "raw"})
                item["selected"] = (off == self.sb_offset)
            out.append(item)
        return out

    def info(self):
        sb = self.sb
        return {
            "type": "gfs2",
            "sb_offset": self.sb_offset,
            "sb_source": self.sb_source,
            "fs_format": sb["sb_fs_format"],
            "multihost_format": sb["sb_multihost_format"],
            "bsize": self.bsize,
            "bsize_shift": self.bsize_shift,
            "root_dir": self.root_block,
            "root_dir_inum": dict(sb["sb_root_dir"]),
            "master_dir": self.master_block,
            "lockproto": sb["sb_lockproto"],
            "locktable": sb["sb_locktable"],
            "uuid": sb["sb_uuid"],
            "mh_magic": "0x%08X" % sb["mh_magic"],
            "mh_type": sb["mh_type"],
            "mh_format": sb["mh_format"],
            "image_size": self.size,
            "nblocks": self.nblocks,
            "diptrs": self.diptrs,
            "inptrs": self.inptrs,
        }

    # ---------------- L2 资源组 ----------------

    @staticmethod
    def _parse_rgrp(raw, block):
        if _u32(raw, 0) != GFS2_MAGIC or _u32(raw, 4) != MT_RG:
            return None
        return {
            "block": block,
            "mh_format": _u32(raw, 16),
            "rg_flags": _u32(raw, 24),
            "rg_free": _u32(raw, 28),
            "rg_dinodes": _u32(raw, 32),
            "rg_skip": _u32(raw, 36),
            "rg_igeneration": _u64(raw, 40),
            "rg_data0": _u64(raw, 48),
            "rg_data": _u32(raw, 56),
            "rg_bitbytes": _u32(raw, 60),
            "rg_crc": _u32(raw, 64),
            # 内核 ondisk.h 的 gfs2_rgrp 没有 rg_fsck_error_flags 字段：
            # 那是 gfs1 / gfs2-utils 内存结构里的东西。这里取 rg_reserved[0:4]，
            # 仅作兼容展示，真实值不可信（标记 inferred）。
            "rg_fsck_error_flags": _u32(raw, 68),
            "rg_fsck_error_flags_source": "rg_reserved[0:4]（推断，内核无此字段）",
        }

    def _rgrp_at(self, block):
        if self.nblocks and block >= self.nblocks:
            return None
        try:
            raw = self._read(block * self.bsize, RGRP_SIZE)
        except Gfs2Error:
            return None
        rg = self._parse_rgrp(raw, block)
        if rg is not None:
            rg["offset"] = block * self.bsize
        return rg

    def rgrps(self, max_scan=65536):
        """资源组头列表。

        定位策略（按优先级）：
          0) **rindex 文件**（master/rindex 扁平数组）—— 权威来源。命中即
             按 ``ri_addr`` 逐条取 rgrp 头，不再扫描。见 ``rindex()``。
          1) 从块 0 起顺序找 mh_type==RG 的块；
          2) 命中后按 rg_skip 跳到下一个组；rg_skip 不可用时用
             rg_data0+rg_data 推定下一组起点；
          3) 跳转失败则继续顺序扫描，累计扫描上限 max_scan 块。
        最后一个 dict 带 "scan_truncated" 标记（若触及上限）。
        每个 dict 的 "source" 标明来自 "rindex" 还是 "scan"。
        """
        if self._rgrps is not None:
            return [dict(r) for r in self._rgrps]

        from_index = self.rgrps_from_rindex()
        if from_index:
            self._rgrps = from_index
            return [dict(r) for r in from_index]

        out = []
        seen = set()
        blk = 0
        scanned = 0
        truncated = False
        limit = self.nblocks or 0
        while limit and blk < limit:
            rg = None
            while blk < limit and scanned < max_scan:
                scanned += 1
                rg = self._rgrp_at(blk)
                if rg is not None:
                    break
                blk += 1
            if rg is None:
                truncated = scanned >= max_scan
                break
            if rg["block"] in seen:
                blk += 1
                continue
            seen.add(rg["block"])
            span = rg["rg_skip"]
            if not span and rg["rg_data0"] and rg["rg_data"]:
                end = rg["rg_data0"] + rg["rg_data"]
                if end > rg["block"]:
                    span = end - rg["block"]
            rg["rg_blocks"] = span
            rg["source"] = "scan"
            out.append(rg)
            blk = rg["block"] + (span if span else 1)
        if out:
            out[-1]["scan_truncated"] = bool(truncated)
        self._rgrps = out
        return [dict(r) for r in out]

    def bitmap_bytes(self, rg):
        """读资源组位图原始字节（rg_bitbytes 字节，紧跟 rg 头块之后）。"""
        n = rg["rg_bitbytes"]
        if n <= 0:
            return b""
        start = (rg["block"] + 1) * self.bsize
        if self.size and start + n > self.size:
            n = max(0, self.size - start)
        if n <= 0:
            return b""
        return self._read(start, n)

    def rg_of_block(self, block):
        """块 -> 所属资源组（rindex 不可用时的反推，标记 inferred）。

        优先在已枚举的 rgrp 区间里找；否则按「第一个 rgrp 的 rg_blocks」
        估算组号：index = block // rg_blocks。
        """
        rgs = self.rgrps()
        for rg in rgs:
            span = rg.get("rg_blocks") or 0
            if span and rg["block"] <= block < rg["block"] + span:
                return {"rgrp": rg["block"], "index": rgs.index(rg),
                        "span": span, "method": "range"}
        if rgs:
            base = rgs[0]["block"]
            span = rgs[0].get("rg_blocks") or 0
            if span and block >= base:
                idx = (block - base) // span
                return {"rgrp": base + idx * span, "index": idx,
                        "span": span, "method": "inferred_div"}
        return None

    # ---------------- L3 inode ----------------

    def inode(self, block):
        block = int(block)
        if block in self._inodes:
            return self._inodes[block]
        off = block * self.bsize
        n = self.bsize
        if self.size:
            avail = self.size - off
            if avail <= 0:
                raise TruncatedError("块 %d 超出镜像范围（%d 块）"
                                     % (block, self.nblocks))
            n = min(n, avail)
        raw = self._read(off, n)
        di = Dinode(self, block, raw)
        self._inodes[block] = di
        return di

    def inline_extents(self, di):
        """解析 di_data[] 里的内联 extent（height==0）。"""
        out = []
        pos = DINODE_SIZE
        end = len(di.raw)
        while pos + EXTENT_SIZE <= end:
            addr = _u64(di.raw, pos)
            ln = _u32(di.raw, pos + 8)
            if addr == 0 and ln == 0:
                break
            if ln:
                out.append((addr, ln))
            pos += EXTENT_SIZE
        return out

    # ---------------- L4 目录 ----------------

    def _dir_read(self, di, off, size):
        """按目录「文件」偏移读数据。

        stuffed -> dinode 块内 232 起；
        非 stuffed -> 每块载荷从 +24 起，块容量 jbsize = bsize-24
        （内核 gfs2_dir_read_data 的 JD 分支）。
        """
        if di.stuffed:
            raw = self._read(di.block * self.bsize, self.bsize)
            start = DINODE_SIZE + off
            seg = raw[start:start + size]
            if len(seg) < size:
                raise TruncatedError(
                    "目录 inode 块 %d 内联数据不足（要 %d 字节，得 %d）"
                    % (di.block, size, len(seg)))
            return seg
        out = bytearray()
        left = size
        cur = off
        while left > 0:
            lblock = cur // self.jbsize
            within = cur % self.jbsize
            dblk = self._bmap(di, lblock)
            if not dblk:
                out.extend(b"\0" * left)
                break
            raw = self._read(dblk * self.bsize, self.bsize)
            take = min(left, self.jbsize - within)
            out.extend(raw[META_HDR_SIZE + within:META_HDR_SIZE + within + take])
            left -= take
            cur += take
        return bytes(out)

    @staticmethod
    def _parse_dirents(raw, start, block):
        out = []
        pos = start
        end = len(raw)
        while pos + DIRENT_HDR_SIZE <= end:
            rec_len = _u16(raw, pos + 20)
            name_len = _u16(raw, pos + 22)
            if rec_len < DIRENT_HDR_SIZE or (rec_len % 8) or pos + rec_len > end:
                break
            if name_len > rec_len - DIRENT_HDR_SIZE or name_len > DIRENT_MAX_NAME:
                break
            addr = _u64(raw, pos + 8)
            if addr:
                name_raw = raw[pos + DIRENT_HDR_SIZE:
                               pos + DIRENT_HDR_SIZE + name_len]
                out.append(DirEntry(
                    name_raw.decode("utf-8", "replace"), name_raw,
                    _u64(raw, pos), addr, _u32(raw, pos + 16),
                    _u16(raw, pos + 24), block, pos))
            pos += rec_len
        return out

    def _collect_leaf(self, di, blk, level, out, seen):
        if blk in seen:
            return
        seen.add(blk)
        if self.nblocks and blk >= self.nblocks:
            raise Gfs2Error("目录块 %d 超出镜像范围（%d 块）"
                            % (blk, self.nblocks))
        raw = self._read(blk * self.bsize, self.bsize)
        magic = _u32(raw, 0)
        mtype = _u32(raw, 4)
        if magic != GFS2_MAGIC:
            raise Gfs2Error("目录块 %d 缺 magic（0x%08X）" % (blk, magic))
        if mtype == MT_LF:
            out.extend(self._parse_dirents(raw, LEAF_HDR_SIZE, blk))
            nxt = _u64(raw, 32)          # lf_next：溢出叶子链
            if nxt:
                self._collect_leaf(di, nxt, level, out, seen)
            return
        if mtype == MT_IN and level > 0:
            for j in range(self.inptrs):
                nxt = _u64(raw, META_HDR_SIZE + j * 8)
                if nxt:
                    self._collect_leaf(di, nxt, level - 1, out, seen)
            return
        raise Gfs2Error(
            "目录块 %d 的 mh_type=%d（%s）无法按 exhash 解析（剩余层数 %d）"
            % (blk, mtype, MT_NAME.get(mtype, "?"), level))

    def _dir_entries_exhash(self, di):
        """遍历 EXHASH 目录的全部桶 -> list[DirEntry]。

        遍历策略对照 ``dir_e_read()``：
          * 桶数 ``hsize = BIT(di_depth)``，桶 i 指向叶子 ``table[i]``；
          * 读到叶子后按 ``lf_depth`` 算该叶子覆盖的桶跨度
            ``len = BIT(di_depth - lf_depth)``，于是
            ``index = (index & ~(len - 1)) + len`` 跳过重复桶；
          * 叶子自身再沿 ``lf_next`` 展开溢出链（``gfs2_dir_read_leaf``）。
        这里额外用 ``seen`` 去重，因为畸形镜像里两个桶可能指向同一叶子。

        哈希表本身经 ``_dir_read`` 读取 —— 表可跨多个 JD 块，其定位依赖
        ``_bmap``。**修正前 ``_bmap`` 的层下标算错，导致表的后段被当成空洞**，
        大目录因此静默漏条目（不抛错）。修正后覆盖完整；实测数字见模块
        docstring。
        """
        if di.depth <= 0 or di.depth > DIR_MAX_DEPTH:
            raise Gfs2Error("目录 inode 块 %d 的 di_depth=%d 不合法（1..%d）"
                            % (di.block, di.depth, DIR_MAX_DEPTH))
        hsize = 1 << di.depth
        table = self._dir_read(di, 0, hsize * 8)
        out = []
        seen = set()
        idx = 0
        while idx < hsize:
            blk = _u64(table, idx * 8)
            step = 1
            if blk:
                # 只"偷看" lf_depth 用来算桶跨度；去重交给 _collect_leaf，
                # 不能在这里先 seen.add(blk)，否则 _collect_leaf 会直接返回。
                try:
                    raw = self._read(blk * self.bsize, self.bsize)
                    if _u32(raw, 0) == GFS2_MAGIC and _u32(raw, 4) == MT_LF:
                        lf_depth = _u16(raw, 24)
                        if 0 <= lf_depth <= di.depth:
                            step = 1 << (di.depth - lf_depth)
                except Gfs2Error:
                    step = 1
                self._collect_leaf(di, blk, di.depth - 1, out, seen)
            idx += max(step, 1)
        return out

    def listdir(self, block=None, skip_dot=False):
        """列出目录项。block 省略时用 sb_root_dir。"""
        if block is None:
            block = self.root_block
        di = self.inode(block) if not isinstance(block, Dinode) else block
        if not di.is_dir:
            raise Gfs2Error("块 %d 不是目录（mode=0o%o %s）"
                            % (di.block, di.mode, di.type_name))
        if di.exhash:
            ents = self._dir_entries_exhash(di)
        else:
            if di.size > 0x7FFFFFFF:
                raise Gfs2Error("目录 inode 块 %d 的 di_size=%d 异常"
                                % (di.block, di.size))
            raw = self._read(di.block * self.bsize, self.bsize)
            ents = self._parse_dirents(raw, DINODE_SIZE, di.block)
        if skip_dot:
            ents = [e for e in ents if e.name not in (".", "..")]
        return ents

    def readdir(self, block=None):
        return self.listdir(block)

    # ---------------- L5 读文件 ----------------

    def _bmap(self, di, lblock):
        """逻辑块 -> 物理块；0 表示空洞。

        逐层下降算法对照 ``fs/gfs2/bmap.c::find_metapath()``：从最底层开始
        ``mp_list[i-1] = lblock % inptrs``，最后 ``mp_list[0] = lblock % diptrs``。
        也就是说**顶层（dinode 的指针表）用 diptrs，其余各层用 inptrs，且每一层
        都必须取模**。

        修正前这里写成 ``idx = lblock // inptrs ** (level - 1)`` 且没有取模：
        降到最底层（level==1）时 ``idx`` 直接等于 ``lblock``，只要
        ``lblock >= inptrs`` 就 ``idx >= cnt`` 返回 0（当空洞），于是只有前
        ``inptrs`` 个逻辑块能被读到。EXHASH 目录的哈希表正是按逻辑块读的，
        因此大目录会静默漏条目 —— 见模块 docstring 的实测数字。
        """
        height = di.height
        if height <= 0:
            return di.block
        if height > MAX_META_HEIGHT:
            raise Gfs2Error("块 %d 的 di_height=%d 超过上限 %d"
                            % (di.block, height, MAX_META_HEIGHT))
        # 逐层算下标（自底向上），mp_list[0] 为顶层
        idxs = []
        rem = lblock
        for _level in range(1, height):
            idxs.append(rem % self.inptrs)
            rem //= self.inptrs
        idxs.append(rem % self.diptrs)
        idxs.reverse()

        cur = di.block
        for level in range(height, 0, -1):
            base = DINODE_SIZE if level == height else META_HDR_SIZE
            raw = self._read(cur * self.bsize, self.bsize)
            if _u32(raw, 0) != GFS2_MAGIC:
                raise Gfs2Error("元树块 %d 缺 magic" % cur)
            idx = idxs[height - level]
            cur = _u64(raw, base + idx * 8)
            if cur == 0:
                return 0
            if self.nblocks and cur >= self.nblocks:
                raise Gfs2Error("元树指针指向越界块 %d（%d 块）"
                                % (cur, self.nblocks))
        return cur

    def _extent_map(self, di):
        """height==0 的 extent 列表展开成 {lblock: pblock}。"""
        m = {}
        l = 0
        for addr, ln in self.inline_extents(di):
            if addr == 0 or ln == 0:
                continue
            for i in range(ln):
                m[l] = addr + i
                l += 1
        return m

    def _as_inode(self, inode):
        if isinstance(inode, Dinode):
            return inode
        if isinstance(inode, int):
            return self.inode(inode)
        if isinstance(inode, str):
            return self.lookup_path(inode)
        raise Gfs2Error("无法把 %r 当作 inode" % (inode,))

    def read_file(self, inode, size=None, offset=0):
        """读普通文件内容。

        inode 可为块号 / Dinode / 路径字符串。
        height==0 用内联 extent；height>0 用元树（推断实现）。
        """
        di = self._as_inode(inode)
        if di.is_dir:
            raise Gfs2Error("块 %d 是目录，不是普通文件" % di.block)
        total = di.size
        if offset:
            offset = int(offset)
        else:
            offset = 0
        want = total - offset if size is None else min(size, total - offset)
        if want <= 0:
            return b""
        if di.height == 0:
            emap = self._extent_map(di)
        else:
            emap = None
        out = bytearray()
        first = offset // self.bsize
        last = (offset + want - 1) // self.bsize
        for lb in range(first, last + 1):
            if emap is not None:
                dblk = emap.get(lb, 0)
            else:
                dblk = self._bmap(di, lb)
            if dblk:
                out.extend(self._read(dblk * self.bsize, self.bsize))
            else:
                out.extend(b"\0" * self.bsize)
        start_in = offset % self.bsize
        return bytes(out[start_in:start_in + want])

    # ---------------- L6 符号链接 ----------------

    def symlink_kind(self, inode):
        """符号链接目标的存放方式判定 -> ('stuffed'|'block', 说明)。

        判定依据（对照 ``fs/gfs2/inode.h::gfs2_is_stuffed`` 与
        ``fs/gfs2/inode.c::gfs2_get_link`` / ``gfs2_symlink``）：

          内核里 ``gfs2_is_stuffed(ip) == !ip->i_height``，**只看 di_height**。
          但本模块作为取证只读解析器，还必须容忍畸形/伪造镜像，所以再叠加
          ``di_size <= bsize - 232``（``gfs2_max_stuffed_size``）与
          ``!GFS2_DIF_JDATA`` 两条校验；任一不满足就退回元树路径。

        真实 GFS2 上 symlink 一定是 stuffed：``gfs2_symlink()`` 直接拒绝
        ``size >= gfs2_max_stuffed_size()`` 的目标，且 ``init_dinode()`` 用
        ``memcpy(dibh->b_data + sizeof(struct gfs2_dinode), symname, size)``
        把目标串内联写入 dinode 块。所以 'block' 分支是防御性代码，
        正常镜像不会走到。
        """
        di = self._as_inode(inode)
        if not di.is_symlink:
            raise Gfs2Error("块 %d 不是符号链接（mode=0o%o %s）"
                            % (di.block, di.mode, di.type_name))
        cap = self.bsize - DINODE_SIZE
        if di.size > cap:
            # 目标超过一个 fs 块：即使 height==0 也读不全（dinode 块装不下），
            # 按元树处理更安全。
            return "block", ("di_size=%d > 单块容量 %d，目标跨块"
                             % (di.size, cap))
        if di.height == 0 and not di.jdata:
            return "stuffed", ("di_height==0 且 di_size=%d <= %d，目标内联在 "
                               "dinode 块 +%d" % (di.size, cap, DINODE_SIZE))
        return "block", ("di_height=%d di_size=%d（stuffed 容量 %d），目标走"
                         "数据块/元树" % (di.height, di.size, cap))

    def readlink(self, inode):
        """读符号链接目标，返回 str。

        inode 可为块号 / Dinode / 路径字符串（与 read_file 一致）。
        按 ``di_size`` 截取，与 ``gfs2_get_link()`` 的
        ``memcpy(buf, dibh->b_data + sizeof(struct gfs2_dinode), size)`` 等价。
        """
        di = self._as_inode(inode)
        kind, _why = self.symlink_kind(di)
        if di.size == 0:
            # 内核此处直接判 consist（EIO），这里退化为空串更利于取证
            return ""
        if kind == "stuffed":
            raw = self._read(di.block * self.bsize, self.bsize)
            seg = raw[DINODE_SIZE:DINODE_SIZE + di.size]
            if len(seg) < di.size:
                raise TruncatedError(
                    "符号链接 inode 块 %d 内联目标不足（要 %d 字节，得 %d）"
                    % (di.block, di.size, len(seg)))
        else:
            seg = self.read_file(di, size=di.size)
        return seg.decode("utf-8", "replace")

    # ---------------- 哈希表块链 / rindex 枚举 ----------------

    def exhash_scan(self, inode):
        """枚举 EXHASH 目录哈希表占用的物理块 -> dict。

        哈希表是**平坦**的 ``__be64[1 << di_depth]``，共
        ``(8 << di_depth)`` 字节，可跨多个 JD 数据块（``gfs2_dir_read_data``
        按 ``sd_jbsize`` 步进）。本函数返回：

          blocks   物理块号列表（逻辑顺序）
          lblocks  对应的逻辑块号
          bytes    表字节数 = 8 << di_depth
          nblocks  表占用的块数
          stuffed  表是否内联在 dinode 块内（di_height == 0）
          buckets  桶数 = 1 << di_depth
          leaves   桶指向的叶子块号（去重前，按桶序）
          depth / di_size / size_ok

        ``size_ok`` 对照 ``gfs2_dir_get_hash_table()``：
        ``hsize*8 != i_size`` 时内核判 consist，这里如实标出而不抛错。
        """
        di = self._as_inode(inode)
        if not di.exhash:
            raise Gfs2Error("块 %d 无 GFS2_DIF_EXHASH（di_flags=0x%08X），"
                            "不是 EXHASH 目录" % (di.block, di.flags))
        if di.depth <= 0 or di.depth > DIR_MAX_DEPTH:
            raise Gfs2Error("目录 inode 块 %d 的 di_depth=%d 不合法（1..%d）"
                            % (di.block, di.depth, DIR_MAX_DEPTH))
        buckets = 1 << di.depth
        nbytes = buckets * 8
        stuffed = (di.height == 0)
        if stuffed:
            lblocks = [0]
            nblocks = 1
        else:
            nblocks = (nbytes + self.jbsize - 1) // self.jbsize
            lblocks = list(range(nblocks))
        blocks = []
        holes = []
        for lb in lblocks:
            if stuffed:
                pb = di.block
            else:
                pb = self._bmap(di, lb)
            if pb:
                blocks.append(pb)
            else:
                holes.append(lb)
        table = self._dir_read(di, 0, nbytes)
        leaves = []
        seen = set()
        for i in range(buckets):
            blk = _u64(table, i * 8)
            if blk and blk not in seen:
                seen.add(blk)
                leaves.append(blk)
        return {
            "inode": di.block, "depth": di.depth, "buckets": buckets,
            "bytes": nbytes, "nblocks": nblocks, "stuffed": stuffed,
            "blocks": blocks, "lblocks": lblocks, "holes": holes,
            "di_size": di.size, "size_ok": (nbytes == di.size),
            "leaves": leaves, "leaf_count": len(leaves),
        }

    def rindex_scan(self, ino):
        """枚举目录哈希表链上的所有块地址 -> list[int]。

        ino 可为块号 / Dinode / 路径。

        **命名说明（防止把两件事混为一谈）**：GFS2 的 EXHASH 哈希表**没有**
        "rindex 链"这种结构 —— 表是平坦的 ``__be64[1 << di_depth]``，扩容靠
        ``dir_double_exhash()`` 整表翻倍重写，到 ``GFS2_DIR_MAX_DEPTH=17``
        后改用叶子 ``lf_next`` 链。本函数返回的是**哈希表自身跨块时占用的
        物理块序列**（di_height>0 时经元树定位），也就是"要读全整张表需要
        访问哪些块"。名字沿用调用方习惯，语义以本 docstring 为准。

        想拿叶子块用 ``exhash_scan()['leaves']``；想拿资源组索引条目用
        ``rindex()``。
        """
        info = self.exhash_scan(ino)
        return list(info["blocks"])

    def leaf_chain(self, inode):
        """沿 ``lf_next`` 展开某个叶子所在整条溢出链 -> list[int]。

        对照 ``dir_new_leaf()``：表扩到最大深度后新叶子用 ``lf_next`` 串链，
        ``lf_dist`` 记链上位置（1=直接挂表，2=一层间接…）。带环检测。
        """
        di = self._as_inode(inode)
        info = self.exhash_scan(di)
        if not info["leaves"]:
            return []
        start = info["leaves"][0]
        out = []
        seen = set()
        cur = start
        while cur and cur not in seen:
            if self.nblocks and cur >= self.nblocks:
                raise Gfs2Error("叶子链块 %d 越界（%d 块）" % (cur, self.nblocks))
            seen.add(cur)
            out.append(cur)
            raw = self._read(cur * self.bsize, self.bsize)
            if _u32(raw, 0) != GFS2_MAGIC:
                raise Gfs2Error("叶子块 %d 缺 magic" % cur)
            if _u32(raw, 4) != MT_LF:
                raise Gfs2Error("叶子块 %d 的 mh_type=%d（%s），不是 leaf"
                                % (cur, _u32(raw, 4),
                                   MT_NAME.get(_u32(raw, 4), "?")))
            cur = _u64(raw, 32)      # lf_next
        return out

    # ---------------- 资源组索引文件（真 rindex）----------------

    def _rindex_inode(self):
        """定位 master 目录下的 ``rindex`` 文件 -> Dinode 或 None。

        对照 ``init_inodes()``：``gfs2_lookup_meta(master, "rindex")``。
        master 目录号来自 sb_master_dir.no_addr；为 0 时视为没有 master 目录。
        """
        if not self.master_block:
            return None
        try:
            master = self.inode(self.master_block)
        except Gfs2Error:
            return None
        if not master.is_dir:
            return None
        try:
            ents = self.listdir(master)
        except Gfs2Error:
            return None
        for e in ents:
            if e.name == "rindex" and e.addr:
                try:
                    return self.inode(e.addr)
                except Gfs2Error:
                    return None
        return None

    def rindex(self):
        """解析资源组索引文件 -> dict。

        布局依据（``gfs2_ondisk.h::struct gfs2_rindex``，sizeof 96）：
          0  ri_addr     __be64  资源组头块地址
          8  ri_length   __be32  资源组头长度（以 fs 块计）
         12  __pad       __u32   保留
         16 ri_data0    __be64  首个数据块地址
         24 ri_data     __be32  资源组内数据块数
         28 ri_bitbytes __be32  位图字节数
         32 ri_reserved __u8[64]

        文件是这些结构的**扁平数组**，从偏移 0 起，无 meta header；
        内核 ``read_rindex_entry()`` 用 ``sd_rgrps * 96`` 顺序读。

        返回 {"found", "inode", "size", "count", "entries", "reason"}。
        ``entries[i]["index"]`` 即内核语义里的 rgrp 序号。
        """
        if getattr(self, "_rindex_cache", None) is not None:
            return dict(self._rindex_cache)
        out = {"found": False, "inode": None, "size": 0, "count": 0,
               "entries": [], "reason": None}
        di = self._rindex_inode()
        if di is None:
            out["reason"] = ("master 目录（块 %s）下无 rindex 条目，"
                             "回退到 rg_skip/顺序扫描定位资源组"
                             % (self.master_block or "无"))
            self._rindex_cache = out
            return dict(out)
        if not di.is_file:
            out["reason"] = ("rindex 块 %d 的类型是 %s，不是普通文件"
                             % (di.block, di.type_name))
            self._rindex_cache = out
            return dict(out)
        out["found"] = True
        out["inode"] = di.block
        out["size"] = di.size
        count = di.size // RINDEX_SIZE
        raw = self.read_file(di, size=count * RINDEX_SIZE)
        entries = []
        for i in range(count):
            base = i * RINDEX_SIZE
            entries.append({
                "index": i,
                "ri_addr": _u64(raw, base),
                "ri_length": _u32(raw, base + 8),
                "ri_data0": _u64(raw, base + 16),
                "ri_data": _u32(raw, base + 24),
                "ri_bitbytes": _u32(raw, base + 28),
            })
        out["count"] = count
        out["entries"] = entries
        if di.size % RINDEX_SIZE:
            out["reason"] = ("di_size=%d 不是 %d 的整数倍，尾部 %d 字节被忽略"
                             % (di.size, RINDEX_SIZE, di.size % RINDEX_SIZE))
        self._rindex_cache = out
        return dict(out)

    def rgrps_from_rindex(self):
        """用 rindex 文件构造资源组表（权威来源）-> list[dict]。

        只有当**至少一个** rgrp 头能被 ``_parse_rgrp`` 认出来时才采用 rindex；
        否则返回空表，让 ``rgrps()`` 退回 rg_skip/顺序扫描 —— 避免 rindex 被
        伪造/损坏时反而把整个资源组表带偏。
        """
        info = self.rindex()
        if not info["found"] or not info["count"]:
            return []
        out = []
        any_header = False
        for e in info["entries"]:
            rg = self._rgrp_at(e["ri_addr"])
            item = dict(e)
            if rg is not None:
                item.update({k: v for k, v in rg.items()
                             if k not in ("block", "rg_blocks")})
                item["header_ok"] = True
                any_header = True
            else:
                item["header_ok"] = False
            span = 0
            if e["ri_data0"] and e["ri_data"]:
                end = e["ri_data0"] + e["ri_data"]
                if end > e["ri_addr"]:
                    span = end - e["ri_addr"]
            item["block"] = e["ri_addr"]
            item["rg_blocks"] = span
            item["source"] = "rindex"
            out.append(item)
        if not any_header:
            return []
        return out

    # ---------------- 遍历 ----------------

    def walk(self, block=None, _prefix=""):
        """深度优先遍历，yield (路径, Dinode)。含循环保护。"""
        if block is None:
            block = self.root_block
        seen = set()
        stack = [(_prefix or "/", block)]
        while stack:
            path, blk = stack.pop()
            if blk in seen:
                continue
            seen.add(blk)
            try:
                di = self.inode(blk)
            except Gfs2Error:
                continue
            yield path, di
            if not di.is_dir:
                continue
            try:
                ents = self.listdir(di)
            except Gfs2Error:
                continue
            kids = [e for e in ents if e.name not in (".", "..")]
            for e in reversed(kids):
                p = (path.rstrip("/") + "/" + e.name) if path != "/" \
                    else "/" + e.name
                stack.append((p, e.addr))

    def lookup_path(self, path):
        """按路径取 Dinode。'/' 开头或不开头都行。"""
        if isinstance(path, Dinode):
            return path
        parts = [p for p in str(path).replace("\\", "/").split("/") if p]
        cur = self.root_block
        for part in parts:
            if part == ".":
                continue
            ents = {e.name: e for e in self.listdir(cur)}
            if part == "..":
                ent = ents.get("..")
                if ent is None:
                    raise Gfs2Error("路径 %r：目录块 %d 无 '..'" % (path, cur))
                cur = ent.addr
                continue
            ent = ents.get(part)
            if ent is None:
                raise Gfs2Error("路径 %r 不存在：块 %d 中无 %r"
                                % (path, cur, part))
            cur = ent.addr
        return self.inode(cur)

    def find(self, pattern):
        """按正则匹配遍历路径，yield (路径, Dinode)。"""
        rx = re.compile(pattern)
        out = []
        for path, di in self.walk():
            if rx.search(path):
                out.append((path, di))
        return out

    def readlink_path(self, path):
        """按路径读符号链接目标（readlink 的便捷包装）。"""
        return self.readlink(self.lookup_path(path))

    def symlinks(self, block=None):
        """遍历整棵树，返回全部符号链接 -> list[(路径, 目标, 判定)]。"""
        out = []
        for path, di in self.walk(block):
            if not di.is_symlink:
                continue
            kind, _why = self.symlink_kind(di)
            try:
                target = self.readlink(di)
            except Gfs2Error as exc:
                target = "<读取失败：%s>" % exc
            out.append((path, target, kind))
        return out


# ---------------------------------------------------------------- 入口


def probe(sub):
    """命中返回 dict，否则返回 None。"""
    try:
        fs = Gfs2(sub)
    except Exception:
        return None
    info = fs.info()
    return {
        "ok": True,
        "type": "gfs2",
        "sb_offset": info["sb_offset"],
        "sb_source": info["sb_source"],
        "bsize": info["bsize"],
        "fs_format": info["fs_format"],
        "locktable": info["locktable"],
        "uuid": info["uuid"],
        "root_dir": info["root_dir"],
    }


def open_fs(sub):
    return Gfs2(sub)


# ---------------------------------------------------------------- 自检

def _mh(mtype, mformat):
    return struct.pack(">IIQII", GFS2_MAGIC, mtype, 0, mformat, 0)


def _sb_bytes(bsize=4096, bshift=12, root=18, master=18,
              lockproto=b"lock_nolock", locktable=b"mycluster:testvol",
              uuid=bytes(range(16))):
    b = bytearray(SB_SIZE)
    b[0:META_HDR_SIZE] = _mh(MT_SB, FMT_SB)
    struct.pack_into(">I", b, 24, FMT_FS)
    struct.pack_into(">I", b, 28, FMT_MULTI)
    struct.pack_into(">I", b, 36, bsize)
    struct.pack_into(">I", b, 40, bshift)
    struct.pack_into(">QQ", b, 48, 0, master)      # sb_master_dir
    struct.pack_into(">QQ", b, 80, 0, root)        # sb_root_dir
    b[96:96 + 64] = lockproto.ljust(64, b"\0")
    b[160:160 + 64] = locktable.ljust(64, b"\0")
    b[256:272] = uuid
    return bytes(b)


def _dinode_bytes(block, formal, mode, size=0, height=0, depth=0, entries=0,
                  flags=0, nlink=1, payload_format=FMT_DI, eattr=0,
                  atime=1000, mtime=2000, ctime=3000, extra=0):
    b = bytearray(DINODE_SIZE + extra)
    b[0:META_HDR_SIZE] = _mh(MT_DI, FMT_DI)
    struct.pack_into(">QQ", b, 24, formal, block)
    struct.pack_into(">III", b, 40, mode, 0, 0)        # mode uid gid
    struct.pack_into(">I", b, 52, nlink)
    struct.pack_into(">Q", b, 56, size)
    struct.pack_into(">Q", b, 64, 1)                   # di_blocks
    struct.pack_into(">QQQ", b, 72, atime, mtime, ctime)
    struct.pack_into(">II", b, 96, 0, 0)               # major minor
    struct.pack_into(">I", b, 128, flags)
    struct.pack_into(">I", b, 132, payload_format)
    struct.pack_into(">H", b, 138, height)
    struct.pack_into(">H", b, 146, depth)
    struct.pack_into(">I", b, 148, entries)
    struct.pack_into(">Q", b, 168, eattr)
    return b


def _dirent_bytes(name, formal, addr, dtype, de_hash=0):
    n = len(name)
    total = (DIRENT_HDR_SIZE + n + 7) & ~7
    b = bytearray(total)
    struct.pack_into(">QQIHHHH", b, 0, formal, addr, de_hash, total, n, dtype, 0)
    b[DIRENT_HDR_SIZE:DIRENT_HDR_SIZE + n] = name
    return bytes(b)


class _MemSub(object):
    """最小 sub：read(offset, size) + size。"""

    def __init__(self, data):
        self.data = bytes(data)
        self.size = len(self.data)

    def read(self, off, n):
        off = int(off)
        n = int(n)
        if off < 0 or n < 0:
            raise ValueError("bad read %d %d" % (off, n))
        return self.data[off:off + n]


BSZ = 4096
DEV = 0x100000                 # 1 MiB = 256 块；末尾 64 KiB 留给备份超级块
HELLO = b"Hello, GFS2!\n"
CN_TEXT = "你好，GFS2 世界\n".encode("utf-8")
DEEP_TEXT = "哈希叶子里的文件\n".encode("utf-8")
# 符号链接目标：stuffed 内联（真实 GFS2 只有这一种）
LINK_TARGET = b"/hello.txt"
LINK_TARGET_CN = "../中文.txt"
# 畸形镜像里才可能出现的「块式」symlink 目标（超过 stuffed 容量）
LINK_LONG = b"/" + b"L" * 300

# rindex 文件 / 第二个资源组 / 跨块 EXHASH 目录的固定布局
# 注意：备份超级块位于 DEV - SB_OFFSET = 块 240，以下布局必须全部 < 240
RINDEX_BLK = 30                # rindex 文件的 dinode
RINDEX_DATA = 35               # rindex 文件的数据块（扁平 gfs2_rindex 数组）
RG2_BLK = 40
BIGDIR_BLK = 64
BIGDIR_IND_A = 65
BIGDIR_IND_B = 66
BIGDIR_DATA0 = 70              # 9 个 JD 数据块：70..78
BIGDIR_LEAF0 = 100             # 16 个叶子：100..115
BIGDIR_DEPTH = 9               # 512 桶 = 4096 B 表 > jbsize(4072) -> 跨 2 块
BIGDIR_NLEAF = 16              # 桶 i -> 叶子 BIGDIR_LEAF0 + (i % 16)
SYM_STUFFED_BLK = 31
SYM_BLOCK_BLK = 32
SYM_BLOCK_DATA = 33


def _build_image():
    """超级块(+备份) / rgrp / 根目录(stuffed) / hello.txt(内联 extent)
    / docs(EXHASH 深度 8，叶子直接挂桶) / 中文.txt"""
    img = bytearray(DEV)

    def put(off, data):
        img[off:off + len(data)] = data

    def put_blk(blk, off, data):
        put(blk * BSZ + off, data)

    sb = _sb_bytes(root=18, master=18)
    put(SB_OFFSET, sb)
    put(DEV - SB_OFFSET, sb)                       # 末尾镜像

    # 17: 资源组头
    rg = bytearray(RGRP_SIZE)
    rg[0:META_HDR_SIZE] = _mh(MT_RG, FMT_RG)
    struct.pack_into(">IIII", rg, 24, 0, 1000, 5, 0)   # flags free dinodes skip
    struct.pack_into(">Q", rg, 40, 0x11)               # igeneration
    struct.pack_into(">Q", rg, 48, 25)                 # data0
    struct.pack_into(">III", rg, 56, 4000, 1000, 0)    # data bitbytes crc
    put_blk(17, 0, bytes(rg))

    # 18: 根目录 dinode（线性/stuffed）
    names = [
        (b".", 0, 18, DT_DIR),
        (b"..", 0, 18, DT_DIR),
        (b"hello.txt", 1, 19, DT_REG),
        ("中文.txt".encode("utf-8"), 2, 23, DT_REG),
        (b"docs", 3, 21, DT_DIR),
        (b"link_stuffed", 7, SYM_STUFFED_BLK, DT_LNK),
        (b"link_block", 8, SYM_BLOCK_BLK, DT_LNK),
        (b"link_cn", 9, 34, DT_LNK),
        (b"bigdir", 10, BIGDIR_BLK, DT_DIR),
        (b"rindex", 11, RINDEX_BLK, DT_REG),
    ]
    body = b"".join(_dirent_bytes(n, f, a, t) for n, f, a, t in names)
    root = _dinode_bytes(18, 2, S_IFDIR | 0o755, size=len(body),
                         entries=len(names), depth=0, flags=DIF_SYSTEM)
    put_blk(18, 0, bytes(root) + body)

    # 19: hello.txt dinode + 20: 数据块（内联 extent: addr=20 len=1）
    hello = _dinode_bytes(19, 1, S_IFREG | 0o644, size=len(HELLO), extra=16)
    struct.pack_into(">QI", hello, DINODE_SIZE, 20, 1)
    put_blk(19, 0, bytes(hello))
    put_blk(20, 0, HELLO)

    # 21: docs（EXHASH depth=8，哈希表内联；桶 0 直指叶子块 22）
    hsize = 1 << 8
    table = bytearray(hsize * 8)
    struct.pack_into(">Q", table, 0, 22)
    docs = _dinode_bytes(21, 3, S_IFDIR | 0o755, size=len(table), depth=8,
                         entries=3, flags=DIF_EXHASH)
    put_blk(21, 0, bytes(docs) + bytes(table))

    # 22: 叶子块（lf_depth=8，覆盖全部桶）
    leaf = bytearray(BSZ)
    leaf[0:META_HDR_SIZE] = _mh(MT_LF, FMT_LF)
    struct.pack_into(">HHI", leaf, 24, 8, 3, FMT_DE)   # depth, entries, format
    struct.pack_into(">Q", leaf, 32, 0)                # lf_next
    dents = b"".join([
        _dirent_bytes(b".", 3, 21, DT_DIR),
        _dirent_bytes(b"..", 2, 18, DT_DIR),
        _dirent_bytes("深.txt".encode("utf-8"), 4, 25, DT_REG),
    ])
    leaf[LEAF_HDR_SIZE:LEAF_HDR_SIZE + len(dents)] = dents
    put_blk(22, 0, bytes(leaf))

    # 23: 中文.txt dinode + 24: 数据块
    cn = _dinode_bytes(23, 4, S_IFREG | 0o644, size=len(CN_TEXT), extra=16)
    struct.pack_into(">QI", cn, DINODE_SIZE, 24, 1)
    put_blk(23, 0, bytes(cn))
    put_blk(24, 0, CN_TEXT)

    # 25: 深.txt dinode + 26: 数据块（独立 inode，避免与 23 复用）
    deep = _dinode_bytes(25, 5, S_IFREG | 0o600, size=len(DEEP_TEXT), extra=16)
    struct.pack_into(">QI", deep, DINODE_SIZE, 26, 1)
    put_blk(25, 0, bytes(deep))
    put_blk(26, 0, DEEP_TEXT)

    # 27: big.bin（height=1 元树）-> 28,29 两个数据块
    d1 = b"A" * BSZ
    d2 = b"B" * 1000
    big = _dinode_bytes(27, 6, S_IFREG | 0o644, size=len(d1) + len(d2),
                        height=1, extra=16)
    struct.pack_into(">QQ", big, DINODE_SIZE, 28, 29)
    put_blk(27, 0, bytes(big))
    put_blk(28, 0, d1)
    put_blk(29, 0, d2)

    # 30: rindex 文件 dinode；35: 其数据块（扁平 gfs2_rindex 数组）
    #     两条：本镜像的 rgrp(17) 与一个虚构的第二组(RG2_BLK)
    ri = bytearray(RINDEX_SIZE * 2)
    # 条目 0: ri_addr=17 ri_length=1 ri_data0=25 ri_data=4000 ri_bitbytes=1000
    struct.pack_into(">QII", ri, 0, 17, 1, 0)
    struct.pack_into(">QII", ri, 16, 25, 4000, 1000)
    # 条目 1: ri_addr=RG2_BLK ...
    struct.pack_into(">QII", ri, RINDEX_SIZE, RG2_BLK, 1, 0)
    struct.pack_into(">QII", ri, RINDEX_SIZE + 16, 4001, 800, 200)
    ri_di = _dinode_bytes(RINDEX_BLK, 11, S_IFREG | 0o600, size=len(ri),
                          extra=16)
    struct.pack_into(">QI", ri_di, DINODE_SIZE, RINDEX_DATA, 1)
    put_blk(RINDEX_BLK, 0, bytes(ri_di))
    put_blk(RINDEX_DATA, 0, bytes(ri))

    # 40: 第二个资源组头（供 rindex 指向）
    rg2 = bytearray(RGRP_SIZE)
    rg2[0:META_HDR_SIZE] = _mh(MT_RG, FMT_RG)
    struct.pack_into(">IIII", rg2, 24, 0, 800, 0, 0)
    struct.pack_into(">Q", rg2, 40, 0x22)
    struct.pack_into(">Q", rg2, 48, 4001)
    struct.pack_into(">III", rg2, 56, 800, 200, 0)
    put_blk(RG2_BLK, 0, bytes(rg2))

    # 31: stuffed symlink（目标内联在 dinode 块 +232）
    sym = _dinode_bytes(SYM_STUFFED_BLK, 7, S_IFLNK | 0o777,
                        size=len(LINK_TARGET))
    put_blk(SYM_STUFFED_BLK, 0, bytes(sym) + LINK_TARGET)

    # 32: 「块式」symlink —— 真实 GFS2 不会生成，仅验证防御分支
    sym2 = _dinode_bytes(SYM_BLOCK_BLK, 8, S_IFLNK | 0o777,
                         size=len(LINK_LONG), height=1, extra=16)
    struct.pack_into(">QI", sym2, DINODE_SIZE, SYM_BLOCK_DATA, 1)
    put_blk(SYM_BLOCK_BLK, 0, bytes(sym2))
    put_blk(SYM_BLOCK_DATA, 0, LINK_LONG)

    # 34: 中文目标 symlink（UTF-8 多字节，验证解码）
    sym3 = _dinode_bytes(34, 9, S_IFLNK | 0o777,
                         size=len(LINK_TARGET_CN.encode("utf-8")))
    put_blk(34, 0, bytes(sym3) + LINK_TARGET_CN.encode("utf-8"))

    # 35: 大目录（EXHASH depth=12，表 32768 B = 9 个 JD 块，跨块）
    _build_bigdir(img, put_blk)

    return bytes(img)


def _build_bigdir(img, put_blk):
    """构造跨多块的 EXHASH 目录（depth=9，表 4096 B > jbsize 4072，跨 2 块）。

    桶 i 指向叶子 ``BIGDIR_LEAF0 + (i % BIGDIR_NLEAF)``。哈希表跨逻辑块，
    必须靠 ``_bmap`` 正确逐层取模才能读到第 2 块 —— 修正前第 2 块被当空洞。

    注：在 bsize=4096 下 ``inptrs=509``，要真正越过 inptrs 门槛触发旧的
    越界分支需要 depth>=13（表 64 KiB）。本自检另用 bsize=512 的独立用例
    （见 [19]）覆盖那个分支，这里覆盖的是「表跨块」这一同类缺陷。
    """
    depth = BIGDIR_DEPTH
    buckets = 1 << depth
    nbytes = buckets * 8
    jbsize = BSZ - META_HDR_SIZE
    nblocks = (nbytes + jbsize - 1) // jbsize
    nleaf = BIGDIR_NLEAF
    per_leaf = buckets // nleaf

    put_blk(BIGDIR_BLK, 0,
            _dinode_bytes(BIGDIR_BLK, 10, S_IFDIR | 0o755, size=nbytes,
                          height=2, depth=depth, entries=buckets,
                          flags=DIF_EXHASH))
    put_blk(BIGDIR_BLK, DINODE_SIZE,
            struct.pack(">QQ", BIGDIR_IND_A, BIGDIR_IND_B))
    put_blk(BIGDIR_IND_A, 0, _mh(MT_IN, FMT_IN))
    put_blk(BIGDIR_IND_B, 0, _mh(MT_IN, FMT_IN))
    for i in range(nblocks):
        put_blk(BIGDIR_DATA0 + i, 0, _mh(MT_JD, FMT_JD))

    inptrs = (BSZ - META_HDR_SIZE) // 8
    ptrs_a = [BIGDIR_DATA0 + i for i in range(min(inptrs, nblocks))]
    rest = [BIGDIR_DATA0 + i for i in range(inptrs, nblocks)]
    put_blk(BIGDIR_IND_A, META_HDR_SIZE,
            b"".join(struct.pack(">Q", p) for p in ptrs_a))
    put_blk(BIGDIR_IND_B, META_HDR_SIZE,
            b"".join(struct.pack(">Q", p) for p in rest))

    for i in range(buckets):
        off = i * 8
        lb = off // jbsize
        within = off % jbsize
        put_blk(BIGDIR_DATA0 + lb, META_HDR_SIZE + within,
                struct.pack(">Q", BIGDIR_LEAF0 + (i % nleaf)))

    for k in range(nleaf):
        lf = bytearray(BSZ)
        lf[0:META_HDR_SIZE] = _mh(MT_LF, FMT_LF)
        struct.pack_into(">HHI", lf, 24, depth, per_leaf, FMT_DE)
        struct.pack_into(">Q", lf, 32, 0)
        pos = LEAF_HDR_SIZE
        for j in range(per_leaf):
            idx = k * per_leaf + j
            d = _dirent_bytes(("f%04d" % idx).encode(), 1000 + idx,
                              SYM_STUFFED_BLK, DT_REG)
            if pos + len(d) > BSZ:
                raise AssertionError("叶子 %d 放不下 %d 个条目" % (k, per_leaf))
            lf[pos:pos + len(d)] = d
            pos += len(d)
        put_blk(BIGDIR_LEAF0 + k, 0, bytes(lf))


def _selftest():
    ok = 0
    img = _build_image()

    # 1. probe 命中 / 不命中
    p = probe(_MemSub(img))
    assert p and p["ok"] and p["type"] == "gfs2", p
    junk = _MemSub(b"\xAA" * DEV)
    assert probe(junk) is None, "非 GFS2 镜像不应命中"
    try:
        Gfs2(junk)
    except Gfs2Error:
        pass
    else:
        raise AssertionError("非 GFS2 镜像应抛 Gfs2Error")
    ok += 1
    print("[1] probe：命中 GFS2，随机数据不命中，open_fs 抛 Gfs2Error  OK")

    # 2. 超级块字段
    fs = Gfs2(_MemSub(img))
    inf = fs.info()
    assert inf["fs_format"] == FMT_FS == 1802, inf["fs_format"]
    assert inf["multihost_format"] == 1900, inf["multihost_format"]
    assert inf["bsize"] == 4096 and inf["bsize_shift"] == 12, inf["bsize"]
    assert inf["root_dir"] == 18, inf["root_dir"]
    assert inf["lockproto"] == "lock_nolock", inf["lockproto"]
    assert inf["locktable"] == "mycluster:testvol", inf["locktable"]
    assert inf["uuid"] == bytes(range(16)).hex(), inf["uuid"]
    assert inf["sb_offset"] == 0x10000 and inf["sb_source"] == "primary"
    ok += 1
    print("[2] 超级块：fs_format=1802 multihost=1900 bsize=4096 root=18 "
          "locktable=%s uuid=%s  OK" % (inf["locktable"], inf["uuid"]))

    # 3. 主份损坏 -> 回退末尾副本
    bad = bytearray(img)
    bad[SB_OFFSET:SB_OFFSET + 4] = b"\x00\x00\x00\x00"
    fs2 = Gfs2(_MemSub(bytes(bad)))
    assert fs2.sb_source == "backup", fs2.sb_source
    assert fs2.sb_offset == DEV - SB_OFFSET, hex(fs2.sb_offset)
    assert fs2.info()["bsize"] == 4096 and fs2.info()["root_dir"] == 18
    assert Gfs2(_MemSub(bytes(bad))).lookup_path("/hello.txt").size == len(HELLO)
    sbs = fs.superblocks()
    assert len([s for s in sbs if s["valid"]]) == 2, sbs
    ok += 1
    print("[3] 主份 magic 清零 -> 回退 0x%X 副本，字段仍正确，superblocks() "
          "报 2 份有效  OK" % fs2.sb_offset)

    # 4. 根 inode + listdir
    root = fs.inode(fs.root_block)
    assert root.is_dir and _mode_type(root.mode) == S_IFDIR
    assert root.mode_str.startswith("d"), root.mode_str
    assert root.entries == 10, root.entries
    ents = fs.listdir()
    names = [e.name for e in ents]
    for want in (".", "..", "hello.txt", "中文.txt", "docs", "link_stuffed",
                 "link_block", "link_cn", "bigdir", "rindex"):
        assert want in names, (want, names)
    assert fs.listdir()[0].name == "."
    ok += 1
    print("[4] 根 inode：mode=%s 目录，listdir=%s  OK"
          % (root.mode_str, names))

    # EXHASH 子目录
    sub_ents = fs.listdir(21)
    sub_names = [e.name for e in sub_ents]
    assert "深.txt" in sub_names, sub_names
    assert fs.lookup_path("/docs").depth == 8
    ok += 1
    print("[4b] EXHASH 子目录（depth=8，桶->叶子）listdir=%s  OK" % sub_names)

    # 5. 内联 extent 读文件
    hello_di = fs.inode(19)
    assert hello_di.height == 0 and hello_di.extents() == [(20, 1)]
    data = fs.read_file(hello_di)
    assert data == HELLO, (len(data), data[:40])
    assert fs.read_file(19, size=5) == HELLO[:5]
    assert fs.read_file("/hello.txt") == HELLO
    ok += 1
    print("[5] 内联 extent：extents=%s read_file=%r  OK"
          % (hello_di.extents(), data))

    # 6. 中文目录项
    cn = fs.lookup_path("/中文.txt")
    assert cn.is_file and cn.size == len(CN_TEXT)
    assert fs.read_file(cn) == CN_TEXT
    deep = fs.lookup_path("/docs/深.txt")
    assert deep.is_file and deep.size == len(DEEP_TEXT)
    assert fs.read_file(deep) == DEEP_TEXT
    ok += 1
    print("[6] 中文目录项：/中文.txt(%r) 与 /docs/深.txt(%r) 均读取一致  OK"
          % (CN_TEXT.decode("utf-8").strip(), DEEP_TEXT.decode("utf-8").strip()))

    # 7. 截断输入
    short = _MemSub(img[:SB_OFFSET + 64])
    try:
        Gfs2(short)
    except TruncatedError as exc:
        assert isinstance(exc, Gfs2Error)
        msg = str(exc)
    else:
        raise AssertionError("截断输入应抛 TruncatedError")
    assert "截断" in msg, msg
    try:
        fs.read_file(fs.inode(19), size=10 ** 9)
    except Gfs2Error:
        raise AssertionError("读文件不应因 size 过大而失败")
    ok += 1
    print("[7] 截断输入（0x%X 字节）抛 TruncatedError：%s  OK"
          % (len(short.data), msg))

    # 8. CAPS 如实标注：读不到的结构不得写成"已支持"
    assert CAPS["readlink"] is True and CAPS["readlink_stuffed"] is True
    assert CAPS["readlink_block"] is True
    assert CAPS["rgrp_rindex"] is True and CAPS["dir_hashblocks"] is True
    assert CAPS["dir_exhash_multiblock"] is True
    # 这个机制在 GFS2 里根本不存在 —— 必须恒为 False，不能因为"读了 di_flags"
    # 就把它标成 True
    assert CAPS["dir_rindex_extend"] is False
    assert CAPS["eattr"] is False and CAPS["journal"] is False
    # 非符号链接上调用 readlink 应报错而不是静默返回
    try:
        fs.readlink("/hello.txt")
    except Gfs2Error as exc:
        nb = str(exc)
    else:
        raise AssertionError("对普通文件调 readlink 应抛 Gfs2Error")
    ok += 1
    print("[8] CAPS 如实标注（readlink=True / dir_rindex_extend=False），"
          "非 symlink 调用报错：%s  OK" % nb[:30])

    # 9. 遍历与查找
    paths = [p for p, _ in fs.walk()]
    assert "/" in paths and "/hello.txt" in paths and "/docs/深.txt" in paths, paths
    hits = fs.find(r"\.txt$")
    assert any(p == "/hello.txt" for p, _ in hits), [p for p, _ in hits]
    ok += 1
    print("[9] walk/find：%s  OK" % paths)

    # 10. 资源组（rindex 优先）
    ri = fs.rindex()
    assert ri["found"] is True, ri["reason"]
    assert ri["inode"] == RINDEX_BLK and ri["size"] == RINDEX_SIZE * 2
    assert ri["count"] == 2, ri["count"]
    assert ri["entries"][0]["ri_addr"] == 17
    assert ri["entries"][0]["ri_data0"] == 25
    assert ri["entries"][1]["ri_addr"] == RG2_BLK
    rgs = fs.rgrps()
    assert len(rgs) == 2, rgs
    assert rgs[0]["block"] == 17 and rgs[0]["source"] == "rindex"
    assert rgs[1]["block"] == RG2_BLK and rgs[1]["source"] == "rindex"
    rg0 = rgs[0]
    assert rg0["rg_free"] == 1000 and rg0["rg_dinodes"] == 5
    assert rg0["rg_data0"] == 25 and rg0["rg_data"] == 4000
    assert rg0["rg_bitbytes"] == 1000 and rg0["rg_blocks"] == 25 + 4000 - 17
    assert rgs[1]["rg_free"] == 800 and rgs[1]["rg_data0"] == 4001
    assert fs.rg_of_block(18)["rgrp"] == 17, fs.rg_of_block(18)
    bmp = fs.bitmap_bytes(rg0)
    assert len(bmp) == 1000, len(bmp)
    ok += 1
    print("[10] rindex 文件（%d 条 × %d B）：rg0=block %d free=%d data0=%d "
          "rg_blocks=%d 位图 %d B；rg1=block %d（均由 rindex 定位，未扫描）  OK"
          % (ri["count"], RINDEX_SIZE, rg0["block"], rg0["rg_free"],
             rg0["rg_data0"], rg0["rg_blocks"], len(bmp), rgs[1]["block"]))

    # 11. inode 字段偏移抽查
    d = root.to_dict()
    # 目录项按 GFS2_DIRENT_SIZE 对齐后的总长
    expect_size = sum((DIRENT_HDR_SIZE + len(n) + 7) & ~7 for n in
                      [b".", b"..", b"hello.txt", "中文.txt".encode("utf-8"),
                       b"docs", b"link_stuffed", b"link_block", b"link_cn",
                       b"bigdir", b"rindex"])
    assert root.size == expect_size, (root.size, expect_size)
    assert d["size"] == root.size and d["entries"] == 10
    assert root.height == 0 and root.depth == 0
    assert root.atime == 1000 and root.mtime == 2000 and root.ctime == 3000
    assert root.nlink == 1 and root.mtime_dt.year == 1970
    assert d["mode"] == "0o40755", d["mode"]
    ok += 1
    print("[11] dinode 偏移抽查：232 B，mode@40=0o40755 size@56=%d "
          "height@138 depth@146 eattr@168  OK" % root.size)

    # 12. height=1 元树读文件
    big = fs.inode(27)
    assert big.height == 1, big.height
    chunk = fs.read_file(big)
    assert len(chunk) == big.size == BSZ + 1000, (len(chunk), big.size)
    assert chunk[:BSZ] == b"A" * BSZ and chunk[BSZ:] == b"B" * 1000
    assert fs.read_file(27, offset=BSZ - 5, size=10) == b"AAAAA" + b"BBBBB"
    ok += 1
    print("[12] height=1 元树：diptrs=%d，读回 %d B，跨块偏移切片正确  OK"
          % (fs.diptrs, len(chunk)))

    # 13. readlink：stuffed 内联目标
    s_di = fs.lookup_path("/link_stuffed")
    assert s_di.is_symlink and s_di.height == 0
    kind, why = fs.symlink_kind(s_di)
    assert kind == "stuffed", (kind, why)
    tgt = fs.readlink("/link_stuffed")
    assert tgt == LINK_TARGET.decode(), repr(tgt)
    assert fs.readlink(s_di) == tgt and fs.readlink(s_di.block) == tgt
    ok += 1
    print("[13] readlink（stuffed）：/link_stuffed -> %r，判定=%s（%s）  OK"
          % (tgt, kind, why))

    # 14. readlink：中文目标（UTF-8 多字节）
    cn_tgt = fs.readlink_path("/link_cn")
    assert cn_tgt == LINK_TARGET_CN, repr(cn_tgt)
    ok += 1
    print("[14] readlink（中文目标）：/link_cn -> %r  OK" % cn_tgt)

    # 15. readlink：块式目标（防御分支，真实 GFS2 不产生）
    b_di = fs.lookup_path("/link_block")
    assert b_di.height == 1 and b_di.size == len(LINK_LONG)
    kind_b, why_b = fs.symlink_kind(b_di)
    assert kind_b == "block", (kind_b, why_b)
    tgt_b = fs.readlink("/link_block")
    assert tgt_b.encode() == LINK_LONG, (len(tgt_b), len(LINK_LONG))
    ok += 1
    print("[15] readlink（块式防御分支）：/link_block -> %d B，判定=%s  OK"
          % (len(tgt_b), kind_b))

    # 16. 跨多块 EXHASH 目录：修正前只覆盖前 inptrs 个逻辑块
    bd = fs.inode(BIGDIR_BLK)
    scan = fs.exhash_scan(bd)
    jbsize = BSZ - META_HDR_SIZE
    want_blocks = (scan["bytes"] + jbsize - 1) // jbsize
    assert scan["buckets"] == 1 << BIGDIR_DEPTH, scan["buckets"]
    assert scan["nblocks"] == want_blocks, (scan["nblocks"], want_blocks)
    assert len(scan["blocks"]) == want_blocks, (len(scan["blocks"]),
                                                want_blocks)
    assert scan["holes"] == [], scan["holes"]
    assert scan["blocks"] == [BIGDIR_DATA0 + i for i in range(want_blocks)], \
        scan["blocks"][:5]
    assert scan["size_ok"] is True and scan["stuffed"] is False
    assert scan["leaf_count"] == BIGDIR_NLEAF, scan["leaf_count"]
    # _bmap 逐块校验
    bad = [lb for lb in range(want_blocks)
           if fs._bmap(bd, lb) != BIGDIR_DATA0 + lb]
    assert bad == [], bad
    ents = fs.listdir(BIGDIR_BLK)
    got = set(e.name for e in ents)
    missing = [i for i in range(1 << BIGDIR_DEPTH)
               if ("f%04d" % i) not in got]
    assert not missing, ("漏 %d 条" % len(missing), missing[:8])
    ok += 1
    print("[16] 跨块 EXHASH（depth=%d，表 %d B = %d 个 JD 块，jbsize=%d）："
          "listdir %d/%d 条目，_bmap 错映射 0/%d，rindex_scan %d 块  OK"
          % (BIGDIR_DEPTH, scan["bytes"], want_blocks, jbsize, len(ents),
             1 << BIGDIR_DEPTH, want_blocks, len(scan["blocks"])))

    # 17. rindex_scan / exhash_scan 一致性
    chain = fs.rindex_scan(BIGDIR_BLK)
    assert chain == scan["blocks"], (chain[:3], scan["blocks"][:3])
    assert fs.rindex_scan("/bigdir") == chain
    assert fs.rindex_scan(bd) == chain
    # 非 EXHASH 目录应报错
    try:
        fs.rindex_scan(18)
    except Gfs2Error as exc:
        em = str(exc)
    else:
        raise AssertionError("非 EXHASH 目录调 rindex_scan 应抛 Gfs2Error")
    ok += 1
    print("[17] rindex_scan：返回 %d 块且与 exhash_scan 一致；非 EXHASH 报错"
          "（%s）  OK" % (len(chain), em[:24]))

    # 18. symlinks() 汇总
    syms = fs.symlinks()
    names = sorted(p for p, _t, _k in syms)
    assert names == ["/link_block", "/link_cn", "/link_stuffed"], names
    kinds = {p: k for p, _t, k in syms}
    assert kinds["/link_stuffed"] == "stuffed" and kinds["/link_cn"] == "stuffed"
    ok += 1
    print("[18] symlinks()：%s  OK" % syms)

    # 19. 跨 inptrs 的 EXHASH 表（bsize=512，depth=12，68 个 JD 块）
    #     这是修正前真正会越界漏条目的场景：_bmap 在 level==1 时 idx=lblock，
    #     lblock >= inptrs(61) 直接返回 0。独立小镜像，避免受本镜像几何限制。
    r19 = _selftest_cross_inptrs()
    ok += 1
    print("[19] 跨 inptrs 的 EXHASH（bsize=512，depth=12）：listdir %d/%d "
          "条目，缺 %d 条（%.2f%%），_bmap 错映射 %d/%d 块  OK"
          % (r19["got"], r19["want"], r19["missing"],
             100.0 * r19["missing"] / r19["want"], r19["bad_map"],
             r19["nblocks"]))

    # 20. rindex 被伪造 -> 必须退回 rg_skip/扫描
    r20 = _selftest_rindex_fallback()
    ok += 1
    print("[20] 伪造 rindex（ri_addr 指向 9000/9001）-> rgrps_from_rindex 返回空，"
          "rgrps() 退回扫描得 %d 组、首组 block=%d  OK"
          % (r20["rgs"], r20["first"]))

    print("\n自检通过：%d 组断言" % ok)
    return 0


def _selftest_rindex_fallback():
    """rindex 被伪造/损坏时必须退回扫描，而不是把资源组表带偏。"""
    img = bytearray(_build_image())
    # 把 rindex 数据块里的 ri_addr 全部改指到不存在的块
    off = RINDEX_DATA * BSZ
    for i in range(2):
        struct.pack_into(">Q", img, off + i * RINDEX_SIZE, 9000 + i)
    fs = Gfs2(_MemSub(bytes(img)))
    info = fs.rindex()
    assert info["found"] is True and info["count"] == 2
    assert [e["ri_addr"] for e in info["entries"]] == [9000, 9001]
    assert fs.rgrps_from_rindex() == [], "伪造的 rindex 不应被采用"
    rgs = fs.rgrps()
    assert all(r.get("source") == "scan" for r in rgs), rgs
    assert rgs and rgs[0]["block"] == 17, rgs
    return {"rgs": len(rgs), "first": rgs[0]["block"]}


def _selftest_cross_inptrs():
    """bsize=512 + depth=12 的跨 inptrs 用例，返回统计（供 [19] 打印）。

    表 32768 B，jbsize=488 -> 68 个 JD 块，远超 inptrs=61。修正前
    ``_bmap`` 只映射前 61 个逻辑块，第 62..67 块（逻辑块号 61..67）全被当成
    空洞，对应桶 3721..4095 的 375 个条目静默丢失。
    """
    bsz = 512
    dev = bsz * 5200
    jbsize = bsz - META_HDR_SIZE
    diptrs = (bsz - DINODE_SIZE) // 8
    inptrs = (bsz - META_HDR_SIZE) // 8
    depth = 12
    buckets = 1 << depth
    nbytes = buckets * 8
    nblocks = (nbytes + jbsize - 1) // jbsize
    assert nblocks > inptrs, (nblocks, inptrs)

    root, big, ind_a, ind_b = 130, 140, 141, 142
    data0, leaf0 = 200, 1000
    img = bytearray(dev)

    def put(blk, off, data):
        o = blk * bsz + off
        img[o:o + len(data)] = data

    sb = bytearray(SB_SIZE)
    sb[0:META_HDR_SIZE] = _mh(MT_SB, FMT_SB)
    struct.pack_into(">I", sb, 24, FMT_FS)
    struct.pack_into(">I", sb, 28, FMT_MULTI)
    struct.pack_into(">I", sb, 36, bsz)
    struct.pack_into(">I", sb, 40, 9)
    struct.pack_into(">QQ", sb, 48, 0, root)
    struct.pack_into(">QQ", sb, 80, 0, root)
    sb[96:160] = b"lock_nolock".ljust(64, b"\0")
    sb[160:224] = b"c:t".ljust(64, b"\0")
    img[SB_OFFSET:SB_OFFSET + SB_SIZE] = bytes(sb)
    img[dev - SB_OFFSET:dev - SB_OFFSET + SB_SIZE] = bytes(sb)

    body = b"".join([_dirent_bytes(b".", 0, root, DT_DIR),
                     _dirent_bytes(b"..", 0, root, DT_DIR),
                     _dirent_bytes(b"big", 4, big, DT_DIR)])
    put(root, 0, _dinode_bytes(root, 0, S_IFDIR | 0o755, size=len(body),
                               entries=3) + body)
    put(big, 0, _dinode_bytes(big, 4, S_IFDIR | 0o755, size=nbytes, height=2,
                              depth=depth, entries=buckets,
                              flags=DIF_EXHASH))
    put(big, DINODE_SIZE, struct.pack(">QQ", ind_a, ind_b))
    put(ind_a, 0, _mh(MT_IN, FMT_IN))
    put(ind_b, 0, _mh(MT_IN, FMT_IN))
    put(ind_a, META_HDR_SIZE,
        b"".join(struct.pack(">Q", data0 + i) for i in range(inptrs)))
    put(ind_b, META_HDR_SIZE,
        b"".join(struct.pack(">Q", data0 + inptrs + i)
                 for i in range(nblocks - inptrs)))
    for i in range(nblocks):
        put(data0 + i, 0, _mh(MT_JD, FMT_JD))
    for i in range(buckets):
        off = i * 8
        put(data0 + off // jbsize, META_HDR_SIZE + off % jbsize,
            struct.pack(">Q", leaf0 + i))
        lf = bytearray(bsz)
        lf[0:META_HDR_SIZE] = _mh(MT_LF, FMT_LF)
        struct.pack_into(">HHI", lf, 24, depth, 1, FMT_DE)
        struct.pack_into(">Q", lf, 32, 0)
        d = _dirent_bytes(("e%04d" % i).encode(), 100 + i, leaf0, DT_REG)
        lf[LEAF_HDR_SIZE:LEAF_HDR_SIZE + len(d)] = d
        put(leaf0 + i, 0, bytes(lf))

    fs = Gfs2(_MemSub(bytes(img)))
    assert fs.jbsize == jbsize and fs.inptrs == inptrs and fs.diptrs == diptrs
    bd = fs.inode(big)
    bad_map = sum(1 for lb in range(nblocks)
                  if fs._bmap(bd, lb) != data0 + lb)
    ents = fs.listdir(big)
    got = set(e.name for e in ents)
    missing = sum(1 for i in range(buckets) if ("e%04d" % i) not in got)
    assert missing == 0, "跨 inptrs 仍漏 %d 条" % missing
    assert bad_map == 0, "_bmap 仍错映射 %d 块" % bad_map
    scan = fs.exhash_scan(bd)
    assert scan["blocks"] == [data0 + i for i in range(nblocks)]
    assert len(scan["leaves"]) == buckets
    return {"got": len(ents), "want": buckets, "missing": missing,
            "bad_map": bad_map, "nblocks": nblocks}


if __name__ == "__main__":
    raise SystemExit(_selftest())
