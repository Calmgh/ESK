# ============================================================
#  ESK  ·  Calmgh06
#  Electronic Software Kit  |  EWF / NTFS / ext4 / APFS / VMDK / LVM2 / RAID5
# ============================================================
"""XFS 文件系统（v4 / v5）

格式依据 Linux `fs/xfs/libxfs/xfs_format.h`、`xfs_da_format.h`、
`xfs_rmap_btree.h`（每处布局在注释里标了对应宏）。

已实现：
    · 超级块 `xfs_dsb` 全字段解析（大端），版本用 sb_versionnum & 0x000f 判定
    · v5 的 CRC / meta_uuid / features_* 字段
    · AG 头 `xfs_agf` / `xfs_agi` 的定位与关键字段（含 rmapbt 根 / 层）
    · inode 定位：`agno = ino >> (sb_agblklog + sb_inopblog)`
    · inode 核心 `xfs_dinode`（v2 / v3），含 di_forkoff / di_aformat 切分
    · 目录遍历：短格式（local）、块格式（extent / bmap b-tree）
    · 文件读取：extent 与 b-tree 格式（bmap b-tree 交给 `xfs_bmap`）
    · **属性 fork**：`di_forkoff` 切分、`XFS_ATTR_local` 短格式、属性叶块
      （`XFS_ATTR_LEAF_MAGIC` / `XFS_ATTR3_LEAF_MAGIC`）的 local 与 remote
      两种 name-value 形态、v5 远程值块头（`XARM`）分块拼接
      → `xattrs()` / `listxattr()` / `getxattr()`（VFS 视图名，含命名空间
      前缀还原与 `SGI_ACL_*` → `system.posix_acl_*` 映射）
    · **rmap 反向映射**：AGF 的 `agf_rmap_root` / `agf_rmap_level`、`RMB3`
      块头、`xfs_rmap_rec` 记录、多级下钻
      → `rmap_lookup(agbno)` / `rmap_by_inode(ino)`；未建 rmapbt 时明确报告
    · 按路径查找、递归遍历

不实现：
    · 写操作、实时（realtime）设备、log 回放
    · CRC 校验（v5 只读字段，不验证；inode / btree 块 CRC 也不校验）
    · 属性 fork 的 da node 块（`XFS_DA_NODE_MAGIC` / `XFS_DA3_NODE_MAGIC`）
      不参与寻址：本实现直接按属性 fork 的 bmap 逐块扫叶块，节点块只被识别
      并跳过（见 `xattrs()`）
    · rmap 记录里 owner 为 AG / sb 等特殊值只做**标注**（`owner_name`），
      不反推具体是哪个元数据对象
"""

import struct

__all__ = ["Xfs", "XfsInode", "XfsEntry", "XfsAttr", "XFS_SB_MAGIC",
           "XFS_DINODE_FMT_EXTENTS", "XFS_ATTR_LOCAL", "XFS_ATTR_ROOT",
           "XFS_ATTR_SECURE", "ATTR_LEAF_MAGIC", "ATTR3_LEAF_MAGIC",
           "RMAP_MAGIC", "RMAP_CRC_MAGIC", "RMAP_OWNER_NAME"]

try:
    from .xfs_bmap import (read_bmap, decode_bmbt_rec, encode_bmbt_rec,
                           XfsBmapError)
except ImportError:                                  # 直接跑本脚本时
    import os as _os
    import sys as _sys
    _sys.path.insert(0, _os.path.dirname(_os.path.dirname(
        _os.path.abspath(__file__))))
    from mkit.xfs_bmap import (read_bmap, decode_bmbt_rec,
                               encode_bmbt_rec, XfsBmapError)

XFS_SB_MAGIC = b"XFSB"
XFS_AGF_MAGIC = b"XAGF"
XFS_AGI_MAGIC = b"XAGI"
XFS_DINODE_MAGIC = b"IN"

SUPERBLOCK_LEN = 512

# di_format
XFS_DINODE_FMT_DEV = 0
XFS_DINODE_FMT_LOCAL = 1
XFS_DINODE_FMT_EXTENTS = 2
XFS_DINODE_FMT_BTREE = 3
XFS_DINODE_FMT_UUID = 4
XFS_DINODE_FMT_RMAP = 5

# dir2 目录块/叶子块的 magic：
#   XD2B = v4 块格式（数据项 + 尾部 leaf 数组）
#   XDB3 = v5 块格式
#   XD2D = v4 数据块
#   XDD3 = v5 数据块
DIR2_BLOCK_MAGICS = (b"XD2B", b"XDB3", b"XD2D", b"XDD3")
DIR2_FREE_TAG = 0xFFFF

FORMAT_NAME = {
    0: "dev", 1: "local", 2: "extents", 3: "btree", 4: "uuid", 5: "rmap",
}

# di_flags2 位（xfs_format.h）：NREXT64 表示 nextents/anextents 扩到 64 位
XFS_DIFLAG2_NREXT64 = 1 << 4

# 文件类型
FT_UNKNOWN = 0
FT_REG = 1
FT_DIR = 2
FT_CHR = 3
FT_BLK = 4
FT_FIFO = 5
FT_SOCK = 6
FT_SYMLINK = 7
FT_WHT = 8

FTYPE_NAME = {
    0: "unknown", 1: "reg", 2: "dir", 3: "chr", 4: "blk",
    5: "fifo", 6: "sock", 7: "symlink", 8: "wht",
}

# mode 高 4 位 -> 类型
MODE_TYPE = [
    (0x8000, "reg"), (0x4000, "dir"), (0xA000, "symlink"),
    (0x2000, "chr"), (0x6000, "blk"), (0x1000, "fifo"), (0xC000, "sock"),
]

# extent 标志
XFS_BMBT_REC_FLAG_UNWRITTEN = 1 << 15
XFS_BMBT_EXNTFLAG_STATE_MASK = 0x3
XFS_BMBT_STARTBLOCK_MASK = (1 << 54) - 1
XFS_BMBT_STARTBLOCK_BITLEN = 9

# ============================================================ 属性 fork 布局
#
# 依据（master 的 xfs_format.h / xfs_da_format.h / xfs_attr_sf.h）：
#   · fork 切分：
#       XFS_FORKOFF_TO_B(f)  ((int)(f) << 3)
#       XFS_DFORK_DSIZE = forkoff ? (forkoff<<3) : XFS_LITINO
#       XFS_DFORK_ASIZE = forkoff ? XFS_LITINO - (forkoff<<3) : 0
#       XFS_LITINO      = sb_inodesize - xfs_dinode_size(version)
#     注意 forkoff<<3 是相对 **data fork 起点**（即 dinode 核之后）的偏移，
#     不是相对 inode 起始的偏移。
#   · 短格式：`struct xfs_attr_sf_hdr { __be16 totsize; __u8 count; __u8 padding; }`
#     之后接 count 个 `struct xfs_attr_sf_entry { __u8 namelen; __u8 valuelen;
#     __u8 flags; __u8 nameval[]; }`；条目之间**不填充**（实体长度 = 3+n+v，
#     见 xfs_attr_sf_entsize_byname），`totsize` 是整段列表字节数
#     （xfs_attr_sf_endptr 用它算末尾）。
#   · 叶块头：`xfs_attr3_leaf_hdr` 80 字节 / `xfs_attr_leaf_hdr` 32 字节；
#     其后是 `xfs_attr_leaf_entry { __be32 hashval; __be16 nameidx;
#     __u8 flags; __u8 pad2; }`（8 字节）。`nameidx` 是**相对块首**的偏移
#     （xfs_attr3_leaf_name(): `&((char *)leafp)[nameidx]`）。
#   · 名字/值实体：local = `{ __be16 valuelen; __u8 namelen; __u8 nameval[]; }`
#     （头 3 字节，实体长度 round_up(3+nlen+vlen, 4)）；remote =
#     `{ __be32 valueblk; __be32 valuelen; __u8 namelen; __u8 name[]; }`
#     （头 9 字节，实体长度 round_up(9+nlen, 4)）。
#   · 远程值块：v5 每块开头 `struct xfs_attr3_rmt_hdr`（magic 'XARM'、
#     rm_offset、rm_bytes、rm_crc、rm_uuid、rm_owner、rm_blkno、rm_lsn，
#     共 56 字节），有效负载从第 56 字节起；v4 无块头，整块都是负载。
ATTR_SF_HDR_SIZE = 4          # xfs_attr_sf_hdr
ATTR_SF_ENT_HDR = 3           # namelen + valuelen + flags
ATTR_LEAF_ENTRY_SIZE = 8      # xfs_attr_leaf_entry
ATTR_LEAF_HDR_SIZE_V4 = 32    # da_blkinfo 12 + count/used/first 6 + holes 2 + freemap 12
ATTR_LEAF_HDR_SIZE_V5 = 80    # da3_blkinfo 56 + 8 + freemap 12 + pad2 4
ATTR_LEAF_MAGIC = 0xFBEE      # XFS_ATTR_LEAF_MAGIC（__be16，位于块偏移 8）
ATTR3_LEAF_MAGIC = 0x3BEE     # XFS_ATTR3_LEAF_MAGIC
ATTR3_RMT_MAGIC = 0x5841524D  # XFS_ATTR3_RMT_MAGIC ('XARM')
ATTR3_RMT_HDR_SIZE = 56       # sizeof(struct xfs_attr3_rmt_hdr)

# xfs_attr_sf_entry.flags / xfs_attr_leaf_entry.flags
XFS_ATTR_LOCAL = 1 << 0       # 值就在实体里（仅叶块有意义）
XFS_ATTR_ROOT = 1 << 1        # trusted.* 命名空间
XFS_ATTR_SECURE = 1 << 2      # security.* 命名空间
XFS_ATTR_PARENT = 1 << 3      # 父指针属性（私有命名空间）
XFS_ATTR_INCOMPLETE = 1 << 7  # 创建/删除中途，不应展示

# 命名空间（fs/xfs/xfs_xattr.c: xfs_xattr_put_listent / xfs_xattr_get）
NS_USER = "user"
NS_ROOT = "trusted"
NS_SECURE = "security"
NS_PARENT = "parent"
VFS_PREFIX = {
    NS_USER: "user.",
    NS_ROOT: "trusted.",
    NS_SECURE: "security.",
    NS_PARENT: "parent.",
}
KNOWN_PREFIXES = ("user.", "trusted.", "security.", "system.", "parent.")

# ACL 在盘上是 ROOT 命名空间下的 SGI_ACL_FILE / SGI_ACL_DEFAULT，
# 列属性时映射成 system.posix_acl_*（xfs_xattr_put_listent）。
SGI_ACL_FILE = b"SGI_ACL_FILE"
SGI_ACL_DEFAULT = b"SGI_ACL_DEFAULT"
ACL_VFS_NAME = {
    SGI_ACL_FILE: b"system.posix_acl_access",
    SGI_ACL_DEFAULT: b"system.posix_acl_default",
}
# struct xfs_acl_entry { __be32 ae_tag; __be32 ae_id; __be16 ae_perm;
#                        __be16 ae_pad; } -> 12 字节
ACL_ENTRY_SIZE = 12

# 解析上限（防止损坏数据把内存吃光）
ATTR_MAX_VALUE = 1 << 20      # 单个 xattr 值最多读 1 MiB
ATTR_MAX_ENTRIES = 65536

# ============================================================ rmap 布局
#
# 依据：
#   · 存在性：`sb_features_ro_compat & XFS_SB_FEAT_RO_COMPAT_RMAPBT (1 << 1)`；
#     `xfs_has_rmapbt() = has_crc && 该位`，所以 v4 超级块不可能有 rmapbt。
#   · `struct xfs_agf` 偏移：magic@0、versionnum@4、seqno@8、length@12、
#     bno_root@16、cnt_root@20、**rmap_root@24**、bno_level@28、cnt_level@32、
#     **rmap_level@36**、flfirst@40、fllast@44、flcount@48、freeblks@52、
#     longest@56、btreeblks@60、uuid@64、**rmap_blocks@80**、
#     refcount_blocks@84、refcount_root@88、refcount_level@92、
#     spare64[14]@96、lsn@208、crc@216。
#   · `struct xfs_agi` 偏移：magic@0、versionnum@4、seqno@8、length@12、
#     count@16、root@20、level@24、freecount@28。
#   · 块头：rmapbt 是 AG 相对（short form）btree，
#     `XFS_RMAP_BLOCK_LEN == XFS_BTREE_SBLOCK_CRC_LEN == 56`（'RMB3'）；
#     非 CRC 形态 `XFS_BTREE_SBLOCK_LEN == 16`（'RMAP'，推断：rmapbt 只在 v5
#     出现，16 字节头仅作兼容读取路径）。
#   · 记录：`struct xfs_rmap_rec { __be32 rm_startblock; __be32 rm_blockcount;
#     __be64 rm_owner; __be64 rm_offset; }` = 24 字节，
#     `XFS_RMAP_REC_ADDR = block + 56 + (i-1)*24`（i 从 1 起）。
#   · 键槽：`2 * sizeof(struct xfs_rmap_key)`；xfs_rmap_key 是 __packed
#     `{ __be32 rm_startblock; __be64 rm_owner; __be64 rm_offset; }` = 20 字节，
#     键槽 = 低键 20 + 高键 20 = 40 字节；指针
#     `XFS_RMAP_PTR_ADDR = block + 56 + maxrecs*40 + (i-1)*4`。
#   · maxrecs：`xfs_rmapbt_block_maxrecs(blocklen, leaf)`：
#     叶 = blocklen/24，内节点 = blocklen/(2*20+4) = blocklen/44，
#     blocklen = blocksize - XFS_RMAP_BLOCK_LEN。
RMAP_MAGIC = 0x524D4150       # 'RMAP'（非 CRC 形态，兼容读取）
RMAP_CRC_MAGIC = 0x524D4233   # 'RMB3'
RMAP_HDR_LEN = {RMAP_MAGIC: 16, RMAP_CRC_MAGIC: 56}
RMAP_REC_SIZE = 24            # sizeof(struct xfs_rmap_rec)
RMAP_KEY_SLOT = 40            # 2 * sizeof(struct xfs_rmap_key)
RMAP_PTR_SIZE = 4             # xfs_rmap_ptr_t
BTNUM_RMAP = 2                # AGF roots/levels 数组下标

XFS_SB_FEAT_RO_COMPAT_RMAPBT = 1 << 1

# rm_offset 高位标志（xfs_format.h）
XFS_RMAP_OFF_ATTR_FORK = 1 << 63
XFS_RMAP_OFF_BMBT_BLOCK = 1 << 62
XFS_RMAP_OFF_UNWRITTEN = 1 << 61
XFS_RMAP_OFF_MASK = (1 << 54) - 1

# owner 为“非 inode”时是 2 的补码负数（XFS_RMAP_OWN_*）
RMAP_OWNER_NAME = {
    (1 << 64) - 1: "null",
    (1 << 64) - 2: "unknown",
    (1 << 64) - 3: "fs",
    (1 << 64) - 4: "log",
    (1 << 64) - 5: "ag",
    (1 << 64) - 6: "inobt",
    (1 << 64) - 7: "inodes",
    (1 << 64) - 8: "refc",
    (1 << 64) - 9: "cow",
}
RMAP_FLAG_NON_INODE = 1 << 63

RMAP_MAX_DEPTH = 16


def _mode_type(mode):
    m = mode & 0xF000
    for v, name in MODE_TYPE:
        if v == m:
            return name
    return "unknown"


class XfsEntry(object):
    __slots__ = ("name", "inode", "ftype", "mode", "size", "mtime", "ino_off")

    def __init__(self, name, inode, ftype, mode=0, size=0, mtime=None, ino_off=0):
        self.name = name
        self.inode = inode
        self.ftype = ftype
        self.mode = mode
        self.size = size
        self.mtime = mtime
        self.ino_off = ino_off

    @property
    def type_name(self):
        return FTYPE_NAME.get(self.ftype, _mode_type(self.mode))

    @property
    def is_dir(self):
        return self.ftype == FT_DIR or _mode_type(self.mode) == "dir"

    def __repr__(self):
        return "<XfsEntry %s %r %dB>" % (self.type_name, self.name, self.size)


class XfsAttr(object):
    """一条扩展属性。

    `name` 是**盘上原始名字**：XFS 盘上只存后缀，命名空间在 `flags` 的
    ROOT/SECURE/PARENT 位里（fs/xfs/xfs_xattr.c 的 xfs_xattr_get /
    xfs_xattr_put_listent）。`xname` 是还原成 VFS 视图的完整名字
    （`user.` / `trusted.` / `security.`），ACL 的 `SGI_ACL_FILE` /
    `SGI_ACL_DEFAULT` 映射成 `system.posix_acl_access` / `..._default`。
    """
    __slots__ = ("name", "raw_name", "value", "flags", "namespace", "xname",
                 "form", "value_len", "remote_blk", "incomplete", "truncated",
                 "error")

    def __init__(self, raw_name, flags, form, value=None, value_len=None,
                 remote_blk=None, truncated=False, error=None):
        self.raw_name = bytes(raw_name) if raw_name is not None else b""
        self.name = self.raw_name.decode("utf-8", "replace")
        self.flags = flags
        self.namespace = self._namespace(flags)
        self.xname = self._vfs_name(self.raw_name, flags)
        self.form = form                       # sf / leaf-local / leaf-remote
        self.value = value                     # bytes，或 None（读不出来）
        self.value_len = value_len
        self.remote_blk = remote_blk
        self.truncated = truncated
        self.error = error
        self.incomplete = bool(flags & XFS_ATTR_INCOMPLETE)

    @staticmethod
    def _namespace(flags):
        if flags & XFS_ATTR_ROOT:
            return NS_ROOT
        if flags & XFS_ATTR_SECURE:
            return NS_SECURE
        if flags & XFS_ATTR_PARENT:
            return NS_PARENT
        return NS_USER

    @staticmethod
    def _vfs_name(raw, flags):
        text = raw.decode("utf-8", "replace")
        alias = ACL_VFS_NAME.get(bytes(raw))
        if alias is not None and (flags & XFS_ATTR_ROOT):
            return alias.decode("utf-8", "replace")
        if flags & XFS_ATTR_SECURE:
            return VFS_PREFIX[NS_SECURE] + text
        if flags & XFS_ATTR_ROOT:
            return VFS_PREFIX[NS_ROOT] + text
        if flags & XFS_ATTR_PARENT:
            return VFS_PREFIX[NS_PARENT] + text
        return VFS_PREFIX[NS_USER] + text

    @property
    def is_acl(self):
        return bytes(self.raw_name) in ACL_VFS_NAME and \
            bool(self.flags & XFS_ATTR_ROOT)

    def acl_entries(self):
        """把 system.posix_acl* 的值解成 [(tag, id, perm), ...]

        盘上格式 `struct xfs_acl { __be32 acl_cnt; xfs_acl_entry[] }`，
        每条 `{ __be32 ae_tag; __be32 ae_id; __be16 ae_perm; __be16 ae_pad; }`。
        非 ACL 或长度不自洽返回 None。
        """
        if not self.is_acl or not self.value or len(self.value) < 4:
            return None
        cnt = struct.unpack_from(">I", self.value, 0)[0]
        if cnt > 4096 or 4 + cnt * ACL_ENTRY_SIZE > len(self.value):
            return None
        out = []
        for i in range(cnt):
            tag, eid, perm = struct.unpack_from(
                ">IIH", self.value, 4 + i * ACL_ENTRY_SIZE)
            out.append((tag, eid, perm))
        return out

    def __repr__(self):
        return "<XfsAttr %s ns=%s %s %sB>" % (
            self.xname, self.namespace, self.form,
            self.value_len if self.value_len is not None else "?")


class XfsInode(object):
    __slots__ = ("ino", "offset", "version", "format", "mode", "nlink",
                 "size", "mtime", "ctime", "atime", "extents", "symlink",
                 "local_data", "nextents", "forkoff",
                 # fork 切分所需的原始信息（属性 fork 与核对偏移用）
                 "core", "litino", "raw", "data_fork", "attr_fork",
                 "aformat", "anextents", "fork_error")

    def __init__(self, **kw):
        for k in self.__slots__:
            setattr(self, k, kw.get(k))

    @property
    def is_dir(self):
        return _mode_type(self.mode) == "dir"

    @property
    def is_file(self):
        return _mode_type(self.mode) == "reg"

    @property
    def is_symlink(self):
        return _mode_type(self.mode) == "symlink"

    def __repr__(self):
        return "<XfsInode %d mode=0o%o %s fmt=%s>" % (
            self.ino, self.mode or 0, _mode_type(self.mode),
            FORMAT_NAME.get(self.format, "?"))


class Xfs(object):
    """XFS v4 / v5 只读"""

    def __init__(self, sub):
        self.sub = sub
        self._agf_cache = {}
        self._rmap_cache = {}
        self.last_rmap_status = None
        self._read_sb()

    # ---------------- 超级块 ----------------
    def _read_sb(self):
        s = self.sub.read(0, SUPERBLOCK_LEN)
        if len(s) < SUPERBLOCK_LEN:
            raise ValueError("镜像太短，读不到 XFS 超级块")
        if s[0:4] != XFS_SB_MAGIC:
            raise ValueError("不是 XFS（magic=%r）" % s[0:4])

        u16 = lambda o: struct.unpack_from(">H", s, o)[0]
        u32 = lambda o: struct.unpack_from(">I", s, o)[0]
        u64 = lambda o: struct.unpack_from(">Q", s, o)[0]

        self.blocksize = u32(4)
        self.dblocks = u64(8)
        self.rblocks = u64(16)
        self.rextents = u64(24)
        self.uuid = s[32:48].hex()
        self.logstart = u64(48)
        self.rootino = u64(56)
        self.rbmino = u64(64)
        self.rsumino = u64(72)
        self.rextsize = u32(80)
        self.agblocks = u32(84)
        self.agcount = u32(88)
        self.rbmblocks = u32(92)
        self.logblocks = u32(96)
        self.versionnum = u16(100)
        self.sectsize = u16(102)
        self.inodesize = u16(104)
        self.inopblock = u16(106)
        self.fname = u32(108)
        self.blocklog = u16(112)
        self.sectsize_bits = u16(114)
        self.inodelog = u16(116)
        self.inopblog = u16(118)
        self.agblklog = u16(120)
        self.rextslog = u16(122)
        self.inprogress = u8(s, 124)
        self.imax_pct = u8(s, 125)
        self.icount = u64(128)
        self.ifree = u64(136)
        self.fdblocks = u64(144)

        self.version = self.versionnum & 0x000F
        self.is_v5 = (self.version == 5)

        # v5 扩展
        self.meta_uuid = s[248:264].hex() if self.is_v5 else None
        self.features_compat = u32(208) if self.is_v5 else 0
        self.features_ro_compat = u32(212) if self.is_v5 else 0
        self.features_incompat = u32(216) if self.is_v5 else 0
        self.features_log_incompat = u32(220) if self.is_v5 else 0
        self.crc = u32(224) if self.is_v5 else 0

    def info(self):
        return {
            "format": "xfs",
            "version": self.version,
            "v5": self.is_v5,
            "blocksize": self.blocksize,
            "dblocks": self.dblocks,
            "agcount": self.agcount,
            "agblocks": self.agblocks,
            "inodesize": self.inodesize,
            "inopblock": self.inopblock,
            "rootino": self.rootino,
            "uuid": self.uuid,
            "meta_uuid": self.meta_uuid,
            "fname": self.fname,
            "inprogress": self.inprogress,
            "icount": self.icount,
            "ifree": self.ifree,
            "features_incompat": "0x%08X" % self.features_incompat,
        }

    # ---------------- AG ----------------
    def _ag_offset(self, agno):
        return agno * self.agblocks * self.blocksize

    def _ag_hdr(self, agno, index, length=512):
        """读 AG 头：0 = sb、1 = AGF、2 = AGI、3 = AGFL（按 sector 对齐）"""
        base = self._ag_offset(agno)
        sectsz = self.sectsize or 512
        return self.sub.read(base + index * sectsz, length)

    def agf(self, agno):
        """解析 `xfs_agf`（偏移见文件头 rmap 布局注释）。

        早先本模块从 magic 后直接读 seqno（把 versionnum 当成 seqno），
        roots/levels 因此整体前移 4 字节；这里按结构体重列。
        """
        if agno in self._agf_cache:
            return dict(self._agf_cache[agno])
        raw = self._ag_hdr(agno, 1, 512)
        out = {"agno": agno, "offset": self._ag_offset(agno), "present": False}
        if len(raw) < 64 or raw[0:4] != XFS_AGF_MAGIC:
            out["error"] = "AGF magic 不符（%r）" % (bytes(raw[0:4]),)
            self._agf_cache[agno] = dict(out)
            return out
        u32 = lambda o: struct.unpack_from(">I", raw, o)[0]
        out.update(
            present=True,
            version=u32(4),
            seqno=u32(8),
            length=u32(12),
            roots=[u32(16), u32(20), u32(24)],
            levels=[u32(28), u32(32), u32(36)],
            flfirst=u32(40),
            fllast=u32(44),
            flcount=u32(48),
            freeblks=u32(52),
            longest=u32(56),
            btreeblks=u32(60),
            uuid=bytes(raw[64:80]).hex() if len(raw) >= 80 else None,
            rmap_blocks=u32(80) if len(raw) >= 96 else None,
            refcount_blocks=u32(84) if len(raw) >= 96 else None,
            refcount_root=u32(88) if len(raw) >= 96 else None,
            refcount_level=u32(92) if len(raw) >= 96 else None,
        )
        if len(raw) >= 220:
            out["crc"] = struct.unpack_from("<I", raw, 216)[0]
        self._agf_cache[agno] = dict(out)
        return out

    def ag_info(self, agno):
        """读某个 AG 的 AGF / AGI 关键字段"""
        agf = self.agf(agno)
        out = {"agno": agno, "offset": self._ag_offset(agno)}
        if agf.get("present"):
            out.update(
                agf_magic="XAGF",
                agf_version=agf["version"],
                agf_seqno=agf["seqno"],
                agf_length=agf["length"],
                agf_roots=agf["roots"],
                agf_levels=agf["levels"],
                agf_flfirst=agf["flfirst"],
                agf_fllast=agf["fllast"],
                agf_freeblks=agf["freeblks"],
                agf_btreeblks=agf["btreeblks"],
                agf_rmap_root=agf["roots"][BTNUM_RMAP],
                agf_rmap_level=agf["levels"][BTNUM_RMAP],
                agf_rmap_blocks=agf["rmap_blocks"],
            )
        else:
            out["agf_error"] = agf.get("error")
        agi = self._ag_hdr(agno, 2, 512)
        if len(agi) >= 32 and agi[0:4] == XFS_AGI_MAGIC:
            # struct xfs_agi: magic@0 versionnum@4 seqno@8 length@12
            #                 count@16 root@20 level@24 freecount@28
            u32 = lambda o: struct.unpack_from(">I", agi, o)[0]
            out.update(
                agi_magic="XAGI",
                agi_version=u32(4),
                agi_seqno=u32(8),
                agi_length=u32(12),
                agi_count=u32(16),
                agi_root=u32(20),
                agi_level=u32(24),
                agi_freecount=u32(28),
            )
        return out

    # ---------------- inode ----------------
    def inode_offset(self, ino):
        """ino -> 镜像内绝对偏移"""
        bits = self.agblklog + self.inopblog
        agno = ino >> bits
        agino = ino & ((1 << bits) - 1)
        agbno = agino >> self.inopblog
        off_in_ag = (agino & ((1 << self.inopblog) - 1)) * self.inodesize
        return self._ag_offset(agno) + agbno * self.blocksize + off_in_ag

    def inode(self, ino):
        off = self.inode_offset(ino)
        raw = self.sub.read(off, self.inodesize)
        if len(raw) < 100:
            raise ValueError("inode 读不到（ino=%d off=%d）" % (ino, off))

        magic = raw[0:2]
        version = raw[4]
        fmt = raw[5]
        mode = struct.unpack_from(">H", raw, 2)[0]
        nlink_v1 = struct.unpack_from(">H", raw, 6)[0]
        # v2/v3: di_onlink@6 是 pad，真正的 nlink 在 di_nlink@16
        nlink = struct.unpack_from(">I", raw, 16)[0] if version >= 2 else nlink_v1
        size = struct.unpack_from(">q", raw, 56)[0]
        nblocks = struct.unpack_from(">Q", raw, 64)[0]
        forkoff = raw[82] if version >= 2 else 0
        aformat = raw[83] if version >= 2 else 0
        # 时间戳在 di_atime@32 / di_mtime@40 / di_ctime@48（各 sec u32 + nsec u32）。
        # 早先这里写成 24/32/40，把 v2 的 di_pad / v3 的 di_big_nextents 当成了 atime。
        atime = struct.unpack_from(">I", raw, 32)[0]
        mtime = struct.unpack_from(">I", raw, 40)[0]
        ctime = struct.unpack_from(">I", raw, 48)[0]

        # v3 有 176 字节的加长核；v1/v2 的核到 di_crc 为止 = 100 字节。
        # xfs_format.h: xfs_dinode_size() = version==3 ? sizeof(xfs_dinode)
        #                                        : offsetof(..., di_crc)
        core = 176 if version >= 3 else 100

        # di_nextents@76 与 di_anextents@80 共用一个 6 字节 union：
        #   NREXT64 未置位：nextents = u32@76，anextents = u16@80
        #   NREXT64 置位：  nextents = u64@24（di_big_nextents，与 di_pad /
        #                   di_flushiter 共用 union），anextents = u32@76
        #                   （di_big_anextents）
        flags2 = 0
        if version >= 3 and len(raw) >= 128:
            flags2 = struct.unpack_from(">Q", raw, 120)[0]
        if flags2 & XFS_DIFLAG2_NREXT64:
            nextents = struct.unpack_from(">Q", raw, 24)[0]
            anextents = struct.unpack_from(">I", raw, 76)[0]
        else:
            nextents = struct.unpack_from(">I", raw, 76)[0]
            if version >= 3:
                nextents |= struct.unpack_from(">I", raw, 24)[0] << 32
            anextents = struct.unpack_from(">H", raw, 80)[0]

        # ---- fork 切分（XFS_DFORK_DSIZE / XFS_DFORK_ASIZE）----
        # litino = XFS_LITINO = sb_inodesize - dinode 核长；
        # di_forkoff<<3 是属性 fork 相对 **data fork 起点** 的偏移。
        litino = max(0, self.inodesize - core)
        fork_error = None
        if forkoff:
            boff = forkoff << 3
            if boff > litino:
                fork_error = ("di_forkoff=%d -> 属性 fork 起点 %d 字节，超出 "
                              "literal 区 %d 字节" % (forkoff, boff, litino))
                dsize, asize = litino, 0
            else:
                dsize, asize = boff, litino - boff
        else:
            dsize, asize = litino, 0
        data_fork = raw[core:core + dsize]
        attr_fork = raw[core + dsize:core + dsize + asize] if asize else b""

        kw = dict(ino=ino, offset=off, version=version, format=fmt, mode=mode,
                  nlink=nlink, size=size, mtime=mtime, ctime=ctime, atime=atime,
                  nextents=nextents, forkoff=forkoff, extents=[], symlink=None,
                  local_data=None, core=core, litino=litino, raw=bytes(raw),
                  data_fork=bytes(data_fork), attr_fork=bytes(attr_fork),
                  aformat=aformat, anextents=anextents, fork_error=fork_error)

        if fmt == XFS_DINODE_FMT_LOCAL:
            n = size if 0 < size <= len(data_fork) else len(data_fork)
            kw["local_data"] = data_fork[:n]

        elif fmt == XFS_DINODE_FMT_EXTENTS:
            exts = []
            for i in range(min(nextents, 64)):
                off_e = i * 16
                if off_e + 16 > len(data_fork):
                    break
                # 位域交给 xfs_bmap.decode_bmbt_rec 统一处理：
                #   lo bit63 = unwritten；startoff 54 位；startblock 52 位；
                #   blockcount 21 位。早先这里按「2 位 state + 53 位 startoff」
                #   解，位宽是错的。
                exts.append(decode_bmbt_rec(data_fork, off_e))
            kw["extents"] = exts

        elif fmt == XFS_DINODE_FMT_BTREE:
            # bmap b-tree：内联根 xfs_bmdr_block → 外部 BMAP/BMA3 块，多级下钻。
            # 这里不再把 di_forkoff 交给 xfs_bmap 的两种 fork_len 猜测，而是把
            # 已按 XFS_DFORK_DSIZE 切好的 data fork 直接交出去（forkoff 语义已
            # 在上面确定：data fork 长 = forkoff<<3 或 litino）。
            recs = read_bmap(self.sub, data_fork, self.blocksize,
                             len(data_fork), 0)
            kw["extents"] = [(r["startblock"], r["blockcount"],
                              r["startoff"], r["state"]) for r in recs]

        return XfsInode(**kw)

    def read_file(self, inode):
        if inode.is_dir:
            return None
        if inode.is_symlink and inode.local_data is not None:
            return inode.local_data
        if inode.format == XFS_DINODE_FMT_LOCAL:
            return inode.local_data or b""
        if inode.format in (XFS_DINODE_FMT_EXTENTS, XFS_DINODE_FMT_BTREE):
            # b-tree 展开后的记录与 extent 是同一种四元组
            # (startblock, blockcount, startoff, state)，所以这里统一处理。
            # 按 startoff 排序是为了让乱序写入的 extent 也能按文件偏移摆对；
            # b-tree 出来的记录本来就已升序。
            recs = sorted(inode.extents or [], key=lambda r: r[2])
            out = bytearray()
            for startblock, blockcount, startoff, state in recs:
                n = blockcount * self.blocksize
                data = self.sub.read(startblock * self.blocksize, n)
                if state:                          # 1 = unwritten
                    data = b"\x00" * n
                out += data
                if inode.size and len(out) >= inode.size:
                    break
            return bytes(out[:inode.size] if inode.size else out)
        return None

    # ============================================================ 属性 fork
    #
    # 布局依据见文件头常量区注释。要点：
    #   · `di_forkoff << 3` 是属性 fork 相对 **data fork 起点**（dinode 核之后）
    #     的偏移；data fork 长 = forkoff<<3，属性 fork 长 = litino - forkoff<<3。
    #   · 短格式（XFS_DINODE_FMT_LOCAL）整个列表就住在 inode 的 literal 区。
    #   · 另两种格式里，属性叶块与远程值块都由**属性 fork 自己的 bmap** 描述
    #     （属性 fork 本质上是一个“私有文件”，bmap 记录就在 fork 头部）。
    #
    # 命名空间：盘上只存名字后缀，ROOT/SECURE/PARENT 在 flags 位里；
    # VFS 视图名由 `XfsAttr.xname` 还原，ACL 走 SGI_ACL_* → system.posix_acl_*。
    def attr_fork_info(self, inode):
        """把 fork 切分的中间量摊开，便于核对偏移算得对不对"""
        return {
            "ino": inode.ino,
            "forkoff": inode.forkoff,
            "fork_b_offset": (inode.forkoff or 0) << 3,     # XFS_FORKOFF_TO_B
            "core": inode.core,
            "litino": inode.litino,                          # XFS_LITINO
            "data_fork_len": len(inode.data_fork or b""),    # XFS_DFORK_DSIZE
            "attr_fork_len": len(inode.attr_fork or b""),    # XFS_DFORK_ASIZE
            "aformat": inode.aformat,
            "aformat_name": FORMAT_NAME.get(inode.aformat, "?"),
            "anextents": inode.anextents,
            "error": inode.fork_error,
        }

    def _attr_bmap_recs(self, inode):
        """属性 fork 的 bmap 记录：[(startoff, startblock, blockcount, state)]

        LOCAL 没有块；EXTENTS 的 xfs_bmbt_rec 就在属性 fork 头部（di_anextents
        条）；BTREE 走内联 xfs_bmdr_block + 外部块（复用 xfs_bmap）。
        """
        afmt = inode.aformat
        if afmt == XFS_DINODE_FMT_LOCAL or not inode.attr_fork:
            return []
        if afmt == XFS_DINODE_FMT_EXTENTS:
            out = []
            for i in range(min(inode.anextents or 0, 64)):
                off = i * 16
                if off + 16 > len(inode.attr_fork):
                    break
                sb, bc, so, st = decode_bmbt_rec(inode.attr_fork, off)
                out.append((so, sb, bc, st))
            return sorted(out)
        if afmt == XFS_DINODE_FMT_BTREE:
            try:
                recs = read_bmap(self.sub, inode.attr_fork, self.blocksize,
                                 len(inode.attr_fork), 0)
            except (XfsBmapError, ValueError):
                return []
            return [(r["startoff"], r["startblock"], r["blockcount"],
                     r["state"]) for r in recs]
        return []

    def _attr_block_read(self, fsb):
        if fsb is None or fsb < 0:
            return b""
        data = self.sub.read(fsb * self.blocksize, self.blocksize)
        return bytes(data) if data else b""

    def _attr_entries_from_sf(self, fork, out):
        """XFS_ATTR_local 短格式

        `struct xfs_attr_sf_hdr { __be16 totsize; __u8 count; __u8 padding; }`
        之后是紧挨着的 `xfs_attr_sf_entry { namelen; valuelen; flags;
        nameval[] }`；`totsize` 是整段列表字节数（xfs_attr_sf_endptr 用它），
        条目之间没有对齐填充，按 3+nlen+vlen 顺序走即可。
        """
        if len(fork) < ATTR_SF_HDR_SIZE:
            return 0
        totsize = struct.unpack_from(">H", fork, 0)[0]
        count = fork[2]
        limit = len(fork)
        if ATTR_SF_HDR_SIZE <= totsize <= len(fork):
            limit = totsize
        added = 0
        p = ATTR_SF_HDR_SIZE
        for _ in range(min(count, ATTR_MAX_ENTRIES)):
            if p + ATTR_SF_ENT_HDR > limit:
                break
            nlen = fork[p]
            vlen = fork[p + 1]
            flags = fork[p + 2]
            p += ATTR_SF_ENT_HDR
            if p + nlen + vlen > limit:
                break
            name = bytes(fork[p:p + nlen])
            value = bytes(fork[p + nlen:p + nlen + vlen])
            p += nlen + vlen
            if not name:
                continue
            out.append(XfsAttr(name, flags, "sf", value=value, value_len=vlen))
            added += 1
        return added

    def _attr_entries_from_leaf(self, block, inode, out):
        """属性叶块：`xfs_attr_leaf_entry[]` + 从块尾向前长的名字/值实体"""
        n = len(block)
        if n < ATTR_LEAF_HDR_SIZE_V5:
            return 0
        magic16 = struct.unpack_from(">H", block, 8)[0]
        if magic16 == ATTR3_LEAF_MAGIC:
            hlen, cnt_off = ATTR_LEAF_HDR_SIZE_V5, 56
        elif magic16 == ATTR_LEAF_MAGIC:
            hlen, cnt_off = ATTR_LEAF_HDR_SIZE_V4, 12
        else:
            return 0
        count = struct.unpack_from(">H", block, cnt_off)[0]
        added = 0
        for i in range(min(count, ATTR_MAX_ENTRIES)):
            eo = hlen + i * ATTR_LEAF_ENTRY_SIZE
            if eo + ATTR_LEAF_ENTRY_SIZE > n:
                break
            nameidx = struct.unpack_from(">H", block, eo + 4)[0]
            flags = block[eo + 6]
            if nameidx < hlen or nameidx >= n:
                continue
            if flags & XFS_ATTR_LOCAL:
                if nameidx + 3 > n:
                    continue
                vlen = struct.unpack_from(">H", block, nameidx)[0]
                nlen = block[nameidx + 2]
                if nameidx + 3 + nlen + vlen > n:
                    continue
                name = bytes(block[nameidx + 3:nameidx + 3 + nlen])
                value = bytes(block[nameidx + 3 + nlen:
                                    nameidx + 3 + nlen + vlen])
                if not name:
                    continue
                out.append(XfsAttr(name, flags, "leaf-local", value=value,
                                   value_len=vlen))
                added += 1
            else:
                if nameidx + 9 > n:
                    continue
                vblk, vlen = struct.unpack_from(">II", block, nameidx)
                nlen = block[nameidx + 8]
                if nameidx + 9 + nlen > n:
                    continue
                name = bytes(block[nameidx + 9:nameidx + 9 + nlen])
                if not name:
                    continue
                value, err, trunc = self._attr_remote_value(inode, vblk, vlen)
                out.append(XfsAttr(name, flags, "leaf-remote", value=value,
                                   value_len=vlen, remote_blk=vblk,
                                   truncated=trunc, error=err))
                added += 1
        return added

    def _attr_remote_value(self, inode, lblk, vlen):
        """取远程值。

        `xfs_attr_leaf_name_remote.valueblk` 是**属性 fork 的逻辑块号**：
        `xfs_attr_rmtval_get()` 里 `lblkno = args->rmtblkno` 之后直接
        `xfs_bmapi_read(..., XFS_BMAPI_ATTRFORK)`，即要靠属性 fork 自己的
        bmap 翻译成物理块（fs/xfs/libxfs/xfs_attr_remote.c）。v5 每块开头还有
        56 字节 `xfs_attr3_rmt_hdr`（'XARM'），有效负载从第 56 字节起。
        """
        if vlen <= 0:
            return b"", None, False
        if vlen > ATTR_MAX_VALUE:
            return b"", ("远程值 %d 字节超过上限 %d，跳过"
                         % (vlen, ATTR_MAX_VALUE)), True
        recs = self._attr_bmap_recs(inode)
        out = bytearray()
        cur = lblk
        remaining = vlen
        guard = 0
        while remaining > 0 and guard < 65536:
            guard += 1
            fsb = None
            for so, sb, bc, st in recs:
                if so <= cur < so + bc:
                    fsb = sb + (cur - so)
                    break
            if fsb is None:
                return bytes(out), "属性 fork 的 bmap 里找不到逻辑块 %d" % cur, True
            raw = self._attr_block_read(fsb)
            if not raw:
                return bytes(out), "远程值块 fsb=%d 读不到" % fsb, True
            if raw[0:4] == b"XARM" and len(raw) > ATTR3_RMT_HDR_SIZE:
                rm_bytes = struct.unpack_from(">I", raw, 8)[0]
                avail = len(raw) - ATTR3_RMT_HDR_SIZE
                payload = raw[ATTR3_RMT_HDR_SIZE:
                              ATTR3_RMT_HDR_SIZE + min(rm_bytes, avail)]
            else:
                payload = raw           # v4 远程值块没有块头
            payload = payload[:remaining]
            out += payload
            remaining -= len(payload)
            cur += 1
            if not payload:
                break
        return bytes(out[:vlen]), None, remaining > 0

    def _as_inode(self, obj):
        """把 XfsInode / inode 号 / 路径统一成 XfsInode"""
        if isinstance(obj, XfsInode):
            return obj
        if isinstance(obj, int) and not isinstance(obj, bool):
            return self.inode(obj)
        return self.lookup_path(str(obj))

    def xattrs(self, obj=None):
        """取对象的全部扩展属性，返回 `[XfsAttr, ...]`"""
        inode = self._as_inode(self.rootino if obj is None else obj)
        out = []
        if inode.fork_error:
            return out
        afmt = inode.aformat
        if afmt == XFS_DINODE_FMT_LOCAL:
            self._attr_entries_from_sf(inode.attr_fork or b"", out)
            return out
        if afmt in (XFS_DINODE_FMT_EXTENTS, XFS_DINODE_FMT_BTREE):
            for so, sb, bc, st in self._attr_bmap_recs(inode):
                for b in range(bc):
                    block = self._attr_block_read(sb + b)
                    if len(block) >= 10:
                        magic16 = struct.unpack_from(">H", block, 8)[0]
                        if magic16 in (ATTR_LEAF_MAGIC, ATTR3_LEAF_MAGIC):
                            self._attr_entries_from_leaf(block, inode, out)
                        # da node 块不参与寻址（叶块本身也在 bmap 里）；
                        # 'XARM' 远程值块由 _attr_remote_value 按需读取。
        return out

    def listxattr(self, obj=None, namespace=None):
        """`listxattr(2)` 等价的 VFS 视图名字列表

        `namespace` 按**VFS 名字前缀**过滤（`user` / `trusted` / `security` /
        `system`）。注意 ACL 的事：盘上它属于 ROOT 命名空间（flags 有
        XFS_ATTR_ROOT），但 VFS 显示成 `system.posix_acl_*`，所以
        `namespace="trusted"` 不会带出 ACL，`namespace="system"` 才会。
        要按盘上命名空间过滤请用 `xattrs()` + `XfsAttr.namespace`。
        """
        names = []
        for a in self.xattrs(obj):
            if a.incomplete:
                continue
            if namespace and not a.xname.startswith(namespace + "."):
                continue
            names.append(a.xname)
        return names

    def getxattr(self, obj, name):
        """`getxattr(2)` 等价；找不到返回 None

        `name` 既接受 VFS 视图名（`security.selinux`、`user.foo`、
        `system.posix_acl_access`），也接受盘上原始后缀（`selinux`）。
        """
        inode = self._as_inode(obj)
        if isinstance(name, bytes):
            want = name.decode("utf-8", "replace")
        else:
            want = str(name)
        suffix = want
        for pre in KNOWN_PREFIXES:
            if want.startswith(pre):
                suffix = want[len(pre):]
                break
        for a in self.xattrs(inode):
            if want == a.xname or want == a.name:
                return a.value
            if suffix and suffix in (a.name, a.xname):
                return a.value
        return None

    # ==================================================== rmap 反向映射
    #
    # 只有 `sb_features_ro_compat & XFS_SB_FEAT_RO_COMPAT_RMAPBT` 且 AGF 的
    # `agf_rmap_root` 非零才有 rmap b-tree；否则必须**明确报告**而不是抛异常。
    def has_rmapbt(self):
        return bool(self.is_v5 and
                    (self.features_ro_compat & XFS_SB_FEAT_RO_COMPAT_RMAPBT))

    def rmap_status(self, agno=0):
        """rmapbt 是否可用；不可用时给原因（不抛异常）"""
        out = {
            "available": False,
            "agno": agno,
            "reason": None,
            "root": None,
            "level": None,
            "sb_features_ro_compat": self.features_ro_compat,
        }
        if not self.is_v5:
            out["reason"] = ("v4 超级块：rmapbt 只在 v5（crc）文件系统上存在"
                             "（xfs_has_rmapbt() = has_crc && ro_compat 置位）")
            self.last_rmap_status = out
            return out
        if not (self.features_ro_compat & XFS_SB_FEAT_RO_COMPAT_RMAPBT):
            out["reason"] = ("sb_features_ro_compat=0x%08X 未置 "
                             "XFS_SB_FEAT_RO_COMPAT_RMAPBT(0x%02X)：该文件系统"
                             "未建 rmapbt"
                             % (self.features_ro_compat,
                                XFS_SB_FEAT_RO_COMPAT_RMAPBT))
            self.last_rmap_status = out
            return out
        agf = self.agf(agno)
        if not agf.get("present"):
            out["reason"] = "AGF 读不到：%s" % agf.get("error")
            self.last_rmap_status = out
            return out
        root = agf["roots"][BTNUM_RMAP]
        level = agf["levels"][BTNUM_RMAP]
        out["seqno"] = agf["seqno"]
        out["root"] = root
        out["level"] = level
        if not root:
            out["reason"] = "AGF.agf_rmap_root=0（AG%d 未建 rmapbt）" % agno
            self.last_rmap_status = out
            return out
        out["available"] = True
        self.last_rmap_status = out
        return out

    def _rmap_block(self, agno, agbno):
        off = self._ag_offset(agno) + agbno * self.blocksize
        return bytes(self.sub.read(off, self.blocksize) or b"")

    def _rmap_maxrecs(self, hlen, leaf):
        usable = max(0, self.blocksize - hlen)
        if leaf:
            return usable // RMAP_REC_SIZE
        return usable // (RMAP_KEY_SLOT + RMAP_PTR_SIZE)

    def _rmap_parse_rec(self, block, off, agno):
        startblock, blockcount = struct.unpack_from(">II", block, off)
        owner, roff = struct.unpack_from(">QQ", block, off + 8)
        non_inode = bool(owner & RMAP_FLAG_NON_INODE)
        return {
            "agno": agno,
            "agbno": startblock,
            "startblock": startblock,
            "blockcount": blockcount,
            "owner": owner,
            "owner_is_inode": not non_inode,
            "owner_name": RMAP_OWNER_NAME.get(owner) if non_inode else None,
            "offset_raw": roff,
            "offset": roff & XFS_RMAP_OFF_MASK,
            "attr_fork": bool(roff & XFS_RMAP_OFF_ATTR_FORK),
            "bmbt_block": bool(roff & XFS_RMAP_OFF_BMBT_BLOCK),
            "unwritten": bool(roff & XFS_RMAP_OFF_UNWRITTEN),
        }

    def _rmap_walk(self, agno, agbno, out, seen, depth=0):
        if depth > RMAP_MAX_DEPTH:
            raise ValueError("rmap b-tree 超深（>%d）" % RMAP_MAX_DEPTH)
        if agbno in seen:
            raise ValueError("rmap b-tree 成环/重复引用：AG%d agbno=%d"
                             % (agno, agbno))
        seen.add(agbno)
        block = self._rmap_block(agno, agbno)
        if len(block) < 16:
            raise ValueError("rmap 块越界：AG%d agbno=%d" % (agno, agbno))
        magic = struct.unpack_from(">I", block, 0)[0]
        hlen = RMAP_HDR_LEN.get(magic)
        if hlen is None:
            raise ValueError("rmap 块 magic 0x%08X 不认识（AG%d agbno=%d）"
                             % (magic, agno, agbno))
        blevel, numrecs = struct.unpack_from(">HH", block, 4)
        if blevel == 0:
            maxrecs = self._rmap_maxrecs(hlen, True)
            if numrecs > maxrecs:
                raise ValueError("rmap 叶块 bb_numrecs=%d > maxrecs=%d"
                                 % (numrecs, maxrecs))
            for i in range(numrecs):
                out.append(self._rmap_parse_rec(
                    block, hlen + i * RMAP_REC_SIZE, agno))
            return len(out)
        maxrecs = self._rmap_maxrecs(hlen, False)
        if numrecs > maxrecs:
            raise ValueError("rmap 内节点 bb_numrecs=%d > maxrecs=%d"
                             % (numrecs, maxrecs))
        ptr_off = hlen + maxrecs * RMAP_KEY_SLOT
        if ptr_off + numrecs * RMAP_PTR_SIZE > len(block):
            raise ValueError("rmap 指针区越界：AG%d agbno=%d ptr_off=%d"
                             % (agno, agbno, ptr_off))
        kids = [struct.unpack_from(">I", block,
                                   ptr_off + i * RMAP_PTR_SIZE)[0]
                for i in range(numrecs)]
        for k in kids:
            self._rmap_walk(agno, k, out, seen, depth + 1)
        return len(out)

    def rmap_records(self, agno=0):
        """返回 AG 内全部 rmap 记录（按 startblock / owner / offset 排序）"""
        st = self.rmap_status(agno)
        if not st["available"]:
            return []
        if agno in self._rmap_cache:
            return [dict(r) for r in self._rmap_cache[agno]]
        out = []
        self._rmap_walk(agno, st["root"], out, set())
        out.sort(key=lambda r: (r["startblock"], r["owner"], r["offset_raw"]))
        self._rmap_cache[agno] = out
        return [dict(r) for r in out]

    def rmap_lookup(self, agbno, agno=0):
        """给 AG 相对块号，返回覆盖该块的 rmap 记录列表

        rmapbt 未建立时返回 `[]`（原因见 `rmap_status()` /
        `last_rmap_status`），不抛异常。
        """
        return [r for r in self.rmap_records(agno)
                if r["startblock"] <= agbno < r["startblock"] + r["blockcount"]]

    def rmap_by_inode(self, ino, agno=None):
        """按 inode 反查它的物理块（数据/属性 fork、bmbt 块都在 rmap 里）"""
        if agno is None:
            ags = range(max(1, self.agcount or 1))
        else:
            ags = [agno]
        out = []
        for ag in ags:
            for r in self.rmap_records(ag):
                if r["owner_is_inode"] and r["owner"] == ino:
                    out.append(r)
        out.sort(key=lambda r: (r["agno"], r["startblock"], r["offset_raw"]))
        return out

    def rmap_blocks_of_inode(self, ino):
        """`rmap_by_inode` 的轻量视图：[(agno, agbno, blockcount, kind)]"""
        res = []
        for r in self.rmap_by_inode(ino):
            if r["attr_fork"]:
                kind = "attr"
            elif r["bmbt_block"]:
                kind = "bmbt"
            else:
                kind = "data"
            res.append((r["agno"], r["startblock"], r["blockcount"], kind))
        return res

    def rmap_summary(self):
        """每个 AG 报一次可用性与记录数，用于报告而不是异常"""
        rows = []
        for ag in range(max(1, self.agcount or 1)):
            st = self.rmap_status(ag)
            row = {"agno": ag, "available": st["available"],
                   "reason": st["reason"], "root": st["root"],
                   "level": st["level"], "records": 0}
            if st["available"]:
                row["records"] = len(self.rmap_records(ag))
            rows.append(row)
        return rows

    # ---------------- 目录 ----------------
    def listdir(self, inode=None):
        ino = inode or self.inode(self.rootino)
        if not ino.is_dir:
            raise ValueError("不是目录: %r" % ino)

        out = []
        if ino.format == XFS_DINODE_FMT_LOCAL:
            self._parse_dir_data(ino.local_data or b"", out)
        elif ino.format in (XFS_DINODE_FMT_EXTENTS, XFS_DINODE_FMT_BTREE):
            # extent 与 b-tree 展开后都是同一串块映射。b-tree 目录的叶子记录
            # 直接指向目录数据块，所以逐块判类型：dir2 块走 dir2 解析，
            # 其余仍按原短格式解析（短格式实际住在 inode 的 literal area，
            # 走不到这里，保留只是为了不改动既有行为）。
            for startblock, blockcount, startoff, state in \
                    sorted(ino.extents or [], key=lambda r: r[2]):
                for b in range(blockcount):
                    off = (startblock + b) * self.blocksize
                    data = self.sub.read(off, self.blocksize)
                    if not data:
                        continue
                    if bytes(data[0:4]) in DIR2_BLOCK_MAGICS:
                        self._parse_dir2_block(data, out)
                    else:
                        self._parse_dir_data(data, out)
        return out

    def _parse_dir_data(self, data, out):
        """解析 XFS 短格式（local）目录数据

        短格式目录结构：
          u8 count; u8 i8count; u32 parent_ino(8 或 4 字节);
          然后 count 个 xfs_dir2_sf_entry:
            u64 ino(8 或 4 字节); u8 namelen; u8 ftype; name[namelen]; u8 foffset
        """
        if len(data) < 6:
            return
        count = data[0]
        i8count = data[1]
        big = i8count > 0
        iw = 8 if big else 4
        p = 2 + iw                     # 跳过 parent ino

        for _ in range(count):
            if p + iw + 2 > len(data):
                break
            if big:
                ino = struct.unpack_from(">Q", data, p)[0]
            else:
                ino = struct.unpack_from(">I", data, p)[0]
            p += iw
            namelen = data[p]
            ftype = data[p + 1]
            p += 2
            name = data[p:p + namelen]
            p += namelen
            p += 1                     # foffset
            if not name:
                continue
            out.append(XfsEntry(name.decode("utf-8", "replace"), ino, ftype))

    # ---------------- dir2 目录块 ----------------
    # XFS 的块格式目录把目录项放在数据块里，有两种布局：
    #   · 块格式（XD2B / XDB3）：数据项 + 尾部 leaf 数组 + 最后 8 字节 (count, stale)
    #   · 数据块（XD2D / XDD3）：只有数据项，数据区起点之前是块头
    # dir2 数据项是：u64 inumber + u8 namelen + name[namelen] + u8 ftype，
    # 之后按 8 字节对齐。空闲区以 freetag 0xFFFF 开头，紧跟 u16 长度。
    def _parse_dir2_block(self, data, out):
        """解析 dir2 目录块；返回新增的条目数"""
        before = len(out)
        if len(data) < 16:
            return 0
        magic = bytes(data[0:4])
        bsize = len(data)
        if magic in (b"XD2B", b"XDB3"):
            # 块格式：尾部 8 字节是 (count, stale)，紧邻其前是 count 条 leaf 数组
            count, stale = struct.unpack_from(">II", data, bsize - 8)
            if count <= 0 or count * 8 + 8 > bsize:
                return 0
            leaf_start = bsize - 8 - count * 8
            live = count - stale if 0 <= stale <= count else count
            for i in range(live):
                addr = struct.unpack_from(">I", data, leaf_start + i * 8 + 4)[0]
                self._dir2_entry_at(data, addr, out)
            return len(out) - before

        # 数据块：数据区起点随版本不同，用「走完刚好到块尾」自校验挑一个
        best = None
        for start in self._dir2_data_offsets(magic):
            if start >= bsize:
                continue
            ents, used = self._walk_dir2_data(data, start)
            if best is None or used > best[0]:
                best = (used, ents)
            if used >= bsize:
                break
        if best:
            out.extend(best[1])
        return len(out) - before

    @staticmethod
    def _dir2_data_offsets(magic):
        """dir2 数据区可能的起点

        v5（XDD3）的块头是 48 字节 blk_hdr + 12 字节 best_free + 4 字节 pad =64，
        v4（XD2D）是 16 字节。这里把几种可能都当候选，交给
        `_walk_dir2_data` 用「走完刚好到块尾」来判别，不把版本头长度写死。
        """
        if magic == b"XDD3":
            return (64, 56, 48, 16)
        if magic == b"XD2D":
            return (16, 24)
        return (16,)

    def _walk_dir2_data(self, data, start):
        """从 start 起顺序走 dir2 数据项，返回 (条目列表, 走到的偏移)"""
        ents = []
        p = start
        n = len(data)
        guard = 0
        while p + 8 <= n:
            guard += 1
            if guard > 100000:
                break
            if struct.unpack_from(">H", data, p)[0] == DIR2_FREE_TAG:
                ln = struct.unpack_from(">H", data, p + 2)[0]
                if ln < 8 or p + ln > n:
                    break
                p += ln
                continue
            used = self._dir2_entry_at(data, p, ents)
            if not used:
                break
            p += used
        return ents, p

    def _dir2_entry_at(self, data, off, out):
        """解析 off 处的一条 dir2 数据项

        成功返回该条占用的字节数（含尾部对齐），不是有效项返回 None。
        """
        n = len(data)
        if off < 0 or off + 9 > n:
            return None
        if struct.unpack_from(">H", data, off)[0] == DIR2_FREE_TAG:
            return None
        ino = struct.unpack_from(">Q", data, off)[0]
        namelen = data[off + 8]
        if namelen == 0 or off + 9 + namelen + 1 > n:
            return None
        name = bytes(data[off + 9:off + 9 + namelen])
        ftype = data[off + 9 + namelen]
        used = (8 + 1 + namelen + 1 + 7) & ~7
        if off + used > n:
            return None
        out.append(XfsEntry(name.decode("utf-8", "replace"), ino, ftype))
        return used

    def walk(self, inode=None, _depth=0, _max=32):
        prefix = "" if inode is None else inode.name + "/" if hasattr(inode, "name") else ""
        for it in self.listdir(inode):
            yield prefix + it.name, it
            if it.is_dir and _depth < _max:
                try:
                    child = self.inode(it.inode)
                except Exception:
                    continue
                if child.is_dir:
                    for sn, si in self.walk(child, _depth + 1, _max):
                        yield prefix + it.name + "/" + sn, si

    def lookup_path(self, path):
        cur = self.inode(self.rootino)
        for part in [p for p in path.split("/") if p]:
            hit = None
            for it in self.listdir(cur):
                if it.name == part:
                    hit = it
                    break
            if hit is None:
                raise FileNotFoundError(path)
            cur = self.inode(hit.inode)
        return cur

    def read_path(self, path):
        return self.read_file(self.lookup_path(path))

    def find(self, pattern):
        return [(p, e) for p, e in self.walk() if pattern.lower() in p.lower()]


def u8(b, o):
    return b[o]


# ============================================================ 自检（合成镜像）
#
# 真实 XFS 镜像不可得时用合成数据验证：forkoff 切分、attr 短格式 / 叶块 /
# 远程值、rmap b-tree 的记录与内节点指针区，参数全部按内核头文件的宏算出来
# （不靠“能读通就算对”）。
if __name__ == "__main__":
    BLK = 4096
    SECT = 512
    INODE_SIZE = 512

    class Buf(object):
        """极简块设备：只暴露 read(off, n) 与 size"""
        def __init__(self, data):
            self.data = data
            self.size = len(data)

        def read(self, off, n):
            if off >= self.size or n <= 0:
                return b""
            return self.data[off:off + n]

    def _sb(img, blocksize, dblocks, agblocks, agcount, agblklog,
            rootino, ro_compat=0):
        img[0:4] = XFS_SB_MAGIC
        struct.pack_into(">I", img, 4, blocksize)
        struct.pack_into(">Q", img, 8, dblocks)
        img[32:48] = bytes(range(16))
        struct.pack_into(">Q", img, 56, rootino)
        struct.pack_into(">I", img, 84, agblocks)
        struct.pack_into(">I", img, 88, agcount)
        struct.pack_into(">H", img, 100, 5)          # versionnum -> v5
        struct.pack_into(">H", img, 102, SECT)
        struct.pack_into(">H", img, 104, INODE_SIZE)
        struct.pack_into(">H", img, 106, blocksize // INODE_SIZE)
        struct.pack_into(">H", img, 112, 12)         # blocklog
        struct.pack_into(">H", img, 116, 9)          # inodelog
        struct.pack_into(">H", img, 118, 3)          # inopblog
        struct.pack_into(">H", img, 120, agblklog)
        img[124] = 0                                 # inprogress
        struct.pack_into(">I", img, 212, ro_compat)  # features_ro_compat
        img[248:264] = bytes(range(16))              # meta_uuid

    def _agi(img, agno, agblocks, count, root, level, freecount=0):
        off = agno * agblocks * BLK + 2 * SECT
        img[off:off + 4] = XFS_AGI_MAGIC
        struct.pack_into(">I", img, off + 4, 1)          # versionnum
        struct.pack_into(">I", img, off + 8, agno)       # seqno
        struct.pack_into(">I", img, off + 12, agblocks)  # length
        struct.pack_into(">I", img, off + 16, count)
        struct.pack_into(">I", img, off + 20, root)
        struct.pack_into(">I", img, off + 24, level)
        struct.pack_into(">I", img, off + 28, freecount)

    def _agf(img, agno, agblocks, rmap_root, rmap_level):
        off = agno * agblocks * BLK + 1 * SECT
        img[off:off + 4] = XFS_AGF_MAGIC
        struct.pack_into(">I", img, off + 4, 1)          # versionnum
        struct.pack_into(">I", img, off + 8, agno)       # seqno
        struct.pack_into(">I", img, off + 12, agblocks)  # length
        struct.pack_into(">I", img, off + 16, 0)         # bno_root
        struct.pack_into(">I", img, off + 20, 0)         # cnt_root
        struct.pack_into(">I", img, off + 24, rmap_root)  # rmap_root
        struct.pack_into(">I", img, off + 28, 0)         # bno_level
        struct.pack_into(">I", img, off + 32, 0)         # cnt_level
        struct.pack_into(">I", img, off + 36, rmap_level)  # rmap_level

    # ---------------------------------------------------------------- 镜像 1
    def build_base():
        """1 个 AG、根目录 local、1 个 extent 文件、1 个 b-tree 文件与 b-tree
        目录；**没有** rmapbt（ro_compat=0），用来验证“未建 rmap 要报告”。"""
        AG_BLOCKS = 16
        img = bytearray(AG_BLOCKS * BLK)
        ROOT_INO = 8 * 3
        FILE_INO = 8 * 4
        _sb(img, BLK, AG_BLOCKS, AG_BLOCKS, 1, 4, ROOT_INO)
        _agi(img, 0, AG_BLOCKS, count=2, root=3, level=1)
        _agf(img, 0, AG_BLOCKS, rmap_root=0, rmap_level=0)

        def inode_off(ino):
            return (ino >> 3) * BLK + (ino & 7) * INODE_SIZE

        def mk_inode(ino, mode, fmt, size, data_body, nlink=1):
            off = inode_off(ino)
            hdr = bytearray(INODE_SIZE)
            hdr[0:2] = b"IN"
            struct.pack_into(">H", hdr, 2, mode)
            hdr[4] = 3               # version 3
            hdr[5] = fmt
            struct.pack_into(">I", hdr, 16, nlink)
            struct.pack_into(">q", hdr, 56, size)
            struct.pack_into(">I", hdr, 76, 0)      # nextents
            hdr[82] = 0                              # forkoff
            body = bytes(hdr[0:176]) + data_body
            img[off:off + len(body)] = body

        # 根目录（local 格式）：count=2, i8count=1(用 8 字节 ino)
        sf = bytearray()
        sf.append(2)             # count
        sf.append(1)             # i8count>0 -> 8 字节 ino
        sf += struct.pack(">Q", ROOT_INO)          # parent
        for nm, ino, ft in (("a.txt", FILE_INO, FT_REG),):
            sf += struct.pack(">Q", ino)
            sf.append(len(nm))
            sf.append(ft)
            sf += nm.encode()
            sf.append(0)         # foffset
        mk_inode(ROOT_INO, 0o040755, XFS_DINODE_FMT_LOCAL, len(sf), bytes(sf))

        # 文件 inode（extent 格式，1 个 extent 指向块 5）
        DATA_BLK = 5
        CONTENT = b"Hello XFS v5!\n" * 5
        file_hdr = bytearray(INODE_SIZE)
        file_hdr[0:2] = b"IN"
        struct.pack_into(">H", file_hdr, 2, 0o100644)
        file_hdr[4] = 3
        file_hdr[5] = XFS_DINODE_FMT_EXTENTS
        struct.pack_into(">I", file_hdr, 16, 1)
        struct.pack_into(">q", file_hdr, 56, len(CONTENT))
        struct.pack_into(">Q", file_hdr, 64, 1)          # nblocks
        struct.pack_into(">I", file_hdr, 76, 1)          # nextents
        ext = encode_bmbt_rec(DATA_BLK, 1, 0, 0)
        body = bytes(file_hdr[0:176]) + ext
        off = inode_off(FILE_INO)
        img[off:off + len(body)] = body
        img[DATA_BLK * BLK:DATA_BLK * BLK + len(CONTENT)] = CONTENT

        # b-tree 格式的 inode（di_format = 3）
        BT_FILE_INO = 8 * 6
        BT_DIR_INO = 8 * 7
        BMAP_LEAF = 8
        BT_D0, BT_D1 = 9, 10
        DIR_LEAF = 11
        DIR_DATA = 12

        PART0 = bytes(((i * 37) & 0xFF) for i in range(BLK))
        PART1 = bytes(((255 - i * 11) & 0xFF) for i in range(BLK))
        BT_SIZE = BLK + 100
        BT_EXPECT = (PART0 + PART1)[:BT_SIZE]
        img[BT_D0 * BLK:(BT_D0 + 1) * BLK] = PART0
        img[BT_D1 * BLK:(BT_D1 + 1) * BLK] = PART1

        def mk_bmap_leaf(fsb, recs):
            """外部 bmap b-tree 块（BMA3 = CRC 版，头 72 字节，level 0）"""
            blk = bytearray(BLK)
            blk[0:4] = b"BMA3"
            struct.pack_into(">H", blk, 4, 0)             # bb_level
            struct.pack_into(">H", blk, 6, len(recs))      # bb_numrecs
            struct.pack_into(">Q", blk, 24, fsb)           # bb_blkno
            p = 72
            for rec in recs:
                blk[p:p + 16] = encode_bmbt_rec(*rec)
                p += 16
            img[fsb * BLK:(fsb + 1) * BLK] = bytes(blk)

        # 内联根 xfs_bmdr_block：4 字节头 + keys 全在前 + ptrs 在 4+maxrecs*8
        FORK_LEN = INODE_SIZE - 176
        MAXRECS = (FORK_LEN - 4) // 16

        def mk_bmdr(level, keys, ptrs):
            root = bytearray(FORK_LEN)
            struct.pack_into(">HH", root, 0, level, len(ptrs))
            for i, k in enumerate(keys):
                struct.pack_into(">Q", root, 4 + i * 8, k)
            base = 4 + MAXRECS * 8
            for i, pv in enumerate(ptrs):
                struct.pack_into(">Q", root, base + i * 8, pv)
            return bytes(root)

        mk_bmap_leaf(BMAP_LEAF, [(BT_D0, 1, 0, 0), (BT_D1, 1, 1, 0)])
        mk_inode(BT_FILE_INO, 0o100644, XFS_DINODE_FMT_BTREE, BT_SIZE,
                 mk_bmdr(1, [0], [BMAP_LEAF]), nlink=1)

        mk_bmap_leaf(DIR_LEAF, [(DIR_DATA, 1, 0, 0)])
        db = bytearray(BLK)
        db[0:4] = b"XDD3"                              # v5 dir2 数据块
        struct.pack_into(">Q", db, 8, DIR_DATA)        # blkno
        dp = 64                                        # 数据区起点
        for dino, dname, dft in ((FILE_INO, "b.txt", FT_REG),
                                 (BT_FILE_INO, "big.bin", FT_REG)):
            nb = dname.encode()
            db[dp:dp + 8] = struct.pack(">Q", dino)
            db[dp + 8] = len(nb)
            db[dp + 9:dp + 9 + len(nb)] = nb
            db[dp + 9 + len(nb)] = dft
            dp += (8 + 1 + len(nb) + 1 + 7) & ~7
        struct.pack_into(">HH", db, dp, DIR2_FREE_TAG, BLK - dp)
        struct.pack_into(">II", db, 48, dp, BLK - dp)  # best_free[0]
        img[DIR_DATA * BLK:(DIR_DATA + 1) * BLK] = bytes(db)
        mk_inode(BT_DIR_INO, 0o040755, XFS_DINODE_FMT_BTREE, BLK,
                 mk_bmdr(1, [0], [DIR_LEAF]), nlink=2)

        fx = dict(bt_file=BT_FILE_INO, bt_dir=BT_DIR_INO,
                  bt_d0=BT_D0, bt_d1=BT_D1, bt_size=BT_SIZE,
                  bt_expect=BT_EXPECT, big_ino=BT_FILE_INO, file_ino=FILE_INO,
                  root_ino=ROOT_INO, root_off=inode_off(ROOT_INO))
        return bytes(img), CONTENT, fx

    # ---------------------------------------------------------------- 镜像 2
    def build_attr():
        """1 个 AG（64 块）：
             · 根目录列出 a(SF 属性) / b(叶块+远程值) / c(无属性)
             · a 的属性 fork 短格式 4 条（user./security./trusted./ACL）
             · b 的属性 fork 叶块格式：local 值 + 跨 2 块的远程值
             · rmap b-tree：level=1 根 -> level=0 叶（6 条记录）
        """
        AG_BLOCKS = 64
        img = bytearray(AG_BLOCKS * BLK)
        ROOT_INO = 8 * 3
        SF_INO = 8 * 4
        LEAF_INO = 8 * 5
        PLAIN_INO = 8 * 6
        DATA_BLK = 7
        LEAF_BLK = 8
        RMT0 = 9
        RMAP_LEAF = 11
        RMAP_ROOT = 12

        _sb(img, BLK, AG_BLOCKS, AG_BLOCKS, 1, 6, ROOT_INO,
            ro_compat=XFS_SB_FEAT_RO_COMPAT_RMAPBT)
        _agi(img, 0, AG_BLOCKS, count=5, root=3, level=1)
        _agf(img, 0, AG_BLOCKS, rmap_root=RMAP_ROOT, rmap_level=2)

        def inode_off(ino):
            return (ino >> 3) * BLK + (ino & 7) * INODE_SIZE

        def mk_inode(ino, mode, fmt, size, body, nlink=1, nextents=0,
                     forkoff=0, aformat=0, anextents=0, afork=b""):
            off = inode_off(ino)
            hdr = bytearray(INODE_SIZE)
            hdr[0:2] = b"IN"
            struct.pack_into(">H", hdr, 2, mode)
            hdr[4] = 3
            hdr[5] = fmt
            struct.pack_into(">I", hdr, 16, nlink)
            struct.pack_into(">q", hdr, 56, size)
            struct.pack_into(">I", hdr, 76, nextents)
            struct.pack_into(">H", hdr, 80, anextents)
            hdr[82] = forkoff
            hdr[83] = aformat
            raw = bytes(hdr[0:176]) + body
            if forkoff:
                dlen = forkoff << 3
                if len(raw) - 176 > dlen:
                    raise AssertionError("data fork 超出 forkoff 切分")
                raw += b"\x00" * (dlen - (len(raw) - 176))
                raw += afork
            img[off:off + len(raw)] = raw

        # ---- 根目录（短格式，3 个目录项）----
        sf = bytearray()
        sf.append(3)                       # count
        sf.append(1)                       # i8count > 0 -> 8 字节 ino
        sf += struct.pack(">Q", ROOT_INO)  # parent
        for nm, ino in ((b"a", SF_INO), (b"b", LEAF_INO), (b"c", PLAIN_INO)):
            sf += struct.pack(">Q", ino)
            sf.append(len(nm))
            sf.append(FT_REG)
            sf += nm
            sf.append(0)
        mk_inode(ROOT_INO, 0o040755, XFS_DINODE_FMT_LOCAL, len(sf), bytes(sf))

        # ---- a：属性 fork 短格式 ----
        acl = struct.pack(">I", 2)
        acl += struct.pack(">IIHH", 0x01, 0xFFFFFFFF, 0o6, 0)   # USER_OBJ rw
        acl += struct.pack(">IIHH", 0x04, 0xFFFFFFFF, 0o4, 0)   # OTHER r
        sf_attrs = [
            (b"foo", b"bar", 0),
            (b"selinux", b"system_u:object_r:etc_t:s0", XFS_ATTR_SECURE),
            (b"attr1", b"v1", XFS_ATTR_ROOT),
            (SGI_ACL_FILE, acl, XFS_ATTR_ROOT),
        ]
        body = bytearray()
        total = ATTR_SF_HDR_SIZE
        for nm, val, fl in sf_attrs:
            body += bytes((len(nm), len(val), fl)) + nm + val
            total += ATTR_SF_ENT_HDR + len(nm) + len(val)
        attr_sf = struct.pack(">HBB", total, len(sf_attrs), 0) + bytes(body)
        FORKOFF = 22                       # 22 << 3 = 176 字节
        mk_inode(SF_INO, 0o100644, XFS_DINODE_FMT_EXTENTS, 8,
                 encode_bmbt_rec(DATA_BLK, 1, 0, 0), nextents=1,
                 forkoff=FORKOFF, aformat=XFS_DINODE_FMT_LOCAL,
                 afork=attr_sf)

        # ---- b：属性 fork 叶块 + 远程值 ----
        remote_value = bytes(((i * 61) ^ 0x5A) & 0xFF for i in range(5000))
        attr_ext = encode_bmbt_rec(LEAF_BLK, 1, 0, 0) + \
            encode_bmbt_rec(RMT0, 2, 1, 0)
        mk_inode(LEAF_INO, 0o100644, XFS_DINODE_FMT_EXTENTS, 0, b"",
                 nextents=0, forkoff=FORKOFF, aformat=XFS_DINODE_FMT_EXTENTS,
                 anextents=2, afork=attr_ext)

        # 属性叶块：v5 头 80 字节，两条 entry（内联值 + 远程值）
        leaf = bytearray(BLK)
        struct.pack_into(">II", leaf, 0, 0xFFFFFFFF, 0xFFFFFFFF)  # forw/back
        struct.pack_into(">H", leaf, 8, ATTR3_LEAF_MAGIC)
        struct.pack_into(">H", leaf, 56, 2)               # count
        struct.pack_into(">H", leaf, 58, 12 + 12)         # usedbytes
        struct.pack_into(">H", leaf, 60, 96)              # firstused
        leaf[62] = 0                                      # holes
        leaf[63] = 0
        struct.pack_into(">HH", leaf, 64, 96, 24)         # freemap[0]
        struct.pack_into(">IHB", leaf, 80, 0, 96, XFS_ATTR_LOCAL)
        struct.pack_into(">IHB", leaf, 88, 0, 108, 0)
        struct.pack_into(">HB", leaf, 96, 5, 4)           # valuelen=5 namelen=4
        leaf[99:103] = b"leaf"
        leaf[103:108] = b"HELLO"
        struct.pack_into(">IIB", leaf, 108, 1, len(remote_value), 3)
        leaf[117:120] = b"big"
        img[LEAF_BLK * BLK:(LEAF_BLK + 1) * BLK] = bytes(leaf)

        # 远程值块：v5 每块 56 字节 'XARM' 头，负载从 56 起
        per = BLK - ATTR3_RMT_HDR_SIZE
        chunks = [remote_value[:per], remote_value[per:]]
        for idx, chunk in enumerate(chunks):
            blk = bytearray(BLK)
            blk[0:4] = b"XARM"
            struct.pack_into(">I", blk, 4, idx * per)      # rm_offset
            struct.pack_into(">I", blk, 8, len(chunk))     # rm_bytes
            blk[16:32] = bytes(range(16))                  # rm_uuid
            struct.pack_into(">Q", blk, 32, LEAF_INO)      # rm_owner
            struct.pack_into(">Q", blk, 40, RMT0 + idx)    # rm_blkno
            blk[ATTR3_RMT_HDR_SIZE:ATTR3_RMT_HDR_SIZE + len(chunk)] = chunk
            fsb = RMT0 + idx
            img[fsb * BLK:(fsb + 1) * BLK] = bytes(blk)

        # ---- c：没有任何属性 ----
        mk_inode(PLAIN_INO, 0o100644, XFS_DINODE_FMT_EXTENTS, 0, b"",
                 nextents=0)

        img[DATA_BLK * BLK:DATA_BLK * BLK + 8] = b"12345678"

        # ---- rmap b-tree ----
        recs = [
            (0, 3, (1 << 64) - 3, 0),                            # FS 元数据
            (3, 3, (1 << 64) - 7, 0),                            # inode chunk
            (DATA_BLK, 1, SF_INO, 0),                            # a 的数据块
            (LEAF_BLK, 1, LEAF_INO, XFS_RMAP_OFF_ATTR_FORK),     # b 的属性叶块
            (RMT0, 2, LEAF_INO,
             XFS_RMAP_OFF_ATTR_FORK | 1),                        # b 的远程值块
            (RMAP_LEAF, 2, (1 << 64) - 5, 0),                    # rmap 自己的块
        ]

        def rmap_block(magic, level, numrecs):
            blk = bytearray(BLK)
            struct.pack_into(">I", blk, 0, magic)
            struct.pack_into(">HH", blk, 4, level, numrecs)
            struct.pack_into(">II", blk, 8, 0xFFFFFFFF, 0xFFFFFFFF)  # 左右兄弟
            return blk

        leafb = rmap_block(RMAP_CRC_MAGIC, 0, len(recs))
        p = RMAP_HDR_LEN[RMAP_CRC_MAGIC]
        for sb_, bc_, own, roff in recs:
            struct.pack_into(">IIQQ", leafb, p, sb_, bc_, own, roff)
            p += RMAP_REC_SIZE
        img[RMAP_LEAF * BLK:(RMAP_LEAF + 1) * BLK] = bytes(leafb)

        # 根（level 1）：键槽 = 低键 20 + 高键 20；指针区在 56 + maxrecs*40
        maxrecs_internal = (BLK - RMAP_HDR_LEN[RMAP_CRC_MAGIC]) // \
            (RMAP_KEY_SLOT + RMAP_PTR_SIZE)
        rootb = rmap_block(RMAP_CRC_MAGIC, 1, 1)
        struct.pack_into(">IQQ", rootb,
                         RMAP_HDR_LEN[RMAP_CRC_MAGIC], 0, (1 << 64) - 3, 0)
        ptr_off = RMAP_HDR_LEN[RMAP_CRC_MAGIC] + maxrecs_internal * RMAP_KEY_SLOT
        struct.pack_into(">I", rootb, ptr_off, RMAP_LEAF)
        img[RMAP_ROOT * BLK:(RMAP_ROOT + 1) * BLK] = bytes(rootb)

        fx = dict(root_ino=ROOT_INO, sf_ino=SF_INO, leaf_ino=LEAF_INO,
                  plain_ino=PLAIN_INO, data_blk=DATA_BLK, leaf_blk=LEAF_BLK,
                  rmt0=RMT0, rmap_leaf=RMAP_LEAF, rmap_root=RMAP_ROOT,
                  remote_value=remote_value, acl=acl, forkoff=FORKOFF,
                  maxrecs_internal=maxrecs_internal, ptr_off=ptr_off)
        return bytes(img), fx

    def t01_sb_ag():
        img, _c, _fx = build_base()
        fs = Xfs(Buf(img))
        inf = fs.info()
        assert inf["version"] == 5 and inf["blocksize"] == 4096
        ag = fs.ag_info(0)
        assert ag["agf_magic"] == "XAGF" and ag["agi_magic"] == "XAGI"
        assert ag["agf_version"] == 1, ag["agf_version"]
        assert ag["agf_seqno"] == 0 and ag["agf_length"] == 16, ag
        assert ag["agf_roots"] == [0, 0, 0], ag["agf_roots"]
        assert ag["agi_count"] == 2 and ag["agi_root"] == 3 and \
            ag["agi_level"] == 1, ag
        return "sb/AG 头字段（AGF/AGI 按 struct 偏移重列）"

    def t02_dir_and_file():
        img, CONTENT, _fx = build_base()
        fs = Xfs(Buf(img))
        root = fs.inode(fs.rootino)
        assert root.is_dir and root.format == XFS_DINODE_FMT_LOCAL
        ents = fs.listdir(root)
        assert [e.name for e in ents] == ["a.txt"], ents
        assert fs.read_path("/a.txt") == CONTENT
        assert fs.xattrs("/a.txt") == []
        assert fs.listxattr("/a.txt") == []
        assert fs.getxattr("/a.txt", "user.foo") is None
        return "短格式目录 + extent 文件 + 无属性 fork 时返回空表"

    def t03_btree_inode():
        img, _c, FX = build_base()
        fs = Xfs(Buf(img))
        bfi = fs.inode(FX["bt_file"])
        assert bfi.format == XFS_DINODE_FMT_BTREE
        assert bfi.extents == [(FX["bt_d0"], 1, 0, 0), (FX["bt_d1"], 1, 1, 0)]
        assert fs.read_file(bfi) == FX["bt_expect"]
        bents = fs.listdir(fs.inode(FX["bt_dir"]))
        assert [e.name for e in bents] == ["b.txt", "big.bin"]
        return "bmap b-tree inode（data fork 独立切分后仍正确）"

    def t04_bmbt_bits():
        lo = (1 << 63) | (0x2A << 9) | 0x1
        hi = (0x5 << 21) | 0x7
        rec = decode_bmbt_rec(struct.pack(">QQ", lo, hi), 0)
        assert rec == ((1 << 43) | 5, 7, 0x2A, 1), rec
        assert encode_bmbt_rec(*rec) == struct.pack(">QQ", lo, hi)
        return "xfs_bmbt_rec 位域（state/startoff/startblock/blockcount）"

    def t05_timestamps():
        img, _c, FX = build_base()
        home = FX["root_off"]
        img2 = bytearray(img)
        struct.pack_into(">I", img2, home + 40, 0x22222222)
        struct.pack_into(">I", img2, home + 32, 0x11111111)
        r2 = Xfs(Buf(bytes(img2))).inode(FX["root_ino"])
        assert r2.mtime == 0x22222222 and r2.atime == 0x11111111, \
            (r2.atime, r2.mtime)
        return "di_atime@32 / di_mtime@40 偏移"

    def t06_forkoff_split():
        img, FX = build_attr()
        fs = Xfs(Buf(img))
        ino = fs.inode(FX["sf_ino"])
        info = fs.attr_fork_info(ino)
        assert info["forkoff"] == FX["forkoff"], info
        assert info["fork_b_offset"] == FX["forkoff"] << 3, info
        assert info["core"] == 176 and info["litino"] == 336, info
        assert info["data_fork_len"] == 176, info
        assert info["attr_fork_len"] == 160, info
        assert info["error"] is None
        # forkoff 越界：改成 60（60<<3=480 > litino 336）
        raw = bytearray(img)
        off = (FX["sf_ino"] >> 3) * BLK + (FX["sf_ino"] & 7) * INODE_SIZE
        raw[off + 82] = 60
        bad = Xfs(Buf(bytes(raw))).inode(FX["sf_ino"])
        assert bad.fork_error, "forkoff 越界未被发现"
        assert bad.attr_fork == b""
        assert Xfs(Buf(bytes(raw))).xattrs(FX["sf_ino"]) == []
        return "di_forkoff 切分（litino/core/data-attr 边界 + 越界保护）"

    def t07_attr_sf():
        img, FX = build_attr()
        fs = Xfs(Buf(img))
        names = fs.listxattr("/a")
        want = ["user.foo", "security.selinux", "trusted.attr1",
                "system.posix_acl_access"]
        assert names == want, names
        assert fs.getxattr("/a", "user.foo") == b"bar"
        assert fs.getxattr("/a", "security.selinux") == \
            b"system_u:object_r:etc_t:s0"
        assert fs.getxattr("/a", "trusted.attr1") == b"v1"
        assert fs.getxattr("/a", "selinux") == b"system_u:object_r:etc_t:s0"
        by = {a.xname: a for a in fs.xattrs("/a")}
        assert by["security.selinux"].namespace == NS_SECURE
        assert by["trusted.attr1"].namespace == NS_ROOT
        assert by["user.foo"].form == "sf"
        assert by["user.foo"].raw_name == b"foo"
        return "属性短格式 4 条（user./security./trusted./ACL）+ 命名空间还原"

    def t08_attr_acl():
        img, FX = build_attr()
        fs = Xfs(Buf(img))
        a = [x for x in fs.xattrs("/a") if x.xname == "system.posix_acl_access"]
        assert len(a) == 1, a
        assert a[0].value == FX["acl"], a[0].value
        assert a[0].acl_entries() == [(0x01, 0xFFFFFFFF, 0o6),
                                     (0x04, 0xFFFFFFFF, 0o4)], a[0].acl_entries()
        assert a[0].is_acl and a[0].namespace == NS_ROOT
        return "system.posix_acl_access：原始值 + 条目解码"

    def t09_attr_leaf_local():
        img, FX = build_attr()
        fs = Xfs(Buf(img))
        by = {a.xname: a for a in fs.xattrs("/b")}
        assert set(by) == {"user.leaf", "user.big"}, list(by)
        assert by["user.leaf"].form == "leaf-local"
        assert by["user.leaf"].value == b"HELLO"
        assert by["user.leaf"].flags & XFS_ATTR_LOCAL
        assert by["user.big"].form == "leaf-remote"
        assert by["user.big"].remote_blk == 1
        assert by["user.big"].value_len == len(FX["remote_value"])
        return "属性叶块：xfs_attr_leaf_entry + local 实体（nameidx 相对块首）"

    def t10_attr_remote():
        img, FX = build_attr()
        fs = Xfs(Buf(img))
        v = fs.getxattr("/b", "user.big")
        assert v == FX["remote_value"], (len(v), len(FX["remote_value"]))
        a = [x for x in fs.xattrs("/b") if x.xname == "user.big"][0]
        assert not a.truncated and a.error is None, (a.truncated, a.error)
        assert a.value_len == 5000 and len(v) == 5000
        return "远程值：valueblk（属性 fork 逻辑块）经 bmap 翻译 + 'XARM' 分块拼接"

    def t11_attr_absent():
        img, FX = build_attr()
        fs = Xfs(Buf(img))
        assert fs.xattrs("/c") == []
        assert fs.listxattr("/c") == []
        assert fs.getxattr("/c", "user.foo") is None
        assert fs.getxattr("/a", "user.nope") is None
        return "无属性 inode / 属性名不存在 → 空表、None（不抛异常）"

    def t12_rmap_status_present():
        img, FX = build_attr()
        fs = Xfs(Buf(img))
        st = fs.rmap_status(0)
        assert st["available"], st
        assert st["root"] == FX["rmap_root"] and st["level"] == 2, st
        assert fs.has_rmapbt()
        recs = fs.rmap_records(0)
        assert len(recs) == 6, len(recs)
        assert fs.last_rmap_status["available"]
        return "rmap 可用性（ro_compat 位 + AGF rmap 根/层）与 6 条记录"

    def t13_rmap_records_fields():
        img, FX = build_attr()
        fs = Xfs(Buf(img))
        recs = fs.rmap_records(0)
        assert [r["startblock"] for r in recs] == [0, 3, 7, 8, 9, 11], \
            [r["startblock"] for r in recs]
        fs_rec = [r for r in recs if r["startblock"] == 0][0]
        assert fs_rec["owner_name"] == "fs", fs_rec
        assert not fs_rec["owner_is_inode"]
        assert fs_rec["blockcount"] == 3
        ino_rec = [r for r in recs if r["startblock"] == 8][0]
        assert ino_rec["owner"] == FX["leaf_ino"] and ino_rec["owner_is_inode"]
        assert ino_rec["attr_fork"] and not ino_rec["bmbt_block"]
        assert ino_rec["offset_raw"] == XFS_RMAP_OFF_ATTR_FORK
        assert ino_rec["offset"] == 0
        return "xfs_rmap_rec：startblock/blockcount/owner/offset 与 offset 高 3 位"

    def t14_rmap_lookup():
        img, FX = build_attr()
        fs = Xfs(Buf(img))
        hit = fs.rmap_lookup(FX["leaf_blk"])
        assert len(hit) == 1 and hit[0]["owner"] == FX["leaf_ino"], hit
        assert hit[0]["attr_fork"] and hit[0]["offset"] == 0
        hit = fs.rmap_lookup(FX["rmt0"] + 1)      # 远程值第 2 块
        assert len(hit) == 1 and hit[0]["offset"] == 1, hit
        # 块 5 落在 (3,3) 这条记录里；块 20 在 6 条记录之外
        assert len(fs.rmap_lookup(5)) == 1 and \
            fs.rmap_lookup(5)[0]["owner_name"] == "inodes"
        assert fs.rmap_lookup(20) == []
        fs_meta = fs.rmap_lookup(2)
        assert fs_meta and fs_meta[0]["owner_name"] == "fs"
        return "rmap_lookup(agbno)：真正按块号命中（含 offset / attr 标志）"

    def t15_rmap_by_inode():
        img, FX = build_attr()
        fs = Xfs(Buf(img))
        recs = fs.rmap_by_inode(FX["leaf_ino"])
        assert [r["startblock"] for r in recs] == [FX["leaf_blk"], FX["rmt0"]], recs
        blocks = fs.rmap_blocks_of_inode(FX["leaf_ino"])
        assert blocks == [(0, FX["leaf_blk"], 1, "attr"),
                          (0, FX["rmt0"], 2, "attr")], blocks
        data = fs.rmap_by_inode(FX["sf_ino"])
        assert [r["startblock"] for r in data] == [FX["data_blk"]], data
        assert fs.rmap_blocks_of_inode(999999) == []
        return "按 inode 反查物理块（attr/data fork 分类 + 不存在的 inode 返回空）"

    def t16_rmap_absent_reports():
        img, _c, _fx = build_base()
        fs = Xfs(Buf(img))
        st = fs.rmap_status(0)
        assert not st["available"]
        assert st["reason"] and "RMAPBT" in st["reason"], st
        assert fs.rmap_records(0) == []          # 不抛异常
        assert fs.rmap_lookup(0) == []
        assert fs.rmap_by_inode(8 * 3) == []
        summary = fs.rmap_summary()
        assert len(summary) == 1 and not summary[0]["available"], summary
        # ro_compat 置位但 AGF 里 rmap 根为 0 的情形也要报告
        raw = bytearray(img)
        struct.pack_into(">I", raw, 212, XFS_SB_FEAT_RO_COMPAT_RMAPBT)
        st2 = Xfs(Buf(bytes(raw))).rmap_status(0)
        assert not st2["available"] and "agf_rmap_root=0" in st2["reason"], st2
        return "rmap 不存在 → 明确报告（ro_compat 未置位 / AGF 根为 0），不抛异常"

    def t17_rmap_internal_ptr():
        img, FX = build_attr()
        raw = img[FX["rmap_root"] * BLK:(FX["rmap_root"] + 1) * BLK]
        assert struct.unpack_from(">I", raw, 0)[0] == RMAP_CRC_MAGIC
        assert struct.unpack_from(">H", raw, 4)[0] == 1
        maxrecs = (BLK - 56) // 44
        assert maxrecs == FX["maxrecs_internal"] == 91, maxrecs
        assert FX["ptr_off"] == 56 + 91 * 40 == 3696, FX["ptr_off"]
        assert struct.unpack_from(">I", raw, 3696)[0] == FX["rmap_leaf"]
        # 按错误布局（hlen + maxrecs*4）摆指针必须解析不出记录
        broken = bytearray(img)
        rb = bytearray(raw)
        struct.pack_into(">I", rb, 3696, 0)
        struct.pack_into(">I", rb, 56 + 91 * 4, FX["rmap_leaf"])
        broken[FX["rmap_root"] * BLK:(FX["rmap_root"] + 1) * BLK] = rb
        try:
            Xfs(Buf(bytes(broken))).rmap_records(0)
        except ValueError:
            pass
        else:
            raise AssertionError("指针区偏移错误时不应还能解析出记录")
        return "rmap 内节点：键槽 40 / 指针区 56+maxrecs*40 / maxrecs=blocklen/44"

    def t18_struct_sizes():
        assert ATTR_LEAF_HDR_SIZE_V4 == 12 + 2 + 2 + 2 + 1 + 1 + 3 * 4 == 32
        assert ATTR_LEAF_HDR_SIZE_V5 == 56 + 8 + 3 * 4 + 4 == 80
        assert ATTR3_RMT_HDR_SIZE == 4 + 4 + 4 + 4 + 16 + 8 + 8 + 8 == 56
        assert RMAP_HDR_LEN[RMAP_CRC_MAGIC] == 8 + 48 == 56
        assert RMAP_HDR_LEN[RMAP_MAGIC] == 8 + 8 == 16
        assert RMAP_REC_SIZE == 24 and RMAP_KEY_SLOT == 2 * 20 == 40
        assert ACL_ENTRY_SIZE == 4 + 4 + 2 + 2 == 12
        return "结构体尺寸自洽（attr 叶头 32/80、XARM 56、RMB3 头 56、记录 24）"

    def _self_test():
        tests = [
            ("01 超级块 / AGF / AGI 字段偏移", t01_sb_ag),
            ("02 短格式目录 + extent 文件 + 无属性", t02_dir_and_file),
            ("03 bmap b-tree inode", t03_btree_inode),
            ("04 xfs_bmbt_rec 位域", t04_bmbt_bits),
            ("05 inode 时间戳偏移", t05_timestamps),
            ("06 di_forkoff 切分与越界保护", t06_forkoff_split),
            ("07 属性短格式（命名空间还原）", t07_attr_sf),
            ("08 ACL 值解码", t08_attr_acl),
            ("09 属性叶块 local 实体", t09_attr_leaf_local),
            ("10 属性远程值（跨块 + XARM 头）", t10_attr_remote),
            ("11 属性缺失 / 名字缺失", t11_attr_absent),
            ("12 rmap 可用性与记录数", t12_rmap_status_present),
            ("13 rmap 记录字段与 offset 标志", t13_rmap_records_fields),
            ("14 rmap_lookup 按块号命中", t14_rmap_lookup),
            ("15 按 inode 反查物理块", t15_rmap_by_inode),
            ("16 rmap 不存在 → 明确报告", t16_rmap_absent_reports),
            ("17 rmap 内节点指针区布局", t17_rmap_internal_ptr),
            ("18 结构体尺寸自洽", t18_struct_sizes),
        ]
        failed = 0
        for name, fn in tests:
            try:
                note = fn()
            except Exception as exc:                  # noqa: BLE001
                failed += 1
                print("FAIL %s: %s: %s" % (name, type(exc).__name__, exc))
            else:
                print("ok   %s  [%s]" % (name, note))
        if failed:
            print("\n%d/%d 项失败" % (failed, len(tests)))
            return 1
        print("\n%d/%d 项全部通过" % (len(tests), len(tests)))
        return 0

    raise SystemExit(_self_test())


