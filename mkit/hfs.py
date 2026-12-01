# ============================================================
#  ESK  ·  Calmgh06
#  Electronic Software Kit  |  EWF / NTFS / ext4 / APFS / VMDK / LVM2 / RAID5
# ============================================================
"""HFS / HFS+ 文件系统（Mac OS 标准卷，含 HFSX 大小写敏感变体）

对应 LovelyCarve 的「文件系统」中的 Apple HFS 家族。macOS 安装盘里的
Apple_HFS 分区、Time Machine 备份盘、老款 iPod、Mac 移动硬盘都是这个格式；
APFS 之前的 Mac 检材（10.12 及更早的系统盘、.dmg 分发包）基本全是 HFS+。

只依赖可读对象 sub.read(offset, size) / sub.size，不 import 第三方库。

已实现（HFS+ / HFSX）：
    · 卷头 HFSPlusVolumeHeader @1024（'H+' / 'HX'）；主卷头损坏时自动回退到
      卷尾 1024 处的备份卷头，并在 info() 里标出用的是哪一份
    · 五个特殊文件 fork：allocation / extents / catalog / attributes / startup
      （attributes 与 startup 只报位置和大小，不解析内容）
    · fork 按 extent 表读取；内联 8 段不够时查 extents overflow B-tree 续链
      （键 `HFSPlusExtentKey{forkType, fileID, startBlock}`，一次遍历建索引，
      按 startBlock 升序、去重、按 logicalSize 裁剪；extents overflow 文件
      自己超出 8 段时用定点迭代自举展开）
    · Catalog B-tree：节点描述符、BTHeaderRec、索引节点下钻、叶子链遍历、
      记录偏移表（表在节点尾部、逆序）、键比较（大小写折叠近似 HFS+ 的
      FastUnicodeCompare）
    · 目录项三类：文件夹(1)/文件(2)/线程(3,4)；UTF-16BE 名字、CNID、POSIX
      权限、Finder 信息、五个时间戳（HFS 1904 纪元）
    · 数据 fork 与资源 fork 双流读取；目录遍历、按名字/按路径查找
    · 卷名（根目录线程记录）、日志区位置、分配位图与未分配块区间
    · 目录项在镜像中的绝对偏移 rec_off，便于雕刻与交叉验证

部分实现：
    · deleted()：HFS+ 删除目录项时会把它从 B-tree 中摘除并合并/回收节点，
      磁盘上不存在 FAT 的 0xE5 那样的删除标记。这里只能做「未链接项」尽力
      检测：catalog 中存在记录、却无法从根目录按名字链到达的条目。真正被
      删除的旧条目要靠 B-tree 节点残余 / 未分配块雕刻，本模块不做。
    · children()/walk() 走的是「整表索引」：首次列目录时把整个 catalog
      读一遍建 {parentID: [HfsEntry]}，之后每个目录 O(1) 取表。几十万条
      记录的卷会占用可观内存（目录项常驻），换来遍历不被逐目录全表扫描拖死。

不实现（HFS+，明确未做）：
    · 任何写操作、journal 重放、Hot File 重定向、硬链接链语义
    · attributes B-tree 的扩展属性内容（只报 fork 位置与大小）
    · 压缩文件（AFS 压缩 / decmpfs）解压、Spotlight 索引、目录计数修复
    · HFS+ 的 B-tree 节点校验（nodeSize 与 fork 长度不整除时按容错处理）

HFS 经典（HFS Standard / Mac OS Standard，签名 'BD'）：
    · 已实现：MDB @1024 字段解析、卷名（MacRoman Pascal 串）、分配块参数、
      文件/目录计数、Catalog B 树遍历与文件读取、HFS+ wrapper 内嵌卷定位
      embedded_volume()
    · Catalog 的 fork 超过 3 个 extent 时，其余 extent 从 extents overflow
      B 树续上（MDB 的 drXTFlSize@0x82 / drXTExtRec@0x86 定位该文件；
      键 HFSExtKey{keyLength u8=7, forkType u8, fileID u32, startBlock u16}，
      记录体 3 个 HFSExtentRec{startBlock u16, blockCount u16}）
    · 文件级 fork 同样走通：HFSCatalogFile 的 dataExtents@74 / rsrcExtents@86
      自带 3 段，第 4 段及以后按 (forkType, fileID=filFlNum) 从 extents
      overflow 续链；记录里没有 extent 信息时才退回「首块 + 连续读」
    · 未实现/待校正：经典 Catalog 的目录记录与线程记录字段偏移与 Apple
      hfs_format.h 不一致（HFSCatalogFolder 的 createDate 实际在 @12、
      modifyDate @16，本模块按 @14/@18 读；HFSCatalogThread 的 parentID
      实际在 @10、nodeName @14，本模块按 @2/@6 读）。文件记录的偏移
      （fileID@20 / dataStartBlock@24 / dataLength@26 / dataExtents@74）
      已与规范对齐。目录记录这处偏差只影响日期与「目录名→CNID」映射，
      合成镜像上读写的都是零值/自身约定，所以自检看不出来；要在真实
      经典 HFS 卷上取准，需要连记录写入侧一起校正，属于另一处改动
"""

import datetime
import struct

__all__ = [
    "HfsPlus", "Hfs", "HfsEntry", "Fork",
    "HFS_EPOCH_DELTA", "HFS_PLUS_SIG", "HFSX_SIG", "HFS_SIG",
    "VOLUME_HEADER_OFFSET", "hfs_time", "hfs_to_unix", "unix_to_hfs",
    "probe", "open_volume",
]

# ------------------------------------------------------------
# 常量
# ------------------------------------------------------------
HFS_EPOCH_DELTA = 2082844800        # 1904-01-01 -> 1970-01-01 的秒数
_EPOCH = datetime.datetime(1904, 1, 1)

VOLUME_HEADER_OFFSET = 1024         # 主卷头 / MDB 都在这里
HFS_PLUS_SIG = 0x482B               # 'H+'
HFSX_SIG = 0x4858                   # 'HX'
HFS_SIG = 0x4244                    # 'BD'

# 卷属性位（Apple hfs_format.h 里的 enum 是位号，值是 1<<bit）
VOL_ATTR = {
    0x00000080: "kHFSVolumeHardwareLockBit",
    0x00000100: "kHFSVolumeUnmountedBit",
    0x00000200: "kHFSVolumeSparedBlocksBit",
    0x00000400: "kHFSVolumeNoCacheRequiredBit",
    0x00000800: "kHFSBootVolumeInconsistentBit",
    0x00001000: "kHFSCatalogNodeIDsReusedBit",
    0x00002000: "kHFSVolumeJournaledBit",
    0x00008000: "kHFSVolumeSoftwareLockBit",
    0x40000000: "kHFSContentProtectionBit",
    0x80000000: "kHFSUnusedNodeFixBit",
}

# 文件 / 文件夹记录 flags
REC_FLAGS = {
    0x0001: "kHFSFileLockedBit",
    0x0002: "kHFSThreadExistsBit",
    0x0004: "kHFSHasAttributesBit",
    0x0008: "kHFSHasSecurityBit",
    0x0010: "kHFSHasFolderCountBit",
    0x0020: "kHFSHasLinkChainBit",
    0x0040: "kHFSHasChildLinkBit",
    0x0080: "kHFSHasDateAddedBit",
}

# Catalog 记录类型
REC_FOLDER = 1
REC_FILE = 2
REC_FOLDER_THREAD = 3
REC_FILE_THREAD = 4

# Extents B-tree 的 forkType
FORK_DATA = 0x00
FORK_RSRC = 0xFF

# 特殊 CNID（Apple hfs_format.h）
CNID_ROOT_PARENT = 1
CNID_ROOT_FOLDER = 2
CNID_EXTENTS_FILE = 3
CNID_CATALOG_FILE = 4
CNID_ALLOCATION_FILE = 6
CNID_STARTUP_FILE = 7
CNID_ATTRIBUTES_FILE = 8
SPECIAL_CNIDS = {
    1: "kHFSRootParentID", 2: "kHFSRootFolderID", 3: "kHFSExtentsFileID",
    4: "kHFSCatalogFileID", 5: "kHFSBadBlockFileID", 6: "kHFSAllocationFileID",
    7: "kHFSStartupFileID", 8: "kHFSAttributesFileID",
    14: "kHFSRepairCatalogFileID", 15: "kHFSBogusExtentFileID",
}
CNID_FIRST_USER = 16            # kHFSFirstUserCatalogNodeID


# ------------------------------------------------------------
# 小工具
# ------------------------------------------------------------
def hfs_to_unix(value):
    """HFS 时间戳（1904 纪元，秒）-> Unix 时间戳（1970 纪元，秒）"""
    return int(value) - HFS_EPOCH_DELTA


def unix_to_hfs(value):
    """Unix 时间戳 -> HFS 时间戳"""
    return int(value) + HFS_EPOCH_DELTA


def hfs_time(value):
    """HFS 时间戳(u32) -> 'YYYY-MM-DD HH:MM:SS'（UTC）；0/越界返回 None"""
    if not value:
        return None
    try:
        dt = _EPOCH + datetime.timedelta(seconds=int(value))
    except (OverflowError, ValueError, OSError):
        return None
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def _unistr(buf, off, limit=None):
    """HFSUniStr255：u16 字符数 + UTF-16BE 数据。limit 为可用字节数上限"""
    if off + 2 > len(buf):
        return ""
    (n,) = struct.unpack_from(">H", buf, off)
    avail = len(buf) - (off + 2)
    if limit is not None:
        avail = min(avail, max(0, limit - 2))
    n = min(n, avail // 2, 255)
    raw = buf[off + 2:off + 2 + n * 2]
    return raw.decode("utf-16-be", "replace")


def _fold(name):
    """HFS+ 键比较用的折叠（近似 FastUnicodeCompare；非 ASCII 可能不完全一致）"""
    return (name or "").casefold()


def _pascal(buf, off, enc="mac_roman"):
    """Pascal 串（长度字节 + 数据），用于 drVN 这类字段"""
    if off >= len(buf):
        return ""
    n = buf[off]
    raw = buf[off + 1:off + 1 + min(n, 27)]
    try:
        return raw.decode(enc, "replace").strip("\x00 ")
    except Exception:
        return ""


def _attr_text(bits, table):
    return "|".join(v for k, v in sorted(table.items()) if bits & k) or "-"


# ------------------------------------------------------------
# fork（HFSPlusForkData，80 字节）
# ------------------------------------------------------------
class Fork(object):
    """HFSPlusForkData{ logicalSize u64, clumpSize u32, totalBlocks u32,
    extents[8]{startBlock u32, blockCount u32} }"""

    __slots__ = ("logical_size", "clump_size", "total_blocks", "extents",
                 "_segs", "_segs_id")

    def __init__(self, logical_size=0, clump_size=0, total_blocks=0, extents=None):
        self.logical_size = logical_size
        self.clump_size = clump_size
        self.total_blocks = total_blocks
        self.extents = list(extents or [])
        self._segs = None            # 解析后的 [(字节偏移, 字节长度)]
        self._segs_id = None         # 上面这份是按哪组 (fileID, forkType) 算的

    @classmethod
    def parse(cls, buf, off=0):
        if off + 80 > len(buf):
            return cls()
        (logical, clump, total) = struct.unpack_from(">QII", buf, off)
        exts = []
        for i in range(8):
            (st, cnt) = struct.unpack_from(">II", buf, off + 16 + i * 8)
            if cnt:
                exts.append((st, cnt))
        return cls(logical, clump, total, exts)

    def is_empty(self):
        return self.logical_size == 0 and not self.extents

    def __repr__(self):
        return "<Fork %dB %d extents>" % (self.logical_size, len(self.extents))


# ------------------------------------------------------------
# 目录项
# ------------------------------------------------------------
class HfsEntry(object):
    """HFS+ 目录项（文件夹 / 文件），线程记录不单独列给调用方"""

    __slots__ = ("name", "parent_id", "cnid", "is_dir", "record_type",
                 "size", "rsrc_size", "create", "modify", "attr_modify",
                 "access", "backup", "flags", "mode", "uid", "gid",
                 "link_count", "data_fork", "rsrc_fork",
                 "rec_off", "path")

    def __init__(self, **kw):
        for k in self.__slots__:
            setattr(self, k, kw.get(k))
        self.path = self.path or self.name

    @property
    def is_special(self):
        return (self.cnid or 0) in SPECIAL_CNIDS

    @property
    def flags_text(self):
        return _attr_text(self.flags or 0, REC_FLAGS)

    @property
    def mode_text(self):
        m = self.mode or 0
        return "%s%03o" % ("d" if self.is_dir else "-", m & 0o777)

    def __repr__(self):
        return "<HfsEntry %r %s %dB cnid=%s%s>" % (
            self.name, "DIR" if self.is_dir else "FILE", self.size or 0,
            self.cnid, " DELETED" if self.rec_off is None else "")


# ------------------------------------------------------------
# B-tree（Catalog / Extents 共用）
# ------------------------------------------------------------
class _BTree(object):
    """HFS+ 的 B 树读取器。

    节点描述符 BTNodeDescriptor{ fLink u32, bLink u32, kind i8, height u8,
    numRecords u16, reserved u16 } = 14 字节。kind 按 Apple BTree.h：
        kBTLeafNode  = -1    叶子
        kBTIndexNode =  0    索引（记录体是 4 字节子节点号）
        kBTHeaderNode=  1    头节点（描述符后紧跟 BTHeaderRec）
        kBTMapNode   =  2    节点分配位图
    记录偏移表放在节点尾部、逆序存放：第 i 条记录的偏移在 nodeSize-2*(i+1)。
    非头节点的偏移 14 处是「空闲空间偏移」，用作最后一条记录的结束位置。
    """

    KIND_LEAF = -1
    KIND_INDEX = 0
    KIND_HEADER = 1
    KIND_MAP = 2

    def __init__(self, fs, fork, name="btree"):
        self.fs = fs
        self.fork = fork
        self.name = name
        self.error = None
        self.node_size = 0
        self.root = 0
        self.first_leaf = 0
        self.last_leaf = 0
        self.depth = 0
        self.leaf_records = 0
        self.total_nodes = 0
        self.key_compare = 0
        self.attributes = 0
        self._cache = {}
        try:
            self._read_header()
        except Exception as e:                       # 树坏了不能让整个卷读不出来
            self.error = "%s: %s" % (name, e)

    # ---- 头节点 ----
    def _read_header(self):
        head = self.fs._fork_read_at(self.fork, 0, 512)
        if len(head) < 64:
            raise ValueError("B-tree 头节点读不到（fork 为空）")
        (ns,) = struct.unpack_from(">H", head, 32)
        if ns < 512 or ns > 65536 or (ns & (ns - 1)):
            ns = 4096
        self.node_size = ns
        node = self.fs._fork_read_at(self.fork, 0, ns)
        if len(node) < 120:
            raise ValueError("头节点不完整")
        (kind,) = struct.unpack_from(">b", node, 8)
        if kind != self.KIND_HEADER:
            raise ValueError("首节点 kind=%d，不是头节点" % kind)
        (self.depth, self.root, self.leaf_records, self.first_leaf,
         self.last_leaf, ns2, _max_key, self.total_nodes, _free,
         _r1, _clump, _btype, self.key_compare, self.attributes) = \
            struct.unpack_from(">HIIIIHHIHHIBBI", node, 14)
        if 512 <= ns2 <= 65536 and not (ns2 & (ns2 - 1)):
            self.node_size = ns2

    # ---- 节点 ----
    def node(self, n):
        if n < 0 or (self.total_nodes and n >= self.total_nodes):
            return b""
        hit = self._cache.get(n)
        if hit is not None:
            return hit
        data = self.fs._fork_read_at(self.fork, n * self.node_size, self.node_size)
        if not data:
            # 空结果不入缓存：fork 的 extent 链可能因为 extents overflow
            # 自举而变长，现在读不到的节点之后可能读得到
            return b""
        if len(self._cache) > 256:
            self._cache.clear()
        self._cache[n] = data
        return data

    def records(self, node):
        """-> (kind, [(rec_off, key_len, data_off, data_end), ...])"""
        ns = len(node)
        if ns < 16:
            return (-1, [])
        (kind,) = struct.unpack_from(">b", node, 8)
        (num,) = struct.unpack_from(">H", node, 10)
        num = min(num, max(0, (ns - 14) // 2))
        offs = []
        for i in range(num):
            p = ns - 2 * (i + 1)
            if p < 14:
                break
            (o,) = struct.unpack_from(">H", node, p)
            offs.append(o if 14 <= o <= ns - 2 else None)

        free = None
        if kind != self.KIND_HEADER:
            (free,) = struct.unpack_from(">H", node, 14)

        out = []
        for i, o in enumerate(offs):
            if o is None:
                continue
            (klen,) = struct.unpack_from(">H", node, o)
            dstart = o + 2 + klen
            if dstart & 1:
                dstart += 1
            end = None
            for o2 in offs[i + 1:]:
                if o2 is not None and o2 > o:
                    end = o2
                    break
            if end is None and free and free > dstart:
                end = free
            if end is None or end > ns:
                end = ns
            dstart = min(dstart, ns)
            end = max(end, dstart)
            out.append((o, klen, dstart, end))
        return (kind, out)

    def leaves(self):
        """沿 fLink 走完整条叶子链 -> (node_no, node_bytes)"""
        n = self.first_leaf
        seen = set()
        while n and n not in seen:
            seen.add(n)
            node = self.node(n)
            if not node:
                break
            yield (n, node)
            (n,) = struct.unpack_from(">I", node, 0)

    def iter_records(self):
        """所有叶子记录 -> (node_no, node, rec_off, key_len, data_off, data_end)"""
        for node_no, node in self.leaves():
            _kind, recs = self.records(node)
            for (off, klen, dstart, dend) in recs:
                yield (node_no, node, off, klen, dstart, dend)

    def __repr__(self):
        return "<_BTree %s node=%d nodes=%d depth=%d leaf=%d err=%s>" % (
            self.name, self.node_size, self.total_nodes, self.depth,
            self.leaf_records, self.error)


# ------------------------------------------------------------
# HFS+
# ------------------------------------------------------------
class HfsPlus(object):
    """HFS+ / HFSX 文件系统（只读）"""

    def __init__(self, sub):
        self.sub = sub
        self.using_backup = False
        self.header_off = VOLUME_HEADER_OFFSET
        self._cat = None
        self._ext_tree = None
        self._ext_error = None
        self._ext_index = None          # {(forkType, fileID): [(startBlock, exts)]}
        self._ext_busy = False          # extents 文件自举时的重入闸
        self._by_parent = None          # 懒加载的 parentID -> [HfsEntry]
        self._vol_name = None
        self.deleted_note = ""
        self._read_volume_header()

    # ================= 卷头 =================
    def _read_volume_header(self):
        sig, hdr, off = self._try_header(self.sub.read(VOLUME_HEADER_OFFSET, 512),
                                         VOLUME_HEADER_OFFSET)
        if hdr is None:
            alt = self.sub.size - 1024
            if alt > VOLUME_HEADER_OFFSET:
                sig, hdr, off = self._try_header(self.sub.read(alt, 512), alt)
                self.using_backup = hdr is not None
        if hdr is None:
            raise ValueError("不是 HFS+ 卷：@1024 与卷尾 1024 处都没有 H+/HX 签名")
        self.sig_word = sig
        self.header_off = off
        self.is_hfsx = (sig == HFSX_SIG)

        (self.version,) = struct.unpack_from(">H", hdr, 2)
        (self.attributes, self.last_mounted_version, self.journal_info_block,
         self.create_date, self.modify_date, self.backup_date,
         self.checked_date, self.file_count, self.folder_count,
         self.block_size, self.total_blocks, self.free_blocks,
         self.next_allocation, self.rsrc_clump_size, self.data_clump_size,
         self.next_catalog_id, self.write_count) = \
            struct.unpack_from(">17I", hdr, 4)
        (self.encodings_bitmap,) = struct.unpack_from(">Q", hdr, 72)
        self.finder_info = hdr[80:112]

        self.allocation_file = Fork.parse(hdr, 112)
        self.extents_file = Fork.parse(hdr, 192)
        self.catalog_file = Fork.parse(hdr, 272)
        self.attributes_file = Fork.parse(hdr, 352)
        self.startup_file = Fork.parse(hdr, 432)

        if not self.block_size:
            raise ValueError("卷头 blockSize 为 0")
        self.root_folder_id = CNID_ROOT_FOLDER

    @staticmethod
    def _try_header(buf, off):
        if len(buf) < 512:
            return (None, None, off)
        (sig,) = struct.unpack_from(">H", buf, 0)
        if sig not in (HFS_PLUS_SIG, HFSX_SIG):
            return (None, None, off)
        (version,) = struct.unpack_from(">H", buf, 2)
        (bsize,) = struct.unpack_from(">I", buf, 40)
        if not (4 <= version <= 5) or bsize == 0 or (bsize & (bsize - 1)):
            return (None, None, off)
        return (sig, buf, off)

    def info(self):
        d = {
            "fs": "HFSX" if self.is_hfsx else "HFS+",
            "signature": struct.pack(">H", self.sig_word).decode("ascii"),
            "version": self.version,
            "header_offset": self.header_off,
            "using_backup_header": self.using_backup,
            "journaled": bool(self.attributes & 0x00002000),
            "attributes": "0x%08X" % self.attributes,
            "attribute_names": _attr_text(self.attributes, VOL_ATTR),
            "last_mounted_version": self.last_mounted_version.to_bytes(
                4, "big").decode("ascii", "replace"),
            "journal_info_block": self.journal_info_block,
            "journal_offset": self.journal_info_block * self.block_size,
            "create_date": hfs_time(self.create_date),
            "modify_date": hfs_time(self.modify_date),
            "backup_date": hfs_time(self.backup_date),
            "checked_date": hfs_time(self.checked_date),
            "file_count": self.file_count,
            "folder_count": self.folder_count,
            "block_size": self.block_size,
            "total_blocks": self.total_blocks,
            "free_blocks": self.free_blocks,
            "volume_bytes": self.block_size * self.total_blocks,
            "used_bytes": self.block_size * (self.total_blocks - self.free_blocks),
            "next_allocation": self.next_allocation,
            "next_catalog_id": self.next_catalog_id,
            "write_count": self.write_count,
            "encodings_bitmap": "0x%016X" % self.encodings_bitmap,
            "allocation_file": {"size": self.allocation_file.logical_size,
                                "extents": self.allocation_file.extents},
            "extents_file": {"size": self.extents_file.logical_size,
                             "extents": self.extents_file.extents},
            "catalog_file": {"size": self.catalog_file.logical_size,
                             "extents": self.catalog_file.extents},
            "attributes_file": {"size": self.attributes_file.logical_size,
                                "extents": self.attributes_file.extents},
            "startup_file": {"size": self.startup_file.logical_size,
                             "extents": self.startup_file.extents},
            "volume_name": self.volume_name(),
        }
        if self._ext_error:
            d["extents_overflow_note"] = self._ext_error
        try:
            segs = self.fork_extents(self.catalog_file, CNID_CATALOG_FILE,
                                     FORK_DATA)
            d["catalog_segments"] = {
                "inline_extents": len(self.catalog_file.extents),
                "total_segments": len(segs),
                "from_extents_overflow": len(segs) - len(self.catalog_file.extents),
                "covered_bytes": sum(l for _, l in segs),
                "logical_size": self.catalog_file.logical_size,
            }
        except Exception as e:
            d["catalog_segments"] = {"error": str(e)}
        if self._cat is not None and not self._cat.error:
            d["catalog_tree"] = {
                "node_size": self._cat.node_size,
                "total_nodes": self._cat.total_nodes,
                "depth": self._cat.depth,
                "leaf_records": self._cat.leaf_records,
                "key_compare": {0: "FastUnicodeCompare(case-insensitive)",
                                0xBC: "kHFSBinaryCompare(case-sensitive)"}.get(
                                    self._cat.key_compare, self._cat.key_compare),
            }
        elif self._cat is not None:
            d["catalog_tree"] = {"error": self._cat.error}
        return d

    @property
    def case_sensitive(self):
        """HFSX + catalog 键比较类型为 'B'(0xBC) 才是大小写敏感"""
        cat = self._catalog_btree()
        return bool(self.is_hfsx and cat is not None and cat.key_compare == 0xBC)

    # ================= fork 读取 =================
    def _special_fork_id(self, fork):
        """特殊文件的 CNID / forkType（用于查 extents overflow）"""
        for f, cid in ((self.catalog_file, CNID_CATALOG_FILE),
                       (self.allocation_file, CNID_ALLOCATION_FILE),
                       (self.attributes_file, CNID_ATTRIBUTES_FILE),
                       (self.startup_file, CNID_STARTUP_FILE)):
            if fork is f:
                return (cid, FORK_DATA)
        return (None, None)

    def fork_extents(self, fork, file_id=None, fork_type=None):
        """把 fork 展开成 [(字节偏移, 字节长度), ...]（含 extents overflow 续链）

        HFSPlusForkData 里只有 8 个内联 extent 槽；第 9 段及以后记在
        extents overflow B 树里。结果缓存在 Fork._segs 上，并记下是用哪组
        (fileID, forkType) 算出来的——首次调用可能还不知道 fileID（_BTree
        读头节点时就是这样），那种情况下只能展开内联段，后面拿到 fileID
        时必须重算，否则「只有内联 8 段」会被缓存钉死。
        """
        if fork is self.extents_file:
            if self._ext_busy and fork._segs is not None:
                return fork._segs        # 自举迭代中的重入：用当前已展开的段
            return self._bootstrap_extents_file()
        want = (file_id, fork_type)
        if fork._segs is not None and fork._segs_id == want:
            return fork._segs
        segs = [(st * self.block_size, cnt * self.block_size)
                for (st, cnt) in fork.extents if cnt]
        need = fork.logical_size - sum(l for _, l in segs)
        if need > 0:
            if file_id is None:
                file_id, fork_type = self._special_fork_id(fork)
            if file_id is not None and fork_type is not None:
                try:
                    known = set(fork.extents)
                    for (st, cnt) in self._overflow_extents(file_id, fork_type,
                                                            need):
                        if (st, cnt) in known:
                            continue
                        known.add((st, cnt))
                        segs.append((st * self.block_size,
                                     cnt * self.block_size))
                        need -= cnt * self.block_size
                        if need <= 0:
                            break
                except Exception as e:
                    self._ext_error = str(e)
        fork._segs = segs
        fork._segs_id = want
        return segs

    def _bootstrap_extents_file(self):
        """extents overflow 文件自己的 fork：自举定点展开

        extents overflow 文件超过 8 段时，第 9 段及以后记在**它自己**的
        B 树里（forkType=0、fileID=kHFSExtentsFileID=3）。这里有自举循环，
        用定点迭代破：先用内联 8 段把树读到能查的程度 → 取到续链 →
        段变长 → 用变长后的字节流重读树 → 再取，直到段数不再增长（最多 3 轮）。
        迭代期间用 _ext_busy 挡住递归。
        """
        fork = self.extents_file
        bs = self.block_size
        segs = [(st * bs, cnt * bs) for (st, cnt) in fork.extents if cnt]
        self._ext_busy = True
        try:
            fork._segs = list(segs)
            fork._segs_id = ("extents-self", len(segs))
            for _round in range(3):
                need = fork.logical_size - sum(l for _, l in segs)
                if need <= 0:
                    break
                tree = self._extents_btree()
                if tree is None or tree.error:
                    break
                self._ext_tree = tree
                known = set()
                for (soff, slen) in segs:
                    known.add((soff // bs, slen // bs))
                grown = list(segs)
                for (st, cnt) in self._overflow_extents(
                        CNID_EXTENTS_FILE, FORK_DATA, need):
                    if (st, cnt) in known:
                        continue
                    known.add((st, cnt))
                    grown.append((st * bs, cnt * bs))
                    need -= cnt * bs
                    if need <= 0:
                        break
                if len(grown) == len(segs):
                    break
                segs = grown
                fork._segs = list(segs)
                fork._segs_id = ("extents-self", len(segs))
                self._ext_index = None        # 树可能多露出节点，索引作废
                if self._ext_tree is not None:
                    self._ext_tree._cache.clear()
        finally:
            self._ext_busy = False
            fork._segs = list(segs)
            fork._segs_id = ("extents-self", len(segs))
        return fork._segs

    def _fork_read_at(self, fork, off, size):
        if size <= 0 or off < 0:
            return b""
        segs = fork._segs
        if segs is None:
            segs = self.fork_extents(fork)
        end_want = off + size
        if fork.logical_size:
            end_want = min(end_want, fork.logical_size)
        if end_want <= off:
            return b""
        out = []
        cur = 0
        for (soff, slen) in segs:
            seg_end = cur + slen
            if seg_end > off and cur < end_want:
                a = max(off, cur)
                b = min(end_want, seg_end)
                chunk = self.sub.read(soff + (a - cur), b - a)
                out.append(chunk)
                if len(chunk) < b - a:
                    break
            cur = seg_end
            if cur >= end_want:
                break
        return b"".join(out)

    def _fork_map(self, fork, foff):
        """fork 内逻辑偏移 -> 卷内绝对偏移（跨 extent 查表）；越界返回 None"""
        if foff < 0:
            return None
        segs = fork._segs if fork._segs is not None else self.fork_extents(fork)
        acc = 0
        for (soff, slen) in segs:
            if foff < acc + slen:
                return soff + (foff - acc)
            acc += slen
        return None

    def read_fork(self, fork, limit=None):
        """读整个 fork（默认按 logicalSize 截断）"""
        size = fork.logical_size or sum(l for _, l in self.fork_extents(fork))
        if limit:
            size = min(size, limit)
        return self._fork_read_at(fork, 0, size)

    # ================= Extents overflow =================
    def _extents_btree(self):
        if self._ext_tree is None:
            if self.extents_file.is_empty():
                self._ext_error = "卷上没有 extents overflow 文件"
                return None
            tree = _BTree(self, self.extents_file, "extents")
            # 构造 _BTree 会读头节点 -> fork_extents -> 自举；自举内部又需要
            # 一棵树去查续链，那棵树可能已经把 self._ext_tree 填上了。
            # 谁先建成就留谁，避免白建两棵。
            if self._ext_tree is None:
                self._ext_tree = tree
            if self._ext_tree.error:
                self._ext_error = self._ext_tree.error
        return self._ext_tree

    def _ext_overflow_index(self):
        """extents overflow B-tree 的一次性索引

        -> {(forkType, fileID): [(startBlock, [(st, cnt), ...]), ...]}

        键 HFSPlusExtentKey{ keyLength u16, forkType u8, pad u8, fileID u32,
        startBlock u32 }（Apple hfs_format.h），keyLength 不含自身 2 字节，
        所以 klen == 10；记录体是 8 个 HFSPlusExtentDescriptor（64 字节）。
        同一 fork 的多条记录按 startBlock 递增排列，这个 startBlock 才是
        「续链位置」的判据——只按 (forkType, fileID) 前缀收集、不看 startBlock
        的排序，遇到陈旧/乱序记录时会把链拼错。
        """
        if self._ext_index is not None:
            return self._ext_index
        idx = {}
        tree = self._extents_btree()
        if tree is not None and not tree.error:
            for _n, node, off, klen, dstart, _dend in tree.iter_records():
                if klen < 10 or off + 12 > len(node):
                    continue
                (ftype, _pad, fid, start) = struct.unpack_from(">BBII",
                                                              node, off + 2)
                exts = []
                for i in range(8):
                    p = dstart + i * 8
                    if p + 8 > len(node):
                        break
                    (st, cnt) = struct.unpack_from(">II", node, p)
                    if cnt:
                        exts.append((st, cnt))
                idx.setdefault((ftype, fid), []).append((start, exts))
        for lst in idx.values():
            lst.sort(key=lambda t: t[0])
        self._ext_index = idx
        return idx

    def _overflow_extents(self, file_id, fork_type, wanted_bytes=None):
        """查 extents overflow B-tree，返回该 fork 的全部补充 extent

        wanted_bytes 给出时，累积覆盖够用就停（避免把陈旧记录多算进来）。
        """
        out = []
        covered = 0
        for _start, exts in self._ext_overflow_index().get(
                (fork_type, file_id), ()):
            for (st, cnt) in exts:
                out.append((st, cnt))
                covered += cnt * self.block_size
            if wanted_bytes is not None and covered >= wanted_bytes:
                break
        return out

    # ================= Catalog B-tree =================
    def _catalog_btree(self):
        if self._cat is None:
            if self.catalog_file.is_empty():
                self._cat = _BTree(self, Fork(), "catalog")
                self._cat.error = "卷头里 catalogFile 为空（fork 损坏？）"
            else:
                self._cat = _BTree(self, self.catalog_file, "catalog")
                # catalog 自己的 extent 可能要 overflow 续链
                self.fork_extents(self.catalog_file, CNID_CATALOG_FILE, FORK_DATA)
        return self._cat

    @staticmethod
    def _cat_key(node, off, klen):
        """HFSPlusCatalogKey{ keyLength u16, parentID u32, nodeName HFSUniStr255 }"""
        koff = off + 2
        if klen < 6 or koff + 6 > len(node):
            return None
        (parent_id,) = struct.unpack_from(">I", node, koff)
        name = _unistr(node, koff + 4, klen - 4)
        return {"parent_id": parent_id, "name": name}

    def iter_catalog(self):
        """遍历 catalog 全部叶子记录 -> (key, node, data_off, 卷内绝对偏移)"""
        cat = self._catalog_btree()
        if cat is None or cat.error:
            return
        for node_no, node, rec_off, klen, dstart, _dend in cat.iter_records():
            key = self._cat_key(node, rec_off, klen)
            if key is None:
                continue
            foff = node_no * cat.node_size + rec_off
            abs_off = self._fork_map(cat.fork, foff)
            yield (key, node, dstart, foff if abs_off is None else abs_off)

    def _entry_from(self, key, node, dstart, rec_off):
        """把 catalog 记录体解析成 HfsEntry；线程记录返回 record_type 3/4 的字典"""
        if dstart + 2 > len(node):
            return None
        (rtype,) = struct.unpack_from(">h", node, dstart)
        try:
            if rtype == REC_FOLDER:
                (flags, valence, cnid) = struct.unpack_from(">HII", node, dstart + 2)
                (create, modify, attr_mod, access, backup) = \
                    struct.unpack_from(">IIIII", node, dstart + 12)
                (uid, gid, admin_flags, owner_flags, mode, special) = \
                    struct.unpack_from(">IIBBHI", node, dstart + 32)
                return HfsEntry(
                    name=key["name"], parent_id=key["parent_id"], cnid=cnid,
                    is_dir=True, record_type=rtype, size=0, rsrc_size=0,
                    create=hfs_time(create), modify=hfs_time(modify),
                    attr_modify=hfs_time(attr_mod), access=hfs_time(access),
                    backup=hfs_time(backup), flags=flags, mode=mode,
                    uid=uid, gid=gid, link_count=special or 1,
                    data_fork=Fork(), rsrc_fork=Fork(),
                    rec_off=rec_off, path=key["name"],
                )
            if rtype == REC_FILE:
                (flags, _res, cnid) = struct.unpack_from(">HII", node, dstart + 2)
                (create, modify, attr_mod, access, backup) = \
                    struct.unpack_from(">IIIII", node, dstart + 12)
                (uid, gid, _af, _of, mode, special) = \
                    struct.unpack_from(">IIBBHI", node, dstart + 32)
                data_fork = Fork.parse(node, dstart + 88)
                rsrc_fork = Fork.parse(node, dstart + 168)
                return HfsEntry(
                    name=key["name"], parent_id=key["parent_id"], cnid=cnid,
                    is_dir=False, record_type=rtype,
                    size=data_fork.logical_size, rsrc_size=rsrc_fork.logical_size,
                    create=hfs_time(create), modify=hfs_time(modify),
                    attr_modify=hfs_time(attr_mod), access=hfs_time(access),
                    backup=hfs_time(backup), flags=flags, mode=mode,
                    uid=uid, gid=gid, link_count=special or 1,
                    data_fork=data_fork, rsrc_fork=rsrc_fork,
                    rec_off=rec_off, path=key["name"],
                )
            if rtype in (REC_FOLDER_THREAD, REC_FILE_THREAD):
                (parent_id,) = struct.unpack_from(">I", node, dstart + 4)
                return {"record_type": rtype, "thread": True,
                        "cnid": key["parent_id"], "parent_id": parent_id,
                        "name": _unistr(node, dstart + 8, 512)}
        except struct.error:
            return None
        return None

    def _catalog_fast_lookup(self, parent_id, name):
        """沿索引节点下钻到叶子，找到 (parentID, name) 对应记录"""
        cat = self._catalog_btree()
        if cat is None or cat.error:
            return None
        want = _fold(name)
        node_no = cat.root
        for _ in range(32):
            node = cat.node(node_no)
            if not node:
                return None
            kind, recs = cat.records(node)
            if kind == _BTree.KIND_LEAF:
                for (off, klen, dstart, _dend) in recs:
                    k = self._cat_key(node, off, klen)
                    if k and k["parent_id"] == parent_id and _fold(k["name"]) == want:
                        foff = node_no * cat.node_size + off
                        abs_off = self._fork_map(cat.fork, foff)
                        return self._entry_from(
                            k, node, dstart, foff if abs_off is None else abs_off)
                return None
            if kind != _BTree.KIND_INDEX:
                return None
            child = None
            for (off, klen, dstart, _dend) in recs:
                k = self._cat_key(node, off, klen)
                if k is None or dstart + 4 > len(node):
                    continue
                if k["parent_id"] < parent_id or (
                        k["parent_id"] == parent_id and _fold(k["name"]) <= want):
                    (child,) = struct.unpack_from(">I", node, dstart)
            if child is None and recs:
                (child,) = struct.unpack_from(">I", node, recs[0][2])
            if not child:
                return None
            node_no = child
        return None

    def lookup(self, parent_id, name):
        """按 (父 CNID, 名字) 找目录项；先走 B-tree 索引，失败再全扫描兜底"""
        hit = self._catalog_fast_lookup(parent_id, name)
        if hit is not None:
            return hit
        want = _fold(name)
        for key, node, dstart, rec_off in self.iter_catalog():
            if key["parent_id"] != parent_id or _fold(key["name"]) != want:
                continue
            ent = self._entry_from(key, node, dstart, rec_off)
            if isinstance(ent, HfsEntry):
                return ent
        return None

    def lookup_path(self, path):
        """按 / 分隔的路径找目录项，返回 HfsEntry（找不到 None）"""
        cur_id = self.root_folder_id
        cur = None
        parts = [p for p in (path or "").split("/") if p and p != "."]
        for part in parts:
            ent = self.lookup(cur_id, part)
            if ent is None or not isinstance(ent, HfsEntry):
                return None
            cur = ent
            if ent.is_dir:
                cur_id = ent.cnid
            elif part != parts[-1]:
                return None
        if cur is None:
            cur = HfsEntry(name="", parent_id=CNID_ROOT_PARENT,
                           cnid=self.root_folder_id, is_dir=True,
                           record_type=REC_FOLDER, size=0, rsrc_size=0,
                           data_fork=Fork(), rsrc_fork=Fork(), rec_off=None,
                           path="")
        return cur

    # ================= 卷名 / 根 =================
    def volume_name(self):
        """根目录的线程记录里存着卷名（key 为 (CNID=2, 空名)）"""
        if self._vol_name is not None:
            return self._vol_name
        self._vol_name = ""
        for key, node, dstart, rec_off in self.iter_catalog():
            if key["parent_id"] != CNID_ROOT_FOLDER or key["name"]:
                continue
            ent = self._entry_from(key, node, dstart, rec_off)
            if isinstance(ent, dict) and ent.get("thread"):
                self._vol_name = ent.get("name") or ""
                break
        return self._vol_name

    def root_entry(self):
        """伪根目录项（CNID=2），用于 walk 起点"""
        return HfsEntry(name="", parent_id=CNID_ROOT_PARENT,
                        cnid=CNID_ROOT_FOLDER, is_dir=True,
                        record_type=REC_FOLDER, size=0, rsrc_size=0, flags=0,
                        mode=0o40755, uid=0, gid=0, link_count=1,
                        create=hfs_time(self.create_date),
                        modify=hfs_time(self.modify_date),
                        data_fork=Fork(), rsrc_fork=Fork(),
                        rec_off=None, path="")

    # ================= 目录 =================
    def index(self):
        """懒加载的 whole-catalog 索引：{parentID: [HfsEntry, ...]}

        首次调用会把整个 catalog 扫一遍（O(记录数)），之后列目录为 O(1)
        取表。真实卷上 catalog 动辄几十万条记录，这样比每个目录扫一遍全表
        快得多；代价是内存里保留一份目录项。
        """
        if self._by_parent is not None:
            return self._by_parent
        idx = {}
        for key, node, dstart, rec_off in self.iter_catalog():
            ent = self._entry_from(key, node, dstart, rec_off)
            if isinstance(ent, HfsEntry):
                idx.setdefault(key["parent_id"], []).append(ent)
        for lst in idx.values():
            lst.sort(key=lambda e: (not e.is_dir, _fold(e.name), e.cnid or 0))
        self._by_parent = idx
        return idx

    def children(self, cnid=None):
        """某个目录 CNID 下的所有文件夹 / 文件（不含线程记录）"""
        if cnid is None:
            cnid = self.root_folder_id
        return list(self.index().get(cnid, []))

    def listdir(self, entry=None):
        """列目录。entry=None 表示根目录"""
        if entry is None:
            return self.children(self.root_folder_id)
        if not entry.is_dir:
            raise ValueError("不是目录: %r" % entry.name)
        return self.children(entry.cnid)

    def walk(self, entry=None, _depth=0, _max=32, _seen=None):
        """递归遍历，产出 (路径, HfsEntry)"""
        if _seen is None:
            _seen = set()
        if entry is None:
            entry = self.root_entry()
        if entry.cnid in _seen or _depth > _max:
            return
        _seen.add(entry.cnid)
        prefix = (entry.path + "/") if entry.path else ""
        for it in self.children(entry.cnid):
            it.path = prefix + it.name
            yield (it.path, it)
            if it.is_dir and _depth < _max:
                for sub in self.walk(it, _depth + 1, _max, _seen):
                    yield sub

    def read_file(self, entry, rsrc=False, limit=None):
        """读文件内容（默认数据 fork，rsrc=True 读资源 fork）"""
        if entry.is_dir:
            return None
        fork = entry.rsrc_fork if rsrc else entry.data_fork
        if fork is None:
            return b""
        fid = entry.cnid
        self.fork_extents(fork, fid, FORK_RSRC if rsrc else FORK_DATA)
        size = fork.logical_size
        if limit:
            size = min(size, limit)
        return self._fork_read_at(fork, 0, size)

    def find(self, pattern=None):
        """按路径子串筛选（不区分大小写）"""
        needle = (pattern or "").casefold()
        out = []
        for path, it in self.walk():
            if needle and needle not in path.casefold():
                continue
            out.append((path, it))
        return out

    def deleted(self):
        """尽力而为的「删除项」检测。

        HFS+ 不保留删除标记：条目被删除时直接从 Catalog B-tree 摘除，节点可能
        被合并或回收，所以这里只能找出「catalog 里有记录、但无法从根目录到达」
        的未链接项（CNID < 16 的系统文件不算）。
        """
        self.deleted_note = (
            "HFS+ 无删除标记：deleted() 只返回 catalog 中未链接（无法从根目录到达）"
            "的条目；被真正删除的旧条目需靠 B-tree 节点残余或未分配块雕刻恢复。")
        reachable = {CNID_ROOT_FOLDER}
        for path, it in self.walk():
            reachable.add(it.cnid)
        out = []
        for parent_id, lst in self.index().items():
            for ent in lst:
                if ent.cnid < CNID_FIRST_USER or ent.cnid in reachable:
                    continue
                if parent_id in (CNID_ROOT_FOLDER, CNID_ROOT_PARENT):
                    continue
                out.append(("<unlinked:%d>/%s" % (ent.cnid, ent.name), ent))
        return out

    # ================= 分配位图 =================
    def _alloc_bit(self, block):
        """allocation file 位图第 block 位（MSB 优先）"""
        byte_off = block // 8
        if byte_off >= self.allocation_file.logical_size:
            return None
        b = self._fork_read_at(self.allocation_file, byte_off, 1)
        if not b:
            return None
        return (b[0] >> (7 - (block % 8))) & 1

    def is_block_used(self, block):
        bit = self._alloc_bit(block)
        return None if bit is None else bool(bit)

    def unallocated_ranges(self, max_block=None):
        """产出未分配块区间 (字节偏移, 字节长度)，用于雕刻"""
        total = self.total_blocks if max_block is None else min(max_block, self.total_blocks)
        run = None
        cnt = 0
        chunk = 1 << 16
        for base in range(0, total, chunk):
            n = min(chunk, total - base)
            data = self._fork_read_at(self.allocation_file, base // 8, (n + 7) // 8)
            for i in range(n):
                idx = i // 8
                if idx >= len(data):
                    bit = 0
                else:
                    bit = (data[idx] >> (7 - (i % 8))) & 1
                if not bit:
                    if run is None:
                        run, cnt = base + i, 1
                    else:
                        cnt += 1
                else:
                    if run is not None:
                        yield (run * self.block_size, cnt * self.block_size)
                        run, cnt = None, 0
        if run is not None:
            yield (run * self.block_size, cnt * self.block_size)

    def journal_info(self):
        """日志区（journalInfoBlock 指向的块）基本信息；不解析日志内容"""
        return {
            "journal_info_block": self.journal_info_block,
            "offset": self.journal_info_block * self.block_size,
            "journaled": bool(self.attributes & 0x00002000),
            "note": "仅定位日志区；journal 头与事务未解析",
        }

    def __repr__(self):
        return "<HfsPlus %r bs=%d blocks=%d>" % (
            self.volume_name(), self.block_size, self.total_blocks)


# ------------------------------------------------------------
# 经典 HFS（HFS Standard，签名 'BD'）
# ------------------------------------------------------------
class Hfs(object):
    """经典 HFS 卷（HFS Standard / Mac OS Standard）

    已实现：MDB 字段解析、卷名、分配块参数、文件/目录计数、内嵌 HFS+ 卷定位。
    未实现：目录遍历与文件读取（Catalog 键为 parentID + 31 字节 MacRoman 名，
    与 HFS+ 的 HFSUniStr255 键不同，本模块不解析）。
    """

    def __init__(self, sub):
        self.sub = sub
        mdb = sub.read(VOLUME_HEADER_OFFSET, 254)
        if len(mdb) < 162:
            raise ValueError("MDB 读取失败（卷太小）")
        (sig,) = struct.unpack_from(">H", mdb, 0)
        if sig != HFS_SIG:
            raise ValueError("不是经典 HFS 卷：@1024 签名为 0x%04X，期望 'BD'" % sig)
        self.mdb = mdb
        self.sig_word = sig
        (self.create_date, self.modify_date, self.attributes, self.root_file_count,
         self.vbm_start, self.alloc_ptr, self.num_alloc_blocks, self.alloc_block_size,
         self.clump_size, self.first_alloc_block, self.next_cnid, self.free_blocks) = \
            struct.unpack_from(">IIHHHHHIIHIH", mdb, 2)
        # 上面 12 个字段的字节跨度：2..34，接 drVN(28) @36
        self.volume_name_raw = mdb[36:64]
        self.label = _pascal(mdb, 36)
        (self.backup_date,) = struct.unpack_from(">I", mdb, 64)
        (self.backup_seq, self.write_count, self.extents_clump,
         self.catalog_clump, self.root_dir_count) = \
            struct.unpack_from(">HIIIH", mdb, 68)
        (self.file_count, self.dir_count) = struct.unpack_from(">II", mdb, 84)

    def info(self):
        embed = self.embedded_volume()
        d = {
            "fs": "HFS",
            "signature": "BD",
            "header_offset": VOLUME_HEADER_OFFSET,
            "volume_name": self.label,
            "create_date": hfs_time(self.create_date),
            "modify_date": hfs_time(self.modify_date),
            "backup_date": hfs_time(self.backup_date),
            "attributes": "0x%04X" % self.attributes,
            "block_size": self.alloc_block_size,
            "total_blocks": self.num_alloc_blocks,
            "free_blocks": self.free_blocks,
            "first_alloc_block": self.first_alloc_block,
            "volume_bitmap_block": self.vbm_start,
            "next_cnid": self.next_cnid,
            "file_count": self.file_count,
            "folder_count": self.dir_count,
            "root_file_count": self.root_file_count,
            "root_folder_count": self.root_dir_count,
            "write_count": self.write_count,
            "embedded_hfs_plus": embed,
            "catalog_supported": True,
            "note": "经典 HFS 已支持 Catalog 遍历与文件读取；"
                    "若该卷是 HFS+ wrapper，请优先用 embedded_volume()",
        }
        try:
            size, inline = self.catalog_inline_extents()
            _size, full = self.catalog_extents()
            unit = self.alloc_block_size or 512
            covered = sum(c for _, c in full) * unit
            covered = min(covered, size) if size else covered
            d["catalog_fork"] = {
                "size": size,
                "inline_extents": len(inline),
                "extents": full,
                "covered_bytes": covered,
                "coverage": round(covered / float(size), 4) if size else None,
                "from_extents_overflow": len(full) - len(inline),
            }
            xsize, xexts = self.extents_overflow_fork()
            d["extents_overflow_fork"] = {"size": xsize, "extents": xexts}
        except Exception as e:
            d["catalog_fork"] = {"error": str(e)}
        return d

    def embedded_volume(self):
        """HFS+ wrapper：返回 (字节偏移, 字节长度)，否则 None"""
        if len(self.mdb) < 0x82:
            return None
        (esig, estart, ecount) = struct.unpack_from(">HHH", self.mdb, 0x7C)
        if esig != HFS_PLUS_SIG or not ecount:
            return None
        unit = self.alloc_block_size or 512
        return (estart * unit, ecount * unit)

    # ---------- 经典 HFS 的 Catalog 遍历 ----------
    # MDB 里 Catalog 文件的位置：drCTFlSize@0x92（逻辑大小）、
    # drCTExtRec@0x96（前 3 个 extent，每个 startBlock u16 + blockCount u16）。
    # 分配块 N 的字节偏移 = drAlBlSt × 512 + N × drAlBlkSiz——
    # drAlBlSt 是「第一个分配块所在的物理块号」，物理块固定 512 字节，
    # 所以只有基准要乘 512，而不是整个式子都乘 512
    # （分配块大小通常远大于 512，写成 (drAlBlSt+N)×512 会让各块互相重叠）。
    _CAT_DIR_REC = 1
    _CAT_FIL_REC = 2
    _CAT_THD_REC = 3
    _CAT_FTHD_REC = 4
    _ROOT_CNID = 2

    # extents overflow 文件的 MDB 字段（Inside Macintosh: Files 的 MDB 布局）
    MDB_XT_FL_SIZE = 0x82       # drXTFlSize  long
    MDB_XT_EXT_REC = 0x86       # drXTExtRec  3 × (startBlock u16, blockCount u16)
    XT_KEY_LEN = 7              # HFSExtKey.keyLength（不含自身的 1 字节）

    def _note(self, msg):
        if not hasattr(self, "notes") or self.notes is None:
            self.notes = []
        self.notes.append(msg)

    def _ab_off(self, blk):
        return (self.first_alloc_block * 512
                + int(blk) * (self.alloc_block_size or 512))

    def _read_extents(self, exts, size):
        """把 [(起始分配块, 块数)] 读成连续字节（按 size 截断）"""
        out = bytearray()
        for st, cnt in exts:
            if len(out) >= size:
                break
            take = min(size - len(out), cnt * (self.alloc_block_size or 512))
            if take <= 0:
                break
            d = self.sub.read(self._ab_off(st), take)
            out += d + b"\x00" * (take - len(d))
        return bytes(out[:size])

    def catalog_extents(self):
        """返回 (逻辑大小, [(起始分配块, 块数), ...])——含 extents overflow 续链

        MDB 里只放前 3 个 extent（drCTExtRec@0x96）；第 4 个及以后记在
        extents overflow B 树里，键为 (forkType, fileID, startBlock)，
        Catalog 的 fileID 是 kHFSCatalogFileID=4、forkType=0（数据 fork）。
        """
        size, exts = self.catalog_inline_extents()
        have = sum(c * (self.alloc_block_size or 512) for _, c in exts)
        if have < size:
            known = set(exts)
            for st, cnt in self.extents_overflow_chain(CNID_CATALOG_FILE,
                                                       FORK_DATA):
                if (st, cnt) in known:
                    continue
                known.add((st, cnt))
                exts.append((st, cnt))
                have += cnt * (self.alloc_block_size or 512)
                if have >= size:
                    break
        return size, exts

    def catalog_inline_extents(self):
        """只取 MDB 里那 3 个内联 extent"""
        if len(self.mdb) < 0x96 + 12:
            raise ValueError("MDB 太短，读不到 Catalog 的 extent")
        size = struct.unpack_from(">I", self.mdb, 0x92)[0]
        exts = []
        for i in range(3):
            st, cnt = struct.unpack_from(">HH", self.mdb, 0x96 + i * 4)
            if cnt:
                exts.append((st, cnt))
        return size, exts

    # ---------- extents overflow（经典 HFS） ----------
    def extents_overflow_fork(self):
        """extents overflow 文件自身的位置：MDB drXTFlSize@0x82 / drXTExtRec@0x86

        字段布局依据 Inside Macintosh: Files 的 MDB 结构：
            drXTFlSize  long  @0x82 = 130
            drXTExtRec  3 段   @0x86 = 134
        每段是 (startBlock u16, blockCount u16)，与 Catalog 的 drCTExtRec 同构。
        """
        if len(self.mdb) < self.MDB_XT_EXT_REC + 12:
            raise ValueError("MDB 太短，读不到 extents overflow 的 extent")
        size = struct.unpack_from(">I", self.mdb, self.MDB_XT_FL_SIZE)[0]
        exts = []
        for i in range(3):
            st, cnt = struct.unpack_from(">HH", self.mdb,
                                         self.MDB_XT_EXT_REC + i * 4)
            if cnt:
                exts.append((st, cnt))
        return size, exts

    def _btree_probe(self, data):
        """自洽探测 nodeSize 与头记录偏移：头记录里的 nodeSize 必须等于试探值"""
        for guess in (512, 1024, 2048, 4096, 8192):
            if guess > len(data):
                continue
            off0 = struct.unpack_from(">H", data, guess - 2)[0]
            if not (14 <= off0 < guess - 2):
                continue
            if off0 + 20 > len(data):
                continue
            ns = struct.unpack_from(">H", data, off0 + 18)[0]
            if ns == guess:
                return guess, off0
        return None, None

    def _btree_leaves(self, data):
        """通用 B 树叶子遍历 -> (node_size, header, [(节点号, [记录字节, ...])])

        Catalog 与 extents overflow 的节点结构相同（BTNodeDescriptor 14 字节、
        偏移表在节点尾部逆序），只有键格式不同，所以这里只做节点层。
        """
        node_size, hdr_off = self._btree_probe(data)
        if node_size is None:
            raise ValueError("头节点里找不到自洽的 nodeSize")
        b = data[hdr_off:hdr_off + 106]
        if len(b) < 26:
            raise ValueError("头记录不完整")
        header = {
            "tree_depth": struct.unpack_from(">H", b, 0)[0],
            "root_node": struct.unpack_from(">I", b, 2)[0],
            "leaf_records": struct.unpack_from(">I", b, 6)[0],
            "first_leaf": struct.unpack_from(">I", b, 10)[0],
            "last_leaf": struct.unpack_from(">I", b, 14)[0],
            "node_size": struct.unpack_from(">H", b, 18)[0],
            "max_key_len": struct.unpack_from(">H", b, 20)[0],
            "total_nodes": struct.unpack_from(">I", b, 22)[0],
        }
        leaves = []
        n = header["first_leaf"]
        guard = 0
        while n and guard < 100000:
            guard += 1
            o = n * node_size
            if o + node_size > len(data):
                self._note("B 树叶节点 %d 超出已读范围" % n)
                break
            blk = data[o:o + node_size]
            cnt = struct.unpack_from(">H", blk, 10)[0]
            f_link = struct.unpack_from(">I", blk, 0)[0]
            recs = []
            for i in range(cnt):
                p = node_size - 2 * (i + 1)
                if p < 14:
                    break
                ro = struct.unpack_from(">H", blk, p)[0]
                if 14 <= ro < node_size:
                    recs.append(blk[ro:])
            leaves.append((n, recs))
            n = f_link
        return node_size, header, leaves

    def _extents_overflow_bytes(self):
        """extents overflow 文件的字节流（自身超出 3 段时定点自举展开）"""
        size, exts = self.extents_overflow_fork()
        data = self._read_extents(exts, size)
        # 自举：该文件自己第 4 段及以后记在自己的树里（fileID=3、forkType=0）
        for _round in range(3):
            if len(data) >= size:
                break
            try:
                extra = self.extents_overflow_chain(CNID_EXTENTS_FILE, FORK_DATA)
            except Exception:
                break
            known = set(exts)
            added = False
            for st, cnt in extra:
                if (st, cnt) in known:
                    continue
                known.add((st, cnt))
                exts.append((st, cnt))
                added = True
            if not added:
                break
            data = self._read_extents(exts, size)
        return data

    def extents_overflow_records(self):
        """-> {(forkType, fileID): [(startBlock, [(st, cnt), ...]), ...]}

        键 HFSExtKey：
            keyLength  u8   恒为 7（不含自身这 1 字节）
            forkType   u8   0x00 = 数据 fork，0xFF = 资源 fork
            fileID     u32
            startBlock u16
        记录体 3 个 HFSExtentRec{ startBlock u16, blockCount u16 } = 12 字节。
        键里的 startBlock 是该记录第一段 extent 的分配块号，同一 fork 的多条
        记录按它递增，也就是续链顺序。
        """
        if getattr(self, "_xt_cache", None) is not None:
            return self._xt_cache
        idx = {}
        try:
            data = self._extents_overflow_bytes()
        except Exception as e:
            self._note("extents overflow 读不出来：%s" % e)
            self._xt_cache = idx
            return idx
        if len(data) < 512:
            self._xt_cache = idx
            return idx
        try:
            _ns, _hdr, leaves = self._btree_leaves(data)
        except Exception as e:
            self._note("extents overflow 的 B 树解析失败：%s" % e)
            self._xt_cache = idx
            return idx
        for _nid, recs in leaves:
            for raw in recs:
                if len(raw) < 1 + self.XT_KEY_LEN + 12:
                    continue
                klen = raw[0]
                if klen < self.XT_KEY_LEN:
                    continue
                ftype = raw[1]
                fid = struct.unpack_from(">I", raw, 2)[0]
                start = struct.unpack_from(">H", raw, 6)[0]
                dstart = 1 + klen
                if dstart % 2:
                    dstart += 1
                exts = []
                for i in range(3):
                    p = dstart + i * 4
                    if p + 4 > len(raw):
                        break
                    st, cnt = struct.unpack_from(">HH", raw, p)
                    if cnt:
                        exts.append((st, cnt))
                idx.setdefault((ftype, fid), []).append((start, exts))
        for lst in idx.values():
            lst.sort(key=lambda t: t[0])
        self._xt_cache = idx
        return idx

    def extents_overflow_chain(self, file_id, fork_type):
        """取某 fork 的续链 extent（按 startBlock 升序）"""
        out = []
        for _start, exts in self.extents_overflow_records().get(
                (fork_type, file_id), ()):
            out.extend(exts)
        return out

    def catalog_bytes(self):
        """把 Catalog 的完整 fork 读成连续字节（含 extents overflow 续链）"""
        size, exts = self.catalog_extents()
        if not exts:
            raise ValueError("Catalog 没有 extent，无法遍历")
        have = sum(c * (self.alloc_block_size or 512) for _, c in exts)
        if size > have:
            self._note("Catalog 声明 %d 字节，%d 个 extent 只覆盖 %d；"
                       "extents overflow 里也没有更多续链"
                       % (size, len(exts), have))
        return self._read_extents(exts, min(size, have))

    def _cat_nodes(self):
        """解析 Catalog B-tree，返回 (node_size, header, [(节点号, 记录列表)])"""
        data = self.catalog_bytes()
        if len(data) < 512:
            raise ValueError("Catalog 太小，不像 B-tree")
        return self._btree_leaves(data)

    def catalog_records(self):
        """解析出全部 catalog 记录（结果缓存）

        经典 HFS 的 key = keyLength u8 + parentID u32 + Str31（32 字节：
        长度字节 + 至多 31 个 MacRoman 字符）；键之后按 2 字节对齐，
        记录体首字节是记录类型。
        """
        if getattr(self, "_cat_cache", None) is not None:
            return self._cat_cache
        _ns, header, leaves = self._cat_nodes()
        out = []
        for nid, recs in leaves:
            for raw in recs:
                if len(raw) < 8:
                    continue
                klen = raw[0]
                if klen < 6 or 1 + klen > len(raw):
                    continue
                par = struct.unpack_from(">I", raw, 1)[0]
                name = _pascal(raw, 5)
                dstart = 1 + klen
                if dstart % 2:
                    dstart += 1
                if dstart >= len(raw):
                    continue
                rtype = struct.unpack_from(">b", raw, dstart)[0]
                out.append({"node": nid, "parent": par, "name": name,
                            "type": rtype, "data": raw[dstart:]})
        self._cat_cache = (header, out)
        return self._cat_cache

    def _dir_ids(self):
        """用目录 thread 记录建立 (parentID, name) → CNID

        cdrDirRec 里没有目录自身的 CNID，目录身份由 cdrThdRec 承载
        （key = CNID + 空名，记录体 = type/resrv/cdrParID/cdrCName），
        所以要把目录名映射到 CNID，必须反过来读一遍 thread 记录。
        """
        if getattr(self, "_dirid_cache", None) is not None:
            return self._dirid_cache
        _header, recs = self.catalog_records()
        m = {}
        for r in recs:
            if r["type"] not in (self._CAT_THD_REC, self._CAT_FTHD_REC):
                continue
            d = r["data"]
            if len(d) < 8:
                continue
            m[(struct.unpack_from(">I", d, 2)[0], _pascal(d, 6))] = r["parent"]
        self._dirid_cache = m
        return m

    def _find_record(self, parent, name):
        _header, recs = self.catalog_records()
        for r in recs:
            if (r["parent"] == parent and r["name"] == name
                    and r["type"] in (self._CAT_DIR_REC, self._CAT_FIL_REC)):
                return r
        return None

    def _entry_from(self, r):
        """只使用 HfsEntry.__slots__ 里存在的槽名，避免 AttributeError"""
        d = r["data"]
        kw = {
            "name": r["name"],
            "parent_id": r["parent"],
            "record_type": r["type"],
            "is_dir": r["type"] == self._CAT_DIR_REC,
            "rec_off": None,
            "size": None,
            "rsrc_size": None,
            "flags": None,
            "create": None,
            "modify": None,
            "cnid": None,
            "path": None,
        }
        if len(d) >= 6:
            kw["flags"] = struct.unpack_from(">H", d, 2)[0]
        if kw["is_dir"]:
            kw["cnid"] = self._dir_ids().get((r["parent"], r["name"]))
            if len(d) >= 22:
                kw["create"] = hfs_time(struct.unpack_from(">I", d, 14)[0])
                kw["modify"] = hfs_time(struct.unpack_from(">I", d, 18)[0])
        else:
            if len(d) >= 40:
                kw["cnid"] = struct.unpack_from(">I", d, 20)[0]
                kw["size"] = struct.unpack_from(">I", d, 26)[0]
                kw["rsrc_size"] = struct.unpack_from(">I", d, 36)[0]
            if len(d) >= 52:
                kw["create"] = hfs_time(struct.unpack_from(">I", d, 44)[0])
                kw["modify"] = hfs_time(struct.unpack_from(">I", d, 48)[0])
        return HfsEntry(**kw)

    def catalog_header(self):
        header, _recs = self.catalog_records()
        return header

    def listdir(self, cnid=None):
        """列出目录项；cnid 为空时列根目录（fsRtDirID = 2）"""
        if cnid is None:
            cnid = self._ROOT_CNID
        if isinstance(cnid, HfsEntry):
            cnid = cnid.cnid if cnid.cnid is not None else self._ROOT_CNID
        _header, recs = self.catalog_records()
        out = []
        for r in recs:
            if r["parent"] != cnid or not r["name"]:
                continue
            if r["type"] not in (self._CAT_DIR_REC, self._CAT_FIL_REC):
                continue
            out.append(self._entry_from(r))
        out.sort(key=lambda x: _fold(x.name))
        return out

    def walk(self, cnid=None, _depth=0, _max=32, _seen=None):
        if _seen is None:
            _seen = set()
        if cnid is None:
            cnid = self._ROOT_CNID
        if cnid in _seen or _depth > _max:
            return
        _seen.add(cnid)
        for e in self.listdir(cnid):
            yield e
            if e.is_dir and e.cnid is not None:
                for x in self.walk(e.cnid, _depth + 1, _max, _seen):
                    yield x

    def lookup_path(self, path):
        """经典 HFS 用 ':' 作路径分隔符，这里也接受 '/'"""
        cur = self._ROOT_CNID
        last = None
        parts = [p for p in path.replace(":", "/").split("/") if p]
        for part in parts:
            hit = None
            for e in self.listdir(cur):
                if _fold(e.name) == _fold(part):
                    hit = e
                    break
            if hit is None:
                return None
            last = hit
            if not hit.is_dir:
                return last
            if hit.cnid is None:
                return None
            cur = hit.cnid
        return last

    def file_fork_extents(self, d, rsrc=False):
        """从经典 HFS 文件记录里取 fork 的 extent 列表（含 overflow 续链）

        HFSCatalogFile（Apple hfs_format.h，102 字节）的字段偏移：
            fileID       u32 @20
            dataExtents  HFSExtentRecord @74   （3 × {startBlock u16, blockCount u16}）
            rsrcExtents  HFSExtentRecord @86
        记录字节流以 recordType 开头，所以这些偏移直接可用。第 4 段及以后
        在 extents overflow B 树里，键为 (forkType, fileID=kFilNum, startBlock)。

        返回 [] 表示这条记录里没有 extent 信息（合成记录常常只写 stBlk），
        调用方应退回「首块 + 连续」的读法。
        """
        off = 86 if rsrc else 74
        if len(d) < off + 12:
            return []
        exts = []
        for i in range(3):
            st, cnt = struct.unpack_from(">HH", d, off + i * 4)
            if cnt:
                exts.append((st, cnt))
        if not exts:
            return []
        fid = struct.unpack_from(">I", d, 20)[0] if len(d) >= 24 else 0
        if fid:
            known = set(exts)
            for st, cnt in self.extents_overflow_chain(
                    fid, FORK_RSRC if rsrc else FORK_DATA):
                if (st, cnt) in known:
                    continue
                known.add((st, cnt))
                exts.append((st, cnt))
        return exts

    def read_file(self, entry, rsrc=False, limit=None):
        """读文件数据

        优先按文件记录里的 extent 表读（dataExtents@74 / rsrcExtents@86），
        3 段不够时接 extents overflow B 树的续链；记录里没有 extent 信息时
        退回「首个分配块 + 连续读」的老路子（合成记录就是这种）。
        """
        if isinstance(entry, str):
            entry = self.lookup_path(entry)
        if entry is None:
            raise FileNotFoundError("找不到该文件")
        if getattr(entry, "is_dir", False):
            raise IsADirectoryError("%r 是目录" % entry.name)
        # 起始分配块不在 HfsEntry.__slots__ 里，所以按 (parent_id, name)
        # 回 catalog 取原始记录
        r = self._find_record(entry.parent_id, entry.name)
        if r is None:
            raise FileNotFoundError("Catalog 里找不到 %r 的记录" % entry.name)
        d = r["data"]
        if len(d) < 40:
            raise ValueError("%r 的记录太短，读不到 fork 信息" % entry.name)
        if rsrc:
            start = struct.unpack_from(">H", d, 34)[0]
            size = struct.unpack_from(">I", d, 36)[0]
        else:
            start = struct.unpack_from(">H", d, 24)[0]
            size = struct.unpack_from(">I", d, 26)[0]
        if not size:
            return b""
        want = size if limit is None else min(size, limit)

        exts = self.file_fork_extents(d, rsrc)
        if exts:
            data = self._read_extents(exts, want)
            if len(data) < want:
                self._note("%r 声明 %d 字节，%d 个 extent 只读到 %d"
                           % (entry.name, want, len(exts), len(data)))
            return data[:want]

        out = bytearray()
        blk = start
        unit = self.alloc_block_size or 512
        while len(out) < want:
            chunk = self.sub.read(self._ab_off(blk), unit)
            if not chunk:
                break
            out += chunk
            blk += 1
        if len(out) < want:
            self._note("%r 声明 %d 字节，只读到 %d"
                       % (entry.name, want, len(out)))
        return bytes(out[:want])

    def find(self, pattern):
        low = _fold(pattern)
        return [e for e in self.walk() if low in _fold(e.name)]

    def deleted(self):
        return []

    def __repr__(self):
        return "<Hfs %r bs=%d blocks=%d>" % (
            self.label, self.alloc_block_size, self.num_alloc_blocks)


# ------------------------------------------------------------
# 探测 / 打开
# ------------------------------------------------------------
def probe(sub):
    """探测 @1024 的卷签名 -> 'hfs+' / 'hfsx' / 'hfs' / None"""
    head = sub.read(VOLUME_HEADER_OFFSET, 2)
    if len(head) < 2:
        return None
    (sig,) = struct.unpack(">H", head)
    return {HFS_PLUS_SIG: "hfs+", HFSX_SIG: "hfsx", HFS_SIG: "hfs"}.get(sig)


def open_volume(sub):
    """按签名返回 HfsPlus 或 Hfs 实例"""
    kind = probe(sub)
    if kind in ("hfs+", "hfsx"):
        return HfsPlus(sub)
    if kind == "hfs":
        return Hfs(sub)
    raise ValueError("不是 HFS/HFS+ 卷：@1024 处签名为 %r" % (kind,))


# ============================================================
# 自检：现场构造合成镜像（不依赖真实检材）
# ============================================================
def _p16(v):
    return struct.pack(">H", v)


def _p32(v):
    return struct.pack(">I", v)


def _fork_bytes(extents, logical_size, clump=4096):
    b = bytearray(80)
    struct.pack_into(">QII", b, 0, logical_size, clump, sum(c for _, c in extents))
    for i, (st, cnt) in enumerate(extents[:8]):
        struct.pack_into(">II", b, 16 + i * 8, st, cnt)
    return bytes(b)


def _cat_key(parent_id, name):
    body = _p32(parent_id) + _p16(len(name)) + name.encode("utf-16-be")
    return _p16(len(body)) + body


def _rec_folder(cnid, dates, mode=0o40755, uid=501, gid=20, valence=0, flags=0):
    b = bytearray(88)
    struct.pack_into(">hHII", b, 0, REC_FOLDER, flags, valence, cnid)
    struct.pack_into(">IIIII", b, 12, *dates)
    struct.pack_into(">IIBBHI", b, 32, uid, gid, 0, 0, mode, 1)
    return bytes(b)


def _rec_file(cnid, dates, data_fork, rsrc_fork, mode=0o100644, uid=501, gid=20, flags=0):
    b = bytearray(248)
    struct.pack_into(">hHII", b, 0, REC_FILE, flags, 0, cnid)
    struct.pack_into(">IIIII", b, 12, *dates)
    struct.pack_into(">IIBBHI", b, 32, uid, gid, 0, 0, mode, 1)
    b[88:168] = data_fork
    b[168:248] = rsrc_fork
    return bytes(b)


def _rec_thread(cnid, kind, parent_id, name):
    body = bytearray(8 + 2 + 2 * len(name))
    struct.pack_into(">hHI", body, 0, REC_FOLDER_THREAD if kind == "folder"
                     else REC_FILE_THREAD, 0, parent_id)
    struct.pack_into(">H", body, 8, len(name))
    body[10:10 + 2 * len(name)] = name.encode("utf-16-be")
    return bytes(body)


def _pack_node(node_size, kind, height, recs, f_link=0, b_link=0):
    """按 HFS+ 规则拼一个 B-tree 节点：记录前向生长，偏移表在尾部逆序"""
    node = bytearray(b"\x00" * node_size)
    struct.pack_into(">IIbBHH", node, 0, f_link, b_link, kind, height,
                     len(recs), 0)
    pos = 14 if kind == _BTree.KIND_HEADER else 16
    offs = []
    for r in recs:
        if pos & 1:
            pos += 1
        offs.append(pos)
        node[pos:pos + len(r)] = r
        pos += len(r)
    if kind != _BTree.KIND_HEADER:
        struct.pack_into(">H", node, 14, pos)          # 空闲空间偏移
    for i, o in enumerate(offs):
        struct.pack_into(">H", node, node_size - 2 * (i + 1), o)
    return bytes(node)


def _bt_header_rec(node_size, root, first_leaf, last_leaf, depth, leaf_recs, total):
    b = bytearray(106)
    struct.pack_into(">HIIIIHHIHHIBBI", b, 0, depth, root, leaf_recs,
                     first_leaf, last_leaf, node_size, 516, total, 0, 0,
                     node_size, 0, 0x00, 0)          # keyCompare: 0=FastUnicode
    return bytes(b)


def _mk_volume_header(sig, version, block_size, total_blocks, free_blocks,
                      file_count, folder_count, next_cat_id, dates,
                      allocation, extents, catalog, attributes=b"\x00" * 80,
                      startup=b"\x00" * 80):
    h = bytearray(512)
    struct.pack_into(">HHII", h, 0, sig, version, 0x00000100, 0x31302E30)  # "10.0"
    struct.pack_into(">IIIII", h, 12, 0, dates[0], dates[1], dates[2], dates[3])
    struct.pack_into(">IIIIIIII", h, 32, file_count, folder_count, block_size,
                     total_blocks, free_blocks, 14, 65536, 65536)
    struct.pack_into(">IIQ", h, 64, next_cat_id, 7, 1)
    h[112:192] = allocation
    h[192:272] = extents
    h[272:352] = catalog
    h[352:432] = attributes
    h[432:512] = startup
    return bytes(h)


class _Mem(object):
    """自检用的内存子镜像，接口与 mkit.image.SubImage 一致"""

    def __init__(self, data):
        self._d = bytearray(data)
        self.size = len(self._d)

    def read(self, off, size):
        if off < 0 or size <= 0 or off >= self.size:
            return b""
        return bytes(self._d[off:off + size])

    def write(self, off, data):
        self._d[off:off + len(data)] = data


def _build_hfs_plus(sig=HFS_PLUS_SIG, version=4, with_primary=True):
    """构造一个合成 HFS+ 卷：/ESK/{readme.txt, second.bin, big.bin}

    块布局（block_size = 4096，total_blocks = 128）：
        1       allocation file（位图）
        2       extents overflow B-tree 头节点
        3..6    catalog B-tree（头节点 + 索引节点 + 2 个叶子节点）
        7       extents overflow B-tree 叶子（1 条记录，给 big.bin 续链）
        10      readme.txt 数据
        11..12  second.bin 数据（两个 extent，验证多段读）
        13      readme.txt 资源 fork
        14      big.bin 第 1 段（内联 extent）
        15      big.bin 第 2 段（只能从 extents overflow 拿到）
    """
    BS = 4096
    TOTAL = 128
    dates = (unix_to_hfs(1714979289), unix_to_hfs(1714979290),
             unix_to_hfs(1714979291), unix_to_hfs(1714979292),
             unix_to_hfs(1714979293))    # 2024-05-06 07:08:09Z 起

    data1 = b"ESK HFS+ selftest\n"
    rsrc1 = b"RSRC\x00\x00\x01"
    data2 = bytes(((i * 37 + 11) & 0xFF) for i in range(5000))
    data3 = bytes(((i * 53 + 7) & 0xFF) for i in range(2 * BS))

    img = _Mem(b"\x00" * (BS * TOTAL))

    # ---- catalog B-tree ----
    recs = [
        (_cat_key(CNID_ROOT_FOLDER, ""), _rec_thread(CNID_ROOT_FOLDER, "folder",
                                                     CNID_ROOT_PARENT, "ESKTEST")),
        (_cat_key(CNID_ROOT_FOLDER, "ESK"), _rec_folder(16, dates, valence=3)),
        (_cat_key(16, ""), _rec_thread(16, "folder", CNID_ROOT_FOLDER, "ESK")),
        (_cat_key(16, "readme.txt"),
         _rec_file(17, dates,
                   _fork_bytes([(10, 1)], len(data1)),
                   _fork_bytes([(13, 1)], len(rsrc1)))),
        (_cat_key(16, "second.bin"),
         _rec_file(18, dates,
                   _fork_bytes([(11, 1), (12, 1)], len(data2)),
                   _fork_bytes([], 0))),
        (_cat_key(16, "big.bin"),
         _rec_file(19, dates,
                   _fork_bytes([(14, 1)], len(data3)),      # 只内联了第 1 段
                   _fork_bytes([], 0))),
        (_cat_key(17, ""), _rec_thread(17, "file", 16, "readme.txt")),
        (_cat_key(18, ""), _rec_thread(18, "file", 16, "second.bin")),
        (_cat_key(19, ""), _rec_thread(19, "file", 16, "big.bin")),
    ]
    # 按 (parentID, 名字) 排序 —— 真实卷就是这么排的
    recs.sort(key=lambda kr: (struct.unpack_from(">I", kr[0], 2)[0], kr[0][6:]))

    payload = [k + d for k, d in recs]
    leaf_a = payload[:5]
    leaf_b = payload[5:]

    cat_nodes = [
        _pack_node(BS, _BTree.KIND_HEADER, 0,
                   [_bt_header_rec(BS, 1, 2, 3, 2, len(payload), 4),
                    b"\x00" * 128, b"\xFF" * 32]),
        _pack_node(BS, _BTree.KIND_INDEX, 2,
                   [recs[0][0] + _p32(2), recs[5][0] + _p32(3)]),
        _pack_node(BS, _BTree.KIND_LEAF, 1, leaf_a, f_link=3),
        _pack_node(BS, _BTree.KIND_LEAF, 1, leaf_b, b_link=2),
    ]
    for i, node in enumerate(cat_nodes):
        img.write((3 + i) * BS, node)

    # ---- extents overflow B-tree：big.bin 的第 2 段 ----
    # 键 HFSPlusExtentKey{ keyLength u16, forkType u8, pad u8, fileID u32,
    #                     startBlock u32 }，keyLength 不含自身 2 字节 = 10
    ext_rec = (_p16(10) + b"\x00\x00" + _p32(19) + _p32(8) +
               _fork_bytes([(15, 1)], BS)[16:24] + b"\x00" * 56)
    img.write(2 * BS, _pack_node(BS, _BTree.KIND_HEADER, 0,
                                 [_bt_header_rec(BS, 1, 1, 1, 1, 1, 2),
                                  b"\x00" * 128, b"\xFF" * 32]))
    img.write(7 * BS, _pack_node(BS, _BTree.KIND_LEAF, 1, [ext_rec]))

    # ---- 分配位图：块 0..15 已用 ----
    bitmap = bytearray(BS)
    for b in range(16):
        bitmap[b // 8] |= 0x80 >> (b % 8)
    img.write(1 * BS, bytes(bitmap))

    # ---- 文件数据 ----
    img.write(10 * BS, data1)
    img.write(11 * BS, data2[:BS])
    img.write(12 * BS, data2[BS:])
    img.write(13 * BS, rsrc1)
    img.write(14 * BS, data3[:BS])
    img.write(15 * BS, data3[BS:])

    # ---- 卷头 ----
    vh = _mk_volume_header(
        sig, version, BS, TOTAL, TOTAL - 16, 3, 2, 20,
        (dates[0], dates[0], 0, dates[0]),
        _fork_bytes([(1, 1)], BS), _fork_bytes([(2, 1), (7, 1)], BS * 2),
        _fork_bytes([(3, len(cat_nodes))], BS * len(cat_nodes)))
    if with_primary:
        img.write(VOLUME_HEADER_OFFSET, vh)
    img.write(BS * TOTAL - 1024, vh)              # 备份卷头
    return img


def _build_hfs_classic(label="HFSVOL", embed=None, with_catalog=False):
    """构造经典 HFS 的 MDB；with_catalog=True 时再造 Catalog B 树与两个文件"""
    img = _Mem(b"\x00" * (64 * 1024))
    mdb = bytearray(254)
    struct.pack_into(">H", mdb, 0, HFS_SIG)
    struct.pack_into(">II", mdb, 2, unix_to_hfs(1000000000), unix_to_hfs(1000000123))
    struct.pack_into(">H", mdb, 10, 0x0100)        # drAtrb
    struct.pack_into(">HHH", mdb, 12, 3, 4, 5)     # drNmFls/VBMSt/AllocPtr
    struct.pack_into(">HII", mdb, 18, 32, 4096, 65536)   # NmAlBlks/AlBlkSiz/ClpSiz
    struct.pack_into(">H", mdb, 28, 2)             # drAlBlSt
    struct.pack_into(">IH", mdb, 30, 4096, 12)     # drNxtCNID/drFreeBks
    mdb[36] = len(label)
    mdb[37:37 + len(label)] = label.encode("mac_roman")
    struct.pack_into(">I", mdb, 64, unix_to_hfs(1000000200))
    struct.pack_into(">HIIIH", mdb, 68, 1, 99, 65536, 65536, 1)
    struct.pack_into(">II", mdb, 84, 7, 2)          # drFilCnt/drDirCnt
    if embed:
        struct.pack_into(">HHH", mdb, 0x7C, HFS_PLUS_SIG, embed[0], embed[1])
    if with_catalog:
        # drAlBlSt=2、drAlBlkSiz=4096 → 分配块 N 位于 2×512 + N×4096。
        # 块 0 会压在偏移 1024 的 MDB 上，所以从块 1 起用：
        # 块 1 放 Catalog（两个 1024 B 节点），块 2/3 放两个文件的数据。
        NODE = 1024

        def _ab(n):
            return 2 * 512 + n * 4096

        txt = b"Hello classic HFS!\n"
        inner = b"inner content\n"

        def _key(par, name):
            nb = name.encode("mac_roman")
            b = bytearray(1 + 36)
            b[0] = 36                    # keyLength = parentID(4) + Str31(32)
            struct.pack_into(">I", b, 1, par)
            b[5] = len(nb)
            b[6:6 + len(nb)] = nb
            return bytes(b)

        def _rec(par, name, rtype, body=b""):
            out = bytearray(_key(par, name))      # 37 字节
            if len(out) % 2:                      # 键后按 2 字节对齐
                out += b"\x00"
            out.append(rtype)
            out += body
            return bytes(out)

        def _thd(par, nm):
            nb = nm.encode("mac_roman")
            b = bytearray(37)             # resrv(1) + cdrParID(4) + Str31(32)
            struct.pack_into(">I", b, 1, par)
            b[5] = len(nb)
            b[6:6 + len(nb)] = nb
            return bytes(b)

        def _dir():
            b = bytearray(40)
            struct.pack_into(">H", b, 1, 0)       # flags（记录体偏移 1）
            struct.pack_into(">H", b, 3, 2)       # valence
            return bytes(b)

        def _fil(st, ln):
            b = bytearray(52)
            struct.pack_into(">H", b, 1, 0)       # flags
            struct.pack_into(">I", b, 19, 0)      # flNum(CNID)
            struct.pack_into(">H", b, 23, st)     # stBlk
            struct.pack_into(">I", b, 25, ln)     # lgLen
            struct.pack_into(">I", b, 29, ln)     # pyLen
            return bytes(b)

        recs = [
            _rec(2, "", 3, _thd(1, label)),           # 根目录的线程记录
            _rec(1, label, 1, _dir()),                # 根目录本身
            _rec(2, "hello.txt", 2, _fil(2, len(txt))),
            _rec(2, "sub", 1, _dir()),                # 子目录
            _rec(16, "", 3, _thd(2, "sub")),          # 子目录的线程记录
            _rec(16, "inner.txt", 2, _fil(3, len(inner))),
        ]

        def _node(kind, height, payloads):
            blk = bytearray(NODE)
            struct.pack_into(">IIbBHH", blk, 0, 0, 0, kind, height,
                             len(payloads), 0)
            pos = 14
            offs = []
            for p in payloads:
                offs.append(pos)
                blk[pos:pos + len(p)] = p
                pos += len(p)
                if pos % 2:
                    pos += 1
            for i, o in enumerate(offs):
                struct.pack_into(">H", blk, NODE - 2 * (i + 1), o)
            return bytes(blk)

        hdr = bytearray(106)
        struct.pack_into(">H", hdr, 0, 1)                 # treeDepth
        struct.pack_into(">I", hdr, 2, 1)                 # rootNode
        struct.pack_into(">I", hdr, 6, len(recs))         # leafRecords
        struct.pack_into(">I", hdr, 10, 1)                # firstLeafNode
        struct.pack_into(">I", hdr, 14, 1)                # lastLeafNode
        struct.pack_into(">H", hdr, 18, NODE)             # nodeSize
        struct.pack_into(">H", hdr, 20, 37)               # maxKeyLength
        struct.pack_into(">I", hdr, 22, 2)                # totalNodes
        nodes = _node(2, 0, [bytes(hdr)]) + _node(0, 1, recs)
        img.write(_ab(1), nodes)
        img.write(_ab(2), txt)
        img.write(_ab(3), inner)
        struct.pack_into(">I", mdb, 0x92, len(nodes))     # drCTFlSize
        struct.pack_into(">HH", mdb, 0x96, 1, 1)          # drCTExtRec[0]
    img.write(VOLUME_HEADER_OFFSET, bytes(mdb))
    return img


def _ext_rec(fork_type, file_id, start_block, exts):
    """HFS+ 的 extents overflow 记录：HFSPlusExtentKey + 8 个 extent

    键 keyLength u16 = 10（不含自身 2 字节）= forkType(1) + pad(1) +
    fileID(4) + startBlock(4)；记录体 8 × (startBlock u32, blockCount u32)。
    """
    b = bytearray(_p16(10) + bytes([fork_type]) + b"\x00"
                  + _p32(file_id) + _p32(start_block))
    for i in range(8):
        st, cnt = exts[i] if i < len(exts) else (0, 0)
        b += _p32(st) + _p32(cnt)
    return bytes(b)


def _build_hfs_plus_deep(with_cat_overflow=True):
    """合成 HFS+ 卷：Catalog 与 extents overflow 都用满 8 个内联 extent 槽

    这就是「超过 8 段」的临界场景：HFSPlusForkData 只有 8 个 extent 槽，
    两个 fork 都占满，第 9 段只能从 extents overflow B 树里取。

    block_size = 4096，total_blocks = 128：
        1        allocation file（位图）
        2..9     extents overflow B-tree 的内联 8 个节点
        10       extents overflow 的**第 9 段**（只能靠自举定点迭代拿到）
        20..27   catalog B-tree 的内联 8 个节点
        40,41    catalog 的第 9、10 段（只能从 extents overflow 拿到）
        15       big.bin 的第 2 段（记录在 extents overflow 的第 9 段里）
        60       a.txt 数据
        61       big.bin 第 1 段（Catalog 里内联）
        62,63    b.txt 数据（两段）
    """
    BS = 4096
    TOTAL = 128
    dates = (unix_to_hfs(1714900000), unix_to_hfs(1714900001),
             unix_to_hfs(1714900002), unix_to_hfs(1714900003),
             unix_to_hfs(1714900004))

    data_a = b"deep a\n"
    data_b = bytes(((i * 7 + 1) & 0xFF) for i in range(BS + 100))
    data_big = bytes(((i * 11 + 3) & 0xFF) for i in range(2 * BS))

    img = _Mem(b"\x00" * (BS * TOTAL))

    # ---- Catalog 记录（9 条，按 (parentID, 名字) 排序） ----
    recs = [
        (_cat_key(CNID_ROOT_FOLDER, ""),
         _rec_thread(CNID_ROOT_FOLDER, "folder", CNID_ROOT_PARENT, "DEEPTEST")),
        (_cat_key(CNID_ROOT_FOLDER, "bigdir"), _rec_folder(16, dates, valence=3)),
        (_cat_key(16, ""), _rec_thread(16, "folder", CNID_ROOT_FOLDER, "bigdir")),
        (_cat_key(16, "a.txt"),
         _rec_file(17, dates, _fork_bytes([(60, 1)], len(data_a)),
                   _fork_bytes([], 0))),
        (_cat_key(16, "b.txt"),
         _rec_file(18, dates, _fork_bytes([(62, 1), (63, 1)], len(data_b)),
                   _fork_bytes([], 0))),
        (_cat_key(16, "big.bin"),
         _rec_file(19, dates, _fork_bytes([(61, 1)], len(data_big)),
                   _fork_bytes([], 0))),
        (_cat_key(17, ""), _rec_thread(17, "file", 16, "a.txt")),
        (_cat_key(18, ""), _rec_thread(18, "file", 16, "b.txt")),
        (_cat_key(19, ""), _rec_thread(19, "file", 16, "big.bin")),
    ]
    payload = [k + d for k, d in recs]
    leaf_a = payload[:2]          # 根线程 + bigdir 目录
    leaf_b = payload[2:]          # 3 个文件 + 3 条线程（只有跟进续链才看得到）

    cat_header = _pack_node(BS, _BTree.KIND_HEADER, 0,
                            [_bt_header_rec(BS, 1, 1, 9, 1, len(payload), 10),
                             b"\x00" * 128, b"\xFF" * 32])
    cat_leaf_a = _pack_node(BS, _BTree.KIND_LEAF, 1, leaf_a, f_link=9)
    cat_leaf_b = _pack_node(BS, _BTree.KIND_LEAF, 1, leaf_b, b_link=1)
    # 节点 N 落在第 N 块上（1 块 1 个节点）：节点 0..7 = 内联 8 段（块 20..27），
    # 节点 8、9 = 第 9、10 段（块 40、41）
    img.write(20 * BS, cat_header)
    img.write(21 * BS, cat_leaf_a)
    for n in range(2, 8):
        img.write((20 + n) * BS, _pack_node(BS, _BTree.KIND_LEAF, 1, []))
    img.write(40 * BS, _pack_node(BS, _BTree.KIND_LEAF, 1, []))
    img.write(41 * BS, cat_leaf_b)

    # ---- extents overflow B-tree ----
    ext_recs = []
    if with_cat_overflow:
        ext_recs.append(_ext_rec(FORK_DATA, CNID_CATALOG_FILE, 11,
                                 [(40, 1), (41, 1)]))
    ext_recs.append(_ext_rec(FORK_DATA, CNID_EXTENTS_FILE, 8, [(10, 1)]))
    # 诱饵：Catalog 的**资源** fork 记录、a.txt 的续链记录，都不该并进 Catalog
    # 的数据 fork
    ext_recs.append(_ext_rec(FORK_RSRC, CNID_CATALOG_FILE, 11, [(50, 1)]))
    ext_recs.append(_ext_rec(FORK_DATA, 17, 3, [(70, 1)]))
    deep_rec = _ext_rec(FORK_DATA, 19, 15, [(15, 1)])

    img.write(2 * BS, _pack_node(BS, _BTree.KIND_HEADER, 0,
                                 [_bt_header_rec(BS, 1, 1, 8, 1,
                                                 len(ext_recs) + 1, 9),
                                  b"\x00" * 128, b"\xFF" * 32]))
    img.write(3 * BS, _pack_node(BS, _BTree.KIND_LEAF, 1, ext_recs, f_link=8))
    img.write(10 * BS, _pack_node(BS, _BTree.KIND_LEAF, 1, [deep_rec]))

    # ---- 分配位图：块 0..70 已用 ----
    bitmap = bytearray(BS)
    for b in range(71):
        bitmap[b // 8] |= 0x80 >> (b % 8)
    img.write(1 * BS, bytes(bitmap))

    # ---- 文件数据 ----
    img.write(60 * BS, data_a)
    img.write(61 * BS, data_big[:BS])
    img.write(15 * BS, data_big[BS:])
    img.write(62 * BS, data_b[:BS])
    img.write(63 * BS, data_b[BS:])

    # ---- 卷头 ----
    cat_exts = [(20 + i, 1) for i in range(8)]              # 8 个槽全满
    ext_exts = [(2 + i, 1) for i in range(8)]               # 8 个槽全满
    vh = _mk_volume_header(
        HFS_PLUS_SIG, 4, BS, TOTAL, TOTAL - 71, 3, 2, 20,
        (dates[0], dates[0], 0, dates[0]),
        _fork_bytes([(1, 1)], BS),
        _fork_bytes(ext_exts, 9 * BS),                      # 逻辑 9 块
        _fork_bytes(cat_exts, 10 * BS))                     # 逻辑 10 块
    img.write(VOLUME_HEADER_OFFSET, vh)
    img.write(BS * TOTAL - 1024, vh)
    return img


def _hfs_key(par, name):
    """经典 HFS 的 Catalog 键：keyLength u8 = 36，parentID u32 + Str31"""
    nb = (name or "").encode("mac_roman")
    b = bytearray(1 + 36)
    b[0] = 36
    struct.pack_into(">I", b, 1, par)
    b[5] = len(nb)
    b[6:6 + len(nb)] = nb
    return bytes(b)


def _hfs_rec(par, name, rtype, body=b""):
    out = bytearray(_hfs_key(par, name))
    if len(out) % 2:
        out += b"\x00"
    out.append(rtype)
    out += body
    return bytes(out)


def _hfs_thd(par, nm):
    nb = nm.encode("mac_roman")
    b = bytearray(37)
    struct.pack_into(">I", b, 1, par)
    b[5] = len(nb)
    b[6:6 + len(nb)] = nb
    return bytes(b)


def _hfs_dir_body(valence=0):
    b = bytearray(40)
    struct.pack_into(">H", b, 1, 0)
    struct.pack_into(">H", b, 3, valence)
    return bytes(b)


def _hfs_fil_body(st, ln):
    b = bytearray(52)
    struct.pack_into(">H", b, 1, 0)
    struct.pack_into(">I", b, 19, 0)
    struct.pack_into(">H", b, 23, st)
    struct.pack_into(">I", b, 25, ln)
    struct.pack_into(">I", b, 29, ln)
    return bytes(b)


def _hfs_fil_body_x(cnid, logical, exts, rsrc_exts=(), st=0):
    """完整的 HFSCatalogFile（记录数据共 102 字节，带 fileID 与 extent 表）

    Apple hfs_format.h 的 struct HFSCatalogFile 偏移（相对 recordType）：
        fileID@20  dataStartBlock@24  dataLogicalSize@26  dataPhysicalSize@30
        rsrcStartBlock@34  rsrcLogicalSize@36  dataExtents@74  rsrcExtents@86
    `_hfs_rec` 会在记录体前面插 1 字节 recordType，所以这里写 body 时要整体
    前移一格（body[i-1] 最终落在记录数据的第 i 字节）。读侧
    `file_fork_extents` 用的是记录数据里的真实偏移，不带这 1 字节偏差。
    """
    b = bytearray(101)
    b[1] = 0                                   # flags（记录数据 @2）
    struct.pack_into(">I", b, 19, cnid)        # @20
    struct.pack_into(">H", b, 23, st)          # @24
    struct.pack_into(">I", b, 25, logical)     # @26
    struct.pack_into(">I", b, 29, logical)     # @30
    for i in range(3):
        e = exts[i] if i < len(exts) else (0, 0)
        struct.pack_into(">HH", b, 73 + i * 4, e[0], e[1])     # @74
    for i in range(3):
        e = rsrc_exts[i] if i < len(rsrc_exts) else (0, 0)
        struct.pack_into(">HH", b, 85 + i * 4, e[0], e[1])     # @86
    return bytes(b)


def _hfs_node(node_size, kind, height, payloads, f_link=0, b_link=0):
    blk = bytearray(node_size)
    struct.pack_into(">IIbBHH", blk, 0, f_link, b_link, kind, height,
                     len(payloads), 0)
    pos = 14
    offs = []
    for p in payloads:
        offs.append(pos)
        blk[pos:pos + len(p)] = p
        pos += len(p)
        if pos % 2:
            pos += 1
    for i, o in enumerate(offs):
        struct.pack_into(">H", blk, node_size - 2 * (i + 1), o)
    return bytes(blk)


def _hfs_bt_header(node_size, root, first_leaf, last_leaf, depth,
                   leaf_recs, total):
    hdr = bytearray(106)
    struct.pack_into(">H", hdr, 0, depth)
    struct.pack_into(">I", hdr, 2, root)
    struct.pack_into(">I", hdr, 6, leaf_recs)
    struct.pack_into(">I", hdr, 10, first_leaf)
    struct.pack_into(">I", hdr, 14, last_leaf)
    struct.pack_into(">H", hdr, 18, node_size)
    struct.pack_into(">H", hdr, 20, 37)
    struct.pack_into(">I", hdr, 22, total)
    return bytes(hdr)


def _hfs_ext_rec(fork_type, file_id, start_block, exts):
    """经典 HFS 的 extents overflow 记录

    键 HFSExtKey：keyLength u8 = 7（不含自身 1 字节）= forkType(1) +
    fileID(4) + startBlock(2)，共 8 字节；记录体 3 × HFSExtentRec
    { startBlock u16, blockCount u16 } = 12 字节。
    """
    b = bytearray(1 + 7)
    b[0] = 7
    b[1] = fork_type
    struct.pack_into(">I", b, 2, file_id)
    struct.pack_into(">H", b, 6, start_block)
    for i in range(3):
        st, cnt = exts[i] if i < len(exts) else (0, 0)
        b += struct.pack(">HH", st, cnt)
    return bytes(b)


def _build_hfs_classic_multi(with_overflow=True):
    """合成经典 HFS 卷：Catalog 跨 5 个 extent

    MDB 的 drCTExtRec 只放得下 3 段；第 4、5 段记在 extents overflow
    B 树里（键 forkType=0 / fileID=kHFSCatalogFileID=4 / startBlock）。

    分配块 4096 字节、基准 drAlBlSt=2（即卷内偏移 1024 起）：
        1,4,7       Catalog 前 3 段（MDB 内联）—— 节点 0..11
        10,13       Catalog 第 4、5 段（extents overflow 续链）—— 节点 12..19
        20          extents overflow B 树（头节点 + 叶节点，各 512 字节）
        2,3,4,5     四个文件的数据
    """
    img = _Mem(b"\x00" * (128 * 1024))
    mdb = bytearray(254)
    label = "MULTI"
    struct.pack_into(">H", mdb, 0, HFS_SIG)
    struct.pack_into(">II", mdb, 2, unix_to_hfs(1000000000),
                     unix_to_hfs(1000000123))
    struct.pack_into(">H", mdb, 10, 0x0100)
    struct.pack_into(">HHH", mdb, 12, 4, 4, 5)
    struct.pack_into(">HII", mdb, 18, 32, 4096, 65536)
    struct.pack_into(">H", mdb, 28, 2)                  # drAlBlSt
    struct.pack_into(">IH", mdb, 30, 4096, 12)
    mdb[36] = len(label)
    mdb[37:37 + len(label)] = label.encode("mac_roman")
    struct.pack_into(">I", mdb, 64, unix_to_hfs(1000000200))
    struct.pack_into(">HIIIH", mdb, 68, 1, 99, 65536, 65536, 1)
    struct.pack_into(">II", mdb, 84, 4, 1)              # 4 文件 / 1 目录

    def _ab(n):
        return 2 * 512 + n * 4096

    texts = {"alpha.txt": b"alpha content\n",
             "beta.txt": b"beta content\n",
             "gamma.txt": b"gamma content\n",
             "delta.txt": b"delta content\n"}
    big_a = bytes(((i * 17 + 5) & 0xFF) for i in range(4096))
    big_b = bytes(((i * 29 + 9) & 0xFF) for i in range(4096))

    NODE = 1024
    recs_a = [
        _hfs_rec(2, "", 3, _hfs_thd(1, label)),         # 根目录线程
        _hfs_rec(1, label, 1, _hfs_dir_body(5)),        # 根目录本身
        _hfs_rec(2, "alpha.txt", 2,
                 _hfs_fil_body(2, len(texts["alpha.txt"]))),
        _hfs_rec(2, "beta.txt", 2,
                 _hfs_fil_body(3, len(texts["beta.txt"]))),
        # big.dat：内联 1 段（块 30）+ 溢出续链 1 段（块 31），共 8192 字节
        _hfs_rec(2, "big.dat", 2,
                 _hfs_fil_body_x(20, 8192, [(30, 1)], st=30)),
    ]
    recs_b = [
        _hfs_rec(2, "delta.txt", 2,
                 _hfs_fil_body(5, len(texts["delta.txt"]))),
        _hfs_rec(2, "gamma.txt", 2,
                 _hfs_fil_body(4, len(texts["gamma.txt"]))),
    ]
    total_recs = len(recs_a) + len(recs_b)

    cat = bytearray()
    cat += _hfs_node(NODE, 2, 0, [_hfs_bt_header(NODE, 1, 1, 19, 2,
                                               total_recs, 20)])
    # 节点 0 = 头节点；节点 1..19 = 叶子（1 在块 1，19 在块 13，中间是空叶）
    for n in range(1, 20):
        if n == 1:
            cat += _hfs_node(NODE, -1, 1, recs_a, f_link=19)
        elif n == 19:
            cat += _hfs_node(NODE, -1, 1, recs_b, b_link=1)
        else:
            cat += _hfs_node(NODE, -1, 1, [])
    assert len(cat) == 20 * NODE
    for i, blk in enumerate((1, 4, 7, 10, 13)):
        img.write(_ab(blk), cat[i * 4096:(i + 1) * 4096])

    # ---- extents overflow B 树（块 20）----
    xt = bytearray()
    xt += _hfs_node(512, 2, 0, [_hfs_bt_header(512, 1, 1, 1, 1,
                                              2 if with_overflow else 1, 2)])
    recs_xt = [_hfs_ext_rec(FORK_DATA, CNID_CATALOG_FILE, 10,
                            [(10, 1), (13, 1)] if with_overflow else [])]
    if with_overflow:
        # big.dat 的续链：fileID = 文件记录里的 filFlNum = 20
        recs_xt.append(_hfs_ext_rec(FORK_DATA, 20, 31, [(31, 1)]))
    xt += _hfs_node(512, -1, 1, recs_xt)
    img.write(_ab(20), xt)

    # 数据块编号与记录里的 stBlk 一一对应：alpha=2 beta=3 gamma=4 delta=5
    for nm, blk in (("alpha.txt", 2), ("beta.txt", 3),
                    ("gamma.txt", 4), ("delta.txt", 5)):
        img.write(_ab(blk), texts[nm])
    img.write(_ab(30), big_a)
    img.write(_ab(31), big_b)

    struct.pack_into(">I", mdb, 0x92, 5 * 4096)          # drCTFlSize
    struct.pack_into(">HH", mdb, 0x96, 1, 1)             # drCTExtRec[0]
    struct.pack_into(">HH", mdb, 0x9A, 4, 1)             # drCTExtRec[1]
    struct.pack_into(">HH", mdb, 0x9E, 7, 1)             # drCTExtRec[2]
    struct.pack_into(">I", mdb, 0x82, 1024)              # drXTFlSize
    struct.pack_into(">HH", mdb, 0x86, 20, 1)            # drXTExtRec[0]
    img.write(VOLUME_HEADER_OFFSET, bytes(mdb))
    return img


def _selftest():
    ok = 0

    def ck(cond, label, extra=""):
        nonlocal ok
        if not cond:
            raise AssertionError("自检失败: %s %s" % (label, extra))
        ok += 1
        print("  [OK] %-52s %s" % (label, extra))

    print("=" * 68)
    print("HFS+ 合成镜像自检（block=4096, 128 blocks）")
    print("=" * 68)

    img = _build_hfs_plus()
    fs = HfsPlus(img)
    inf = fs.info()

    print("[卷头]")
    ck(inf["signature"] == "H+", "签名 = H+", inf["signature"])
    ck(inf["block_size"] == 4096, "blockSize = 4096", inf["block_size"])
    ck(inf["total_blocks"] == 128, "totalBlocks = 128", inf["total_blocks"])
    ck(inf["volume_name"] == "ESKTEST", "卷名（根线程记录）= ESKTEST", inf["volume_name"])
    ck(inf["create_date"] == "2024-05-06 07:08:09",
       "HFS 纪元换算正确", inf["create_date"])
    ck(hfs_to_unix(unix_to_hfs(0)) == 0 and HFS_EPOCH_DELTA == 2082844800,
       "1904 -> 1970 偏移 = 2082844800")
    ck(inf["catalog_tree"]["node_size"] == 4096, "catalog nodeSize",
       inf["catalog_tree"]["node_size"])
    ck(inf["catalog_tree"]["leaf_records"] == 9, "catalog 叶子记录数 = 9",
       inf["catalog_tree"]["leaf_records"])

    print("\n[目录]")
    root = fs.listdir()
    ck([e.name for e in root] == ["ESK"], "根目录 = ['ESK']", [e.name for e in root])
    esk = root[0]
    ck(esk.is_dir and esk.cnid == 16 and esk.mode_text == "d755",
       "ESK 是目录 CNID=16 mode=d755", "%s %s" % (esk.cnid, esk.mode_text))
    kids = fs.listdir(esk)
    names = [e.name for e in kids]
    ck(names == ["big.bin", "readme.txt", "second.bin"],
       "ESK 下 3 个文件（目录在前、名字排序）", names)
    by_name = {e.name: e for e in kids}
    readme, second, big = by_name["readme.txt"], by_name["second.bin"], by_name["big.bin"]
    ck(readme.cnid == 17 and readme.size == 18, "readme.txt CNID=17 size=18",
       readme.size)

    print("\n[文件读取]")
    ck(fs.read_file(readme) == b"ESK HFS+ selftest\n", "readme.txt 数据 fork 内容")
    ck(fs.read_file(readme, rsrc=True) == b"RSRC\x00\x00\x01",
       "readme.txt 资源 fork 内容")
    blob = fs.read_file(second)
    ck(len(blob) == 5000, "second.bin 读到 5000 字节", len(blob))
    ck(blob == bytes(((i * 37 + 11) & 0xFF) for i in range(5000)),
       "second.bin 跨 2 个 extent 内容一致")
    ck(len(second.data_fork.extents) == 2, "second.bin 数据 fork 有 2 段",
       second.data_fork.extents)
    big_blob = fs.read_file(big)
    ck(big_blob == bytes(((i * 53 + 7) & 0xFF) for i in range(2 * 4096)),
       "big.bin 第 9 段来自 extents overflow B-tree（8192B）", len(big_blob))
    ck(len(big.data_fork.extents) == 1 and
       len(fs.fork_extents(big.data_fork, big.cnid, FORK_DATA)) == 2,
       "big.bin 内联 1 段 + overflow 1 段 = 2 段",
       fs.fork_extents(big.data_fork, big.cnid, FORK_DATA))

    print("\n[遍历 / 查找]")
    paths = [p for p, _ in fs.walk()]
    ck(paths == ["ESK", "ESK/big.bin", "ESK/readme.txt", "ESK/second.bin"],
       "walk 路径顺序", paths)
    ck(len(fs.find("readme")) == 1, "find('readme') = 1 条")
    ck(len(fs.find("SECOND")) == 1, "find('SECOND') 大小写不敏感 = 1 条")
    hit = fs.lookup_path("/ESK/readme.txt")
    ck(hit is not None and hit.cnid == 17, "lookup_path('/ESK/readme.txt')",
       hit.cnid if hit else None)
    ck(fs.lookup_path("/ESK/nope.txt") is None, "lookup_path('/ESK/nope.txt') = None")

    print("\n[删除项 / 分配位图]")
    d = fs.deleted()
    ck(d == [] and fs.deleted_note, "deleted() 空 + 附带说明", fs.deleted_note[:16])
    ck(fs.is_block_used(10) is True and fs.is_block_used(100) is False,
       "分配位图：块 10 已用 / 块 100 空闲")
    spans = list(fs.unallocated_ranges())
    ck(len(spans) == 1 and spans[0][0] == 16 * 4096,
       "未分配区间 = 块 16 起",
       "%d 段 @0x%X" % (len(spans), spans[0][0]) if spans else "无")

    print("\n[HFSX / 备份卷头]")
    fsx = HfsPlus(_build_hfs_plus(HFSX_SIG, 5))
    ck(fsx.info()["fs"] == "HFSX", "HFSX 签名识别")
    ck(fsx.lookup_path("/esk/README.TXT") is not None,
       "HFSX 卷读取 /esk/README.TXT")
    bk = HfsPlus(_build_hfs_plus(with_primary=False))
    ck(bk.using_backup and bk.block_size == 4096,
       "主卷头缺失 -> 用卷尾备份卷头", bk.header_off)

    print("\n[模块级 API]")
    ck(probe(img) == "hfs+" and probe(_build_hfs_plus(HFSX_SIG, 5)) == "hfsx"
       and probe(_build_hfs_classic()) == "hfs", "probe() 三种签名")
    opener = open_volume(img)
    ck(isinstance(opener, HfsPlus) and opener.block_size == 4096,
       "open_volume() -> HfsPlus")
    ck(isinstance(open_volume(_build_hfs_classic()), Hfs), "open_volume() -> Hfs")
    ck(hfs_time(0) is None and hfs_time(2082844800) == "1970-01-01 00:00:00",
       "hfs_time(0)=None / 纪元边界")
    ck(fs.read_file(readme, limit=5) == b"ESK H", "read_file(limit=5) 截断")
    (rec_pid,) = struct.unpack(">I", img.read(readme.rec_off + 2, 4))
    ck(3 * 4096 <= readme.rec_off < 7 * 4096 and rec_pid == 16,
       "rec_off 指向 catalog 内真实记录",
       "0x%X parentID=%d" % (readme.rec_off, rec_pid))
    ck(fs.journal_info()["offset"] == 0, "journal_info() 未启用日志时 offset=0")

    print("\n[经典 HFS]")
    img_hfs = _build_hfs_classic()
    hfs = Hfs(img_hfs)
    hi = hfs.info()
    ck(hi["fs"] == "HFS" and hi["volume_name"] == "HFSVOL",
       "MDB 卷名 = HFSVOL", hi["volume_name"])
    ck(hi["block_size"] == 4096 and hi["total_blocks"] == 32,
       "MDB 分配块 = 4096 x 32")
    ck(hi["create_date"] == "2001-09-09 01:46:40", "MDB 创建时间换算",
       hi["create_date"])
    hfs2 = Hfs(_build_hfs_classic(with_catalog=True))
    names = sorted(e.name for e in hfs2.listdir())
    ck(names == ["hello.txt", "sub"], "经典 HFS 根目录 2 项", names)
    ck(hfs2.read_file("hello.txt") == b"Hello classic HFS!\n",
       "经典 HFS 读文件内容一致")
    ck(hfs2.read_file(":sub:inner.txt") == b"inner content\n",
       "经典 HFS 子目录读文件")
    walked = sorted(e.name for e in hfs2.walk())
    ck(walked == ["hello.txt", "inner.txt", "sub"], "经典 HFS walk", walked)
    ch = hfs2.catalog_header()
    ck(ch["node_size"] == 1024 and ch["first_leaf"] == 1,
       "Catalog 头记录", (ch["node_size"], ch["first_leaf"]))
    ck(hfs2.lookup_path("/nope") is None, "经典 HFS 不存在路径返回 None")
    ck(hfs2.info()["catalog_supported"] is True, "info() catalog_supported")
    wrap = Hfs(_build_hfs_classic(embed=(4, 40)))
    ck(wrap.embedded_volume() == (4 * 4096, 40 * 4096),
       "HFS+ wrapper 内嵌卷定位", wrap.embedded_volume())

    # ============================================================
    # Catalog fork 超过内联 extent 上限（HFS+ 8 段 / 经典 HFS 3 段）
    # ============================================================
    print("\n[HFS+ Catalog 超出 8 个内联 extent]")
    deep = HfsPlus(_build_hfs_plus_deep())
    cat_segs = deep.fork_extents(deep.catalog_file, CNID_CATALOG_FILE, FORK_DATA)
    ck(len(deep.catalog_file.extents) == 8 and len(cat_segs) == 10,
       "Catalog 内联 8 段 + overflow 2 段 = 10 段", len(cat_segs))
    ck(len(deep.read_fork(deep.catalog_file)) == 10 * 4096,
       "Catalog fork 读满 40960 字节", len(deep.read_fork(deep.catalog_file)))
    ck(deep.info()["catalog_tree"]["leaf_records"] == 9,
       "catalog 头记录 leafRecords = 9",
       deep.info()["catalog_tree"]["leaf_records"])

    root_d = deep.listdir()
    ck([e.name for e in root_d] == ["bigdir"], "根目录 = ['bigdir']",
       [e.name for e in root_d])
    kids_d = sorted(e.name for e in deep.listdir(root_d[0]))
    ck(kids_d == ["a.txt", "b.txt", "big.bin"],
       "bigdir 下 3 项（记录落在第 9、10 段上，只有跟进续链才看得到）", kids_d)
    by_d = {e.name: e for e in deep.listdir(root_d[0])}
    ck(deep.read_file(by_d["a.txt"]) == b"deep a\n", "a.txt 内容")
    big_d = deep.read_file(by_d["big.bin"])
    ck(big_d == bytes(((i * 11 + 3) & 0xFF) for i in range(2 * 4096)),
       "big.bin 8192 字节：内联 1 段 + 记录在 extents 文件第 9 段的 1 段",
       len(big_d))

    # 诱饵记录（Catalog 资源 fork、a.txt 的续链）不得混进 Catalog 数据 fork
    ck(cat_segs[8:] == [(40 * 4096, 4096), (41 * 4096, 4096)],
       "续链段落在块 40、41（未混入 forkType=0xFF 或 fileID=17 的诱饵）",
       cat_segs[8:])

    # extents overflow 文件自身超过 8 段：定点自举
    ext_segs = deep.fork_extents(deep.extents_file)
    ck(len(ext_segs) == 9, "extents 文件自举后 9 段（第 9 段来自它自己的树）",
       len(ext_segs))
    ck(len(deep.read_fork(deep.extents_file)) == 9 * 4096,
       "extents 文件读满 36864 字节", len(deep.read_fork(deep.extents_file)))
    ck(len(deep._overflow_extents(19, FORK_DATA)) == 1,
       "第 9 段里的 (19, data) 记录被索引到",
       deep._overflow_extents(19, FORK_DATA))

    # ---- 修复前的对照：不提供 Catalog 的 overflow 记录 ----
    before = HfsPlus(_build_hfs_plus_deep(with_cat_overflow=False))
    segs_b = before.fork_extents(before.catalog_file, CNID_CATALOG_FILE, FORK_DATA)
    ck(len(segs_b) == 8, "对照：只有内联 8 段", len(segs_b))
    cov_b = len(before.read_fork(before.catalog_file))
    ck(cov_b == 8 * 4096, "对照：Catalog 只能读到 32768 字节", cov_b)
    ck(sorted(e.name for e in before.listdir(before.listdir()[0])) == [],
       "对照：bigdir 下 0 项（叶节点 9 在够不到的段上）")
    print("    Catalog 覆盖率：修复前 %d/%d = %.1f%%  ->  修复后 %d/%d = 100%%"
          % (cov_b, 10 * 4096, 100.0 * cov_b / (10 * 4096),
             len(deep.read_fork(deep.catalog_file)), 10 * 4096))

    print("\n[经典 HFS Catalog 超出 3 个内联 extent]")
    multi = Hfs(_build_hfs_classic_multi())
    size_c, inline_c = multi.catalog_inline_extents()
    size_f, full_c = multi.catalog_extents()
    ck(size_c == 5 * 4096 and len(inline_c) == 3,
       "MDB 只内联 3 段、Catalog 逻辑 20480 字节",
       (size_c, inline_c))
    ck(len(full_c) == 5, "内联 3 段 + extents overflow 2 段 = 5 段", full_c)
    ck(multi.extents_overflow_chain(CNID_CATALOG_FILE, FORK_DATA)
       == [(10, 1), (13, 1)],
       "extents overflow 键 (forkType=0, fileID=4) 取到第 4、5 段",
       multi.extents_overflow_chain(CNID_CATALOG_FILE, FORK_DATA))
    ck(len(multi.catalog_bytes()) == size_f, "Catalog 读满 20480 字节",
       len(multi.catalog_bytes()))

    names_m = sorted(e.name for e in multi.listdir())
    ck(names_m == ["alpha.txt", "beta.txt", "big.dat", "delta.txt", "gamma.txt"],
       "根目录 5 项（delta/gamma 的记录在块 13 上的叶节点 19）", names_m)
    ck(multi.read_file("gamma.txt") == b"gamma content\n",
       "gamma.txt 内容（读记录即需完整 Catalog）")
    # 文件级 fork：内联 1 段 + extents overflow 续链 1 段
    ch_m = multi.catalog_header()
    ck(ch_m["node_size"] == 1024 and ch_m["first_leaf"] == 1
       and ch_m["last_leaf"] == 19, "Catalog 头记录", ch_m)
    big_rec = multi._find_record(2, "big.dat")
    ck(multi.file_fork_extents(big_rec["data"]) == [(30, 1), (31, 1)],
       "big.dat 文件 fork = 内联 1 段 + 续链 1 段",
       multi.file_fork_extents(big_rec["data"]))
    want_big = (bytes(((i * 17 + 5) & 0xFF) for i in range(4096))
                + bytes(((i * 29 + 9) & 0xFF) for i in range(4096)))
    ck(multi.read_file("big.dat") == want_big,
       "big.dat 8192 字节：第 2 段来自 extents overflow（fileID=20）",
       len(multi.read_file("big.dat")))

    # ---- 修复前的对照 ----
    multi_b = Hfs(_build_hfs_classic_multi(with_overflow=False))
    _sz, segs_ib = multi_b.catalog_extents()
    covi = len(multi_b.catalog_bytes())
    names_b = sorted(e.name for e in multi_b.listdir())
    ck(len(segs_ib) == 3 and covi == 3 * 4096,
       "对照：3 段 / 12288 字节", (len(segs_ib), covi))
    ck(names_b == ["alpha.txt", "beta.txt", "big.dat"],
       "对照：只能列出前 3 项（delta/gamma 所在叶子够不到）", names_b)
    print("    Catalog 覆盖率：修复前 %d/%d = %.1f%%  ->  修复后 %d/%d = 100%%"
          % (covi, 5 * 4096, 100.0 * covi / (5 * 4096),
             len(multi.catalog_bytes()), 5 * 4096))
    print("    可见目录项：修复前 3 -> 修复后 5（叶节点 1/2 -> 2/2）")

    print("\n" + "=" * 68)
    print("自检通过：%d 项断言" % ok)
    print("=" * 68)
    return ok


if __name__ == "__main__":
    import sys
    try:
        _selftest()
    except AssertionError as e:
        print("\n[FAIL] %s" % e)
        sys.exit(1)
