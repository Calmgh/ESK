# ============================================================
#  ESK  ·  Calmgh06
#  Electronic Software Kit  |  OCFS2 只读解析
# ============================================================
"""OCFS2（Oracle Cluster File System 2）只读解析 — 纯标准库（struct / uuid）。

分层与实现情况（与 CAPS 一致）：
  L1 超级块     已实现。超级块本身是 ocfs2_dinode，签名 OCFSV2，
                i_flags 带 OCFS2_SUPER_BLOCK_FL；字段偏移逐条对齐
                fs/ocfs2/ocfs2_fs.h（mainline，拉取于 2026-11）
  L2 链列表     已实现。id2.i_chain（cl_count / cl_next_free_rec / cl_recs[]）
                与 group_desc 链（GROUP01，bg_next_group 串联）；组头字段
                与位图逐位解码均已实现，见 L5
  L3 inode      已实现。i_mode/i_uid/i_gid/i_size/i_links_count/时间戳
                （u64 秒 + u32 纳秒）；inline data；extent_list 递归，
                l_tree_depth>0 时下钻 EXBLK01 扩展块
  L4 目录       线性目录已实现（inline 目录 + extent 目录 + DIRTRL1 尾块）；
                索引目录已实现（DXDIR01 根 → 中间层 EXBLK01 → DXLEAF1 叶），
                listdir 返回全量条目，lookup 走 hash 定位
  L5 位图       已实现逐位解码（global_bitmap 的 chain_rec → group_desc →
                bg_bitmap，小端位序）：is_allocated(cluster)、
                bitmap_bits()、alloc_stats()；另给出 local_alloc 本地分配
                位图与 i_suballoc_bit → 组描述符的反查

索引目录（DX）实现范围 —— 哪些是规范确定、哪些是推断：
  * 规范确定（ocfs2_fs.h L784-872 结构体 + fs/ocfs2/dir.c 读写路径）：
      - dx_root 的 union 在 0xC0，由 dr_flags & OCFS2_DX_FLAG_INLINE 选择
        "内联 dx_entry_list" 或 "ocfs2_extent_list"（二者同起点、互斥）。
      - OCFS2 没有独立的 dx_node 签名。dr_list 的中间层就是普通
        ocfs2_extent_block（EXBLK01，h_list @0x30），这一点与 ext4 的
        dx_node 不同 —— ext4 有独立 dx_node 块，OCFS2 直接复用扩展块。
        因此"三层"= DXDIR01 根 / EXBLK01 中间层 / DXLEAF1 叶。
      - ocfs2_dx_entry = {dx_major_hash u32@0, dx_minor_hash u32@4,
        dx_dirent_blk u64@8}，共 16 字节。
      - ocfs2_dx_entry_list = {de_reserved u32@0, de_count u16@4,
        de_num_used u16@6, de_entries[]@8}，头部 8 字节。
      - dx_leaf 头 0x28 字节（sig@0, check@8, dl_blkno@0x10,
        dl_fs_generation@0x18, dl_reserved0@0x1C, dl_reserved1@0x20），
        dl_list@0x28，条目@0x30。
      - dx_root 头 0xC0 字节（sig@0, check@8, dr_suballoc_slot@0x10,
        dr_suballoc_bit@0x12, dr_fs_generation@0x14, dr_blkno@0x18,
        dr_last_eb_blk@0x20, dr_clusters@0x28, dr_flags@0x2C,
        dr_reserved0@0x2D, dr_reserved1@0x2E, dr_dir_blkno@0x30,
        dr_num_entries@0x38, dr_reserved2@0x3C, dr_free_blk@0x40,
        dr_suballoc_loc@0x48, dr_reserved3[14]@0x50..0xC0）。
      - 簇内叶子定位：minor_hash & osb_dx_mask，
        osb_dx_mask = (1 << (clustersize_bits - blocksize_bits)) - 1
        （super.c: osb_dx_mask = (1 << (cbits - bbits)) - 1）。
      - dx_entry 里没有名字：它只存 hash 与"未索引树"里那份
        ocfs2_dir_entry 所在的物理块号（dx_dirent_blk）。所以名字必须
        回读那些物理块；readdir 本身在内核里只扫未索引树，索引只是加速。
      - de_count 必须等于该块的物理容量：
        根 (blocksize - 0xC8)/16，叶 (blocksize - 0x30)/16（dir.c 校验）。
  * 不猜（strict 模式，默认开）：dr_flags 出现 0x01 之外的位、
    dr_reserved0/1/2 或 dr_reserved3[14] 任一非零、de_reserved 非零、
    de_count 与块容量不符、de_num_used > de_count、l_count 与物理容量
    不符、dr_fs_generation 与超级块不一致 —— 全部抛 Ocfs2DxError，
    不按任何默认假设继续。
  * hash version 支持范围：OCFS2 磁盘上**没有** hash 版本字段（ext4 的
    dx_root_info.hash_version 在 OCFS2 里不存在，dr_* 头里也没有对应槽位）。
    全卷只有一种名字 hash：dir.c 的 TEA 变换，DELTA=0x9E3779B9，16 轮，
    seed = s_dx_seed[0..2] + s_uuid_hash（super.c 里
    osb_dx_seed[3] = s_uuid_hash）。该 hash 有两个字节解释变体：
    无符号字节（新内核写入）与 legacy 有符号字节（旧内核把名字字节
    符号扩展，读侧回退）。这是字节解释差异，不是版本位，磁盘上无法
    区分。本模块两个变体都实现，lookup 先无符号、未命中再 legacy，
    与 dir.c 的 ocfs2_dx_dir_search 顺序一致。
  * 仍不覆盖的目录形态：
      - inline 目录（OCFS2_INLINE_DATA_FL）同时带索引标志：内核不会
        产生这种组合（索引根是 inline→extent 转换后才挂上的），
        这里直接抛 Ocfs2DxError，不当成"内联数据里还有 dx"去猜。
      - i_dx_root 为 0 却带索引标志：抛错。
      - 索引项与线性树不一致（例如索引漏项）：不报错，按并集返回并
        在每条 entry 上标 source（linear / dx_index / linear+index），
        便于取证时看到索引损坏点。
      - 不连续块组（DISCONTIG_BG）的 bg_list 展开：只按 bg_bits 解位，
        不按 bg_list 重排簇号（见下方位图一节的"推断"标注）。

未做（原因）：journal 重放（需 cluster 栈语义，只读解析意义有限）、
xattr、refcount tree、slot map、符号链接目标读取、任何写操作、
dx 索引的增删语义（只读解析不需要）、不连续块组的簇号重映射
（见 Bitmap 一节）。

偏移核对说明：
  * 全部偏移取自 ocfs2_fs.h 的 /*00*/ /*10*/ ... 行标，结构体均为小端 __le。
  * dinode：id1@0xB8，id2@0xC0（union 分支 i_super / i_chain / i_list /
    i_data 同起点，按 i_flags 与 i_dyn_features 选择）。
  * 超级块字段偏移相对 id2，故 s_label 绝对偏移 = 0xC0+0x50 = 0x110，
    s_uuid = 0xC0+0x90 = 0x150。
  * 块号换算：i_blkno / e_blkno / bg_blkno 在头文件注释里都写 "in blocks"，
    故字节偏移 = blkno << blocksize_bits；OCFS2 元数据按簇对齐，此时
    blkno * blocksize == 集群号 * clustersize（两式等价）。非簇对齐的
    blkno 只有一种解释成立，见 _blk_off 的 docstring。
  * 位图位序：ocfs2.h 用 ocfs2_test_bit = test_bit_le，即"小端位序"，
    字节内 bit0 是 LSB（bit = byte_index*8 + bit_in_byte）。已按规范实现，
    非推断。
  * 位图位的极性：suballoc.c 里 ocfs2_block_group_fill 把新建组的第 0 位
    set 掉（占住组描述符自身），并把 bg_free_bits_count 置为
    bg_bits - 1；claim 时走 ocfs2_find_next_zero_bit（找 0 位来分配）。
    故 **1 = 已分配，0 = 空闲**。规范确定。
  * 仅以下为推断并已标注：备份超级块位于 (1<<30)+i 簇（内核
    OCFS2_BACKUP_SB_START 注释）；dir_entry.file_type 沿用 ext2
    dirent 取值（ocfs2_fs.h 未给 FT_* 枚举）；簇号 → 块组描述符的
    反查在"组 0 起始块 == s_first_cluster_group"之外仍按
    bg_blkno == clusters_to_blocks(group_no * bitmap_cpg) 推（suballoc.c
    的 ocfs2_which_cluster_group 就是这条式子，但 DISCONTIG_BG 卷上
    组内簇号不连续，此处只报组不改写簇号）。
"""
import datetime
import fnmatch
import struct
import uuid

# ---------------------------------------------------------------- 签名
# 规范给的是 8 字节 "OCFSV2  "；mainline 头文件给的是 6 字节宏
# OCFS2_SUPER_BLOCK_SIGNATURE "OCFSV2"，实盘尾部可能补空格或 NUL。
# 因此 8 字节精确比对两种都接受，另用 6 字节 magic 做 probe。
SIG_SB = b"OCFSV2  "
SIG_SB_NUL = b"OCFSV2\x00\x00"
SIG_SB_MAGIC = b"OCFSV2"
# 下面这些在 OCFS2 里都是 char sig[8]，磁盘上第 8 字节是 NUL。
# 常量必须补齐到 8 字节：否则 (a) 读端拿 8 字节切片去比 7 字节常量永远不等，
# (b) 构建端 `b[0:8] = SIG_xxx` 只写 7 字节，bytearray 的切片赋值会把缓冲区
#     缩短 1 字节，导致之后所有字段偏移整体错位。
SIG_DINODE = b"INODE01\x00"
SIG_EB = b"EXBLK01\x00"           # mainline: OCFS2_EXTENT_BLOCK_SIGNATURE
SIG_EB_ALT = b"OCFSV2EB"          # 规范给的别名
SIG_GD = b"GROUP01\x00"           # mainline: OCFS2_GROUP_DESC_SIGNATURE
SIG_GD_ALT = b"OCFSV2G "          # 规范给的别名
SIG_DIR_TRAILER = b"DIRTRL1\x00"
SIG_DX_ROOT = b"DXDIR01\x00"
SIG_DX_LEAF = b"DXLEAF1\x00"

SIGS_SB = (SIG_SB, SIG_SB_NUL)
SIGS_EB = (SIG_EB, SIG_EB_ALT)
SIGS_GD = (SIG_GD, SIG_GD_ALT)

# ---------------------------------------------------------------- i_flags
OCFS2_VALID_FL = 0x00000001
OCFS2_ORPHANED_FL = 0x00000004
OCFS2_SYSTEM_FL = 0x00000010
OCFS2_SUPER_BLOCK_FL = 0x00000020
OCFS2_LOCAL_ALLOC_FL = 0x00000040
OCFS2_BITMAP_FL = 0x00000080
OCFS2_JOURNAL_FL = 0x00000100
OCFS2_HEARTBEAT_FL = 0x00000200
OCFS2_CHAIN_FL = 0x00000400
OCFS2_DEALLOC_FL = 0x00000800
OCFS2_QUOTA_FL = 0x00001000

# i_flags 里的兼容属性位（FS_INDEX_FL 与 ext2 同值）
OCFS2_INDEX_FL = 0x00001000

# i_dyn_features
OCFS2_INLINE_DATA_FL = 0x0001
OCFS2_HAS_XATTR_FL = 0x0002
OCFS2_INLINE_XATTR_FL = 0x0004
OCFS2_INDEXED_DIR_FL = 0x0008
OCFS2_HAS_REFCOUNT_FL = 0x0010

# extent rec 的 e_flags
OCFS2_EXT_UNWRITTEN = 0x01
OCFS2_EXT_REFCOUNTED = 0x02

# 特性位
FEAT_INCOMPAT = {
    0x0001: "LOCAL_ALLOC",
    0x0002: "HEARTBEAT_DEV",
    0x0004: "RESIZE_INPROG",
    0x0008: "LOCAL_MOUNT",
    0x0010: "SPARSE_ALLOC",
    0x0020: "TUNEFS_INPROG",
    0x0040: "INLINE_DATA",
    0x0080: "USERSPACE_STACK",
    0x0100: "EXTENDED_SLOT_MAP",
    0x0200: "XATTR",
    0x0400: "INDEXED_DIRS",
    0x0800: "META_ECC",
    0x1000: "REFCOUNT_TREE",
    0x2000: "DISCONTIG_BG",
    0x4000: "CLUSTERINFO",
    0x8000: "APPEND_DIO",
}
FEAT_COMPAT = {
    0x0001: "BACKUP_SB",
    0x0002: "JBD2_SB",
}
FEAT_RO_COMPAT = {
    0x0001: "UNWRITTEN",
    0x0002: "USRQUOTA",
    0x0004: "GRPQUOTA",
}
FEATURE_INCOMPAT_INDEXED_DIRS = 0x0400
FEATURE_INCOMPAT_INLINE_DATA = 0x0040

# ---------------------------------------------------------------- 偏移
# ocfs2_dinode（ocfs2_fs.h L663-736），全小端
DI_SIGNATURE = 0x00
DI_GENERATION = 0x08
DI_SUBALLOC_SLOT = 0x0C
DI_SUBALLOC_BIT = 0x0E
DI_LINKS_COUNT_HI = 0x10
DI_XATTR_INLINE_SIZE = 0x12
DI_CLUSTERS = 0x14
DI_UID = 0x18
DI_GID = 0x1C
DI_SIZE = 0x20
DI_MODE = 0x28
DI_LINKS_COUNT = 0x2A
DI_FLAGS = 0x2C
DI_ATIME = 0x30
DI_CTIME = 0x38
DI_MTIME = 0x40
DI_DTIME = 0x48
DI_BLKNO = 0x50
DI_LAST_EB_BLK = 0x58
DI_FS_GENERATION = 0x60
DI_ATIME_NSEC = 0x64
DI_CTIME_NSEC = 0x68
DI_MTIME_NSEC = 0x6C
DI_ATTR = 0x70
DI_ORPHANED_SLOT = 0x74
DI_DYN_FEATURES = 0x76
DI_XATTR_LOC = 0x78
DI_CHECK = 0x80
DI_DX_ROOT = 0x88
DI_REFCOUNT_LOC = 0x90
DI_SUBALLOC_LOC = 0x98
DI_ID1 = 0xB8
DI_ID2 = 0xC0

# ocfs2_super_block，偏移相对 id2（绝对 = 0xC0 + 下值）
SB_MAJOR = 0x00
SB_MINOR = 0x02
SB_MNT_COUNT = 0x04
SB_MAX_MNT_COUNT = 0x06
SB_STATE = 0x08
SB_ERRORS = 0x0A
SB_CHECKINTERVAL = 0x0C
SB_LASTCHECK = 0x10
SB_CREATOR_OS = 0x18
SB_FEATURE_COMPAT = 0x1C
SB_FEATURE_INCOMPAT = 0x20
SB_FEATURE_RO_COMPAT = 0x24
SB_ROOT_BLKNO = 0x28
SB_SYSTEM_DIR_BLKNO = 0x30
SB_BLOCKSIZE_BITS = 0x38
SB_CLUSTERSIZE_BITS = 0x3C
SB_MAX_SLOTS = 0x40
SB_TUNEFS_FLAG = 0x42
SB_UUID_HASH = 0x44
SB_FIRST_CLUSTER_GROUP = 0x48
SB_LABEL = 0x50
SB_LABEL_LEN = 64
SB_UUID = 0x90
SB_UUID_LEN = 16
SB_CLUSTER_INFO = 0xA0
SB_XATTR_INLINE_SIZE = 0xB8
SB_DX_SEED = 0xBC          # __le32 s_dx_seed[3]，0xBC/0xC0/0xC4
SB_DX_SEED_LEN = 3

# ocfs2_extent_list，偏移相对 id2.i_list 或 extent_block.h_list
EL_TREE_DEPTH = 0x00
EL_COUNT = 0x02
EL_NEXT_FREE_REC = 0x04
EL_RESERVED1 = 0x06
EL_RESERVED2 = 0x08
EL_RECS = 0x10
EXTENT_REC_SIZE = 0x10

# ocfs2_extent_block（ocfs2_fs.h L506-525）
EB_SIGNATURE = 0x00
EB_CHECK = 0x08
EB_SUBALLOC_SLOT = 0x10
EB_SUBALLOC_BIT = 0x12
EB_FS_GENERATION = 0x14
EB_BLKNO = 0x18
EB_SUBALLOC_LOC = 0x20
EB_NEXT_LEAF = 0x28
EB_LIST = 0x30

# ocfs2_chain_list，偏移相对 id2.i_chain
CL_CPG = 0x00
CL_BPC = 0x02
CL_COUNT = 0x04
CL_NEXT_FREE_REC = 0x06
CL_RESERVED1 = 0x08
CL_RECS = 0x10
CHAIN_REC_SIZE = 0x10

# ocfs2_group_desc（ocfs2_fs.h L880-922）
BG_SIGNATURE = 0x00
BG_SIZE = 0x08
BG_BITS = 0x0A
BG_FREE_BITS = 0x0C
BG_CHAIN = 0x0E
BG_GENERATION = 0x10
BG_CONTIG_FREE = 0x14
BG_RESERVED1 = 0x16
BG_NEXT_GROUP = 0x18
BG_PARENT_DINODE = 0x20
BG_BLKNO = 0x28
BG_CHECK = 0x30
BG_RESERVED2 = 0x38
BG_BITMAP = 0x40
BG_LIST = 0x140

# ocfs2_dir_entry（packed）+ ocfs2_dir_block_trailer
DE_INODE = 0x00
DE_REC_LEN = 0x08
DE_NAME_LEN = 0x0A
DE_FILE_TYPE = 0x0B
DE_NAME = 0x0C
DE_MIN_SIZE = 0x0C
DIR_TRAILER_SIZE = 0x40
DIR_TRAILER_SIG = 0x10

# ocfs2_inline_data（相对 id2）
ID_COUNT = 0x00
ID_DATA = 0x08

# ---------------------------------------------------------------- 位图
# ocfs2_local_alloc（相对 id2），ocfs2_fs.h "Local allocation bitmap"
LA_BM_OFF = 0x00          # __le32 起始位偏移（相对主位图）
LA_SIZE = 0x04            # __le16 位图字节数
LA_RESERVED1 = 0x06
LA_RESERVED2 = 0x08
LA_BITMAP = 0x10          # __u8 la_bitmap[la_size]

# id1.bitmap1（相对 dinode 起点，与 dev1.i_rdev / journal1 同 union）
ID1_BITMAP_USED = 0xB8    # __le32 i_used：已用位（= 已分配簇数）
ID1_BITMAP_TOTAL = 0xBC   # __le32 i_total：总位数（= 可分配簇数）

# ---------------------------------------------------------------- 索引目录
# ocfs2_dx_root_block（ocfs2_fs.h L821-859）。头 0xC0 字节，随后是 union：
#   dr_flags & OCFS2_DX_FLAG_INLINE -> ocfs2_dx_entry_list dr_entries
#   否则                            -> ocfs2_extent_list   dr_list
# 两者同起点（0xC0），互斥。规范确定。
DR_SIGNATURE = 0x00
DR_CHECK = 0x08
DR_SUBALLOC_SLOT = 0x10
DR_SUBALLOC_BIT = 0x12
DR_FS_GENERATION = 0x14
DR_BLKNO = 0x18
DR_LAST_EB_BLK = 0x20
DR_CLUSTERS = 0x28
DR_FLAGS = 0x2C
DR_RESERVED0 = 0x2D
DR_RESERVED1 = 0x2E
DR_DIR_BLKNO = 0x30
DR_NUM_ENTRIES = 0x38
DR_RESERVED2 = 0x3C
DR_FREE_BLK = 0x40
DR_SUBALLOC_LOC = 0x48
DR_RESERVED3 = 0x50
DR_RESERVED3_LEN = 14 * 8
DR_UNION = 0xC0            # dr_list / dr_entries 同起点

OCFS2_DX_FLAG_INLINE = 0x01

# ocfs2_dx_leaf（ocfs2_fs.h L864-872）。头 0x28，dl_list@0x28，条目@0x30。
DL_SIGNATURE = 0x00
DL_CHECK = 0x08
DL_BLKNO = 0x10
DL_FS_GENERATION = 0x18
DL_RESERVED0 = 0x1C
DL_RESERVED1 = 0x20
DL_LIST = 0x28

# ocfs2_dx_entry_list（ocfs2_fs.h L800-810）：头 8 字节，条目 16 字节
DEL_RESERVED = 0x00        # __le32
DEL_COUNT = 0x04           # __le16 de_count：本块最大可容纳条目数
DEL_NUM_USED = 0x06        # __le16 de_num_used：当前已用条目数
DEL_ENTRIES = 0x08
DX_ENTRY_SIZE = 0x10

# ocfs2_dx_entry（ocfs2_fs.h L791-798）
DXE_MAJOR_HASH = 0x00
DXE_MINOR_HASH = 0x04
DXE_DIRENT_BLK = 0x08

# OCFS2 没有 dx_node 签名：中间层就是普通 ocfs2_extent_block（EXBLK01）。
# 见模块 docstring 的"三层"说明。

OCFS2_MAX_SLOTS = 255
OCFS2_BACKUP_SB_START = 1 << 30
OCFS2_MAX_BACKUP_SUPERBLOCKS = 6

S_IFMT = 0o170000
S_IFDIR = 0o040000
S_IFREG = 0o100000
S_IFLNK = 0o120000

# ocfs2_dir_entry.file_type：ocfs2_fs.h 未给枚举，与 ext2 dirent 同布局，
# 故沿用 ext2 的 EXT2_FT_* 取值（推断，见模块 docstring）。
FT_NAMES = {
    0: "unknown", 1: "reg", 2: "dir", 3: "chr", 4: "blk",
    5: "fifo", 6: "sock", 7: "symlink",
}

CAPS = {
    "superblock": True,        # 主份 + 备份扫描
    "chain_list": True,        # 头字段 + group_desc 链 + 位图逐位解码
    "bitmap_bits": True,       # is_allocated / bitmap_bits / alloc_stats
    "bitmap_local_alloc": True,  # i_lab（local_alloc）逐位
    "suballoc_bit": True,      # i_suballoc_bit → 组描述符反查
    "inode": True,
    "inline_data": True,
    "extent_inline": True,     # l_tree_depth == 0
    "extent_tree": True,       # l_tree_depth > 0，递归 EXBLK01
    "dir_linear": True,        # inline 目录 / extent 目录 / DIRTRL1 尾块
    "dir_indexed": True,       # DXDIR01 根 / EXBLK01 中间层 / DXLEAF1 叶
    "dir_indexed_inline_root": True,   # dr_flags & OCFS2_DX_FLAG_INLINE
    "dir_indexed_extent_root": True,   # dr_list 指向 EXBLK01 / DXLEAF1
    "dir_dx_hash": True,       # TEA hash，无符号 + legacy 有符号两个变体
    "symlink_target": False,
    "xattr": False,
    "refcount": False,
    "journal": False,
    "slot_map": False,
    "discontig_bg": False,     # 只按 bg_bits 解位，不做簇号重映射
}


class Ocfs2Error(ValueError):
    """结构损坏、偏移越界或输入被截断。"""


class Ocfs2DxError(Ocfs2Error):
    """索引目录（DX）结构不满足规范或含本模块不解释的位。

    专门区别于"读越界"：它表示"读到了，但按规范无法确定语义"，
    所以宁可抛错也不猜。
    """


class Ocfs2BitmapError(Ocfs2Error):
    """位图结构不满足规范（bg_bits > 位图容量、位图被截断等）。"""


# ---------------------------------------------------------------- 取值助手
def _u8(buf, off):
    if off + 1 > len(buf):
        raise Ocfs2Error("读取越界：需要 u8@%#x，缓冲仅 %d 字节" % (off, len(buf)))
    return buf[off]


def _u16(buf, off):
    if off + 2 > len(buf):
        raise Ocfs2Error("读取越界：需要 u16@%#x，缓冲仅 %d 字节" % (off, len(buf)))
    return struct.unpack_from("<H", buf, off)[0]


def _u32(buf, off):
    if off + 4 > len(buf):
        raise Ocfs2Error("读取越界：需要 u32@%#x，缓冲仅 %d 字节" % (off, len(buf)))
    return struct.unpack_from("<I", buf, off)[0]


def _u64(buf, off):
    if off + 8 > len(buf):
        raise Ocfs2Error("读取越界：需要 u64@%#x，缓冲仅 %d 字节" % (off, len(buf)))
    return struct.unpack_from("<Q", buf, off)[0]


def _cstr(raw):
    """NUL 结尾的定长字段转字符串。"""
    end = raw.find(b"\x00")
    if end >= 0:
        raw = raw[:end]
    return raw.decode("utf-8", "replace")


def _ts(sec, nsec):
    """OCFS2 时间戳：u64 秒 + u32 纳秒（分字段存放）。"""
    if not sec:
        return None
    try:
        base = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
        return base + datetime.timedelta(seconds=int(sec),
                                         microseconds=int(nsec) // 1000)
    except (OverflowError, ValueError, OSError):
        return None


def _feat_names(value, table):
    return [name for bit, name in sorted(table.items()) if value & bit]


def _mode_str(mode):
    return "%s%04o" % ("d" if (mode & S_IFMT) == S_IFDIR else "-", mode & 0o7777)


# ---------------------------------------------------------------- DX 名字 hash
# dir.c: TEA_transform / str2hashbuf / __ocfs2_dx_dir_name_hash。
# OCFS2 磁盘上没有 hash 版本字段（ext4 的 dx_root_info.hash_version 在
# OCFS2 里不存在），全卷只有这一种 hash；唯一的变体是名字字节按无符号
# 还是 legacy 有符号解释（dir.c 的 legacy_signed 参数）。
_DX_DELTA = 0x9E3779B9
_M32 = 0xFFFFFFFF


def dx_name_hash(name, seed4, legacy_signed=False):
    """算 OCFS2 索引目录的名字 hash，返回 (major_hash, minor_hash)。

    seed4 是 4 个 u32：s_dx_seed[0..2] + s_uuid_hash（super.c 里
    osb_dx_seed[3] = s_uuid_hash）。

    与 dir.c 完全对齐的两个特例：名字 "." 与 ".." 直接给 (0, 0)。
    legacy_signed=True 复现旧内核把名字字节符号扩展的行为
    （str2hashbuf 的 `(signed char)msg[i]`）。
    """
    raw = name.encode("utf-8") if isinstance(name, str) else bytes(name)
    length = len(raw)
    if (length == 1 and raw == b".") or (length == 2 and raw == b".."):
        return 0, 0

    buf = list(seed4)                      # buf[0..3]，只用前两个做累加
    off = 0
    remain = length
    while remain > 0:
        inb = _str2hashbuf(raw[off:off + 16], legacy_signed)
        _tea_transform(buf, inb)
        remain -= 16
        off += 16
    return buf[0] & _M32, buf[1] & _M32


def _str2hashbuf(chunk, legacy_signed):
    """dir.c str2hashbuf(msg, len, in, 4, legacy_signed)：固定吐 4 个 u32。"""
    length = len(chunk)
    pad = (length | (length << 8)) & _M32
    pad |= (pad << 16) & _M32
    val = pad
    out = []
    num = 4
    n = min(length, num * 4)
    for i in range(n):
        if (i % 4) == 0:
            val = pad
        b = chunk[i]
        if legacy_signed and b >= 0x80:
            b -= 0x100                    # (signed char)msg[i]
        val = ((val << 8) + (b & _M32)) & _M32
        if (i % 4) == 3:
            out.append(val)
            val = pad
            num -= 1
    num -= 1
    if num >= 0:
        out.append(val)
    while num > 0:
        out.append(pad)
        num -= 1
    while len(out) < 4:
        out.append(pad)
    return out[:4]


def _tea_transform(buf, inb):
    """dir.c TEA_transform：16 轮，原地累加 buf[0]/buf[1]。

    C 里是 b0 += ((b1<<4)+a) ^ (b1+sum) ^ ((b1>>5)+b)，全部按 u32 回绕；
    这里逐项加括号，避免 Python 的 & / ^ 优先级把式子读错。
    """
    total = 0
    b0 = buf[0]
    b1 = buf[1]
    a, b, c, d = inb[0], inb[1], inb[2], inb[3]
    for _ in range(16):
        total = (total + _DX_DELTA) & _M32
        t0 = (((b1 << 4) & _M32) + a) & _M32
        t1 = (b1 + total) & _M32
        t2 = ((b1 >> 5) + b) & _M32
        b0 = (b0 + (t0 ^ t1 ^ t2)) & _M32
        s0 = (((b0 << 4) & _M32) + c) & _M32
        s1 = (b0 + total) & _M32
        s2 = ((b0 >> 5) + d) & _M32
        b1 = (b1 + (s0 ^ s1 ^ s2)) & _M32
    buf[0] = (buf[0] + b0) & _M32
    buf[1] = (buf[1] + b1) & _M32


# ---------------------------------------------------------------- 位图助手
def _bitmap_bit(raw, bit):
    """小端位序取位（ocfs2.h: ocfs2_test_bit = test_bit_le）。"""
    byte = bit >> 3
    if byte >= len(raw):
        raise Ocfs2BitmapError("位 %d 越界：位图仅 %d 字节" % (bit, len(raw)))
    return (raw[byte] >> (bit & 7)) & 1


def _bitmap_count(raw, nbits, want):
    """数 raw 前 nbits 位里等于 want 的位数。

    按整字节批量处理，最后一个不整字节用掩码裁掉高位 —— 这正是
    "非整字节结尾"的边界处理。
    """
    if nbits < 0:
        raise Ocfs2BitmapError("位数不能为负：%r" % (nbits,))
    full, tail = divmod(nbits, 8)
    total = 0
    for i in range(min(full, len(raw))):
        total += bin(raw[i]).count("1")
    if tail and full < len(raw):
        mask = (1 << tail) - 1
        total += bin(raw[full] & mask).count("1")
    if want:
        return total
    return nbits - total


# ---------------------------------------------------------------- 主类
class Ocfs2:
    """OCFS2 只读解析。sub 需提供 .read(offset, size) 与 .size。"""

    MAX_TREE_DEPTH = 8
    MAX_GROUP_WALK = 1 << 16

    def __init__(self, sub):
        self.sub = sub
        size = getattr(sub, "size", None)
        if size is None:
            raise Ocfs2Error("sub 缺少 size 属性")
        self.size = int(size)
        if self.size < 0x200:
            raise Ocfs2Error("输入过短（%d 字节），不足以容纳超级块" % self.size)
        self.sb_offset, body = self._locate_sb()
        self._adopt_sb(self._parse_sb(body, self.sb_offset, "primary"))

    # ------------------------------------------------------------ 超级块
    def _sb_candidates(self):
        """超级块候选偏移。

        ocfs2_fs.h L27-30：OCFS2_SUPER_BLOCK_BLKNO = 2，单位是“块不是扇区”，
        故字节偏移 = 2 * blocksize，随块大小变化；同时接受规范给出的块 0。
        """
        offs = [0]
        for bits in (9, 10, 11, 12):
            offs.append(2 << bits)
        return offs

    def _locate_sb(self):
        for off in self._sb_candidates():
            if off + 0x200 > self.size:
                continue
            head = self.sub.read(off, 8) or b""
            if not head.startswith(SIG_SB_MAGIC):
                continue
            body = self.sub.read(off, 0x200) or b""
            if len(body) < 0x200:
                continue
            if self._sb_sane(body):
                return off, body
        raise Ocfs2Error("未找到 OCFS2 超级块（签名 OCFSV2）")

    @staticmethod
    def _sb_sane(body):
        flags = _u32(body, DI_FLAGS)
        bs_bits = _u32(body, DI_ID2 + SB_BLOCKSIZE_BITS)
        cs_bits = _u32(body, DI_ID2 + SB_CLUSTERSIZE_BITS)
        slots = _u16(body, DI_ID2 + SB_MAX_SLOTS)
        root = _u64(body, DI_ID2 + SB_ROOT_BLKNO)
        if not (flags & OCFS2_SUPER_BLOCK_FL):
            return False
        if not (flags & OCFS2_VALID_FL):
            return False
        if not (9 <= bs_bits <= 12):
            return False
        if not (12 <= cs_bits <= 20):
            return False
        if cs_bits < bs_bits:
            return False
        if not (1 <= slots <= OCFS2_MAX_SLOTS):
            return False
        return root != 0

    def _parse_sb(self, body, offset, kind):
        b = DI_ID2
        fid = uuid.UUID(bytes=bytes(body[b + SB_UUID:b + SB_UUID + SB_UUID_LEN]))
        info = {
            "kind": kind,
            "offset": offset,
            "signature": bytes(body[DI_SIGNATURE:DI_SIGNATURE + 8]),
            "major": _u16(body, b + SB_MAJOR),
            "minor": _u16(body, b + SB_MINOR),
            "mnt_count": _u16(body, b + SB_MNT_COUNT),
            "max_mnt_count": _u16(body, b + SB_MAX_MNT_COUNT),
            "state": _u16(body, b + SB_STATE),
            "errors": _u16(body, b + SB_ERRORS),
            "checkinterval": _u32(body, b + SB_CHECKINTERVAL),
            "lastcheck": _ts(_u64(body, b + SB_LASTCHECK), 0),
            "creator_os": _u32(body, b + SB_CREATOR_OS),
            "feature_compat": _u32(body, b + SB_FEATURE_COMPAT),
            "feature_incompat": _u32(body, b + SB_FEATURE_INCOMPAT),
            "feature_ro_compat": _u32(body, b + SB_FEATURE_RO_COMPAT),
            "root_blkno": _u64(body, b + SB_ROOT_BLKNO),
            "system_dir_blkno": _u64(body, b + SB_SYSTEM_DIR_BLKNO),
            "blocksize_bits": _u32(body, b + SB_BLOCKSIZE_BITS),
            "clustersize_bits": _u32(body, b + SB_CLUSTERSIZE_BITS),
            "max_slots": _u16(body, b + SB_MAX_SLOTS),
            "tunefs_flag": _u16(body, b + SB_TUNEFS_FLAG),
            "uuid_hash": _u32(body, b + SB_UUID_HASH),
            "first_cluster_group": _u64(body, b + SB_FIRST_CLUSTER_GROUP),
            "label": _cstr(bytes(body[b + SB_LABEL:b + SB_LABEL + SB_LABEL_LEN])),
            "uuid_raw": bytes(body[b + SB_UUID:b + SB_UUID + SB_UUID_LEN]),
            "uuid": str(fid),
            "xattr_inline_size": _u16(body, b + SB_XATTR_INLINE_SIZE),
            "dx_seed3": [_u32(body, b + SB_DX_SEED + 4 * i)
                         for i in range(SB_DX_SEED_LEN)],
            "dinode_flags": _u32(body, DI_FLAGS),
            "fs_generation": _u32(body, DI_FS_GENERATION),
            "i_blkno": _u64(body, DI_BLKNO),
            "i_clusters": _u32(body, DI_CLUSTERS),
        }
        info["block_size"] = 1 << info["blocksize_bits"]
        info["cluster_size"] = 1 << info["clustersize_bits"]
        info["blocks_per_cluster"] = max(1, info["cluster_size"] // info["block_size"])
        # super.c: osb_dx_mask = (1 << (cbits - bbits)) - 1，
        # 用于"簇内第几个块"的定位（minor_hash & mask）。
        info["dx_mask"] = max(0, info["blocks_per_cluster"] - 1)
        # super.c: osb_dx_seed[0..2] = s_dx_seed[0..2]，
        #          osb_dx_seed[3]   = s_uuid_hash。
        info["dx_seed"] = (list(info["dx_seed3"])[:3] + [info["uuid_hash"]])[:4]
        info["features"] = {
            "compat": _feat_names(info["feature_compat"], FEAT_COMPAT),
            "incompat": _feat_names(info["feature_incompat"], FEAT_INCOMPAT),
            "ro_compat": _feat_names(info["feature_ro_compat"], FEAT_RO_COMPAT),
        }
        return info

    def _adopt_sb(self, info):
        self.sb = info
        self.label = info["label"]
        self.uuid_raw = info["uuid_raw"]
        self.uuid = info["uuid"]
        self.major = info["major"]
        self.minor = info["minor"]
        self.block_size = info["block_size"]
        self.cluster_size = info["cluster_size"]
        self.blocks_per_cluster = info["blocks_per_cluster"]
        self.max_slots = info["max_slots"]
        self.root_blkno = info["root_blkno"]
        self.system_dir_blkno = info["system_dir_blkno"]
        self.feature_compat = info["feature_compat"]
        self.feature_incompat = info["feature_incompat"]
        self.feature_ro_compat = info["feature_ro_compat"]
        self.fs_generation = info["fs_generation"]
        self.indexed_dirs = bool(self.feature_incompat & FEATURE_INCOMPAT_INDEXED_DIRS)
        self.dx_seed = tuple(info["dx_seed"])
        self.dx_mask = info["dx_mask"]
        self.blocks_per_cluster = info["blocks_per_cluster"]

    def info(self):
        d = dict(self.sb)
        d["sb_offset"] = self.sb_offset
        d["label"] = self.label
        d["uuid"] = self.uuid
        d["block_size"] = self.block_size
        d["cluster_size"] = self.cluster_size
        d["blocks_per_cluster"] = self.blocks_per_cluster
        d["max_slots"] = self.max_slots
        d["root_blkno"] = self.root_blkno
        d["system_dir_blkno"] = self.system_dir_blkno
        d["dx_seed"] = list(self.dx_seed)
        d["dx_mask"] = self.dx_mask
        d["caps"] = dict(CAPS)
        return d

    def superblocks(self):
        """主份 + 备份超级块（备份位置为推断：第 (1<<30)+i 簇）。"""
        out = [dict(self.sb)]
        for i in range(OCFS2_MAX_BACKUP_SUPERBLOCKS):
            off = (OCFS2_BACKUP_SB_START + i) * self.cluster_size
            if off + 0x200 > self.size:
                break
            head = self.sub.read(off, 8) or b""
            if not head.startswith(SIG_SB_MAGIC):
                continue
            body = self.sub.read(off, 0x200) or b""
            if len(body) < 0x200 or not self._sb_sane(body):
                continue
            try:
                out.append(self._parse_sb(body, off, "backup"))
            except (Ocfs2Error, ValueError):
                continue
        return out

    # ------------------------------------------------------------ 底层读
    def _read(self, off, n):
        if n < 0 or off < 0:
            raise Ocfs2Error("非法读取：off=%r n=%r" % (off, n))
        if n == 0:
            return b""
        data = self.sub.read(off, n)
        data = b"" if data is None else data
        if len(data) != n:
            raise Ocfs2Error(
                "输入被截断：偏移 %#x 需要 %d 字节，仅得到 %d（镜像 %d 字节）"
                % (off, n, len(data), self.size))
        return data

    def _blk_off(self, blkno):
        """块号 → 字节偏移。

        i_blkno / e_blkno / bg_blkno 在 ocfs2_fs.h 中均标注 "in blocks"，
        故用 blkno << blocksize_bits。OCFS2 元数据按簇分配并对齐，
        因此本式与“集群号 × 集群大小”在合法镜像上恒等；
        非簇对齐的 blkno 只有本式成立（另一式会放大约 blocks_per_cluster 倍）。
        """
        if blkno < 0:
            raise Ocfs2Error("非法块号 %r" % (blkno,))
        return blkno * self.block_size

    def _cluster_off(self, cluster):
        """集群号 → 字节偏移（仅供按簇编号定位时使用）。"""
        return cluster * self.cluster_size

    def _read_meta(self, blkno):
        """读一个元数据块（inode / extent block / group desc 均占一簇）。"""
        off = self._blk_off(blkno)
        if off >= self.size:
            raise Ocfs2Error("块号 %#x 超出镜像（偏移 %#x >= %d）"
                             % (blkno, off, self.size))
        n = min(self.cluster_size, self.size - off)
        if n < 0x200:
            raise Ocfs2Error("块号 %#x 处剩余 %d 字节，不足以容纳元数据"
                             % (blkno, n))
        data = self.sub.read(off, n)
        return b"" if data is None else data

    def _read_dinode(self, blkno):
        buf = self._read_meta(blkno)
        sig = bytes(buf[0:8])
        if sig not in SIGS_SB and sig != SIG_DINODE:
            raise Ocfs2Error("块号 %#x 不是 dinode（签名 %r）" % (blkno, sig))
        return buf

    # ------------------------------------------------------------ inode
    def inode(self, blkno):
        buf = self._read_dinode(blkno)
        flags = _u32(buf, DI_FLAGS)
        dyn = _u16(buf, DI_DYN_FEATURES)
        mode = _u16(buf, DI_MODE)
        size = _u64(buf, DI_SIZE)
        raw_uid = _u32(buf, DI_UID)
        raw_gid = _u32(buf, DI_GID)
        atime = _u64(buf, DI_ATIME)
        ctime = _u64(buf, DI_CTIME)
        mtime = _u64(buf, DI_MTIME)
        d = {
            "blkno": blkno,
            "signature": bytes(buf[0:8]),
            "generation": _u32(buf, DI_GENERATION),
            "fs_generation": _u32(buf, DI_FS_GENERATION),
            "suballoc_slot": _u16(buf, DI_SUBALLOC_SLOT),
            "suballoc_bit": _u16(buf, DI_SUBALLOC_BIT),
            "clusters": _u32(buf, DI_CLUSTERS),
            # mainline 是 __le32 i_uid/i_gid；旧 16 位布局共用同一槽位，
            # 故同时给出 16 位视图（uid16@0x18 / gid16@0x1C）。
            "uid": raw_uid,
            "gid": raw_gid,
            "uid_lo16": raw_uid & 0xFFFF,
            "uid_hi16": (raw_uid >> 16) & 0xFFFF,
            "gid_lo16": raw_gid & 0xFFFF,
            "gid_hi16": (raw_gid >> 16) & 0xFFFF,
            "size": size,
            "mode": mode,
            "mode_str": _mode_str(mode),
            "is_dir": (mode & S_IFMT) == S_IFDIR,
            "is_reg": (mode & S_IFMT) == S_IFREG,
            "links": ((_u16(buf, DI_LINKS_COUNT_HI) << 16)
                      | _u16(buf, DI_LINKS_COUNT)),
            "flags": flags,
            "flag_names": self._flag_names(flags),
            "dyn_features": dyn,
            "inline_data": bool(dyn & OCFS2_INLINE_DATA_FL),
            "indexed_dir": bool(dyn & OCFS2_INDEXED_DIR_FL),
            "has_xattr": bool(dyn & OCFS2_HAS_XATTR_FL),
            "has_refcount": bool(dyn & OCFS2_HAS_REFCOUNT_FL),
            "atime": _ts(atime, _u32(buf, DI_ATIME_NSEC)),
            "ctime": _ts(ctime, _u32(buf, DI_CTIME_NSEC)),
            "mtime": _ts(mtime, _u32(buf, DI_MTIME_NSEC)),
            "dtime": _ts(_u64(buf, DI_DTIME), 0),
            "atime_raw": atime,
            "ctime_raw": ctime,
            "mtime_raw": mtime,
            "last_eb_blk": _u64(buf, DI_LAST_EB_BLK),
            "dx_root": _u64(buf, DI_DX_ROOT),
            "xattr_loc": _u64(buf, DI_XATTR_LOC),
            "refcount_loc": _u64(buf, DI_REFCOUNT_LOC),
            "suballoc_loc": _u64(buf, DI_SUBALLOC_LOC),
            "is_super": bool(flags & OCFS2_SUPER_BLOCK_FL),
            "is_chain": bool(flags & OCFS2_CHAIN_FL),
            "is_bitmap": bool(flags & OCFS2_BITMAP_FL),
            "is_local_alloc": bool(flags & OCFS2_LOCAL_ALLOC_FL),
            # id1.bitmap1 只在 BITMAP/CHAIN 分配器上有意义
            "bitmap_used": _u32(buf, ID1_BITMAP_USED),
            "bitmap_total": _u32(buf, ID1_BITMAP_TOTAL),
        }
        if d["is_chain"]:
            # id2 是 i_chain（union 的另一分支），不是 extent list
            d["extents"] = []
        elif d["inline_data"]:
            # id2 是 i_data，数据在 inode 块内
            d["extents"] = []
        else:
            # 索引目录同样把"未索引树"（真正的目录数据）放在 i_list 里，
            # 索引只是附加的 DX 树（i_dx_root）。所以这里照常展开 extents。
            d["extents"] = self._extent_recs(buf, DI_ID2)
        d["extent_count"] = len(d["extents"])
        d["tree_depth"] = _u16(buf, DI_ID2 + EL_TREE_DEPTH)
        return d

    @staticmethod
    def _flag_names(flags):
        table = [
            (OCFS2_VALID_FL, "VALID"), (OCFS2_ORPHANED_FL, "ORPHANED"),
            (OCFS2_SYSTEM_FL, "SYSTEM"), (OCFS2_SUPER_BLOCK_FL, "SUPER_BLOCK"),
            (OCFS2_LOCAL_ALLOC_FL, "LOCAL_ALLOC"), (OCFS2_BITMAP_FL, "BITMAP"),
            (OCFS2_JOURNAL_FL, "JOURNAL"), (OCFS2_HEARTBEAT_FL, "HEARTBEAT"),
            (OCFS2_CHAIN_FL, "CHAIN"), (OCFS2_DEALLOC_FL, "DEALLOC"),
            (OCFS2_QUOTA_FL, "QUOTA"),
        ]
        return [name for bit, name in table if flags & bit]

    # ------------------------------------------------------------ extent
    def _extent_recs(self, buf, base):
        """展开 extent_list，返回叶子记录列表（按 cpos 排序）。

        ocfs2_fs.h L426-439：e_int_clusters 与 (e_leaf_clusters u16 +
        e_reserved1 u8 + e_flags u8) 是同 4 字节 union，故不论深度都先读
        u32；叶子取低 16 位为簇数、第 4 字节为 flags。
        """
        if base + EL_RECS > len(buf):
            return []
        tree_depth = _u16(buf, base + EL_TREE_DEPTH)
        count = _u16(buf, base + EL_COUNT)
        used = _u16(buf, base + EL_NEXT_FREE_REC)
        used = min(used, count)
        if used <= 0:
            return []
        if tree_depth > self.MAX_TREE_DEPTH:
            raise Ocfs2Error("extent 树深 %d 超限" % tree_depth)
        out = []
        for i in range(used):
            p = base + EL_RECS + i * EXTENT_REC_SIZE
            if p + EXTENT_REC_SIZE > len(buf):
                raise Ocfs2Error("extent 记录 %d 越界" % i)
            cpos = _u32(buf, p)
            raw = _u32(buf, p + 4)
            blkno = _u64(buf, p + 8)
            if tree_depth == 0:
                out.append({
                    "cpos": cpos,
                    "clusters": raw & 0xFFFF,
                    "flags": (raw >> 24) & 0xFF,
                    "unwritten": bool(((raw >> 24) & 0xFF) & OCFS2_EXT_UNWRITTEN),
                    "blkno": blkno,
                    "interior": False,
                })
            else:
                out.append({
                    "cpos": cpos,
                    "clusters": raw,          # e_int_clusters：子树覆盖簇数
                    "flags": 0,
                    "unwritten": False,
                    "blkno": blkno,
                    "interior": True,
                })
                out.extend(self._tree_children(blkno, tree_depth))
        out.sort(key=lambda r: (r["cpos"], r["blkno"]))
        return out

    def _tree_children(self, blkno, depth, seen=None):
        seen = seen if seen is not None else set()
        if blkno in seen:
            raise Ocfs2Error("extent 树成环（块 %#x）" % blkno)
        seen.add(blkno)
        buf = self._read_meta(blkno)
        sig = bytes(buf[0:8])
        if sig not in SIGS_EB:
            raise Ocfs2Error("块 %#x 不是 extent block（签名 %r）" % (blkno, sig))
        child_depth = _u16(buf, EB_LIST + EL_TREE_DEPTH)
        if child_depth != depth - 1:
            raise Ocfs2Error("extent block %#x 深度不一致：%d != %d"
                             % (blkno, child_depth, depth - 1))
        recs = []
        count = _u16(buf, EB_LIST + EL_COUNT)
        used = min(_u16(buf, EB_LIST + EL_NEXT_FREE_REC), count)
        for i in range(used):
            p = EB_LIST + EL_RECS + i * EXTENT_REC_SIZE
            if p + EXTENT_REC_SIZE > len(buf):
                raise Ocfs2Error("extent block %#x 记录越界" % blkno)
            cpos = _u32(buf, p)
            raw = _u32(buf, p + 4)
            child = _u64(buf, p + 8)
            if child_depth == 0:
                recs.append({
                    "cpos": cpos, "clusters": raw & 0xFFFF,
                    "flags": (raw >> 24) & 0xFF,
                    "unwritten": bool(((raw >> 24) & 0xFF) & OCFS2_EXT_UNWRITTEN),
                    "blkno": child, "interior": False,
                })
            else:
                recs.append({
                    "cpos": cpos, "clusters": raw, "flags": 0,
                    "unwritten": False, "blkno": child, "interior": True,
                })
                recs.extend(self._tree_children(child, child_depth, seen))
        return recs

    # ------------------------------------------------------------ 索引目录 DX
    #
    # 三层（OCFS2 无独立 dx_node 签名，中间层复用 EXBLK01）：
    #   dx_root  DXDIR01，dr_flags 选内联 dr_entries 或 dr_list
    #   dx_node  普通 ocfs2_extent_block（EXBLK01），h_list 指下层
    #   dx_leaf  DXLEAF1，dl_list.de_entries[] 指回未索引树的目录块
    # 叶子条目不含名字，只有 (major_hash, minor_hash, dx_dirent_blk)；
    # 名字必须回读 dx_dirent_blk 那个物理目录块。
    def _dx_capacity(self, base):
        """某个 dx 块能容纳的 dx_entry 数：块大小减去头与 de_entries 偏移。"""
        return max(0, (self.block_size - base) // DX_ENTRY_SIZE)

    def dx_root(self, blkno=None, inode=None):
        """解析并校验 dx_root（DXDIR01），返回其头字段与 union 选择。

        校验项全部来自 dir.c ocfs2_validate_dx_root，不满足即抛
        Ocfs2DxError —— 特别是 dr_flags 的非 INLINE 位、dr_reserved* 非零、
        de_count 与块物理容量不符。这些都是"磁盘上有东西，但规范没定义
        语义"的情况，本模块不猜。
        """
        if blkno is None:
            if inode is None:
                raise Ocfs2DxError("dx_root 需要块号或 inode 结果")
            blkno = inode.get("dx_root") or 0
        blkno = int(blkno)
        if blkno <= 0:
            raise Ocfs2DxError("i_dx_root 为 0：带索引标志却没有索引根")
        buf = self._read_meta(blkno)
        sig = bytes(buf[DR_SIGNATURE:DR_SIGNATURE + 8])
        if sig != SIG_DX_ROOT:
            raise Ocfs2DxError("块 %#x 不是 dx_root（签名 %r，期望 %r）"
                               % (blkno, sig, SIG_DX_ROOT))
        dr_blkno = _u64(buf, DR_BLKNO)
        if dr_blkno != blkno:
            raise Ocfs2DxError("dx_root 块 %#x 的 dr_blkno=%#x 与自身块号不符"
                               % (blkno, dr_blkno))
        dr_fs_gen = _u32(buf, DR_FS_GENERATION)
        if dr_fs_gen != self.fs_generation:
            raise Ocfs2DxError(
                "dx_root 块 %#x 的 dr_fs_generation=%#x 与超级块 i_fs_generation=%#x "
                "不一致" % (blkno, dr_fs_gen, self.fs_generation))
        flags = buf[DR_FLAGS]
        unknown = flags & ~OCFS2_DX_FLAG_INLINE
        if unknown:
            raise Ocfs2DxError(
                "dx_root 块 %#x 的 dr_flags=%#x 含未定义位 %#x（规范只有 "
                "OCFS2_DX_FLAG_INLINE=0x01）" % (blkno, flags, unknown))
        r0 = buf[DR_RESERVED0]
        r1 = _u16(buf, DR_RESERVED1)
        r2 = _u32(buf, DR_RESERVED2)
        if r0 or r1 or r2:
            raise Ocfs2DxError(
                "dx_root 块 %#x 的保留字段非零（dr_reserved0=%#x "
                "dr_reserved1=%#x dr_reserved2=%#x）：规范要求全零，"
                "非零说明存在本模块未实现的语义" % (blkno, r0, r1, r2))
        r3 = bytes(buf[DR_RESERVED3:DR_RESERVED3 + DR_RESERVED3_LEN])
        if r3.count(0) != len(r3):
            raise Ocfs2DxError(
                "dx_root 块 %#x 的 dr_reserved3[14] 非零（%r）：规范要求全零"
                % (blkno, r3.hex()))
        info = {
            "blkno": blkno,
            "signature": sig,
            "suballoc_slot": _u16(buf, DR_SUBALLOC_SLOT),
            "suballoc_bit": _u16(buf, DR_SUBALLOC_BIT),
            "fs_generation": dr_fs_gen,
            "dr_blkno": dr_blkno,
            "last_eb_blk": _u64(buf, DR_LAST_EB_BLK),
            "clusters": _u32(buf, DR_CLUSTERS),
            "flags": flags,
            "inline": bool(flags & OCFS2_DX_FLAG_INLINE),
            "dir_blkno": _u64(buf, DR_DIR_BLKNO),
            "num_entries": _u32(buf, DR_NUM_ENTRIES),
            "free_blk": _u64(buf, DR_FREE_BLK),
            "suballoc_loc": _u64(buf, DR_SUBALLOC_LOC),
        }
        if info["inline"]:
            lst = self._dx_entry_list(buf, DR_UNION, self._dx_capacity(
                DR_UNION + DEL_ENTRIES), "dx_root 块 %#x 内联 dr_entries" % blkno)
            info["entry_list"] = lst
            info["entries"] = lst["entries"]
            info["extents"] = []
        else:
            el = self._extent_recs(buf, DR_UNION)
            depth = _u16(buf, DR_UNION + EL_TREE_DEPTH)
            l_count = _u16(buf, DR_UNION + EL_COUNT)
            expect = max(0, (self.block_size - (DR_UNION + EL_RECS))
                         // EXTENT_REC_SIZE)
            if l_count != expect:
                raise Ocfs2DxError(
                    "dx_root 块 %#x 的 dr_list.l_count=%d 与物理容量 %d 不符"
                    % (blkno, l_count, expect))
            info["entry_list"] = None
            info["entries"] = []
            info["extents"] = el
            info["tree_depth"] = depth
            info["l_count"] = l_count
        return info

    def _dx_entry_list(self, buf, base, capacity, where):
        """解析 ocfs2_dx_entry_list（de_reserved / de_count / de_num_used）。"""
        if base + DEL_ENTRIES > len(buf):
            raise Ocfs2DxError("%s：dx_entry_list 头越界（%#x + 8 > %d）"
                               % (where, base, len(buf)))
        res = _u32(buf, base + DEL_RESERVED)
        count = _u16(buf, base + DEL_COUNT)
        used = _u16(buf, base + DEL_NUM_USED)
        if res:
            raise Ocfs2DxError("%s：de_reserved=%#x 非零（规范要求 0）"
                               % (where, res))
        if capacity and count != capacity:
            raise Ocfs2DxError("%s：de_count=%d 与物理容量 %d 不符"
                               % (where, count, capacity))
        if used > count:
            raise Ocfs2DxError("%s：de_num_used=%d > de_count=%d"
                               % (where, used, count))
        entries = []
        for i in range(used):
            p = base + DEL_ENTRIES + i * DX_ENTRY_SIZE
            if p + DX_ENTRY_SIZE > len(buf):
                raise Ocfs2DxError("%s：第 %d 个 dx_entry 越界" % (where, i))
            entries.append({
                "index": i,
                "major_hash": _u32(buf, p + DXE_MAJOR_HASH),
                "minor_hash": _u32(buf, p + DXE_MINOR_HASH),
                "dirent_blk": _u64(buf, p + DXE_DIRENT_BLK),
            })
        return {
            "de_count": count,
            "de_num_used": used,
            "capacity": capacity,
            "entries": entries,
        }

    def dx_leaf(self, blkno):
        """解析并校验一个 dx_leaf（DXLEAF1），返回 dl_list 与条目。"""
        blkno = int(blkno)
        buf = self._read_meta(blkno)
        sig = bytes(buf[DL_SIGNATURE:DL_SIGNATURE + 8])
        if sig != SIG_DX_LEAF:
            raise Ocfs2DxError("块 %#x 不是 dx_leaf（签名 %r，期望 %r）"
                               % (blkno, sig, SIG_DX_LEAF))
        dl_blkno = _u64(buf, DL_BLKNO)
        if dl_blkno != blkno:
            raise Ocfs2DxError("dx_leaf 块 %#x 的 dl_blkno=%#x 与自身块号不符"
                               % (blkno, dl_blkno))
        dl_gen = _u32(buf, DL_FS_GENERATION)
        if dl_gen != self.fs_generation:
            raise Ocfs2DxError(
                "dx_leaf 块 %#x 的 dl_fs_generation=%#x 与超级块 %#x 不一致"
                % (blkno, dl_gen, self.fs_generation))
        lst = self._dx_entry_list(buf, DL_LIST,
                                  self._dx_capacity(DL_LIST + DEL_ENTRIES),
                                  "dx_leaf 块 %#x 的 dl_list" % blkno)
        return {
            "blkno": blkno,
            "signature": sig,
            "fs_generation": dl_gen,
            "entry_list": lst,
            "entries": lst["entries"],
        }

    def _dx_leaf_blocks(self, root):
        """由 dx_root 推出所有 dx_leaf 块号（含中间层 EXBLK01 下钻）。

        dr_list 的树与普通 extent 树同构：l_tree_depth==0 时 l_recs 直接
        指 dx_leaf；>0 时经 EXBLK01 逐层下钻。这里复用 _tree_children 的
        校验（深度递减、签名 EXBLK01、防环），但保留"簇内偏移"语义：
        e_blkno 是簇起点，簇内还有 blocks_per_cluster 个块，实际叶子块号
        还要加 minor_hash & dx_mask —— 那一层在 _dx_leaf_for_hash 里做。
        """
        if root["inline"]:
            return []
        out = []
        for rec in root["extents"]:
            if rec.get("interior"):
                continue
            if rec["unwritten"]:
                continue
            base = rec["blkno"]
            span = rec["clusters"] * self.blocks_per_cluster
            for i in range(max(0, span)):
                out.append(base + i)
        return out

    def _dx_leaf_for_hash(self, root, major_hash, minor_hash):
        """按 hash 定位叶子块号：先 dr_list 找覆盖 major_hash 的 extent 记录，
        再在簇内用 minor_hash & dx_mask 定位块（dir.c ocfs2_dx_dir_lookup）。"""
        if root["inline"]:
            return None
        recs = [r for r in root["extents"] if not r.get("interior")]
        chosen = None
        for rec in sorted(recs, key=lambda r: r["cpos"]):
            if rec["cpos"] <= major_hash:
                chosen = rec
        if chosen is None:
            raise Ocfs2DxError(
                "dx_root 块 %#x 的 dr_list 没有覆盖 major_hash=%#x 的 extent "
                "记录（cpos 起点最小 %r）"
                % (root["blkno"], major_hash,
                   [r["cpos"] for r in recs] or None))
        cend = chosen["cpos"] + chosen["clusters"]
        if major_hash >= cend:
            # dir.c：超出末尾时取最后一个簇
            cluster = chosen["cpos"] + chosen["clusters"] - 1
        else:
            cluster = major_hash
        blkno = chosen["blkno"] + (cluster - chosen["cpos"]) * self.blocks_per_cluster
        blkno += minor_hash & self.dx_mask
        return blkno

    def dx_index(self, blkno=None, inode=None):
        """完整解析一个索引目录的 DX 树：根 + 中间层 + 全部叶子。

        返回 {root, leaves, entries, ...}。这是"真的列出了条目"的那一层：
        entries 是 dx_entry 的扁平列表，名字需再回读 dirent_blk。
        """
        if inode is None:
            inode = self.inode(blkno)
        root = self.dx_root(inode=inode)
        leaves = []
        skipped = []
        if root["inline"]:
            # 内联根：条目就在根块里，没有叶子块
            all_entries = list(root["entries"])
        else:
            leaf_blknos = self._dx_leaf_blocks(root)
            if not leaf_blknos and root["extents"]:
                raise Ocfs2DxError(
                    "dx_root 块 %#x 的 dr_list 有 %d 条记录但推不出任何叶子块"
                    % (root["blkno"], len(root["extents"])))
            seen = set()
            all_entries = []
            for lb in leaf_blknos:
                if lb in seen:
                    continue
                seen.add(lb)
                try:
                    leaf = self.dx_leaf(lb)
                except Ocfs2DxError as exc:
                    # extent 覆盖到的块里可能还有没被写成 DXLEAF1 的槽位
                    # （整簇分配、尾块未用）。记录下来，不当成"空叶子"，
                    # 也不因为它丢掉整棵树。
                    skipped.append({"blkno": lb, "reason": str(exc)})
                    continue
                leaves.append(leaf)
                all_entries.extend(leaf["entries"])
            if not leaves and skipped:
                raise Ocfs2DxError(
                    "dx_root 块 %#x 的 dr_list 覆盖的 %d 个块没有一个是合法 "
                    "dx_leaf（%r）" % (root["blkno"], len(skipped),
                                      skipped[:3]))
        return {
            "blkno": root["blkno"],
            "root": root,
            "inline": root["inline"],
            "leaves": leaves,
            "leaf_count": len(leaves),
            "skipped_blocks": skipped,
            "entries": all_entries,
            "entry_count": len(all_entries),
            "num_entries": root["num_entries"],
        }

    def dir_index_info(self, blkno=None):
        """只取索引目录的诊断信息（不列目录项），便于核对 DX 树形状。"""
        if blkno is None:
            blkno = self.root_blkno
        dino = self.inode(blkno)
        if not (dino["indexed_dir"] or (dino["flags"] & OCFS2_INDEX_FL)):
            return {"blkno": blkno, "indexed": False}
        idx = self.dx_index(inode=dino)
        out = {
            "blkno": blkno,
            "indexed": True,
            "dx_root_blkno": idx["blkno"],
            "inline": idx["inline"],
            "dr_num_entries": idx["num_entries"],
            "leaf_count": idx["leaf_count"],
            "leaf_blocks": [l["blkno"] for l in idx["leaves"]],
            "dx_entries": idx["entry_count"],
            "root": {k: v for k, v in idx["root"].items()
                     if k not in ("entry_list", "entries", "extents")},
        }
        out["leaves"] = [
            {"blkno": l["blkno"], "de_num_used": l["entry_list"]["de_num_used"],
             "de_count": l["entry_list"]["de_count"]}
            for l in idx["leaves"]
        ]
        return out

    # ------------------------------------------------------------ 文件读取
    def _inline_data(self, buf, size):
        count = _u16(buf, DI_ID2 + ID_COUNT)
        start = DI_ID2 + ID_DATA
        n = min(count, size, max(0, len(buf) - start))
        return bytes(buf[start:start + n])

    def _extent_data(self, recs, size):
        out = bytearray(size)
        for r in recs:
            if r.get("interior"):
                continue
            loff = r["cpos"] * self.cluster_size
            if loff >= size:
                continue
            n = min(r["clusters"] * self.cluster_size, size - loff)
            if n <= 0:
                continue
            if r.get("unwritten"):
                continue                      # 未写入区保持 0
            phys = self._blk_off(r["blkno"])
            out[loff:loff + n] = self._read(phys, n)
        return bytes(out)

    def _dinode_data(self, dino, buf, size):
        if dino["inline_data"]:
            return self._inline_data(buf, size)
        return self._extent_data(dino["extents"], size)

    def read_file(self, ref, size=None):
        """读文件内容。ref 可以是 dinode 块号、inode() 结果或目录项 dict。"""
        if isinstance(ref, dict):
            blkno = ref["blkno"]
        else:
            blkno = int(ref)
        dino = self.inode(blkno)
        buf = self._read_meta(blkno)
        total = dino["size"]
        if size is None:
            size = total
        else:
            size = min(int(size), total)
        if size <= 0:
            return b""
        data = self._dinode_data(dino, buf, size)
        return data[:size]

    # ------------------------------------------------------------ 目录
    def _dir_blocks(self, data):
        """按块切分目录数据，返回 (块起点, 有效上限)。

        每个目录块的尾部可能有 ocfs2_dir_block_trailer（64 字节，签名在
        偏移 0x10 处，即块尾 -0x30），命中则把有效上限收窄。
        """
        bs = self.block_size
        for base in range(0, len(data), bs):
            end = min(base + bs, len(data))
            limit = end
            tsig = end - DIR_TRAILER_SIZE + DIR_TRAILER_SIG
            if (end - base >= DIR_TRAILER_SIZE
                    and bytes(data[tsig:tsig + 8]) == SIG_DIR_TRAILER):
                limit = end - DIR_TRAILER_SIZE
            yield base, limit

    def _parse_dirents(self, data, limit_total=None):
        entries = []
        total = len(data) if limit_total is None else min(len(data), limit_total)
        data = data[:total]
        for base, limit in self._dir_blocks(data):
            pos = base
            while pos + DE_MIN_SIZE <= limit:
                ino = _u64(data, pos)
                rec_len = _u16(data, pos + DE_REC_LEN)
                name_len = data[pos + DE_NAME_LEN]
                ftype = data[pos + DE_FILE_TYPE]
                if rec_len < DE_MIN_SIZE or pos + rec_len > limit:
                    break
                if ino and name_len and DE_NAME + name_len <= rec_len:
                    name = bytes(data[pos + DE_NAME:pos + DE_NAME + name_len])
                    entries.append({
                        "name": name.decode("utf-8", "replace"),
                        "name_raw": name,
                        "inode": ino,
                        "file_type": ftype,
                        "type": FT_NAMES.get(ftype, "type%d" % ftype),
                        "rec_len": rec_len,
                    })
                pos += rec_len
        return entries

    def _is_indexed_dir(self, dino):
        return bool(dino["indexed_dir"] or (dino["flags"] & OCFS2_INDEX_FL))

    def listdir(self, blkno=None, with_index=False):
        """列目录。未给 blkno 时从根目录开始。

        线性目录（inline / extent / DIRTRL1 尾块）与索引目录都支持。
        索引目录的处理：线性树（未索引部分）本身就是全量名字的来源 ——
        内核 readdir 也只扫线性树；DX 树只是 hash 加速索引，且它的
        dx_entry 不存名字。所以这里以线性树为准返回全量条目，
        另外用 DX 树做一次交叉核对（见 _dx_crosscheck）。

        with_index=True 时返回 (entries, diag)，diag 含 DX 树的形状与
        索引/线性的一致性差异，供取证时看索引损坏点。
        """
        if blkno is None:
            blkno = self.root_blkno
        dino = self.inode(blkno)
        if not dino["is_dir"]:
            raise Ocfs2Error("块 %#x 不是目录（mode=%s）"
                             % (blkno, dino["mode_str"]))
        indexed = self._is_indexed_dir(dino)
        if indexed and dino["inline_data"]:
            # 内核不会产生这种组合：索引根是在 inline→extent 转换之后才挂上的。
            raise Ocfs2DxError(
                "块 %#x 同时带 OCFS2_INLINE_DATA_FL 与索引标志：这不是内核会"
                "产生的目录形态，拒绝猜测其语义" % blkno)
        buf = self._read_meta(blkno)
        size = dino["size"]
        if size <= 0:
            size = len(buf) - (DI_ID2 + ID_DATA if dino["inline_data"] else 0)
        data = self._dinode_data(dino, buf, max(size, 0))
        entries = self._parse_dirents(data, size)
        for e in entries:
            e.setdefault("source", "linear")
        if not indexed:
            if with_index:
                return entries, {"indexed": False}
            return entries

        diag = self._dx_crosscheck(dino, entries)
        if with_index:
            return entries, diag
        return entries

    def _dx_crosscheck(self, dino, linear_entries):
        """用 DX 树核对线性树：索引项能否都落到线性树的名字上。

        索引里每个 dx_entry 只给 (hash, dirent_blk)，名字要回读 dirent_blk。
        交叉核对做三件事：
          1. 每个 dx_entry 的 dirent_blk 必须是本目录数据块之一；
          2. 回读出来的名字必须在 linear_entries 里（否则索引指向了
             不存在的项 —— 索引损坏/陈旧）；
          3. dr_num_entries 与实际能对上的名字数是否一致。
        任何一项不成立都记进 diag["mismatch"]，但**不改动返回值**：
        全量条目仍以线性树为准（内核行为）。
        """
        diag = {
            "indexed": True,
            "dx_root_blkno": dino["dx_root"],
            "inline_root": None,
            "leaf_blocks": [],
            "skipped_blocks": [],
            "dx_entries": 0,
            "dr_num_entries": None,
            "dirent_blocks": [],
            "matched": 0,
            "mismatch": [],
        }
        try:
            idx = self.dx_index(inode=dino)
        except Ocfs2Error as exc:
            diag["mismatch"].append("DX 树解析失败：%s" % exc)
            return diag
        diag["inline_root"] = idx["inline"]
        diag["leaf_blocks"] = [l["blkno"] for l in idx["leaves"]]
        diag["skipped_blocks"] = idx["skipped_blocks"]
        diag["dx_entries"] = idx["entry_count"]
        diag["dr_num_entries"] = idx["num_entries"]

        by_name = {}
        for e in linear_entries:
            by_name.setdefault(e["name"], e)

        # 本目录拥有的数据块（线性树覆盖的物理块）
        own = set()
        if dino["inline_data"]:
            own.add(dino["blkno"])
        else:
            for r in dino["extents"]:
                if r.get("interior") or r.get("unwritten"):
                    continue
                for i in range(r["clusters"] * self.blocks_per_cluster):
                    own.add(r["blkno"] + i)

        seen_blocks = set()
        for e in idx["entries"]:
            db = e["dirent_blk"]
            if own and db not in own:
                diag["mismatch"].append(
                    "dx_entry 指向块 %#x，不在本目录的线性树块集合内" % db)
            if db in seen_blocks:
                continue
            seen_blocks.add(db)
            diag["dirent_blocks"].append(db)
            try:
                raw = self._read_meta(db)
            except Ocfs2Error as exc:
                diag["mismatch"].append("目录块 %#x 读失败：%s" % (db, exc))
                continue
            for d in self._parse_dirents(raw, len(raw)):
                if d["name"] in (".", ".."):
                    continue
                if d["name"] in by_name:
                    diag["matched"] += 1
                else:
                    diag["mismatch"].append(
                        "索引块 %#x 里的 %r 不在线性树中（索引陈旧或损坏）"
                        % (db, d["name"]))
        return diag

    def dx_lookup(self, blkno, name):
        """在索引目录里按 hash 定位（走 DX 树），返回目录项或 None。

        与 listdir 的全量扫描相对：这里真的用 major_hash 选 extent 记录、
        用 minor_hash & dx_mask 选簇内块，再读 dx_leaf 的 de_entries 找
        hash 命中项，最后回读 dirent_blk 确认名字。两个 hash 变体都试
        （无符号优先，legacy 有符号回退），顺序同 dir.c。
        """
        dino = self.inode(blkno)
        if not self._is_indexed_dir(dino):
            return None
        root = self.dx_root(inode=dino)
        raw = name.encode("utf-8") if isinstance(name, str) else bytes(name)
        variants = [False]
        if any(b >= 0x80 for b in raw):
            variants.append(True)
        for legacy in variants:
            major, minor = dx_name_hash(raw, self.dx_seed, legacy_signed=legacy)
            if root["inline"]:
                cands = root["entries"]
            else:
                lb = self._dx_leaf_for_hash(root, major, minor)
                if lb is None:
                    continue
                try:
                    leaf = self.dx_leaf(lb)
                except Ocfs2DxError:
                    continue
                cands = leaf["entries"]
            for e in cands:
                if e["major_hash"] != major or e["minor_hash"] != minor:
                    continue
                try:
                    dblk = self._read_meta(e["dirent_blk"])
                except Ocfs2Error:
                    continue
                for d in self._parse_dirents(dblk, len(dblk)):
                    if d["name_raw"] == raw:
                        out = dict(d)
                        out["source"] = "dx_hash"
                        out["dx_major_hash"] = major
                        out["dx_minor_hash"] = minor
                        out["dirent_blk"] = e["dirent_blk"]
                        out["hash_legacy_signed"] = legacy
                        return out
        return None

    def walk(self, blkno=None):
        """深度优先遍历，产出 {path, blkno, type, size, ...}。"""
        if blkno is None:
            blkno = self.root_blkno
        seen = set()
        stack = [("", blkno, None)]
        while stack:
            prefix, cur, parent = stack.pop()
            key = cur
            if key in seen:
                continue
            seen.add(key)
            try:
                dino = self.inode(cur)
            except Ocfs2Error:
                continue
            path = prefix or "/"
            yield {
                "path": path,
                "blkno": cur,
                "parent": parent,
                "type": "dir" if dino["is_dir"] else (
                    "symlink" if (dino["mode"] & S_IFMT) == S_IFLNK else "reg"),
                "size": dino["size"],
                "mode": dino["mode_str"],
                "uid": dino["uid"],
                "gid": dino["gid"],
                "mtime": dino["mtime"],
            }
            if not dino["is_dir"]:
                continue
            try:
                entries = self.listdir(cur)
            except Ocfs2Error:
                continue
            for ent in entries:
                if ent["name"] in (".", ".."):
                    continue
                child = ent["blkno"] if "blkno" in ent else ent["inode"]
                child_path = (path.rstrip("/") + "/" + ent["name"])
                stack.append((child_path, child, cur))

    def lookup_path(self, path):
        """按路径查目录项，返回目录项 dict（附 blkno）。

        索引目录先走 dx_lookup（hash 定位），未命中再退回全量 listdir ——
        索引可能陈旧/损坏，全量扫描是权威来源（内核 readdir 也是全量）。
        """
        parts = [p for p in str(path).replace("\\", "/").split("/") if p]
        cur = self.root_blkno
        ent = None
        for name in parts:
            dino = self.inode(cur)
            if not dino["is_dir"]:
                raise Ocfs2Error("路径 %r 中 %r 不是目录" % (path, name))
            found = None
            if self._is_indexed_dir(dino):
                try:
                    found = self.dx_lookup(cur, name)
                except Ocfs2Error:
                    found = None
            if found is None:
                for e in self.listdir(cur):
                    if e["name"] == name:
                        found = e
                        break
            if found is None:
                raise Ocfs2Error("路径不存在：%r（缺 %r）" % (path, name))
            ent = dict(found)
            cur = found["inode"]
        if ent is None:
            return {"blkno": self.root_blkno, "name": "/", "inode": self.root_blkno,
                    "type": "dir", "file_type": 2, "rec_len": 0}
        ent["blkno"] = ent["inode"]
        return ent

    def find(self, pattern):
        """按 fnmatch 通配符在 walk 结果里找路径。"""
        hits = []
        for item in self.walk():
            base = item["path"].rstrip("/").rsplit("/", 1)[-1] or "/"
            if fnmatch.fnmatch(item["path"], pattern) or fnmatch.fnmatch(base, pattern):
                hits.append(item)
        return hits

    # ------------------------------------------------------------ 链列表
    def _find_system_file(self, name):
        for base in (self.system_dir_blkno, self.root_blkno):
            if not base:
                continue
            try:
                for ent in self.listdir(base):
                    if ent["name"] == name:
                        return ent["inode"]
            except Ocfs2Error:
                continue
        return None

    def _group_walk(self, first_blkno, parent_hint=None, with_bits=True):
        groups = []
        seen = set()
        cur = first_blkno
        while cur and cur not in seen and len(groups) < self.MAX_GROUP_WALK:
            seen.add(cur)
            buf = self._read_meta(cur)
            sig = bytes(buf[0:8])
            if sig not in SIGS_GD:
                raise Ocfs2Error("块 %#x 不是 group_desc（签名 %r）" % (cur, sig))
            bits = _u16(buf, BG_BITS)
            size = _u16(buf, BG_SIZE)
            free_bits = _u16(buf, BG_FREE_BITS)
            g = {
                "blkno": _u64(buf, BG_BLKNO),
                "chain": _u16(buf, BG_CHAIN),
                "size": size,
                "bits": bits,
                "free_bits": free_bits,
                "contig_free_bits": _u16(buf, BG_CONTIG_FREE),
                "generation": _u32(buf, BG_GENERATION),
                "parent_dinode": _u64(buf, BG_PARENT_DINODE),
                "next_group": _u64(buf, BG_NEXT_GROUP),
                "bitmap_off": BG_BITMAP,
                "group_index": len(groups),
            }
            if with_bits:
                g.update(self._decode_bitmap(buf, size, bits, free_bits,
                                             _u64(buf, BG_BLKNO)))
            groups.append(g)
            cur = _u64(buf, BG_NEXT_GROUP)
        return groups

    def _decode_bitmap(self, buf, bg_size, bg_bits, bg_free_bits, bg_blkno):
        """逐位解码一个组描述符的 bg_bitmap。

        规范依据（ocfs2_fs.h ocfs2_group_desc + suballoc.c）：
          * bg_bitmap 紧接 bg_list 之前，绝对偏移 0x40；长度 bg_size 字节。
          * bg_bits 是"本组代表的位数"，可能小于 bg_size*8（末组不满）。
            suballoc.c ocfs2_validate_gd_self 明确校验
            bg_bits <= 8 * bg_size。
          * 位序是小端（ocfs2.h: ocfs2_test_bit = test_bit_le）。
          * 极性：1 = 已分配，0 = 空闲（ocfs2_block_group_fill 把第 0 位
            set 掉以占住组描述符自身，并把 free 置为 bits-1；claim 走
            ocfs2_find_next_zero_bit 找 0 位）。
        这里给出实际逐位统计，并与 bg_free_bits 对账。
        """
        avail = max(0, len(buf) - BG_BITMAP)
        usable = min(bg_size, avail)
        if bg_bits > bg_size * 8:
            raise Ocfs2BitmapError(
                "组 %#x 的 bg_bits=%d 超过 bg_size=%d 字节能表示的 %d 位"
                % (bg_blkno, bg_bits, bg_size, bg_size * 8))
        raw = bytes(buf[BG_BITMAP:BG_BITMAP + usable])
        if len(raw) * 8 < bg_bits:
            raise Ocfs2BitmapError(
                "组 %#x 的位图被截断：需要 %d 位，只有 %d 字节（%d 位）"
                % (bg_blkno, bg_bits, len(raw), len(raw) * 8))
        allocated = _bitmap_count(raw, bg_bits, 1)
        free = _bitmap_count(raw, bg_bits, 0)
        return {
            "bitmap_bytes": usable,
            "bitmap_declared_bytes": bg_size,
            "bitmap_total_bits": bg_size * 8,
            "bitmap_valid_bits": bg_bits,
            "bits_in_file": bg_bits,
            "allocated_bits": allocated,
            "free_bits_computed": free,
            "free_bits_declared": bg_free_bits,
            "free_bits_match": free == bg_free_bits,
            "bitmap": raw,
        }

    def chain(self, blkno=None, with_bits=True):
        """解析链列表（通常是系统文件 global_bitmap 的 dinode）。

        with_bits=True（默认）时对每个组描述符的 bg_bitmap 逐位解码，
        返回 allocated_bits / free_bits_computed / free_bits_match 等；
        组内位图原始字节放在 "bitmap" 里（调用方通常只需要计数，
        可以用 strip_bitmap() 去掉）。
        """
        if blkno is None:
            blkno = self._find_system_file("global_bitmap")
            if blkno is None:
                raise Ocfs2Error("未在系统目录/根目录找到 global_bitmap，"
                                 "请显式传链分配器 inode 块号")
        blkno = int(blkno)
        dino = self.inode(blkno)
        if not dino["is_chain"]:
            raise Ocfs2Error("块 %#x 不是链分配器（i_flags 无 OCFS2_CHAIN_FL）" % blkno)
        buf = self._read_meta(blkno)
        base = DI_ID2
        cpg = _u16(buf, base + CL_CPG)
        bpc = _u16(buf, base + CL_BPC)
        count = _u16(buf, base + CL_COUNT)
        next_free = _u16(buf, base + CL_NEXT_FREE_REC)
        used = min(next_free, count)
        chains = []
        for i in range(used):
            p = base + CL_RECS + i * CHAIN_REC_SIZE
            if p + CHAIN_REC_SIZE > len(buf):
                raise Ocfs2Error("链记录 %d 越界" % i)
            c_blkno = _u64(buf, p + 8)
            groups = self._group_walk(c_blkno, with_bits=with_bits) if c_blkno else []
            chains.append({
                "index": i,
                "c_free": _u32(buf, p),
                "c_total": _u32(buf, p + 4),
                "c_blkno": c_blkno,
                "groups": groups,
                "group_count": len(groups),
            })
        out = {
            "blkno": blkno,
            "cl_cpg": cpg,
            "cl_bpc": bpc,
            "cl_count": count,
            "cl_next_free_rec": next_free,
            "records": used,
            "chains": chains,
            "chain_count": len(chains),
            "group_total": sum(c["group_count"] for c in chains),
            "flags": dino["flags"],
        }
        if with_bits:
            # id1.bitmap1 是分配器自己维护的汇总（suballoc.c 里
            # i_used/i_total 与组的 set/clear 同步增减），拿来对账。
            out["bitmap_used"] = _u32(buf, ID1_BITMAP_USED)
            out["bitmap_total"] = _u32(buf, ID1_BITMAP_TOTAL)
            out["i_clusters"] = dino["clusters"]
        return out

    # ------------------------------------------------------------ 位图 API
    @staticmethod
    def strip_bitmap(node):
        """深拷贝并去掉所有 "bitmap" 原始字节，便于只留计数的报表。"""
        if isinstance(node, dict):
            return {k: Ocfs2.strip_bitmap(v) for k, v in node.items()
                    if k != "bitmap"}
        if isinstance(node, list):
            return [Ocfs2.strip_bitmap(v) for v in node]
        return node

    def bitmap_bits(self, blkno=None):
        """逐位读取分配器位图，返回按簇展开的位列表。

        每个元素是 {cluster, group_blkno, bit_in_group, allocated, chain}。
        簇号换算（suballoc.h）：
          group 0（bg_blkno == s_first_cluster_group）→ cluster = bit
          其余组 → cluster = blocks_to_clusters(bg_blkno) + bit
        这是 ocfs2_desc_bitmap_to_cluster_off 的式子，规范确定。
        注意 DISCONTIG_BG 卷上组内簇号不连续，本函数不重映射
        （CAPS["discontig_bg"] = False）。
        """
        ch = self.chain(blkno, with_bits=True)
        first = self.sb["first_cluster_group"]
        out = []
        for c in ch["chains"]:
            for g in c["groups"]:
                raw = g["bitmap"]
                nbits = g["bits_in_file"]
                base_cluster = 0
                if g["blkno"] != first:
                    base_cluster = g["blkno"] * self.block_size // self.cluster_size
                for bit in range(nbits):
                    out.append({
                        "cluster": base_cluster + bit,
                        "group_blkno": g["blkno"],
                        "bit_in_group": bit,
                        "allocated": bool(_bitmap_bit(raw, bit)),
                        "chain": g["chain"],
                    })
        return out

    def is_allocated(self, cluster, blkno=None):
        """某个簇是否已分配（1 = 已分配，见 _decode_bitmap 的极性说明）。

        直接按"簇 → 组 → 位"定位，不枚举全部位，适合大卷。
        """
        cluster = int(cluster)
        if cluster < 0:
            raise Ocfs2BitmapError("簇号不能为负：%r" % (cluster,))
        ch = self.chain(blkno, with_bits=True)
        first = self.sb["first_cluster_group"]
        cpg = ch["cl_cpg"] * ch["cl_bpc"] if ch["cl_cpg"] else 0
        if cpg <= 0:
            raise Ocfs2BitmapError(
                "分配器 cl_cpg=%d cl_bpc=%d，位每组为 0，无法定位簇 %d"
                % (ch["cl_cpg"], ch["cl_bpc"], cluster))
        # suballoc.c ocfs2_which_cluster_group：
        #   group_no = cluster / bitmap_cpg（bitmap_cpg = cl_cpg * cl_bpc）
        #   group_no == 0 -> s_first_cluster_group
        #   否则         -> clusters_to_blocks(group_no * bitmap_cpg)
        # 只按这条式子定位，不做"猜一个最近的组"。
        group_no = cluster // cpg
        bit = cluster - group_no * cpg
        if group_no == 0:
            want_blkno = first
        else:
            want_blkno = (group_no * cpg) * self.cluster_size // self.block_size
        found = None
        for c in ch["chains"]:
            for g in c["groups"]:
                if g["blkno"] == want_blkno:
                    found = g
                    break
            if found:
                break
        if found is None:
            known = sorted(g["blkno"] for c in ch["chains"] for g in c["groups"])
            raise Ocfs2BitmapError(
                "簇 %d 按 ocfs2_which_cluster_group 应落在组号 %d（块 %#x），"
                "但已读到的组描述符里没有它（已知组块 %r）—— 分配器几何与"
                "组链不一致，不猜" % (cluster, group_no, want_blkno, known))
        if bit >= found["bits_in_file"]:
            raise Ocfs2BitmapError(
                "簇 %d 落在组 %#x 的第 %d 位，但该组只有 %d 位"
                % (cluster, found["blkno"], bit, found["bits_in_file"]))
        return bool(_bitmap_bit(found["bitmap"], bit))

    def alloc_stats(self, blkno=None):
        """位图统计：已分配簇数、空闲簇数、位图总位数与文件内有效位数。

        "位图总位数"分两个口径给：
          bitmap_total_bits   = Σ bg_size*8（磁盘上位图字节能表示的位数）
          bitmap_valid_bits   = Σ bg_bits（实际代表本卷的位数；末组不满时
                                小于上一项，这就是"非整字节结尾"的来源）
        并与 bg_free_bits（声明）和 id1.bitmap1.i_used/i_total（汇总）对账。
        """
        ch = self.chain(blkno, with_bits=True)
        groups = [g for c in ch["chains"] for g in c["groups"]]
        allocated = sum(g["allocated_bits"] for g in groups)
        free = sum(g["free_bits_computed"] for g in groups)
        total_bits = sum(g["bitmap_total_bits"] for g in groups)
        valid_bits = sum(g["bits_in_file"] for g in groups)
        declared_free = sum(g["free_bits_declared"] for g in groups)
        return {
            "allocator_blkno": ch["blkno"],
            "chain_count": ch["chain_count"],
            "group_count": len(groups),
            "clusters_per_group": ch["cl_cpg"] * ch["cl_bpc"] if ch["cl_cpg"] else 0,
            "allocated_clusters": allocated,
            "free_clusters": free,
            "bitmap_total_bits": total_bits,
            "bitmap_valid_bits": valid_bits,
            "bitmap_valid_bytes": (valid_bits + 7) // 8,
            "tail_bits_partial": bool(valid_bits % 8),
            "declared_free_bits": declared_free,
            "declared_free_match": declared_free == free,
            "dinode_bitmap_used": ch.get("bitmap_used"),
            "dinode_bitmap_total": ch.get("bitmap_total"),
            "dinode_used_match": ch.get("bitmap_used") == allocated,
            "dinode_total_match": ch.get("bitmap_total") == valid_bits,
            "i_clusters": ch.get("i_clusters"),
            "groups": [{k: v for k, v in g.items() if k != "bitmap"}
                       for g in groups],
        }

    def local_alloc(self, blkno=None):
        """读槽位本地分配位图（local_alloc:NNNN，i_lab @ id2）。

        ocfs2_local_alloc（ocfs2_fs.h）：la_bm_off u32@0（相对主位图的起始
        位偏移）、la_size u16@4（位图字节数）、la_bitmap[]@0x10。
        这里的位是"相对 la_bm_off 的偏移"，不是绝对簇号；la_bm_off 一般
        簇对齐，所以绝对簇 = la_bm_off + bit（推断：内核没有把 la_bm_off
        非对齐的情况写进头文件注释，故只按这个式子给"可能簇号"并标注）。
        找不到 local_alloc 时返回 None。
        """
        if blkno is None:
            blkno = self._find_system_file("local_alloc:0000")
            if blkno is None:
                for slot in range(min(self.max_slots, 16)):
                    blkno = self._find_system_file("local_alloc:%04d" % slot)
                    if blkno is not None:
                        break
            if blkno is None:
                return None
        blkno = int(blkno)
        dino = self.inode(blkno)
        if not (dino["flags"] & OCFS2_LOCAL_ALLOC_FL):
            raise Ocfs2BitmapError(
                "块 %#x 不是本地分配位图（i_flags 无 OCFS2_LOCAL_ALLOC_FL）"
                % blkno)
        buf = self._read_meta(blkno)
        bm_off = _u32(buf, DI_ID2 + LA_BM_OFF)
        size = _u16(buf, DI_ID2 + LA_SIZE)
        avail = max(0, len(buf) - (DI_ID2 + LA_BITMAP))
        usable = min(size, avail)
        raw = bytes(buf[DI_ID2 + LA_BITMAP:DI_ID2 + LA_BITMAP + usable])
        nbits = usable * 8
        allocated = _bitmap_count(raw, nbits, 1)
        return {
            "blkno": blkno,
            "la_bm_off": bm_off,
            "la_size": size,
            "la_size_usable": usable,
            "bitmap_total_bits": size * 8,
            "bitmap_valid_bits": nbits,
            "allocated_bits": allocated,
            "free_bits": nbits - allocated,
            "bitmap": raw,
            "abs_cluster_formula": "la_bm_off + bit",
            "abs_cluster_note": "推断：la_bm_off 视为簇对齐；非对齐情况规范未注释",
            "dinode_bitmap_used": _u32(buf, ID1_BITMAP_USED),
            "dinode_bitmap_total": _u32(buf, ID1_BITMAP_TOTAL),
        }

    def suballoc_bit(self, inode_blkno, allocator_blkno=None):
        """按 inode 的 i_suballoc_bit 反查它在组位图里的那一位。

        suballoc.h: ocfs2_which_suballoc_group(block, bit) = block - bit，
        即组描述符块号 = inode 块号 - i_suballoc_bit。若 i_suballoc_loc
        非零（DISCONTIG_BG 卷）则以它为准（suballoc.c ocfs2_free_dinode）。
        """
        inode_blkno = int(inode_blkno)
        dino = self.inode(inode_blkno)
        bit = dino["suballoc_bit"]
        group_blkno = dino["suballoc_loc"] or (inode_blkno - bit)
        out = {
            "inode_blkno": inode_blkno,
            "suballoc_slot": dino["suballoc_slot"],
            "suballoc_bit": bit,
            "suballoc_loc": dino["suballoc_loc"],
            "group_blkno": group_blkno,
            "group_from_loc": bool(dino["suballoc_loc"]),
        }
        try:
            buf = self._read_meta(group_blkno)
        except Ocfs2Error as exc:
            out["error"] = "组描述符块 %#x 读失败：%s" % (group_blkno, exc)
            return out
        if bytes(buf[0:8]) not in SIGS_GD:
            out["error"] = ("块 %#x 不是 group_desc（签名 %r）"
                            % (group_blkno, bytes(buf[0:8])))
            return out
        bits = _u16(buf, BG_BITS)
        size = _u16(buf, BG_SIZE)
        dec = self._decode_bitmap(buf, size, bits, _u16(buf, BG_FREE_BITS),
                                  _u64(buf, BG_BLKNO))
        out.update({k: v for k, v in dec.items() if k != "bitmap"})
        if bit >= bits:
            out["error"] = ("i_suballoc_bit=%d 超出该组位数 %d" % (bit, bits))
            return out
        out["bit_set"] = bool(_bitmap_bit(dec["bitmap"], bit))
        return out


def probe(sub):
    """是否是 OCFS2 卷（只做只读探测，不抛异常）。"""
    try:
        size = int(getattr(sub, "size", 0) or 0)
    except (TypeError, ValueError):
        return False
    if size < 0x200:
        return False
    dummy = Ocfs2.__new__(Ocfs2)
    for off in (0, 512, 1024, 2048, 4096, 8192):
        if off + 0x200 > size:
            continue
        try:
            head = sub.read(off, 8) or b""
            if not head.startswith(SIG_SB_MAGIC):
                continue
            head8 = bytes(head[:8])
            if head8 not in SIGS_SB and head8 != SIG_SB_MAGIC + b"\x00\x00":
                # 允许其它补齐方式，但仍要求前 6 字节 magic
                if not head8.startswith(SIG_SB_MAGIC):
                    continue
            body = sub.read(off, 0x200) or b""
        except Exception:
            continue
        if len(body) < 0x200:
            continue
        try:
            if Ocfs2._sb_sane(body):
                return True
        except Ocfs2Error:
            continue
    return False


def open_fs(sub):
    """打开 OCFS2 卷，返回 Ocfs2 实例。"""
    return Ocfs2(sub)


# ---------------------------------------------------------------- 自检
class _MemSub:
    """自检用的内存 sub，接口与 mkit.image.SubImage 一致。"""

    def __init__(self, data):
        self.data = bytes(data)
        self.size = len(self.data)
        self.offset = 0

    def read(self, offset, size):
        if offset < 0 or size <= 0 or offset >= self.size:
            return b""
        return self.data[offset:offset + size]


def _put(buf, off, fmt, value):
    struct.pack_into(fmt, buf, off, value)


def _mk_dinode(mode=0o100644, size=0, blkno=0, flags=OCFS2_VALID_FL,
               dyn=0, uid=1000, gid=1000, links=1, clusters=1,
               atime=1700000000, ctime=1700000100, mtime=1700000200,
               bs=4096):
    b = bytearray(bs)
    b[0:8] = SIG_DINODE
    _put(b, DI_GENERATION, "<I", 0x11223344)
    _put(b, DI_CLUSTERS, "<I", clusters)
    _put(b, DI_UID, "<I", uid)
    _put(b, DI_GID, "<I", gid)
    _put(b, DI_SIZE, "<Q", size)
    _put(b, DI_MODE, "<H", mode)
    _put(b, DI_LINKS_COUNT, "<H", links & 0xFFFF)
    _put(b, DI_LINKS_COUNT_HI, "<H", (links >> 16) & 0xFFFF)
    _put(b, DI_FLAGS, "<I", flags)
    _put(b, DI_ATIME, "<Q", atime)
    _put(b, DI_CTIME, "<Q", ctime)
    _put(b, DI_MTIME, "<Q", mtime)
    _put(b, DI_BLKNO, "<Q", blkno)
    _put(b, DI_ATIME_NSEC, "<I", 123456789)
    _put(b, DI_CTIME_NSEC, "<I", 222000000)
    _put(b, DI_MTIME_NSEC, "<I", 333000000)
    _put(b, DI_FS_GENERATION, "<I", 0xA1B2C3D4)
    _put(b, DI_DYN_FEATURES, "<H", dyn)
    return b


def _mk_sb(label="ESK-OCFS2", root_blkno=1, sys_blkno=6, max_slots=8,
           bs_bits=12, cs_bits=12, incompat=FEATURE_INCOMPAT_INLINE_DATA,
           uuid_bytes=b"\x01\x23\x45\x67\x89\xab\xcd\xef\xfe\xdc\xba\x98\x76\x54\x32\x10"):
    b = _mk_dinode(mode=0o040755, size=1 << cs_bits, blkno=0, clusters=2,
                   flags=OCFS2_VALID_FL | OCFS2_SYSTEM_FL | OCFS2_SUPER_BLOCK_FL,
                   bs=1 << bs_bits)
    # _mk_dinode 写的是普通 inode 签名（SIG_DINODE），超级块必须把它覆盖成
    # "OCFSV2  "（8 字节、两个尾随空格），否则 _locate_sb 永远匹配不上。
    b[0:8] = SIG_SB
    base = DI_ID2
    _put(b, base + SB_MAJOR, "<H", 1)
    _put(b, base + SB_MINOR, "<H", 0)
    _put(b, base + SB_MNT_COUNT, "<H", 3)
    _put(b, base + SB_MAX_MNT_COUNT, "<H", 20)
    _put(b, base + SB_STATE, "<H", 0)
    _put(b, base + SB_ERRORS, "<H", 1)
    _put(b, base + SB_CHECKINTERVAL, "<I", 15552000)
    _put(b, base + SB_LASTCHECK, "<Q", 1700000000)
    _put(b, base + SB_CREATOR_OS, "<I", 0)
    _put(b, base + SB_FEATURE_COMPAT, "<I", 0x0003)
    _put(b, base + SB_FEATURE_INCOMPAT, "<I", incompat)
    _put(b, base + SB_FEATURE_RO_COMPAT, "<I", 0x0001)
    _put(b, base + SB_ROOT_BLKNO, "<Q", root_blkno)
    _put(b, base + SB_SYSTEM_DIR_BLKNO, "<Q", sys_blkno)
    _put(b, base + SB_BLOCKSIZE_BITS, "<I", bs_bits)
    _put(b, base + SB_CLUSTERSIZE_BITS, "<I", cs_bits)
    _put(b, base + SB_MAX_SLOTS, "<H", max_slots)
    _put(b, base + SB_UUID_HASH, "<I", 0xDEADBEEF)
    # s_dx_seed[0..2]：DX 名字 hash 的前三个 seed（第 4 个是 s_uuid_hash）
    for i, seed in enumerate((0x11223344, 0x55667788, 0x99AABBCC)):
        _put(b, base + SB_DX_SEED + 4 * i, "<I", seed)
    _put(b, base + SB_FIRST_CLUSTER_GROUP, "<Q", 8)
    lab = label.encode("utf-8")[:SB_LABEL_LEN]
    b[base + SB_LABEL:base + SB_LABEL + len(lab)] = lab
    assert len(uuid_bytes) == 16
    b[base + SB_UUID:base + SB_UUID + 16] = uuid_bytes
    _put(b, base + SB_XATTR_INLINE_SIZE, "<H", 0)
    return b


def _mk_extent_list(buf, base, depth, recs, count=None):
    """recs: [(cpos, clusters_or_int, blkno, flags)]"""
    if count is None:
        count = max(1, (len(buf) - base - EL_RECS) // EXTENT_REC_SIZE)
    _put(buf, base + EL_TREE_DEPTH, "<H", depth)
    _put(buf, base + EL_COUNT, "<H", count)
    _put(buf, base + EL_NEXT_FREE_REC, "<H", len(recs))
    for i, (cpos, clusters, blkno, flags) in enumerate(recs):
        p = base + EL_RECS + i * EXTENT_REC_SIZE
        _put(buf, p, "<I", cpos)
        _put(buf, p + 4, "<I", (clusters & 0xFFFF) | ((flags & 0xFF) << 24)
             if depth == 0 else clusters)
        _put(buf, p + 8, "<Q", blkno)


def _mk_dirents(entries):
    out = bytearray()
    for name, ino, ftype in entries:
        nb = name.encode("utf-8")
        rec_len = (DE_NAME + len(nb) + 3) & ~3
        e = bytearray(rec_len)
        _put(e, DE_INODE, "<Q", ino)
        _put(e, DE_REC_LEN, "<H", rec_len)
        e[DE_NAME_LEN] = len(nb)
        e[DE_FILE_TYPE] = ftype
        e[DE_NAME:DE_NAME + len(nb)] = nb
        out += e
    return bytes(out)


def _mk_eb(blkno, depth, recs, bs=4096):
    b = bytearray(bs)
    b[0:8] = SIG_EB
    _put(b, EB_BLKNO, "<Q", blkno)
    _put(b, EB_FS_GENERATION, "<I", 0xA1B2C3D4)
    _mk_extent_list(b, EB_LIST, depth, recs)
    return b


def _mk_gd_bits(blkno, parent, next_group, chain, bits, free_bits,
                bitmap, size=None, bs=4096):
    """带真实位图字节的组描述符。bitmap 是 bytes，从 BG_BITMAP 起写入。"""
    b = bytearray(bs)
    b[0:8] = SIG_GD
    if size is None:
        size = len(bitmap)
    _put(b, BG_SIZE, "<H", size)
    _put(b, BG_BITS, "<H", bits)
    _put(b, BG_FREE_BITS, "<H", free_bits)
    _put(b, BG_CHAIN, "<H", chain)
    _put(b, BG_GENERATION, "<I", 0xA1B2C3D4)
    _put(b, BG_NEXT_GROUP, "<Q", next_group)
    _put(b, BG_PARENT_DINODE, "<Q", parent)
    _put(b, BG_BLKNO, "<Q", blkno)
    b[BG_BITMAP:BG_BITMAP + len(bitmap)] = bitmap
    return b


def _bits_to_bytes(bits, nbytes):
    """把 [0/1, ...] 位列表按小端位序打包成 nbytes 字节。

    小端位序（test_bit_le）：bit i 落在 byte[i>>3] 的 (i & 7) 位。
    """
    out = bytearray(nbytes)
    for i, v in enumerate(bits):
        if v:
            out[i >> 3] |= 1 << (i & 7)
    return bytes(out)


def _mk_dx_root(blkno, dir_blkno, flags, num_entries, bs=4096,
                inline_entries=None, extent_recs=None, tree_depth=0,
                free_blk=0, fs_gen=0xA1B2C3D4, last_eb_blk=0, clusters=1,
                de_count=None):
    """构造 DXDIR01 根块。inline_entries / extent_recs 二选一。"""
    b = bytearray(bs)
    b[DR_SIGNATURE:DR_SIGNATURE + 8] = SIG_DX_ROOT
    _put(b, DR_SUBALLOC_SLOT, "<H", 0)
    _put(b, DR_SUBALLOC_BIT, "<H", 1)
    _put(b, DR_FS_GENERATION, "<I", fs_gen)
    _put(b, DR_BLKNO, "<Q", blkno)
    _put(b, DR_LAST_EB_BLK, "<Q", last_eb_blk)
    _put(b, DR_CLUSTERS, "<I", clusters)
    b[DR_FLAGS] = flags
    _put(b, DR_DIR_BLKNO, "<Q", dir_blkno)
    _put(b, DR_NUM_ENTRIES, "<I", num_entries)
    _put(b, DR_FREE_BLK, "<Q", free_blk)
    if flags & OCFS2_DX_FLAG_INLINE:
        cap = (bs - (DR_UNION + DEL_ENTRIES)) // DX_ENTRY_SIZE
        if de_count is None:
            de_count = cap
        _put(b, DR_UNION + DEL_COUNT, "<H", de_count)
        ents = inline_entries or []
        _put(b, DR_UNION + DEL_NUM_USED, "<H", len(ents))
        for i, (maj, mino, dblk) in enumerate(ents):
            p = DR_UNION + DEL_ENTRIES + i * DX_ENTRY_SIZE
            _put(b, p + DXE_MAJOR_HASH, "<I", maj)
            _put(b, p + DXE_MINOR_HASH, "<I", mino)
            _put(b, p + DXE_DIRENT_BLK, "<Q", dblk)
    else:
        _mk_extent_list(b, DR_UNION, tree_depth, extent_recs or [],
                        count=(bs - (DR_UNION + EL_RECS)) // EXTENT_REC_SIZE)
    return b


def _mk_dx_leaf(blkno, entries, bs=4096, de_count=None, fs_gen=0xA1B2C3D4):
    """构造 DXLEAF1 叶块。entries 是 [(major, minor, dirent_blk), ...]。"""
    b = bytearray(bs)
    b[DL_SIGNATURE:DL_SIGNATURE + 8] = SIG_DX_LEAF
    _put(b, DL_BLKNO, "<Q", blkno)
    _put(b, DL_FS_GENERATION, "<I", fs_gen)
    cap = (bs - (DL_LIST + DEL_ENTRIES)) // DX_ENTRY_SIZE
    if de_count is None:
        de_count = cap
    _put(b, DL_LIST + DEL_COUNT, "<H", de_count)
    _put(b, DL_LIST + DEL_NUM_USED, "<H", len(entries))
    for i, (maj, mino, dblk) in enumerate(entries):
        p = DL_LIST + DEL_ENTRIES + i * DX_ENTRY_SIZE
        _put(b, p + DXE_MAJOR_HASH, "<I", maj)
        _put(b, p + DXE_MINOR_HASH, "<I", mino)
        _put(b, p + DXE_DIRENT_BLK, "<Q", dblk)
    return b


def _mk_local_alloc(blkno, bm_off, bits, nbytes=None, bs=4096,
                    used=None, total=None):
    """构造 local_alloc 系统文件 dinode（i_lab @ id2）。"""
    if nbytes is None:
        nbytes = (len(bits) + 7) // 8
    raw = _bits_to_bytes(bits, nbytes)
    b = _mk_dinode(mode=0o100644, size=0, blkno=blkno,
                   flags=OCFS2_VALID_FL | OCFS2_SYSTEM_FL | OCFS2_BITMAP_FL
                   | OCFS2_LOCAL_ALLOC_FL, links=1)
    _put(b, DI_ID2 + LA_BM_OFF, "<I", bm_off)
    _put(b, DI_ID2 + LA_SIZE, "<H", nbytes)
    b[DI_ID2 + LA_BITMAP:DI_ID2 + LA_BITMAP + nbytes] = raw
    if used is not None:
        _put(b, ID1_BITMAP_USED, "<I", used)
    if total is not None:
        _put(b, ID1_BITMAP_TOTAL, "<I", total)
    return b


def _build_image():
    BS = 4096
    CS = 4096
    blocks = {}

    # 0 超级块
    blocks[0] = _mk_sb(label="取证测试卷 OCFS2")
    # 1 根目录（inline data）
    root_entries = _mk_dirents([
        (".", 1, 2),
        ("..", 1, 2),
        ("文档.txt", 3, 1),
        ("子目录", 2, 2),
        ("big.bin", 4, 1),
        ("索引目录", 16, 2),
        ("内联索引目录", 28, 2),
    ])
    b = _mk_dinode(mode=0o040755, size=len(root_entries), blkno=1,
                   dyn=OCFS2_INLINE_DATA_FL, links=3, clusters=1)
    _put(b, DI_ID2 + ID_COUNT, "<H", len(root_entries))
    b[DI_ID2 + ID_DATA:DI_ID2 + ID_DATA + len(root_entries)] = root_entries
    blocks[1] = b

    # 2 子目录（extent 目录，数据在块 12）
    b = _mk_dinode(mode=0o040755, size=CS, blkno=2, links=2, clusters=1)
    _mk_extent_list(b, DI_ID2, 0, [(0, 1, 12, 0)])
    blocks[2] = b
    sub_entries = _mk_dirents([
        (".", 2, 2),
        ("..", 1, 2),
        ("线性目录.txt", 3, 1),
        ("深层目录", 16, 2),
    ])
    data = bytearray(BS)
    data[0:len(sub_entries)] = sub_entries
    # 目录块尾加 DIRTRL1，验证尾块收缩逻辑
    tr = BS - DIR_TRAILER_SIZE
    data[tr + DIR_TRAILER_SIG:tr + DIR_TRAILER_SIG + 8] = SIG_DIR_TRAILER
    _put(data, tr + 0x28, "<Q", 12)          # db_blkno
    blocks[12] = data

    # 3 文件（inline extent，数据在块 13）
    payload = ("OCFS2 内联 extent 测试 / inline extent payload\n" * 20).encode()
    payload = payload[:BS]
    payload = payload + b"\x00" * (BS - len(payload))
    b = _mk_dinode(mode=0o100644, size=BS, blkno=3, clusters=1)
    _mk_extent_list(b, DI_ID2, 0, [(0, 1, 13, 0)])
    blocks[3] = b
    blocks[13] = payload

    # 4 文件（l_tree_depth=1，EB 在 5，数据块 14/15）
    d1 = bytes((i * 7 + 11) & 0xFF for i in range(BS))
    d2 = bytes((i * 13 + 29) & 0xFF for i in range(BS))
    b = _mk_dinode(mode=0o100644, size=2 * CS, blkno=4, clusters=2)
    _mk_extent_list(b, DI_ID2, 1, [(0, 2, 5, 0)])
    blocks[4] = b
    blocks[5] = _mk_eb(5, 0, [(0, 1, 14, 0), (1, 1, 15, 0)])
    blocks[14] = d1
    blocks[15] = d2

    # 6 系统目录（inline），含 global_bitmap -> 7 与 local_alloc:0000 -> 21
    sys_entries = _mk_dirents([
        (".", 6, 2), ("..", 1, 2), ("global_bitmap", 7, 1),
        ("local_alloc:0000", 21, 1),
    ])
    b = _mk_dinode(mode=0o040755, size=len(sys_entries), blkno=6,
                   flags=OCFS2_VALID_FL | OCFS2_SYSTEM_FL,
                   dyn=OCFS2_INLINE_DATA_FL, links=2)
    _put(b, DI_ID2 + ID_COUNT, "<H", len(sys_entries))
    b[DI_ID2 + ID_DATA:DI_ID2 + ID_DATA + len(sys_entries)] = sys_entries
    blocks[6] = b

    # ---------------------------------------------------------- 位图（7/8/9/10）
    # 几何必须自洽：suballoc.c 的 ocfs2_which_cluster_group 用
    #   group_no = cluster / (cl_cpg * cl_bpc)
    #   group_no == 0 -> s_first_cluster_group；否则 -> clusters_to_blocks(group_no*cpg)
    # 所以这里取 cl_cpg=40、cl_bpc=1（每组 40 簇）：
    #   组 0 = 块 8（= s_first_cluster_group，覆盖簇 0..39）
    #   组 1 = clusters_to_blocks(40) = 块 40（覆盖簇 40..79）
    # 组 0 用满 40 位；组 1 只给 20 位有效（非整字节结尾）。
    CPG = 40
    BPC = 1

    # 组 8（簇 0..39）：40 位 / 5 字节，无尾部余量
    #   bit0..7 全 1；bit8..15 全 0；
    #   bit16..23 置位 bit17/19/21/23（小端位序下 byte 值 0b10101010）；
    #   bit24..31 全 0；bit32..39 置位 bit32/34
    g8_bits = ([1] * 8) + ([0] * 8)
    g8_bits += [1 if (i % 2) else 0 for i in range(8)]
    g8_bits += [0] * 8
    g8_bits += [1, 0, 1, 0, 0, 0, 0, 0]
    assert len(g8_bits) == 40
    g8_alloc = sum(g8_bits)                                 # 8 + 4 + 2 = 14
    g8_bitmap = _bits_to_bytes(g8_bits, 5)
    blocks[8] = _mk_gd_bits(8, 7, 40, 0, 40, 40 - g8_alloc, g8_bitmap, size=5)

    # 组 40（簇 40..79）：bg_size=3 字节（容量 24 位）但 bg_bits=20
    # —— 这就是"非整字节结尾"：有效 20 位，最后字节只有低 4 位属于本组。
    # 只置 bit0 与 bit19 → 已分配 2，空闲 18。高位写脏验证掩码真的裁掉。
    g40_bits = [0] * 20
    g40_bits[0] = 1
    g40_bits[19] = 1
    g40_alloc = 2
    g40_raw = bytearray(_bits_to_bytes(g40_bits, 3))
    g40_raw[2] |= 0xF0
    blocks[40] = _mk_gd_bits(40, 7, 0, 0, 20, 20 - g40_alloc,
                             bytes(g40_raw), size=3)

    # 7 链分配器（global_bitmap 风格）：单链，链头指向组 8，组 8 -> 组 40
    b = _mk_dinode(mode=0o100600, size=0, blkno=7,
                   flags=OCFS2_VALID_FL | OCFS2_SYSTEM_FL | OCFS2_CHAIN_FL
                   | OCFS2_BITMAP_FL, links=1)
    _put(b, DI_ID2 + CL_CPG, "<H", CPG)
    _put(b, DI_ID2 + CL_BPC, "<H", BPC)
    _put(b, DI_ID2 + CL_COUNT, "<H", 1)
    _put(b, DI_ID2 + CL_NEXT_FREE_REC, "<H", 1)
    total_bits = 40 + 20
    total_alloc = g8_alloc + g40_alloc
    p = DI_ID2 + CL_RECS
    _put(b, p, "<I", total_bits - total_alloc)
    _put(b, p + 4, "<I", total_bits)
    _put(b, p + 8, "<Q", 8)
    _put(b, ID1_BITMAP_USED, "<I", total_alloc)
    _put(b, ID1_BITMAP_TOTAL, "<I", total_bits)
    blocks[7] = b

    # ---------------------------------------------------------- 索引目录（三层）
    # 16 索引目录 dinode：未索引树的数据在块 17（簇 1 个块）
    #   17: 未索引目录块（线性目录项，索引里的名字都指向这里）
    #   18: DXDIR01 根（dr_flags 非 INLINE，dr_list 指向 EXBLK01）
    #   19: EXBLK01 中间层（l_tree_depth=1 → 记录指 DXLEAF1）
    #   20: DXLEAF1 叶
    # 每个名字给独立的 inode 号（24..27），否则 walk 按 blkno 去重会把
    # 它们与根目录里的 3/4 混淆 —— 真实卷上 inode 号本就唯一。
    idx_names = [
        ("索引目录", 16), ("alpha.bin", 24), ("beta.txt", 25),
        ("gamma.log", 26), ("中文名.dat", 27),
    ]
    idx_dirents = _mk_dirents([(".", 16, 2), ("..", 1, 2)]
                             + [(n, i, 1) for n, i in idx_names])
    data = bytearray(BS)
    data[0:len(idx_dirents)] = idx_dirents
    tr = BS - DIR_TRAILER_SIZE
    data[tr + DIR_TRAILER_SIG:tr + DIR_TRAILER_SIG + 8] = SIG_DIR_TRAILER
    _put(data, tr + 0x28, "<Q", 17)
    _put(data, tr + 0x30, "<Q", 16)          # db_parent_dinode
    blocks[17] = data

    b = _mk_dinode(mode=0o040755, size=CS, blkno=16, clusters=1,
                   flags=OCFS2_VALID_FL | OCFS2_INDEX_FL,
                   dyn=OCFS2_INDEXED_DIR_FL)
    _put(b, DI_SUBALLOC_SLOT, "<H", 0)
    _put(b, DI_SUBALLOC_BIT, "<H", 1)
    _mk_extent_list(b, DI_ID2, 0, [(0, 1, 17, 0)])
    _put(b, DI_DX_ROOT, "<Q", 18)
    blocks[16] = b

    # DX 条目：名字都落在块 17；hash 用镜像自己的 seed 算
    seed = (0x11223344, 0x55667788, 0x99AABBCC, 0xDEADBEEF)
    dx_entries = []
    for n, _ino in idx_names:
        maj, mino = dx_name_hash(n, seed)
        dx_entries.append((maj, mino, 17))
    dx_entries.sort(key=lambda t: (t[0], t[1]))

    # 18 dx_root：非内联，dr_list 指向 19（EXBLK01，1 簇 = 1 块）
    blocks[18] = _mk_dx_root(18, 16, 0, len(idx_names),
                             extent_recs=[(0, 1, 19, 0)], tree_depth=1,
                             last_eb_blk=19, clusters=1)
    # 19 EXBLK01 中间层：深度 0，记录指向 DXLEAF1 块 20
    blocks[19] = _mk_eb(19, 0, [(0, 1, 20, 0)])
    # 20 DXLEAF1
    blocks[20] = _mk_dx_leaf(20, dx_entries)

    # 21 local_alloc：bm_off=0，12 位（非整字节，2 字节），bit0/bit5/bit11 置位
    la_bits = [0] * 12
    for bit in (0, 5, 11):
        la_bits[bit] = 1
    blocks[21] = _mk_local_alloc(21, 0, la_bits, nbytes=2,
                                 used=sum(la_bits), total=12)

    # 22/23 索引目录里文件的空数据块（目录项指 24..27 的 inode）
    blocks[22] = _mk_dinode(mode=0o100644, size=0, blkno=22, clusters=0)
    blocks[23] = _mk_dinode(mode=0o100644, size=0, blkno=23, clusters=0)
    for ino in (24, 25, 26, 27):
        blocks[ino] = _mk_dinode(mode=0o100644, size=0, blkno=ino, clusters=0)

    # ---------------------------------------------------------- 索引目录（内联根）
    # 28 dinode / 29 DXDIR01（dr_flags=INLINE，条目直接在根块里）/ 30 目录块
    # 这条路径与上面的三层路径完全不同：dx_root 的 union 走 dr_entries，
    # 没有 dx_leaf，也没有 EXBLK01 中间层。
    inline_names = [("内联索引.txt", 31), ("inline-idx.bin", 32)]
    inl_dirents = _mk_dirents([(".", 28, 2), ("..", 1, 2)]
                              + [(n, i, 1) for n, i in inline_names])
    data = bytearray(BS)
    data[0:len(inl_dirents)] = inl_dirents
    tr = BS - DIR_TRAILER_SIZE
    data[tr + DIR_TRAILER_SIG:tr + DIR_TRAILER_SIG + 8] = SIG_DIR_TRAILER
    _put(data, tr + 0x28, "<Q", 30)
    _put(data, tr + 0x30, "<Q", 28)
    blocks[30] = data

    b = _mk_dinode(mode=0o040755, size=CS, blkno=28, clusters=1,
                   flags=OCFS2_VALID_FL | OCFS2_INDEX_FL,
                   dyn=OCFS2_INDEXED_DIR_FL)
    _put(b, DI_SUBALLOC_SLOT, "<H", 0)
    _put(b, DI_SUBALLOC_BIT, "<H", 1)
    _mk_extent_list(b, DI_ID2, 0, [(0, 1, 30, 0)])
    _put(b, DI_DX_ROOT, "<Q", 29)
    blocks[28] = b

    inl_entries = []
    for n, _ino in inline_names:
        maj, mino = dx_name_hash(n, seed)
        inl_entries.append((maj, mino, 30))
    inl_entries.sort(key=lambda t: (t[0], t[1]))
    blocks[29] = _mk_dx_root(29, 28, OCFS2_DX_FLAG_INLINE, len(inline_names),
                             inline_entries=inl_entries, clusters=0)
    for ino in (31, 32):
        blocks[ino] = _mk_dinode(mode=0o100644, size=0, blkno=ino, clusters=0)

    nblocks = max(blocks) + 3
    img = bytearray(nblocks * BS)
    for blk, data in blocks.items():
        assert len(data) <= BS, (blk, len(data))
        img[blk * BS:blk * BS + min(len(data), BS)] = data[:BS]
    return bytes(img), payload, d1 + d2


def _selftest():
    ok = 0
    bad = 0

    def check(cond, label, extra=""):
        nonlocal ok, bad
        if cond:
            ok += 1
            print("  PASS  %s" % label)
        else:
            bad += 1
            print("  FAIL  %s%s" % (label, ("  [" + extra + "]") if extra else ""))

    img, payload, tree_payload = _build_image()
    sub = _MemSub(img)

    print("[1] probe")
    check(probe(sub) is True, "合法镜像 probe=True")
    rnd = bytes((i * 37 + 101) & 0xFF for i in range(65536))
    check(probe(_MemSub(rnd)) is False, "随机数据 probe=False")
    check(probe(_MemSub(b"\x00" * 65536)) is False, "全零 probe=False")
    check(probe(_MemSub(SIG_SB_MAGIC + b"  ")) is False, "过短输入 probe=False")
    check(probe(_MemSub(b"")) is False, "空输入 probe=False")

    print("[2] 超级块")
    fs = open_fs(sub)
    inf = fs.info()
    check(inf["major"] == 1 and inf["minor"] == 0, "major/minor = 1.0",
          "%r/%r" % (inf["major"], inf["minor"]))
    check(inf["block_size"] == 4096, "块大小 4096", repr(inf["block_size"]))
    check(inf["cluster_size"] == 4096, "集群大小 4096", repr(inf["cluster_size"]))
    check(inf["max_slots"] == 8, "max_slots = 8", repr(inf["max_slots"]))
    check(inf["label"] == "取证测试卷 OCFS2", "label 含中文且解码正确",
          repr(inf["label"]))
    check(inf["uuid"] == "01234567-89ab-cdef-fedc-ba9876543210",
          "uuid 字符串", inf["uuid"])
    check(len(inf["uuid_raw"]) == 16, "uuid 原始 16 字节")
    check(inf["root_blkno"] == 1, "root_blkno = 1", repr(inf["root_blkno"]))
    check(inf["system_dir_blkno"] == 6, "system_dir_blkno = 6")
    check(inf["fs_generation"] == 0xA1B2C3D4, "i_fs_generation")
    check(inf["feature_incompat"] == FEATURE_INCOMPAT_INLINE_DATA
          and inf["features"]["incompat"] == ["INLINE_DATA"],
          "incompat 特性解码", repr(inf["features"]))
    check(len(fs.superblocks()) == 1, "superblocks() 主份 1 条",
          repr(len(fs.superblocks())))

    print("[3] 链列表")
    ch = fs.chain()
    check(ch["cl_count"] == 1, "cl_count = 1", repr(ch["cl_count"]))
    check(ch["cl_next_free_rec"] == 1 and ch["records"] == 1,
          "cl_next_free_rec / 记录数 = 1")
    check(ch["cl_cpg"] == 40 and ch["cl_bpc"] == 1, "cl_cpg=40 cl_bpc=1",
          "%r/%r" % (ch["cl_cpg"], ch["cl_bpc"]))
    check([c["group_count"] for c in ch["chains"]] == [2],
          "链的组描述符数 [2]", repr([c["group_count"] for c in ch["chains"]]))
    check(ch["group_total"] == 2, "组描述符合计 2")
    g0 = ch["chains"][0]["groups"][0]
    check(g0["blkno"] == 8 and g0["next_group"] == 40
          and g0["parent_dinode"] == 7 and g0["bits"] == 40,
          "组头字段 bg_blkno/next/parent/bits", repr(g0))

    print("[4] 目录")
    root = fs.listdir()
    names = [e["name"] for e in root]
    check("文档.txt" in names, "根目录列出中文名 文档.txt", repr(names))
    check("子目录" in names and "big.bin" in names, "根目录其余项")
    # rec_len 是整数字段（OCFS2_DIR_REC_LEN 至少 11 字节），不是字节串，
    # 不能取 len()；原来那句还带 `or True`，恒真、等于没测。
    check(all(11 <= e["rec_len"] for e in root), "rec_len 解析",
          repr([e["rec_len"] for e in root]))
    root_inode = fs.inode(fs.root_blkno)
    check(root_inode["is_dir"] and root_inode["inline_data"],
          "根 inode 是 inline 目录")
    sub_entries = fs.listdir(2)
    sub_names = [e["name"] for e in sub_entries]
    check("线性目录.txt" in sub_names, "extent 目录列出 线性目录.txt",
          repr(sub_names))
    check("深层目录" in sub_names, "extent 目录列出 深层目录")
    check(len(sub_names) == 4, "extent 目录共 4 项（含 . ..）", repr(len(sub_names)))
    ent = fs.lookup_path("/子目录/线性目录.txt")
    check(ent["blkno"] == 3 and ent["name"] == "线性目录.txt",
          "lookup_path 命中", repr(ent.get("blkno")))
    walk_paths = [w["path"] for w in fs.walk()]
    check("/big.bin" in walk_paths, "walk 含 /big.bin", repr(walk_paths))
    hits = fs.find("*.bin")
    check(len(hits) == 3 and {h["path"] for h in hits}
          == {"/big.bin", "/索引目录/alpha.bin",
              "/内联索引目录/inline-idx.bin"},
          "find('*.bin') 覆盖根目录 + 三层索引目录 + 内联根索引目录",
          repr([h["path"] for h in hits]))

    print("[5] 文件（内联 extent）")
    got = fs.read_file(3)
    check(got == payload, "read_file(3) 内容一致", "%d vs %d" % (len(got), len(payload)))
    dino = fs.inode(3)
    check(dino["extent_count"] == 1 and dino["tree_depth"] == 0, "1 条叶子 extent")
    check(dino["extents"][0]["blkno"] == 13
          and dino["extents"][0]["clusters"] == 1, "extent 指向块 13 / 1 簇")
    check(dino["uid"] == 1000 and dino["gid"] == 1000, "uid/gid")
    check(dino["links"] == 1 and dino["size"] == 4096, "links / size")
    check(dino["mtime"] is not None
          and dino["mtime"].year == 2023, "mtime 时间戳", str(dino["mtime"]))
    check(fs.read_file(dino, 32) == payload[:32], "read_file size 参数")

    print("[6] extent 树（l_tree_depth=1）")
    big = fs.read_file(4)
    check(big == tree_payload, "树形 extent 读文件正确",
          "%d vs %d" % (len(big), len(tree_payload)))
    big_dino = fs.inode(4)
    check(big_dino["tree_depth"] == 1, "树深 1", repr(big_dino["tree_depth"]))
    leaf_recs = [r for r in big_dino["extents"] if not r["interior"]]
    check([r["blkno"] for r in leaf_recs] == [14, 15],
          "展开后叶子块号 [14, 15]", repr([r["blkno"] for r in leaf_recs]))

    print("[7] 截断")
    try:
        Ocfs2(_MemSub(img[:300]))
    except Ocfs2Error:
        check(True, "300 字节输入抛 Ocfs2Error")
    except Exception as e:                      # noqa: BLE001
        check(False, "300 字节输入抛 Ocfs2Error", type(e).__name__)
    else:
        check(False, "300 字节输入抛 Ocfs2Error", "未抛异常")
    cut = fs.__class__(_MemSub(img[:20 * 1024]))
    try:
        cut.read_file(4)
    except Ocfs2Error:
        check(True, "数据块被截断时 read_file 抛 Ocfs2Error")
    except Exception as e:                      # noqa: BLE001
        check(False, "数据块被截断时 read_file 抛 Ocfs2Error", type(e).__name__)
    else:
        check(False, "数据块被截断时 read_file 抛 Ocfs2Error", "未抛异常")
    try:
        fs.inode(0x9999)
    except Ocfs2Error:
        check(True, "越界块号抛 Ocfs2Error")
    else:
        check(False, "越界块号抛 Ocfs2Error", "未抛异常")

    print("[8] 索引目录（dx_root / EXBLK01 中间层 / dx_leaf 三层）")
    idx = fs.inode(16)
    check(idx["indexed_dir"] is True, "索引目录标志被识别")
    check(idx["dx_root"] == 18, "i_dx_root = 18", repr(idx["dx_root"]))
    # 索引目录的"未索引树"仍在 i_list 里，必须照常展开
    check(len(idx["extents"]) == 1 and idx["extents"][0]["blkno"] == 17,
          "索引目录的 i_list 仍展开出未索引树块 17",
          repr(idx["extents"]))

    info = fs.dir_index_info(16)
    check(info["indexed"] is True and info["dx_root_blkno"] == 18,
          "dir_index_info 定位 dx_root")
    check(info["inline"] is False, "dx_root 非内联（走 dr_list）")
    check(info["leaf_count"] == 1 and info["leaf_blocks"] == [20],
          "dr_list → EXBLK01(19) → DXLEAF1(20)", repr(info["leaf_blocks"]))
    check(info["root"]["last_eb_blk"] == 19, "dr_last_eb_blk = 19")
    check(info["root"]["dir_blkno"] == 16, "dr_dir_blkno = 16")
    check(info["dx_entries"] == 5 and info["dr_num_entries"] == 5,
          "dx 条目数 / dr_num_entries 都是 5",
          "%r/%r" % (info["dx_entries"], info["dr_num_entries"]))

    root_blk = fs.dx_root(18)
    check(root_blk["signature"] == SIG_DX_ROOT, "dx_root 签名 DXDIR01")
    check(root_blk["flags"] == 0 and root_blk["inline"] is False,
          "dr_flags = 0（非 INLINE）")
    check(root_blk["l_count"] == (4096 - (DR_UNION + EL_RECS)) // EXTENT_REC_SIZE,
          "dr_list.l_count 等于物理容量", repr(root_blk["l_count"]))
    check(root_blk["tree_depth"] == 1, "dr_list.l_tree_depth = 1")

    leaf = fs.dx_leaf(20)
    check(leaf["signature"] == SIG_DX_LEAF, "dx_leaf 签名 DXLEAF1")
    check(leaf["entry_list"]["de_num_used"] == 5, "叶子 5 条 dx_entry")
    check(leaf["entry_list"]["de_count"] == (4096 - (DL_LIST + DEL_ENTRIES))
          // DX_ENTRY_SIZE, "叶子 de_count 等于物理容量",
          repr(leaf["entry_list"]["de_count"]))
    check(all(e["dirent_blk"] == 17 for e in leaf["entries"]),
          "所有 dx_entry 的 dx_dirent_blk 都是 17")
    hashes = [(e["major_hash"], e["minor_hash"]) for e in leaf["entries"]]
    check(hashes == sorted(hashes), "dx_entry 按 (major, minor) 有序")

    # 真的列出全部条目 —— 不是"读到 dx_root 头"
    idx_entries = fs.listdir(16)
    idx_names = [e["name"] for e in idx_entries]
    expected = [".", "..", "索引目录", "alpha.bin", "beta.txt",
                "gamma.log", "中文名.dat"]
    check(idx_names == expected, "listdir(16) 返回全部 7 条（含 . ..）",
          repr(idx_names))
    check(len(idx_entries) == len(expected), "索引目录条目数与预期一致",
          "%d vs %d" % (len(idx_entries), len(expected)))
    check(all(e["source"] == "linear" for e in idx_entries),
          "条目来源标记为 linear（全量以未索引树为准）")

    entries, diag = fs.listdir(16, with_index=True)
    check(diag["indexed"] is True and diag["dx_root_blkno"] == 18,
          "with_index=True 返回 DX 诊断")
    check(diag["mismatch"] == [], "DX 索引与线性树完全一致",
          repr(diag["mismatch"]))
    check(diag["matched"] == 5, "DX 索引命中 5 个名字", repr(diag["matched"]))
    check(diag["dirent_blocks"] == [17], "DX 只回读了一个目录块",
          repr(diag["dirent_blocks"]))

    # hash 定位路径（真的用 major_hash/minor_hash 走树）
    hit = fs.dx_lookup(16, "beta.txt")
    check(hit is not None and hit["name"] == "beta.txt" and hit["inode"] == 25,
          "dx_lookup 命中 beta.txt", repr(hit and hit["name"]))
    check(hit is not None and hit["source"] == "dx_hash", "dx_lookup 来源 dx_hash")
    hit_cn = fs.dx_lookup(16, "中文名.dat")
    check(hit_cn is not None and hit_cn["inode"] == 27,
          "dx_lookup 命中中文名（非 ASCII，触发 legacy 变体比较）")
    check(fs.dx_lookup(16, "不存在的名字") is None, "dx_lookup 未命中返回 None")

    # lookup_path 在索引目录上走 hash，未命中再退回全量
    p = fs.lookup_path("/索引目录/gamma.log")
    check(p["blkno"] == 26 and p["name"] == "gamma.log",
          "lookup_path 穿透索引目录", repr(p.get("blkno")))
    p2 = fs.lookup_path("/索引目录/alpha.bin")
    check(p2["blkno"] == 24, "lookup_path 索引目录第二项", repr(p2.get("blkno")))

    idx_paths = [w["path"] for w in fs.walk()]
    check("/索引目录/beta.txt" in idx_paths, "walk 进入索引目录",
          repr(idx_paths))

    print("[9] 索引目录严格校验（不猜）")
    # dr_flags 出现未定义位
    mut = bytearray(img)
    mut[18 * 4096 + DR_FLAGS] = 0x02
    try:
        Ocfs2(_MemSub(bytes(mut))).dx_root(18)
    except Ocfs2DxError as e:
        check("dr_flags" in str(e), "dr_flags 未定义位抛 Ocfs2DxError", str(e)[:60])
    except Exception as e:                      # noqa: BLE001
        check(False, "dr_flags 未定义位抛 Ocfs2DxError", type(e).__name__)
    else:
        check(False, "dr_flags 未定义位抛 Ocfs2DxError", "未抛异常")

    # dr_reserved3 非零
    mut = bytearray(img)
    mut[18 * 4096 + DR_RESERVED3] = 0x7F
    try:
        Ocfs2(_MemSub(bytes(mut))).dx_root(18)
    except Ocfs2DxError as e:
        check("dr_reserved3" in str(e), "dr_reserved3 非零抛 Ocfs2DxError",
              str(e)[:60])
    except Exception as e:                      # noqa: BLE001
        check(False, "dr_reserved3 非零抛 Ocfs2DxError", type(e).__name__)
    else:
        check(False, "dr_reserved3 非零抛 Ocfs2DxError", "未抛异常")

    # dr_fs_generation 与超级块不一致
    mut = bytearray(img)
    _put(mut, 18 * 4096 + DR_FS_GENERATION, "<I", 0x12345678)
    try:
        Ocfs2(_MemSub(bytes(mut))).dx_root(18)
    except Ocfs2DxError as e:
        check("dr_fs_generation" in str(e), "fs_generation 不符抛 Ocfs2DxError",
              str(e)[:60])
    except Exception as e:                      # noqa: BLE001
        check(False, "fs_generation 不符抛 Ocfs2DxError", type(e).__name__)
    else:
        check(False, "fs_generation 不符抛 Ocfs2DxError", "未抛异常")

    # de_num_used > de_count
    mut = bytearray(img)
    _put(mut, 20 * 4096 + DL_LIST + DEL_NUM_USED, "<H", 999)
    try:
        Ocfs2(_MemSub(bytes(mut))).dx_leaf(20)
    except Ocfs2DxError as e:
        check("de_num_used" in str(e), "de_num_used > de_count 抛 Ocfs2DxError",
              str(e)[:60])
    except Exception as e:                      # noqa: BLE001
        check(False, "de_num_used > de_count 抛 Ocfs2DxError", type(e).__name__)
    else:
        check(False, "de_num_used > de_count 抛 Ocfs2DxError", "未抛异常")

    # 索引标志 + inline data：内核不会产生的组合，直接拒
    mut = bytearray(img)
    _put(mut, 16 * 4096 + DI_DYN_FEATURES, "<H",
         OCFS2_INDEXED_DIR_FL | OCFS2_INLINE_DATA_FL)
    try:
        Ocfs2(_MemSub(bytes(mut))).listdir(16)
    except Ocfs2DxError as e:
        check("INLINE_DATA" in str(e), "索引+inline 组合抛 Ocfs2DxError",
              str(e)[:60])
    except Exception as e:                      # noqa: BLE001
        check(False, "索引+inline 组合抛 Ocfs2DxError", type(e).__name__)
    else:
        check(False, "索引+inline 组合抛 Ocfs2DxError", "未抛异常")

    # i_dx_root = 0 但带索引标志
    mut = bytearray(img)
    _put(mut, 16 * 4096 + DI_DX_ROOT, "<Q", 0)
    try:
        Ocfs2(_MemSub(bytes(mut))).dx_root(inode=Ocfs2(_MemSub(bytes(mut))).inode(16))
    except Ocfs2DxError as e:
        check("i_dx_root" in str(e), "i_dx_root=0 抛 Ocfs2DxError", str(e)[:60])
    except Exception as e:                      # noqa: BLE001
        check(False, "i_dx_root=0 抛 Ocfs2DxError", type(e).__name__)
    else:
        check(False, "i_dx_root=0 抛 Ocfs2DxError", "未抛异常")

    # dx_leaf 签名错（用 EXBLK01 冒充）
    mut = bytearray(img)
    mut[20 * 4096:20 * 4096 + 8] = SIG_EB
    try:
        Ocfs2(_MemSub(bytes(mut))).dx_leaf(20)
    except Ocfs2DxError as e:
        check("dx_leaf" in str(e), "签名错抛 Ocfs2DxError", str(e)[:60])
    except Exception as e:                      # noqa: BLE001
        check(False, "签名错抛 Ocfs2DxError", type(e).__name__)
    else:
        check(False, "签名错抛 Ocfs2DxError", "未抛异常")

    print("[10] 索引目录（内联 dx_root：dr_flags = OCFS2_DX_FLAG_INLINE）")
    info_inl = fs.dir_index_info(28)
    check(info_inl["indexed"] is True, "内联根索引目录被识别")
    check(info_inl["inline"] is True, "dr_flags 带 OCFS2_DX_FLAG_INLINE")
    check(info_inl["leaf_count"] == 0 and info_inl["leaf_blocks"] == [],
          "内联根没有 dx_leaf 块（条目就在根里）")
    check(info_inl["dx_entries"] == 2, "内联根 2 条 dx_entry",
          repr(info_inl["dx_entries"]))
    inl_root = fs.dx_root(29)
    check(inl_root["inline"] is True and inl_root["flags"] == OCFS2_DX_FLAG_INLINE,
          "dx_root(29).inline = True")
    check(inl_root["entry_list"]["de_count"]
          == (4096 - (DR_UNION + DEL_ENTRIES)) // DX_ENTRY_SIZE,
          "内联根 de_count 等于物理容量",
          repr(inl_root["entry_list"]["de_count"]))
    check(inl_root["extents"] == [], "内联根不解释 dr_list")
    inl_names = [e["name"] for e in fs.listdir(28)]
    check(inl_names == [".", "..", "内联索引.txt", "inline-idx.bin"],
          "listdir(28) 返回内联根索引目录全部 4 条", repr(inl_names))
    hit_inl = fs.dx_lookup(28, "inline-idx.bin")
    check(hit_inl is not None and hit_inl["inode"] == 32,
          "内联根 dx_lookup 命中 inline-idx.bin")
    check(fs.lookup_path("/内联索引目录/内联索引.txt")["blkno"] == 31,
          "lookup_path 穿透内联根索引目录")

    print("[11] 位图逐位解码")
    ch = fs.chain()
    check(ch["group_total"] == 2, "位图：2 个组描述符")
    g8 = ch["chains"][0]["groups"][0]
    check(g8["bits_in_file"] == 40 and g8["bitmap_bytes"] == 5,
          "组 8：40 位 / 5 字节", "%r/%r" % (g8["bits_in_file"], g8["bitmap_bytes"]))
    check(g8["allocated_bits"] == 14, "组 8 已分配 14 位", repr(g8["allocated_bits"]))
    check(g8["free_bits_computed"] == 26, "组 8 空闲 26 位",
          repr(g8["free_bits_computed"]))
    check(g8["free_bits_match"] is True, "组 8 位图统计与 bg_free_bits 对账一致")
    g40 = ch["chains"][0]["groups"][1]
    check(g40["bitmap_total_bits"] == 24 and g40["bits_in_file"] == 20,
          "组 40 非整字节结尾：容量 24 位、有效 20 位",
          "%r/%r" % (g40["bitmap_total_bits"], g40["bits_in_file"]))
    check(g40["allocated_bits"] == 2,
          "组 40 掩码裁掉越界高 4 位后仍只数到 2",
          repr(g40["allocated_bits"]))
    check(g40["free_bits_match"] is True, "组 40 对账一致")

    st = fs.alloc_stats()
    check(st["allocated_clusters"] == 16, "alloc_stats 已分配 16 簇",
          repr(st["allocated_clusters"]))
    check(st["free_clusters"] == 44, "alloc_stats 空闲 44 簇",
          repr(st["free_clusters"]))
    check(st["allocated_clusters"] + st["free_clusters"]
          == st["bitmap_valid_bits"], "已分配 + 空闲 == 有效位数")
    check(st["bitmap_total_bits"] == 64 and st["bitmap_valid_bits"] == 60,
          "总位数 64 / 有效位数 60（末组不满 4 位）",
          "%r/%r" % (st["bitmap_total_bits"], st["bitmap_valid_bits"]))
    check(st["bitmap_valid_bytes"] == 8, "有效字节 8", repr(st["bitmap_valid_bytes"]))
    check(st["tail_bits_partial"] is True, "标记出非整字节结尾")
    check(st["declared_free_match"] is True, "与 bg_free_bits 汇总一致")
    check(st["dinode_used_match"] is True and st["dinode_total_match"] is True,
          "与 id1.bitmap1.i_used/i_total 一致",
          "%r/%r" % (st["dinode_bitmap_used"], st["dinode_bitmap_total"]))
    check(st["group_count"] == 2 and st["chain_count"] == 1,
          "统计口径：2 组 1 链")
    check(st["clusters_per_group"] == 40, "每组 40 簇（cl_cpg*cl_bpc）",
          repr(st["clusters_per_group"]))

    # 边界位：组 8 的 bit0/bit7/bit39，组 40 的 bit0/bit19
    check(fs.is_allocated(0) is True, "is_allocated(0) = True（组 8 首位置位）")
    check(fs.is_allocated(7) is True, "is_allocated(7) = True")
    check(fs.is_allocated(8) is False, "is_allocated(8) = False")
    check(fs.is_allocated(16) is False, "is_allocated(16) = False")
    check(fs.is_allocated(17) is True, "is_allocated(17) = True（byte 置位最低位）")
    check(fs.is_allocated(32) is True, "is_allocated(32) = True")
    check(fs.is_allocated(33) is False, "is_allocated(33) = False")
    check(fs.is_allocated(39) is False, "is_allocated(39) = False（组 8 末位）")
    check(fs.is_allocated(40) is True, "is_allocated(40) = True（组 40 首位置位）")
    check(fs.is_allocated(41) is False, "is_allocated(41) = False")
    check(fs.is_allocated(59) is True, "is_allocated(59) = True（组 40 末位 bit19）")
    try:
        fs.is_allocated(60)
    except Ocfs2BitmapError:
        check(True, "簇 60 超出组 40 的有效位 → Ocfs2BitmapError")
    except Exception as e:                      # noqa: BLE001
        check(False, "簇 60 → Ocfs2BitmapError", type(e).__name__)
    else:
        check(False, "簇 60 → Ocfs2BitmapError", "未抛异常")
    try:
        fs.is_allocated(80)
    except Ocfs2BitmapError as e:
        check("组号 2" in str(e), "簇 80 应落在不存在的组号 2 → 明确报错",
              str(e)[:70])
    except Exception as e:                      # noqa: BLE001
        check(False, "簇 80 → Ocfs2BitmapError", type(e).__name__)
    else:
        check(False, "簇 80 → Ocfs2BitmapError", "未抛异常")

    bits = fs.bitmap_bits()
    check(len(bits) == 60, "bitmap_bits 展开 60 位", repr(len(bits)))
    check(sum(1 for b in bits if b["allocated"]) == 16,
          "bitmap_bits 里置位共 16 个")
    check(bits[0]["cluster"] == 0 and bits[0]["bit_in_group"] == 0,
          "bitmap_bits 首项 cluster=0 bit=0")
    check(bits[-1]["cluster"] == 59, "bitmap_bits 末项 cluster=59",
          repr(bits[-1]["cluster"]))
    check(bits[40]["group_blkno"] == 40 and bits[40]["bit_in_group"] == 0,
          "bitmap_bits 第 41 项切到组 40 的第 0 位")

    # 位图统计与声明不符时如实报告（不改数据）
    mut = bytearray(img)
    _put(mut, 8 * 4096 + BG_FREE_BITS, "<H", 999)
    st2 = Ocfs2(_MemSub(bytes(mut))).alloc_stats()
    check(st2["declared_free_match"] is False,
          "bg_free_bits 被改坏时 declared_free_match=False（如实报告）")
    check(st2["free_clusters"] == 44,
          "bg_free_bits 被改坏时逐位统计结果不变",
          repr(st2["free_clusters"]))

    # bg_bits 超过 bg_size*8 的位图 → 明确报错
    mut = bytearray(img)
    _put(mut, 8 * 4096 + BG_BITS, "<H", 100)
    try:
        Ocfs2(_MemSub(bytes(mut))).alloc_stats()
    except Ocfs2BitmapError as e:
        check("bg_bits" in str(e), "bg_bits 超容量抛 Ocfs2BitmapError",
              str(e)[:60])
    except Exception as e:                      # noqa: BLE001
        check(False, "bg_bits 超容量抛 Ocfs2BitmapError", type(e).__name__)
    else:
        check(False, "bg_bits 超容量抛 Ocfs2BitmapError", "未抛异常")

    print("[12] 本地分配位图 / suballoc bit")
    la = fs.local_alloc()
    check(la is not None and la["blkno"] == 21, "找到 local_alloc:0000",
          repr(la and la["blkno"]))
    check(la["la_bm_off"] == 0 and la["la_size"] == 2,
          "la_bm_off=0 la_size=2")
    check(la["bitmap_valid_bits"] == 16 and la["bitmap_total_bits"] == 16,
          "本地位图 16 位")
    check(la["allocated_bits"] == 3, "本地位图已分配 3 位（bit0/5/11）",
          repr(la["allocated_bits"]))
    check(la["free_bits"] == 13, "本地位图空闲 13 位")
    check(la["dinode_bitmap_used"] == 3 and la["dinode_bitmap_total"] == 12,
          "id1.bitmap1.i_used=3 i_total=12")

    # 非本地分配 inode 调 local_alloc 应报错
    try:
        fs.local_alloc(7)
    except Ocfs2BitmapError:
        check(True, "非 LOCAL_ALLOC inode 抛 Ocfs2BitmapError")
    except Exception as e:                      # noqa: BLE001
        check(False, "非 LOCAL_ALLOC inode 抛 Ocfs2BitmapError", type(e).__name__)
    else:
        check(False, "非 LOCAL_ALLOC inode 抛 Ocfs2BitmapError", "未抛异常")

    sb_bit = fs.suballoc_bit(16)
    check(sb_bit["group_blkno"] == 15, "i_suballoc_bit=1 → 组块 = 16-1 = 15",
          repr(sb_bit.get("group_blkno")))
    check("error" in sb_bit, "组块 15 不是 GROUP01 时如实报 error",
          repr(sb_bit.get("error"))[:60])
    # 让 suballoc_bit 落在真实组 8 上：块 8 + bit 1 → inode 块 9 的说法不成立，
    # 但公式本身是 block - bit，所以用 bit=0 时组块 == inode 块。
    sb_bit0 = fs.suballoc_bit(22)
    check(sb_bit0["group_blkno"] == 22 - sb_bit0["suballoc_bit"],
          "group_blkno 恒等于 inode 块号 - i_suballoc_bit",
          "%r vs %r" % (sb_bit0["group_blkno"],
                        22 - sb_bit0["suballoc_bit"]))

    print("[13] 非链 inode 调 chain")
    try:
        fs.chain(3)                             # 普通文件 inode
    except Ocfs2Error:
        check(True, "非链 inode 调 chain 抛 Ocfs2Error")
    else:
        check(False, "非链 inode 调 chain 抛 Ocfs2Error", "未抛异常")

    print("[14] DX 名字 hash（TEA，规范对齐）")
    check(dx_name_hash(".", fs.dx_seed) == (0, 0), "hash('.') = (0, 0)")
    check(dx_name_hash("..", fs.dx_seed) == (0, 0), "hash('..') = (0, 0)")
    h1 = dx_name_hash("beta.txt", fs.dx_seed)
    h2 = dx_name_hash("beta.txt", fs.dx_seed)
    check(h1 == h2, "同一名字 hash 稳定")
    check(h1 != dx_name_hash("alpha.bin", fs.dx_seed), "不同名字 hash 不同")
    check(all(0 <= v <= 0xFFFFFFFF for v in h1), "hash 落在 u32 范围")
    # ASCII 名字在两种字节解释下相同（dir.c 注释明确如此）
    check(dx_name_hash("alpha.bin", fs.dx_seed, False)
          == dx_name_hash("alpha.bin", fs.dx_seed, True),
          "ASCII 名字无符号/有符号 hash 相同")
    # 非 ASCII 名字两者不同
    check(dx_name_hash("中文名.dat", fs.dx_seed, False)
          != dx_name_hash("中文名.dat", fs.dx_seed, True),
          "非 ASCII 名字两种字节解释 hash 不同")
    check(len(dx_name_hash("a" * 40, fs.dx_seed)) == 2,
          "超 16 字节名字走多轮 TEA 不崩")

    print("[15] strip_bitmap")
    raw_ch = fs.chain()
    check("bitmap" in raw_ch["chains"][0]["groups"][0],
          "chain() 默认带位图原始字节")
    stripped = Ocfs2.strip_bitmap(raw_ch)
    check("bitmap" not in stripped["chains"][0]["groups"][0],
          "strip_bitmap 去掉原始字节")
    check(stripped["chains"][0]["groups"][0]["allocated_bits"] == 14,
          "strip_bitmap 保留计数")
    print("-" * 52)
    print("自检：%d 通过，%d 失败" % (ok, bad))
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    import sys
    sys.exit(_selftest())
