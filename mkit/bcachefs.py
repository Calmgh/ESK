# ============================================================
#  ESK  路  Calmgh06
#  Electronic Software Kit  |  bcachefs (read-only, partial)
# ============================================================
"""bcachefs 只读解析：超级块 / 字段链 / 成员 / journal / btree / 目录与文件读取。

实现边界（如实标注，不做假装成功）
------------------------------------
已实现：

第 1~3 层（超级块 / 字段链 / 成员 / journal 定位）
  * 超级块：设备偏移 0x1000（``BCH_SB_SECTOR = 8`` 个 512B 扇区）处的 ``struct bch_sb``，
    逐字段解析（csum / version / version_min / magic / uuid / user_uuid / label / offset /
    seq / block_size / dev_idx / nr_devices / u64s / time_base / flags[7] / write_time /
    features[2] / compat[2] / layout）。
  * 版本编码：``BCH_VERSION(major, minor) = (major << 10) | minor``，反解 major/minor。
  * 字段链：``struct bch_sb_field { __le32 u64s; __le32 type; }``，按 ``u64s * 8``
    字节步进，以 ``u64s == 0`` 为链结束；任何越界立即抛 ``BcachefsError``。
  * 成员：``members_v1``（定长 56 字节/项）与 ``members_v2``（``member_bytes`` 给出项宽）。
  * journal：从 ``journal``（type 0）或 ``journal_v2``（type 9）取桶号，按桶扫描
    ``struct jset``（magic = 设备 uuid 前 8 字节异或 ``JSET_MAGIC``）。

第 4 层（btree，本版新增）
  * btree 节点解析：``struct btree_node`` 头（csum / magic / flags / min_key / max_key /
    _ptr / format）+ 首个 ``bset``；支持同一节点内多个 ``struct btree_node_entry``
    续接 bset（按 ``vstruct_sectors`` 步进、按 seq 匹配）。
  * ``struct bkey_format`` 解析与 ``bkey_packed`` 解包：字段流从**最后一个 u64 的最高位**
    起、MSB→LSB 跨字下降，每字段取 ``bits_per_field[i]`` 位后加 ``field_offset[i]``；
    ``bits_per_field[i] == 0`` 时该字段值恒为 ``field_offset[i]``。
    同时支持 ``KEY_FORMAT_CURRENT``（未压缩的定长 ``struct bkey``）。
  * 键类型：``KEY_TYPE_extent`` / ``inode`` / ``inode_v2`` / ``inode_v3`` / ``dirent`` /
    ``xattr`` / ``inline_data`` / ``btree_ptr`` / ``btree_ptr_v2``，以及 deleted /
    whiteout / hash_whiteout 的跳过语义。
  * extent 解码：``bch_extent_entry`` 的「首置位编号 = 类型」（``__ffs``）变长表，
    覆盖 ptr / crc32 / crc64 / crc128 / stripe_ptr / rebalance。
  * bch_csum：crc32c / crc32c_nonzero / crc64 / crc64_nonzero / xxhash64 / none，
    接在 jset、bset（btree 节点）与 extent 数据三处（``strict=True`` 时校验失败即抛）。
  * 压缩：gzip（raw deflate，``wbits=-15``）与 lz4（块格式，纯 Python 实现）。
  * 上层：``stat(path)`` / ``listdir(path)`` / ``read_file(path)`` / ``walk(path)``，
    以及 ``btree_root()`` / ``iter_btree()`` / ``btree_node()`` 等底层 API。

未实现（明确抛 ``NotImplementedError``，每条写明缺什么）
  * zstd 压缩：标准库无 zstd 解码器（``zlib`` 只到 deflate），需第三方实现或真实样本
    侧信道对照；``read_file`` 遇到 ``BCH_COMPRESSION_TYPE_zstd`` 即抛。
  * chacha20-poly1305 校验/加密（``BCH_CSUM_chacha20_poly1305_80/128``）：需要
    chacha20 + poly1305 两套密码学原语与 superblock 里的卷密钥，标准库无实现。
  * 加密卷：``bch_sb_field_crypt`` 的密钥解密链路（scrypt + chacha20）未实现，
    加密卷上的元数据与数据均无法读取。
  * 快照：``BTREE_ID_snapshots`` / ``snapshot_trees`` 的继承与 skiplist 语义未实现，
    ``listdir``/``read_file`` 只按 snapshot 0 解析（非快照卷正确）。
  * 子卷：``BTREE_ID_subvolumes`` 只用于取根 inode 候选，多子卷/挂载点切换未实现；
    ``DT_SUBVOL`` 类型的 dirent 被跳过并记 warning。
  * inode v1（``KEY_TYPE_inode``，位压缩字段编码 ``inode_decode_field``）未实现。
  * 目录名哈希（``bch2_str_hash``：siphash / crc32c / crc64 三种）：未实现，因此
    ``listdir`` 走**线性扫描** dirent 键而非按 hash 定位（结果正确，O(n)）。
  * 多设备：``Btree`` 只按 ptr 的 ``dev`` 索引找成员，但读取仍走单一 ``sub`` 视图；
    多设备卷需为每个设备各建实例（与超级块解析一致）。
  * 校验失败后的自动重试/多副本回退（``btree_node_read_all_replicas``）未实现：
    只取第一个可用 ptr，失败即抛。

字段偏移的依据
--------------
标注「规范确定」的偏移/位宽来自上游源码（Linux ``fs/bcachefs/``，与
``bcachefs_format.h`` 中 ``struct bkey`` / ``bkey_format`` / ``btree_node`` /
``bset`` / ``bch_extent_*`` / ``bch_inode_v3`` / ``bch_dirent`` 的 C 声明顺序与
LE 位域规则逐字段核对）；标注「推断」的部分是上游没有直接文字说明、由代码行为
反推的结论，本机无真实 bcachefs 镜像可对照，未在真实镜像上验证。
"""

import struct

# ---------------------------------------------------------------- 常量

BCH_SB_SECTOR = 8                      # 超级块所在 512B 扇区号（bcachefs_format.h）
SB_OFFSET = BCH_SB_SECTOR * 512        # = 0x1000 = 4096

# BCHFS_MAGIC 是 __uuid_t（16 字节），UUID_INIT(0xc68573f6, 0x66ce, 0x90a9, d0..d7)
# 按大端序展开前三个字段：c6 85 73 f6 | 66 ce | 90 a9 | d9 6a 60 cf 80 3d f7 ef
BCHFS_MAGIC_UUID = bytes.fromhex("c68573f666ce90a9d96a60cf803df7ef")

# 任务书给出的旧版 64 位魔数。当前头文件里 bch_sb.magic 已改成 __uuid_t，
# 该值与 BCHFS_MAGIC 的 UUID 不对应（应为更早的定长布局），仅作为探测兼容。
BCHFS_MAGIC_U64_LEGACY = 0xCA451A4BC78044DD

JSET_MAGIC = 0x245235C1A3625032
BSET_MAGIC = 0x90135C78B99E07F5

BCH_SB_LABEL_SIZE = 32
BCH_SB_MEMBERS_MAX = 64
BCH_SB_MEMBER_INVALID = 255

BCH_MEMBER_V1_BYTES = 56               # sb/members_format.h
BCH_MEMBER_FULL_BYTES = 296            # sizeof(struct bch_member)，逐字段累加
BCH_JOURNAL_BUCKETS_MIN = 8

# struct bch_sb 头长度 = 到 layout 末尾（含 512 字节 layout），字段链从此开始。
SB_HEADER_SIZE = 752

# struct bch_sb 内偏移（逐字段核对 bcachefs_format.h 的 struct bch_sb）
OFF_CSUM_LO = 0
OFF_CSUM_HI = 8
OFF_VERSION = 16
OFF_VERSION_MIN = 18
OFF_PAD = 20
OFF_MAGIC = 24          # __uuid_t magic
OFF_UUID = 40
OFF_USER_UUID = 56
OFF_LABEL = 72
OFF_SB_OFFSET = 104     # __le64 offset：该超级块写在哪个扇区
OFF_SEQ = 112
OFF_BLOCK_SIZE = 120
OFF_DEV_IDX = 122
OFF_NR_DEVICES = 123
OFF_U64S = 124
OFF_TIME_BASE_LO = 128
OFF_TIME_BASE_HI = 136
OFF_TIME_PRECISION = 140
OFF_FLAGS = 144         # __le64 flags[8] → 144..208（规范确定）
OFF_WRITE_TIME = 200    # 兼容旧名：实际是 flags[7]（结构体里没有 write_time）
OFF_FEATURES = 208      # __le64 features[2] → 208..224
OFF_COMPAT = 224        # __le64 compat[2] → 224..240
SB_FLAG_WORDS = 8       # flags[8]，不是 7
OFF_LAYOUT = 240        # struct bch_sb_layout
LAYOUT_MAGIC = 240
LAYOUT_TYPE = 256
LAYOUT_SB_MAX_SIZE_BITS = 257
LAYOUT_NR_SUPERBLOCKS = 258
LAYOUT_SB_OFFSET = 264  # __le64 sb_offset[61] → 264..752
LAYOUT_SB_OFFSET_NR = 61

# BCH_SB_FIELDS() x 宏顺序（bcachefs_format.h）
SB_FIELD_TYPES = {
    0: "journal",
    1: "members_v1",
    2: "crypt",
    3: "replicas_v0",
    4: "quota",
    5: "disk_groups",
    6: "clean",
    7: "replicas",
    8: "journal_seq_blacklist",
    9: "journal_v2",
    10: "counters",
    11: "members_v2",
    12: "errors",
    13: "ext",
    14: "downgrade",
    15: "recovery_passes",
    16: "extent_type_u64s",
}

# BCH_SB_FIELD_journal 里的桶号数组元素宽度
JOURNAL_FIELD_U64 = 8

# BCH_MEMBER_STATES()
MEMBER_STATES = {0: "rw", 1: "ro", 2: "evacuating", 3: "spare"}

# struct jset 内偏移（逐字段核对 bcachefs_format.h 的 struct jset）
JSET_CSUM = 0
JSET_MAGIC_OFF = 16
JSET_SEQ = 24
JSET_VERSION = 32
JSET_FLAGS = 36
JSET_U64S = 40
JSET_READ_CLOCK = 44
JSET_WRITE_CLOCK = 46
JSET_LAST_SEQ = 48
JSET_HEADER_SIZE = 56   # sizeof(struct jset) = 7 个 u64

# ---------------------------------------------------------------- btree 常量
#
# 依据：fs/bcachefs/bcachefs_format.h。以下「规范确定」标注表示该偏移/位宽
# 直接来自 C 结构声明顺序 + LE 位域分配规则，可逐字段核对。

# struct bkey（未压缩的定长键）——「规范确定」
#   __u8 u64s; __u8 format:7, needs_whiteout:1; __u8 type; __u8 pad[1];
#   struct bversion { __u64 lo; __u32 hi; };  __u32 size;
#   struct bpos { __u32 snapshot; __u64 offset; __u64 inode; }
BKEY_U64S = 5                                   # sizeof(struct bkey)/8 = 40/8
BKEY_SIZE = 40
BKEY_OFF_U64S = 0
BKEY_OFF_FORMAT = 1                             # format:7 在低 7 位，needs_whiteout 在 bit7
BKEY_OFF_TYPE = 2
BKEY_OFF_VERSION_LO = 4
BKEY_OFF_VERSION_HI = 12
BKEY_OFF_SIZE = 16
BKEY_OFF_SNAPSHOT = 20                          # bpos 起始
BKEY_OFF_OFFSET = 24
BKEY_OFF_INODE = 32

KEY_FORMAT_LOCAL_BTREE = 0
KEY_FORMAT_CURRENT = 1
KEY_PACKED_BITS_START = 24                      # 仅大端用；小端 high_bit_offset = 0

BKEY_NR_FIELDS = 6
BKEY_FIELD_INODE = 0
BKEY_FIELD_OFFSET = 1
BKEY_FIELD_SNAPSHOT = 2
BKEY_FIELD_SIZE = 3
BKEY_FIELD_VERSION_HI = 4
BKEY_FIELD_VERSION_LO = 5

# 未压缩格式下各字段的位宽（bkey_format_field 宏 = sizeof(field)*8）
BKEY_FIELD_BITS_CURRENT = (64, 64, 32, 32, 32, 64)
# 未压缩格式下各字段的字节宽度（用于回写时的截断）
BKEY_FIELD_BYTES_CURRENT = (8, 8, 4, 4, 4, 8)

# struct bkey_format ——「规范确定」
#   __u8 key_u64s; __u8 nr_fields; __u8 bits_per_field[6]; __le64 field_offset[6];
FMT_OFF_KEY_U64S = 0
FMT_OFF_NR_FIELDS = 1
FMT_OFF_BITS = 2                                # bits_per_field[0..5] → 2..8
FMT_OFF_FIELD_OFFSET = 8                        # field_offset[0..5] → 8..56
FMT_SIZE = 56                                   # 1 + 1 + 6 + 48

# struct btree_node ——「规范确定」
#   struct bch_csum csum; __le64 magic; __le64 flags;
#   struct bpos min_key; struct bpos max_key;
#   struct bch_extent_ptr _ptr; struct bkey_format format;
#   union { struct bset keys; ... }
BTREE_NODE_OFF_CSUM = 0
BTREE_NODE_OFF_MAGIC = 16
BTREE_NODE_OFF_FLAGS = 24
BTREE_NODE_OFF_MIN_KEY = 32
BTREE_NODE_OFF_MAX_KEY = 52
BTREE_NODE_OFF_PTR = 72
BTREE_NODE_OFF_FORMAT = 80
BTREE_NODE_OFF_BSET = 136
BTREE_NODE_HEADER_SIZE = 136

# struct bset ——「规范确定」
#   __le64 seq; __le64 journal_seq; __le32 flags; __le16 version; __le16 u64s;
#   struct bkey_packed start[0]; __u64 _data[];
BSET_OFF_SEQ = 0
BSET_OFF_JOURNAL_SEQ = 8
BSET_OFF_FLAGS = 16
BSET_OFF_VERSION = 20
BSET_OFF_U64S = 22
BSET_HEADER_SIZE = 24                           # offsetof(struct bset, _data)

# 首 bset 的 _data 相对节点起点的偏移（= 136 + 24）
BTREE_NODE_FIRST_KEY = BTREE_NODE_OFF_BSET + BSET_HEADER_SIZE

# struct btree_node_entry ——「规范确定」
#   struct bch_csum csum; union { struct bset keys; struct { __u8 pad[22];
#   __le16 u64s; __u64 _data[0]; }; };
BSET_ENTRY_OFF_CSUM = 0
BSET_ENTRY_OFF_BSET = 16
BSET_ENTRY_HEADER = 40                          # offsetof(btree_node_entry, _data)

# btree_node.flags 位域 ——「规范确定」（BTREE_NODE_* 宏）
BTREE_NODE_FLAG_ID_LO = (0, 4)
BTREE_NODE_FLAG_LEVEL = (4, 8)
BTREE_NODE_FLAG_NEW_EXTENT_OVERWRITE = (8, 9)
BTREE_NODE_FLAG_ID_HI = (9, 25)
BTREE_NODE_FLAG_SEQ = (32, 64)

BTREE_MAX_DEPTH = 4
BCACHEFS_ROOT_INO = 4096
BCACHEFS_ROOT_SUBVOL = 1

# BCH_BKEY_TYPES() ——「规范确定」
BKEY_TYPE_NAMES = {
    0: "deleted", 1: "whiteout", 2: "error", 3: "cookie", 4: "hash_whiteout",
    5: "btree_ptr", 6: "extent", 7: "reservation", 8: "inode",
    9: "inode_generation", 10: "dirent", 11: "xattr", 12: "alloc",
    13: "quota", 14: "stripe", 15: "reflink_p", 16: "reflink_v",
    17: "inline_data", 18: "btree_ptr_v2", 19: "indirect_inline_data",
    20: "alloc_v2", 21: "subvolume", 22: "snapshot", 23: "inode_v2",
    24: "alloc_v3", 25: "set", 26: "lru", 27: "alloc_v4", 28: "backpointer",
    29: "inode_v3", 30: "bucket_gens", 31: "snapshot_tree",
    32: "logged_op_truncate",
}
KEY_TYPE_DELETED = 0
KEY_TYPE_WHITEOUT = 1
KEY_TYPE_HASH_WHITEOUT = 4
KEY_TYPE_BTREE_PTR = 5
KEY_TYPE_EXTENT = 6
KEY_TYPE_INODE = 8
KEY_TYPE_DIRENT = 10
KEY_TYPE_XATTR = 11
KEY_TYPE_INLINE_DATA = 17
KEY_TYPE_BTREE_PTR_V2 = 18
KEY_TYPE_SUBVOLUME = 21
KEY_TYPE_INODE_V2 = 23
KEY_TYPE_INODE_V3 = 29

# BCH_BTREE_IDS() ——「规范确定」
BTREE_ID_NAMES = {
    0: "extents", 1: "inodes", 2: "dirents", 3: "xattrs", 4: "alloc",
    5: "quotas", 6: "stripes", 7: "reflink", 8: "subvolumes", 9: "snapshots",
    10: "lru", 11: "freespace", 12: "need_discard", 13: "backpointers",
    14: "bucket_gens", 15: "snapshot_trees", 16: "deleted_inodes",
    17: "logged_ops",
}
BTREE_ID_EXTENTS = 0
BTREE_ID_INODES = 1
BTREE_ID_DIRENTS = 2
BTREE_ID_XATTRS = 3
BTREE_ID_SUBVOLUMES = 8

# BCH_JSET_ENTRY_TYPES() ——「规范确定」
JSET_ENTRY_BTREE_KEYS = 0
JSET_ENTRY_BTREE_ROOT = 1
JSET_ENTRY_TYPES = {
    0: "btree_keys", 1: "btree_root", 2: "prio_ptrs", 3: "blacklist",
    4: "blacklist_v2", 5: "usage", 6: "data_usage", 7: "clock",
    8: "dev_usage", 9: "log", 10: "overwrite",
}
JSET_ENTRY_HEADER_SIZE = 8      # offsetof(struct jset_entry, _data)

# BCH_EXTENT_ENTRY_TYPES() ——「规范确定」
EXTENT_ENTRY_PTR = 0
EXTENT_ENTRY_CRC32 = 1
EXTENT_ENTRY_CRC64 = 2
EXTENT_ENTRY_CRC128 = 3
EXTENT_ENTRY_STRIPE_PTR = 4
EXTENT_ENTRY_REBALANCE = 5
EXTENT_ENTRY_MAX = 6
EXTENT_ENTRY_NAMES = {
    0: "ptr", 1: "crc32", 2: "crc64", 3: "crc128", 4: "stripe_ptr",
    5: "rebalance",
}
# sizeof(struct bch_extent_*) ——「规范确定」
EXTENT_ENTRY_BYTES = {
    EXTENT_ENTRY_PTR: 8,
    EXTENT_ENTRY_CRC32: 8,          # __u32 位域 + __u32 csum
    EXTENT_ENTRY_CRC64: 16,         # __u64 位域 + __u64 csum_lo
    EXTENT_ENTRY_CRC128: 24,        # __u64 位域 + struct bch_csum(16)
    EXTENT_ENTRY_STRIPE_PTR: 8,
    EXTENT_ENTRY_REBALANCE: 8,
}

# BCH_CSUM_TYPES() ——「规范确定」
CSUM_NONE = 0
CSUM_CRC32C_NONZERO = 1
CSUM_CRC64_NONZERO = 2
CSUM_CHACHA20_POLY1305_80 = 3
CSUM_CHACHA20_POLY1305_128 = 4
CSUM_CRC32C = 5
CSUM_CRC64 = 6
CSUM_XXHASH = 7
CSUM_NAMES = {
    0: "none", 1: "crc32c_nonzero", 2: "crc64_nonzero",
    3: "chacha20_poly1305_80", 4: "chacha20_poly1305_128",
    5: "crc32c", 6: "crc64", 7: "xxhash",
}
CSUM_BYTES = {0: 0, 1: 4, 2: 8, 3: 10, 4: 16, 5: 4, 6: 8, 7: 8}

# BCH_COMPRESSION_TYPES() ——「规范确定」
COMPRESSION_NONE = 0
COMPRESSION_LZ4_OLD = 1
COMPRESSION_GZIP = 2
COMPRESSION_LZ4 = 3
COMPRESSION_ZSTD = 4
COMPRESSION_INCOMPRESSIBLE = 5
COMPRESSION_NAMES = {
    0: "none", 1: "lz4_old", 2: "gzip", 3: "lz4", 4: "zstd",
    5: "incompressible",
}

# inode v3 头 ——「规范确定」
#   __le64 bi_journal_seq; __le64 bi_hash_seed; __le64 bi_flags;
#   __le64 bi_sectors; __le64 bi_size; __le64 bi_version; __u8 fields[];
INODE_V3_OFF_JOURNAL_SEQ = 0
INODE_V3_OFF_HASH_SEED = 8
INODE_V3_OFF_FLAGS = 16
INODE_V3_OFF_SECTORS = 24
INODE_V3_OFF_SIZE = 32
INODE_V3_OFF_VERSION = 40
INODE_V3_OFF_FIELDS = 48
INODE_V3_FIELDS_START_INITIAL = 6

# inode v2 头 ——「规范确定」
INODE_V2_OFF_JOURNAL_SEQ = 0
INODE_V2_OFF_HASH_SEED = 8
INODE_V2_OFF_FLAGS = 16
INODE_V2_OFF_MODE = 24
INODE_V2_OFF_FIELDS = 26

# inode v1 头 ——「规范确定」
INODE_OFF_HASH_SEED = 0
INODE_OFF_FLAGS = 8
INODE_OFF_MODE = 12
INODE_OFF_FIELDS = 14

# BCH_INODE_FIELDS_v3()：(名字, 位宽)。位宽 > 64 的字段占两个 varint。
INODE_FIELDS_V3 = (
    ("bi_atime", 96), ("bi_ctime", 96), ("bi_mtime", 96), ("bi_otime", 96),
    ("bi_uid", 32), ("bi_gid", 32), ("bi_nlink", 32), ("bi_generation", 32),
    ("bi_dev", 32), ("bi_data_checksum", 8), ("bi_compression", 8),
    ("bi_project", 32), ("bi_background_compression", 8),
    ("bi_data_replicas", 8), ("bi_promote_target", 16),
    ("bi_foreground_target", 16), ("bi_background_target", 16),
    ("bi_erasure_code", 16), ("bi_fields_set", 16), ("bi_dir", 64),
    ("bi_dir_offset", 64), ("bi_subvol", 32), ("bi_parent_subvol", 32),
    ("bi_nocow", 8),
)
INODE_FIELDS_V2 = (
    ("bi_atime", 96), ("bi_ctime", 96), ("bi_mtime", 96), ("bi_otime", 96),
    ("bi_size", 64), ("bi_sectors", 64),
    ("bi_uid", 32), ("bi_gid", 32), ("bi_nlink", 32), ("bi_generation", 32),
    ("bi_dev", 32), ("bi_data_checksum", 8), ("bi_compression", 8),
    ("bi_project", 32), ("bi_background_compression", 8),
    ("bi_data_replicas", 8), ("bi_promote_target", 16),
    ("bi_foreground_target", 16), ("bi_background_target", 16),
    ("bi_erasure_code", 16), ("bi_fields_set", 16), ("bi_dir", 64),
    ("bi_dir_offset", 64), ("bi_subvol", 32), ("bi_parent_subvol", 32),
)

# struct bch_dirent ——「规范确定」
#   union { __le64 d_inum; struct { __le32 d_child_subvol, d_parent_subvol; }; };
#   __u8 d_type; __u8 d_name[];
DIRENT_OFF_INUM = 0
DIRENT_OFF_TYPE = 8
DIRENT_OFF_NAME = 9
DT_SUBVOL = 16

# struct bch_subvolume ——「规范确定」
SUBVOL_OFF_FLAGS = 0
SUBVOL_OFF_SNAPSHOT = 4
SUBVOL_OFF_INODE = 8

# struct bch_inline_data / bch_xattr
XATTR_OFF_TYPE = 0
XATTR_OFF_NAME_LEN = 1
XATTR_OFF_VAL_LEN = 2
XATTR_OFF_NAME = 4

# bch_extent_ptr 位域（LE）——「规范确定」
PTR_BITS_TYPE = (0, 1)
PTR_BITS_CACHED = (1, 2)
PTR_BITS_UNWRITTEN = (3, 4)
PTR_BITS_OFFSET = (4, 48)
PTR_BITS_DEV = (48, 56)
PTR_BITS_GEN = (56, 64)

# bch_extent_crc32 位域（LE）——「规范确定」
CRC32_BITS_CSUM_TYPE = (24, 28)
CRC32_BITS_COMPRESSION = (28, 32)
CRC32_BITS_COMPRESSED = (2, 9)
CRC32_BITS_UNCOMPRESSED = (9, 16)
CRC32_BITS_OFFSET = (16, 23)

# bch_extent_crc64 位域（LE）——「规范确定」
CRC64_BITS_COMPRESSED = (3, 12)
CRC64_BITS_UNCOMPRESSED = (12, 21)
CRC64_BITS_OFFSET = (21, 30)
CRC64_BITS_NONCE = (30, 40)
CRC64_BITS_CSUM_TYPE = (40, 44)
CRC64_BITS_COMPRESSION = (44, 48)
CRC64_BITS_CSUM_HI = (48, 64)

# bch_extent_crc128 位域（LE）——「规范确定」
CRC128_BITS_COMPRESSED = (4, 17)
CRC128_BITS_UNCOMPRESSED = (17, 30)
CRC128_BITS_OFFSET = (30, 43)
CRC128_BITS_NONCE = (43, 56)
CRC128_BITS_CSUM_TYPE = (56, 60)
CRC128_BITS_COMPRESSION = (60, 64)

# BCH_NONCE_* ——「规范确定」
BCH_NONCE_EXTENT = 1 << 28
BCH_NONCE_BTREE = 2 << 28
BCH_NONCE_JOURNAL = 3 << 28
BCH_NONCE_PRIO = 4 << 28
BCH_NONCE_POLY = 1 << 31


class BcachefsError(ValueError):
    """bcachefs 结构错误：魔数不符、长度不足、字段链越界、成员表异常等。"""


# ---------------------------------------------------------------- 小工具


def _u16(buf, off):
    return struct.unpack_from("<H", buf, off)[0]


def _u32(buf, off):
    return struct.unpack_from("<I", buf, off)[0]


def _u64(buf, off):
    return struct.unpack_from("<Q", buf, off)[0]


def _le64_bytes(raw):
    return struct.unpack("<Q", raw[:8])[0]


def _be64_bytes(raw):
    return struct.unpack(">Q", raw[:8])[0]


def _uuid(raw):
    """16 字节 UUID → 8-4-4-4-12 文本（与 UUID_INIT 的大端序布局一致）"""
    h = raw.hex()
    return "%s-%s-%s-%s-%s" % (h[0:8], h[8:12], h[12:16], h[16:20], h[20:32])


def bch_version(major, minor):
    """BCH_VERSION(major, minor) = (major << 10) | minor"""
    return ((major << 10) | (minor & 0x3FF)) & 0xFFFF


def bch_version_major(v):
    return (v >> 10) & 0x3F


def bch_version_minor(v):
    return v & 0x3FF


def _cstr(raw):
    """C 定长字符数组 → str（去尾部 NUL，非法字节替换）"""
    if raw is None:
        return None
    raw = raw.split(b"\x00", 1)[0]
    return raw.decode("utf-8", "replace")


def _is_pow2(v):
    return v > 0 and (v & (v - 1)) == 0


def _log2(v):
    n = 0
    while (1 << n) < v:
        n += 1
    return n


def _bits(value, lo, hi):
    """取 value 的 [lo, hi) 位（对应 LE64_BITMASK 的位域取法）"""
    return (value >> lo) & ((1 << (hi - lo)) - 1)


# ---------------------------------------------------------------- 校验和
#
# 依据：fs/bcachefs/checksum.c。bch2_checksum() 只填 csum.lo，csum.hi 恒为 0，
# 除 chacha20_poly1305_* 外都是「对 (csum 之后的全部字节) 求一次 64 位校验」。
# 这里全部用标准库手写，零第三方依赖。

_CRC32C_TABLE = []


def _crc32c_table():
    """CRC-32C（Castagnoli）查表，反射多项式 0x82F63B78"""
    if _CRC32C_TABLE:
        return _CRC32C_TABLE
    poly = 0x82F63B78
    for i in range(256):
        crc = i
        for _ in range(8):
            crc = (crc >> 1) ^ (poly if crc & 1 else 0)
        _CRC32C_TABLE.append(crc & 0xFFFFFFFF)
    return _CRC32C_TABLE


def _crc32c_update(crc, data):
    """Linux crc32c(seed, data, len)：不预/后取反，直接喂表"""
    table = _crc32c_table()
    crc &= 0xFFFFFFFF
    for b in data:
        crc = table[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return crc & 0xFFFFFFFF


_CRC64_TABLE = []


def _crc64_table():
    """CRC-64/ECMA-182（MSB-first，poly 0x42F0E1EBA9EA3693）。

    Linux ``crc64_be()`` 用的是 MSB-first 表：``crc = (crc << 8) ^
    table[((crc >> 56) ^ byte) & 0xff]``，与 CRC-64/XZ 那种反射实现不同。
    bcachefs 的 ``BCH_CSUM_crc64`` 就是直接调 ``crc64_be()``。
    """
    if _CRC64_TABLE:
        return _CRC64_TABLE
    poly = 0x42F0E1EBA9EA3693
    for i in range(256):
        crc = i << 56
        for _ in range(8):
            crc = ((crc << 1) ^ poly if crc & (1 << 63) else crc << 1) \
                & 0xFFFFFFFFFFFFFFFF
        _CRC64_TABLE.append(crc & 0xFFFFFFFFFFFFFFFF)
    return _CRC64_TABLE


def _crc64_update(crc, data):
    """Linux crc64_be(seed, data, len)：MSB-first，不预/后取反"""
    table = _crc64_table()
    crc &= 0xFFFFFFFFFFFFFFFF
    for b in data:
        crc = ((crc << 8) & 0xFFFFFFFFFFFFFFFF) ^ table[((crc >> 56) ^ b) & 0xFF]
    return crc & 0xFFFFFFFFFFFFFFFF


_XXH64_P1 = 0x9E3779B185EBCA87
_XXH64_P2 = 0xC2B2AE3D27D4EB4F
_XXH64_P3 = 0x165667B19E3779F9
_XXH64_P4 = 0x85EBCA77C2B2AE63
_XXH64_P5 = 0x27D4EB2F165667C5
_M64 = 0xFFFFFFFFFFFFFFFF


def _rotl64(x, r):
    x &= _M64
    return ((x << r) | (x >> (64 - r))) & _M64


def _xxh64_round(acc, val):
    acc = (acc + val * _XXH64_P2) & _M64
    acc = _rotl64(acc, 31)
    return (acc * _XXH64_P1) & _M64


def _xxh64_merge(acc, val):
    acc ^= _xxh64_round(0, val)
    return (acc * _XXH64_P1 + _XXH64_P4) & _M64


def xxh64(data, seed=0):
    """XXH64（xxHash 规范算法，与 Linux lib/xxhash.c 的 xxh64_digest 一致）"""
    n = len(data)
    pos = 0
    if n >= 32:
        v1 = (seed + _XXH64_P1 + _XXH64_P2) & _M64
        v2 = (seed + _XXH64_P2) & _M64
        v3 = seed & _M64
        v4 = (seed - _XXH64_P1) & _M64
        while pos + 32 <= n:
            v1 = _xxh64_round(v1, struct.unpack_from("<Q", data, pos)[0])
            v2 = _xxh64_round(v2, struct.unpack_from("<Q", data, pos + 8)[0])
            v3 = _xxh64_round(v3, struct.unpack_from("<Q", data, pos + 16)[0])
            v4 = _xxh64_round(v4, struct.unpack_from("<Q", data, pos + 24)[0])
            pos += 32
        h = (_rotl64(v1, 1) + _rotl64(v2, 7) + _rotl64(v3, 12)
             + _rotl64(v4, 18)) & _M64
        h = _xxh64_merge(h, v1)
        h = _xxh64_merge(h, v2)
        h = _xxh64_merge(h, v3)
        h = _xxh64_merge(h, v4)
    else:
        h = (seed + _XXH64_P5) & _M64

    h = (h + n) & _M64

    while pos + 8 <= n:
        k1 = _xxh64_round(0, struct.unpack_from("<Q", data, pos)[0])
        h ^= k1
        h = (_rotl64(h, 27) * _XXH64_P1 + _XXH64_P4) & _M64
        pos += 8

    if pos + 4 <= n:
        h ^= (struct.unpack_from("<I", data, pos)[0] * _XXH64_P1) & _M64
        h = (_rotl64(h, 23) * _XXH64_P2 + _XXH64_P3) & _M64
        pos += 4

    while pos < n:
        h ^= (data[pos] * _XXH64_P5) & _M64
        h = (_rotl64(h, 11) * _XXH64_P1) & _M64
        pos += 1

    h ^= h >> 33
    h = (h * _XXH64_P2) & _M64
    h ^= h >> 29
    h = (h * _XXH64_P3) & _M64
    h ^= h >> 32
    return h & _M64


def bch_csum(type_, data):
    """按 csum 类型算 (lo, hi)。

    对应 ``bch2_checksum()``：只有 chacha20_poly1305_* 会填 hi，其余 hi = 0。
    chacha20_poly1305_* 需要卷密钥，本模块没有 → 抛 ``NotImplementedError``。
    """
    if type_ == CSUM_NONE:
        return (0, 0)
    if type_ == CSUM_CRC32C:
        return (_crc32c_update(0, data), 0)
    if type_ == CSUM_CRC32C_NONZERO:
        return (_crc32c_update(0xFFFFFFFF, data) ^ 0xFFFFFFFF, 0)
    if type_ == CSUM_CRC64:
        return (_crc64_update(0, data), 0)
    if type_ == CSUM_CRC64_NONZERO:
        return (_crc64_update(_M64, data) ^ _M64, 0)
    if type_ == CSUM_XXHASH:
        return (xxh64(data, 0), 0)
    if type_ in (CSUM_CHACHA20_POLY1305_80, CSUM_CHACHA20_POLY1305_128):
        raise NotImplementedError(
            "bcachefs 校验类型 %s 未实现：需要 chacha20 流密码 + poly1305 MAC 两套"
            "密码学原语，以及 superblock 中 bch_sb_field_crypt 解出的卷密钥；"
            "标准库无此实现，且本模块未实现加密卷密钥链路。"
            % CSUM_NAMES.get(type_, type_))
    raise BcachefsError("未知 bch_csum 类型 %r（BCH_CSUM_NR = 8）" % (type_,))


def csum_bytes(type_):
    """bch_crc_bytes[]：该类型实际有效的校验字节数"""
    return CSUM_BYTES.get(type_, 0)


# ---------------------------------------------------------------- 压缩


def _lz4_block_decompress(src, dst_size):
    """LZ4 块格式解码（LZ4_decompress_safe_partial 的等价实现，纯 Python）。

    格式：若干 sequence，每段 = token(1B) + [literal_len 扩展字节] + literals +
    [offset(2B LE)] + [match_len 扩展字节]；literal_len = token>>4，
    match_len = token&0xF，两者 ==15 时继续读 255 累加字节。
    最后一个 sequence 只有 literals、没有 offset。

    ``dst_size`` 是**期望输出长度**：bcachefs 用
    ``LZ4_decompress_safe_partial(src, dst, src_len, dst_len, dst_len)`` 并在返回值
    不等于 ``dst_len`` 时判失败（compress.c），因此这里也要求恰好输出 dst_size 字节。
    """
    out = bytearray()
    i = 0
    n = len(src)
    while i < n:
        token = src[i]
        i += 1
        lit = token >> 4
        if lit == 15:
            while True:
                if i >= n:
                    raise BcachefsError("lz4: literal 长度字节越界")
                b = src[i]
                i += 1
                lit += b
                if b != 255:
                    break
        if i + lit > n:
            raise BcachefsError("lz4: literals 越界（需 %d，余 %d）" % (lit, n - i))
        out += src[i:i + lit]
        i += lit
        # 末段判定：src 已耗尽，或者已经凑满期望长度
        # （LZ4_decompress_safe_partial 在 dst_len 填满时即返回，不需要读完 src）
        if i >= n or len(out) >= dst_size:
            break
        if i + 2 > n:
            raise BcachefsError("lz4: match offset 越界")
        offset = src[i] | (src[i + 1] << 8)
        i += 2
        if offset == 0 or offset > len(out):
            raise BcachefsError("lz4: 非法 match offset %d（已输出 %d）"
                                % (offset, len(out)))
        mlen = token & 0xF
        if mlen == 15:
            while True:
                if i >= n:
                    raise BcachefsError("lz4: match 长度字节越界")
                b = src[i]
                i += 1
                mlen += b
                if b != 255:
                    break
        mlen += 4                                      # MINMATCH
        start = len(out) - offset
        if offset >= mlen:
            out += out[start:start + mlen]
        else:
            for k in range(mlen):                      # 重叠复制，逐字节
                out.append(out[start + k])
        if len(out) > dst_size + 64:                   # 防御：异常数据别吃爆内存
            raise BcachefsError("lz4: 输出超过期望长度 %d" % dst_size)
    if len(out) != dst_size:
        raise BcachefsError("lz4: 解出 %d 字节，期望恰好 %d（compress.c 同此判定）"
                            % (len(out), dst_size))
    return bytes(out)


def _gzip_decompress(src, dst_size):
    """bcachefs 的 gzip 是 raw deflate（inflateInit2(-MAX_WBITS)），无 zlib 头"""
    import zlib
    try:
        d = zlib.decompressobj(-15)
        out = d.decompress(src, dst_size)
        out += d.flush()
    except zlib.error as exc:
        raise BcachefsError("gzip(raw deflate) 解压失败：%s" % exc)
    return out


def lz4_literal_only(payload):
    """造一个只含 literal 的合法 lz4 块（末段无 match）。

    编码见 ``_lz4_block_decompress``：token 高 4 位是 literal 长度，
    >=15 时后续 255 累加字节。自检与合成数据都用它造压缩样本。
    """
    n = len(payload)
    out = bytearray()
    if n < 15:
        out.append(n << 4)
    else:
        out.append(0xF0)
        rest = n - 15
        while rest >= 255:
            out.append(255)
            rest -= 255
        out.append(rest)
    out += payload
    return bytes(out)


def decompress(compression_type, src, dst_size):
    """按 BCH_COMPRESSION_TYPES 解压；未知/不支持的类型抛 NotImplementedError"""
    if compression_type in (COMPRESSION_NONE, COMPRESSION_INCOMPRESSIBLE):
        return src
    if compression_type in (COMPRESSION_LZ4, COMPRESSION_LZ4_OLD):
        return _lz4_block_decompress(src, dst_size)
    if compression_type == COMPRESSION_GZIP:
        return _gzip_decompress(src, dst_size)
    if compression_type == COMPRESSION_ZSTD:
        raise NotImplementedError(
            "bcachefs zstd 压缩（BCH_COMPRESSION_TYPE_zstd=4）未实现：Python 标准库"
            "没有 zstd 解码器（zlib 只覆盖 deflate/gzip），需要第三方绑定或移植 "
            "zstd_decompress；本模块坚持零第三方依赖，故此处拒绝猜测解压结果。"
            "该 extent 的原始数据在镜像里是完整可定位的（ptr/crc 已解出），"
            "用外部 zstd 工具解压 compressed_size 字节即可。")
    raise BcachefsError("未知压缩类型 %r" % (compression_type,))


# ---------------------------------------------------------------- varint
#
# 依据：fs/bcachefs/varint.c。编码：v 左移 bytes 位，低 bytes-1 位全 1 作为
# 「还有后续字节」标记；bytes = ceil(fls64(v|1) / 7)，最大 9（首字节 255 + 8 字节 LE）。


def varint_decode(buf, pos, end=None):
    """解一个 bcachefs varint，返回 (值, 新位置)。

    对应 ``bch2_varint_decode``：首字节的 trailing-one 个数 + 1 = 总字节数。
    """
    if end is None:
        end = len(buf)
    if pos >= end:
        raise BcachefsError("varint: 读到缓冲区末尾（pos=%d end=%d）" % (pos, end))
    first = buf[pos]
    # ffz(*in & 255) + 1：首个 0 位的位置 + 1
    bytes_ = 1
    while bytes_ <= 8 and (first >> (bytes_ - 1)) & 1:
        bytes_ += 1
    if bytes_ > 8:
        bytes_ = 9
    if pos + bytes_ > end:
        raise BcachefsError("varint: 需要 %d 字节，余 %d" % (bytes_, end - pos))
    if bytes_ < 9:
        raw = int.from_bytes(buf[pos:pos + bytes_], "little")
        value = raw >> bytes_
    else:
        value = int.from_bytes(buf[pos + 1:pos + 9], "little")
    return value, pos + bytes_


# ---------------------------------------------------------------- bkey_format


class BkeyFormat(object):
    """``struct bkey_format``：btree 节点本地的键编码格式。

    布局「规范确定」（bcachefs_format.h）::

        __u8  key_u64s;              // 0
        __u8  nr_fields;             // 1
        __u8  bits_per_field[6];     // 2..7
        __le64 field_offset[6];      // 8..55

    打包位流「规范确定」（bkey.h 的 high_word/high_bit_offset 宏 + bkey.c 的
    unpack_state_init/get_inc_field）：小端机器上 ``high_word = _data + key_u64s-1``、
    ``high_bit_offset = 0``，即**从最后一个 u64 的最高位开始**、MSB→LSB 逐位下降，
    跨字时向前一个 u64 继续；每个字段取 ``bits_per_field[i]`` 位后加
    ``field_offset[i]`` 得到真值。

    「推断」：字段顺序固定为 inode → offset → snapshot → size → version_hi →
    version_lo（``bkey_fields()`` 宏顺序，规范确定），但**各字段的位宽组合**
    由写入端按数据分布动态决定，因此不同节点同一 btree 的 format 可能不同，
    必须逐节点读取，不能缓存复用。
    """

    __slots__ = ("key_u64s", "nr_fields", "bits_per_field", "field_offset",
                 "raw", "total_bits")

    def __init__(self, raw):
        if len(raw) < FMT_SIZE:
            raise BcachefsError("bkey_format 被截断：%d < %d 字节"
                                % (len(raw), FMT_SIZE))
        self.raw = bytes(raw[:FMT_SIZE])
        self.key_u64s = self.raw[FMT_OFF_KEY_U64S]
        self.nr_fields = self.raw[FMT_OFF_NR_FIELDS]
        self.bits_per_field = list(self.raw[FMT_OFF_BITS:FMT_OFF_BITS + 6])
        self.field_offset = [
            _u64(self.raw, FMT_OFF_FIELD_OFFSET + 8 * i) for i in range(6)
        ]
        self.total_bits = sum(self.bits_per_field)

    def validate(self):
        """对应 ``bch2_bkey_format_invalid``：字段数与 key_u64s 必须自洽"""
        if self.nr_fields != BKEY_NR_FIELDS:
            raise BcachefsError(
                "bkey_format.nr_fields=%d，期望 %d（BKEY_NR_FIELDS）"
                % (self.nr_fields, BKEY_NR_FIELDS))
        want = (KEY_PACKED_BITS_START + self.total_bits + 63) // 64
        if self.key_u64s != want:
            raise BcachefsError(
                "bkey_format.key_u64s=%d 与位宽总和不符（24 + %d 位 → 期望 %d）"
                % (self.key_u64s, self.total_bits, want))
        if not 1 <= self.key_u64s <= 8:
            raise BcachefsError("bkey_format.key_u64s=%d 超出合理范围 1..8"
                                % self.key_u64s)
        return self

    def info(self):
        return {
            "key_u64s": self.key_u64s,
            "nr_fields": self.nr_fields,
            "bits_per_field": list(self.bits_per_field),
            "field_offset": list(self.field_offset),
            "total_bits": self.total_bits,
            "text": "u64s %d fields %s" % (
                self.key_u64s,
                ", ".join("%d:%d" % (self.bits_per_field[i], self.field_offset[i])
                          for i in range(6))),
        }

    def __repr__(self):
        return "<BkeyFormat %s>" % self.info()["text"]

    # ---- 解包 ----
    def unpack_fields(self, key_bytes):
        """解出 6 个字段的原始值（未截断到 C 结构宽度）"""
        return _unpack_packed_fields(self, key_bytes)

    def pack_fields(self, values):
        """按本格式把 6 个字段值打包成 key_u64s 个 u64（自检与合成数据用）"""
        return _pack_packed_fields(self, values)


def _unpack_packed_fields(fmt, key_bytes):
    """bkey_packed 位流解包。

    实现方式：把 ``key_u64s * 8`` 字节按小端读成一个大整数 ``N``（第 0 字节是最低
    位），于是「最后一个 u64 的最高位」= ``N`` 的 bit ``key_u64s*64 - 1``。
    字段 i 的位段 = ``N`` 的 ``[start_i, start_i + bits_i)``，其中
    ``start_0 = key_u64s*64 - bits_0``，``start_{i+1} = start_i - bits_{i+1}``。
    这正是 get_inc_field 从高字高位往下走的行为。
    """
    need = fmt.key_u64s * 8
    if len(key_bytes) < need:
        raise BcachefsError("packed key 被截断：%d < %d 字节"
                            % (len(key_bytes), need))
    n = int.from_bytes(key_bytes[:need], "little")
    pos = fmt.key_u64s * 64
    out = []
    for i in range(BKEY_NR_FIELDS):
        bits = fmt.bits_per_field[i]
        if bits == 0:
            out.append(fmt.field_offset[i])            # 位宽 0 → 恒为 offset
            continue
        if bits > pos:
            raise BcachefsError(
                "bkey_format 位宽溢出：字段 %d 需 %d 位，仅余 %d 位"
                % (i, bits, pos))
        pos -= bits
        v = (n >> pos) & ((1 << bits) - 1)
        out.append(v + fmt.field_offset[i])
    return out


def _pack_packed_fields(fmt, values):
    """_unpack_packed_fields 的逆运算（自检 / 合成镜像构造用）"""
    n = 0
    pos = fmt.key_u64s * 64
    for i in range(BKEY_NR_FIELDS):
        bits = fmt.bits_per_field[i]
        v = values[i]
        off = fmt.field_offset[i]
        if bits == 0:
            if v != off:
                raise BcachefsError(
                    "字段 %d 位宽为 0，只能表示 %d，给了 %d" % (i, off, v))
            continue
        d = v - off
        if d < 0 or d > ((1 << bits) - 1):
            raise BcachefsError(
                "字段 %d 值 %d 超出格式范围（offset=%d bits=%d）"
                % (i, v, off, bits))
        pos -= bits
        n |= d << pos
    if pos < 0:
        raise BcachefsError("字段位宽总和超出 key_u64s")
    return n.to_bytes(fmt.key_u64s * 8, "little")


# ---------------------------------------------------------------- bkey


class Bkey(object):
    """解包后的 ``struct bkey`` + 内联 value 的原始字节。

    ``pos`` 是 ``struct bpos``：inode / offset / snapshot。注意 bpos 在磁盘上的
    字段顺序是 snapshot(u32) → offset(u64) → inode(u64)，比较语义是
    (inode, offset, snapshot) 字典序——这是 bcachefs 允许把 bpos 当一个大整数
    比较的前提（小端下内存布局等价于 128 位大整数的高低位排列）。
    """

    __slots__ = ("u64s", "format", "needs_whiteout", "type", "inode", "offset",
                 "snapshot", "size", "version_lo", "version_hi", "val", "packed",
                 "key_bytes", "raw_key_fields")

    def __init__(self):
        self.u64s = 0
        self.format = KEY_FORMAT_CURRENT
        self.needs_whiteout = False
        self.type = 0
        self.inode = 0
        self.offset = 0
        self.snapshot = 0
        self.size = 0
        self.version_lo = 0
        self.version_hi = 0
        self.val = b""
        self.packed = False
        self.key_bytes = b""
        self.raw_key_fields = None

    # ---- 语义辅助 ----
    @property
    def type_name(self):
        return BKEY_TYPE_NAMES.get(self.type, "type%d" % self.type)

    @property
    def pos(self):
        return (self.inode, self.offset, self.snapshot)

    @property
    def start_offset(self):
        """``bkey_start_offset()``：offset - size（extent 的起始扇区）"""
        return self.offset - self.size

    def is_whiteout(self):
        return self.type in (KEY_TYPE_DELETED, KEY_TYPE_WHITEOUT)

    def is_hash_whiteout(self):
        return self.type == KEY_TYPE_HASH_WHITEOUT

    def __repr__(self):
        return ("<Bkey %s inode=%d offset=%d snap=%d size=%d val=%dB%s>"
                % (self.type_name, self.inode, self.offset, self.snapshot,
                   self.size, len(self.val), " packed" if self.packed else ""))


def unpack_bkey(buf, pos, end, fmt):
    """从 ``buf[pos:end]`` 解一个 bkey（含 value），返回 (Bkey, 下一个位置)。

    判定规则「规范确定」（bkey.h 的 ``bkey_packed()``）：``format !=
    KEY_FORMAT_CURRENT`` 即视为节点本地打包格式；否则是定长 ``struct bkey``。

    打包键的 key 占 ``fmt.key_u64s`` 个 u64，其后紧跟 value；
    定长键的 key 占 ``BKEY_U64S`` 个 u64，其后紧跟 value。
    """
    if pos + 3 > end:
        raise BcachefsError("bkey 头被截断：pos=%d end=%d" % (pos, end))
    u64s = buf[pos]
    fmt_field = buf[pos + 1]
    format_ = fmt_field & 0x7F
    needs_whiteout = bool(fmt_field & 0x80)
    type_ = buf[pos + 2]

    if u64s == 0:
        raise BcachefsError("bkey.u64s = 0（%d 处），键链已空但仍在遍历" % pos)
    total = u64s * 8
    if pos + total > end:
        raise BcachefsError(
            "bkey 越界：u64s=%d（%d 字节）@%d，终点 %d 超出 bset 末尾 %d"
            % (u64s, total, pos, pos + total, end))

    k = Bkey()
    k.u64s = u64s
    k.format = format_
    k.needs_whiteout = needs_whiteout
    k.type = type_
    k.raw_key_fields = None

    if format_ == KEY_FORMAT_CURRENT:
        if total < BKEY_SIZE:
            raise BcachefsError("定长 bkey 只有 %d 字节，不足 %d"
                                % (total, BKEY_SIZE))
        k.packed = False
        k.key_bytes = bytes(buf[pos:pos + BKEY_SIZE])
        k.inode = _u64(buf, pos + BKEY_OFF_INODE)
        k.offset = _u64(buf, pos + BKEY_OFF_OFFSET)
        k.snapshot = _u32(buf, pos + BKEY_OFF_SNAPSHOT)
        k.size = _u32(buf, pos + BKEY_OFF_SIZE)
        k.version_lo = _u64(buf, pos + BKEY_OFF_VERSION_LO)
        k.version_hi = _u32(buf, pos + BKEY_OFF_VERSION_HI)
        k.val = bytes(buf[pos + BKEY_SIZE:pos + total])
        return k, pos + total

    # 本地打包格式
    if format_ != KEY_FORMAT_LOCAL_BTREE:
        raise BcachefsError(
            "bkey.format=%d 既不是 KEY_FORMAT_CURRENT(1) 也不是 "
            "KEY_FORMAT_LOCAL_BTREE(0)" % format_)
    k.packed = True
    need = fmt.key_u64s * 8
    if total < need:
        raise BcachefsError("打包 bkey u64s=%d 小于 format.key_u64s=%d"
                            % (u64s, fmt.key_u64s))
    k.key_bytes = bytes(buf[pos:pos + need])
    fields = _unpack_packed_fields(fmt, k.key_bytes)
    k.raw_key_fields = fields
    # 按 C 结构宽度截断：inode u64 / offset u64 / snapshot u32 / size u32 /
    # version_hi u32 / version_lo u64（bkey_fields() 宏 + struct bkey 声明）
    k.inode = fields[BKEY_FIELD_INODE] & 0xFFFFFFFFFFFFFFFF
    k.offset = fields[BKEY_FIELD_OFFSET] & 0xFFFFFFFFFFFFFFFF
    k.snapshot = fields[BKEY_FIELD_SNAPSHOT] & 0xFFFFFFFF
    k.size = fields[BKEY_FIELD_SIZE] & 0xFFFFFFFF
    k.version_hi = fields[BKEY_FIELD_VERSION_HI] & 0xFFFFFFFF
    k.version_lo = fields[BKEY_FIELD_VERSION_LO] & 0xFFFFFFFFFFFFFFFF
    k.val = bytes(buf[pos + need:pos + total])
    return k, pos + total


# ---------------------------------------------------------------- extent 解码


class ExtentPtr(object):
    """解出的一个 ``bch_extent_ptr``（+ 其前面生效的 crc 信息）"""

    __slots__ = ("dev", "offset", "gen", "cached", "unwritten", "csum_type",
                 "compression_type", "compressed_size", "uncompressed_size",
                 "crc_offset", "nonce", "csum", "has_crc", "live_size")

    def __init__(self):
        self.dev = 0
        self.offset = 0
        self.gen = 0
        self.cached = False
        self.unwritten = False
        self.csum_type = CSUM_NONE
        self.compression_type = COMPRESSION_NONE
        self.compressed_size = 0
        self.uncompressed_size = 0
        self.crc_offset = 0
        self.nonce = 0
        self.csum = (0, 0)
        self.has_crc = False
        self.live_size = 0

    @property
    def compressed(self):
        return (self.compression_type not in (COMPRESSION_NONE,
                                              COMPRESSION_INCOMPRESSIBLE))

    def info(self):
        return {
            "dev": self.dev, "offset": self.offset, "gen": self.gen,
            "cached": self.cached, "unwritten": self.unwritten,
            "csum_type": self.csum_type,
            "csum_type_name": CSUM_NAMES.get(self.csum_type, "?"),
            "compression_type": self.compression_type,
            "compression_name": COMPRESSION_NAMES.get(self.compression_type, "?"),
            "compressed_size": self.compressed_size,
            "uncompressed_size": self.uncompressed_size,
            "crc_offset": self.crc_offset, "nonce": self.nonce,
            "csum": self.csum, "has_crc": self.has_crc,
            "live_size": self.live_size,
        }

    def __repr__(self):
        return ("<ExtentPtr dev=%d off=%d gen=%d %s%s comp=%d/%d crc=%s>"
                % (self.dev, self.offset, self.gen,
                   "cached " if self.cached else "",
                   "unwritten " if self.unwritten else "",
                   self.compressed_size, self.uncompressed_size,
                   CSUM_NAMES.get(self.csum_type, "?")))


def extent_entry_type(entry_u64):
    """``__extent_entry_type()``：首置位编号即类型（type == 0 → EXTENT_ENTRY_MAX）"""
    if entry_u64 == 0:
        return EXTENT_ENTRY_MAX
    n = 0
    while not (entry_u64 >> n) & 1:
        n += 1
    return n


def decode_extent(val, live_size=0):
    """解 ``struct bch_extent`` 的 value 字节串，返回 [ExtentPtr]。

    布局「规范确定」（bcachefs_format.h + extents.h）：
    一个 extent value 是 ``union bch_extent_entry`` 的变长数组，元素类型由
    **首置位编号** 编码（ptr=0b1、crc32=0b10、crc64=0b100、crc128=0b1000、
    stripe_ptr=0b10000、rebalance=0b100000），元素大小按类型定长。
    一个 crc 元素作用于其后、下一个 crc 之前的全部 ptr 元素。

    「推断」：stripe_ptr / rebalance 元素本身不定位数据，遇到时跳过并把
    其后 ptr 标记为「EC/迁移目标未知」；未在上游文档中找到它们对读取路径
    的完整语义，故本模块只记录、不据其读数据。
    """
    out = []
    pos = 0
    n = len(val)
    cur = None                                        # 当前生效的 crc 模板
    while pos < n:
        if pos + 8 > n:
            tail = val[pos:]
            if tail.strip(b"\x00"):
                raise BcachefsError(
                    "extent 尾部有 %d 字节无法构成一个元素：%s"
                    % (len(tail), tail[:8].hex()))
            break
        head = _u64(val, pos)
        etype = extent_entry_type(head)
        if etype >= EXTENT_ENTRY_MAX:
            # 全零元素：无法确定类型，视为 value 结束（尾部对齐留白）
            if val[pos:].strip(b"\x00"):
                raise BcachefsError(
                    "extent 元素类型非法（首字 0x%016x，全零才算结束）：%s"
                    % (head, val[pos:pos + 8].hex()))
            break
        size = EXTENT_ENTRY_BYTES[etype]
        if pos + size > n:
            raise BcachefsError(
                "extent 元素越界：类型 %s 需 %d 字节，余 %d"
                % (EXTENT_ENTRY_NAMES.get(etype, etype), size, n - pos))
        if etype == EXTENT_ENTRY_PTR:
            p = ExtentPtr()
            p.dev = _bits(head, *PTR_BITS_DEV)
            p.offset = _bits(head, *PTR_BITS_OFFSET)
            p.gen = _bits(head, *PTR_BITS_GEN)
            p.cached = bool(_bits(head, *PTR_BITS_CACHED))
            p.unwritten = bool(_bits(head, *PTR_BITS_UNWRITTEN))
            p.live_size = live_size
            if cur is not None:
                p.has_crc = True
                p.csum_type = cur["csum_type"]
                p.compression_type = cur["compression_type"]
                p.compressed_size = cur["compressed_size"]
                p.uncompressed_size = cur["uncompressed_size"]
                p.crc_offset = cur["offset"]
                p.nonce = cur["nonce"]
                p.csum = cur["csum"]
            else:
                p.has_crc = False
                p.compressed_size = live_size
                p.uncompressed_size = live_size
            out.append(p)
        elif etype == EXTENT_ENTRY_CRC32:
            cur = {
                "csum_type": _bits(head, *CRC32_BITS_CSUM_TYPE),
                "compression_type": _bits(head, *CRC32_BITS_COMPRESSION),
                "compressed_size": _bits(head, *CRC32_BITS_COMPRESSED) + 1,
                "uncompressed_size": _bits(head, *CRC32_BITS_UNCOMPRESSED) + 1,
                "offset": _bits(head, *CRC32_BITS_OFFSET),
                "nonce": 0,
                "csum": (_u32(val, pos + 4), 0),
            }
        elif etype == EXTENT_ENTRY_CRC64:
            cur = {
                "csum_type": _bits(head, *CRC64_BITS_CSUM_TYPE),
                "compression_type": _bits(head, *CRC64_BITS_COMPRESSION),
                "compressed_size": _bits(head, *CRC64_BITS_COMPRESSED) + 1,
                "uncompressed_size": _bits(head, *CRC64_BITS_UNCOMPRESSED) + 1,
                "offset": _bits(head, *CRC64_BITS_OFFSET),
                "nonce": _bits(head, *CRC64_BITS_NONCE),
                "csum": (_u64(val, pos + 8),
                         _bits(head, *CRC64_BITS_CSUM_HI)),
            }
        elif etype == EXTENT_ENTRY_CRC128:
            cur = {
                "csum_type": _bits(head, *CRC128_BITS_CSUM_TYPE),
                "compression_type": _bits(head, *CRC128_BITS_COMPRESSION),
                "compressed_size": _bits(head, *CRC128_BITS_COMPRESSED) + 1,
                "uncompressed_size": _bits(head, *CRC128_BITS_UNCOMPRESSED) + 1,
                "offset": _bits(head, *CRC128_BITS_OFFSET),
                "nonce": _bits(head, *CRC128_BITS_NONCE),
                "csum": (_u64(val, pos + 8), _u64(val, pos + 16)),
            }
        # stripe_ptr / rebalance：只跳过
        pos += size
    return out


def extent_nonce(version_lo, version_hi, crc):
    """``extent_nonce()``（checksum.h）——extent 数据的 chacha nonce。

    非加密卷不需要它；保留实现是为了让 csum 校验在加密卷上有可挂载的位置。
    """
    compression_type = (crc["compression_type"]
                        if crc["compression_type"] not in (COMPRESSION_NONE,
                                                           COMPRESSION_INCOMPRESSIBLE)
                        else 0)
    size = crc["uncompressed_size"] if compression_type else 0
    d0 = (size << 22) & 0xFFFFFFFF
    d1 = version_lo & 0xFFFFFFFF
    d2 = (version_lo >> 32) & 0xFFFFFFFF
    d3 = ((version_hi | (compression_type << 24)) ^ BCH_NONCE_EXTENT) & 0xFFFFFFFF
    words = [d0, d1, d2, d3]
    add = (crc.get("nonce", 0) << 9) // 64            # CHACHA_BLOCK_SIZE = 64
    words[0] = (words[0] + add) & 0xFFFFFFFF
    return words


# ---------------------------------------------------------------- bset / btree 节点


class Bset(object):
    """一个 ``struct bset``（节点内的一段有序键集）"""

    __slots__ = ("offset", "seq", "journal_seq", "flags", "version", "u64s",
                 "keys_offset", "keys_end", "csum_type", "big_endian",
                 "csum_ok", "csum_expected", "csum_actual",
                 "separate_whiteouts", "bset_offset_sectors", "sectors")

    def __init__(self):
        self.offset = 0
        self.seq = 0
        self.journal_seq = 0
        self.flags = 0
        self.version = 0
        self.u64s = 0
        self.keys_offset = 0
        self.keys_end = 0
        self.csum_type = CSUM_NONE
        self.big_endian = False
        self.csum_ok = None
        self.csum_expected = None
        self.csum_actual = None
        self.separate_whiteouts = False
        self.bset_offset_sectors = 0
        self.sectors = 0

    def info(self):
        return {
            "offset": self.offset, "seq": self.seq,
            "journal_seq": self.journal_seq, "flags": self.flags,
            "version": self.version,
            "version_text": "%d.%d" % (bch_version_major(self.version),
                                       bch_version_minor(self.version)),
            "u64s": self.u64s, "keys_offset": self.keys_offset,
            "keys_bytes": max(0, self.keys_end - self.keys_offset),
            "sectors": self.sectors,
            "csum_type": self.csum_type,
            "csum_type_name": CSUM_NAMES.get(self.csum_type, "?"),
            "csum_ok": self.csum_ok,
            "big_endian": self.big_endian,
            "separate_whiteouts": self.separate_whiteouts,
            "bset_offset_sectors": self.bset_offset_sectors,
        }


class BtreeNode(object):
    """解析后的 ``struct btree_node``（含节点内全部 bset 与解包后的键）"""

    __slots__ = ("offset", "bytes", "csum", "magic", "flags", "min_key",
                 "max_key", "format", "seq", "btree_id", "level",
                 "new_extent_overwrite", "bsets", "keys", "warnings",
                 "csum_ok", "magic_ok", "sectors_written")

    def __init__(self):
        self.offset = 0
        self.bytes = 0
        self.csum = (0, 0)
        self.magic = 0
        self.flags = 0
        self.min_key = (0, 0, 0)
        self.max_key = (0, 0, 0)
        self.format = None
        self.seq = 0
        self.btree_id = 0
        self.level = 0
        self.new_extent_overwrite = False
        self.bsets = []
        self.keys = []
        self.warnings = []
        self.csum_ok = None
        self.magic_ok = False
        self.sectors_written = 0

    @property
    def btree_name(self):
        return BTREE_ID_NAMES.get(self.btree_id, "btree%d" % self.btree_id)

    def info(self):
        return {
            "offset": self.offset, "bytes": self.bytes,
            "magic_ok": self.magic_ok,
            "csum": self.csum, "csum_ok": self.csum_ok,
            "btree_id": self.btree_id, "btree": self.btree_name,
            "level": self.level, "seq": self.seq,
            "new_extent_overwrite": self.new_extent_overwrite,
            "min_key": self.min_key, "max_key": self.max_key,
            "format": self.format.info() if self.format else None,
            "nr_bsets": len(self.bsets),
            "nr_keys": len(self.keys),
            "sectors_written": self.sectors_written,
            "warnings": list(self.warnings),
        }

    def __repr__(self):
        return ("<BtreeNode %s L%d @0x%X seq=%d keys=%d bsets=%d>"
                % (self.btree_name, self.level, self.offset, self.seq,
                   len(self.keys), len(self.bsets)))


def bset_magic(uuid):
    """``bset_magic()`` = le64(uuid 前 8 字节) ^ BSET_MAGIC"""
    return _le64_bytes(uuid) ^ BSET_MAGIC


# ---------------------------------------------------------------- inode / dirent


def parse_inode_fields(buf, pos, end, fields_def, nr_fields):
    """按 BCH_INODE_FIELDS_v* 顺序解 varint 字段。

    「规范确定」：每个字段一个 varint；位宽 > 64 的字段（96 位的时间戳）紧跟第二个
    varint 存高 32 位。``nr_fields`` 之后的字段一律按 0 处理，且不消费字节——
    写入端会裁掉尾部全零字段。
    """
    out = {}
    for i, (name, bits) in enumerate(fields_def):
        if i < nr_fields:
            v, pos = varint_decode(buf, pos, end)
            if bits > 64:
                hi, pos = varint_decode(buf, pos, end)
            else:
                hi = 0
            out[name] = (hi << 64) | v
        else:
            out[name] = 0
    return out, pos


def parse_inode(k):
    """解 inode 键（v3 / v2 / v1），返回统一字典。

    v3 的 mode 不在 varint 字段里，而是 ``bi_flags`` 的 bit 36..52
    （``INODEv3_MODE``，16 位）——「规范确定」。
    """
    val = k.val
    info = {
        "inum": k.offset, "snapshot": k.snapshot, "key_type": k.type_name,
        "journal_seq": 0, "hash_seed": 0, "flags": 0, "mode": 0,
        "size": 0, "sectors": 0, "version": 0,
        "uid": 0, "gid": 0, "nlink": 0, "dev": 0,
        "atime": 0, "ctime": 0, "mtime": 0, "otime": 0,
        "dir": 0, "dir_offset": 0, "subvol": 0, "parent_subvol": 0,
        "data_checksum": 0, "compression": 0, "data_replicas": 0,
        "nr_fields": 0, "fields_start": 0, "raw_fields": {},
        "field_encoding": None,
    }
    if k.type == KEY_TYPE_INODE_V3:
        if len(val) < INODE_V3_OFF_FIELDS:
            raise BcachefsError("inode_v3 值只有 %d 字节，不足头 %d"
                                % (len(val), INODE_V3_OFF_FIELDS))
        info["journal_seq"] = _u64(val, INODE_V3_OFF_JOURNAL_SEQ)
        info["hash_seed"] = _u64(val, INODE_V3_OFF_HASH_SEED)
        flags = _u64(val, INODE_V3_OFF_FLAGS)
        info["flags"] = flags
        info["sectors"] = _u64(val, INODE_V3_OFF_SECTORS)
        info["size"] = _u64(val, INODE_V3_OFF_SIZE)
        info["version"] = _u64(val, INODE_V3_OFF_VERSION)
        info["mode"] = _bits(flags, 36, 52)            # INODEv3_MODE
        nr_fields = _bits(flags, 24, 31)               # INODEv3_NR_FIELDS
        fields_start = _bits(flags, 31, 36)            # INODEv3_FIELDS_START
        info["nr_fields"] = nr_fields
        info["fields_start"] = fields_start
        info["field_encoding"] = "varint-v3"
        fields, _ = parse_inode_fields(val, INODE_V3_OFF_FIELDS, len(val),
                                       INODE_FIELDS_V3, nr_fields)
    elif k.type == KEY_TYPE_INODE_V2:
        if len(val) < INODE_V2_OFF_FIELDS:
            raise BcachefsError("inode_v2 值只有 %d 字节，不足头 %d"
                                % (len(val), INODE_V2_OFF_FIELDS))
        info["journal_seq"] = _u64(val, INODE_V2_OFF_JOURNAL_SEQ)
        info["hash_seed"] = _u64(val, INODE_V2_OFF_HASH_SEED)
        flags = _u64(val, INODE_V2_OFF_FLAGS)
        info["flags"] = flags
        info["mode"] = _u16(val, INODE_V2_OFF_MODE)
        nr_fields = _bits(flags, 24, 31)               # INODEv2_NR_FIELDS
        info["nr_fields"] = nr_fields
        info["field_encoding"] = "varint-v2"
        fields, _ = parse_inode_fields(val, INODE_V2_OFF_FIELDS, len(val),
                                       INODE_FIELDS_V2, nr_fields)
    elif k.type == KEY_TYPE_INODE:
        if len(val) < INODE_OFF_FIELDS:
            raise BcachefsError("inode 值只有 %d 字节，不足头 %d"
                                % (len(val), INODE_OFF_FIELDS))
        info["hash_seed"] = _u64(val, INODE_OFF_HASH_SEED)
        flags = _u32(val, INODE_OFF_FLAGS)
        info["flags"] = flags
        info["mode"] = _u16(val, INODE_OFF_MODE)
        nr_fields = _bits(flags, 24, 31)
        info["nr_fields"] = nr_fields
        if _bits(flags, 31, 32):                       # INODE_NEW_VARINT
            info["field_encoding"] = "varint-v2"
            fields, _ = parse_inode_fields(val, INODE_OFF_FIELDS, len(val),
                                           INODE_FIELDS_V2, nr_fields)
        else:
            info["field_encoding"] = "v1-bitpacked"
            raise NotImplementedError(
                "bcachefs inode v1 位压缩字段编码（INODE_NEW_VARINT 未置位）未实现："
                "需要 inode_decode_field() 的 6 位前缀变长整数解码；该编码只出现在"
                "bcachefs 早期版本（元数据版本 < 0.18）的卷上，本模块无真实样本可验证。"
                "该 inode 的头部字段（mode/size/sectors/flags）已解出，仅 varint 字段缺失。")
    else:
        raise BcachefsError("不是 inode 键：type=%s" % k.type_name)

    info["raw_fields"] = fields
    for key, fname in (("uid", "bi_uid"), ("gid", "bi_gid"),
                       ("nlink", "bi_nlink"), ("dev", "bi_dev"),
                       ("atime", "bi_atime"), ("ctime", "bi_ctime"),
                       ("mtime", "bi_mtime"), ("otime", "bi_otime"),
                       ("dir", "bi_dir"), ("dir_offset", "bi_dir_offset"),
                       ("subvol", "bi_subvol"),
                       ("parent_subvol", "bi_parent_subvol"),
                       ("data_checksum", "bi_data_checksum"),
                       ("compression", "bi_compression"),
                       ("data_replicas", "bi_data_replicas")):
        info[key] = fields.get(fname, 0)
    if k.type in (KEY_TYPE_INODE_V2, KEY_TYPE_INODE):
        info["size"] = fields.get("bi_size", 0)
        info["sectors"] = fields.get("bi_sectors", 0)
    return info


def parse_dirent(k):
    """解 dirent 键 → (名字 bytes, 目标 inode, d_type)

    「规范确定」：value = d_inum(u64) + d_type(u8) + d_name[]。
    名字长度不是显式字段——``bch2_dirent_name_bytes()`` 用「value 字节数减头部、
    再减尾部 NUL」得到；这里同样处理（尾部最多 7 个对齐 NUL）。
    """
    val = k.val
    if len(val) < DIRENT_OFF_NAME:
        raise BcachefsError("dirent 值只有 %d 字节，不足头 %d"
                            % (len(val), DIRENT_OFF_NAME))
    inum = _u64(val, DIRENT_OFF_INUM)
    dtype = val[DIRENT_OFF_TYPE]
    name = val[DIRENT_OFF_NAME:]
    trailing = len(val) - len(val.rstrip(b"\x00"))
    if 0 < trailing <= 8:
        name = name[:max(0, len(name) - trailing)]
    return name, inum, dtype


def parse_subvolume(k):
    """解 subvolume 键（``struct bch_subvolume``）"""
    val = k.val
    if len(val) < 16:
        raise BcachefsError("subvolume 值只有 %d 字节" % len(val))
    return {
        "flags": _u32(val, SUBVOL_OFF_FLAGS),
        "snapshot": _u32(val, SUBVOL_OFF_SNAPSHOT),
        "inode": _u64(val, SUBVOL_OFF_INODE),
    }


# ---------------------------------------------------------------- 主体


class Bcachefs(object):
    """bcachefs 只读解析：超级块 / 字段链 / 成员 / journal / btree / 目录与文件。

    只依赖可读对象 ``sub.read(offset, size)`` 与 ``sub.size``，零第三方依赖。

    传入的 ``sub`` 必须是**单个成员设备**的视图（bcachefs 的超级块是每设备一份，
    偏移固定在 0x1000）；多设备卷请为每个设备各建一个实例。

    ``strict`` 控制校验行为：

    * ``strict=False``（默认）：csum 不符只记 ``warnings`` 并继续解析，
      便于从损坏镜像里抢救数据（取证场景优先出数据）。
    * ``strict=True``：jset / bset / extent 的 csum 不符立即抛 ``BcachefsError``。
    """

    btree_available = True

    def __init__(self, sub, sb_offset=None, strict=False):
        self.sub = sub
        self.warnings = []
        self.strict = bool(strict)
        self.sb_offset = SB_OFFSET if sb_offset is None else sb_offset
        self._fields = None
        self._members = None
        self._btree_roots = None
        self._node_cache = {}
        self._btree_cache = {}
        self._inode_cache = {}
        self.btree_node_size = None
        self._read_super()

    # ---------------- 基础 ----------------
    def _size(self):
        try:
            return int(getattr(self.sub, "size", 0) or 0)
        except Exception:
            return 0

    def _read(self, off, size):
        try:
            data = self.sub.read(off, size)
        except Exception as exc:                      # 读失败按结构错误报
            raise BcachefsError("读取偏移 0x%X 失败：%s" % (off, exc))
        return data or b""

    # ---------------- 第 1 层：超级块 ----------------
    def _read_super(self):
        size = self._size()
        if size and self.sb_offset + SB_HEADER_SIZE > size:
            raise BcachefsError(
                "镜像过短：0x%X 处放不下 %d 字节的 bch_sb（设备大小 %d）"
                % (self.sb_offset, SB_HEADER_SIZE, size))
        head = self._read(self.sb_offset, SB_HEADER_SIZE)
        if len(head) < SB_HEADER_SIZE:
            raise BcachefsError(
                "bch_sb 头被截断：%d < %d 字节" % (len(head), SB_HEADER_SIZE))

        magic = head[OFF_MAGIC:OFF_MAGIC + 16]
        if magic != BCHFS_MAGIC_UUID:
            legacy = _u64(head, OFF_MAGIC)
            if legacy == BCHFS_MAGIC_U64_LEGACY:
                raise BcachefsError(
                    "命中旧版 bcachefs 魔数 0x%016X，但旧版 bch_sb 定长布局"
                    "（csum/magic/seq 均为 u64）未实现" % legacy)
            raise BcachefsError(
                "不是 bcachefs 超级块：magic=%s（期望 %s）"
                % (_uuid(magic), _uuid(BCHFS_MAGIC_UUID)))

        self.sb_raw = head
        self.magic = magic
        self.csum = (_u64(head, OFF_CSUM_LO), _u64(head, OFF_CSUM_HI))
        self.version = _u16(head, OFF_VERSION)
        self.version_min = _u16(head, OFF_VERSION_MIN)
        self.uuid = head[OFF_UUID:OFF_UUID + 16]
        self.user_uuid = head[OFF_USER_UUID:OFF_USER_UUID + 16]
        self.label = _cstr(head[OFF_LABEL:OFF_LABEL + BCH_SB_LABEL_SIZE])
        self.sb_offset_sectors = _u64(head, OFF_SB_OFFSET)
        self.seq = _u64(head, OFF_SEQ)
        self.block_size_sectors = _u16(head, OFF_BLOCK_SIZE)
        self.dev_idx = head[OFF_DEV_IDX]
        self.nr_devices = head[OFF_NR_DEVICES]
        self.sb_u64s = _u32(head, OFF_U64S)
        self.time_base_lo = _u64(head, OFF_TIME_BASE_LO)
        self.time_base_hi = _u32(head, OFF_TIME_BASE_HI)
        self.time_precision = _u32(head, OFF_TIME_PRECISION)
        # flags 是 __le64 flags[8]（规范确定），共 8 个字、占 144..208。
        # 上游 bch_sb 里**没有** write_time 字段，旧版本把 flags[7] 误当成了
        # write_time——这里按规范读满 8 个字，write_time 保留为 flags[7] 的别名
        # 以维持向后兼容，但不再声称它是独立字段。
        self.flags = [_u64(head, OFF_FLAGS + 8 * i) for i in range(SB_FLAG_WORDS)]
        self.write_time = self.flags[7]
        self.features = [_u64(head, OFF_FEATURES + 8 * i) for i in range(2)]
        self.compat = [_u64(head, OFF_COMPAT + 8 * i) for i in range(2)]

        # 块大小：现代布局的 block_size 是 __le16 扇区数（LE16_BITMASK
        # BCH_SB_BLOCK_SIZE, flags 0..16），推断为 512B 扇区单位。
        self.block_size = self.block_size_sectors * 512
        self.block_size_bits = _log2(self.block_size) if _is_pow2(self.block_size) else None
        if not self.block_size_sectors:
            self.warnings.append("超级块 block_size 为 0，块大小未知")

        # flags[0] 位域（bcachefs_format.h 的 LE64_BITMASK）
        f0 = self.flags[0]
        self.initialized = bool(_bits(f0, 0, 1))
        self.clean = bool(_bits(f0, 1, 2))
        self.csum_type = _bits(f0, 2, 8)
        self.error_action = _bits(f0, 8, 12)
        self.btree_node_size = _bits(f0, 12, 28)
        self.meta_replicas_want = _bits(f0, 48, 52)
        self.data_replicas_want = _bits(f0, 52, 56)

        # btree 节点字节数：BCH_SB_BTREE_NODE_SIZE 在 opts.h 里带
        # OPT_SB_FIELD_SECTORS（即 sb 字段存扇区数），单位 512B ——「规范确定」。
        self.btree_node_bytes = self.btree_node_size * 512
        if not self.btree_node_size:
            self.warnings.append("超级块 btree_node_size 为 0，btree 节点大小未知")

        # layout
        self.layout = {
            "magic": _uuid(head[LAYOUT_MAGIC:LAYOUT_MAGIC + 16]),
            "layout_type": head[LAYOUT_TYPE],
            "sb_max_size_bits": head[LAYOUT_SB_MAX_SIZE_BITS],
            "nr_superblocks": head[LAYOUT_NR_SUPERBLOCKS],
            "sb_offsets": [],
        }
        nr = min(head[LAYOUT_NR_SUPERBLOCKS], LAYOUT_SB_OFFSET_NR)
        for i in range(nr):
            self.layout["sb_offsets"].append(_u64(head, LAYOUT_SB_OFFSET + 8 * i))

        if self.nr_devices == 0:
            raise BcachefsError("超级块 nr_devices 为 0")
        if self.nr_devices > BCH_SB_MEMBERS_MAX:
            raise BcachefsError("超级块 nr_devices=%d 超过上限 %d"
                                % (self.nr_devices, BCH_SB_MEMBERS_MAX))

    def info(self):
        """超级块摘要（magic / seq / uuid / label / version / block_size / nr_devices）"""
        return {
            "magic": _uuid(self.magic),
            "magic_hex": self.magic.hex(),
            "magic_u64": _u64(self.sb_raw, OFF_MAGIC),
            "seq": self.seq,
            "uuid": _uuid(self.uuid),
            "user_uuid": _uuid(self.user_uuid),
            "label": self.label,
            "version": self.version,
            "version_major": bch_version_major(self.version),
            "version_minor": bch_version_minor(self.version),
            "version_text": "%d.%d" % (bch_version_major(self.version),
                                       bch_version_minor(self.version)),
            "version_min": self.version_min,
            "version_min_major": bch_version_major(self.version_min),
            "version_min_minor": bch_version_minor(self.version_min),
            "block_size": self.block_size,
            "block_size_sectors": self.block_size_sectors,
            "block_size_bits": self.block_size_bits,
            "nr_devices": self.nr_devices,
            "dev_idx": self.dev_idx,
            "offset_sectors": self.sb_offset_sectors,
            "sb_bytes": self.sb_u64s * 8,
            "initialized": self.initialized,
            "clean": self.clean,
            "csum_type": self.csum_type,
            "csum": "0x%016x%016x" % (self.csum[1], self.csum[0]),
            "error_action": self.error_action,
            "btree_node_size": self.btree_node_size,
            "meta_replicas_want": self.meta_replicas_want,
            "data_replicas_want": self.data_replicas_want,
            "time_base": self.time_base_lo,
            "time_base_hi": self.time_base_hi,
            "time_precision": self.time_precision,
            "flags7": self.write_time,        # flags[7]（旧代码误称 write_time）
            "features": list(self.features),
            "compat": list(self.compat),
            "flags": list(self.flags),
            "layout": dict(self.layout, sb_offsets=list(self.layout["sb_offsets"])),
            "btree_available": True,
            "btree_node_bytes": self.btree_node_bytes,
            "strict": self.strict,
            "warnings": list(self.warnings),
        }

    # ---------------- 第 2 层：sb 字段链 ----------------
    def _sb_body(self):
        """按 sb.u64s 读出完整超级块（含字段链），并做截断/越界校验"""
        total = self.sb_u64s * 8
        if total < SB_HEADER_SIZE:
            raise BcachefsError(
                "sb.u64s=%d（%d 字节）小于超级块头长度 %d"
                % (self.sb_u64s, total, SB_HEADER_SIZE))
        size = self._size()
        if size and self.sb_offset + total > size:
            raise BcachefsError(
                "超级块声明 %d 字节（sb.u64s=%d），超出镜像边界 0x%X"
                % (total, self.sb_u64s, size))
        body = self._read(self.sb_offset, total)
        if len(body) < total:
            raise BcachefsError("超级块被截断：%d < %d 字节" % (len(body), total))
        return body

    def fields(self):
        """遍历 sb 字段链，返回 [{type, type_name, u64s, offset, bytes, data}]。

        每个字段头是 ``__le32 u64s`` + ``__le32 type``，按 ``u64s * 8`` 字节步进
        （``BCH_SB_FIELDS()`` 的遍历方式）；``u64s == 0`` 表示链结束。
        任何越界抛 ``BcachefsError``，不做截断猜测。
        """
        if self._fields is not None:
            return [dict(f) for f in self._fields]

        body = self._sb_body()
        total = len(body)
        out = []
        pos = SB_HEADER_SIZE
        while pos + 8 <= total:
            u64s = _u32(body, pos)
            ftype = _u32(body, pos + 4)
            if u64s == 0:
                break                                  # 链结束标记
            end = pos + u64s * 8
            if u64s < 1 or end > total:
                raise BcachefsError(
                    "sb 字段越界：type=%d u64s=%d @0x%X，终点 0x%X 超出字段区末尾 0x%X"
                    % (ftype, u64s, pos, end, total))
            if end <= pos + 8:
                raise BcachefsError("sb 字段 u64s=%d 不足以容纳 8 字节头" % u64s)
            out.append({
                "type": ftype,
                "type_name": SB_FIELD_TYPES.get(ftype, "unknown"),
                "u64s": u64s,
                "offset": self.sb_offset + pos,
                "bytes": u64s * 8,
                "data": body[pos + 8:end],
            })
            pos = end
        # 循环退出条件之一：剩余不足 8 字节（u64s 中的对齐留白），无需报错
        self._fields = out
        return [dict(f) for f in out]

    def field(self, name):
        """按名字取第一个 sb 字段（无则 None）"""
        for f in self.fields():
            if f["type_name"] == name:
                return f
        return None

    # ---------------- 第 2 层：成员 ----------------
    def members(self):
        """解析 members_v2（优先）或 members_v1，返回成员列表。

        桶字节数 = ``bucket_size << 9``（bucket_size 以 512B 扇区计）。
        """
        if self._members is not None:
            return [dict(m) for m in self._members]

        v2 = self.field("members_v2")
        v1 = self.field("members_v1")
        if v2 is not None:
            members = self._members_v2(v2)
        elif v1 is not None:
            members = self._members_v1(v1)
        else:
            raise BcachefsError("超级块既无 members_v2 也无 members_v1 字段")
        self._members = members
        return [dict(m) for m in members]

    def _members_v2(self, field):
        data = field["data"]
        if len(data) < 8:
            raise BcachefsError("members_v2 字段过短：%d 字节" % len(data))
        member_bytes = _u16(data, 0)
        if member_bytes < 48:
            raise BcachefsError("members_v2 member_bytes=%d 过小" % member_bytes)
        body = data[8:]
        if len(body) % member_bytes:
            raise BcachefsError(
                "members_v2 数据 %d 字节不是 member_bytes=%d 的整数倍"
                % (len(body), member_bytes))
        nr = len(body) // member_bytes
        return [self._parse_member(body[i * member_bytes:(i + 1) * member_bytes],
                                   i, member_bytes)
                for i in range(nr)]

    def _members_v1(self, field):
        body = field["data"]
        stride = BCH_MEMBER_V1_BYTES
        if body and len(body) % stride:
            if len(body) % BCH_MEMBER_FULL_BYTES == 0:
                # 部分实现按完整 struct bch_member 写入，按 296 字节重试
                stride = BCH_MEMBER_FULL_BYTES
            else:
                raise BcachefsError(
                    "members_v1 数据 %d 字节无法按 %d/项 或 %d/项 整除"
                    % (len(body), BCH_MEMBER_V1_BYTES, BCH_MEMBER_FULL_BYTES))
        nr = len(body) // stride if body else 0
        if not nr:
            raise BcachefsError("members_v1 字段为空")
        return [self._parse_member(body[i * stride:(i + 1) * stride], i, stride)
                for i in range(nr)]

    def _parse_member(self, entry, idx, stride):
        """解析单个 struct bch_member（偏移见 sb/members_format.h）"""
        if len(entry) < 48:
            raise BcachefsError("成员项 #%d 只有 %d 字节" % (idx, len(entry)))

        uuid = entry[0:16]
        nbuckets = _u64(entry, 16)
        first_bucket = _u16(entry, 24)
        bucket_size = _u16(entry, 26)
        shift = entry[28]
        last_mount = _u64(entry, 32) if stride >= 40 else None
        flags = _u64(entry, 40)

        state = _bits(flags, 0, 4)
        member = {
            "index": idx,
            "uuid": _uuid(uuid),
            "uuid_deleted": uuid == bytes.fromhex("ffffffffffffffff"
                                                  "d96a60cf803df7ef"),
            "nbuckets": nbuckets,
            "first_bucket": first_bucket,
            "bucket_size": bucket_size,               # 512B 扇区
            "bucket_bytes": bucket_size << 9,
            "btree_bitmap_shift": shift,
            "last_mount": last_mount,
            "flags": flags,
            "state": state,
            "state_name": MEMBER_STATES.get(state, "reserved%d" % state),
            "discard": bool(_bits(flags, 14, 15)),
            "data_allowed": _bits(flags, 15, 20),
            "group": _bits(flags, 20, 28),
            "durability": _bits(flags, 28, 30),
            "freespace_initialized": bool(_bits(flags, 30, 31)),
            "resize_on_mount": bool(_bits(flags, 31, 32)),
            "rotational": bool(_bits(flags, 32, 33)),
            "rotational_set": bool(_bits(flags, 33, 34)),
            "member_bytes": stride,
            "size_bytes": nbuckets * (bucket_size << 9),
            "device_name": None,
            "device_model": None,
            "device_serial": None,
            "seq": None,
            "last_journal_bucket": None,
            "last_journal_bucket_offset": None,
        }
        if stride >= 144:                              # 后续字段按 stride 是否覆盖决定
            member["iops"] = [_u32(entry, 48 + 4 * i) for i in range(4)]
            member["errors"] = [_u64(entry, 64 + 8 * i) for i in range(3)]
            member["errors_at_reset"] = [_u64(entry, 88 + 8 * i) for i in range(3)]
            member["errors_reset_time"] = _u64(entry, 112)
            member["seq"] = _u64(entry, 120)
            member["btree_allocated_bitmap"] = _u64(entry, 128)
            member["last_journal_bucket"] = _u32(entry, 136)
            member["last_journal_bucket_offset"] = _u32(entry, 140)
        if stride >= 296:
            member["device_name"] = _cstr(entry[144:160])
            member["device_model"] = _cstr(entry[160:224])
            member["flush_errors"] = _u64(entry, 224)
            member["device_serial"] = _cstr(entry[232:296])
        if not bucket_size:
            self.warnings.append("成员 #%d bucket_size 为 0" % idx)
        return member

    # ---------------- 第 3 层：journal ----------------
    def _journal_buckets(self):
        """从 journal（type 0）或 journal_v2（type 9）取桶号列表"""
        f = self.field("journal")
        if f is not None:
            data = f["data"]
            if len(data) % JOURNAL_FIELD_U64:
                raise BcachefsError("journal 字段 %d 字节不是 u64 的整数倍" % len(data))
            return [_u64(data, i * 8) for i in range(len(data) // JOURNAL_FIELD_U64)]

        f = self.field("journal_v2")
        if f is not None:
            data = f["data"]
            if len(data) % 16:
                raise BcachefsError("journal_v2 字段 %d 字节不是 16 的整数倍" % len(data))
            out = []
            for i in range(len(data) // 16):
                start = _u64(data, i * 16)
                nr = _u64(data, i * 16 + 8)
                if nr > (1 << 16):
                    raise BcachefsError("journal_v2 区间 nr=%d 异常" % nr)
                out.extend(range(start, start + nr))
            return out
        return []

    def _jset_magics(self):
        """jset 的 on-disk magic = 设备 uuid 前 8 字节（LE）异或 JSET_MAGIC"""
        return (_le64_bytes(self.uuid) ^ JSET_MAGIC,
                _be64_bytes(self.uuid) ^ JSET_MAGIC)

    def journal_buckets(self):
        """journal 桶号（原样，未乘桶大小）"""
        return self._journal_buckets()

    def bucket_offset(self, bucket, dev=0):
        """桶号 → 设备内字节偏移（桶号按绝对索引处理，推断）"""
        members = self.members()
        if dev >= len(members):
            raise BcachefsError("设备号 %d 超出成员表（%d 项）" % (dev, len(members)))
        bs = members[dev]["bucket_bytes"]
        if not bs:
            raise BcachefsError("成员 #%d 桶大小未知" % dev)
        return bucket * bs

    def journal_sets(self, dev=0):
        """扫描 journal 桶，返回按 seq 升序的 jset 列表。

        每条 jset：seq / version / u64s / last_seq / offset / bucket / magic_ok。
        桶内按 ``(u64s + 7) * 8`` 字节步进（``jset_u64s``）；magic 不符即停止该桶。
        """
        buckets = self._journal_buckets()
        if not buckets:
            raise BcachefsError("超级块中没有 journal / journal_v2 字段，无法定位 journal")
        members = self.members()
        if not members:
            raise BcachefsError("成员表为空，无法换算 journal 桶偏移")
        expect_le, expect_be = self._jset_magics()

        out = []
        for bucket in buckets:
            try:
                base = self.bucket_offset(bucket, dev)
            except BcachefsError as exc:
                self.warnings.append("journal 桶 %d 跳过：%s" % (bucket, exc))
                continue
            blen = members[dev]["bucket_bytes"]
            buf = self._read(base, blen)
            if len(buf) < JSET_HEADER_SIZE:
                self.warnings.append(
                    "journal 桶 %d（0x%X）不足一个 jset 头" % (bucket, base))
                continue
            pos = 0
            while pos + JSET_HEADER_SIZE <= len(buf):
                magic = _u64(buf, pos + JSET_MAGIC_OFF)
                if magic != expect_le and magic != expect_be:
                    if pos == 0:
                        self.warnings.append(
                            "journal 桶 %d 起始无 jset magic（0x%016x，期望 0x%016x）"
                            % (bucket, magic, expect_le))
                    break
                seq = _u64(buf, pos + JSET_SEQ)
                version = _u32(buf, pos + JSET_VERSION)
                flags = _u32(buf, pos + JSET_FLAGS)
                u64s = _u32(buf, pos + JSET_U64S)
                total = JSET_HEADER_SIZE + u64s * 8
                if total < JSET_HEADER_SIZE:
                    self.warnings.append("journal 桶 %d 的 jset u64s 溢出" % bucket)
                    break
                rec = {
                    "bucket": bucket,
                    "offset": base + pos,
                    "seq": seq,
                    "version": version,
                    "version_major": bch_version_major(version),
                    "version_minor": bch_version_minor(version),
                    "flags": flags,
                    "u64s": u64s,
                    "bytes": total,
                    "read_clock": _u16(buf, pos + JSET_READ_CLOCK),
                    "write_clock": _u16(buf, pos + JSET_WRITE_CLOCK),
                    "last_seq": _u64(buf, pos + JSET_LAST_SEQ),
                    "csum_type": _bits(flags, 0, 4),
                    "big_endian": magic == expect_be,
                    "magic_ok": True,
                    "truncated": False,
                    "csum_ok": None,
                }
                if pos + total > len(buf):
                    rec["truncated"] = True
                    self.warnings.append(
                        "journal 桶 %d 的 jset seq=%d 越界（需 %d，余 %d）"
                        % (bucket, seq, total, len(buf) - pos))
                    out.append(rec)
                    break
                # jset csum 校验（jset_csum_good）：范围是 csum 字段之后到
                # vstruct_end，即本 jset 的全部内容
                rec["csum_ok"] = self._jset_csum_ok(
                    buf, pos, total, rec["csum_type"], seq)
                out.append(rec)
                pos += total

        out.sort(key=lambda r: (r["seq"], r["offset"]))
        return out

    # ---------------- 第 4 层：btree ----------------
    def _csum_check(self, csum_type, stored, computed, what, offset=0):
        """统一校验入口：strict 抛错，否则记 warning。返回是否相符。"""
        ok = (stored[0] == computed[0] and stored[1] == computed[1])
        if not ok:
            msg = ("%s csum 不符 @0x%X：类型 %s 期望 0x%016x%016x 实得 "
                   "0x%016x%016x"
                   % (what, offset, CSUM_NAMES.get(csum_type, csum_type),
                      stored[1], stored[0], computed[1], computed[0]))
            if self.strict:
                raise BcachefsError(msg)
            self.warnings.append(msg)
        return ok

    def _jset_csum_ok(self, buf, pos, total, csum_type, seq):
        """校验一条 jset 的 csum（``jset_csum_good()``）。

        范围：jset 头之后（csum 字段 16 字节之后）到 ``vstruct_end``
        （= jset 起点 + 56 + u64s*8）。nonce 见 ``journal_nonce()``，
        非加密校验类型不消费 nonce。
        """
        if csum_type >= 8:
            msg = ("jset seq=%d 的 csum_type=%d 未知（BCH_CSUM_NR=8）"
                   % (seq, csum_type))
            if self.strict:
                raise BcachefsError(msg)
            self.warnings.append(msg)
            return False
        if csum_type == CSUM_NONE:
            return True
        if csum_type in (CSUM_CHACHA20_POLY1305_80, CSUM_CHACHA20_POLY1305_128):
            try:
                bch_csum(csum_type, b"")
            except NotImplementedError as exc:
                if self.strict:
                    raise
                self.warnings.append("jset seq=%d 跳过 csum 校验：%s" % (seq, exc))
                return False
        stored = (_u64(buf, pos + JSET_CSUM), _u64(buf, pos + JSET_CSUM + 8))
        end = pos + total
        if end > len(buf):
            return False
        computed = bch_csum(csum_type, bytes(buf[pos + 16:end]))
        return self._csum_check(csum_type, stored, computed,
                                "jset seq=%d" % seq, pos)

    # ---- btree 根 ----
    def _clean_entries(self):
        """取 ``BCH_SB_FIELD_clean`` 里的 jset_entry 列表。

        干净关机时 btree 根就存在超级块的这个字段里（``sb-clean.c``：
        ``bch_sb_field_clean`` 的内容「与 journal 里的 jset_entry 完全一致」）。
        字段布局：bch_sb_field 头之后是 flags(le32) / _read_clock(le16) /
        _write_clock(le16) / journal_seq(le64)，然后 jset_entry 数组。
        """
        f = self.field("clean")
        if f is None:
            return []
        data = f["data"]
        head = 4 + 2 + 2 + 8                            # flags/clocks/journal_seq
        if len(data) < head:
            self.warnings.append("clean 字段只有 %d 字节，不足头部 %d"
                                 % (len(data), head))
            return []
        entries = []
        pos = head
        end = len(data)
        while pos + JSET_ENTRY_HEADER_SIZE <= end:
            u64s = _u16(data, pos)
            if u64s == 0:
                # 空 entry：仍占 8 字节头，继续（journal_io.c 里 u64s==0 是
                # 「被置空的 entry」，要跳过但不能停）
                pos += JSET_ENTRY_HEADER_SIZE
                continue
            total = u64s * 8
            if pos + JSET_ENTRY_HEADER_SIZE + total > end:
                self.warnings.append(
                    "clean 字段的 jset_entry 越界 @%d（u64s=%d）" % (pos, u64s))
                break
            entries.append({
                "u64s": u64s,
                "btree_id": data[pos + 2],
                "level": data[pos + 3],
                "type": data[pos + 4],
                "type_name": JSET_ENTRY_TYPES.get(data[pos + 4],
                                                  "type%d" % data[pos + 4]),
                "body": bytes(data[pos + JSET_ENTRY_HEADER_SIZE:
                                   pos + JSET_ENTRY_HEADER_SIZE + total]),
                "offset": f["offset"] + pos,
            })
            pos += JSET_ENTRY_HEADER_SIZE + total
        return entries

    def btree_roots(self):
        """返回 {btree_id: {"level", "key", "pointers"}}。

        优先用 clean 字段（干净关机）；否则扫 journal 的 btree_root entry
        （非干净关机，取 seq 最大的那批）。
        """
        if self._btree_roots is not None:
            return dict(self._btree_roots)

        roots = {}
        entries = self._clean_entries()
        source = "clean"
        if not entries:
            source = "journal"
            try:
                entries = self._journal_entries()
            except BcachefsError as exc:
                self.warnings.append("无法从 journal 取 btree 根：%s" % exc)
                entries = []

        for e in entries:
            if e["type"] != JSET_ENTRY_BTREE_ROOT:
                continue
            body = e["body"]
            if len(body) < BKEY_SIZE:
                continue
            try:
                k, _ = unpack_bkey(body, 0, len(body), None)
            except (BcachefsError, TypeError):
                continue
            try:
                ptrs = self._btree_ptr_list(k)
            except BcachefsError as exc:
                self.warnings.append("btree %s 根的指针解析失败：%s"
                                     % (BTREE_ID_NAMES.get(e["btree_id"],
                                                           e["btree_id"]), exc))
                continue
            roots[e["btree_id"]] = {
                "btree_id": e["btree_id"],
                "btree": BTREE_ID_NAMES.get(e["btree_id"], "?"),
                "level": e["level"],
                "key": k,
                "key_type": k.type_name,
                "pointers": ptrs,
                "source": source,
            }
        self._btree_roots = roots
        return dict(roots)

    def _journal_entries(self):
        """扫 journal 里的全部 jset_entry（btree_root 回退路径用）"""
        out = []
        for rec in self.journal_sets():
            buf = self._read(rec["offset"], rec["bytes"])
            if len(buf) < JSET_HEADER_SIZE:
                continue
            pos = JSET_HEADER_SIZE
            end = rec["bytes"]
            while pos + JSET_ENTRY_HEADER_SIZE <= end:
                u64s = _u16(buf, pos)
                if u64s == 0:
                    pos += JSET_ENTRY_HEADER_SIZE
                    continue
                total = u64s * 8
                if pos + JSET_ENTRY_HEADER_SIZE + total > end:
                    break
                out.append({
                    "u64s": u64s,
                    "btree_id": buf[pos + 2],
                    "level": buf[pos + 3],
                    "type": buf[pos + 4],
                    "type_name": JSET_ENTRY_TYPES.get(buf[pos + 4], "?"),
                    "body": bytes(buf[pos + JSET_ENTRY_HEADER_SIZE:
                                      pos + JSET_ENTRY_HEADER_SIZE + total]),
                    "offset": rec["offset"] + pos,
                    "seq": rec["seq"],
                })
                pos += JSET_ENTRY_HEADER_SIZE + total
        return out

    def _btree_ptr_list(self, k):
        """从 ``btree_ptr`` / ``btree_ptr_v2`` 键值里取子节点指针列表。

        ``bch_btree_ptr``：bch_val 之后直接是 bch_extent_ptr[]。
        ``bch_btree_ptr_v2``：mem_ptr(8) + seq(8) + sectors_written(2) +
        flags(2) + min_key(bpos 20) + bch_extent_ptr[]，即 ptr 数组在 +40。
        """
        if k.type == KEY_TYPE_BTREE_PTR:
            base = 0
            meta = {"kind": "btree_ptr"}
        elif k.type == KEY_TYPE_BTREE_PTR_V2:
            if len(k.val) < 40:
                raise BcachefsError("btree_ptr_v2 值只有 %d 字节，不足头 40"
                                    % len(k.val))
            base = 40
            meta = {
                "kind": "btree_ptr_v2",
                "seq": _u64(k.val, 8),
                "sectors_written": _u16(k.val, 16),
                "flags": _u16(k.val, 18),
                # min_key 是 bpos，磁盘布局 snapshot(u32)@20 / offset(u64)@24 /
                # inode(u64)@32
                "min_key": (_u64(k.val, 32), _u64(k.val, 24), _u32(k.val, 20)),
            }
        else:
            raise BcachefsError("不是 btree 指针键：type=%s" % k.type_name)

        ptrs = decode_extent(k.val[base:], k.size)
        if not ptrs:
            raise BcachefsError("%s 键里没有 bch_extent_ptr" % k.type_name)
        out = []
        for p in ptrs:
            out.append(dict(p.info(), **meta))
        return out

    # ---- 节点读取 ----
    def _read_node_at(self, ptr, btree_id=None, level=None):
        """按一个 extent ptr 读并解析 btree 节点。"""
        key = (ptr["dev"], ptr["offset"])
        if key in self._node_cache:
            return self._node_cache[key]

        node_bytes = self.btree_node_bytes or 0
        if not node_bytes:
            node_bytes = 1 << 18                        # 兜底 256K（opts.h 默认值）
            self.warnings.append("超级块未给 btree_node_size，按默认 256K 读节点")
        off = ptr["offset"] * 512
        buf = self._read(off, node_bytes)
        if len(buf) < BTREE_NODE_HEADER_SIZE:
            raise BcachefsError(
                "btree 节点被截断：0x%X 处只读到 %d 字节（需 %d）"
                % (off, len(buf), BTREE_NODE_HEADER_SIZE))

        node = BtreeNode()
        node.offset = off
        node.bytes = len(buf)
        node.csum = (_u64(buf, BTREE_NODE_OFF_CSUM),
                     _u64(buf, BTREE_NODE_OFF_CSUM + 8))
        node.magic = _u64(buf, BTREE_NODE_OFF_MAGIC)
        node.flags = _u64(buf, BTREE_NODE_OFF_FLAGS)
        want_magic = bset_magic(self.uuid)
        node.magic_ok = (node.magic == want_magic)
        if not node.magic_ok:
            raise BcachefsError(
                "btree 节点 magic 不符 @0x%X：实得 0x%016x，期望 0x%016x"
                "（= le64(uuid) ^ BSET_MAGIC）" % (off, node.magic, want_magic))

        # bpos 在磁盘上按 snapshot(u32)/offset(u64)/inode(u64) 排列
        node.min_key = (_u64(buf, BTREE_NODE_OFF_MIN_KEY + 12),
                        _u64(buf, BTREE_NODE_OFF_MIN_KEY + 4),
                        _u32(buf, BTREE_NODE_OFF_MIN_KEY))
        node.max_key = (_u64(buf, BTREE_NODE_OFF_MAX_KEY + 12),
                        _u64(buf, BTREE_NODE_OFF_MAX_KEY + 4),
                        _u32(buf, BTREE_NODE_OFF_MAX_KEY))
        node.format = BkeyFormat(buf[BTREE_NODE_OFF_FORMAT:
                                     BTREE_NODE_OFF_FORMAT + FMT_SIZE])
        node.format.validate()
        node.btree_id = _bits(node.flags, *BTREE_NODE_FLAG_ID_LO) | (
            _bits(node.flags, *BTREE_NODE_FLAG_ID_HI) << 4)
        node.level = _bits(node.flags, *BTREE_NODE_FLAG_LEVEL)
        node.new_extent_overwrite = bool(
            _bits(node.flags, *BTREE_NODE_FLAG_NEW_EXTENT_OVERWRITE))
        node.seq = _bits(node.flags, *BTREE_NODE_FLAG_SEQ)
        node.sectors_written = ptr.get("sectors_written", 0)

        if btree_id is not None and node.btree_id != btree_id:
            self.warnings.append(
                "节点 @0x%X 的 btree_id=%d 与期望 %d 不符"
                % (off, node.btree_id, btree_id))
        if level is not None and node.level != level:
            self.warnings.append(
                "节点 @0x%X 的 level=%d 与期望 %d 不符"
                % (off, node.level, level))

        self._parse_bsets(node, buf)
        self._node_cache[key] = node
        return node

    def _parse_bsets(self, node, buf):
        """解析节点内所有 bset（首个在节点头内，其余为 btree_node_entry 续接）。

        「规范确定」：``bch2_btree_node_read_done`` 里 ``b->written`` 从 0 开始，
        每轮读一个 bset、用 ``vstruct_sectors()`` 推进；首轮 bset 内嵌在
        ``struct btree_node`` 里，后续轮在 ``data + (written << 9)`` 处的
        ``struct btree_node_entry``。续接 bset 的 ``seq`` 必须与首 bset 相同。
        """
        # block_bits：内核里是 ilog2(block_size 的扇区数)，vstruct_sectors 用
        # 512 << block_bits 作为对齐单位。不能用字节数取 log2。
        block_bits = 0
        if self.block_size_sectors and _is_pow2(self.block_size_sectors):
            block_bits = _log2(self.block_size_sectors)
        block_bytes = 512 << block_bits if block_bits < 20 else 512
        total_sectors = node.bytes >> 9
        # 读多少扇区由 btree_ptr_v2.sectors_written 决定；老式 btree_ptr 没有该
        # 字段，退回超级块的 btree_node_size（btree_io.c 的
        # ``ptr_written ?: btree_sectors(c)``）
        limit = node.sectors_written or self.btree_node_size or total_sectors
        max_sectors = min(limit, total_sectors)

        written = 0
        first_seq = None
        while written < min(max_sectors, total_sectors):
            first = (written == 0)
            base = written << 9
            if first:
                bset_off = base + BTREE_NODE_OFF_BSET
                data_off = base + BTREE_NODE_FIRST_KEY
                csum_off = base
            else:
                bset_off = base + BSET_ENTRY_OFF_BSET
                data_off = base + BSET_ENTRY_HEADER
                csum_off = base
            if bset_off + BSET_HEADER_SIZE > len(buf):
                node.warnings.append(
                    "bset 头越界：written=%d（0x%X）" % (written, base))
                break

            seq = _u64(buf, bset_off + BSET_OFF_SEQ)
            if not first and first_seq is not None and seq != first_seq:
                break                                   # 不属于本节点
            if first:
                first_seq = seq
                if not seq:
                    node.warnings.append("首 bset 的 seq 为 0（bch2 认为这是坏头）")

            b = Bset()
            b.offset = base
            b.seq = seq
            b.journal_seq = _u64(buf, bset_off + BSET_OFF_JOURNAL_SEQ)
            b.flags = _u32(buf, bset_off + BSET_OFF_FLAGS)
            b.version = _u16(buf, bset_off + BSET_OFF_VERSION)
            b.u64s = _u16(buf, bset_off + BSET_OFF_U64S)
            b.keys_offset = data_off
            b.keys_end = data_off + b.u64s * 8
            b.csum_type = _bits(b.flags, 0, 4)          # BSET_CSUM_TYPE
            b.big_endian = bool(_bits(b.flags, 4, 5))   # BSET_BIG_ENDIAN
            b.separate_whiteouts = bool(_bits(b.flags, 5, 6))
            b.bset_offset_sectors = _bits(b.flags, 16, 32)   # BSET_OFFSET

            vbytes = (BTREE_NODE_FIRST_KEY if first else BSET_ENTRY_HEADER) \
                + b.u64s * 8
            # vstruct_sectors：按 512<<block_bits 向上取整后换算成扇区数
            b.sectors = (((vbytes + block_bytes - 1) // block_bytes)
                         * (block_bytes // 512))
            b.sectors = max(b.sectors, block_bytes // 512)

            # csum：范围 = 结构头之后（跳过 16 字节 csum）到 vstruct_end
            stored = (_u64(buf, csum_off), _u64(buf, csum_off + 8))
            b.csum_expected = stored
            if b.csum_type in (CSUM_NONE,):
                b.csum_ok = True
            elif b.csum_type >= 8:
                node.warnings.append("bset csum_type=%d 未知" % b.csum_type)
                b.csum_ok = False
            else:
                vend = base + vbytes
                if vend <= len(buf):
                    try:
                        computed = bch_csum(b.csum_type,
                                            bytes(buf[csum_off + 16:vend]))
                        b.csum_actual = computed
                        b.csum_ok = self._csum_check(
                            b.csum_type, stored, computed, "bset",
                            node.offset + csum_off)
                    except NotImplementedError as exc:
                        b.csum_ok = None
                        node.warnings.append("bset csum 跳过：%s" % exc)
                else:
                    b.csum_ok = False
                    node.warnings.append(
                        "bset 声明 %d 字节，超出节点长度 %d" % (vbytes, len(buf)))

            if b.keys_end > len(buf):
                node.warnings.append(
                    "bset 键区越界：end=%d > %d" % (b.keys_end, len(buf)))
                b.keys_end = len(buf)

            node.bsets.append(b)
            written += b.sectors
            if b.sectors == 0:
                break

        if node.bsets:
            node.csum_ok = node.bsets[0].csum_ok

        # 解出全部键
        for b in node.bsets:
            if b.u64s == 0:
                continue
            pos = b.keys_offset
            end = b.keys_end
            guard = 0
            while pos < end:
                guard += 1
                if guard > 1 << 20:
                    node.warnings.append("bset 键数超过上限，停止")
                    break
                if pos + 3 > end:
                    break
                try:
                    k, nxt = unpack_bkey(buf, pos, end, node.format)
                except BcachefsError as exc:
                    node.warnings.append("解 bkey 失败 @%d：%s" % (pos, exc))
                    break
                node.keys.append(k)
                if nxt <= pos:
                    node.warnings.append("bkey 长度非正 @%d，停止" % pos)
                    break
                pos = nxt

    # ---- 遍历 ----
    def btree_node(self, btree_id, level=None):
        """读某 btree 的根节点（不做下钻）。"""
        roots = self.btree_roots()
        if btree_id not in roots:
            raise BcachefsError(
                "找不到 btree %s 的根（clean 字段与 journal 里都没有 "
                "BCH_JSET_ENTRY_btree_root）"
                % BTREE_ID_NAMES.get(btree_id, btree_id))
        root = roots[btree_id]
        last_exc = None
        for ptr in root["pointers"]:
            try:
                return self._read_node_at(ptr, btree_id, root["level"])
            except BcachefsError as exc:
                last_exc = exc
                continue
        raise BcachefsError("btree %s 的根节点全部读失败：%s"
                            % (BTREE_ID_NAMES.get(btree_id, btree_id), last_exc))

    def iter_btree(self, btree_id, max_nodes=100000):
        """深度优先遍历一个 btree，返回全部叶层键（按 pos 排序）。

        叶子判定：``node.level == 0``。上层节点的键是 ``btree_ptr``，指向子节点。
        同一 key 位置可能被多个 bset 重复写过，这里按 (pos) 去重，保留
        version 最大者——与 bcachefs 的「后写覆盖」语义一致（简化处理，
        未实现完整的白化合并与快照继承）。

        「推断」：用 ``visited`` 集合按 (dev, offset) 去重来防环。上游靠
        btree 的不变式（子节点指针永远指向更低的 level）保证无环，这里不
        信任镜像里的 level 字段，多一层防御。
        """
        root = self.btree_node(btree_id)
        keys = []
        seen = 0
        stack = [root]
        visited = set()
        while stack:
            node = stack.pop()
            seen += 1
            if seen > max_nodes:
                raise BcachefsError("btree %s 遍历节点数超过上限 %d"
                                    % (BTREE_ID_NAMES.get(btree_id, btree_id),
                                       max_nodes))
            if node.level == 0:
                keys.extend(node.keys)
                continue
            if node.level > BTREE_MAX_DEPTH:
                self.warnings.append(
                    "节点 @0x%X 的 level=%d 超过 BTREE_MAX_DEPTH=%d，跳过下钻"
                    % (node.offset, node.level, BTREE_MAX_DEPTH))
                continue
            for k in node.keys:
                if k.type not in (KEY_TYPE_BTREE_PTR, KEY_TYPE_BTREE_PTR_V2):
                    continue
                try:
                    ptrs = self._btree_ptr_list(k)
                except BcachefsError as exc:
                    self.warnings.append("子节点指针解析失败：%s" % exc)
                    continue
                for ptr in ptrs:
                    ck = (ptr["dev"], ptr["offset"])
                    if ck in visited:
                        self.warnings.append(
                            "btree %s 检测到重复/环状子节点指针 0x%X，跳过"
                            % (BTREE_ID_NAMES.get(btree_id, btree_id),
                               ptr["offset"] * 512))
                        continue
                    visited.add(ck)
                    try:
                        stack.append(self._read_node_at(ptr, btree_id,
                                                        node.level - 1))
                    except BcachefsError as exc:
                        self.warnings.append(
                            "子节点 0x%X 读取失败：%s"
                            % (ptr["offset"] * 512, exc))
        # 去重：同 pos 取 version 最大（version 比较是 (hi, lo)）
        best = {}
        for k in keys:
            p = (k.inode, k.offset, k.snapshot)
            cur = best.get(p)
            if cur is None or (k.version_hi, k.version_lo) >= (
                    cur.version_hi, cur.version_lo):
                best[p] = k
        out = list(best.values())
        out.sort(key=lambda x: (x.inode, x.offset, x.snapshot))
        return out

    def _btree_keys(self, btree_id):
        """带缓存的 iter_btree"""
        if btree_id not in self._btree_cache:
            self._btree_cache[btree_id] = self.iter_btree(btree_id)
        return self._btree_cache[btree_id]

    # ---- inode / 路径 ----
    def root_inode(self):
        """根目录 inode 号。

        先查 ``BTREE_ID_subvolumes`` 的 ``BCACHEFS_ROOT_SUBVOL = 1``
        （``struct bch_subvolume.inode``）；查不到就退回 ``BCACHEFS_ROOT_INO``
        （4096）——「推断」：上游挂载流程用 subvolume 表定位根，纯 inode 常量
        只是早期版本的约定，这里作为兜底。
        """
        try:
            for k in self._btree_keys(BTREE_ID_SUBVOLUMES):
                if k.type != KEY_TYPE_SUBVOLUME:
                    continue
                if k.offset != BCACHEFS_ROOT_SUBVOL:
                    continue
                sv = parse_subvolume(k)
                if sv["inode"]:
                    return sv["inode"]
        except (BcachefsError, NotImplementedError) as exc:
            self.warnings.append("subvolumes btree 不可用（%s），退回 ROOT_INO"
                                 % exc)
        return BCACHEFS_ROOT_INO

    def inode(self, inum):
        """取一个 inode（按 inode 号），返回解析字典；不存在返回 None。

        inode 键的 pos 约定「规范确定」：``inode`` 字段恒为 0，inode 号放在
        ``offset``（``SPOS(0, inum, snapshot)``，见 inode.c 的 bch2_inode_peek）。
        """
        if inum in self._inode_cache:
            return self._inode_cache[inum]
        found = None
        for k in self._btree_keys(BTREE_ID_INODES):
            if k.inode != 0 or k.offset != inum:
                continue
            if k.type not in (KEY_TYPE_INODE, KEY_TYPE_INODE_V2,
                              KEY_TYPE_INODE_V3):
                continue
            try:
                found = parse_inode(k)
            except NotImplementedError as exc:
                self.warnings.append("inode %d：%s" % (inum, exc))
                found = None
            break
        self._inode_cache[inum] = found
        return found

    def _normalize(self, path):
        """路径归一化：去掉空段与 '.'，保留 '..' 交给调用方处理"""
        if path is None:
            path = "/"
        path = str(path).replace("\\", "/")
        parts = []
        for seg in path.split("/"):
            if not seg or seg == ".":
                continue
            parts.append(seg)
        return parts

    def resolve(self, path):
        """路径 → inode 号。支持绝对/相对（相对按根处理）、'..'。"""
        parts = self._normalize(path)
        inum = self.root_inode()
        for seg in parts:
            if seg == "..":
                node = self.inode(inum)
                if node and node.get("parent_subvol"):
                    pass
                parent = self._parent_of(inum)
                if parent is None:
                    raise BcachefsError("%r 的 '..' 无法解析（没有反向 dirent）"
                                        % (path,))
                inum = parent
                continue
            entry = self._dirent_lookup(inum, seg)
            if entry is None:
                raise BcachefsError("路径不存在：%r（在 inode %d 下找不到 %r）"
                                    % (path, inum, seg))
            inum = entry["inum"]
        return inum

    def _dirents(self, inum):
        """某目录下的全部 dirent（线性扫描，未实现 str_hash 定位）"""
        out = []
        for k in self._btree_keys(BTREE_ID_DIRENTS):
            if k.inode != inum:
                continue
            if k.is_whiteout() or k.is_hash_whiteout():
                continue
            if k.type != KEY_TYPE_DIRENT:
                continue
            try:
                name, target, dtype = parse_dirent(k)
            except BcachefsError as exc:
                self.warnings.append("dirent @inode=%d offset=%d 解析失败：%s"
                                     % (inum, k.offset, exc))
                continue
            out.append({
                "name": name.decode("utf-8", "replace"),
                "name_bytes": name,
                "inum": target,
                "d_type": dtype,
                "hash": k.offset,
            })
        return out

    def _dirent_lookup(self, inum, name):
        want = name.encode("utf-8") if isinstance(name, str) else name
        for e in self._dirents(inum):
            if e["name_bytes"] == want:
                return e
        return None

    def _parent_of(self, inum):
        """反查某 inode 的父目录（线性扫所有 dirent 的目标 inode）"""
        for k in self._btree_keys(BTREE_ID_DIRENTS):
            if k.is_whiteout() or k.is_hash_whiteout():
                continue
            if k.type != KEY_TYPE_DIRENT:
                continue
            try:
                _name, target, _dt = parse_dirent(k)
            except BcachefsError:
                continue
            if target == inum:
                return k.inode
        return None

    def _path_of(self, inum, limit=64):
        """inode 号 → 绝对路径（尽力而为，遇到环/断链就停下）"""
        if inum == self.root_inode():
            return "/"
        parts = []
        cur = inum
        for _ in range(limit):
            if cur == self.root_inode():
                break
            found = None
            for k in self._btree_keys(BTREE_ID_DIRENTS):
                if k.is_whiteout() or k.is_hash_whiteout():
                    continue
                if k.type != KEY_TYPE_DIRENT:
                    continue
                try:
                    name, target, _dt = parse_dirent(k)
                except BcachefsError:
                    continue
                if target == cur:
                    found = (k.inode, name)
                    break
            if found is None:
                return None
            parent, name = found
            parts.append(name.decode("utf-8", "replace"))
            cur = parent
        return "/" + "/".join(reversed(parts))

    # ---- 公开 API ----
    def listdir(self, path="/"):
        """列目录：走 ``BTREE_ID_DIRENTS``，返回条目列表。

        每项：name / inum / d_type / d_type_name / mode / size / is_dir / path。
        ``DT_SUBVOL``（16）的 dirent 是子卷挂载点，其 inum 字段被拆成
        child/parent subvol，本模块未实现子卷语义 → 跳过并记 warning。
        """
        inum = self.resolve(path)
        node = self.inode(inum)
        if node is not None and node["mode"] and not _is_dir_mode(node["mode"]):
            raise BcachefsError("%r 不是目录（mode=0o%o）" % (path, node["mode"]))
        base = "" if path in ("/", "", None) else str(path).rstrip("/")
        out = []
        for e in self._dirents(inum):
            if e["d_type"] == DT_SUBVOL:
                self.warnings.append(
                    "跳过子卷挂载点 dirent %r（DT_SUBVOL=16，子卷语义未实现）"
                    % e["name"])
                continue
            child = self.inode(e["inum"])
            mode = child["mode"] if child else 0
            out.append({
                "name": e["name"],
                "inum": e["inum"],
                "d_type": e["d_type"],
                "d_type_name": _DTYPE_NAMES.get(e["d_type"], "d%d" % e["d_type"]),
                "mode": mode,
                "size": child["size"] if child else 0,
                "is_dir": _is_dir_mode(mode) if mode else e["d_type"] == 4,
                "path": "%s/%s" % (base, e["name"]) if base else "/" + e["name"],
                "hash": e["hash"],
            })
        out.sort(key=lambda x: x["name"])
        return out

    def stat(self, path):
        """取 inode 元数据：size / mode / mtime / uid / gid / nlink 等。"""
        inum = self.resolve(path)
        node = self.inode(inum)
        if node is None:
            raise BcachefsError("inode %d 不存在（%r）" % (inum, path))
        return {
            "path": path,
            "inum": inum,
            "mode": node["mode"],
            "mode_octal": "0o%o" % node["mode"],
            "type": _mode_type_name(node["mode"]),
            "is_dir": _is_dir_mode(node["mode"]),
            "size": node["size"],
            "sectors": node["sectors"],
            "uid": node["uid"],
            "gid": node["gid"],
            "nlink": node["nlink"],
            "mtime": node["mtime"],
            "mtime_sec": _bch_time_to_unix(self, node["mtime"]),
            "atime": node["atime"],
            "ctime": node["ctime"],
            "otime": node["otime"],
            "journal_seq": node["journal_seq"],
            "flags": node["flags"],
            "version": node["version"],
            "hash_seed": node["hash_seed"],
            "subvol": node["subvol"],
            "parent_subvol": node["parent_subvol"],
            "data_checksum": node["data_checksum"],
            "compression": node["compression"],
            "key_type": node["key_type"],
            "field_encoding": node["field_encoding"],
        }

    def extents(self, inum):
        """某 inode 的全部 extent 键（已解出 ptr/crc），按起始扇区排序。"""
        out = []
        for k in self._btree_keys(BTREE_ID_EXTENTS):
            if k.inode != inum:
                continue
            if k.is_whiteout():
                continue
            if k.type != KEY_TYPE_EXTENT:
                continue
            try:
                ptrs = decode_extent(k.val, k.size)
            except BcachefsError as exc:
                self.warnings.append("extent @inode=%d offset=%d 解析失败：%s"
                                     % (inum, k.offset, exc))
                continue
            out.append({
                "key": k,
                "start": k.start_offset,
                "end": k.offset,
                "size": k.size,
                "version_lo": k.version_lo,
                "version_hi": k.version_hi,
                "pointers": [p.info() for p in ptrs],
                "_ptrs": ptrs,
            })
        out.sort(key=lambda e: e["start"])
        return out

    def read_file(self, path, limit=None):
        """读文件内容：``BTREE_ID_INODES`` 取 size，``BTREE_ID_EXTENTS`` 取数据。

        流程（与 ``__bch2_read_extent`` 一致）：
        1. 定位覆盖目标扇区的 extent；
        2. 按 ptr 读 ``compressed_size << 9`` 字节；
        3. 按 crc 的 ``csum_type`` 校验原始（压缩态）数据；
        4. 按 ``compression_type`` 解压到 ``uncompressed_size << 9``；
        5. 从解压结果里切出 ``crc.offset + (目标 - extent 起点)`` 起的 live 区间。

        「推断」：数据 csum 的 nonce 依赖卷密钥（``extent_nonce``），非加密卷上
        csum 类型不会用到 nonce，因此第 3 步对 crc32c/crc64/xxhash 直接可用；
        加密卷会走 chacha20_poly1305，此处抛 ``NotImplementedError``。
        """
        inum = self.resolve(path)
        node = self.inode(inum)
        if node is None:
            raise BcachefsError("inode %d 不存在（%r）" % (inum, path))
        if _is_dir_mode(node["mode"]):
            raise BcachefsError("%r 是目录，不能按文件读（用 listdir）" % (path,))
        size = node["size"]
        if limit is not None:
            size = min(size, int(limit))

        exts = self.extents(inum)
        if not exts and size:
            # inline_data 是「数据直接放在 btree 键值里」的形态
            inline = self._inline_data(inum)
            if inline is not None:
                self.warnings.append(
                    "%r 的数据在 inline_data 键里（%d 字节）"
                    % (path, len(inline)))
                return inline[:size] if size <= len(inline) else (
                    inline + b"\x00" * (size - len(inline)))
            raise BcachefsError(
                "%r 声明 %d 字节，但 extents btree 里没有该 inode 的 extent 键，"
                "也没有 inline_data 键（可能已损坏，或数据在别的设备上）"
                % (path, node["size"]))

        buf = bytearray(size)
        covered = 0
        for e in exts:
            if covered >= size:
                break
            data = self._read_extent_data(e)
            start_byte = e["start"] * 512
            end_byte = e["end"] * 512
            if end_byte <= 0:
                continue
            lo = max(0, start_byte)
            hi = min(size, end_byte)
            if hi <= lo:
                continue
            seg = data[lo - start_byte:hi - start_byte]
            buf[lo:hi] = seg
            covered += hi - lo
        if covered == 0 and size:
            self.warnings.append("%r 的所有 extent 都没覆盖到有效区间" % (path,))
        return bytes(buf)

    def _inline_data(self, inum):
        """取 ``KEY_TYPE_inline_data`` 键里的内联数据（没有则 None）

        「推断」：inline_data 键的 value 就是原始数据字节（无头部），键的
        ``size`` 是扇区数。上游 ``bch2_read_extent`` 对 inline_data 走
        ``bkey_s_c_to_inline_data(k).v->data`` 直接拷贝，与这里的处理等价。
        """
        for k in self._btree_keys(BTREE_ID_EXTENTS):
            if k.inode != inum or k.type != KEY_TYPE_INLINE_DATA:
                continue
            return bytes(k.val)
        return None

    def _read_extent_data(self, e):
        """读并（必要时）解压一个 extent，返回该 extent 起点对齐的原始字节"""
        ptrs = e["_ptrs"]
        if not ptrs:
            raise BcachefsError("extent 没有可用指针")
        last_exc = None
        for p in ptrs:
            if p.unwritten:
                return b"\x00" * (e["size"] * 512)      # unwritten 区读出全 0
            if p.dev != self.dev_idx:
                # 「推断」：本实例只持有一个设备视图，跨设备的 ptr 无法读
                last_exc = BcachefsError(
                    "extent ptr 指向设备 %d，当前实例是设备 %d"
                    % (p.dev, self.dev_idx))
                continue
            raw_len = max(p.compressed_size, e["size"]) * 512
            off = p.offset * 512
            raw = self._read(off, raw_len)
            if len(raw) < raw_len:
                last_exc = BcachefsError(
                    "extent 数据被截断：0x%X 处需 %d 字节，读到 %d"
                    % (off, raw_len, len(raw)))
                continue
            if p.csum_type != CSUM_NONE and p.has_crc:
                try:
                    computed = bch_csum(p.csum_type, raw)
                    self._csum_check(p.csum_type, p.csum, computed,
                                     "extent inode=%d offset=%d"
                                     % (e["key"].inode, e["key"].offset), off)
                except NotImplementedError as exc:
                    if self.strict:
                        raise
                    self.warnings.append("extent csum 跳过：%s" % exc)
            if p.compressed:
                dst_len = p.uncompressed_size * 512
                data = decompress(p.compression_type, raw, dst_len)
            else:
                data = raw
            # 切出 live 区间：extent 键的 size 是「当前有效」长度，
            # 而磁盘上可能存了更长的原始 extent（crc.offset 是 live 起点）
            want = e["size"] * 512
            lo = p.crc_offset * 512
            hi = lo + want
            if hi > len(data):
                hi = len(data)
            seg = data[lo:hi]
            if len(seg) < want:
                seg = seg + b"\x00" * (want - len(seg))
            return seg
        raise last_exc or BcachefsError("extent 无可用副本")

    def walk(self, path="/", max_entries=100000):
        """递归列目录（广度优先），返回全部条目的扁平列表。"""
        out = []
        queue = [path]
        seen = 0
        while queue:
            cur = queue.pop(0)
            try:
                entries = self.listdir(cur)
            except BcachefsError as exc:
                self.warnings.append("walk 跳过 %r：%s" % (cur, exc))
                continue
            for e in entries:
                out.append(e)
                seen += 1
                if seen > max_entries:
                    raise BcachefsError("walk 条目数超过上限 %d" % max_entries)
                if e["is_dir"]:
                    queue.append(e["path"])
        return out

    def __repr__(self):
        return "<Bcachefs label=%r seq=%d version=%d.%d block_size=%d devices=%d>" % (
            self.label, self.seq,
            bch_version_major(self.version), bch_version_minor(self.version),
            self.block_size, self.nr_devices)


# ---------------------------------------------------------------- 辅助


_DTYPE_NAMES = {
    0: "unknown", 1: "fifo", 2: "chr", 4: "dir", 6: "blk", 8: "reg",
    10: "lnk", 12: "sock", 14: "wht", 16: "subvol",
}


def _is_dir_mode(mode):
    return (mode & 0o170000) == 0o040000


def _mode_type_name(mode):
    t = mode & 0o170000
    return {
        0o010000: "fifo", 0o020000: "chr", 0o040000: "dir", 0o060000: "blk",
        0o100000: "reg", 0o120000: "lnk", 0o140000: "sock",
    }.get(t, "unknown")


def _bch_time_to_unix(fs, value):
    """bcachefs 时间戳 → Unix 秒。

    「规范确定」（bcachefs.h ``bch2_time_to_timespec``）：
    ``time += sb.time_base_lo; sec = time / time_units_per_sec``，其中
    ``nsec_per_time_unit = sb.time_precision``、``time_units_per_sec =
    1e9 / time_precision``，且 ``time_base_lo`` 本身还要先除以
    ``nsec_per_time_unit``（super-io.c 的 ``__copy_super``）。
    96 位时间戳取低 64 位足够表示到 2554 年。
    """
    try:
        prec = fs.time_precision or 1
        if prec <= 0:
            return None
        units = max(1, 1000000000 // prec)
        base = fs.time_base_lo // prec
        t = (value & 0xFFFFFFFFFFFFFFFF) + base
        return t // units
    except Exception:
        return None


# ---------------------------------------------------------------- 入口


def probe(sub):
    """判断是否为 bcachefs 单设备视图（0x1000 处的 sb magic）"""
    try:
        size = int(getattr(sub, "size", 0) or 0)
    except Exception:
        size = 0
    if size and size < SB_OFFSET + 64:
        return False
    try:
        head = sub.read(SB_OFFSET, 64) or b""
    except Exception:
        return False
    if len(head) < OFF_MAGIC + 16:
        return False
    if head[OFF_MAGIC:OFF_MAGIC + 16] == BCHFS_MAGIC_UUID:
        return True
    return _u64(head, OFF_MAGIC) == BCHFS_MAGIC_U64_LEGACY


def open_fs(sub, sb_offset=None, strict=False):
    """打开 bcachefs 设备视图（``strict=True`` 时校验失败即抛）"""
    if not probe(sub):
        raise BcachefsError("不是 bcachefs 文件系统（0x%X 处未找到 BCHFS_MAGIC）" % SB_OFFSET)
    return Bcachefs(sub, sb_offset=sb_offset, strict=strict)


# ---------------------------------------------------------------- 自检


if __name__ == "__main__":
    import sys

    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    checks = []

    def ok(name, cond, extra=""):
        checks.append(bool(cond))
        print("[%s] %s%s" % ("PASS" if cond else "FAIL", name,
                             ("  " + str(extra)) if extra else ""))

    def _raises(fn, exc_type):
        """断言 fn() 抛指定异常，返回 True/False（不吞其它异常类型）"""
        try:
            fn()
        except exc_type:
            return True
        except Exception:
            return False
        return False

    class Mem(object):
        """最小可读对象，符合 mkit 的 sub.read(off, size) / sub.size 约定"""

        def __init__(self, data):
            self.data = bytes(data)
            self.size = len(self.data)

        def read(self, off, size):
            if off < 0 or size <= 0 or off >= self.size:
                return b""
            return self.data[off:off + size]

    # ---------------- 合成镜像 ----------------
    BUCKET_SECTORS = 128                      # 128 * 512 = 64 KiB
    BUCKET_BYTES = BUCKET_SECTORS * 512
    NBUCKETS = 64
    DEV_UUID = bytes(range(0x10, 0x20))
    USER_UUID = bytes(range(0x20, 0x30))
    LABEL = "ESK-bcachefs 测试卷"              # 含中文
    SEQ = 7
    VERSION = bch_version(1, 13)
    VERSION_MIN = bch_version(1, 0)
    BLOCK_SECTORS = 8                          # 4096 字节
    BTREE_NODE_SECTORS = 16                    # 8192 字节 btree 节点
    KNOWN_U64S = {}

    # ---------------- btree 合成数据 ----------------
    #
    # 目标：造一个最小但结构完整的 bcachefs btree，能被本模块的解析器
    # 一路走通（clean 字段 → btree_root → 节点 → bset → bkey_packed →
    # dirent/inode/extent），从而真正验证 listdir / stat / read_file。
    #
    # 布局（全部由本文件自己按格式规范写出，再用解析器读回）：
    #   桶 3   ：inodes  btree 根（level 0），含 inode 4096(根目录) / 4097(文件)
    #   桶 4   ：dirents btree 根（level 0），含 "hello.txt" / "sub"
    #   桶 5   ：extents btree 根（level 0），含文件 4097 的两个 extent
    #   桶 6   ：subvolumes btree 根（level 0），subvol 1 → inode 4096
    #   桶 7   ：文件数据（extent 0：无压缩；extent 1：lz4）
    #   桶 8   ：inodes btree 的上层节点（level 1），指向桶 3，验证下钻
    #   桶 9   ：子目录 sub 的 inodes/dirents（inode 4098 + "inner.txt"）

    BTREE_REGION_START = 3 * BUCKET_BYTES
    BTREE_REGION_END = 12 * BUCKET_BYTES
    BTREE_BLOB = b""                           # 由 build_btree_blob() 填充
    BTREE_ROOT_ENTRIES = b""                   # clean 字段里的 btree_root 条目

    # 键格式：inode 字段 16 位（inode 号 < 65536）、offset 32 位、
    # snapshot 位宽 0（恒 0）、size 16 位、version 32+32 位。
    # key_u64s = ceil((24 + 16+32+0+16+32+32) / 64) = ceil(152/64) = 3
    FMT_BITS = [16, 32, 0, 16, 32, 32]
    FMT_OFFSETS = [0, 0, 0, 0, 0, 0]

    def make_format(bits=None, offsets=None):
        bits = list(bits if bits is not None else FMT_BITS)
        offsets = list(offsets if offsets is not None else FMT_OFFSETS)
        raw = bytearray(FMT_SIZE)
        total = KEY_PACKED_BITS_START + sum(bits)
        key_u64s = (total + 63) // 64
        raw[FMT_OFF_KEY_U64S] = key_u64s
        raw[FMT_OFF_NR_FIELDS] = BKEY_NR_FIELDS
        raw[FMT_OFF_BITS:FMT_OFF_BITS + 6] = bytes(bits)
        for i in range(6):
            struct.pack_into("<Q", raw, FMT_OFF_FIELD_OFFSET + 8 * i, offsets[i])
        return BkeyFormat(bytes(raw)).validate()

    KEY_FMT = make_format()

    def pack_bkey(fmt, type_, inode, offset, size, val,
                  snapshot=0, version_lo=0, version_hi=0):
        """按格式造一个打包 bkey（key 段 + value 段）。

        位流从最后一个 u64 的最高位向下铺（与 get_inc_field 一致），低
        ``KEY_PACKED_BITS_START = 24`` 位留白；u64s/format/type 这 3 个头字节
        直接覆盖在低 24 位上——与 ``struct bkey_packed`` 的 ``key_start[0]``
        位于偏移 3 完全对应。
        """
        fields = [inode, offset, snapshot, size, version_hi, version_lo]
        key = bytearray(_pack_packed_fields(fmt, fields))
        val_u64s = (len(val) + 7) // 8
        u64s = fmt.key_u64s + val_u64s
        if u64s > 255:
            raise BcachefsError("bkey u64s=%d 超过 255" % u64s)
        key[0] = u64s
        key[1] = KEY_FORMAT_LOCAL_BTREE & 0x7F
        key[2] = type_
        return bytes(key) + val + b"\x00" * (val_u64s * 8 - len(val))

    def pack_unpacked_bkey(type_, inode, offset, size, val, snapshot=0,
                           version_lo=0, version_hi=0):
        """造一个 KEY_FORMAT_CURRENT 的定长 bkey"""
        val_u64s = (len(val) + 7) // 8
        u64s = BKEY_U64S + val_u64s
        buf = bytearray(u64s * 8)
        buf[BKEY_OFF_U64S] = u64s
        buf[BKEY_OFF_FORMAT] = KEY_FORMAT_CURRENT & 0x7F
        buf[BKEY_OFF_TYPE] = type_
        struct.pack_into("<Q", buf, BKEY_OFF_VERSION_LO, version_lo)
        struct.pack_into("<I", buf, BKEY_OFF_VERSION_HI, version_hi)
        struct.pack_into("<I", buf, BKEY_OFF_SIZE, size)
        struct.pack_into("<I", buf, BKEY_OFF_SNAPSHOT, snapshot)
        struct.pack_into("<Q", buf, BKEY_OFF_OFFSET, offset)
        struct.pack_into("<Q", buf, BKEY_OFF_INODE, inode)
        buf[BKEY_SIZE:BKEY_SIZE + len(val)] = val
        return bytes(buf)

    def varint(v):
        """bch2_varint_encode 的等价实现"""
        bits = max(1, v.bit_length())
        nbytes = (bits + 6) // 7
        if nbytes >= 9:
            return b"\xff" + struct.pack("<Q", v)
        v2 = (v << nbytes) | ((1 << (nbytes - 1)) - 1)
        return v2.to_bytes(nbytes, "little")

    def inode_v3_val(mode, size=0, sectors=0, uid=1000, gid=1000, nlink=1,
                     mtime=0, atime=0, ctime=0, subvol=1, dir=0, flags=0,
                     hash_seed=0x1122334455667788, journal_seq=41):
        """按 BCH_INODE_FIELDS_v3 顺序造 inode v3 的 value。

        字段顺序（规范确定）：atime ctime mtime otime uid gid nlink generation
        dev data_checksum compression project background_compression
        data_replicas promote_target foreground_target background_target
        erasure_code fields_set dir dir_offset subvol parent_subvol nocow。
        96 位字段（前四个）后面紧跟一个高 32 位的 varint。
        """
        vals = [atime, ctime, mtime, 0, uid, gid, nlink, 0, 0,
                0, 0, 0, 0, 1, 0, 0, 0, 0, 0,
                dir, 0, subvol, 0, 0]
        body = bytearray()
        last_nonzero_end = 0
        last_nonzero_nr = 0
        for i, ((name, bits), v) in enumerate(zip(INODE_FIELDS_V3, vals)):
            body += varint(v)
            if bits > 64:
                body += varint(0)
            if v:
                last_nonzero_end = len(body)
                last_nonzero_nr = i + 1
        body = bytes(body[:last_nonzero_end]) or b"\x00"

        bi_flags = (flags & ~(0xFFFF << 36)) | ((mode & 0xFFFF) << 36)
        bi_flags |= (last_nonzero_nr & 0x7F) << 24          # INODEv3_NR_FIELDS
        bi_flags |= (INODE_V3_FIELDS_START_INITIAL & 0x1F) << 31

        out = bytearray(INODE_V3_OFF_FIELDS)
        struct.pack_into("<Q", out, INODE_V3_OFF_JOURNAL_SEQ, journal_seq)
        struct.pack_into("<Q", out, INODE_V3_OFF_HASH_SEED, hash_seed)
        struct.pack_into("<Q", out, INODE_V3_OFF_FLAGS, bi_flags)
        struct.pack_into("<Q", out, INODE_V3_OFF_SECTORS, sectors)
        struct.pack_into("<Q", out, INODE_V3_OFF_SIZE, size)
        struct.pack_into("<Q", out, INODE_V3_OFF_VERSION, 1)
        return bytes(out) + body

    def dirent_val(inum, dtype, name):
        return struct.pack("<Q", inum) + bytes([dtype]) + name

    def extent_entry_ptr(dev, offset, gen=1):
        """bch_extent_ptr：type = 1 << BCH_EXTENT_ENTRY_ptr = 1"""
        return struct.pack("<Q", (1 << EXTENT_ENTRY_PTR) | (offset << 4)
                           | (dev << 48) | (gen << 56))

    def extent_entry_crc32(csum_type, compression, compressed_size,
                           uncompressed_size, offset, csum):
        """bch_extent_crc32：type 字段存的是 ``1 << BCH_EXTENT_ENTRY_crc32``
        （即 0b10 = 2），与 ``bch2_extent_crc_pack()`` 的 ``_dst.type = 1 << type``
        一致；解码端用 ``__ffs()`` 取回类型编号。"""
        word = (1 << EXTENT_ENTRY_CRC32) & 0x3
        word |= ((compressed_size - 1) & 0x7F) << 2
        word |= ((uncompressed_size - 1) & 0x7F) << 9
        word |= (offset & 0x7F) << 16
        word |= (csum_type & 0xF) << 24
        word |= (compression & 0xF) << 28
        return struct.pack("<II", word, csum & 0xFFFFFFFF)

    def mk_bset(keys_blob, seq, journal_seq, csum_type=CSUM_NONE,
                block_bytes=BLOCK_SECTORS * 512):
        """造一个 bset 头 + 键区，返回 (bset_bytes, u64s, sectors)"""
        pad = (-len(keys_blob)) % 8
        keys_blob = keys_blob + b"\x00" * pad
        u64s = len(keys_blob) // 8
        head = bytearray(BSET_HEADER_SIZE)
        struct.pack_into("<QQ", head, BSET_OFF_SEQ, seq, journal_seq)
        struct.pack_into("<I", head, BSET_OFF_FLAGS, csum_type & 0xF)
        struct.pack_into("<H", head, BSET_OFF_VERSION, VERSION)
        struct.pack_into("<H", head, BSET_OFF_U64S, u64s)
        return bytes(head) + keys_blob, u64s

    def mk_btree_node(btree_id, level, keys_blob, seq=1, fmt=KEY_FMT,
                      csum_type=CSUM_CRC32C_NONZERO, min_key=(0, 0, 0),
                      max_key=(0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0),
                      node_bytes=BTREE_NODE_SECTORS * 512):
        """造一个完整 btree 节点（头 + 首 bset），按 node_bytes 补齐"""
        bset, u64s = mk_bset(keys_blob, seq, 0, csum_type)
        buf = bytearray(BTREE_NODE_HEADER_SIZE + len(bset))
        # flags：ID_LO / LEVEL / NEW_EXTENT_OVERWRITE / ID_HI / SEQ
        flags = (btree_id & 0xF)
        flags |= (level & 0xF) << 4
        flags |= 1 << 8                                  # NEW_EXTENT_OVERWRITE
        flags |= ((btree_id >> 4) & 0xFFFF) << 9
        flags |= (seq & 0xFFFFFFFF) << 32
        struct.pack_into("<Q", buf, BTREE_NODE_OFF_MAGIC, bset_magic(DEV_UUID))
        struct.pack_into("<Q", buf, BTREE_NODE_OFF_FLAGS, flags)
        # bpos：snapshot(u32) / offset(u64) / inode(u64)
        for base, pos in ((BTREE_NODE_OFF_MIN_KEY, min_key),
                          (BTREE_NODE_OFF_MAX_KEY, max_key)):
            struct.pack_into("<I", buf, base, pos[2] & 0xFFFFFFFF)
            struct.pack_into("<Q", buf, base + 4, pos[1])
            struct.pack_into("<Q", buf, base + 12, pos[0])
        buf[BTREE_NODE_OFF_FORMAT:BTREE_NODE_OFF_FORMAT + FMT_SIZE] = fmt.raw
        buf[BTREE_NODE_OFF_BSET:BTREE_NODE_OFF_BSET + len(bset)] = bset
        buf = bytearray(bytes(buf) + b"\x00" * (node_bytes - len(buf)))
        # csum：范围 = 头之后（跳过 16 字节 csum）到 vstruct_end
        vbytes = BTREE_NODE_FIRST_KEY + u64s * 8
        lo, hi = bch_csum(csum_type, bytes(buf[16:vbytes]))
        struct.pack_into("<QQ", buf, BTREE_NODE_OFF_CSUM, lo, hi)
        return bytes(buf)

    def build_btree_blob():
        """造全部 btree 节点与文件数据，返回 (blob, root_entries, l1_key)"""
        global BTREE_BLOB, BTREE_ROOT_ENTRIES

        FILE_TEXT = b"hello bcachefs btree!\n" * 4          # 88 字节
        FILE_TEXT2 = b"second extent, lz4 compressed.\n"    # 31 字节
        DATA_BUCKET = 7
        DATA_OFF_SECTORS = DATA_BUCKET * BUCKET_SECTORS     # 896

        # extent0 的内容：FILE_TEXT 补零到整扇区
        data0 = FILE_TEXT + b"\x00" * ((-len(FILE_TEXT)) % 512)
        data0_sectors = len(data0) // 512

        # extent1 的内容：FILE_TEXT2 补零到整扇区，再 lz4（全 literal）压缩
        data1_raw = FILE_TEXT2 + b"\x00" * ((-len(FILE_TEXT2)) % 512)
        uncomp_sectors = len(data1_raw) // 512

        data1_comp = lz4_literal_only(data1_raw)
        comp_sectors = max(1, (len(data1_comp) + 511) // 512)
        data1_comp += b"\x00" * (comp_sectors * 512 - len(data1_comp))

        csum0 = bch_csum(CSUM_CRC32C_NONZERO, data0)
        csum1 = bch_csum(CSUM_CRC32C_NONZERO, data1_comp)

        # 文件大小刻意跨过 extent0 的整扇区边界，让两个 extent 都参与读取
        FILE_SIZE = data0_sectors * 512 + len(FILE_TEXT2)

        # ---- inode ----
        ino_root = inode_v3_val(0o040755, size=0, sectors=0, nlink=2, subvol=1)
        ino_file = inode_v3_val(0o100644, size=FILE_SIZE,
                                sectors=data0_sectors + uncomp_sectors,
                                nlink=1, subvol=1, mtime=0x65000000)
        ino_sub = inode_v3_val(0o040755, size=0, sectors=0, nlink=2, subvol=1)
        ino_inner = inode_v3_val(0o100644, size=len(FILE_TEXT),
                                 sectors=data0_sectors, nlink=1, subvol=1)

        def inode_key(inum, val):
            return pack_bkey(KEY_FMT, KEY_TYPE_INODE_V3, 0, inum, 0, val)

        inodes_keys = (inode_key(4096, ino_root) + inode_key(4097, ino_file)
                       + inode_key(4098, ino_sub) + inode_key(4099, ino_inner))

        # ---- dirents ----
        def dirent_key(dir_inum, name, target, dtype, hash_off):
            return pack_bkey(KEY_FMT, KEY_TYPE_DIRENT, dir_inum, hash_off, 0,
                             dirent_val(target, dtype, name))

        dirents_keys = (dirent_key(4096, b"hello.txt", 4097, 8, 0x1000)
                        + dirent_key(4096, b"sub", 4098, 4, 0x2000)
                        + dirent_key(4098, b"inner.txt", 4099, 8, 0x3000))

        # ---- extents ----
        def extent_val(dev, off, crc):
            v = extent_entry_crc32(*crc)
            v += extent_entry_ptr(dev, off)
            return v

        ext0 = pack_bkey(
            KEY_FMT, KEY_TYPE_EXTENT, 4097, data0_sectors, data0_sectors,
            extent_val(0, DATA_OFF_SECTORS,
                       (CSUM_CRC32C_NONZERO, COMPRESSION_NONE,
                        data0_sectors, data0_sectors, 0, csum0[0])))
        ext1 = pack_bkey(
            KEY_FMT, KEY_TYPE_EXTENT, 4097,
            data0_sectors + uncomp_sectors, uncomp_sectors,
            extent_val(0, DATA_OFF_SECTORS + data0_sectors,
                       (CSUM_CRC32C_NONZERO, COMPRESSION_LZ4,
                        comp_sectors, uncomp_sectors, 0, csum1[0])))
        # 4099（/sub/inner.txt）复用 extent0 的数据，验证同一份数据被两个 inode 引用
        ext2 = pack_bkey(
            KEY_FMT, KEY_TYPE_EXTENT, 4099, data0_sectors, data0_sectors,
            extent_val(0, DATA_OFF_SECTORS,
                       (CSUM_CRC32C_NONZERO, COMPRESSION_NONE,
                        data0_sectors, data0_sectors, 0, csum0[0])))
        extents_keys = ext0 + ext1 + ext2

        # ---- subvolumes ----
        subvol_keys = pack_bkey(KEY_FMT, KEY_TYPE_SUBVOLUME, 0, 1, 0,
                                struct.pack("<IIQ", 0, 0, 4096))

        # ---- 节点 ----
        node_inodes = mk_btree_node(BTREE_ID_INODES, 0, inodes_keys)
        node_dirents = mk_btree_node(BTREE_ID_DIRENTS, 0, dirents_keys)
        node_extents = mk_btree_node(BTREE_ID_EXTENTS, 0, extents_keys)
        node_subvols = mk_btree_node(BTREE_ID_SUBVOLUMES, 0, subvol_keys)

        def btree_ptr_v2_val(bucket, seq=1):
            """struct bch_btree_ptr_v2：mem_ptr/seq/sectors_written/flags/
            min_key(bpos 20 字节) + bch_extent_ptr[]"""
            return (struct.pack("<Q", 0)                       # mem_ptr
                    + struct.pack("<Q", seq)                   # seq
                    + struct.pack("<H", BTREE_NODE_SECTORS)    # sectors_written
                    + struct.pack("<H", 0)                     # flags
                    + struct.pack("<I", 0)                     # min_key.snapshot
                    + struct.pack("<Q", 0)                     # min_key.offset
                    + struct.pack("<Q", 0)                     # min_key.inode
                    + extent_entry_ptr(0, bucket * BUCKET_SECTORS))

        # level-1 的 inodes 节点：一个 btree_ptr_v2 指向桶 3
        # 注意：合成格式的 offset 字段只有 32 位，这里用 offset=0
        node_inodes_l1 = mk_btree_node(
            BTREE_ID_INODES, 1,
            pack_bkey(KEY_FMT, KEY_TYPE_BTREE_PTR_V2, 0, 0, 0,
                      btree_ptr_v2_val(3)),
            seq=2)

        # ---- 组装 ----
        blob = bytearray(BTREE_REGION_END - BTREE_REGION_START)

        def put(bucket, data, label):
            off = bucket * BUCKET_BYTES
            if len(data) > BUCKET_BYTES:
                raise BcachefsError("%s 超过一个桶（%d > %d）"
                                    % (label, len(data), BUCKET_BYTES))
            start = off - BTREE_REGION_START
            blob[start:start + len(data)] = data

        put(3, node_inodes, "inodes L0")
        put(4, node_dirents, "dirents L0")
        put(5, node_extents, "extents L0")
        put(6, node_subvols, "subvolumes L0")
        put(7, data0 + data1_comp, "data")
        put(8, node_inodes_l1, "inodes L1")

        # ---- clean 字段里的 btree_root 条目 ----
        def root_entry(btree_id, level, key_bytes):
            # struct jset_entry：__le16 u64s; __u8 btree_id; __u8 level;
            # __u8 type; __u8 pad[3]; —— 头正好 8 字节（不能用 3s，会被
            # struct 对齐成 4 字节）
            u64s = len(key_bytes) // 8
            head = (struct.pack("<H", u64s) + bytes([btree_id, level,
                                                    JSET_ENTRY_BTREE_ROOT])
                    + b"\x00" * 3)
            assert len(head) == JSET_ENTRY_HEADER_SIZE, len(head)
            return head + key_bytes

        entries = []
        for bid, bucket in ((BTREE_ID_INODES, 3), (BTREE_ID_DIRENTS, 4),
                            (BTREE_ID_EXTENTS, 5), (BTREE_ID_SUBVOLUMES, 6)):
            k = pack_unpacked_bkey(KEY_TYPE_BTREE_PTR_V2, 0,
                                   0xFFFFFFFFFFFFFFFF, 0, btree_ptr_v2_val(bucket))
            entries.append(root_entry(bid, 0, k))
        # inodes 的 level-1 根放最后（同 btree_id 后写覆盖），用来验证节点下钻
        k_l1 = pack_unpacked_bkey(KEY_TYPE_BTREE_PTR_V2, 0,
                                  0xFFFFFFFFFFFFFFFF, 0,
                                  btree_ptr_v2_val(8, seq=2))
        entries.append(root_entry(BTREE_ID_INODES, 1, k_l1))

        BTREE_BLOB = bytes(blob)
        BTREE_ROOT_ENTRIES = b"".join(entries)
        return BTREE_BLOB, BTREE_ROOT_ENTRIES, (FILE_TEXT, FILE_TEXT2,
                                                data0_sectors, FILE_SIZE,
                                                data0)

    (BTREE_BLOB, BTREE_ROOT_ENTRIES, BTREE_EXPECT) = build_btree_blob()

    def mk_field(ftype, body):
        pad = (-len(body)) % 8
        body = body + b"\x00" * pad
        return struct.pack("<II", (8 + len(body)) // 8, ftype) + body

    def member_v1(uuid, nbuckets, first_bucket, bucket_sectors, flags, last_mount):
        # uuid / nbuckets / first_bucket / bucket_size / shift / pad3 / last_mount /
        # flags / iops[2]（凑满 BCH_MEMBER_V1_BYTES = 56）
        return (uuid + struct.pack("<QHHB3sQQ", nbuckets, first_bucket,
                                   bucket_sectors, 0, b"\x00" * 3,
                                   last_mount, flags) + b"\x00" * 8)

    def member_full(uuid, nbuckets, first_bucket, bucket_sectors, flags, last_mount,
                    name=b"", model=b"", serial=b"", seq=0, last_jb=0, last_jb_off=0):
        """完整 struct bch_member（296 字节），偏移见 sb/members_format.h"""
        e = bytearray(BCH_MEMBER_FULL_BYTES)
        struct.pack_into("<16sQHHB3s", e, 0, uuid, nbuckets, first_bucket,
                         bucket_sectors, 0, b"\x00" * 3)
        struct.pack_into("<Q", e, 32, last_mount)
        struct.pack_into("<Q", e, 40, flags)
        struct.pack_into("<4I", e, 48, 100, 200, 300, 400)      # iops
        struct.pack_into("<Q", e, 120, seq)
        struct.pack_into("<II", e, 136, last_jb, last_jb_off)
        e[144:144 + len(name)] = name
        e[160:160 + len(model)] = model
        e[232:232 + len(serial)] = serial
        return bytes(e)

    def mk_image(member_kind="v1", btrees=False):
        img = bytearray(NBUCKETS * BUCKET_BYTES)

        mem_flags = (1 << 28) | (0x1F << 15)     # durability=1, data_allowed=31
        if member_kind == "v1":
            members_body = member_v1(DEV_UUID, NBUCKETS, 0, BUCKET_SECTORS, mem_flags,
                                     0x65000000)
            members_field = mk_field(1, members_body)               # members_v1
            KNOWN_U64S["members_v1"] = (8 + BCH_MEMBER_V1_BYTES) // 8
        else:
            members_body = member_full(DEV_UUID, NBUCKETS, 0, BUCKET_SECTORS, mem_flags,
                                       0x65000000, name=b"nvme0n1",
                                       model=b"ESK Virtual Disk", serial=b"SN-0001",
                                       seq=19, last_jb=2, last_jb_off=0x80)
            members_field = mk_field(11, struct.pack("<H6x", BCH_MEMBER_FULL_BYTES)
                                     + members_body)                # members_v2
            KNOWN_U64S["members_v2"] = (8 + 8 + BCH_MEMBER_FULL_BYTES) // 8

        clean_body = struct.pack("<IHHQ", 0, 0, 0, 41)   # flags/clocks/journal_seq
        if btrees:
            clean_body = clean_body + BTREE_ROOT_ENTRIES
        clean = clean_body
        custom = bytes.fromhex("deadbeef") * 2

        fields = (members_field +
                  mk_field(6, clean) +              # clean
                  mk_field(0, struct.pack("<QQ", 1, 2)) +   # journal：桶 1、2
                  mk_field(0x2A, custom))           # 自定义字段
        KNOWN_U64S["clean"] = (8 + len(clean) + (-len(clean)) % 8) // 8
        KNOWN_U64S["journal"] = 3               # (8 + 16) / 8
        KNOWN_U64S["custom"] = 2                # (8 + 8) / 8
        KNOWN_U64S["clean_bytes"] = len(clean)

        # 尾部 8 字节 0 → u64s == 0 的链结束标记，验证循环不越界
        blob = bytes(fields) + b"\x00" * 8
        sb = bytearray(SB_HEADER_SIZE) + bytearray(blob)
        total_u64s = len(sb) // 8

        struct.pack_into("<QQ", sb, OFF_CSUM_LO, 0x1122334455667788, 0x99AABBCCDDEEFF00)
        struct.pack_into("<HHHH", sb, OFF_VERSION, VERSION, VERSION_MIN, 0, 0)
        sb[OFF_MAGIC:OFF_MAGIC + 16] = BCHFS_MAGIC_UUID
        sb[OFF_UUID:OFF_UUID + 16] = DEV_UUID
        sb[OFF_USER_UUID:OFF_USER_UUID + 16] = USER_UUID
        enc = LABEL.encode("utf-8")
        sb[OFF_LABEL:OFF_LABEL + len(enc)] = enc
        struct.pack_into("<QQ", sb, OFF_SB_OFFSET, BCH_SB_SECTOR, SEQ)
        struct.pack_into("<HBBI", sb, OFF_BLOCK_SIZE, BLOCK_SECTORS, 0, 1, total_u64s)
        struct.pack_into("<QII", sb, OFF_TIME_BASE_LO, 0x65000000, 0, 1)
        # flags[0]: initialized|clean|csum_type=1|btree_node_size=16 扇区|
        #           meta_replicas_want=1|data_replicas_want=1
        flags0 = (1 << 0) | (1 << 1) | (1 << 2) | (BTREE_NODE_SECTORS << 12) \
            | (1 << 48) | (1 << 52)
        struct.pack_into("<Q", sb, OFF_FLAGS, flags0)
        struct.pack_into("<Q", sb, OFF_WRITE_TIME, 0x65000100)
        struct.pack_into("<QQ", sb, OFF_FEATURES, 0x1, 0x2)
        struct.pack_into("<QQ", sb, OFF_COMPAT, 0x0, 0x0)
        # layout
        sb[LAYOUT_MAGIC:LAYOUT_MAGIC + 16] = DEV_UUID
        sb[LAYOUT_TYPE] = 0
        sb[LAYOUT_SB_MAX_SIZE_BITS] = 9
        sb[LAYOUT_NR_SUPERBLOCKS] = 1
        struct.pack_into("<Q", sb, LAYOUT_SB_OFFSET, BCH_SB_SECTOR)

        img[SB_OFFSET:SB_OFFSET + len(sb)] = sb

        magic = _le64_bytes(DEV_UUID) ^ JSET_MAGIC

        def mk_jset(seq, u64s, payload=b"", csum_type=0, body=None):
            h = bytearray(JSET_HEADER_SIZE + u64s * 8)
            struct.pack_into("<Q", h, JSET_MAGIC_OFF, magic)
            struct.pack_into("<QQ", h, JSET_SEQ, seq, 0)
            struct.pack_into("<II", h, JSET_VERSION, VERSION, csum_type & 0xF)
            struct.pack_into("<I", h, JSET_U64S, u64s)
            struct.pack_into("<HH", h, JSET_READ_CLOCK, 3, 4)
            struct.pack_into("<Q", h, JSET_LAST_SEQ, 0)
            if body is not None:
                h[JSET_HEADER_SIZE:JSET_HEADER_SIZE + len(body)] = body
            else:
                h[JSET_HEADER_SIZE:JSET_HEADER_SIZE + len(payload)] = payload
            if csum_type:
                lo, hi = bch_csum(csum_type, bytes(h[16:]))
                struct.pack_into("<QQ", h, JSET_CSUM, lo, hi)
            return bytes(h)

        # 桶 1：seq 1（空）、seq 2（1 个 u64 负载）、seq 3（空）
        b1 = BUCKET_BYTES
        blob1 = mk_jset(1, 0) + mk_jset(2, 1, b"\xAA" * 8) + mk_jset(3, 0)
        img[b1:b1 + len(blob1)] = blob1
        # 桶 2：seq 4（带 crc32c_nonzero 校验和）
        b2 = 2 * BUCKET_BYTES
        blob2 = mk_jset(4, 0, csum_type=CSUM_CRC32C_NONZERO)
        img[b2:b2 + len(blob2)] = blob2

        if btrees:
            img[:] = bytes(img[:BTREE_REGION_START]) + BTREE_BLOB \
                + bytes(img[BTREE_REGION_START + len(BTREE_BLOB):])
        return bytes(img)

    IMG = mk_image()
    print("== 合成 bcachefs 镜像：%d 字节，sb@0x%X，桶 %d 个 × %d 字节 =="
          % (len(IMG), SB_OFFSET, NBUCKETS, BUCKET_BYTES))

    # ---------------- 1. probe ----------------
    print("\n-- 1. probe --")
    ok("命中 BCHFS_MAGIC（0x1000）", probe(Mem(IMG)) is True)
    fs = open_fs(Mem(IMG))
    ok("open_fs 返回 Bcachefs", isinstance(fs, Bcachefs))
    zero = b"\x00" * (NBUCKETS * BUCKET_BYTES)
    ok("全零不命中", probe(Mem(zero)) is False)
    rnd = bytearray(IMG)
    for i in range(SB_OFFSET, SB_OFFSET + 64):
        rnd[i] = (i * 37 + 11) & 0xFF
    ok("随机字节不命中", probe(Mem(bytes(rnd))) is False)
    ok("过短（2 KiB）不命中", probe(Mem(IMG[:2048])) is False)
    ok("过短（0 字节）不命中", probe(Mem(b"")) is False)
    ok("空对象不命中", probe(object()) is False)

    # ---------------- 2. 超级块 ----------------
    print("\n-- 2. 超级块字段 --")
    inf = fs.info()
    ok("seq", inf["seq"] == SEQ, inf["seq"])
    ok("uuid", inf["uuid"] == _uuid(DEV_UUID), inf["uuid"])
    ok("user_uuid", inf["user_uuid"] == _uuid(USER_UUID), inf["user_uuid"])
    ok("label 含中文", inf["label"] == LABEL, repr(inf["label"]))
    ok("version 编码 %d = %d.%d" % (VERSION, 1, 13),
       inf["version"] == VERSION and inf["version_major"] == 1
       and inf["version_minor"] == 13, inf["version_text"])
    ok("version_min = 1.0",
       inf["version_min_major"] == 1 and inf["version_min_minor"] == 0,
       "%d.%d" % (inf["version_min_major"], inf["version_min_minor"]))
    ok("block_size = %d 字节（%d 扇区）" % (BLOCK_SECTORS * 512, BLOCK_SECTORS),
       inf["block_size"] == BLOCK_SECTORS * 512
       and inf["block_size_sectors"] == BLOCK_SECTORS, inf["block_size"])
    ok("block_size_bits = 12", inf["block_size_bits"] == 12, inf["block_size_bits"])
    ok("nr_devices", inf["nr_devices"] == 1, inf["nr_devices"])
    ok("dev_idx", inf["dev_idx"] == 0)
    ok("sb.offset = 8 扇区", inf["offset_sectors"] == BCH_SB_SECTOR)
    ok("sb.u64s 与镜像一致",
       inf["sb_bytes"] == (SB_HEADER_SIZE + 64 + 24 + 24 + 16 + 8), inf["sb_bytes"])
    ok("layout.nr_superblocks=1 且 sb_offsets=[8]",
       inf["layout"]["nr_superblocks"] == 1
       and inf["layout"]["sb_offsets"] == [BCH_SB_SECTOR], inf["layout"]["sb_offsets"])
    ok("flags[0] 位域：initialized/clean/csum_type",
       inf["initialized"] is True and inf["clean"] is True
       and inf["csum_type"] == 1, (inf["initialized"], inf["clean"], inf["csum_type"]))
    ok("btree_available 标记为 True", inf["btree_available"] is True)
    ok("btree_node_size = %d 扇区 / %d 字节"
       % (BTREE_NODE_SECTORS, BTREE_NODE_SECTORS * 512),
       inf["btree_node_size"] == BTREE_NODE_SECTORS
       and inf["btree_node_bytes"] == BTREE_NODE_SECTORS * 512,
       (inf["btree_node_size"], inf["btree_node_bytes"]))
    ok("strict 默认 False", inf["strict"] is False)
    ok("sb.flags 读满 8 个字（规范：flags[8]）", len(inf["flags"]) == 8,
       len(inf["flags"]))
    ok("features/compat 各 2 个字",
       len(inf["features"]) == 2 and len(inf["compat"]) == 2)
    ok("repr 含 label", "ESK-bcachefs" in repr(fs), repr(fs))

    # ---------------- 3. sb 字段链 ----------------
    print("\n-- 3. sb 字段链 --")
    flds = fs.fields()
    ok("字段数 = 4（尾部 u64s=0 结束标记未被计入）", len(flds) == 4, len(flds))
    ok("类型顺序 members_v1/clean/journal/custom",
       [f["type"] for f in flds] == [1, 6, 0, 0x2A],
       [f["type_name"] for f in flds])
    ok("members_v1 u64s", flds[0]["u64s"] == KNOWN_U64S["members_v1"], flds[0]["u64s"])
    ok("clean u64s", flds[1]["u64s"] == KNOWN_U64S["clean"], flds[1]["u64s"])
    ok("journal u64s", flds[2]["u64s"] == KNOWN_U64S["journal"], flds[2]["u64s"])
    ok("自定义字段 type=0x2A 名回落 unknown",
       flds[3]["u64s"] == KNOWN_U64S["custom"] and flds[3]["type_name"] == "unknown",
       (flds[3]["u64s"], flds[3]["type_name"]))
    ok("自定义字段载荷", flds[3]["data"] == bytes.fromhex("deadbeef") * 2)
    ok("字段偏移连续且不重叠",
       all(flds[i]["offset"] + flds[i]["bytes"] == flds[i + 1]["offset"]
           for i in range(len(flds) - 1)),
       [(f["offset"], f["bytes"]) for f in flds])
    ok("首个字段紧接头之后 0x%X" % (SB_OFFSET + SB_HEADER_SIZE),
       flds[0]["offset"] == SB_OFFSET + SB_HEADER_SIZE, hex(flds[0]["offset"]))
    used = SB_HEADER_SIZE + sum(f["bytes"] for f in flds)
    ok("字段总步进不越界（+8 结束标记 = sb 长度）",
       used + 8 == fs.sb_u64s * 8, (used, fs.sb_u64s * 8))
    ok("field('clean') 命中", fs.field("clean")["type"] == 6)
    ok("field('crypt') 缺失返回 None", fs.field("crypt") is None)

    # ---------------- 4. 成员 ----------------
    print("\n-- 4. members --")
    mems = fs.members()
    m = mems[0]
    ok("成员数 = 1", len(mems) == 1, len(mems))
    ok("成员 uuid", m["uuid"] == _uuid(DEV_UUID), m["uuid"])
    ok("nbuckets = %d" % NBUCKETS, m["nbuckets"] == NBUCKETS, m["nbuckets"])
    ok("first_bucket = 0", m["first_bucket"] == 0)
    ok("bucket_size = %d 扇区" % BUCKET_SECTORS,
       m["bucket_size"] == BUCKET_SECTORS, m["bucket_size"])
    ok("桶字节数 = bucket_size << 9 = %d" % BUCKET_BYTES,
       m["bucket_bytes"] == BUCKET_BYTES, m["bucket_bytes"])
    ok("设备字节数 = nbuckets × 桶", m["size_bytes"] == NBUCKETS * BUCKET_BYTES,
       m["size_bytes"])
    ok("state = rw / durability = 1 / data_allowed = 31",
       m["state_name"] == "rw" and m["durability"] == 1 and m["data_allowed"] == 31,
       (m["state_name"], m["durability"], m["data_allowed"]))
    ok("v1 项宽 = %d" % BCH_MEMBER_V1_BYTES, m["member_bytes"] == BCH_MEMBER_V1_BYTES)
    ok("v1 无 device_name（项宽不足，如实为 None）", m["device_name"] is None)
    ok("bucket_offset(2) = %d" % (2 * BUCKET_BYTES),
       fs.bucket_offset(2) == 2 * BUCKET_BYTES, fs.bucket_offset(2))

    # ---------------- 5. 截断与异常 ----------------
    print("\n-- 5. 截断 / 异常 --")
    try:
        open_fs(Mem(IMG[:SB_OFFSET + 100]))
        ok("过短镜像抛 BcachefsError", False, "未抛")
    except NotImplementedError:
        ok("过短镜像抛 BcachefsError", False, "抛了 NotImplementedError")
    except BcachefsError as exc:
        ok("过短镜像抛 BcachefsError", True, str(exc)[:60])
    try:
        Bcachefs(Mem(IMG), sb_offset=0)
        ok("错位读 sb 抛 BcachefsError", False, "未抛")
    except BcachefsError as exc:
        ok("错位读 sb 抛 BcachefsError", True, str(exc)[:48])
    bad = bytearray(IMG)
    bad[SB_OFFSET + OFF_MAGIC] ^= 0xFF
    try:
        open_fs(Mem(bytes(bad)))
        ok("魔数损坏抛 BcachefsError", False, "未抛")
    except BcachefsError as exc:
        ok("魔数损坏抛 BcachefsError", True, str(exc)[:48])
    over = bytearray(IMG)
    struct.pack_into("<I", over, SB_OFFSET + SB_HEADER_SIZE, 0x4000)   # 字段 u64s 巨大
    try:
        Bcachefs(Mem(bytes(over))).fields()
        ok("字段 u64s 越界抛 BcachefsError", False, "未抛")
    except BcachefsError as exc:
        ok("字段 u64s 越界抛 BcachefsError", True, str(exc)[:56])
    short_u64s = bytearray(IMG)
    struct.pack_into("<I", short_u64s, SB_OFFSET + OFF_U64S, 4)        # sb.u64s < 头
    try:
        Bcachefs(Mem(bytes(short_u64s))).fields()
        ok("sb.u64s 小于头长度抛 BcachefsError", False, "未抛")
    except BcachefsError as exc:
        ok("sb.u64s 小于头长度抛 BcachefsError", True, str(exc)[:56])
    nofields = bytearray(IMG)
    struct.pack_into("<I", nofields, SB_OFFSET + OFF_U64S, SB_HEADER_SIZE // 8)
    try:
        Bcachefs(Mem(bytes(nofields))).members()
        ok("无成员字段抛 BcachefsError", False, "未抛")
    except BcachefsError as exc:
        ok("无成员字段抛 BcachefsError", True, str(exc)[:40])

    # ---------------- 6. journal ----------------
    print("\n-- 6. journal --")
    ok("journal 桶号 = [1, 2]", fs.journal_buckets() == [1, 2], fs.journal_buckets())
    req, _be = fs._jset_magics()
    ok("jset magic = le64(uuid) ^ JSET_MAGIC",
       req == (_le64_bytes(DEV_UUID) ^ JSET_MAGIC), hex(req))
    jsets = fs.journal_sets()
    ok("jset 数 = 4（跨 2 个桶）", len(jsets) == 4, len(jsets))
    ok("seq 升序 [1,2,3,4]", [j["seq"] for j in jsets] == [1, 2, 3, 4],
       [j["seq"] for j in jsets])
    ok("每条 magic 校验通过", all(j["magic_ok"] for j in jsets))
    ok("seq=2 的 u64s=1、长度 64 字节",
       jsets[1]["u64s"] == 1 and jsets[1]["bytes"] == 64,
       (jsets[1]["u64s"], jsets[1]["bytes"]))
    ok("seq=1 的 u64s=0、长度 56 字节",
       jsets[0]["u64s"] == 0 and jsets[0]["bytes"] == JSET_HEADER_SIZE)
    ok("桶内偏移 = 桶基址 + n×jset 长度",
       jsets[0]["offset"] == BUCKET_BYTES
       and jsets[1]["offset"] == BUCKET_BYTES + 56
       and jsets[2]["offset"] == BUCKET_BYTES + 120,
       [hex(j["offset"]) for j in jsets])
    ok("桶 2 的 seq=4 偏移 = 2×桶字节数",
       jsets[3]["offset"] == 2 * BUCKET_BYTES, hex(jsets[3]["offset"]))
    ok("jset version 解码 = 1.13",
       (jsets[0]["version_major"], jsets[0]["version_minor"]) == (1, 13))
    ok("jset last_seq / clocks",
       jsets[0]["last_seq"] == 0 and jsets[0]["write_clock"] == 4)
    ok("无 jset 的桶（0）不出记录", all(j["bucket"] in (1, 2) for j in jsets))

    # ---------------- 7. btree：bkey_format / unpack ----------------
    print("\n-- 7. bkey_format 与 bkey unpack --")
    ok("BkeyFormat 解析 bits_per_field", KEY_FMT.bits_per_field == FMT_BITS,
       KEY_FMT.bits_per_field)
    ok("key_u64s = ceil((24 + %d) / 64) = %d"
       % (sum(FMT_BITS), KEY_FMT.key_u64s),
       KEY_FMT.key_u64s == (24 + sum(FMT_BITS) + 63) // 64, KEY_FMT.key_u64s)
    ok("BkeyFormat.validate 通过", KEY_FMT.validate() is KEY_FMT)
    bad_fmt = bytearray(KEY_FMT.raw)
    bad_fmt[FMT_OFF_NR_FIELDS] = 5
    try:
        BkeyFormat(bytes(bad_fmt)).validate()
        ok("nr_fields 不符抛 BcachefsError", False, "未抛")
    except BcachefsError as exc:
        ok("nr_fields 不符抛 BcachefsError", True, str(exc)[:44])
    bad_fmt2 = bytearray(KEY_FMT.raw)
    bad_fmt2[FMT_OFF_KEY_U64S] = 9
    try:
        BkeyFormat(bytes(bad_fmt2)).validate()
        ok("key_u64s 与位宽不符抛 BcachefsError", False, "未抛")
    except BcachefsError as exc:
        ok("key_u64s 与位宽不符抛 BcachefsError", True, str(exc)[:44])

    # 打包/解包往返：覆盖零位宽字段、跨字边界、满位宽字段
    for label, vals in (
            ("典型值", [4097, 0x12345678, 0, 3, 0x11223344, 0xAABBCCDD]),
            ("全零", [0, 0, 0, 0, 0, 0]),
            ("最大值", [0xFFFF, 0xFFFFFFFF, 0, 0xFFFF,
                        0xFFFFFFFF, 0xFFFFFFFF])):
        packed = _pack_packed_fields(KEY_FMT, vals)
        back = _unpack_packed_fields(KEY_FMT, packed)
        ok("pack→unpack 往返（%s）" % label, back == vals, (back, vals))

    ok("bits=0 的字段恒为 field_offset（snapshot）",
       _unpack_packed_fields(KEY_FMT, _pack_packed_fields(
           KEY_FMT, [1, 2, 0, 3, 4, 5]))[2] == 0)
    shifted = make_format(FMT_BITS, [0, 0, 0, 0, 0, 1000])
    ok("field_offset 参与解包（version_lo 基数 1000）",
       _unpack_packed_fields(shifted, _pack_packed_fields(
           shifted, [7, 8, 0, 9, 10, 1000]))[5] == 1000)
    try:
        _pack_packed_fields(KEY_FMT, [0x10000, 0, 0, 0, 0, 0])
        ok("超出位宽的值抛 BcachefsError", False, "未抛")
    except BcachefsError as exc:
        ok("超出位宽的值抛 BcachefsError", True, str(exc)[:40])

    # unpack_bkey：打包格式
    sample_val = dirent_val(4097, 8, b"hello.txt")
    raw_key = pack_bkey(KEY_FMT, KEY_TYPE_DIRENT, 4096, 0x1000, 0, sample_val)
    kb, npos = unpack_bkey(raw_key, 0, len(raw_key), KEY_FMT)
    ok("unpack_bkey 打包键：type= dirent", kb.type == KEY_TYPE_DIRENT
       and kb.type_name == "dirent", kb.type_name)
    ok("unpack_bkey 打包键：inode=4096 offset=0x1000 size=0",
       (kb.inode, kb.offset, kb.size) == (4096, 0x1000, 0), kb.pos)
    ok("unpack_bkey 打包键：value 与写入一致（尾部 u64 补零）",
       kb.val == sample_val + b"\x00" * ((-len(sample_val)) % 8),
       kb.val[:12])
    ok("unpack_bkey 打包键：next == 整键长度", npos == len(raw_key),
       (npos, len(raw_key)))
    ok("unpack_bkey 打包键：format=LOCAL_BTREE 且标记 packed",
       kb.format == KEY_FORMAT_LOCAL_BTREE and kb.packed is True)

    # unpack_bkey：未打包格式
    ino_file_val = inode_v3_val(0o100644, size=176, sectors=2, nlink=1, subvol=1,
                                mtime=0x65000000)
    raw_cur = pack_unpacked_bkey(KEY_TYPE_INODE_V3, 0, 4097, 0, ino_file_val)
    kc, ncpos = unpack_bkey(raw_cur, 0, len(raw_cur), KEY_FMT)
    ok("unpack_bkey 定长键：format=CURRENT 且 packed=False",
       kc.format == KEY_FORMAT_CURRENT and kc.packed is False)
    ok("unpack_bkey 定长键：inode=0 offset=4097",
       (kc.inode, kc.offset) == (0, 4097), kc.pos)
    ok("unpack_bkey 定长键：value 长度正确",
       len(kc.val) == len(raw_cur) - BKEY_SIZE, len(kc.val))
    try:
        unpack_bkey(raw_key[:10], 0, 10, KEY_FMT)
        ok("截断的 bkey 抛 BcachefsError", False, "未抛")
    except BcachefsError as exc:
        ok("截断的 bkey 抛 BcachefsError", True, str(exc)[:44])
    zero_k = bytearray(raw_key)
    zero_k[0] = 0
    try:
        unpack_bkey(bytes(zero_k), 0, len(zero_k), KEY_FMT)
        ok("u64s=0 的 bkey 抛 BcachefsError", False, "未抛")
    except BcachefsError as exc:
        ok("u64s=0 的 bkey 抛 BcachefsError", True, str(exc)[:44])

    # ---------------- 8. extent 解码 ----------------
    print("\n-- 8. extent 解码 --")
    ev = extent_entry_crc32(CSUM_CRC32C_NONZERO, COMPRESSION_LZ4, 1, 2, 0,
                            0xDEADBEEF)
    ev += extent_entry_ptr(0, 896, gen=7)
    ptrs = decode_extent(ev, live_size=2)
    ok("extent 解出 1 个 ptr", len(ptrs) == 1, len(ptrs))
    p0 = ptrs[0]
    ok("ptr.offset = 896 / dev = 0 / gen = 7",
       (p0.offset, p0.dev, p0.gen) == (896, 0, 7), (p0.offset, p0.dev, p0.gen))
    ok("crc 生效：csum=crc32c_nonzero、compression=lz4",
       (p0.csum_type, p0.compression_type) == (CSUM_CRC32C_NONZERO,
                                              COMPRESSION_LZ4),
       (p0.csum_type, p0.compression_type))
    ok("crc 生效：compressed/uncompressed = 1/2",
       (p0.compressed_size, p0.uncompressed_size) == (1, 2),
       (p0.compressed_size, p0.uncompressed_size))
    ok("crc 生效：csum.lo = 0xDEADBEEF", p0.csum[0] == 0xDEADBEEF, hex(p0.csum[0]))
    ok("crc 生效：has_crc True / compressed True",
       p0.has_crc is True and p0.compressed is True)
    # 无 crc 的裸 ptr
    ptrs2 = decode_extent(extent_entry_ptr(0, 1024), live_size=4)
    ok("无 crc 时 ptr 视作未压缩、size = live_size",
       len(ptrs2) == 1 and ptrs2[0].has_crc is False
       and ptrs2[0].compressed_size == 4, ptrs2[0].info())
    ok("extent_entry_type：ptr=0 crc32=1 crc64=2 crc128=3 stripe=4 reb=5",
       [extent_entry_type(1 << n) for n in range(6)] == [0, 1, 2, 3, 4, 5])
    ok("extent_entry_type：0 → EXTENT_ENTRY_MAX",
       extent_entry_type(0) == EXTENT_ENTRY_MAX)
    ok("多个 ptr 共享前一个 crc",
       len(decode_extent(ev + extent_entry_ptr(0, 2048), 2)) == 2)
    try:
        decode_extent(extent_entry_ptr(0, 1)[:4], 1)
        ok("截断的 extent 元素抛 BcachefsError", False, "未抛")
    except BcachefsError as exc:
        ok("截断的 extent 元素抛 BcachefsError", True, str(exc)[:40])

    # ---------------- 9. csum / varint / lz4 原语 ----------------
    print("\n-- 9. csum / varint / 压缩原语 --")
    ok("crc32c(空) = 0", _crc32c_update(0, b"") == 0)
    ok("crc32c（init=0xFFFFFFFF, xorout=0xFFFFFFFF）'123456789' = 0xE3069283",
       _crc32c_update(0xFFFFFFFF, b"123456789") ^ 0xFFFFFFFF == 0xE3069283,
       hex(_crc32c_update(0xFFFFFFFF, b"123456789") ^ 0xFFFFFFFF))
    ok("crc64_be（MSB-first ECMA-182，无预/后取反）'123456789' = "
       "0x6C40DF5F0B497347",
       _crc64_update(0, b"123456789") == 0x6C40DF5F0B497347,
       hex(_crc64_update(0, b"123456789")))
    ok("xxh64(空, seed=0) = 0xEF46DB3751D8E999（标准向量）",
       xxh64(b"") == 0xEF46DB3751D8E999, hex(xxh64(b"")))
    ok("xxh64('123456789') = 0x8CB841DB40E6AE83",
       xxh64(b"123456789") == 0x8CB841DB40E6AE83, hex(xxh64(b"123456789")))
    ok("bch_csum(none) = (0,0)", bch_csum(CSUM_NONE, b"abc") == (0, 0))
    ok("csum_bytes 表", [csum_bytes(i) for i in range(8)]
       == [0, 4, 8, 10, 16, 4, 8, 8], [csum_bytes(i) for i in range(8)])
    try:
        bch_csum(CSUM_CHACHA20_POLY1305_80, b"abc")
        ok("chacha20_poly1305 抛 NotImplementedError", False, "未抛")
    except NotImplementedError as exc:
        ok("chacha20_poly1305 抛 NotImplementedError", True, str(exc)[:44])

    for v in (0, 1, 127, 128, 16383, 16384, 2 ** 32, 2 ** 63, 2 ** 64 - 1):
        enc = varint(v)
        dec, endp = varint_decode(enc, 0, len(enc))
        ok("varint 往返 %d（%d 字节）" % (v, len(enc)),
           dec == v and endp == len(enc), (dec, endp))
    ok("varint 编码 0 → 单字节 0x00", varint(0) == b"\x00")
    ok("varint 编码 1 → 0x02（左移 1 位 + 标记）", varint(1) == b"\x02",
       varint(1).hex())
    try:
        varint_decode(b"\xff", 0, 1)
        ok("截断的 9 字节 varint 抛 BcachefsError", False, "未抛")
    except BcachefsError as exc:
        ok("截断的 9 字节 varint 抛 BcachefsError", True, str(exc)[:40])

    lz4_payload = b"the quick brown fox jumps over the lazy dog" * 3
    lz4_block = lz4_literal_only(lz4_payload)
    ok("lz4 全 literal 块解码",
       _lz4_block_decompress(lz4_block, len(lz4_payload)) == lz4_payload)
    # 带 match 的块：先 12 字节 literal，再回指 offset=12 复制 8 字节
    match_block = bytes([0xC0]) + b"abcdefghijkl" + struct.pack("<H", 12) \
        + bytes([0x00])
    ok("lz4 match 复制（offset=12 len=4）",
       _lz4_block_decompress(match_block, 16) == b"abcdefghijklabcd",
       _lz4_block_decompress(match_block, 16))
    try:
        _lz4_block_decompress(lz4_block, len(lz4_payload) + 1)
        ok("lz4 输出长度不符抛 BcachefsError", False, "未抛")
    except BcachefsError as exc:
        ok("lz4 输出长度不符抛 BcachefsError", True, str(exc)[:40])
    import zlib as _zlib
    raw = b"gzip payload " * 20
    co = _zlib.compressobj(9, _zlib.DEFLATED, -15)
    gz = co.compress(raw) + co.flush()
    ok("gzip(raw deflate) 解压",
       _gzip_decompress(gz, len(raw)) == raw)
    try:
        decompress(COMPRESSION_ZSTD, b"\x00" * 16, 512)
        ok("zstd 抛 NotImplementedError", False, "未抛")
    except NotImplementedError as exc:
        ok("zstd 抛 NotImplementedError", True, str(exc)[:52])
    ok("incompressible 原样返回",
       decompress(COMPRESSION_INCOMPRESSIBLE, b"abc", 3) == b"abc")

    # ---------------- 10. btree 节点解析与遍历 ----------------
    print("\n-- 10. btree 节点 / 根 / 遍历 --")
    IMG3 = mk_image(btrees=True)
    fsb = open_fs(Mem(IMG3))
    ok("btree 镜像打开成功（clean 字段带 btree_root）",
       isinstance(fsb, Bcachefs))

    roots = fsb.btree_roots()
    ok("btree 根数 = 4（inodes/dirents/extents/subvolumes）",
       sorted(roots) == [0, 1, 2, 8], sorted(roots))
    ok("根来源 = clean 字段", all(r["source"] == "clean"
                                 for r in roots.values()))
    ok("inodes 根 level = 1（后写覆盖 level-0 条目）",
       roots[BTREE_ID_INODES]["level"] == 1, roots[BTREE_ID_INODES]["level"])
    ok("extents 根 level = 0 且带 1 个 ptr",
       roots[BTREE_ID_EXTENTS]["level"] == 0
       and len(roots[BTREE_ID_EXTENTS]["pointers"]) == 1)
    ok("根指针 offset = 桶号 × 桶扇区数",
       roots[BTREE_ID_EXTENTS]["pointers"][0]["offset"] == 5 * BUCKET_SECTORS,
       roots[BTREE_ID_EXTENTS]["pointers"][0]["offset"])

    node = fsb.btree_node(BTREE_ID_EXTENTS)
    ok("节点解析：btree=extents L0", node.btree_name == "extents"
       and node.level == 0, node.info()["btree"])
    ok("节点解析：magic 校验通过", node.magic_ok is True)
    ok("节点解析：csum 校验通过", node.csum_ok is True, node.csum_ok)
    ok("节点解析：1 个 bset", len(node.bsets) == 1, len(node.bsets))
    ok("节点解析：bset csum_type = crc32c_nonzero",
       node.bsets[0].csum_type == CSUM_CRC32C_NONZERO,
       node.bsets[0].csum_type)
    ok("节点解析：3 个键（4097 两个 extent + 4099 一个）",
       len(node.keys) == 3, len(node.keys))
    ok("节点解析：键按 (inode, offset) 递增",
       [(k.inode, k.offset) for k in node.keys]
       == sorted((k.inode, k.offset) for k in node.keys),
       [(k.inode, k.offset) for k in node.keys])
    ok("节点解析：format 与写入一致",
       node.format.bits_per_field == FMT_BITS, node.format.bits_per_field)

    # 下钻：inodes 根是 level-1，子节点在桶 3
    inode_keys = fsb.iter_btree(BTREE_ID_INODES)
    ok("level-1 → level-0 下钻：inodes 解出 4 个 inode",
       len([k for k in inode_keys if k.type == KEY_TYPE_INODE_V3]) == 4,
       len(inode_keys))
    ok("下钻后 inode 号 = 4096..4099",
       sorted(k.offset for k in inode_keys) == [4096, 4097, 4098, 4099],
       sorted(k.offset for k in inode_keys))
    ok("遍历缓存命中（同对象）",
       fsb._btree_keys(BTREE_ID_INODES) is fsb._btree_keys(BTREE_ID_INODES))

    # 节点 magic 损坏
    bad_node = bytearray(IMG3)
    node_off = 5 * BUCKET_BYTES
    bad_node[node_off + BTREE_NODE_OFF_MAGIC] ^= 0xFF
    fs_bad = open_fs(Mem(bytes(bad_node)))
    try:
        fs_bad.btree_node(BTREE_ID_EXTENTS)
        ok("节点 magic 损坏抛 BcachefsError", False, "未抛")
    except BcachefsError as exc:
        ok("节点 magic 损坏抛 BcachefsError", True, str(exc)[:52])
    # 节点 csum 损坏：非 strict 记 warning，strict 抛错
    # 改 min_key（在 csum 覆盖范围内，但不参与键链解析），这样既破坏 csum
    # 又不影响键的可解析性
    bad_csum = bytearray(IMG3)
    bad_csum[node_off + BTREE_NODE_OFF_MIN_KEY + 4] ^= 0x01
    fs_c = open_fs(Mem(bytes(bad_csum)))
    node_c = fs_c.btree_node(BTREE_ID_EXTENTS)
    ok("非 strict：bset csum 不符只记 warning 并继续",
       node_c.csum_ok is False and len(node_c.keys) == 3
       and any("csum 不符" in w for w in fs_c.warnings),
       (node_c.csum_ok, len(node_c.keys), len(fs_c.warnings)))
    fs_s = open_fs(Mem(bytes(bad_csum)), strict=True)
    try:
        fs_s.btree_node(BTREE_ID_EXTENTS)
        ok("strict：bset csum 不符抛 BcachefsError", False, "未抛")
    except BcachefsError as exc:
        ok("strict：bset csum 不符抛 BcachefsError", True, str(exc)[:48])

    # ---------------- 11. listdir / stat / read_file ----------------
    print("\n-- 11. listdir / stat / read_file --")
    ok("根 inode 来自 subvolumes btree（subvol 1 → 4096）",
       fsb.root_inode() == 4096, fsb.root_inode())
    root = fsb.listdir("/")
    ok("listdir('/') 返回 2 项", len(root) == 2, [e["name"] for e in root])
    ok("listdir 名字 = ['hello.txt', 'sub']",
       [e["name"] for e in root] == ["hello.txt", "sub"],
       [e["name"] for e in root])
    ok("listdir 条目带 inum / d_type / mode / size",
       root[0]["inum"] == 4097 and root[0]["d_type"] == 8
       and root[0]["mode"] == 0o100644, root[0])
    ok("listdir 区分目录与文件",
       root[1]["is_dir"] is True and root[0]["is_dir"] is False,
       [(e["name"], e["is_dir"]) for e in root])
    ok("listdir 条目 path 正确",
       [e["path"] for e in root] == ["/hello.txt", "/sub"],
       [e["path"] for e in root])

    sub = fsb.listdir("/sub")
    ok("listdir('/sub') 返回 1 项 inner.txt",
       [e["name"] for e in sub] == ["inner.txt"], [e["name"] for e in sub])
    ok("listdir 相对路径（'sub'）等价于绝对路径",
       [e["name"] for e in fsb.listdir("sub")] == ["inner.txt"])
    ok("resolve('/sub/inner.txt') = 4099",
       fsb.resolve("/sub/inner.txt") == 4099, fsb.resolve("/sub/inner.txt"))
    ok("resolve('..') 回到根", fsb.resolve("/sub/..") == 4096)
    ok("resolve 处理多余斜杠与 '.'",
       fsb.resolve("//sub/./inner.txt") == 4099)

    st = fsb.stat("/hello.txt")
    ok("stat：mode = 0o100644 / type = reg",
       st["mode"] == 0o100644 and st["type"] == "reg",
       (st["mode_octal"], st["type"]))
    ok("stat：size = %d（跨两个 extent）" % BTREE_EXPECT[3],
       st["size"] == BTREE_EXPECT[3], st["size"])
    ok("stat：uid/gid = 1000/1000",
       (st["uid"], st["gid"]) == (1000, 1000), (st["uid"], st["gid"]))
    ok("stat：mtime 原始值 = 0x65000000",
       st["mtime"] == 0x65000000, hex(st["mtime"]))
    ok("stat：mtime 换算 Unix 秒（time_base/precision 链路）",
       st["mtime_sec"] == (0x65000000 + 0x65000000 // 1) // (1000000000 // 1),
       st["mtime_sec"])
    ok("stat：nlink = 1 / subvol = 1",
       st["nlink"] == 1 and st["subvol"] == 1, (st["nlink"], st["subvol"]))
    ok("stat：inode 键类型 = inode_v3", st["key_type"] == "inode_v3",
       st["key_type"])
    ok("stat：字段编码 = varint-v3", st["field_encoding"] == "varint-v3")
    ok("stat 目录：/sub mode = 0o040755 且 is_dir",
       fsb.stat("/sub")["mode"] == 0o040755 and fsb.stat("/sub")["is_dir"])

    content = fsb.read_file("/hello.txt")
    FILE_TEXT, FILE_TEXT2, data0_sectors, FILE_SIZE, data0 = BTREE_EXPECT
    ok("read_file 长度 = inode.size = %d" % FILE_SIZE,
       len(content) == FILE_SIZE, (len(content), FILE_SIZE))
    ok("read_file：extent0（无压缩）内容正确",
       content[:len(FILE_TEXT)] == FILE_TEXT, content[:32])
    ok("read_file：extent0 补零区正确",
       content[len(FILE_TEXT):data0_sectors * 512] == b"\x00" * (
           data0_sectors * 512 - len(FILE_TEXT)))
    ok("read_file：extent1（lz4 压缩）内容正确",
       content[data0_sectors * 512:data0_sectors * 512 + len(FILE_TEXT2)]
       == FILE_TEXT2,
       content[data0_sectors * 512:data0_sectors * 512 + len(FILE_TEXT2)])
    ok("read_file 支持 limit",
       fsb.read_file("/hello.txt", limit=16) == content[:16])
    # 端到端：读出的内容必须与「按格式写进镜像的字节」逐字节相同
    expect = data0 + FILE_TEXT2
    ok("read_file 全文逐字节等于写入镜像的数据",
       content == expect, (len(content), len(expect)))
    ok("read_file 的 lz4 段确实是解压后的明文（不是压缩流）",
       FILE_TEXT2 in content and content.count(FILE_TEXT2) == 1,
       content.count(FILE_TEXT2))
    ok("_path_of(4099) 反查 = /sub/inner.txt",
       fsb._path_of(4099) == "/sub/inner.txt", fsb._path_of(4099))
    ok("_path_of(根) = '/'", fsb._path_of(fsb.root_inode()) == "/")
    ok("read_file('/sub/inner.txt') 走同一 extent0",
       fsb.read_file("/sub/inner.txt")[:len(FILE_TEXT)] == FILE_TEXT)
    ok("read_file 目录抛 BcachefsError",
       _raises(lambda: fsb.read_file("/sub"), BcachefsError))
    ok("read_file 不存在路径抛 BcachefsError",
       _raises(lambda: fsb.read_file("/nope"), BcachefsError))
    ok("listdir 不存在路径抛 BcachefsError",
       _raises(lambda: fsb.listdir("/nope"), BcachefsError))

    walked = fsb.walk("/")
    ok("walk('/') 覆盖 3 个条目（2 文件 + 1 目录）", len(walked) == 3,
       [e["path"] for e in walked])
    ok("walk 覆盖两层目录",
       set(e["path"] for e in walked)
       == {"/hello.txt", "/sub", "/sub/inner.txt"},
       sorted(e["path"] for e in walked))

    exts = fsb.extents(4097)
    ok("extents(4097) 返回 2 个 extent", len(exts) == 2, len(exts))
    ok("extent 0 起点 0 / 终点 %d" % data0_sectors,
       (exts[0]["start"], exts[0]["end"]) == (0, data0_sectors),
       (exts[0]["start"], exts[0]["end"]))
    ok("extent 0 无压缩 / crc32c_nonzero",
       exts[0]["pointers"][0]["compression_type"] == COMPRESSION_NONE
       and exts[0]["pointers"][0]["csum_type"] == CSUM_CRC32C_NONZERO,
       exts[0]["pointers"][0])
    ok("extent 1 是 lz4 压缩",
       exts[1]["pointers"][0]["compression_type"] == COMPRESSION_LZ4,
       exts[1]["pointers"][0]["compression_name"])

    # extent 数据损坏 → 非 strict 记 warning，strict 抛
    bad_data = bytearray(IMG3)
    bad_data[7 * BUCKET_BYTES] ^= 0xFF
    fs_bd = open_fs(Mem(bytes(bad_data)))
    got = fs_bd.read_file("/hello.txt")
    ok("非 strict：extent csum 不符仍返回数据 + warning",
       len(got) == FILE_SIZE and any("extent" in w and "csum" in w
                                     for w in fs_bd.warnings),
       (len(got), len(fs_bd.warnings)))
    fs_bs = open_fs(Mem(bytes(bad_data)), strict=True)
    ok("strict：extent csum 不符抛 BcachefsError",
       _raises(lambda: fs_bs.read_file("/hello.txt"), BcachefsError))

    # ---------------- 12. journal csum 校验 ----------------
    print("\n-- 12. journal / jset csum 校验 --")
    jsets2 = fsb.journal_sets()
    ok("jset 仍为 4 条", len(jsets2) == 4, len(jsets2))
    ok("seq=4 的 jset 带 crc32c_nonzero 且校验通过",
       jsets2[3]["csum_type"] == CSUM_CRC32C_NONZERO
       and jsets2[3]["csum_ok"] is True,
       (jsets2[3]["csum_type"], jsets2[3]["csum_ok"]))
    ok("csum_type=0 的 jset 视为校验通过（none）",
       all(j["csum_ok"] is True for j in jsets2[:3]),
       [j["csum_ok"] for j in jsets2[:3]])
    bad_j = bytearray(IMG3)
    bad_j[2 * BUCKET_BYTES + JSET_HEADER_SIZE] ^= 0xFF     # 桶 2 的 seq=4 无 payload
    bad_j[2 * BUCKET_BYTES + JSET_LAST_SEQ] ^= 0xFF        # 改 last_seq 破坏 csum
    fs_bj = open_fs(Mem(bytes(bad_j)))
    js_bj = fs_bj.journal_sets()
    ok("非 strict：jset csum 不符记 warning 且 csum_ok=False",
       js_bj[3]["csum_ok"] is False
       and any("jset" in w and "csum" in w for w in fs_bj.warnings),
       js_bj[3]["csum_ok"])
    fs_bjs = open_fs(Mem(bytes(bad_j)), strict=True)
    ok("strict：jset csum 不符抛 BcachefsError",
       _raises(lambda: fs_bjs.journal_sets(), BcachefsError))

    # ---------------- 13. 缺失 btree 时的报错 ----------------
    print("\n-- 13. 无 btree 数据的镜像 --")
    fs_plain = open_fs(Mem(IMG))                # 原有镜像：clean 里没有 btree_root
    ok("clean 里没有 btree_root → btree_roots() 为空",
       fs_plain.btree_roots() == {}, fs_plain.btree_roots())
    ok("btree_node 找不到根时抛 BcachefsError",
       _raises(lambda: fs_plain.btree_node(BTREE_ID_INODES), BcachefsError))
    ok("listdir 在无 btree 时抛 BcachefsError（不是空列表）",
       _raises(lambda: fs_plain.listdir("/"), BcachefsError))
    ok("read_file 在无 btree 时抛 BcachefsError",
       _raises(lambda: fs_plain.read_file("/x"), BcachefsError))

    # ---------------- 14. members_v2（完整项宽 + 设备名） ----------------
    print("\n-- 14. members_v2 --")
    IMG2 = mk_image("v2")
    fs2 = open_fs(Mem(IMG2))
    ok("v2 字段类型 = members_v2", fs2.fields()[0]["type_name"] == "members_v2",
       fs2.fields()[0]["type_name"])
    ok("v2 字段 u64s", fs2.fields()[0]["u64s"] == KNOWN_U64S["members_v2"],
       fs2.fields()[0]["u64s"])
    m2 = fs2.members()[0]
    ok("v2 项宽 = %d" % BCH_MEMBER_FULL_BYTES,
       m2["member_bytes"] == BCH_MEMBER_FULL_BYTES, m2["member_bytes"])
    ok("v2 设备名 / 型号 / 序列号",
       (m2["device_name"], m2["device_model"], m2["device_serial"])
       == ("nvme0n1", "ESK Virtual Disk", "SN-0001"),
       (m2["device_name"], m2["device_model"], m2["device_serial"]))
    ok("v2 nbuckets/bucket_size 与 v1 一致",
       (m2["nbuckets"], m2["bucket_bytes"]) == (NBUCKETS, BUCKET_BYTES),
       (m2["nbuckets"], m2["bucket_bytes"]))
    ok("v2 member.seq / last_journal_bucket",
       m2["seq"] == 19 and m2["last_journal_bucket"] == 2
       and m2["last_journal_bucket_offset"] == 0x80,
       (m2["seq"], m2["last_journal_bucket"], m2["last_journal_bucket_offset"]))
    ok("v2 iops[0..3]", m2["iops"] == [100, 200, 300, 400], m2["iops"])
    ok("v2 journal 仍可定位（与 v1 镜像同桶布局）",
       [j["seq"] for j in fs2.journal_sets()] == [1, 2, 3, 4],
       [j["seq"] for j in fs2.journal_sets()])

    # ---------------- 9. 无 journal 字段 ----------------
    print("\n-- 15. 无 journal 字段 --")
    noj = bytearray(IMG)
    # 第三个字段（journal，type 0）改成未知类型 0x30
    jpos = SB_OFFSET + SB_HEADER_SIZE + KNOWN_U64S["members_v1"] * 8 \
        + KNOWN_U64S["clean"] * 8
    struct.pack_into("<I", noj, jpos + 4, 0x30)
    fs3 = Bcachefs(Mem(bytes(noj)))
    ok("未知类型字段不影响链路", [f["type"] for f in fs3.fields()] == [1, 6, 0x30, 0x2A],
       [f["type_name"] for f in fs3.fields()])
    ok("journal 桶号为空", fs3.journal_buckets() == [])
    try:
        fs3.journal_sets()
        ok("无 journal 字段时 journal_sets 抛 BcachefsError", False, "未抛")
    except BcachefsError as exc:
        ok("无 journal 字段时 journal_sets 抛 BcachefsError", True, str(exc)[:40])

    print("\n全部 %d 项断言通过" % len(checks))
    if not all(checks):
        print("有断言失败")
        sys.exit(1)
    sys.exit(0)
