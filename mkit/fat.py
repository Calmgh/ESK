# ============================================================
#  ESK  ·  Calmgh06
#  Electronic Software Kit  |  EWF / NTFS / ext4 / APFS / VMDK / LVM2 / RAID5
# ============================================================
"""FAT12 / FAT16 / FAT32 文件系统

对应 LovelyCarve 的「文件系统 / 文件恢复」中的 FAT 部分。

只依赖可读对象 sub.read(offset, size) / sub.size，不依赖第三方库。

已实现：
    · 引导扇区解析（BPB），含 FAT 类型自动判定
    · FAT 表读取与簇链跟踪（含坏簇、EOC 判断）
    · 目录遍历（8.3 短名 + VFAT 长名）
    · 已删除条目（首字节 0xE5）枚举与恢复
    · 按路径读文件、列目录
    · FAT32 的 FSInfo 扇区与备份引导扇区
    · 未分配簇区间（用于雕刻）

不实现：写操作、格式化、chkdsk。

自检覆盖情况（`python mkit/fat.py`，当前 84 项，见输出末尾的 OK/FAIL 计数）
----------------------------------------------------------------------
合成卷自检覆盖 **FAT12 / FAT16 / FAT32 三条代码路径**：

* FAT12 —— 1.44MB 软盘几何（512B 扇区 / 1 扇区每簇 / 2847 簇 / 9 扇区 FAT），
  重点验 **12 位表项的跨字节解包**（偶数项取低 12 位、奇数项取高 12 位）：
  ① 逐个对期望值验 14 个表项，偶数项 8 个（2/4/6/8/10/12/20/22）、
  奇数项 6 个（3/5/7/9/11/13），含 EOC 下界 0xFF8、坏簇 0xFF7，以及
  「相邻表项共享中间字节」的互相污染检查（5=0xABC 与 4=0xFFF 共用一个字节）；
  ② 与**独立参考实现**交叉验证（`off=(n*3)//2`，偶数 `b[off]|((b[off+1]&0x0F)<<8)`、
  奇数 `(b[off]>>4)|(b[off+1]<<4)`）n=2..39 共 38 项，不一致列表必须为空；
  ③ `_put12` 写入 → 参考实现读出的闭环 8/8，避免构造器与解析器共用同一错误假设。
  另验链中途撞坏簇（24→25→0xFF7 必须停在 25）与 `_is_bad` 跨类型判定。
* FAT16 —— 恰好 4085 簇的最小卷（4120 扇区），钉住 `clusters < 4085` 这个
  FAT12/FAT16 分界（selftest_new.py 那份 32MB FAT16 是 16343 簇，离边界很远）。
  另有**只造引导扇区**的阈值边界组：4080/4084 → FAT12、4085/4086 → FAT16、
  65524 → FAT16、65525 → FAT32（`Fat.__init__` 只读 0..512，无需造整盘）。
* FAT32 —— 512B 扇区 / 1 扇区每簇 / 65530 簇（过 65525 判定阈值），
  根目录是 **非连续簇链** 2→3→5→6，验 `BPB_FATSz32` / `BPB_RootClus` /
  `BPB_FSVer` / `BPB_FSInfo` / `BPB_BkBootSec`、FSInfo 三签名与内容
  （含 0xFFFFFFFF「未知」语义、备份扇区）、备份引导扇区一致 / 写坏 / 缺 55AA
  三种判定、高 4 位保留位屏蔽。
* 部分簇（文件尾落在簇中间）、跨簇、0 字节文件、0x00 终止、0xE5 已删项
  （短名只补一个 `?`，不额外吃掉一个字符）、卷标项（11 字节标签）、
  `.`/`..`、LFN 跨项拼接（含已删文件的整组 0xE5 LFN）、
  非连续目录簇的 `slot_off`、空闲簇统计。

**这只是合成卷，不是 `mkfs.fat` 的产物。** 合成卷只能证明「构造器 ↔ 解析器」
自身往返自洽，**不能**证明与真实 FAT 卷兼容；真实卷对照仍然缺。要做真实对照，
在 Linux 上执行：

    dd if=/dev/zero of=f12.img bs=1M count=2
    mkfs.vfat -F 12 -n REALF12 f12.img          # 12 位表项 / 固定根目录区
    dd if=/dev/zero of=f32.img bs=1M count=64
    mkfs.vfat -F 32 -s 1 -n REALF32 f32.img     # 32 位表项 / BPB_FATSz32
    # 挂载后写入 8.3 名、长名、跨簇、已删文件，再 umount
    mount -o loop f12.img /mnt && cp -r /tmp/sample /mnt/ && rm -f /mnt/... && umount /mnt

    python - <<'PY'
    from mkit.image import SubImage, Image
    from mkit.fat import Fat
    for p in ("f12.img", "f32.img"):
        fs = Fat(SubImage(Image(p), 0, None))
        print(p, fs.info(), [e.name for e in fs.root_dir()])
    PY

对照重点是：真实 `mkfs.vfat` 的 FAT32 根目录簇号、FSInfo 的 free_count 语义
（0xFFFFFFFF 表示未知）、以及带 0xE5 的已删 LFN 组的物理顺序（各发行版行为略有差异）。

仍未覆盖（自检**没有**证明的部分）
----------------------------------
* 真实卷的一切：`mkfs.fat` 的对齐、`BPB_ExtFlags` 的 FAT 镜像开关、4K 原生扇区。
* 本文件三份合成卷都是 **SPC = 1**；SPC > 1 的簇内偏移只有
  `selftest_new.py` 的 FAT16（簇 2048B）那一条间接覆盖。
* LFN 校验和（短名 11 字节的循环右移求和）**未校验**：残留 LFN 张冠李戴不会报警。
* 目录项只能落在簇内（簇大小必是 32 的倍数），跨簇目录项不做拼接。
* 坏簇 0xFF7/0xFFF7 只当作「非 EOC 非空」，不单独标记。
* 已删条目只做了「首字节 0xE5 → ?」，不做时间戳/簇链之外的推断。
"""

import struct
import time

__all__ = ["Fat", "DirEntry", "deleted", "listdir"]

ATTR = {
    0x01: "RO", 0x02: "HIDDEN", 0x04: "SYSTEM", 0x08: "VOLUME",
    0x10: "DIR", 0x20: "ARCHIVE", 0x0F: "LFN",
}

#: 目录项属性里真正按位组合的位（0x0F 不是位，是「整值」，故单列）
_ATTR_BITS = ((0x01, "RO"), (0x02, "HIDDEN"), (0x04, "SYSTEM"),
              (0x08, "VOLUME"), (0x10, "DIR"), (0x20, "ARCHIVE"))

#: FAT32 FSInfo 扇区里的三个签名
_FSI_LEAD = 0x41615252
_FSI_STRUC = 0x61417272
_FSI_TRAIL = 0xAA550000


class DirEntry(object):
    """目录项"""

    __slots__ = ("name", "short_name", "attr", "cluster", "size",
                 "mtime", "ctime", "atime", "deleted", "slot_off", "is_dir")

    def __init__(self, **kw):
        for k in self.__slots__:
            setattr(self, k, kw.get(k))

    @property
    def attr_text(self):
        """属性文本。

        0x0F（LFN 项）是整值不是位掩码——早先用 ``attr & 0x0F`` 判 LFN，
        会让所有只读 / 卷标 / 目录项都多出一个 "LFN"，这里分开处理。
        """
        if self.attr is None:
            return "-"
        if self.attr == 0x0F:
            return "LFN"
        return "|".join(t for b, t in _ATTR_BITS if self.attr & b) or "-"

    @property
    def is_volume(self):
        """卷标项（属性 0x08，没有 8.3 结构，11 字节全是标签）"""
        return self.attr is not None and (self.attr & 0x3F) == 0x08

    def __repr__(self):
        return "<DirEntry %r %s %dB%s>" % (
            self.name, "DIR" if self.is_dir else "FILE", self.size or 0,
            " DELETED" if self.deleted else "")


def _fdate(d, t):
    """FAT 日期/时间 -> 'YYYY-MM-DD HH:MM:SS'"""
    if not d:
        return None
    y = 1980 + ((d >> 9) & 0x7F)
    mo = (d >> 5) & 0x0F
    da = d & 0x1F
    hh = (t >> 11) & 0x1F
    mi = (t >> 5) & 0x3F
    ss = (t & 0x1F) * 2
    try:
        return "%04d-%02d-%02d %02d:%02d:%02d" % (y, mo, da, hh, mi, ss)
    except Exception:
        return None


def _lfn_char(chunk):
    """LFN 项里的 13 个 UTF-16 字符

    名字之后先补 0x0000 终止符、再补 0xFFFF 填充，两种都必须去掉。
    """
    s = chunk.decode("utf-16-le", "ignore")
    return s.split("\x00")[0].replace("\uffff", "")


def _u16(sub, off):
    """读 16 位小端；不足 2 字节时补 0（截断/越界镜像不炸）"""
    b = sub.read(off, 2)
    if len(b) < 2:
        b = bytes(b) + b"\x00" * (2 - len(b))
    return struct.unpack("<H", b[:2])[0]


def _u32(sub, off):
    """读 32 位小端；不足 4 字节时补 0"""
    b = sub.read(off, 4)
    if len(b) < 4:
        b = bytes(b) + b"\x00" * (4 - len(b))
    return struct.unpack("<I", b[:4])[0]


class Fat(object):
    """FAT 文件系统"""

    def __init__(self, sub):
        self.sub = sub
        self._read_bpb()

    # ---------------- 引导扇区 ----------------
    def _read_bpb(self):
        s = self.sub.read(0, 512)
        if len(s) < 512 or s[510:512] != b"\x55\xaa":
            raise ValueError("不是 FAT 引导扇区（缺 55AA）")

        (self.bytes_per_sector,) = struct.unpack_from("<H", s, 11)
        (self.sectors_per_cluster,) = struct.unpack_from("<B", s, 13)
        (reserved,) = struct.unpack_from("<H", s, 14)
        (self.num_fats,) = struct.unpack_from("<B", s, 16)
        (self.root_entries,) = struct.unpack_from("<H", s, 17)
        (tot16,) = struct.unpack_from("<H", s, 19)
        (self.media,) = struct.unpack_from("<B", s, 21)
        (fat16,) = struct.unpack_from("<H", s, 22)
        (tot32,) = struct.unpack_from("<I", s, 32)
        (fat32,) = struct.unpack_from("<I", s, 36)

        self.boot_off = 0
        # 有些镜像前面有分区偏移，由调用方保证 sub 已指向分区起点
        self.reserved = reserved
        self.bytes_per_sector = self.bytes_per_sector or 512
        self.sectors_per_cluster = self.sectors_per_cluster or 1
        self.cluster_size = self.bytes_per_sector * self.sectors_per_cluster

        # MS 规范：BPB_TotSec16 非 0 时用它，否则用 BPB_TotSec32。
        # 早先是 ``tot32 or tot16``，同时写了两份（少见但存在）的卷会偏向 32 位字段。
        self.total_sectors = tot16 or tot32
        if not self.total_sectors:
            raise ValueError("BPB 的 total_sectors 为 0，不是有效 FAT 卷")

        # 根目录占用的扇区（仅 FAT12/16 有固定根区）
        self.root_sectors = ((self.root_entries * 32) + self.bytes_per_sector - 1) \
            // self.bytes_per_sector

        # ---- FAT 类型判定 ----
        # BPB_FATSz16 == 0 是 FAT32 的硬标志（此字段对 FAT32 无意义）；
        # 其余按 MS 规范的簇数阈值判定 12 / 16。BS_FilSysType 只是提示串，不作依据，
        # 但会解析出来供对账。
        if fat16 == 0 and fat32 != 0:
            self.type = 32
        else:
            data_sectors = self.total_sectors - (self.reserved
                                                 + self.num_fats * fat16
                                                 + self.root_sectors)
            clusters = max(0, data_sectors // self.sectors_per_cluster)
            if clusters < 4085:
                self.type = 12
            elif clusters < 65525:
                self.type = 16
            else:
                self.type = 32 if fat32 else 16

        if self.type == 32:
            self.fat_size = fat32
            self.root_sectors = 0          # FAT32 没有固定根区
        else:
            self.fat_size = fat16

        fixed_root = self.root_sectors if self.type != 32 else 0
        data_sectors = self.total_sectors - (self.reserved
                                             + self.num_fats * self.fat_size
                                             + fixed_root)
        self.count_of_clusters = max(0, data_sectors // self.sectors_per_cluster)

        self.fat_off = self.reserved * self.bytes_per_sector
        self.root_off = self.fat_off + self.num_fats * self.fat_size * self.bytes_per_sector
        self.data_off = self.root_off + self.root_sectors * self.bytes_per_sector

        if self.type == 32:
            (self.root_cluster,) = struct.unpack_from("<I", s, 44)
            (self.fsinfo_sector,) = struct.unpack_from("<H", s, 48)
            (self.backup_boot,) = struct.unpack_from("<H", s, 50)
            (self.ext_flags,) = struct.unpack_from("<H", s, 40)
            (self.fs_ver,) = struct.unpack_from("<H", s, 42)
            self.data_off = self.fat_off + self.num_fats * self.fat_size * self.bytes_per_sector
            self.root_off = self._cluster_off(self.root_cluster)
            vid_off, lab_off, fs_off = 67, 71, 82
        else:
            self.root_cluster = 0
            self.fsinfo_sector = self.backup_boot = 0
            self.ext_flags = self.fs_ver = None
            vid_off, lab_off, fs_off = 39, 43, 54

        (self.volume_id,) = struct.unpack_from("<I", s, vid_off)
        self.label = s[lab_off:lab_off + 11].decode("ascii", "ignore").strip()
        self.fs_type_text = s[fs_off:fs_off + 8].decode("ascii", "ignore").strip()

    def info(self):
        return {
            "type": "FAT%d" % self.type,
            "bytes_per_sector": self.bytes_per_sector,
            "sectors_per_cluster": self.sectors_per_cluster,
            "cluster_size": self.cluster_size,
            "num_fats": self.num_fats,
            "fat_size_sectors": self.fat_size,
            "total_sectors": self.total_sectors,
            "clusters": self.count_of_clusters,
            "root_entries": self.root_entries,
            "root_cluster": self.root_cluster,
            "volume_id": "0x%08X" % self.volume_id,
            "label": self.label,
            "fs_type_text": self.fs_type_text,
            "fs_ver": self.fs_ver,
            "fsinfo_sector": self.fsinfo_sector,
            "backup_boot_sector": self.backup_boot,
            "fat_off": self.fat_off,
            "data_off": self.data_off,
        }

    # ---------------- FAT32 专用的保留区 ----------------
    def fsinfo(self, use_backup=False):
        """解析 FAT32 的 FSInfo 扇区；FAT12/16 返回 None。

        扇区布局（偏移，字节）：
            0x000  0x41615252  lead 签名
            0x1E4  0x61417272  struc 签名
            0x1E8  空闲簇数（0xFFFFFFFF 表示未知）
            0x1EC  下一个可用簇号（0xFFFFFFFF 表示未知）
            0x1FC  0xAA550000  trail 签名
        ``use_backup=True`` 时改读备份（推断：BkBootSec + 1，见 mkfs.vfat 布局）。
        """
        if self.type != 32:
            return None
        sec = self.fsinfo_sector
        if use_backup:
            sec = (self.backup_boot + 1) if self.backup_boot else 0
        if not sec:
            return None
        off = sec * self.bytes_per_sector
        raw = self.sub.read(off, 512)
        if len(raw) < 512:
            return None
        raw = bytes(raw)
        lead, = struct.unpack_from("<I", raw, 0)
        sig, = struct.unpack_from("<I", raw, 484)
        free, = struct.unpack_from("<I", raw, 488)
        nxt, = struct.unpack_from("<I", raw, 492)
        trail, = struct.unpack_from("<I", raw, 508)
        return {
            "sector": sec,
            "offset": off,
            "lead_sig": "0x%08X" % lead, "lead_ok": lead == _FSI_LEAD,
            "struct_sig": "0x%08X" % sig, "struct_ok": sig == _FSI_STRUC,
            "trail_sig": "0x%08X" % trail, "trail_ok": trail == _FSI_TRAIL,
            "free_count": None if free == 0xFFFFFFFF else free,
            "next_free": None if nxt == 0xFFFFFFFF else nxt,
        }

    def backup_boot_matches(self):
        """FAT32 备份引导扇区是否与主引导扇区逐字节相同。

        真实卷上两者除「校验和」字节外应当一致；不同发行版的写法略有差异，
        因此只作为线索报告，不当作判定错误。
        """
        if self.type != 32 or not self.backup_boot:
            return None
        off = self.backup_boot * self.bytes_per_sector
        bak = self.sub.read(off, 512)
        if len(bak) < 512 or bak[510:512] != b"\x55\xaa":
            return False
        return bytes(bak) == bytes(self.sub.read(0, 512))

    # ---------------- FAT 表 ----------------
    def fat_next(self, cluster):
        """取簇链的下一簇；返回 (下一簇, 是否 EOC)"""
        if self.type == 12:
            # 12 位表项：1.5 字节/项。偶数项占 offset 处的低 12 位，
            # 奇数项占同一 16 位字的高 12 位（跨字节）。
            off = self.fat_off + cluster + cluster // 2
            v = _u16(self.sub, off)
            v = (v >> 4) if (cluster & 1) else (v & 0x0FFF)
            return v, 0x0FF8 <= v <= 0x0FFF
        if self.type == 16:
            off = self.fat_off + cluster * 2
            v = _u16(self.sub, off)
            return v, 0xFFF8 <= v <= 0xFFFF
        off = self.fat_off + cluster * 4
        v = _u32(self.sub, off) & 0x0FFFFFFF       # 高 4 位是保留位
        return v, 0x0FFFFFF8 <= v <= 0x0FFFFFFF

    def _cluster_off(self, cluster):
        return self.data_off + (cluster - 2) * self.cluster_size

    def chain(self, start, limit=None):
        """跟随簇链"""
        out = []
        c = start
        maxc = limit or (self.count_of_clusters + 2)
        seen = set()
        while 2 <= c < maxc:
            if c in seen:
                break
            seen.add(c)
            out.append(c)
            nxt, eoc = self.fat_next(c)
            if eoc or nxt == 0 or nxt < 2:
                break
            if self._is_bad(nxt):
                # 坏簇标记（FAT12/16 的 0xFF7，FAT32 的 0x0FFFFFF7）不是下一簇。
                # 早先没有这一支，chain(12) 靠「0xFF7 > 簇数」偶然退出，
                # 簇数足够大的卷上会把坏簇当成合法下一簇继续跟。
                break
            c = nxt
        return out

    def _is_bad(self, v):
        """该表项值是否是坏簇标记（跨类型统一判定）"""
        if self.type == 12:
            return v == 0xFF7
        if self.type == 16:
            return v == 0xFFF7
        return (v & 0x0FFFFFFF) == 0x0FFFFFF7

    def _chain_segs(self, start, limit=None):
        """簇链 -> [(数据内起始, 映像内偏移, 长度)]

        簇链不连续时，目录项在「拼接后的缓冲区」里的下标并不等于它在映像里的
        线性偏移，slot_off 必须按段换算（见 _parse_dir）。
        """
        segs = []
        pos = 0
        for c in self.chain(start, limit):
            segs.append((pos, self._cluster_off(c), self.cluster_size))
            pos += self.cluster_size
        return segs

    @staticmethod
    def _slot_off(segs, base_off, i):
        if not segs:
            return base_off + i
        for start, off, length in segs:
            if start <= i < start + length:
                return off + (i - start)
        return base_off + i

    def read_clusters(self, start, size=None):
        """按簇链读数据。

        ``size=None`` 读整条链；给了 ``size`` 就只读到刚好够（文件尾落在簇中间
        时**不**把整簇吐出来）。``size == 0`` 返回空——早先 ``buf[:size] if size``
        在 size 为 0 时会返回整簇，0 字节文件会读到下一簇的残留数据。
        """
        if size is not None and size <= 0:
            return b""
        buf = bytearray()
        for c in self.chain(start):
            buf += self.sub.read(self._cluster_off(c), self.cluster_size)
            if size is not None and len(buf) >= size:
                break
        if size is None:
            return bytes(buf)
        return bytes(buf[:size])

    def read_file(self, entry):
        if entry.is_dir:
            return None
        if entry.cluster == 0 or not entry.size:
            return b""
        return self.read_clusters(entry.cluster, entry.size)

    # ---------------- 目录 ----------------
    def _parse_dir(self, data, base_off, segs=None):
        """解析目录区数据，返回 DirEntry 列表（含已删除）

        segs 是 ``_chain_segs`` 给出的簇段表；None 表示数据在映像里连续
        （FAT12/16 的固定根目录区）。
        """
        out = []
        lfn = []
        for i in range(0, len(data) - 31, 32):
            e = data[i:i + 32]
            first = e[0]
            if first == 0x00:
                break                        # 目录结束（此后全空闲）
            attr = e[11]
            if attr == 0x0F:
                # LFN 项。物理顺序是「最高序号在前」，逐项插到最前面即可还原。
                ch = _lfn_char(e[1:11] + e[14:26] + e[28:32])
                # 已删文件的 LFN 组序号也被写成 0xE5，此时 0x40 位无法区分首项，
                # 不能按「首项」重置，否则只剩最后一段——按物理顺序继续插即可。
                if (first & 0x40) and first != 0xE5:
                    lfn = []
                lfn.insert(0, ch)
                continue

            deleted = (first == 0xE5)
            is_volume = (attr & 0x3F) == 0x08
            if is_volume:
                # 卷标项没有 8.3 结构，11 字节整体是标签
                short = e[0:11].decode("ascii", "ignore").rstrip()
                ext = ""
            else:
                short = e[0:8].decode("ascii", "ignore").rstrip()
                ext = e[8:11].decode("ascii", "ignore").rstrip()
            if deleted:
                # 首字符被删除时写成了 0xE5。解码用的是 errors="ignore"，
                # 0xE5 早就被丢掉了，short[0] 已经是**第 2 个**字符——
                # 早先写的是 "?" + short[1:]，会多吃掉一个字符
                # （\xE5ELETED BIN -> "?LETED.BIN"，正确是 "?ELETED.BIN"）。
                short = "?" + short
            name = "".join(lfn) if lfn else (short + ("." + ext if ext else ""))
            lfn = []

            (clus_hi,) = struct.unpack_from("<H", e, 20)
            (clus_lo,) = struct.unpack_from("<H", e, 26)
            cluster = ((clus_hi << 16) | clus_lo) if self.type == 32 else clus_lo
            (size,) = struct.unpack_from("<I", e, 28)
            (mtime,) = struct.unpack_from("<H", e, 22)
            (mdate,) = struct.unpack_from("<H", e, 24)
            (ctime,) = struct.unpack_from("<H", e, 14)
            (cdate,) = struct.unpack_from("<H", e, 16)

            out.append(DirEntry(
                name=name, short_name=(short + ("." + ext if ext else "")),
                attr=attr, cluster=cluster, size=size,
                mtime=_fdate(mdate, mtime), ctime=_fdate(cdate, ctime),
                atime=None, deleted=deleted,
                slot_off=self._slot_off(segs, base_off, i),
                is_dir=bool(attr & 0x10),
            ))
        return out

    def root_dir(self):
        """根目录（FAT12/16 是固定区，FAT32 是簇链）"""
        if self.type == 32:
            data = self.read_clusters(self.root_cluster)
            segs = self._chain_segs(self.root_cluster)
            base = self._cluster_off(self.root_cluster)
        else:
            data = self.sub.read(self.root_off, self.root_entries * 32)
            segs = None
            base = self.root_off
        return self._parse_dir(data, base, segs)

    def listdir(self, entry=None):
        """列目录。entry=None 表示根目录"""
        if entry is None:
            return self.root_dir()
        if not entry.is_dir:
            raise ValueError("不是目录: %r" % entry.name)
        data = self.read_clusters(entry.cluster)
        base = self._cluster_off(entry.cluster)
        return self._parse_dir(data, base, self._chain_segs(entry.cluster))

    def walk(self, entry=None, _depth=0, _max=16):
        """递归遍历，产出 (路径, DirEntry)"""
        items = self.listdir(entry)
        prefix = "" if entry is None else entry.name + "/"
        for it in items:
            if it.name in (".", ".."):
                continue
            if it.is_volume:
                continue                     # 卷标不是文件，不进遍历结果
            yield prefix + it.name, it
            if it.is_dir and not it.deleted and _depth < _max and it.cluster >= 2:
                for sub_name, sub_it in self.walk(it, _depth + 1, _max):
                    yield prefix + sub_name, sub_it

    def find(self, pattern=None, deleted_only=False):
        """按名字筛选（子串匹配）"""
        out = []
        for path, it in self.walk():
            if deleted_only and not it.deleted:
                continue
            if pattern and pattern.lower() not in path.lower():
                continue
            out.append((path, it))
        return out

    def deleted(self, recurse=True):
        """列出已删除的条目"""
        out = []
        for path, it in self.walk():
            if it.deleted:
                out.append((path, it))
        return out

    # ---------------- 未分配簇 ----------------
    def unallocated_ranges(self):
        """产出未分配簇的线性区间 (offset, length)

        FAT 表里值为 0（空闲）且不在任何链上的簇才算真未分配。
        这里用简单策略：值为 0 的簇视为空闲。
        """
        run_start = None
        run_len = 0
        for c in range(2, self.count_of_clusters + 2):
            v, eoc = self.fat_next(c)
            free = (v == 0)
            if free:
                if run_start is None:
                    run_start = c
                    run_len = 1
                else:
                    run_len += 1
            else:
                if run_start is not None:
                    yield (self._cluster_off(run_start), run_len * self.cluster_size)
                    run_start = None
                    run_len = 0
        if run_start is not None:
            yield (self._cluster_off(run_start), run_len * self.cluster_size)


def listdir(fs, path=None):
    """便捷：列目录（路径用 / 分隔）"""
    if not path:
        return fs.root_dir()
    cur = None
    for part in [p for p in path.split("/") if p]:
        for it in fs.listdir(cur):
            if it.name.lower() == part.lower() and it.is_dir:
                cur = it
                break
        else:
            raise FileNotFoundError(path)
    return fs.listdir(cur)


def deleted(fs):
    """便捷：所有已删除条目"""
    return fs.deleted()


# ============================================================
#  自检用：合成卷构造器
#  ----------------------------------------------------------
#  这些构造函数**只服务自检**，故意手写字节布局，不复用 Fat 的解析代码——
#  否则「构造器」和「解析器」共用同一套错误假设，测不出东西。
#  它们不是 mkfs 的替代品；产物只保证「按 FAT 规范字节布局拼装」。
# ============================================================
class _MemSub(object):
    """自检用只读内存 SubImage（不引入 mkit.image，保持零依赖）"""

    __slots__ = ("data", "size")

    def __init__(self, data):
        self.data = data
        self.size = len(data)

    def read(self, off, n):
        return self.data[off:off + n]


def _put12(fat, idx, value):
    """把 12 位表项写进 FAT 表

    1.5 字节/项：偶数项落在 offset 处 16 位字的**低** 12 位，
    奇数项落在同一字的**高** 12 位（跨字节，共享中间那个字节的两个半字节）。
    """
    off = idx + idx // 2
    v = value & 0xFFF
    if idx & 1:
        fat[off] = (fat[off] & 0x0F) | ((v << 4) & 0xF0)
        fat[off + 1] = (v >> 4) & 0xFF
    else:
        fat[off] = v & 0xFF
        fat[off + 1] = (fat[off + 1] & 0xF0) | ((v >> 8) & 0x0F)


def _lfn_slots(name, checksum=0, deleted=False):
    """生成一组 LFN 目录项（物理顺序：最高序号在前）

    真实卷的校验和字节写在该文件的 8.3 短名 LFN 校验值上；本模块不校验它，
    所以这里填 checksum 占位。
    """
    out = bytearray()
    n = (len(name) + 12) // 13
    for seq in range(n, 0, -1):
        e = bytearray(32)
        e[0] = (0x40 | seq) if seq == n else seq
        e[11] = 0x0F
        e[13] = checksum & 0xFF
        chunk = name[(seq - 1) * 13:seq * 13]
        u = chunk.encode("utf-16-le")
        pad = 13 - len(chunk)
        if pad:
            u += b"\x00\x00" + b"\xff\xff" * (pad - 1)   # 先 0x0000 终止，再 0xFFFF 填充
        e[1:11] = u[0:10]
        e[14:26] = u[10:22]
        e[28:32] = u[22:26]
        if deleted:
            e[0] = 0xE5                    # 真删时整组（含 LFN 项）首字节都被抹成 0xE5
        out += e
    return bytes(out)


def _dir_entry(name8, ext3, attr, clus, size, lfn="", deleted=False, fat32=False):
    """拼一个（可带一组 LFN 项的）目录项

    卷标项（attr 0x08）没有 8.3 结构：11 字节整段都是标签，不做 name/ext 切分。
    FAT32 的簇号是 32 位：高 16 位在 +20、低 16 位在 +26；FAT12/16 只有 +26。
    """
    e = bytearray(32)
    if (attr & 0x3F) == 0x08:
        e[0:11] = name8.ljust(11)[:11].encode()
    else:
        e[0:8] = name8.ljust(8)[:8].encode()
        e[8:11] = ext3.ljust(3)[:3].encode()
    e[11] = attr
    if fat32:
        struct.pack_into("<H", e, 20, (clus >> 16) & 0xFFFF)
    struct.pack_into("<H", e, 26, clus & 0xFFFF)
    struct.pack_into("<H", e, 24, 0x5A21)          # 2025-01-01
    struct.pack_into("<H", e, 22, 0x6000)          # 12:00:00
    struct.pack_into("<I", e, 28, size)
    if deleted:
        e[0] = 0xE5
    return _lfn_slots(lfn, deleted=deleted) + bytes(e)


def _build_fat12():
    """构造 1.44MB 软盘几何的 FAT12 卷

    参数：512B 扇区 / 1 扇区每簇 / 保留 1 扇区 / 2 份 FAT / 224 个根目录项 /
    9 扇区 FAT / 2880 扇区 -> 2847 簇（< 4085，判为 FAT12）。
    簇链：README(2->3->4) 文件尾落在簇 4 中间；FIVE(6->7)；SUBDIR(20->22)
    是非连续目录链，用来验 slot_off 的段换算。
    """
    BPS, SPC, RES, NFATS, ROOTENT, FATSZ = 512, 1, 1, 2, 224, 9
    TOTAL = 2880
    root_sectors = (ROOTENT * 32 + BPS - 1) // BPS
    fat_off = RES * BPS
    root_off = fat_off + NFATS * FATSZ * BPS
    data_off = root_off + root_sectors * BPS
    nclus = (TOTAL - (RES + NFATS * FATSZ + root_sectors)) // SPC
    img = bytearray(TOTAL * BPS)

    bs = bytearray(512)
    bs[0:3] = b"\xeb\x3c\x90"
    bs[3:11] = b"MSDOS5.0"
    struct.pack_into("<H", bs, 11, BPS)
    bs[13] = SPC
    struct.pack_into("<H", bs, 14, RES)
    bs[16] = NFATS
    struct.pack_into("<H", bs, 17, ROOTENT)
    struct.pack_into("<H", bs, 19, TOTAL)            # TotSec16（TotSec32 留 0）
    bs[21] = 0xF8
    struct.pack_into("<H", bs, 22, FATSZ)            # BPB_FATSz16
    struct.pack_into("<H", bs, 24, 18)
    struct.pack_into("<H", bs, 26, 2)
    struct.pack_into("<I", bs, 28, 0)
    struct.pack_into("<I", bs, 32, 0)
    bs[36] = 0x00                                    # 软盘：无盘符
    bs[38] = 0x29
    struct.pack_into("<I", bs, 39, 0xDEADBEEF)
    bs[43:54] = b"FAT12TEST  "
    bs[54:62] = b"FAT12   "                          # BS_FilSysType
    bs[510:512] = b"\x55\xaa"
    img[0:512] = bs

    # FAT 表：0/1 保留项 + 若干刻意挑选的表项（奇偶都覆盖，含 EOC 下界与坏簇）
    table = [(0, 0xFF8), (1, 0xFFF), (2, 3), (3, 4), (4, 0xFFF),
             (5, 0xABC), (6, 7), (7, 0xFFF), (8, 0x456), (9, 0x123),
             (10, 0x789), (11, 0xFF8), (12, 0xFF7), (13, 0xFFF),
             (14, 0xFFF), (20, 22), (22, 0xFFF), (23, 0xFFF)]
    fat = bytearray(FATSZ * BPS)
    for idx, val in table:
        _put12(fat, idx, val)
    for i in range(NFATS):
        img[fat_off + i * FATSZ * BPS:fat_off + (i + 1) * FATSZ * BPS] = fat[:]

    def coff(c):
        return data_off + (c - 2) * SPC * BPS

    def dirent(*a, **kw):
        return _dir_entry(*a, fat32=False, **kw)

    root = bytearray(ROOTENT * 32)
    pos = 0

    def add(blob):
        nonlocal pos
        root[pos:pos + len(blob)] = blob
        pos += len(blob)

    add(dirent("FAT12TEST", "", 0x08, 0, 0))                       # 卷标（11 字节标签）
    add(dirent("README", "TXT", 0x20, 2, 1200))                    # 3 簇 + 部分簇
    add(dirent("FIVE", "BIN", 0x20, 6, 900))                       # 2 簇
    add(dirent("ANNUAL~1", "TXT", 0x20, 14, 100,
               lfn="Annual_Report_2024_Final.txt"))                # 3 个 LFN 项
    add(dirent("EMPTY", "TXT", 0x20, 6, 0))                        # 0 字节但簇非 0
    add(dirent("DELETED", "BIN", 0x20, 13, 64, deleted=True))      # 0xE5 短项
    add(dirent("DLTEDL~1", "TXT", 0x20, 23, 40,
               lfn="Deleted_Long_Name_Only.txt", deleted=True))    # 0xE5 + LFN 组
    add(dirent("SUBDIR", "", 0x10, 20, 0))                         # 目录 20->22
    # pos 处保持 0x00：目录终止符。其后放一个"幽灵"项，验证解析器到此为止。
    pos += 32
    add(dirent("GHOST", "TXT", 0x20, 2, 10))
    img[root_off:root_off + len(root)] = root

    a = (b"FAT12-CROSS-CLUSTER!" * 80)[:1200]
    img[coff(2):coff(2) + 512] = a[:512]
    img[coff(3):coff(3) + 512] = a[512:1024]
    img[coff(4):coff(4) + 176] = a[1024:]             # 部分簇：只写 176 字节
    img[coff(6):coff(6) + 512] = b"B" * 512
    img[coff(7):coff(7) + 388] = b"C" * 388
    img[coff(13):coff(13) + 64] = b"D" * 64
    img[coff(14):coff(14) + 100] = b"E" * 100
    img[coff(23):coff(23) + 40] = b"F" * 40

    sub = bytearray(2 * 512)
    sub[0:32] = dirent(".", "", 0x10, 20, 0)
    sub[32:64] = dirent("..", "", 0x10, 0, 0)
    for i in range(14):                               # 填满簇 20 的 16 个槽位
        sub[64 + i * 32:96 + i * 32] = dirent("FILL%d" % i, "TXT", 0x20, 0, 0)
    spill_pos = 64 + 14 * 32                         # = 512：第 17 个槽位
    sub[spill_pos:spill_pos + 32] = dirent("SPILL", "TXT", 0x20, 0, 7)
    img[coff(20):coff(20) + 512] = sub[0:512]        # 簇 20
    img[coff(22):coff(22) + 512] = sub[512:1024]     # 簇 22（非连续，中间跳过 21）
    # SPILL 项的真实映像偏移：段 = 512B/簇，第 2 段是簇 22
    spill_slot = coff(22) + (spill_pos - 512)

    return img, dict(BPS=BPS, SPC=SPC, FATSz=FATSZ, reserved=RES, nfats=NFATS,
                     root_entries=ROOTENT, root_sectors=root_sectors,
                     total_sectors=TOTAL, clusters=nclus, fat_off=fat_off,
                     root_off=root_off, data_off=data_off, table=table,
                     spill_slot=spill_slot, size=len(img))


def _build_fat16():
    """构造恰好踩在 4085 簇阈值上的最小 FAT16 卷

    512B 扇区 / 1 扇区每簇 / 保留 1 扇区 / 2 份 FAT（各 16 扇区）/ 32 个根目录项 /
    4120 扇区 -> 4085 簇。「< 4085 才算 FAT12」，4085 正落在 FAT16 一侧，用来钉住
    类型判定阈值（selftest_new.py 那份 32MB FAT16 是 16343 簇，离边界很远）。
    """
    BPS, SPC, RES, NFATS, ROOTENT, FATSZ = 512, 1, 1, 2, 32, 16
    TOTAL = 4120
    root_sectors = (ROOTENT * 32 + BPS - 1) // BPS
    fat_off = RES * BPS
    root_off = fat_off + NFATS * FATSZ * BPS
    data_off = root_off + root_sectors * BPS
    nclus = (TOTAL - (RES + NFATS * FATSZ + root_sectors)) // SPC
    img = bytearray(TOTAL * BPS)

    bs = bytearray(512)
    bs[0:3] = b"\xeb\x3c\x90"
    bs[3:11] = b"MSDOS5.0"
    struct.pack_into("<H", bs, 11, BPS)
    bs[13] = SPC
    struct.pack_into("<H", bs, 14, RES)
    bs[16] = NFATS
    struct.pack_into("<H", bs, 17, ROOTENT)
    struct.pack_into("<H", bs, 19, TOTAL)
    bs[21] = 0xF8
    struct.pack_into("<H", bs, 22, FATSZ)
    bs[36] = 0x80
    bs[38] = 0x29
    struct.pack_into("<I", bs, 39, 0x11223344)
    bs[43:54] = b"FAT16MIN   "
    bs[54:62] = b"FAT16   "
    bs[510:512] = b"\x55\xaa"
    img[0:512] = bs

    table = {0: 0xFFF8, 1: 0xFFFF, 2: 3, 3: 0xFFFF, 4: 0xFFFF}
    fat = bytearray(FATSZ * BPS)
    for idx, val in table.items():
        struct.pack_into("<H", fat, idx * 2, val)
    for i in range(NFATS):
        img[fat_off + i * FATSZ * BPS:fat_off + (i + 1) * FATSZ * BPS] = fat[:]

    def coff(c):
        return data_off + (c - 2) * SPC * BPS

    root = bytearray(ROOTENT * 32)
    root[0:32] = _dir_entry("FAT16MIN", "", 0x08, 0, 0, fat32=False)
    root[32:64] = _dir_entry("MINI", "TXT", 0x20, 2, 700, fat32=False)
    img[root_off:root_off + len(root)] = root

    payload = (b"FAT16-MINIMAL-VOLUME" * 60)[:700]
    img[coff(2):coff(2) + 512] = payload[:512]
    img[coff(3):coff(3) + 188] = payload[512:]

    return img, dict(BPS=BPS, SPC=SPC, FATSz=FATSZ, reserved=RES, nfats=NFATS,
                     root_entries=ROOTENT, total_sectors=TOTAL, clusters=nclus,
                     fat_off=fat_off, root_off=root_off, data_off=data_off,
                     payload=payload, size=len(img))


def _build_fat32():
    """构造 FAT32 卷：512B 扇区 / 1 扇区每簇 / 65530 簇（过 65525 阈值）

    保留 32 扇区、2 份 FAT、每份 512 扇区；根目录是**簇链** 2->3->5->6
    （非连续，验根目录链遍历与 slot_off）；FSInfo 在扇区 1、备份引导扇区在
    扇区 6（备份 FSInfo 在 7，属推断）。
    """
    BPS, SPC, RES, NFATS = 512, 1, 32, 2
    CLUS = 65530
    fatsz = 1
    while True:
        need = ((CLUS + 2) * 4 + BPS - 1) // BPS
        if need <= fatsz:
            break
        fatsz = need
    total = RES + NFATS * fatsz + CLUS
    fat_off = RES * BPS
    data_off = fat_off + NFATS * fatsz * BPS
    img = bytearray(total * BPS)

    bs = bytearray(512)
    bs[0:3] = b"\xeb\x58\x90"
    bs[3:11] = b"MSWIN4.1"
    struct.pack_into("<H", bs, 11, BPS)
    bs[13] = SPC
    struct.pack_into("<H", bs, 14, RES)
    bs[16] = NFATS
    struct.pack_into("<H", bs, 17, 0)                 # FAT32 根目录项数恒 0
    struct.pack_into("<H", bs, 19, 0)                 # TotSec16 = 0
    bs[21] = 0xF8
    struct.pack_into("<H", bs, 22, 0)                 # BPB_FATSz16 = 0（FAT32 硬标志）
    struct.pack_into("<H", bs, 24, 63)
    struct.pack_into("<H", bs, 26, 255)
    struct.pack_into("<I", bs, 28, 0)
    struct.pack_into("<I", bs, 32, total)             # TotSec32
    struct.pack_into("<I", bs, 36, fatsz)             # BPB_FATSz32
    struct.pack_into("<H", bs, 40, 0)                 # ExtFlags：全部 FAT 有效
    struct.pack_into("<H", bs, 42, 0x0000)            # BPB_FSVer 0.0
    struct.pack_into("<I", bs, 44, 2)                 # BPB_RootClus
    struct.pack_into("<H", bs, 48, 1)                 # BPB_FSInfo
    struct.pack_into("<H", bs, 50, 6)                 # BPB_BkBootSec
    bs[64] = 0x80
    bs[66] = 0x29
    struct.pack_into("<I", bs, 67, 0xCAFEF00D)
    bs[71:82] = b"FAT32TEST  "
    bs[82:90] = b"FAT32   "                           # BS_FilSysType
    bs[510:512] = b"\x55\xaa"
    img[0:512] = bs
    img[6 * BPS:7 * BPS] = bs[:]                      # 备份引导扇区

    fsi = bytearray(512)
    struct.pack_into("<I", fsi, 0, 0x41615252)
    struct.pack_into("<I", fsi, 484, 0x61417272)
    struct.pack_into("<I", fsi, 488, CLUS - 12)       # free_count
    struct.pack_into("<I", fsi, 492, 18)              # next_free
    struct.pack_into("<I", fsi, 508, 0xAA550000)
    img[1 * BPS:2 * BPS] = fsi
    img[7 * BPS:8 * BPS] = fsi                        # 备份 FSInfo（推断）

    table = [(0, 0x0FFFFFF8, 0xA), (1, 0x0FFFFFFF, 0xF), (2, 3, 0xA),
             (3, 5, 0xB), (5, 6, 0xC), (6, 0x0FFFFFFF, 0xF),
             (8, 9, 0xF), (9, 10, 0xF), (10, 0x0FFFFFFF, 0xF),
             (12, 13, 0xF), (13, 0x0FFFFFFF, 0xF), (14, 0x0FFFFFFF, 0xF),
             (16, 0x0FFFFFFF, 0xF), (17, 0x0FFFFFFF, 0xF)]
    fat = bytearray(fatsz * BPS)
    for idx, val, hi in table:
        # 高 4 位故意填非 0（保留位），解析器必须屏蔽掉
        struct.pack_into("<I", fat, idx * 4,
                         (((hi << 28) | (val & 0x0FFFFFFF)) & 0xFFFFFFFF))
    for i in range(NFATS):
        img[fat_off + i * fatsz * BPS:fat_off + (i + 1) * fatsz * BPS] = fat[:]

    def coff(c):
        return data_off + (c - 2) * SPC * BPS

    def dirent(*a, **kw):
        return _dir_entry(*a, fat32=True, **kw)

    root = bytearray(4 * 512)                         # 4 簇 × 16 项 = 64 项
    pos = 0

    def add(blob):
        nonlocal pos
        root[pos:pos + len(blob)] = blob
        pos += len(blob)

    add(dirent("FAT32TEST", "", 0x08, 0, 0))
    add(dirent("HELLO", "TXT", 0x20, 8, 1500))              # 8->9->10，尾在簇中间
    add(dirent("AVERYL~1", "TXT", 0x20, 12, 700,
               lfn="A_Very_Long_Name_For_FAT32.txt"))
    add(dirent("KILLED", "DAT", 0x20, 14, 33, deleted=True))
    add(dirent("SUB32", "", 0x10, 16, 0))
    for i in range(26):
        add(dirent("FILL%02d" % i, "TXT", 0x20, 0, 0))
    spill_pos = pos                                  # 第 34 个槽位，落在簇 5
    add(dirent("SPILL", "TXT", 0x20, 0, 9))
    img[coff(2):coff(2) + 512] = root[0:512]
    img[coff(3):coff(3) + 512] = root[512:1024]
    img[coff(5):coff(5) + 512] = root[1024:1536]     # 非连续：2->3->5->6
    img[coff(6):coff(6) + 512] = root[1536:2048]
    _chain = [2, 3, 5, 6]                            # 根目录簇链
    spill_slot = coff(_chain[spill_pos // 512]) + (spill_pos % 512)

    payload = (b"FAT32-DATA-OK " * 200)[:1500]
    img[coff(8):coff(8) + 512] = payload[:512]
    img[coff(9):coff(9) + 512] = payload[512:1024]
    img[coff(10):coff(10) + 476] = payload[1024:]    # 部分簇
    img[coff(12):coff(12) + 512] = b"L" * 512
    img[coff(13):coff(13) + 188] = b"M" * 188
    img[coff(14):coff(14) + 33] = b"K" * 33
    img[coff(17):coff(17) + 40] = b"G" * 40           # SUB32/DEEP.TXT

    sub = bytearray(512)
    sub[0:32] = dirent(".", "", 0x10, 16, 0)
    sub[32:64] = dirent("..", "", 0x10, 0, 0)
    sub[64:96] = dirent("DEEP", "TXT", 0x20, 17, 40)
    img[coff(16):coff(16) + 512] = sub

    return img, dict(BPS=BPS, SPC=SPC, FATSz=fatsz, reserved=RES, nfats=NFATS,
                     total_sectors=total, clusters=CLUS, fat_off=fat_off,
                     data_off=data_off, root_cluster=2, fsinfo=1, bkboot=6,
                     root_chain=_chain, spill_slot=spill_slot, table=table,
                     size=len(img))


# ============================================================
#  自检
# ============================================================
class _Checker(object):
    __slots__ = ("ok", "fail", "log")

    def __init__(self):
        self.ok = 0
        self.fail = []
        self.log = []

    def __call__(self, name, cond, detail=""):
        if cond:
            self.ok += 1
            self.log.append("  OK   %-46s %s" % (name, detail))
        else:
            self.fail.append(name)
            self.log.append("  FAIL %-46s %s" % (name, detail))
        return bool(cond)


def _selftest(verbose=True):
    """合成卷自检：FAT12 / FAT32 的代码路径逐条验穿

    返回失败项数（0 表示全过）。**注意**：这是合成卷，不是 mkfs 产物，
    只证明构造器与解析器自身自洽，不证明真实卷兼容性。
    """
    chk = _Checker()

    # ---------------- A. FAT12 ----------------
    img12, m12 = _build_fat12()
    fs = Fat(_MemSub(img12))
    info = fs.info()
    chk("FAT12 识别", info["type"] == "FAT12", info["type"])
    chk("FAT12 簇数 2847", info["clusters"] == 2847, str(info["clusters"]))
    chk("FAT12 簇大小 512", info["cluster_size"] == 512, str(info["cluster_size"]))
    chk("FAT12 卷标", info["label"] == "FAT12TEST", info["label"])
    chk("FAT12 BS_FilSysType", info["fs_type_text"] == "FAT12", info["fs_type_text"])
    chk("FAT12 data_off", info["data_off"] == m12["data_off"], str(info["data_off"]))

    # 12 位表项：偶数项 / 奇数项各 7 个，逐个对期望值
    for idx, val in [(2, 0x003), (3, 0x004), (4, 0xFFF), (5, 0xABC), (6, 0x007),
                     (7, 0xFFF), (8, 0x456), (9, 0x123), (10, 0x789),
                     (11, 0xFF8), (12, 0xFF7), (13, 0xFFF), (20, 0x016),
                     (22, 0xFFF)]:
        got, eoc = fs.fat_next(idx)
        chk("FAT12 fat_next(%d)=0x%03X%s" % (idx, val, "/EOC" if val >= 0xFF8 else ""),
            got == val and eoc == (0xFF8 <= val <= 0xFFF),
            "got 0x%03X eoc=%s" % (got, eoc))
    chk("FAT12 chain(2)", fs.chain(2) == [2, 3, 4], str(fs.chain(2)))
    chk("FAT12 chain(6)", fs.chain(6) == [6, 7], str(fs.chain(6)))
    chk("FAT12 chain(20) 非连续", fs.chain(20) == [20, 22], str(fs.chain(20)))
    chk("FAT12 坏簇终止链", fs.chain(12) == [12], str(fs.chain(12)))

    # ---- 12 位解包 vs 独立参考实现（不复用 fat_next 的公式）----
    def _ref12(buf, n):
        """FAT12 的 12 位表项：n 的起点在 (n*3)//2 字节处，偶数占低 12 位、奇数占高 12 位"""
        off = (n * 3) // 2
        if n & 1:
            return (buf[off] >> 4) | (buf[off + 1] << 4)
        return buf[off] | ((buf[off + 1] & 0x0F) << 8)

    _fatbytes = img12[m12["fat_off"]:m12["fat_off"] + m12["FATSz"] * m12["BPS"]]
    _mismatch = [(n, fs.fat_next(n)[0], _ref12(_fatbytes, n))
                 for n in range(2, 40) if fs.fat_next(n)[0] != _ref12(_fatbytes, n)]
    chk("FAT12 12 位解包 vs 参考实现 n=2..39", not _mismatch,
        str(_mismatch[:3]) if _mismatch else "38 项 0 处不一致")

    # _put12 写入 -> 参考实现读出，成对自证（避免构造器与解析器共用同一错误）
    _wb = bytearray(12)                       # 8 个表项共占 12 字节
    _wvals = [0x001, 0x002, 0x003, 0xABC, 0x555, 0xAAA, 0x000, 0xFFF]
    for _i, _v in enumerate(_wvals):
        _put12(_wb, _i, _v)
    _back = [_ref12(_wb, _i) for _i in range(len(_wvals))]
    chk("FAT12 _put12 写读闭环 8/8", _back == _wvals,
        str([hex(x) for x in _back]))

    # 坏簇 0xFF7 的显式识别。
    # 说明：默认 limit 下 maxc = 簇数+2 = 2849 < 0xFF7(4087)，``while c < maxc``
    # 本来就会退出，所以这一支**在 FAT12/FAT16/FAT32 的真实簇数范围内都不可达**，
    # 属于防御性修复（不是可观测缺陷）。把 limit 放大就能把这一支逼出来：
    # 没有 ``_is_bad`` 时 chain 会把 4087 当成合法下一簇继续跟。
    chk("FAT12 坏簇显式识别（放大 limit 可观测）",
        fs.chain(12, limit=5000) == [12], str(fs.chain(12, limit=5000)))
    chk("FAT12 坏簇 _is_bad(0xFF7)", fs._is_bad(0xFF7) and not fs._is_bad(0xFFF)
        and not fs._is_bad(0x000), "FF7/FFF/000")
    # 链中途撞坏簇：24 -> 25 -> 0xFF7，链必须停在 25，不能把坏簇当下一簇。
    # 表项写在 FAT 表自身的字节偏移上，两份 FAT 都要同步。
    _img2 = bytearray(img12)
    _fatbuf = bytearray(m12["FATSz"] * m12["BPS"])
    for _i, _v in ((24, 25), (25, 0xFF7)):
        _put12(_fatbuf, _i, _v)
    for _f in range(m12["nfats"]):
        _base = fs.fat_off + _f * m12["FATSz"] * m12["BPS"]
        _img2[_base:_base + len(_fatbuf)] = _fatbuf[:]
    _fs2 = Fat(_MemSub(_img2))
    chk("FAT12 链中途坏簇停在坏簇前",
        _fs2.chain(24, limit=5000) == [24, 25],
        str(_fs2.chain(24, limit=5000)))

    ents = fs.root_dir()
    names = [e.name for e in ents]
    chk("FAT12 根目录 8 项", len(ents) == 8, "%d 项" % len(ents))
    chk("FAT12 0x00 终止", "GHOST.TXT" not in names, str(names[-2:]))
    by = {e.name: e for e in ents}
    lab = [e for e in ents if e.is_volume]
    chk("FAT12 卷标项", len(lab) == 1 and lab[0].name == "FAT12TEST"
        and lab[0].attr_text == "VOLUME",
        "%s/%s" % (lab[0].name, lab[0].attr_text) if lab else "未找到")
    chk("FAT12 LFN 3 项拼接", "Annual_Report_2024_Final.txt" in by,
        str([n for n in names if "Annual" in n]))
    # 已删项的短名：原始 11 字节是 \xE5ELETED BIN。0xE5 是被抹掉的首字符，
    # 剩下 "ELETED" 必须**原样保留**，只补一个 "?" 占位。
    # 早先的断言写的是 "?LETED"（多吃掉一个字符），把 bug 当成了期望值。
    dshort = [e.short_name for e in ents if e.deleted]
    chk("FAT12 0xE5 已删项短名", any(e.deleted and e.short_name == "?ELETED.BIN"
                                    for e in ents), str(dshort))
    # 与「多吃一个字符」的错误实现做区分：错误实现会得到 "?LETED.BIN"（10 字符），
    # 正确实现是 "?ELETED.BIN"（11 字符）。长度 + 精确值一起卡，不能只靠子串。
    chk("FAT12 0xE5 已删项不吃字符",
        any(e.deleted and e.short_name == "?ELETED.BIN"
            and len(e.short_name) == 11 for e in ents)
        and "?LETED.BIN" not in dshort, str(dshort))
    chk("FAT12 已删 LFN 组拼接", any(e.deleted and e.name == "Deleted_Long_Name_Only.txt"
                                    for e in ents),
        str([e.name for e in ents if e.deleted]))
    w = [p for p, _ in fs.walk()]
    chk("FAT12 walk 跳过卷标", "FAT12TEST" not in w, str(w[:2]))
    chk("FAT12 walk 跳过 ./..", not any(p.endswith("/.") or p.endswith("/..") for p in w))

    rd = by.get("README.TXT")
    if rd is not None:
        d = fs.read_file(rd)
        chk("FAT12 部分簇读 1200B", len(d) == 1200 and
            d == (b"FAT12-CROSS-CLUSTER!" * 80)[:1200], "%dB" % len(d))
    em = by.get("EMPTY.TXT")
    if em is not None:
        chk("FAT12 0 字节文件读 b''", fs.read_file(em) == b"",
            "%dB" % len(fs.read_file(em)))
    fn = by.get("FIVE.BIN")
    if fn is not None:
        chk("FAT12 跨簇 900B", len(fs.read_file(fn)) == 900,
            "%dB" % len(fs.read_file(fn)))
    sd = by.get("SUBDIR")
    if sd is not None:
        inner = fs.listdir(sd)
        inames = [e.name for e in inner]
        chk("FAT12 子目录 ./..", "." in inames and ".." in inames, str(inames[:3]))
        sp = [e for e in inner if e.name == "SPILL.TXT"]
        want = m12["spill_slot"]
        chk("FAT12 非连续目录 slot_off", bool(sp) and sp[0].slot_off == want,
            "slot=%s 期望=%s" % (sp[0].slot_off if sp else None, want))
    free = sum(l // 512 for _, l in fs.unallocated_ranges())
    chk("FAT12 空闲簇统计 2831", free == 2847 - 16, "%d 簇" % free)

    # ---------------- B. FAT16（判定阈值边界） ----------------
    img16, m16 = _build_fat16()
    f16 = Fat(_MemSub(img16))
    i16 = f16.info()
    chk("FAT16 识别（4085 簇边界）", i16["type"] == "FAT16" and i16["clusters"] == 4085,
        "%s/%s 簇" % (i16["type"], i16["clusters"]))
    chk("FAT16 卷标", i16["label"] == "FAT16MIN", i16["label"])
    chk("FAT16 chain(2)", f16.chain(2) == [2, 3], str(f16.chain(2)))
    mini = [e for e in f16.root_dir() if e.name.startswith("MINI")]
    chk("FAT16 部分簇读 700B",
        bool(mini) and f16.read_file(mini[0]) == m16["payload"],
        "%dB" % len(f16.read_file(mini[0])) if mini else "未找到")

    # ---------------- B2. 类型判定阈值的边界 ----------------
    # Fat.__init__ 只读 0..512，所以这里只造引导扇区，不必造整盘：
    # clusters = total - (reserved 1 + nfats 2 × fat16 + root 2 扇区)。
    def _bpb_only(clusters, fat16=16, fat32=512):
        total = clusters + 1 + 2 * fat16 + 2
        b = bytearray(512)
        b[0:3] = b"\xeb\x3c\x90"
        struct.pack_into("<H", b, 11, 512)
        b[13] = 1
        struct.pack_into("<H", b, 14, 1)
        b[16] = 2
        struct.pack_into("<H", b, 17, 32)
        if total <= 0xFFFF:
            struct.pack_into("<H", b, 19, total)      # TotSec16
        else:
            struct.pack_into("<I", b, 32, total)      # TotSec32
        b[21] = 0xF8
        struct.pack_into("<H", b, 22, fat16)          # 非 0：不走「FATSz16==0 → FAT32」硬判据
        struct.pack_into("<I", b, 36, fat32)
        struct.pack_into("<I", b, 44, 2)
        b[510:512] = b"\x55\xaa"
        return bytes(b) + b"\x00" * 512

    for _clus, _want in ((4080, 12), (4084, 12), (4085, 16), (4086, 16),
                         (65524, 16), (65525, 32)):
        _got = Fat(_MemSub(_bpb_only(_clus))).type
        chk("类型阈值 %d 簇 -> FAT%d" % (_clus, _want), _got == _want,
            "FAT%d" % _got)

    # ---------------- C. FAT32 ----------------
    img32, m32 = _build_fat32()
    f2 = Fat(_MemSub(img32))
    i2 = f2.info()
    chk("FAT32 识别", i2["type"] == "FAT32", i2["type"])
    chk("FAT32 簇数 65530", i2["clusters"] == 65530, str(i2["clusters"]))
    chk("FAT32 root_cluster=2", i2["root_cluster"] == 2, str(i2["root_cluster"]))
    chk("FAT32 卷标", i2["label"] == "FAT32TEST", i2["label"])
    chk("FAT32 BS_FilSysType", i2["fs_type_text"] == "FAT32", i2["fs_type_text"])
    chk("FAT32 BPB_FSVer=0.0", i2["fs_ver"] == 0, str(i2["fs_ver"]))
    chk("FAT32 BPB_FSInfo=1", i2["fsinfo_sector"] == 1, str(i2["fsinfo_sector"]))
    chk("FAT32 BPB_BkBootSec=6", i2["backup_boot_sector"] == 6,
        str(i2["backup_boot_sector"]))
    chk("FAT32 备份引导扇区一致", f2.backup_boot_matches() is True,
        str(f2.backup_boot_matches()))
    fsi = f2.fsinfo()
    chk("FAT32 FSInfo 三签名", bool(fsi) and fsi["lead_ok"] and fsi["struct_ok"]
        and fsi["trail_ok"], str(fsi and (fsi["lead_sig"], fsi["struct_sig"],
                                          fsi["trail_sig"])))
    chk("FAT32 FSInfo free_count", bool(fsi) and fsi["free_count"] == 65530 - 12,
        str(fsi and fsi["free_count"]))
    chk("FAT32 FSInfo next_free", bool(fsi) and fsi["next_free"] == 18,
        str(fsi and fsi["next_free"]))
    chk("FAT32 FSInfo 备份", (f2.fsinfo(use_backup=True) or {}).get("free_count")
        == 65530 - 12, str((f2.fsinfo(use_backup=True) or {}).get("free_count")))

    # FSInfo 的「未知」语义：0xFFFFFFFF 表示未知，必须报 None 而不是 4294967295
    _img_unk = bytearray(img32)
    struct.pack_into("<I", _img_unk, 1 * 512 + 488, 0xFFFFFFFF)   # free_count
    struct.pack_into("<I", _img_unk, 1 * 512 + 492, 0xFFFFFFFF)   # next_free
    _fs_unk = Fat(_MemSub(_img_unk)).fsinfo()
    chk("FAT32 FSInfo 0xFFFFFFFF = 未知",
        bool(_fs_unk) and _fs_unk["free_count"] is None and _fs_unk["next_free"] is None,
        str(_fs_unk and (_fs_unk["free_count"], _fs_unk["next_free"])))

    # 备份引导扇区被写坏时必须报 False（不能永远 True）
    _img_bad = bytearray(img32)
    _img_bad[6 * 512 + 100] ^= 0xFF
    chk("FAT32 备份引导扇区可判坏",
        Fat(_MemSub(_img_bad)).backup_boot_matches() is False,
        str(Fat(_MemSub(_img_bad)).backup_boot_matches()))
    _img_no = bytearray(img32)
    _img_no[6 * 512 + 510:6 * 512 + 512] = b"\x00\x00"    # 备份缺 55AA
    chk("FAT32 备份缺 55AA 判坏",
        Fat(_MemSub(_img_no)).backup_boot_matches() is False,
        str(Fat(_MemSub(_img_no)).backup_boot_matches()))

    chk("FAT32 根目录链 2->3->5->6", f2.chain(2) == [2, 3, 5, 6], str(f2.chain(2)))
    chk("FAT32 文件链 8->9->10", f2.chain(8) == [8, 9, 10], str(f2.chain(8)))
    chk("FAT32 高 4 位屏蔽 fat_next(2)", f2.fat_next(2)[0] == 3,
        hex(f2.fat_next(2)[0]))
    chk("FAT32 高 4 位屏蔽 fat_next(8)", f2.fat_next(8)[0] == 9,
        hex(f2.fat_next(8)[0]))

    e32 = f2.root_dir()
    n32 = [e.name for e in e32]
    b32 = {e.name: e for e in e32}
    chk("FAT32 根目录跨 4 簇 32 项", len(e32) == 32, "%d 项" % len(e32))
    chk("FAT32 根目录 LFN", "A_Very_Long_Name_For_FAT32.txt" in b32,
        str([n for n in n32 if "Very" in n]))
    chk("FAT32 根目录已删项", any(e.deleted for e in e32),
        str([e.name for e in e32 if e.deleted]))
    chk("FAT32 walk 跳过卷标", "FAT32TEST" not in [p for p, _ in f2.walk()])
    sp32 = b32.get("SPILL.TXT")
    want32 = m32["spill_slot"]
    chk("FAT32 非连续根簇 slot_off", sp32 is not None and sp32.slot_off == want32,
        "slot=%s 期望=%s" % (sp32.slot_off if sp32 else None, want32))
    h = b32.get("HELLO.TXT")
    if h is not None:
        d = f2.read_file(h)
        chk("FAT32 跨 3 簇部分簇 1500B", d == (b"FAT32-DATA-OK " * 200)[:1500],
            "%dB" % len(d))
        chk("FAT32 高 16 位簇号项", h.cluster == 8, str(h.cluster))
    s32 = b32.get("SUB32")
    if s32 is not None:
        inner = f2.listdir(s32)
        chk("FAT32 子目录 ./..", [e.name for e in inner][:2] == [".", ".."],
            str([e.name for e in inner][:2]))
        deep = [e for e in inner if e.name == "DEEP.TXT"]
        chk("FAT32 子目录读文件", bool(deep) and f2.read_file(deep[0]) == b"G" * 40,
            str(deep[0].size) if deep else "未找到")
    free32 = sum(l // 512 for _, l in f2.unallocated_ranges())
    chk("FAT32 空闲簇统计 65518", free32 == 65530 - 12, "%d 簇" % free32)

    if verbose:
        for line in chk.log:
            print(line)
        print("-" * 72)
        print(" fat 自检：OK %d / FAIL %d" % (chk.ok, len(chk.fail)))
        if chk.fail:
            for n in chk.fail:
                print("   失败: %s" % n)
    return len(chk.fail)


if __name__ == "__main__":
    try:                                   # Windows 控制台按 UTF-8 输出自检结果
        import sys as _sys
        _sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    print("FAT 模块已加载。用真实镜像测试：")
    print("    from mkit.image import Image, SubImage")
    print("    fs = Fat(SubImage(img, 0x100000, 64<<20))")
    print("    print(fs.info())")
    print("    for p, e in fs.walk(): print(p, e.attr_text, e.size)")
    print("    print(fs.deleted())")
    print()
    print("=" * 72)
    print(" 合成卷自检（FAT12 / FAT32；不是 mkfs.fat 产物，仅验证代码路径）")
    print("=" * 72)
    import sys
    sys.exit(1 if _selftest() else 0)
