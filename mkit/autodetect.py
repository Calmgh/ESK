#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mkit.autodetect - ESK 镜像格式自动识别入口。

定位
----
ESK 的每个模块只懂一种格式，用户拿到未知镜像时不知道该用哪个。本模块回答
两个问题：这是什么；该用哪个模块打开它。

本模块只探测、不解析：探测函数直接读字节判断，不 import 任何 mkit 解析模块
（重模块只在 open_any() 里按需 importlib 动态加载）。

设计
----
* SIGNATURES：声明式特征表，每条 dict 字段：
    name        格式名（如 "ntfs"）
    module      负责解析的模块（如 "mkit.ntfs"；仅识别无模块时写 "unknown"）
    offset      主魔数偏移（尾部/扫描型特征写扫描起点，具体见 note）
    magic       魔数（bytes 或人读描述）
    confidence  "high"（魔数唯一）/ "medium"（魔数有歧义）/ "low"（结构推断）
    layer       partition / volume / filesystem / container / archive / firmware / vm
    probe       callable(src) -> (offset, magic[, confidence]) | None
    note        人读说明
* probe() 按表顺序探测；命中项按 confidence 降序返回（同置信度保持表内优先级，
  因此 partition 层天然排在 filesystem 层之前）。
* best() 取 probe()[0]。
* describe() 是容错总入口，任何输入都不抛，返回 dict 报告。
* open_any() 动态 import 识别到的模块，调用其入口；失败给出逐条原因，绝不静默返回 None。

已知歧义（必须标 medium/lower）
------------------------------
zip(PK\\x03\\x04) 同时是 docx/xlsx/pptx/APK/JAR；gzip(1F 8B)、bzip2("BZh")、
jffs2(0x1985)、tar("ustar")、mbr(0x55AA) 都是短魔数或可出现在数据区；
zfs 靠 0x40000 附近扫 0x00bab10c 属结构扫描；realm 无可靠魔数，只做低置信启发式。

不做的探测
----------
VeraCrypt（无固定魔数，需人工指定）；docker_tar（靠 tar 内 manifest.json/layers
判断，不做首字节探测）。见 NOT_PROBED。
"""

import importlib
import os
import random
import struct
import sys

__all__ = [
    "AutodetectError",
    "Finding",
    "SIGNATURES",
    "NOT_PROBED",
    "CONFIDENCE_ORDER",
    "probe",
    "best",
    "describe",
    "open_any",
]

CONFIDENCE_ORDER = ("high", "medium", "low")
CONFIDENCE_RANK = {"high": 0, "medium": 1, "low": 2}

# open_any 尝试的入口名（第一个存在的可调用属性）
_OPENER_NAMES = (
    "open",
    "open_image",
    "open_volume",
    "load",
    "parse",
    "read_image",
    "open_file",
)

# 自检用：这些模块不允许被“探测”路径 import
_HEAVY_MODULES = (
    "mkit",
    "mkit.ntfs", "mkit.fat", "mkit.exfat", "mkit.ext4", "mkit.xfs", "mkit.btrfs",
    "mkit.hfs", "mkit.apfs", "mkit.classicfs", "mkit.nilfs2", "mkit.f2fs",
    "mkit.bcachefs", "mkit.zfs", "mkit.squashfs", "mkit.squashfs_v123",
    "mkit.cramfs", "mkit.romfs", "mkit.ubi", "mkit.flashfs", "mkit.vdisk",
    "mkit.iso", "mkit.archive", "mkit.containers", "mkit.gguf", "mkit.ewf",
    "mkit.ad1", "mkit.aff4", "mkit.vhdx", "mkit.luks", "mkit.bitlocker",
    "mkit.partrecover",
)

NOT_PROBED = (
    {"name": "veracrypt", "reason": "无固定魔数，只能靠人工指定或在解密后判断"},
    {"name": "docker_tar", "reason": "靠 tar 内容（manifest.json / layer 目录）判断，不做首字节探测"},
    {"name": "realm", "reason": "魔数未可靠确认，仅做低置信启发式提示，需人工确认"},
)


class AutodetectError(ValueError):
    """探测/打开阶段的错误，消息里一定带人读原因。"""


def _magic_repr(magic):
    """把魔数转成可读字符串（to_dict 用，保证 JSON 友好）。"""
    if isinstance(magic, (bytes, bytearray, memoryview)):
        data = bytes(magic)
        try:
            text = data.decode("ascii")
        except UnicodeDecodeError:
            return "hex:" + data.hex()
        if text and all(32 <= ord(ch) < 127 for ch in text):
            return repr(text)
        return "hex:" + data.hex()
    return str(magic)


def _uniq(items):
    out = []
    for item in items:
        if item not in out:
            out.append(item)
    return out


class _Source(object):
    """统一随机读源：bytes / 文件路径 / 可 seek 的流。"""

    __slots__ = ("_label", "_size", "_reader", "_fp", "_owned")

    def __init__(self, sub):
        self._label = _label_of(sub)
        self._size = 0
        self._reader = None
        self._fp = None
        self._owned = False

        if isinstance(sub, (bytes, bytearray, memoryview)):
            buf = bytes(sub)
            self._size = len(buf)
            self._reader = lambda off, n: buf[off:off + n]
            return

        if isinstance(sub, (str, os.PathLike)):
            path = os.fspath(sub)
            try:
                fp = open(path, "rb")
            except OSError as exc:
                raise AutodetectError("无法打开文件 %s：%s" % (path, exc))
            self._fp = fp
            self._owned = True
            try:
                fp.seek(0, os.SEEK_END)
                self._size = int(fp.tell())
                fp.seek(0)
            except OSError as exc:
                self.close()
                raise AutodetectError("无法确定文件大小 %s：%s" % (path, exc))
            self._reader = self._read_fp
            return

        if hasattr(sub, "read") and hasattr(sub, "seek"):
            self._fp = sub
            self._label = str(getattr(sub, "name", "<stream>"))
            pos = None
            try:
                pos = sub.tell()
            except Exception:
                pos = None
            try:
                sub.seek(0, os.SEEK_END)
                self._size = int(sub.tell())
                sub.seek(pos if pos is not None else 0)
            except Exception as exc:
                raise AutodetectError("输入流不可随机访问，无法确定大小：%s" % (exc,))
            self._reader = self._read_fp
            return

        raise AutodetectError("不支持的输入类型：%r（需要 bytes、路径或可 seek 流）" % (type(sub),))

    # ---- 读取 ----
    @property
    def size(self):
        return self._size

    @property
    def label(self):
        return self._label

    def _read_fp(self, offset, length):
        fp = self._fp
        fp.seek(offset)
        return fp.read(length)

    def read_at(self, offset, length):
        if offset is None or length is None:
            return b""
        try:
            offset = int(offset)
            length = int(length)
        except (TypeError, ValueError):
            return b""
        if offset < 0 or length <= 0 or offset >= self._size:
            return b""
        if offset + length > self._size:
            length = self._size - offset
        if length <= 0:
            return b""
        try:
            data = self._reader(offset, length)
        except Exception:
            return b""
        return data or b""

    def find(self, needle, start=0, end=None):
        if not needle:
            return None
        limit = self._size if end is None else min(int(end), self._size)
        begin = max(0, int(start))
        if begin >= limit:
            return None
        data = self.read_at(begin, limit - begin)
        idx = data.find(needle)
        if idx < 0:
            return None
        return begin + idx

    # ---- 生命周期 ----
    def close(self):
        if self._owned and self._fp is not None:
            try:
                self._fp.close()
            except Exception:
                pass
        self._fp = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False


def _label_of(sub):
    if isinstance(sub, (str, os.PathLike)):
        try:
            return os.path.abspath(os.fspath(sub))
        except Exception:
            return "<path>"
    if isinstance(sub, (bytes, bytearray, memoryview)):
        return "<bytes:%d>" % len(sub)
    return str(getattr(sub, "name", repr(sub)))


# ---------------------------------------------------------------------------
# Finding
# ---------------------------------------------------------------------------
class Finding(object):
    """一次命中的结果。confidence: high / medium / low。"""

    __slots__ = ("name", "module", "offset", "magic", "confidence", "note")

    def __init__(self, name, module, offset, magic, confidence="low", note=""):
        self.name = name
        self.module = module
        self.offset = int(offset)
        self.magic = magic
        self.confidence = confidence if confidence in CONFIDENCE_RANK else "low"
        self.note = note or ""

    @property
    def layer(self):
        return LAYERS.get(self.name, "unknown")

    @property
    def ambiguous(self):
        return self.confidence != "high"

    def to_dict(self):
        return {
            "name": self.name,
            "module": self.module,
            "offset": self.offset,
            "magic": _magic_repr(self.magic),
            "confidence": self.confidence,
            "layer": self.layer,
            "note": self.note,
        }

    def __eq__(self, other):
        if not isinstance(other, Finding):
            return NotImplemented
        return (self.name, self.module, self.offset, self.confidence) == (
            other.name, other.module, other.offset, other.confidence)

    def __ne__(self, other):
        result = self.__eq__(other)
        if result is NotImplemented:
            return result
        return not result

    def __hash__(self):
        return hash((self.name, self.module, self.offset, self.confidence))

    def __repr__(self):
        return "Finding(%r, module=%r, offset=%d, confidence=%r)" % (
            self.name, self.module, self.offset, self.confidence)


# ---------------------------------------------------------------------------
# 探测原语
# ---------------------------------------------------------------------------
def _probe_exact(offset, magic, confidence=None):
    def _p(src):
        if src.read_at(offset, len(magic)) == magic:
            return (offset, magic) if confidence is None else (offset, magic, confidence)
        return None
    return _p


def _probe_any(offset, magics, confidence=None):
    def _p(src):
        for magic in magics:
            if src.read_at(offset, len(magic)) == magic:
                return (offset, magic) if confidence is None else (offset, magic, confidence)
        return None
    return _p


def _probe_u16le(offset, value, confidence=None):
    def _p(src):
        data = src.read_at(offset, 2)
        if len(data) == 2 and struct.unpack("<H", data)[0] == value:
            return (offset, data) if confidence is None else (offset, data, confidence)
        return None
    return _p


def _probe_u32le(offset, value, confidence=None):
    def _p(src):
        data = src.read_at(offset, 4)
        if len(data) == 4 and struct.unpack("<I", data)[0] == value:
            return (offset, data) if confidence is None else (offset, data, confidence)
        return None
    return _p


def _probe_u32be(offset, value, confidence=None):
    def _p(src):
        data = src.read_at(offset, 4)
        if len(data) == 4 and struct.unpack(">I", data)[0] == value:
            return (offset, data) if confidence is None else (offset, data, confidence)
        return None
    return _p


def _p_mbr(src):
    """0x55AA @510 且 0x1BE 处存在合法分区项。"""
    if src.read_at(510, 2) != b"\x55\xAA":
        return None
    table = src.read_at(446, 64)
    if len(table) < 64:
        return None
    for i in range(4):
        entry = table[i * 16:(i + 1) * 16]
        if len(entry) < 16:
            continue
        status = entry[0]
        ptype = entry[4]
        if status not in (0x00, 0x80):
            continue
        if ptype == 0:
            continue
        return (510, b"\x55\xAA")
    return None


def _p_vhd(src):
    """VHD footer 在文件末尾 512 字节；少数固定盘偏移 0 也留一份。"""
    size = src.size
    if size >= 512:
        tail = size - 512
        if src.read_at(tail, 8) == b"conectix":
            return (tail, b"conectix")
    if src.read_at(0, 8) == b"conectix":
        return (0, b"conectix")
    return None


def _p_bitlocker(src):
    """在引导扇区 0x58..0x1FF 内扫 -FVE-FS-（部分实现放在 OEM 区偏移 3）。"""
    marker = b"-FVE-FS-"
    off = src.find(marker, 0x58, 0x200)
    if off is None:
        off = src.find(marker, 3, 0x60)
    if off is None:
        return None
    return (off, marker)


_BCACHE_RAW = bytes.fromhex("c68573f666ce90a9d96a60cf803df7ef")
_BCACHE_SWAP = bytes.fromhex("f67385c6ce66a990d96a60cf803df7ef")
_BCACHE_TEXT = b"c68573f6-66ce-90a9-d96a-60cf803df7ef"


def _p_bcachefs(src):
    if src.read_at(4096, len(_BCACHE_RAW)) == _BCACHE_RAW:
        return (4096, _BCACHE_RAW)
    if src.read_at(4096, len(_BCACHE_SWAP)) == _BCACHE_SWAP:
        return (4096, _BCACHE_SWAP, "medium")
    if src.read_at(4096, len(_BCACHE_TEXT)) == _BCACHE_TEXT:
        return (4096, _BCACHE_TEXT, "medium")
    return None


def _p_zfs(src):
    """0x40000 附近扫 uberblock 魔数 0x00bab10c。"""
    start = max(0, 0x40000 - 0x2000)
    end = 0x40000 + 0x6000
    off = src.find(b"\x0c\xb1\xba\x00", start, end)
    if off is not None:
        return (off, b"\x0c\xb1\xba\x00")
    off = src.find(b"\x00\xba\xb1\x0c", start, end)
    if off is not None:
        return (off, b"\x00\xba\xb1\x0c", "medium")
    return None


def _p_vdi(src):
    """偏移 0 起 0x100 内找 VirtualBox 文本或 VDI 签名 0xbeda107f。"""
    head = src.read_at(0, 0x100)
    idx = head.find(b"VirtualBox")
    if idx >= 0:
        return (idx, b"VirtualBox")
    off = src.find(b"\x7f\x10\xda\xbe", 0, 0x100)
    if off is not None:
        return (off, b"\x7f\x10\xda\xbe", "medium")
    return None


def _p_realm(src):
    """Realm 无可靠魔数：只在前 64 字节出现 "realm" 时给低置信提示。"""
    head = src.read_at(0, 64)
    if b"realm" in head.lower():
        return (0, head[:8], "low")
    return None


# ---------------------------------------------------------------------------
# 特征表（按优先级从高到低探测）
# ---------------------------------------------------------------------------
def _sig(name, module, offset, magic, confidence, layer, probe_fn, note):
    return {
        "name": name,
        "module": module,
        "offset": int(offset),
        "magic": magic,
        "confidence": confidence,
        "layer": layer,
        "probe": probe_fn,
        "note": note,
    }


SIGNATURES = [
    # ================= 分区 / 卷层 =================
    _sig("gpt", "mkit.partrecover", 512, "EFI PART @512", "high", "partition",
         _probe_exact(512, b"EFI PART"),
         "GPT 头在 LBA1（偏移 512）；先按分区表恢复，再进分区内文件系统"),
    _sig("mbr", "mkit.partrecover", 510, "0x55AA @510 + 0x1BE 合法分区项", "medium", "partition",
         _p_mbr,
         "0x55AA 是通用引导签名，需 0x1BE 处存在合法分区项才判 MBR"),
    _sig("vhdx", "mkit.vhdx", 0, "vhdxfile", "high", "vm",
         _probe_exact(0, b"vhdxfile"),
         "Hyper-V VHDX 文件头"),
    _sig("vhd", "mkit.vhdx", 0, "conectix（尾部 size-512）", "high", "vm",
         _p_vhd,
         "VHD footer 位于文件末尾 512 字节，偏移 0 可能还有一份副本"),
    _sig("luks", "mkit.luks", 0, "LUKS\\xba\\xbe", "high", "volume",
         _probe_exact(0, b"LUKS\xba\xbe"),
         "LUKS1/LUKS2 同头部魔数，加密容器需先解密或按 LUKS 头处理"),
    _sig("bitlocker", "mkit.bitlocker", 3, "-FVE-FS-（0x58..0x1FF 扫描）", "high", "volume",
         _p_bitlocker,
         "BitLocker 引导扇区带 -FVE-FS- 标记，通常在 OEM 区或 0x59 附近"),

    # ================= 文件系统 =================
    _sig("ntfs", "mkit.ntfs", 3, "NTFS    ", "high", "filesystem",
         _probe_exact(3, b"NTFS    "),
         "NTFS 引导扇区 OEM ID"),
    _sig("fat32", "mkit.fat", 82, "FAT32   ", "high", "filesystem",
         _probe_exact(82, b"FAT32   "),
         "FAT32 BPB 文件系统类型字段"),
    _sig("fat", "mkit.fat", 54, "FAT12   / FAT16   ", "high", "filesystem",
         _probe_any(54, (b"FAT12   ", b"FAT16   ")),
         "FAT12/FAT16 共用 BPB 类型字段"),
    _sig("exfat", "mkit.exfat", 3, "EXFAT   ", "high", "filesystem",
         _probe_exact(3, b"EXFAT   "),
         "exFAT 引导扇区 OEM ID"),
    _sig("ext", "mkit.ext4", 1080, "0xEF53 @1080", "high", "filesystem",
         _probe_u16le(1080, 0xEF53),
         "ext2/3/4 共用 0xEF53 魔数，具体版本由 mkit.ext4 判断"),
    _sig("xfs", "mkit.xfs", 0, "XFSB", "high", "filesystem",
         _probe_exact(0, b"XFSB"),
         "XFS 超级块偏移 0"),
    _sig("btrfs", "mkit.btrfs", 0x10040, "_BHRfS_M", "high", "filesystem",
         _probe_exact(0x10040, b"_BHRfS_M"),
         "btrfs 超级块位于 0x10000，魔数在 +0x40"),
    _sig("hfs+", "mkit.hfs", 1024, "H+ / HX", "high", "filesystem",
         _probe_any(1024, (b"H+", b"HX")),
         "HFS+ 卷头签名，HX 表示 HFSX（区分大小写）"),
    _sig("apfs", "mkit.apfs", 32, "NXSB", "high", "filesystem",
         _probe_exact(32, b"NXSB"),
         "APFS 容器超级块块头（偏移 32）"),
    _sig("reiserfs", "mkit.classicfs", 65588, "ReIsEr2Fs / ReIsErFs", "high", "filesystem",
         _probe_any(65588, (b"ReIsEr2Fs", b"ReIsErFs")),
         "ReiserFS 3.6 / 3.5 魔数位于 16*4096+52"),
    _sig("jfs", "mkit.classicfs", 32768, "JFS1", "high", "filesystem",
         _probe_exact(32768, b"JFS1"),
         "JFS 超级块偏移 32768"),
    _sig("nilfs2", "mkit.nilfs2", 1024, "0x3434 @1024", "high", "filesystem",
         _probe_u16le(1024, 0x3434),
         "NILFS2 超级块魔数"),
    _sig("f2fs", "mkit.f2fs", 1024, "0xF2F52010 @1024", "high", "filesystem",
         _probe_u32le(1024, 0xF2F52010),
         "F2FS 超级块魔数"),
    _sig("bcachefs", "mkit.bcachefs", 4096, "uuid c68573f6-66ce-90a9-d96a-60cf803df7ef", "high",
         "filesystem", _p_bcachefs,
         "bcachefs 超级块偏移 4096，魔数为固定 UUID"),
    _sig("zfs", "mkit.zfs", 0x40000, "0x00bab10c（0x40000 附近扫描）", "medium", "filesystem",
         _p_zfs,
         "ZFS vdev label 区域结构扫描，非固定偏移，故 medium"),
    _sig("refs", "unknown", 3, "ReFS", "high", "filesystem",
         _probe_exact(3, b"ReFS"),
         "ReFS 引导扇区 OEM ID；仅识别，无解析模块则报 unknown"),

    # ================= 容器 / 归档 / 固件 / 虚拟盘 =================
    _sig("ewf", "mkit.ewf", 0, "EVF\\x09\\x0d\\x0a\\xff\\x00", "high", "container",
         _probe_exact(0, b"EVF\x09\x0d\x0a\xff\x00"),
         "Expert Witness Format（E01）签名"),
    _sig("ad1", "mkit.ad1", 0, "ADSEGMENTEDFILE", "high", "container",
         _probe_exact(0, b"ADSEGMENTEDFILE"),
         "AccessData AD1 分段镜像头"),
    _sig("aff4", "mkit.aff4", 0, "AFF4", "high", "container",
         _probe_exact(0, b"AFF4"),
         "AFF4 容器头；若 mkit.aff4 不存在，open_any 会报告缺模块"),
    _sig("squashfs", "mkit.squashfs", 0, "hsqs（v4，小端 0x73717368）", "high", "filesystem",
         _probe_exact(0, b"hsqs"),
         "SquashFS v4 小端魔数；v1-3 大端另列一条"),
    _sig("squashfs_v123", "mkit.squashfs_v123", 0, "sqsh（v1-3，大端 0x73717368）", "high",
         "filesystem", _probe_exact(0, b"sqsh"),
         "SquashFS v1-3 大端魔数，与 v4 用不同模块"),
    _sig("cramfs", "mkit.cramfs", 0, "0x28CD3D45", "high", "filesystem",
         _probe_any(0, (b"E=\xcd(", b"\x28\xcd\x3d\x45")),
         "cramfs 魔数，磁盘上多为小端 45 3D CD 28"),
    _sig("romfs", "mkit.romfs", 0, "-rom1fs-", "high", "filesystem",
         _probe_exact(0, b"-rom1fs-"),
         "romfs 超级块魔数"),
    _sig("ubifs", "mkit.ubi", 0, "0x06101831", "high", "filesystem",
         _probe_u32le(0, 0x06101831),
         "UBIFS 超级块魔数，归 mkit.ubi 处理"),
    _sig("jffs2", "mkit.flashfs", 0, "0x1985 @0", "medium", "filesystem",
         _probe_u16le(0, 0x1985, confidence="medium"),
         "JFFS2 节点魔数仅 2 字节，易误判，故 medium"),
    _sig("yaffs", "mkit.flashfs", 0, "YAFFS", "high", "filesystem",
         _probe_exact(0, b"YAFFS"),
         "YAFFS 标记串"),
    _sig("android_sparse", "mkit.vdisk", 0, "0xED26FF3A", "high", "vm",
         _probe_u32le(0, 0xED26FF3A),
         "Android sparse image 头"),
    _sig("qcow2", "mkit.vdisk", 0, "QFI\\xfb", "high", "vm",
         _probe_exact(0, b"QFI\xfb"),
         "QEMU qcow2 魔数"),
    _sig("vmdk", "mkit.vdisk", 0, "KDMV / COWD", "high", "vm",
         _probe_any(0, (b"KDMV", b"COWD")),
         "VMware VMDK 稀疏头（KDMV 为小端存放）/ COWD"),
    _sig("vdi", "mkit.vdisk", 0, "VirtualBox 文本或 0xbeda107f", "high", "vm",
         _p_vdi,
         "VirtualBox VDI：偏移 0 起 0x100 内找 VirtualBox 文本或签名"),
    _sig("iso9660", "mkit.iso", 32769, "CD001 @32769", "high", "filesystem",
         _probe_exact(32769, b"CD001"),
         "ISO9660 主卷描述符标识"),
    _sig("tar", "mkit.archive", 257, "ustar @257", "medium", "archive",
         _probe_exact(257, b"ustar"),
         "ustar 头标识可能出现在文件内容里，故 medium"),
    _sig("gzip", "mkit.archive", 0, "0x1F8B", "medium", "archive",
         _probe_exact(0, b"\x1f\x8b"),
         "2 字节短魔数，也可能出现在压缩流内部，故 medium"),
    _sig("bzip2", "mkit.archive", 0, "BZh", "medium", "archive",
         _probe_exact(0, b"BZh"),
         "3 字节魔数，短且常见，故 medium"),
    _sig("xz", "mkit.archive", 0, "0xFD377A585A00", "high", "archive",
         _probe_exact(0, b"\xfd7zXZ\x00"),
         "XZ 6 字节魔数"),
    _sig("7z", "mkit.archive", 0, "7z\\xbc\\xaf\\x27\\x1c", "high", "archive",
         _probe_exact(0, b"7z\xbc\xaf\x27\x1c"),
         "7-Zip 签名头"),
    _sig("zip", "mkit.archive", 0, "PK\\x03\\x04", "medium", "archive",
         _probe_exact(0, b"PK\x03\x04"),
         "PK 本地文件头同时用于 docx/xlsx/pptx（Office Open XML）、APK、JAR 等，需看内部条目再定，故 medium"),
    _sig("rar", "mkit.archive", 0, "Rar!\\x1a\\x07", "high", "archive",
         _probe_exact(0, b"Rar!\x1a\x07"),
         "RAR 签名（RAR4/RAR5 前缀相同）"),
    _sig("uimage", "mkit.containers", 0, "0x27051956", "high", "firmware",
         _probe_u32be(0, 0x27051956),
         "U-Boot legacy uImage 头"),
    _sig("trx", "mkit.containers", 0, "HDR0", "high", "firmware",
         _probe_exact(0, b"HDR0"),
         "Broadcom TRX 固件头"),
    _sig("chk", "mkit.containers", 0, "CHK?", "high", "firmware",
         _probe_exact(0, b"CHK?"),
         "Netgear CHK 固件头"),
    _sig("sercomm", "mkit.containers", 0, "sErCoMm", "high", "firmware",
         _probe_exact(0, b"sErCoMm"),
         "Sercomm 固件头"),
    _sig("gguf", "mkit.gguf", 0, "GGUF", "high", "container",
         _probe_u32le(0, 0x46554747),
         "GGUF 模型文件魔数"),
    _sig("realm", "unknown", 0, "realm 文本启发式", "low", "container",
         _p_realm,
         "Realm 魔数未确认，仅前 64 字节出现 realm 时给低置信提示，需人工确认"),
]

LAYERS = dict((entry["name"], entry["layer"]) for entry in SIGNATURES)


# ---------------------------------------------------------------------------
# 探测
# ---------------------------------------------------------------------------
def _probe_source(src):
    found = []
    for entry in SIGNATURES:
        try:
            hit = entry["probe"](src)
        except Exception:
            hit = None
        if not hit:
            continue
        offset = int(hit[0])
        magic = hit[1] if len(hit) > 1 else entry["magic"]
        confidence = hit[2] if len(hit) > 2 else entry["confidence"]
        found.append(Finding(entry["name"], entry["module"], offset, magic,
                             confidence, entry["note"]))
    found.sort(key=lambda f: CONFIDENCE_RANK.get(f.confidence, 9))
    return found


def probe(sub):
    """返回所有命中项，按 confidence 降序（同置信度保持表内优先级）。"""
    with _Source(sub) as src:
        return _probe_source(src)


def best(sub):
    """取最可信的一个命中；无命中返回 None。"""
    findings = probe(sub)
    return findings[0] if findings else None


def _advice(findings):
    top = findings[0]
    bits = []
    if not top.module or top.module == "unknown":
        bits.append("识别为 %s，但没有对应的解析模块（仅识别，需人工处理或待实现）" % top.name)
    elif top.layer == "partition":
        bits.append("先用 %s 处理 %s 分区层" % (top.module, top.name))
    elif top.layer == "filesystem":
        bits.append("用 %s 打开 %s 文件系统" % (top.module, top.name))
    else:
        bits.append("用 %s 打开 %s（%s 层）" % (top.module, top.name, top.layer))
    if top.confidence != "high":
        bits.append("置信度 %s，建议先人工确认" % top.confidence)
    if top.layer == "partition":
        inner = [f for f in findings[1:] if f.layer in ("filesystem", "volume") and f.name != top.name]
        if inner:
            bits.append("分区内或下层还检测到 %s，分区表解析后再交给 %s" % (
                "/".join(f.name for f in inner),
                "/".join(_uniq([f.module for f in inner]))))
        else:
            bits.append("其下未直接检测到文件系统，需先解析分区表")
    others = [f for f in findings[1:] if f.name != top.name]
    if others:
        bits.append("同时命中：%s" % ", ".join("%s(%s)" % (f.name, f.confidence) for f in others))
    return "；".join(bits) + "。"


def describe(sub):
    """容错总入口：任何输入都不抛，返回报告 dict。"""
    report = {
        "ok": False,
        "source": _label_of(sub),
        "size": 0,
        "findings": [],
        "best": None,
        "module": None,
        "suggested_module": None,
        "layers": [],
        "advice": "",
        "notes": ["%s：%s" % (item["name"], item["reason"]) for item in NOT_PROBED],
        "errors": [],
        "ambiguous": [],
        "count": 0,
    }
    try:
        with _Source(sub) as src:
            report["source"] = src.label
            report["size"] = src.size
            findings = _probe_source(src)
    except AutodetectError as exc:
        report["errors"].append(str(exc))
        report["advice"] = "无法读取输入：%s" % (exc,)
        return report
    except Exception as exc:
        report["errors"].append("%s: %s" % (type(exc).__name__, exc))
        report["advice"] = "读取/探测过程中出现异常：%s: %s" % (type(exc).__name__, exc)
        return report

    report["findings"] = [f.to_dict() for f in findings]
    report["count"] = len(findings)
    report["layers"] = _uniq([f.layer for f in findings])
    report["ambiguous"] = [
        {"name": f.name, "confidence": f.confidence, "reason": f.note}
        for f in findings if f.confidence != "high"
    ]
    if not findings:
        report["advice"] = ("未识别出已知格式：可能不是受支持的镜像、被加密或压缩，"
                            "或落在未探测的格式里（见 notes），需要人工指定格式。")
        return report

    top = findings[0]
    report["ok"] = True
    report["best"] = top.to_dict()
    report["module"] = top.module
    report["suggested_module"] = top.module if top.module and top.module != "unknown" else None
    report["advice"] = _advice(findings)
    return report


# ---------------------------------------------------------------------------
# 动态打开
# ---------------------------------------------------------------------------
def _ensure_import_root():
    """直接以脚本运行时把项目根加入 sys.path，使 import mkit.xxx 可用。"""
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.dirname(here)
    if root and root not in sys.path:
        sys.path.insert(0, root)


def _import_module(name):
    if "." in name:
        _ensure_import_root()
    return importlib.import_module(name)


def _find_openers(module):
    """候选入口列表，按优先级去重：先标准名，再按名字形态回退。"""
    out = []
    seen = set()
    for attr in _OPENER_NAMES:
        fn = getattr(module, attr, None)
        if callable(fn) and attr not in seen:
            seen.add(attr)
            out.append((attr, fn))
    # 回退：模块命名不统一时，挑名字像“打开/读取”的公开可调用对象
    prefixes = ("open_", "load_", "read_")
    suffixes = ("_volume", "_image", "_fs", "_filesystem", "_container")
    for attr in sorted(dir(module)):
        if attr.startswith("_") or attr in seen:
            continue
        fn = getattr(module, attr, None)
        if not callable(fn):
            continue
        if attr.startswith(prefixes) or attr.endswith(suffixes):
            seen.add(attr)
            out.append((attr, fn))
    return out


def _find_opener(module):
    candidates = _find_openers(module)
    return candidates[0] if candidates else (None, None)


def open_any(sub):
    """用识别到的模块尝试打开，返回 (模块名, 对象)；失败抛带原因的 AutodetectError。"""
    findings = probe(sub)
    if not findings:
        raise AutodetectError("未识别到已知镜像格式，无法自动打开；请人工指定格式模块")

    failures = []
    tried = []
    for cand in findings:
        mod_name = cand.module
        if not mod_name or mod_name == "unknown":
            failures.append("%s：没有解析模块（仅识别）" % cand.name)
            continue
        tried.append(mod_name)
        try:
            module = _import_module(mod_name)
        except Exception as exc:
            failures.append("%s：import 失败（%s: %s）" % (mod_name, type(exc).__name__, exc))
            continue
        openers = _find_openers(module)
        if not openers:
            failures.append("%s：模块内找不到入口（%s）" % (mod_name, "/".join(_OPENER_NAMES)))
            continue
        for opener_name, opener in openers:
            try:
                obj = opener(sub)
            except Exception as exc:
                failures.append("%s.%s()：%s: %s" % (mod_name, opener_name, type(exc).__name__, exc))
                continue
            if obj is None:
                failures.append("%s.%s() 返回 None（没有产生可用的打开结果）" % (mod_name, opener_name))
                continue
            return (mod_name, obj)

    raise AutodetectError(
        "打开失败；识别结果=%s；候选模块=%s；原因：%s" % (
            ",".join(f.name for f in findings[:5]),
            ",".join(_uniq(tried)) or "无",
            " | ".join(failures) or "无可用候选",
        ))


# ---------------------------------------------------------------------------
# 自检
# ---------------------------------------------------------------------------
def _blank(size):
    return bytearray(b"\x00" * int(size))


def _put(buf, off, data):
    need = off + len(data)
    if len(buf) < need:
        buf.extend(b"\x00" * (need - len(buf)))
    buf[off:off + len(data)] = data
    return buf


_T1_CASES = (
    ("ntfs", "mkit.ntfs", lambda: _put(_blank(1024), 3, b"NTFS    ")),
    ("fat32", "mkit.fat", lambda: _put(_blank(1024), 82, b"FAT32   ")),
    ("ext", "mkit.ext4", lambda: _put(_blank(4096), 1080, struct.pack("<H", 0xEF53))),
    ("xfs", "mkit.xfs", lambda: _put(_blank(4096), 0, b"XFSB")),
    ("hfs+", "mkit.hfs", lambda: _put(_blank(4096), 1024, b"H+")),
    ("squashfs", "mkit.squashfs", lambda: _put(_blank(4096), 0, b"hsqs")),
    ("cramfs", "mkit.cramfs", lambda: _put(_blank(4096), 0, b"\x45\x3d\xcd\x28")),
    ("romfs", "mkit.romfs", lambda: _put(_blank(4096), 0, b"-rom1fs-")),
    ("gzip", "mkit.archive", lambda: _put(_blank(1024), 0, b"\x1f\x8b\x08\x00")),
    ("7z", "mkit.archive", lambda: _put(_blank(1024), 0, b"7z\xbc\xaf\x27\x1c")),
    ("uimage", "mkit.containers", lambda: _put(_blank(1024), 0, b"\x27\x05\x19\x56")),
    ("gguf", "mkit.gguf", lambda: _put(_blank(1024), 0, b"GGUF")),
)


def _write(path, data):
    with open(path, "wb") as fp:
        fp.write(bytes(data))


def _t1(_tmp):
    problems = []
    for name, module, build in _T1_CASES:
        img = build()
        got = best(img)
        if got is None:
            problems.append("%s 无命中" % name)
        elif got.name != name or got.module != module:
            problems.append("%s 命中 %s/%s" % (name, got.name, got.module))
        elif got.confidence not in CONFIDENCE_RANK:
            problems.append("%s 置信度非法 %r" % (name, got.confidence))
    assert not problems, "; ".join(problems)
    return "12/12 合成镜像 name+module 正确（bytes 输入）"


def _t2(_tmp):
    zeros = bytes(2048)
    assert probe(zeros) == [], "全零镜像不应命中任何特征"
    assert best(zeros) is None, "全零镜像 best 应为 None"
    report = describe(zeros)
    assert isinstance(report, dict) and report["ok"] is False, "全零镜像 describe.ok 应为 False"
    assert report["findings"] == [] and report["count"] == 0
    return "probe=[] / best=None / describe.ok=False"


def _t3(_tmp):
    for img in (b"", b"0123456789"):
        assert probe(img) == [], "短输入不应命中"
        assert best(img) is None, "短输入 best 应为 None"
        report = describe(img)
        assert isinstance(report, dict) and report["ok"] is False
        assert report["size"] == len(img)
    return "0 字节 / 10 字节都不抛且返回空"


def _t4(_tmp):
    img = _put(_blank(1024), 0, b"PK\x03\x04")
    findings = probe(img)
    assert findings, "zip 魔数应命中"
    hit = [f for f in findings if f.name == "zip"]
    assert hit, "未命中 zip"
    hit = hit[0]
    assert hit.confidence == "medium", "zip 置信度应为 medium，实际 %s" % hit.confidence
    assert "Office" in hit.note, "zip 说明里应指出可能是 Office 文档"
    report = describe(img)
    assert report["ambiguous"] and report["ambiguous"][0]["name"] == "zip"
    return "zip=medium，note 提到 Office（docx/xlsx/pptx）"


def _t5(_tmp):
    img = _blank(4096)
    _put(img, 3, b"NTFS    ")
    _put(img, 512, b"EFI PART")
    findings = probe(img)
    assert len(findings) >= 2, "GPT+NTFS 应至少 2 条命中，实际 %d" % len(findings)
    names = [f.name for f in findings]
    assert "gpt" in names and "ntfs" in names, "命中项应为 gpt + ntfs，实际 %s" % names
    top = best(img)
    assert top.name == "gpt", "best 应取分区层 gpt，实际 %s" % top.name
    assert top.module == "mkit.partrecover"
    report = describe(img)
    assert "partition" in report["layers"] and "filesystem" in report["layers"]
    assert "ntfs" in report["advice"].lower(), "建议里应说明还有下层文件系统"
    return "2 条命中，best=gpt，建议=%s" % report["advice"][:60]


def _t6(_tmp):
    v4 = _put(_blank(4096), 0, b"hsqs")
    v123 = _put(_blank(4096), 0, b"sqsh")
    a = best(v4)
    b = best(v123)
    assert a is not None and b is not None
    assert a.module != b.module, "squashfs v4 与 v1-3 必须落到不同模块"
    assert a.module == "mkit.squashfs" and b.module == "mkit.squashfs_v123"
    assert a.name == "squashfs" and b.name == "squashfs_v123"
    return "v4=%s / v1-3=%s" % (a.module, b.module)


def _t7(tmp):
    img = _put(_blank(4096), 3, b"NTFS    ")
    path = os.path.join(tmp, "t7_ntfs.bin")
    _write(path, img)
    try:
        mod_name, obj = open_any(path)
    except AutodetectError as exc:
        message = str(exc).strip()
        assert message, "AutodetectError 必须带原因"
        return "按预期抛 AutodetectError：%s" % message[:110]
    assert isinstance(mod_name, str) and mod_name, "返回模块名不能为空"
    assert mod_name == "mkit.ntfs", "返回模块名应为 mkit.ntfs，实际 %s" % mod_name
    assert obj is not None, "open_any 不能静默返回 None 对象"
    return "成功打开：%s -> %s" % (mod_name, type(obj).__name__)


def _t8(_tmp):
    rnd = random.Random(20261117).randbytes(4096)
    cases = (
        ("空", b""),
        ("全零", bytes(1024)),
        ("10 字节", b"0123456789"),
        ("全 0xFF", b"\xff" * 2048),
        ("随机", rnd),
    )
    for label, img in cases:
        report = describe(img)
        assert isinstance(report, dict), "%s: describe 应返回 dict" % label
        assert "size" in report and "findings" in report and "module" in report
        assert report["ok"] is False, "%s: 畸形输入不应被判为识别成功" % label
    return "5 种畸形输入 describe 均不抛，ok=False"


def _t9(_tmp):
    needed = ("name", "module", "offset", "magic", "confidence", "layer", "probe", "note")
    for entry in SIGNATURES:
        for field in needed:
            assert field in entry, "特征项 %r 缺字段 %s" % (entry.get("name"), field)
        assert isinstance(entry["offset"], int), "%s: offset 必须是 int" % entry["name"]
        assert entry["offset"] >= 0, "%s: offset 不能为负" % entry["name"]
        assert entry["magic"], "%s: magic 不能为空" % entry["name"]
        assert entry["confidence"] in CONFIDENCE_RANK, "%s: 置信度非法" % entry["name"]
        assert callable(entry["probe"]), "%s: probe 必须可调用" % entry["name"]
    names = [entry["name"] for entry in SIGNATURES]
    assert len(names) == len(set(names)), "特征名不应重复"
    return "%d 条特征字段完整，offset 全为非负" % len(SIGNATURES)


def _t10(snapshot):
    leaked = sorted(name for name in _HEAVY_MODULES if name in snapshot)
    assert not leaked, "探测路径 import 了重模块：%s" % ", ".join(leaked)
    return "探测阶段 sys.modules 无 %d 个重模块中的任何一个" % len(_HEAVY_MODULES)


def run_self_test():
    import shutil
    import tempfile
    import traceback

    total = 10
    passed = 0
    tmp = tempfile.mkdtemp(prefix="esk_autodetect_")
    try:
        print("mkit.autodetect 自检：SIGNATURES=%d 条" % len(SIGNATURES))
        print("")

        heavy_snapshot = set(sys.modules)  # open_any 之前抓快照，供第 10 项用

        cases = (
            (1, "12 个最小合成镜像逐个命中", _t1),
            (2, "全零镜像：空命中 + describe.ok=False", _t2),
            (3, "过短输入（10 / 0 字节）不抛", _t3),
            (4, "歧义项 zip => medium + Office 说明", _t4),
            (5, "多命中：GPT + NTFS，best 取 gpt", _t5),
            (6, "squashfs v4 与 v1-3 分到不同模块", _t6),
            (7, "open_any 在合成 ntfs 上成功或带原因抛错", _t7),
            (8, "describe 对 5 种畸形输入不抛", _t8),
            (9, "SIGNATURES 字段与 offset 校验", _t9),
        )
        for no, title, fn in cases:
            try:
                detail = fn(tmp)
            except AssertionError as exc:
                print("FAIL  [%02d/%02d] %s" % (no, total, title))
                print("      %s" % str(exc).replace("\n", "\n      "))
                continue
            except Exception as exc:
                print("FAIL  [%02d/%02d] %s  (%s: %s)" % (no, total, title, type(exc).__name__, exc))
                traceback.print_exc()
                continue
            passed += 1
            print("PASS  [%02d/%02d] %s%s" % (no, total, title, ("  -- " + detail) if detail else ""))

        # 第 10 项用 open_any 之前的快照，避免开放打开后模块被加载影响结论
        try:
            detail = _t10(heavy_snapshot)
        except AssertionError as exc:
            print("FAIL  [10/%02d] 探测不 import 重模块" % total)
            print("      %s" % exc)
        except Exception as exc:
            print("FAIL  [10/%02d] 探测不 import 重模块  (%s: %s)" % (total, type(exc).__name__, exc))
        else:
            passed += 1
            print("PASS  [10/%02d] 探测不 import 重模块%s" % (total, ("  -- " + detail) if detail else ""))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print("")
    print("结果：%d/%d PASS" % (passed, total))
    if passed != total:
        print("自检未全部通过")
        return 1
    medium = [e["name"] for e in SIGNATURES if e["confidence"] != "high"]
    print("覆盖格式：%d 条特征；歧义项（medium/low）：%s" % (len(SIGNATURES), ",".join(medium)))
    print("全部通过：exit 0")
    return 0


def _setup_stdout():
    """输出被管道捕获时用 UTF-8，避免中文按 cp936 写出后变成乱码。"""
    try:
        if not sys.stdout.isatty():
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


def main(argv=None):
    _setup_stdout()
    return run_self_test()


if __name__ == "__main__":
    sys.exit(main())
