"""selftest_new.py —— 新模块自检（构造合成镜像验证）"""
import io
import os
import struct
import sys
import zlib

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

OK = 0
FAIL = 0


def check(name, cond, detail=""):
    global OK, FAIL
    if cond:
        OK += 1
        print("  OK   %-34s %s" % (name, detail))
    else:
        FAIL += 1
        print("  FAIL %-34s %s" % (name, detail))


# ============================================================
print("=" * 70)
print("1. hashcalc")
print("=" * 70)
from mkit.hashcalc import sm3, bytes_hash, file_hash, _SM3

check("SM3('abc')", sm3(b"abc") ==
      "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0")
check("SM3('abcd'*16)", sm3(b"abcd" * 16) ==
      "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732")
check("SM3('')", sm3(b"") ==
      "1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b")
h = _SM3()
h.update(b"a")
h.update(b"bc")
check("SM3 增量更新 = 一次性", h.hexdigest() == sm3(b"abc"))
r = bytes_hash(b"abc", ("md5", "sha1", "sha256"))
check("MD5('abc')", r["md5"] == "900150983cd24fb0d6963f7d28e17f72")
check("SHA1('abc')", r["sha1"] == "a9993e364706816aba3e25717850c26c9cd0d89d")
check("SHA256('abc')", r["sha256"] ==
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

# ============================================================
print("\n" + "=" * 70)
print("2. search")
print("=" * 70)
from mkit.search import scan, Encoding

blob = (b"\x00" * 64 + b"secret_key" + b"\x00" * 32
        + "密码".encode("utf-8") + b"\x00" * 32
        + "密码".encode("utf-16-le") + b"\x00" * 32
        + "密码".encode("gbk") + b"\x00" * 64)
rd = lambda o, n: blob[o:o + n]
check("ascii 命中", len(scan(rd, len(blob), "secret_key", ["ascii"])) == 1)
check("utf8 命中", len(scan(rd, len(blob), "密码", ["utf8"])) == 1)
check("utf16le 命中", len(scan(rd, len(blob), "密码", ["utf16le"])) == 1)
check("gbk 命中", len(scan(rd, len(blob), "密码", ["gbk"])) == 1)
check("正则命中", len(scan(rd, len(blob), r"secret_\w+", ["ascii"], is_regex=True)) == 1)
check("编码别名 utf16", len(scan(rd, len(blob), "密码", ["utf16"])) == 1)
# 分块边界：故意用小 chunk 验证 overlap 逻辑
h_small = scan(rd, len(blob), "密码", ["utf16le"], chunk=16, overlap=8)
check("分块 overlap 不漏", len(h_small) >= 1, "hits=%d" % len(h_small))

# ============================================================
print("\n" + "=" * 70)
print("3. carve")
print("=" * 70)
from mkit.carve import carve, CARVERS


def mk_png():
    raw = b"\x00\xff\x00\x00" * 4
    ihdr = struct.pack(">IIBBBBB", 4, 4, 8, 2, 0, 0, 0)
    def chunk(t, d):
        return (struct.pack(">I", len(d)) + t + d +
                struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


png = mk_png()
jpg = b"\xff\xd8\xff\xe0" + b"JFIF\x00" + b"A" * 300 + b"\xff\xd9"
# 合成一个最小 SQLite（1 页，page_size=512）
sq = bytearray(512)
sq[0:16] = b"SQLite format 3\x00"
sq[16:18] = struct.pack(">H", 512)
sq[28:32] = struct.pack(">I", 1)
sq = bytes(sq)

blob2 = b"\x00" * 512 + png + b"\x00" * 400 + jpg + b"\x00" * 300 + sq + b"\x00" * 512
got = carve(lambda o, n: blob2[o:o + n], len(blob2))
kinds = {g.kind for g in got}
check("雕刻 PNG", "png" in kinds)
check("雕刻 JPEG", "jpeg" in kinds)
check("雕刻 SQLite", "sqlite" in kinds)
check("签名表 16 种", len(CARVERS) >= 16, "%d 种" % len(CARVERS))

# ============================================================
print("\n" + "=" * 70)
print("4. fat  （构造合成 FAT16 镜像）")
print("=" * 70)


class MemSub:
    def __init__(self, data):
        self.data = data
        self.size = len(data)
    def read(self, off, n):
        return self.data[off:off + n]


def build_fat16():
    """构造一个 32MB 的 FAT16：根目录有 1 个文件 + 1 个已删除文件

    簇数须 >= 4085 才会被判为 FAT16（< 4085 是 FAT12）
    """
    BPS = 512
    SPC = 4                      # cluster = 2048
    RESERVED = 1
    NFATS = 2
    ROOT_ENTRIES = 512
    FAT_SECTORS = 64             # 16384 簇 × 2 字节 / 512 = 64 扇区
    total = 65535                # 32 MB（刚好能放进 tot16 字段）

    fat_off = RESERVED * BPS
    root_off = fat_off + NFATS * FAT_SECTORS * BPS
    root_sectors = (ROOT_ENTRIES * 32 + BPS - 1) // BPS
    data_off = root_off + root_sectors * BPS

    img = bytearray(total * BPS)

    # --- BPB ---
    bs = bytearray(512)
    bs[0:3] = b"\xeb\x3c\x90"
    bs[3:11] = b"MSDOS5.0"
    struct.pack_into("<H", bs, 11, BPS)
    bs[13] = SPC
    struct.pack_into("<H", bs, 14, RESERVED)
    bs[16] = NFATS
    struct.pack_into("<H", bs, 17, ROOT_ENTRIES)
    struct.pack_into("<H", bs, 19, total)         # tot16
    bs[21] = 0xF8
    struct.pack_into("<H", bs, 22, FAT_SECTORS)   # fat16
    struct.pack_into("<H", bs, 24, 32)            # sectors_per_track
    struct.pack_into("<H", bs, 26, 2)             # num_heads
    struct.pack_into("<I", bs, 28, 0)             # hidden
    struct.pack_into("<I", bs, 32, 0)             # tot32 = 0（用 tot16）
    # FAT16 的 EBPB：drive@36, sig@38, vol_id@39, label@43, fstype@54
    bs[36] = 0x80
    bs[38] = 0x29
    struct.pack_into("<I", bs, 39, 0x12345678)
    bs[43:54] = b"TESTVOL    "
    bs[54:62] = b"FAT16   "
    bs[510:512] = b"\x55\xaa"
    img[0:512] = bs

    # --- FAT 表 ---
    clusters = (total - data_off // BPS) // SPC
    fat = bytearray(FAT_SECTORS * BPS)
    struct.pack_into("<H", fat, 0, 0xFFF8)
    struct.pack_into("<H", fat, 2, 0xFFFF)
    # 簇2 = 文件 A 的首簇，簇3 = 文件 A 的第二簇，簇4 = 已删除文件
    struct.pack_into("<H", fat, 4, 3)              # 2 -> 3
    struct.pack_into("<H", fat, 6, 0xFFFF)         # 3 -> EOC
    struct.pack_into("<H", fat, 8, 0xFFFF)         # 4 -> EOC（已删除，链还在）
    for i in range(NFATS):
        img[fat_off + i * FAT_SECTORS * BPS: fat_off + (i + 1) * FAT_SECTORS * BPS] = fat

    # --- 根目录 ---
    def dirent(name8, ext3, attr, cluster, size, first=0):
        e = bytearray(32)
        e[0:8] = name8.ljust(8)[:8].encode()
        e[8:11] = ext3.ljust(3)[:3].encode()
        e[11] = attr
        struct.pack_into("<H", e, 26, cluster)
        struct.pack_into("<I", e, 28, size)
        struct.pack_into("<H", e, 24, 0x5A21)      # date
        struct.pack_into("<H", e, 22, 0x6000)      # time
        if first:
            e[0] = first
        return bytes(e)

    root = bytearray(ROOT_ENTRIES * 32)
    root[0:32] = dirent("TESTVOL", "", 0x08, 0, 0)        # 卷标
    root[32:64] = dirent("HELLO", "TXT", 0x20, 2, 3000)   # 正常文件
    root[64:96] = dirent("DELETED", "BIN", 0x20, 4, 100, first=0xE5)  # 已删除
    img[root_off:root_off + len(root)] = root

    # --- 数据区 ---
    content = (b"Hello from FAT16! " * 200)[:3000]
    c2 = data_off + (2 - 2) * SPC * BPS
    c3 = data_off + (3 - 2) * SPC * BPS
    img[c2:c2 + SPC * BPS] = content[:SPC * BPS]
    img[c3:c3 + (3000 - SPC * BPS)] = content[SPC * BPS:]
    c4 = data_off + (4 - 2) * SPC * BPS
    img[c4:c4 + 100] = b"D" * 100

    return bytes(img), dict(data_off=data_off, cluster_size=SPC * BPS, clusters=clusters)


fatimg, meta = build_fat16()
from mkit.fat import Fat

fs = Fat(MemSub(fatimg))
info = fs.info()
check("识别 FAT16", info["type"] == "FAT16", info["type"])
check("卷标", info["label"] == "TESTVOL", info["label"])
check("簇大小 2048", info["cluster_size"] == 2048, str(info["cluster_size"]))
check("簇总数 > 4000", info["clusters"] > 4000, str(info["clusters"]))

allentries = fs.root_dir()
check("根目录 3 项", len(allentries) == 3, "%d 项" % len(allentries))

hello = [e for e in allentries if e.name.startswith("HELLO")]
check("找到 HELLO.TXT", len(hello) == 1)
if hello:
    data = fs.read_file(hello[0])
    check("读文件 3000 B", len(data) == 3000, "%d B" % len(data))
    check("内容正确", data.startswith(b"Hello from FAT16!"))
    check("跨簇链正确 2->3", fs.chain(hello[0].cluster) == [2, 3])
    check("修改时间已解析", hello[0].mtime is not None, str(hello[0].mtime))

dl = fs.deleted()
check("找到已删除项", len(dl) >= 1, "%d 项" % len(dl))
if dl:
    check("删除项 cluster=4", dl[0][1].cluster == 4, str(dl[0][1].cluster))

unalloc = list(fs.unallocated_ranges())
check("能枚举未分配区间", len(unalloc) > 0, "%d 段" % len(unalloc))

# ============================================================
print("\n" + "=" * 70)
print("5. vdisk  （QCOW2 / VDI）")
print("=" * 70)
import subprocess

_here = os.path.dirname(os.path.abspath(__file__))
for _mod in ("vdisk", "luks"):
    _r = subprocess.run([sys.executable, os.path.join(_here, "mkit", _mod + ".py")],
                        capture_output=True, text=True, encoding="utf-8")
    _tail = ((_r.stdout or "").strip().splitlines() or [""])[-1]
    check("%s 自检" % _mod, _r.returncode == 0, _tail or (_r.stderr or "")[:60])

# ============================================================
print("\n" + "=" * 70)
print("6. 包索引一致性")
print("=" * 70)
import mkit as _mk
_missing = []
for _m in _mk.__all__:
    try:
        __import__("mkit." + _m)
    except Exception as _e:
        _missing.append("%s(%s)" % (_m, str(_e)[:30]))
check("__all__ 全部可导入", not _missing, ", ".join(_missing) or "%d 个模块" % len(_mk.__all__))
check("版本号", _mk.__version__ == "1.7.38", _mk.__version__)
check("VERSION 文件一致",
      "1.7.38" in open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                    "VERSION"), encoding="utf-8").read(),
      "VERSION")
check("水印", _mk.__watermark__ == "ESK by Calmgh06", _mk.__watermark__)

# ============================================================
print("\n" + "=" * 70)
print("7. exfat / iso  （合成镜像）")
print("=" * 70)
import subprocess as _sp

_here2 = os.path.dirname(os.path.abspath(__file__))
for _m in ("iso",):
    _r = _sp.run([sys.executable, os.path.join(_here2, "mkit", _m + ".py")],
                 capture_output=True, text=True, encoding="utf-8")
    _t = ((_r.stdout or "").strip().splitlines() or [""])[-1]
    check("%s 自检" % _m, _r.returncode == 0, _t or (_r.stderr or "")[:60])


def build_exfat():
    """构造一个最小 exFAT：根目录 1 个文件 TEST.TXT（内容 12 字节）"""
    BPS = 512
    SPC = 1
    FAT_OFF = 24                 # 扇区
    FAT_LEN = 1
    HEAP_OFF = 32                # 扇区
    NCLUST = 100
    ROOT_CLUSTER = 4
    FILE_CLUSTER = 5
    total = HEAP_OFF + NCLUST * SPC      # 扇区

    img = bytearray(total * BPS)

    # --- VBR ---
    v = bytearray(512)
    v[0:3] = b"\xeb\x76\x90"
    v[3:11] = b"EXFAT   "
    struct.pack_into("<I", v, 80, FAT_OFF)
    struct.pack_into("<I", v, 84, FAT_LEN)
    struct.pack_into("<I", v, 88, HEAP_OFF)
    struct.pack_into("<I", v, 92, NCLUST)
    struct.pack_into("<I", v, 96, ROOT_CLUSTER)
    struct.pack_into("<I", v, 100, 0xCAFEBABE)
    struct.pack_into("<H", v, 104, 0x0100)      # revision 1.0
    struct.pack_into("<H", v, 106, 0)
    v[108] = 9                                  # bytes_per_sector_shift = 512
    v[109] = 0                                  # sectors_per_cluster_shift = 1
    v[110] = 1                                  # number_of_fats
    v[112] = 10                                 # percent_in_use
    v[510:512] = b"\x55\xaa"
    img[0:512] = v

    # --- FAT（簇 2..N，根目录簇与文件簇标 EOC）---
    fat = bytearray(FAT_LEN * BPS)
    struct.pack_into("<I", fat, ROOT_CLUSTER * 4, 0xFFFFFFFF)
    struct.pack_into("<I", fat, FILE_CLUSTER * 4, 0xFFFFFFFF)
    img[FAT_OFF * BPS:FAT_OFF * BPS + len(fat)] = fat

    heap = HEAP_OFF * BPS

    def coff(c):
        return heap + (c - 2) * (BPS * SPC)

    # --- 根目录簇 ---
    name = "TEST.TXT"
    d = bytearray(BPS)
    # 0x85 file entry
    d[0] = 0x85
    d[1] = 2                               # secondary count
    struct.pack_into("<H", d, 4, 0x20)     # ARCHIVE
    struct.pack_into("<H", d, 16, (45 << 9) | (6 << 5) | 15)   # mdate 2025-06-15
    struct.pack_into("<H", d, 18, (12 << 11) | (30 << 5))      # mtime 12:30
    # 0xC0 stream extension
    d[32] = 0xC0
    d[33] = 0x03                           # 分配 + NoFatChain
    d[35] = len(name)                      # name length
    struct.pack_into("<Q", d, 40, 12)      # valid data length
    struct.pack_into("<I", d, 52, FILE_CLUSTER)
    struct.pack_into("<Q", d, 56, 12)      # data length
    # 0xC1 file name
    d[64] = 0xC1
    d[66:66 + len(name) * 2] = name.encode("utf-16-le")
    img[coff(ROOT_CLUSTER):coff(ROOT_CLUSTER) + BPS] = d

    # --- 文件内容 ---
    img[coff(FILE_CLUSTER):coff(FILE_CLUSTER) + 12] = b"EXFAT-CONTNT"
    return bytes(img)


from mkit.exfat import Exfat

ex = Exfat(MemSub(build_exfat()))
ei = ex.info()
check("exFAT 卷标 / 簇大小", ei["cluster_size"] == 512 and ei["cluster_count"] == 100,
      "cluster=%d count=%d" % (ei["cluster_size"], ei["cluster_count"]))
check("exFAT serial", ei["volume_serial"] == "0xCAFEBABE", ei["volume_serial"])
ents = ex.root_dir()
check("exFAT 根目录 1 项", len(ents) == 1, "%d 项" % len(ents))
if ents:
    e = ents[0]
    check("exFAT 文件名", e.name == "TEST.TXT", e.name)
    check("exFAT 文件大小 12", e.size == 12, str(e.size))
    check("exFAT 非目录", not e.is_dir)
    data = ex.read_file(e)
    check("exFAT 读内容", data == b"EXFAT-CONTNT", repr(data))
    check("exFAT 时间戳", e.mtime is not None, str(e.mtime))

# ============================================================
print("\n" + "=" * 70)
print("8. mql_header  （新增字段与三条更正）")
print("=" * 70)
from mkit import mql_header as _mh


def _mk_ex(kind="ex4", hdr=113, build=None, ts=1795940887, pos=None):
    """合成一个 EX4/EX5 头部（只依赖 mql_header 的公开常量）"""
    if build is None:
        build = 2425 if kind == "ex4" else 6230
    if pos is None:
        pos = (0x18DA8509, 0x13C9750E) if kind == "ex4" else (0, 0)
    size = 0x300
    buf = bytearray(size)
    buf[0:3] = _mh.MAGIC_EX4 if kind == "ex4" else _mh.MAGIC_EX5
    buf[3] = 0x02
    struct.pack_into("<H", buf, 4, hdr)
    struct.pack_into("<H", buf, 6, build)
    struct.pack_into("<H", buf, 8, 0x1000 if kind == "ex4" else 0x0440)
    struct.pack_into("<H", buf, 10, 0x8000)
    struct.pack_into("<H", buf, 12, 0x7000 if kind == "ex4" else 0)
    struct.pack_into("<I", buf, 16, 1252)
    struct.pack_into("<I", buf, _mh.EX4_MARK_OFF,
                     _mh.EX4_U32_44_MARK if kind == "ex4" else _mh.EX5_U32_44_MARK)
    struct.pack_into("<II", buf, _mh.EX4_NONCE_OFF, pos[0], pos[1])
    struct.pack_into("<I", buf, _mh.COMPILE_TIME_OFF, ts)
    for off, s, slot in ((_mh.OFF_DESCRIPTION, "trader.lifestyle", _mh.SLOT_DESCRIPTION),
                         (_mh.OFF_LINK, "https://example.com/ea", _mh.SLOT_LINK),
                         (_mh.OFF_VERSION, "1.00", _mh.SLOT_VERSION)):
        b = s.encode("utf-16-le")[:slot - 2]
        buf[off:off + len(b)] = b
    return bytes(buf)


_a4, _a5 = _mh.analyze(_mk_ex("ex4")), _mh.analyze(_mk_ex("ex5"))

# --- 新增字段 ①：编译时间 u32@0xA0（EX4/EX5 通用）---
check("compile_time 是 (ts, iso) 元组",
      isinstance(_a4["compile_time"], tuple) and len(_a4["compile_time"]) == 2,
      str(_a4["compile_time"]))
check("compile_time ISO 正确", _a4["compile_time"] == (1795940887, "2026-11-29T08:28:07Z"),
      _a4["compile_time"][1])
check("compile_time 对 EX5 同样可用（非 EX4 独有）",
      _a5["compile_time"] is not None and _a5["compile_time"][0] == 1795940887)
_lo, _hi = _mh.COMPILE_TIME_RANGE
check("compile_time 落在合理 Unix 区间",
      all(_lo <= a["compile_time"][0] <= _hi for a in (_a4, _a5)))

# --- 新增字段 ②：EX4 独有 per-build nonce（0x78..0x80）---
check("EX4 nonce = lo | hi<<32",
      _a4["ex4_build_nonce"]["u64"] == 0x13C9750E18DA8509,
      hex(_a4["ex4_build_nonce"]["u64"]))
check("EX4 nonce 拆出 lo/hi",
      (_a4["ex4_build_nonce"]["nonce_lo"], _a4["ex4_build_nonce"]["nonce_hi"])
      == (0x18DA8509, 0x13C9750E))
check("EX5 的 ex4_build_nonce 恒 None", _a5["ex4_build_nonce"] is None)
check("EX4 该区全零判 None",
      _mh.analyze(_mk_ex("ex4", pos=(0, 0)))["ex4_build_nonce"] is None)
check("nonce 只表批次：同批相同 / 跨批不同",
      _mh.analyze(_mk_ex("ex4", pos=(7, 9)))["ex4_build_nonce"]
      == _mh.analyze(_mk_ex("ex4", pos=(7, 9)))["ex4_build_nonce"]
      != _mh.analyze(_mk_ex("ex4", pos=(7, 10)))["ex4_build_nonce"])

# --- 新增字段 ③：platform_specific（按 kind 汇总 EX4 独有字段）---
check("platform_specific 键齐全",
      {"kind", "u32@0x44", "u32@0x44_marker", "u16@8", "u16@8_family",
       "u16@12", "u16@12_grid_0x1000", "ex4_only"} <= set(_a4["platform_specific"]))
check("u32@0x44==553 → ex4",
      _a4["platform_specific"]["u32@0x44_marker"] == "ex4")
check("u32@0x44==0 → ex5",
      _a5["platform_specific"]["u32@0x44_marker"] == "ex5")
check("ex4_only 按 kind 汇总",
      _a4["platform_specific"]["ex4_only"] != {}
      and _a5["platform_specific"]["ex4_only"] == {})

# --- 更正 ①：u16@4 = 112 不告警（本修正重点）---
_h112 = _mh.analyze(_mk_ex("ex4", hdr=112))
check("u16@4=112 正常解析", _h112["header_version"] == 112)
check("112 不产生「异常」告警",
      not any("不在观测集合" in n for n in _h112["notes"]))
check("真正偏离（7）仍告警",
      any("不在观测集合 {112, 113}" in n
          for n in _mh.analyze(_mk_ex("ex4", hdr=7))["notes"]))

# --- 更正 ②：EX4 build 四个值 ---
check("EX4 build 四值 = 78 个",
      sorted(_mh.EX4_BUILD_DIST) == [2402, 2418, 2423, 2425]
      and sum(_mh.EX4_BUILD_DIST.values()) == 78, str(_mh.EX4_BUILD_DIST))
check("build=2402 属观测集合内，不告警",
      not any("四个值" in n
              for n in _mh.analyze(_mk_ex("ex4", build=2402))["notes"]))

# --- 更正 ③：u16@8 值域不重叠 / u16@12 EX5 恒 0 ---
check("u16@8 EX4/EX5 值域不重叠",
      not (_mh.U16_8_SETS["ex4"] & _mh.U16_8_SETS["ex5"]))
check("u16@12：EX4 网格 / EX5 恒 0",
      _a4["platform_specific"]["u16@12_grid_0x1000"] is True
      and _a5["platform_specific"]["u16@12"] == 0)

# --- docstring 非空（防 `"""…""" % x` 丢 docstring 的历史 bug）---
check("mql_header 模块 docstring 非空",
      bool(_mh.__doc__) and len(_mh.__doc__) > 1500,
      "%d 字符" % len(_mh.__doc__ or ""))
check("docstring 写明三条更正",
      all(t in (_mh.__doc__ or "") for t in ("112", "2402", "553")))
check("docstring 限定 nonce 用途",
      "不能用于排序" in (_mh.__doc__ or ""))

# ============================================================
print("\n" + "=" * 70)
print("结果：OK %d / FAIL %d" % (OK, FAIL))
print("=" * 70)
sys.exit(1 if FAIL else 0)
