# ============================================================
#  ESK  ·  Calmgh06
#  Electronic Software Kit  |  EWF / NTFS / ext4 / APFS / VMDK / LVM2 / RAID5
# ============================================================
"""分区表解析：MBR(含扩展分区链) / GPT(含头与表 CRC32、备份表回退)。"""
import struct
import zlib

from .image import SubImage

# GPT 类型 GUID（小端字节序，即磁盘原样）-> 名称。仅收录常见项，未收录的显示原始 GUID。
GPT_TYPE_NAMES = {
    bytes.fromhex("28732ac11ff8d211ba4b00a0c93ec93b"): "EFI System",
    bytes.fromhex("af3dc60f838472478e793d69d8477de4"): "Linux filesystem",
    bytes.fromhex("79d3d6e607f5c244a23c238f2a3df928"): "Linux LVM",
    bytes.fromhex("0f889da1fc053b4da006743f0f84911e"): "Linux RAID",
    bytes.fromhex("a2a0d0ebe5b9334487c068b6b72699c7"): "Microsoft basic data",
    bytes.fromhex("16e3c9e35c0bb84d817df92df00215ae"): "Microsoft reserved",
    bytes.fromhex("a4bb94ded106404da16abfd50179d6ac"): "Windows recovery",
    bytes.fromhex("005346480000aa11aa1100306543ecac"): "Apple HFS+",
    bytes.fromhex("ef57347c0000aa11aa1100306543ecac"): "Apple APFS",
    bytes.fromhex("746f6f420000aa11aa1100306543ecac"): "Apple boot",
    bytes.fromhex("444941520000aa11aa1100306543ecac"): "Apple RAID",
    bytes.fromhex("c38c896ad21db21199a6080020736631"): "Apple ZFS",
    bytes.fromhex("e1c73a93b42e134fb8440e14e2aef915"): "Linux /home",
    bytes.fromhex("6dfd5706aba4c44384e50933c84b4f4f"): "Linux swap",
    bytes.fromhex("ffc213bce6596242a352b275fd6f7172"): "Linux /boot (XBOOTLDR)",
}


def _guid(raw):
    """把 16 字节 GPT GUID 渲染成规范写法（混合端序）。"""
    if len(raw) < 16:
        return ""
    d1, d2, d3 = struct.unpack_from("<IHH", raw, 0)
    d4 = raw[8:10]
    d5 = raw[10:16]
    return "%08x-%04x-%04x-%s-%s" % (d1, d2, d3, d4.hex(), d5.hex())


def _crc_ok(raw, hsize):
    """校验 GPT 头/表 CRC32：CRC 字段本身按规范清零后计算。"""
    if hsize < 92 or hsize > len(raw):
        return False
    want = struct.unpack_from("<I", raw, 16)[0]
    tmp = bytearray(raw[:hsize])
    tmp[16:20] = b"\x00\x00\x00\x00"
    return zlib.crc32(bytes(tmp)) & 0xFFFFFFFF == want


def _gpt_read(image, sector, sector_size, notes, tag):
    """读并校验一处 GPT（主表或备份表）。返回 (parts, ok)。"""
    hdr = image.read(sector * sector_size, sector_size)
    if len(hdr) < 92 or hdr[:8] != b"EFI PART":
        notes.append("%s：签名缺失" % tag)
        return [], False
    rev = struct.unpack_from("<I", hdr, 8)[0]
    hsize = struct.unpack_from("<I", hdr, 12)[0]
    my_lba = struct.unpack_from("<Q", hdr, 24)[0]
    alt_lba = struct.unpack_from("<Q", hdr, 32)[0]
    entries_lba = struct.unpack_from("<Q", hdr, 72)[0]
    num = struct.unpack_from("<I", hdr, 80)[0]
    esize = struct.unpack_from("<I", hdr, 84)[0]

    ok = True
    if not _crc_ok(hdr, hsize):
        notes.append("%s：头 CRC32 不匹配（hsize=%d）" % (tag, hsize))
        ok = False
    if my_lba != sector:
        notes.append("%s：MyLBA=%d 与实际位置 %d 不一致" % (tag, my_lba, sector))
        ok = False
    # 表项尺寸必须 ≥128 且 8 的倍数（规范要求）
    if esize < 128 or esize % 8:
        notes.append("%s：表项尺寸非法 %d" % (tag, esize))
        return [], False
    # num 上限保护：规范不限制 128，但不能无限读
    if num == 0 or num > 4096:
        notes.append("%s：表项数非法 %d" % (tag, num))
        return [], False

    ent = image.read(entries_lba * sector_size, num * esize)
    if len(ent) < num * esize:
        notes.append("%s：分区表被截断（要 %d 得 %d）" % (tag, num * esize, len(ent)))
        return [], False
    ent_crc = struct.unpack_from("<I", hdr, 88)[0]
    if zlib.crc32(ent) & 0xFFFFFFFF != ent_crc:
        notes.append("%s：分区表 CRC32 不匹配" % tag)
        ok = False

    parts = []
    for i in range(num):
        e = ent[i * esize:(i + 1) * esize]
        if e[:16] == b"\x00" * 16:
            continue
        first, last = struct.unpack_from("<QQ", e, 32)
        attrs = struct.unpack_from("<Q", e, 48)[0]
        if first == 0 or last < first:
            notes.append("%s：第 %d 项 LBA 非法 [%d,%d]" % (tag, i, first, last))
            continue
        tguid = e[:16]
        name = e[56:128].decode("utf-16le", "replace").split("\x00")[0]
        parts.append(dict(
            index=len(parts), scheme="gpt", start=first * sector_size,
            sectors=(last - first + 1), size=(last - first + 1) * sector_size,
            type_id=_guid(tguid),
            type_name=GPT_TYPE_NAMES.get(tguid, _guid(tguid)),
            unique_id=_guid(e[16:32]),
            name=name, attributes=attrs,
            boot=False, raw_offset=entries_lba * sector_size + i * esize,
            gpt_source=tag, gpt_alt_lba=alt_lba, gpt_revision="%d.%d" % (
                rev >> 16, rev & 0xFFFF),
        ))
    return parts, ok


def _gpt(image, mbr_head, sector=512):
    """解析 GPT：先验主表（头 CRC + 表 CRC），失败则回退备份表。

    备注写入模块级 `last_gpt_notes`（parse() 的返回值仍只有分区列表，
    保持向后兼容）。规范依据：UEFI 2.x 第 5 章 —— 头 92 字节、CRC32 覆盖
    hsize 字节且 CRC 字段自身清零、表项 128 字节起、主表在 LBA1、备份表在
    最后一个 LBA 且其 EntriesLBA 指向备份表副本。
    """
    global last_gpt_notes
    notes = []

    # 扇区大小探测：LBA1 处的 GPT 头里 MyLBA 必须 == 1，用它区分 512 / 4096
    sector_size = sector if sector in (512, 4096) else 512
    for ss in (512, 4096):
        hdr = image.read(ss, ss)
        if len(hdr) >= 92 and hdr[:8] == b"EFI PART" and \
                struct.unpack_from("<Q", hdr, 24)[0] == 1:
            sector_size = ss
            break

    parts, ok = _gpt_read(image, 1, sector_size, notes, "primary")
    if not parts:
        # 主表不可用 —— 试备份表（最后可用 LBA 由镜像大小推）
        total = image.size // sector_size if hasattr(image, "size") else 0
        if total > 1:
            bparts, bok = _gpt_read(image, total - 1, sector_size, notes, "backup")
            if bparts:
                notes.append("已从备份表恢复（主表不可用）")
                last_gpt_notes = notes
                return bparts
        last_gpt_notes = notes
        return []
    if not ok:
        notes.append("主表存在 CRC 问题，结果可用但需谨慎")
    last_gpt_notes = notes
    return parts


last_gpt_notes = []


def parse_with_notes(image):
    """返回 (分区列表, 备注列表)。备注含 CRC 校验结果与回退原因。"""
    parts = parse(image)
    return parts, list(last_gpt_notes)

FS_TYPES = {
    0x01: "FAT12", 0x04: "FAT16<32M", 0x05: "Extended", 0x06: "FAT16",
    0x07: "NTFS/HPFS/exFAT", 0x0B: "FAT32", 0x0C: "FAT32(LBA)", 0x0E: "FAT16(LBA)",
    0x0F: "Extended(LBA)", 0x11: "Hidden FAT12", 0x12: "Hidden FAT16", 0x14: "Hidden FAT16(LBA)",
    0x17: "Hidden NTFS", 0x1B: "Hidden FAT32", 0x1C: "Hidden FAT32(LBA)", 0x1E: "Hidden FAT16(LBA)",
    0x27: "WinRE(NTFS)", 0x42: "LVM2", 0x63: "UNIX SysV", 0x82: "Linux swap",
    0x83: "Linux", 0x85: "Linux Extended", 0x86: "NTFS volume set", 0x87: "NTFS volume set",
    0x8E: "Linux LVM", 0x93: "Linux/Ameba", 0xA5: "FreeBSD", 0xAB: "macOS boot",
    0xAF: "macOS HFS+", 0xEE: "GPT protective", 0xEF: "EFI System", 0xFD: "Linux RAID",
}


def parse(image):
    """返回 [dict(index, scheme, start, size, type_id, type_name, flags, extra)]

    GPT 检测放在 **LBA1**（不是 MBR 内）：曾经在前 512 字节的偏移 450 找
    ``EFI PART``，那里是分区表项区，导致 GPT 盘被误当 MBR 解析。
    """
    global last_gpt_notes
    head = image.read(0, 512)
    parts = []
    if len(head) < 512:
        return parts
    # 先认 GPT：LBA1 有 EFI PART 即为 GPT（512 / 4096 两种逻辑扇区都试）
    for ss in (512, 4096):
        h = image.read(ss, ss)
        if len(h) >= 92 and h[:8] == b"EFI PART":
            return _gpt(image, head, sector=ss)
    # 主头没了：看末 LBA 的备份头（GPT 规范要求备份头在最后一个可用 LBA）
    total = getattr(image, "size", 0) or 0
    for ss in (512, 4096):
        if total < ss * 3:
            continue
        tail = image.read((total // ss - 1) * ss, ss)
        if len(tail) >= 92 and tail[:8] == b"EFI PART":
            parts = _gpt(image, head, sector=ss)
            if parts:
                last_gpt_notes.append("主 GPT 头缺失，已从末 LBA 备份头恢复")
            return parts
    if head[510:512] != b"\x55\xaa":
        last_gpt_notes = []
        return parts
    last_gpt_notes = []
    return _mbr(image, head)


def _mbr(image, head):
    parts = []
    ext = None
    for i in range(4):
        e = head[446 + 16 * i: 446 + 16 * (i + 1)]
        ptype = e[4]
        lba, cnt = struct.unpack_from("<II", e, 8)
        if ptype == 0 or cnt == 0:
            continue
        parts.append(dict(index=len(parts), scheme="mbr", start=lba * 512, sectors=cnt,
                          size=cnt * 512, type_id=ptype,
                          type_name=FS_TYPES.get(ptype, f"0x{ptype:02x}"),
                          boot=bool(e[0] == 0x80), raw_offset=446 + 16 * i))
        if ptype in (0x05, 0x0F, 0x85):
            ext = lba
    if ext:
        cur = ext
        guard = 0
        while cur and guard < 64:
            guard += 1
            eb = image.read(cur * 512, 512)
            if len(eb) < 512 or eb[510:512] != b"\x55\xaa":
                break
            for i in range(4):
                e = eb[446 + 16 * i: 446 + 16 * (i + 1)]
                ptype = e[4]
                rlba, cnt = struct.unpack_from("<II", e, 8)
                if ptype == 0 or cnt == 0:
                    continue
                if ptype in (0x05, 0x0F, 0x85):
                    cur = ext + rlba
                    break
                start = (cur + rlba) * 512
                parts.append(dict(index=len(parts), scheme="mbr/logical", start=start,
                                  sectors=cnt, size=cnt * 512, type_id=ptype,
                                  type_name=FS_TYPES.get(ptype, f"0x{ptype:02x}"),
                                  boot=False, raw_offset=None))
            else:
                break
    return parts


def sub(image, part):
    return SubImage(image, part["start"], part["size"])


def guess_filesystem(image, offset, size):
    """按签名猜测文件系统。"""
    b = image.read(offset, 4096)
    if len(b) < 1024:
        return "unknown"
    if b[3:11] == b"NTFS    ":
        return "ntfs"
    if b[0:4] == b"\x00\x00\x00\x00" and len(b) >= 1090 and b[1080:1082] == b"\x53\xef":
        return "ext4"
    if len(b) > 1080 and b[1080:1082] == b"\x53\xef":
        return "ext2/3/4"
    if b[512:520] == b"MSWIN4.1" or b[54:62] == b"FAT16   ":
        return "fat"
    if b[82:90] == b"FAT32   ":
        return "fat32"
    if b[:4] == b"\x10\x20\xf5\xf2" or b[:4] == b"\xf2\xf5\x20\x10":
        return "apfs/hfs"
    if b[0:4] == b"\x00\x00\x00\x00" and b[4086:4090] == b"\x00\x00\x00\x00":
        return "raw/unknown"
    for magic, name in ((b"YAFFS", "yaffs"), (b"ANDROID!", "android-sparse"),
                        (b"\x3a\xff\x26\xed", "sparse(ext4 raw)")):
        if magic in b[:4096]:
            return name
    return "unknown"


def _selftest():
    """自检：合成 MBR / 扩展链 / GPT（含 CRC 与备份恢复）。"""
    import io as _io
    import sys as _sys
    import uuid as _uuid

    class _Img(object):
        def __init__(self, data):
            self._d = bytes(data)
            self.size = len(self._d)

        def read(self, off, n):
            return self._d[off:off + n]

    res = []

    def ck(name, ok, detail=""):
        res.append(bool(ok))
        print("  [%s] %s%s" % ("PASS" if ok else "FAIL", name,
                               ("  — " + detail) if detail else ""))

    SS = 512

    def _mbr_disk(parts_lba, ext_lba=0):
        d = bytearray(SS * 16384)      # 够放下 LBA 6144+2048，避免越界读空
        d[510:512] = b"\x55\xaa"
        for i, (ptype, lba, cnt) in enumerate(parts_lba):
            o = 446 + 16 * i
            d[o + 4] = ptype
            struct.pack_into("<II", d, o + 8, lba, cnt)
        return d

    # ---- M1/M2：普通 MBR ----
    d = _mbr_disk([(0x07, 2048, 4096), (0x83, 6144, 2048)])
    p = parse(_Img(d))
    ck("M1/M2 MBR 两个主分区", len(p) == 2 and p[0]["type_name"].startswith("NTFS")
       and p[1]["type_name"] == "Linux",
       "n=%d names=%s" % (len(p), [x["type_name"] for x in p]))

    # ---- M3：扩展分区链 ----
    d = _mbr_disk([(0x05, 2048, 4096)])
    ebr_off = 2048 * SS
    ebr = bytearray(SS)
    ebr[510:512] = b"\x55\xaa"
    ebr[446 + 4] = 0x83
    struct.pack_into("<II", ebr, 446 + 8, 63, 1024)
    d[ebr_off:ebr_off + SS] = ebr
    p = parse(_Img(d))
    logicals = [x for x in p if x["scheme"] == "mbr/logical"]
    ck("M3 扩展分区链出逻辑分区", len(logicals) == 1,
       "n_logical=%d" % len(logicals))

    # ---- GPT 构造 ----
    def _gpt_disk(my_lba=1, ent_lba=2, bad_lba=False, total=40):
        d = bytearray(SS * total)
        d[510:512] = b"\x55\xaa"
        d[446 + 4] = 0xEE
        struct.pack_into("<II", d, 446 + 8, 1, total - 1)
        num, esize = 128, 128
        ent = bytearray(num * esize)
        efi = _uuid.UUID("C12A7328-F81F-11D2-BA4B-00A0C93EC93B").bytes_le
        lin = _uuid.UUID("0FC63DAF-8483-4772-8E79-3D69D8477DE4").bytes_le
        e0 = bytearray(esize)
        e0[:16] = efi
        struct.pack_into("<QQ", e0, 32, 2048, 4095)
        e0[56:62] = "EFI".encode("utf-16le")
        e1 = bytearray(esize)
        e1[:16] = lin
        if bad_lba:
            struct.pack_into("<QQ", e1, 32, 5000, 4000)   # last < first
        else:
            struct.pack_into("<QQ", e1, 32, 4096, 8191)
        e1[56:64] = "root".encode("utf-16le")
        ent[0:esize] = e0
        ent[esize:2 * esize] = e1
        d[ent_lba * SS:ent_lba * SS + len(ent)] = ent
        ecrc = zlib.crc32(bytes(ent)) & 0xFFFFFFFF
        h = bytearray(SS)
        h[:8] = b"EFI PART"
        struct.pack_into("<I", h, 8, 0x00010000)
        struct.pack_into("<I", h, 12, 92)
        struct.pack_into("<Q", h, 24, my_lba)
        struct.pack_into("<Q", h, 32, total - 1)
        struct.pack_into("<Q", h, 48, total - 2)
        h[56:72] = _uuid.uuid4().bytes_le
        struct.pack_into("<Q", h, 72, ent_lba)
        struct.pack_into("<I", h, 80, num)
        struct.pack_into("<I", h, 84, esize)
        struct.pack_into("<I", h, 88, ecrc)
        h[16:20] = b"\x00\x00\x00\x00"
        struct.pack_into("<I", h, 16, zlib.crc32(bytes(h[:92])) & 0xFFFFFFFF)
        return d, bytes(h)

    d, h = _gpt_disk()
    d[SS:2 * SS] = h
    p, notes = parse_with_notes(_Img(d))
    ok = (len(p) == 2 and p[0]["type_name"] == "EFI System"
          and p[1]["type_name"] == "Linux filesystem"
          and p[0]["name"] == "EFI" and p[1]["name"] == "root"
          and p[0]["sectors"] == 2048 and p[1]["start"] == 4096 * SS)
    ck("G1 GPT 正常解析（类型名/卷名/LBA）", ok,
       "n=%d names=%s sectors=%s" % (len(p), [x["type_name"] for x in p],
                                     [x["sectors"] for x in p]))

    d2 = bytearray(d)
    d2[2 * SS + 40] ^= 0xFF
    p2, n2 = parse_with_notes(_Img(d2))
    ck("G2 表项 CRC32 篡改检出", any("分区表 CRC32 不匹配" in x for x in n2),
       "notes=%s" % [x for x in n2 if "CRC" in x])

    d3 = bytearray(d)
    d3[SS + 30] ^= 0xFF
    p3, n3 = parse_with_notes(_Img(d3))
    ck("G3 头 CRC32 篡改检出", any("头 CRC32 不匹配" in x for x in n3),
       "notes=%s" % [x for x in n3 if "头" in x])

    d4, hb = _gpt_disk(my_lba=39, ent_lba=2)
    d4[SS:2 * SS] = b"\x00" * SS
    d4[39 * SS:40 * SS] = hb
    p4, n4 = parse_with_notes(_Img(d4))
    ck("G4 主头缺失 -> 末 LBA 备份恢复", len(p4) == 2
       and any("备份" in x for x in n4),
       "n=%d notes=%s" % (len(p4), n4))

    d5, h5 = _gpt_disk(bad_lba=True)
    d5[SS:2 * SS] = h5
    p5, n5 = parse_with_notes(_Img(d5))
    ck("G5 非法 LBA（last<first）跳过并留 note",
       len(p5) == 1 and any("LBA 非法" in x for x in n5),
       "n=%d notes=%s" % (len(p5), [x for x in n5 if "LBA" in x]))

    # ---- F1：签名猜测 ----
    ntfs = bytearray(4096)
    ntfs[3:11] = b"NTFS    "
    fat32 = bytearray(4096)
    fat32[82:90] = b"FAT32   "
    ok_f = (guess_filesystem(_Img(ntfs), 0, 4096) == "ntfs"
            and guess_filesystem(_Img(bytes(fat32)), 0, 4096) == "fat32")
    ck("F1 guess_filesystem 签名", ok_f)

    passed = sum(res)
    total = len(res)
    print("-" * 56)
    if passed == total:
        print("自检 %d 项通过" % total)
        return 0
    print("自检 %d/%d 项通过" % (passed, total))
    return 1


if __name__ == "__main__":
    import sys as _s
    _s.exit(_selftest())
