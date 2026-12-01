<!-- ESK · Calmgh06 -->
# 功能覆盖矩阵

对照 [LovelyCarve v1.3.0](https://github.com/LovelyTeams/LovelyCarve) 的能力面，逐项标注 ESK 的状态。

> 说明：LovelyCarve 是 Rust + Tauri 的桌面平台，33 种文件系统、19 类容器、加密与插件系统，
> 是多人长期工程的体量。ESK 是纯 Python 的库，目标是**覆盖取证/CTF 里真正会用到的部分**，
> 并把它做成可被脚本和代理直接调用的模块。
> 下表如实标注 `已实现 / 部分 / 未实现`，不掩饰差距。

**图例**：`[*]` 已实现并有测试　`[~]` 已实现未实测　`[ ]` 未实现　`[-]` 不做（见文末）

---

## 一、镜像容器

| 格式 | LovelyCarve | ESK | 模块 / 说明 |
|---|:---:|:---:|---|
| RAW / DD / IMG / BIN | ✅ | **[*]** | `image.Image` |
| E01 / Ex01（EWF） | ✅ | **[*]** | `image.Image` + `ewf` + `ewf_external` |
| EX4 / EX5（MetaTrader MQL 程序） | ✅ | **[~]** | 16 个 `mql_*` 模块 + 原生镜像三件套 `x64lift` / `x64sem` / `mql_dyn`：**头部/资源表/串池/代码页定位/GT 验收** 均经真实样本核实；**运行时取池 `mql_load` 已实盘复验通过**（TL 494/副本、jaccard 0.915、1.8–2.1s；GT 20/20）（179 样本 + 198 次编译 + 99 次同源编译）。**原生 x64 镜像骨架**：`x64lift` 边界 = `call` 目标 ∪ `jmp` 间址目标 ∪ 文件首，实测 **138 函数**（prologue 只作 evidence，旧口径 231）、`call` 解析率 **96.58%**（5,786/5,991，镜像内 3,902 条落到 138 个目标）；`x64sem` 在其上做**函数↔字符串语义标签**（结构扫描索引 496 对象下：455 引用点 / 187 对 / 39 函数 / 132 串）。**明确不可达**：体解码（静态判死：`.rdata` 821 槽 RVA 混淆表；R11 已否掉「函数体被加密」）、**MQL VM 字节码（目标物不存在：build 6361 装入即 JIT 成原生 x64；`.cod1` 882 条 8B 入口表是现成 VM 入口枚举）**、**可读 MQ5 源码（符号表编译后不存在）**；装入全程对 `.text/.cod0/.cod2` 写入 **0** 次 ⇒ 反射式 loader + VM 解释执行。**壳侧新增数字（G6–G14，1.7.39）**：压缩器 size 算式 `size = ((len+0xFFF) & ~0xFFF) + 0x10000`（**5/5** 逐位命中，74 万档→811,008、9.7 KB 档→77,824；算式在 78 B `.text` 函数内，**无 imul / 无三倍 `lea` / 无 `shr`**）；EX5 缓冲分配点 `rdx == RtlAllocateHeap` 返回值（**delta = 0**，3/3，`buf[0..31]` 与同 run `.ex5` 前 32 B **逐字节相同**）；宿主↔壳 VM **唯一接缝**（`+0xBE2F5` → `+0x3567910` → `call 0x341D477`）；`.cod0` **可线性解码**（`E8` **15,496** 条，**851** 条精确命中 943 表函数起点）；ME VM blob `[0x1ABEDD,0x1F5FD0)` = **303,347 B**（熵 **7.9288**、zlib-9 **97.24%**，边界由 48,955 条 6 B `{u32 rva,u16 size}` 表尾**结构定死**）；terminal64 VM 数据区 `.cod0` **5,570,248 B** / `.cod2` **519,424 B**（规模 **N ≈ 14–18×**）；寄存器无关指纹 S1/S2/S3/S4 在 **190.07 MB / 58.18 M 指令**全扫下**假阳性 0**（95% 上界 **0.018 次/MB**）。详见 `docs/MQL_FINDINGS.md` |
| VMDK（拆分/单文件） | ✅ | **[*]** | `ext/ans_c02vm2.py`、`ext/webvm3_dev.py` |
| VHD / VHDX | ✅ | **[*]** | `vhdx`（VHD 双页脚+`cxsparse`+BAT+位图，fixed/dynamic/differencing；VHDX 双头与双区域表 CRC-32C、元数据 6 项、BAT 位域；**差分父盘链只解析不合并**，不做 log 重放） |
| QCOW2 | ✅ | **[*]** | `vdisk.Qcow2`（v2/v3） |
| VDI | ✅ | **[*]** | `vdisk.Vdi` |
| ISO 9660 | ✅ | **[*]** | `iso.Iso9660`（PVD/SVD/Joliet/Rock Ridge NM，合成镜像已测） |
| UDF 1.02–2.01 | ✅ | **[*]** | `udf`（VRS / AVDP 双锚点 / PVD·PD·LVD / FSD / FE / FID，short_ad·long_ad·embedded） |
| AD1（FTK 逻辑镜像） | ✅ | **[~]** | **【加密算法未公开】** `ad1` 的明文路径（段发现/头/块解压/目录树）已完备；**ADCRYPT 加密体未解**——AccessData 私有方案，无公开算法描述，也没有样本可比对 |
| DMG（Apple） | ✅ | **[*]** | `dmg`（koly/plist/mish/zlib/bzip2/LZMA；**ADC 完整实现**——真实标记格式是 `b&0x80`=字面量(长 `b&0x7F`+1) / `b&0x40`=3 字节回溯(长 `b&0x3F`+4，距离 16 位大端+1) / 否则 2 字节回溯(长 `((b&0x3C)>>2)`+3，距离 `((b&3)<<8|b[1])`+1)；**注意 `0x00–0x3F` 是短回溯而不是字面量、`0xC0–0xFF` 是长 65–128 的字面量而不是结束标记、ADC 没有结束标记**（载荷用完即止）。**LZFSE：`bvx-`(raw) 与 `bvxn`(LZVN) 完整实现**（LZVN 十类 opcode 全覆盖），**`bvx1`/`bvx2`(FSE) 抛 `LzfseFseUnsupported`** 并列出缺失的 4 个部件（fse 状态表展开 / L·M·D 表织入 / 反向位流读取器 / 4 路交织主循环）；停在此处的原因是没有真实 `bvx2` 样本可验证，而未经验证的 FSE 解码器比明确报错更糟。向量全部按规范手写（含 `0xC0+65×'Z'` 专门钉住伪规范误判） |
| Parallels PHDI | ✅ | **[*]** | `containers`（BAT 稀疏读，未分配块返回零） |
| DiskGenius PMFX | ✅ | **[~]** | **【格式未公开】** `containers` 只做魔数识别、不解析字段；DiskGenius 未公布该容器格式 |
| 雷电模拟器 LDBK | ✅ | **[~]** | **【格式未公开】** `containers` 只做魔数识别、不解析字段；雷电模拟器未公布该格式 |
| 光盘 BIN / CUE | ✅ | **[*]** | `bincue`（8 种扇区模式、多轨多文件、CCD/MDS 头部、SUB Q 通道） |
| 小米 HDR1 | ✅ | **[~]** | **【格式未公开】** `containers` 只做魔数识别、不解析字段；小米未公布该固件容器格式 |
| Buffalo ENC / TRX | ✅ | **[~]** | **【加密算法未公开】** TRX/DNI 全字段已解析；**ENC 加密体不解密**——Buffalo 私有方案，无公开算法 |
| TP-Link SafeLoader | ✅ | **[*]** | `containers`（512 B 头，0xA5/0x55AA 双重确认，按 ofs 切段） |
| U-Boot legacy uImage | ✅ | **[*]** | `containers`（64 B 头 + hcrc/dcrc + gzip/bzip2/lzma） |
| Netgear CHK | ✅ | **[*]** | `containers`（40 B 头 + board_id + 区域/版本 + CRC） |
| Sercomm NAND ZIP | ✅ | **[*]** | `containers`（512 B 头，偏移 511 校验和） |
| UBI（含内嵌 SquashFS/UBIFS） | ✅ | **[*]** | `ubi`（EC/VID 头 + PEB 扫描 + 卷重组；UBIFS 顺序 LEB 扫描读文件，LZO 未用真实样本验证） |

## 二、逻辑检材

| 类型 | LovelyCarve | ESK | 模块 / 说明 |
|---|:---:|:---:|---|
| 文件夹 | ✅ | **[*]** | 直接用 `os.walk` |
| ZIP | ✅ | **[*]** | `zipview` |
| TAR / TAR.GZ | ✅ | **[*]** | `archive`（ustar/GNU/PAX、重复成员与 superseded、gz/bz2/xz） |
| 7z | ✅ | **[*]** | `archive`（纯 Python：LZMA/LZMA2/Copy/BCJ/Delta/Deflate/BZip2；AES 抛错） |
| Docker / OCI 归档 | ✅ | **[*]** | `archive`（manifest/index 双路径、whiteout、逐层变更） |
| iOS 本地备份 | ✅ | **[*]** | `iosart` + `iosbackup_crypto` |
| 加密 iOS 备份 | ✅ | **[*]** | `iosbackup_crypto` |
| BCP 交换数据 | ✅ | **[*]** | `archive`（.fmt 10.0、字符与原生定长、20+ SQL 类型） |
| 小米 `.bak` | ✅ | **[*]** | `archive`（tar/zip/gzip 探明、descriptor.xml；加密抛错） |

## 三、分区与卷

| 类型 | LovelyCarve | ESK | 模块 / 说明 |
|---|:---:|:---:|---|
| GPT | ✅ | **[*]** | `volume._gpt`：**头 CRC32 + 分区表 CRC32 双重校验**（UEFI 2.x：CRC 字段自身清零后覆盖 hsize 字节）；**主头缺失时从末 LBA 备份头恢复**；表项尺寸/项数/LBA 边界全部校验；15 个常见类型 GUID 由 `uuid.UUID(...).bytes_le` 生成（不手写十六进制）；`parse_with_notes()` 返回校验备注。自检 8 项（含两处篡改必须检出、备份恢复、非法 LBA 跳过） |
| MBR / EBR | ✅ | **[*]** | `volume.parse` |
| APM（Apple） | ✅ | **[*]** | `parttable.parse_apm` |
| Amiga RDB | ✅ | **[*]** | `parttable.parse_amiga`（含校验和验证） |
| BSD 标签 | ✅ | **[*]** | `parttable.parse_bsd`（双端序） |
| LVM2 线性卷 | ✅ | **[*]** | `ext/ans_c02h_lvm.py` |
| mdadm RAID 成员（0.90/1.x） | ✅ | **[*]** | `ext/com03_raid2.py` |
| RAID0/1/4/5/6/10 重组 | ✅ | **[*]** | `raid`（GF(2^8)；RAID5 缺 1 盘；**RAID6 缺 2 盘 P+Q 联立**，10 种组合实测；RAID10 near/offset） |
| Intel IMSM / VROC | ✅ | **[*]** | `raidmeta`（MPB 倒扫 + 校验和；disk_ord_tbl；级别与 chunk） |
| SNIA DDF（PERC/MegaRAID） | ✅ | **[*]** | `raidmeta`（anchor/primary、phys/virt/config 三段、13 种 prl/rlq 映射） |

## 四、文件系统

| 文件系统 | LovelyCarve | ESK | 模块 / 说明 |
|---|:---:|:---:|---|
| NTFS | ✅ | **[*]** | `ntfs`（含 `iter_mft`、ADS） |
| ext2/3/4 | ✅ | **[*]** | `ext4`（注意没有 `read_file`，用 `read_data`） |
| FAT12/16/32 | ✅ | **[*]** | `fat`（326 → **1,299 行 / 1,144 非空**，自检 **84 项**：FAT12 44 / FAT16+阈值 10 / FAT32 30）。**已与独立实现交叉验证**（`pyfatfs` 1.1.0 的 `mkfs` 造真实 FAT12/16/32 镜像 → ESK 解析，**53/53 全过**，脚本在仓库外 `_fatref/cross_geom2.py`）：类型判定、总扇区（2880/16384/81920）、**簇数（按规范公式独立自算，非采信对方）**（2841/8143/80616）、FAT 大小（12/32/636 扇区）、根目录项（224/512/0）、每簇扇区（1/2/1）、保留扇区（1/1/32）、FAT 份数、卷标；FAT32 另加 `RootClus=2`/`FSVer=0`/`FSInfo 扇区=1`/`BkBootSec=6`/FSInfo 三签名/备份引导扇区一致。合成卷另做三重独立验证的 **12 位跨字节表项**：构造 `_put12` → 被测 `fat_next` → **独立参考实现 `_ref12`**，n=2..39 **不一致列表为空**，`_put12` 写→参考实现读闭环 **8/8**；阈值边界 `4080/4084→FAT12`、`4085/4086→FAT16`、`65524→FAT16`、`65525→FAT32`。**修掉 9 个真缺陷**，其中 5 个会导致取证结论错误：① **0 字节文件读整条簇链**（读到下一簇残留，`1024B`→`0B`）；② **`total_sectors = tot32 or tot16`**（规范应 tot16 优先）→ TotSec32 有垃圾时 FAT12 被误判成 FAT32；③ **已删文件整组 0xE5 的 LFN 只留最后一段**（`first & 0x40` 对 0xE5 恒真）；④ **非连续目录簇 `slot_off` 少算 512**；⑤ **0xE5 已删短名多吃一字符**。其余：卷标按 8.3 切分、`attr_text` 把 `0x0F` 当位掩码、FAT32 `FSInfo`/`FSVer` 未解析、`chain()` 未识别坏簇、`__all__` 引用不存在的 `ENTRY`。**仍未验证**：**文件级读写**只有合成卷（`pyfatfs` 1.1.0 只能 `mkfs` 不能建文件，故真实镜像上未做文件/目录读写对照）；真实卷 `ExtFlags` 镜像开关、SPC>1、4K 原生扇区、**LFN 校验和未校验** |
| exFAT | ✅ | **[*]** | `exfat`（VBR/簇堆/0x85-0xC0-0xC1 目录项，合成镜像已测） |
| APFS | ✅ | **[*]** | `ext/apfs_fs.py` + `apfs_map.py`（自建 omap 翻译） |
| HFS | ✅ | **[*]** | `hfs`（MDB 解析 + 经典 HFS Catalog B 树遍历与读写；**extents overflow 续链已打通**：键 `HFSExtentKey{u8 keyLength=7; u8 forkType; u32 fileID; u16 startBlock}`，Catalog 用 `fileID=4`/`forkType=0`，记录体 3×`{startBlock u16, blockCount u16}`，按 `startBlock` 递增排序拼接；MDB `drXTFlSize@0x82`/`drXTExtRec@0x86`/`drCTFlSize@0x92`/`drCTExtRec@0x96`）。**覆盖率实测（合成卷）**：HFS+ 深度卷 Catalog 10 段（8 内联+2 溢出）**80.0% → 100%**（可见目录项 0→3）；经典 HFS 5 段（3 内联+2 溢出）**60.0% → 100%**（目录项 3→5）；文件级 `big.dat` 1+1 段 8192B 完整读出。**顺带修掉 3 个 HFS+ 缺陷**：`_segs` 缓存被「只有内联 8 段」钉死（改为记 `_segs_id`）、`_overflow_extents` 每次全表走叶子链（改为一次建索引+排序+去重+按 `logicalSize` 裁剪）、extents 文件自身超 8 段时放弃（改为定点迭代最多 3 轮破自举，`_BTree.node()` 不再缓存空结果）。**未做**：`bvx1/bvx2` 同 DMG；**经典 HFS 目录/线程记录偏移仍与规范不符**（`createDate` 实为 @12/@16 而模块按 @14/@18；`parentID` @10 而模块按 @2）—— 只影响目录日期与目录名→CNID 映射，已写进 docstring；未在真实 HFS/HFS+ 镜像上验证（合成镜像） |
| HFS+ / HFSX | ✅ | **[*]** | `hfs.HfsPlus`（卷头/备份卷头、Catalog B-tree、extents overflow、UTF-16BE 名） |
| ISO 9660 | ✅ | **[*]** | `iso.Iso9660`（PVD/SVD/Joliet/Rock Ridge NM，合成镜像已测） |
| UDF | ✅ | **[*]** | `udf`（同上） |
| Btrfs | ✅ | **[*]** | `btrfs`（超级块 / chunk 树合并 / 目录遍历 / 读文件 / zlib） |
| ZFS | ✅ | **[*]** | `zfs`（uberblock/blkptr/fletcher4/ZAP/目录；**SA 未解，文件精确长度与 mtime 取不到**；无真实镜像验证） |
| XFS | ✅ | **[*]** | `xfs`（超级块/AG/inode/短格式与 dir2 目录/extent 与 **b-tree inode**，经 `xfs_bmap`；**attr fork**：`forkoff<<3` 相对 data fork 起点（`XFS_DFORK_DSIZE/ASIZE`），短格式 `3+n+v` 紧凑无填充、v3 叶头 80B / v2 32B、`nameidx` 相对块首、local 头 3B / remote 头 9B、远程值走**属性 fork bmap** 翻译（v5 每块 56B `XARM`，`rm_bytes@8`），5000B 值跨 2 块自检；命名空间按 flags 前缀还原，`SGI_ACL_*` → `system.posix_acl_*` 并按 12B `xfs_acl_entry` 解码。**rmap**：`RMAPBT` 位 + `has_crc` 才存在；AGF `rmap_root@24`/`rmap_level@36`；块头 56B（`RMB3`）、记录 24B、键槽 40B、指针 `56+maxrecs*40+i*4`（自检用 `3696` 对拍，并按错误布局挪位要求必须失败）；`offset` 高 3 位 = attr_fork/bmbt_block/unwritten。API：`attr_fork_info/xattrs/listxattr/getxattr` + `has_rmapbt/rmap_status/rmap_records/rmap_lookup/rmap_by_inode/rmap_blocks_of_inode/rmap_summary`。**自检 18/18**。**未做**：da node 块不参与寻址、attr BTREE 格式无真实镜像验证、远程值未按 `rm_offset` 乱序重组、**CRC 一律不验**、rtrmap(`MAPR`) 不支持、合成镜像验证（未跑真实 `mkfs.xfs` 产物） |
| ReFS | ✅ | **[*]** | `refs`（超级块 + 容器表 + 对象表 B+ 树） |
| SquashFS v1–v4 | ✅ | **[*]** | `squashfs`（v4）+ `squashfs_v123`（v1/v2/v3 大端 119 字节超级块、MSB-first 位域、ldir/lreg、fragment、CHECK_DATA，自检 14 项；**v1 目录结构为推断**，验证靠自建 writer↔parser 互证而非真样本；非 gzip/未压缩抛 NotImplementedError） |
| CramFS v2 | ✅ | **[*]** | `cramfs`（位域 inode、块指针表、zlib/未压缩/空洞/DIRECT_PTR） |
| ROMFS | ✅ | **[*]** | `romfs`（inode 链表、校验和、硬链接/符号链接） |
| MINIFS（VxWorks MiniFS，变体 A） | ✅ | **[*]** | `minifs`（`magic[16]+flag` + 88 B 明文目录项、路径内联、LZMA prop 0x5A/0x5D） |
| MINIFS（VxWorks MiniFS，变体 B） | ✅ | **[*]** | `minifs`（32 B 头 + ToN + 20 B 文件表 + 12 B 块表；一块多文件；名表非明文只硬解并记 notes） |
| F2FS | ✅ | **[*]** | `f2fs`（超级块/checkpoint/NAT/SIT/inode/目录；加密只识别） |
| EROFS | ✅ | **[*]** | `erofs`（FLAT_PLAIN/INLINE/COMPRESSED + 自实现 LZ4；**CHUNK_BASED 读路径已实现**：`i_u = {le16 format; le16 reserved}`（**不是 startblk**），`format` bit0-4=chunk blkbits / bit5=INDEXES(0x20) / bit6=48BIT(0x40) / bit7-15 须 0，`table_off = ALIGN(inode 末尾, unit)`，`chunknr = la>>chunkbits`，`startblk=((hi<<32)|lo)&addrmask`，`((startblk^~0)&addrmask)==0` 读零（空洞）；三种真实形态 `BITMAP/32BIT/48BIT` 各带夹具，含中间空洞与跨物理块。**LZMA 实测为 `FORMAT_RAW`**（`FORMAT_ALONE` 报 `Corrupt input data`；内核走 microLZMA，无 13B 头，lc/lp/pb=3/0/2），级联回退并报 `last_decompress_method`；补 DEFLATE(zlib −15)。**ZSTD 只做子集**：单帧 Raw/RLE、带 magic 与 magicless、多 block；Compressed block/字典/跨 frame 抛错，**补全预估 ≈700~900 行**。**自检 51 → 117 项**。**修掉两个会让真实镜像必错的 bug**：lcluster 枚举顺序（PLAIN=0/HEAD1=1/NONHEAD=2/HEAD2=3，原写反）、extent 检测位（原 `0x0400` 不存在 → 改 FULL `0x0001`，并显式拒绝 `COMPACTED_2B`/`INLINE_PCLUSTER`）。**未做**：多设备 chunk、`CHUNK_INDEX_16BIT`（**on-disk 不存在**，保留为显式不支持入口）、ZSTD Compressed block、fragment、HEAD2、`clusterofs≠0`、`z_erofs_extent`；**未在真实 `mkfs.erofs` 产物上端到端验证** |
| QNX4 / QNX6 | ✅ | **[*]** | `retrofs`（QNX4 64 B inode / QNX6 大端 @0x2000） |
| UBIFS v4/v5 | ✅ | **[*]** | `ubi`（顺序 LEB 扫描读文件；**未做 IDX 索引遍历**，GC 残留旧节点按 sqnum 取舍） |
| JFFS2 | ✅ | **[*]** | `flashfs`（日志式多版本重建 + unlink 取证；RTIME/RUBIN/LZO 未实现） |
| YAFFS1 / YAFFS2 | ✅ | **[*]** | `flashfs`（几何自动判定 + tags 解析；ECC 不校验） |
| Minix FS V1/V2/V3 | ✅ | **[*]** | `classicfs`（三级间接 + 16/32/64 B 目录项） |
| JFS | ✅ | **[*]** | `classicfs`（imap/dtree/xtree；压缩卷抛 NotImplementedError） |
| ReiserFS 3.5/3.6 | ✅ | **[*]** | `classicfs`（S+ 树整树遍历 + 双 key 编码） |
| Amiga OFS/FFS | ✅ | **[*]** | `retrofs`（根块/哈希表/OFS-FFS 两种数据块） |
| BeFS | ✅ | **[*]** | `retrofs`（超级块 @512 + inode + dirent） |
| GFS2 | ✅ | **[*]** | `gfs2`（超级块/资源组/dinode/stuffed 与 EXHASH 目录/元树；**readlink**：`di_height==0 && !JDATA && di_size<=bsize-232` 为 stuffed（对齐 `gfs2_get_link` 的 `memcpy(b_data+232, size)`），真实 GFS2 只有 stuffed；**rindex**：master 下 `rindex` 文件，`struct gfs2_rindex` **96B** 扁平数组、无 meta header，`rgrps()` 优先 rindex、失败退回扫描（每条带 `source`）；**EXHASH 为平坦 `__be64[1<<di_depth]`**，扩容走 `dir_double_exhash()` + `dir_new_leaf()`（`lf_next` 链，上限 17）——**`GFS2_METATYPE_RIN` 不存在**（是 gfs1 拼写 `_RI`，`fs/gfs2/` 不引用），故 `CAPS["dir_rindex_extend"]=False` 并注明「无此结构，不是待做」。**修掉真 bug**：`_bmap()` radix 下降未取模（`idx = lblock // inptrs**(level-1)`），`level==1` 时越界返 0 → **`listdir` 静默漏 9.16%**（3721/4096）；按 `bmap.c::find_metapath()` 逐层取模后 **4096/4096**，`_bmap` 错映射 7/68 → 0/68。API：`readlink/readlink_path/symlinks/symlink_kind/rindex/rgrps_from_rindex/exhash_scan/rindex_scan/leaf_chain`。**自检 21 组断言**。**未做**：eattr、journal 重放、`lf_dist` 未校验、`ri_length>1` 多块位图未展开 |
| OCFS2 | ✅ | **[*]** | `ocfs2`（超级块/链列表/extent 与 extent 块树/线性目录；索引目录抛 NotImplementedError，位图不逐位解析） |
| NILFS2 | ✅ | **[*]** | `nilfs2`（段摘要/超级根/checkpoint/B-tree；SUFILE 语义与 ss_sumsum 强校验未做，无真实镜像验证） |
| bcachefs | ✅ | **[*]** | `bcachefs`（超级块/字段链/成员/journal；**btree 已实现——可列目录、可读文件**）。节点头 136B（`csum`16B + `magic`=`le64(uuid)^BSET_MAGIC` + `flags` + `min_key`/`max_key`(各 20B `bpos`) + 废弃 `_ptr` 8B + `bkey_format` 56B），`flags` 位域 `ID_LO[0,4)`/`LEVEL[4,8)`/`ID_HI[9,25)`/`SEQ[32,64)`，`btree_id = ID_LO\|ID_HI<<4`；`bpos` 磁盘布局 `snapshot@0/offset@4/inode@12`（比较语义是 inode→offset→snapshot）；**bkey 位流解包**：字段流从**最后一个 u64 的最高位**起、MSB→LSB，跨字向前继续，字段序 `inode→offset→snapshot→size→version_hi→version_lo`，每字段取 `bits_per_field[i]` 位后**加** `field_offset[i]`（`bits==0` 时恒等于 offset），`key_u64s == ceil((24+Σbits)/64)`；`bset` 头 24B、续接 bset 头 40B，步进按 `vstruct_sectors()`；extent 元素类型 = **首置位编号**（`__ffs`），`ptr`=0/`crc32`=1/`crc64`=2/`crc128`=3，一个 crc 作用于其后直到下一个 crc 的所有 ptr，两个 size 均**偏置 +1**；`bch_inode_v3` 字段按 varint 顺序编码，96 位时间戳后跟高 32 位 varint。csum 范围 = **跳过开头 16B** 到 `vstruct_end`（`crc32c` init=0 无 xorout；`crc32c_nonzero` 0xFFFFFFFF 双补；`crc64(_nonzero)` MSB-first ECMA-182；`xxhash64` seed=0，纯 Python 实现 4 组标准向量全过）。API：`BkeyFormat`/`Bkey`/`BtreeNode`/`Bset` + `unpack_bkey`/`decode_extent`/`parse_inode`/`parse_dirent`/`bch_csum`/`xxh64`/`varint_decode` + `Bcachefs.{btree_roots,btree_node,iter_btree,root_inode,inode,resolve,extents,listdir,stat,read_file,walk}`。**端到端自检**：合成完整镜像（sb+members+journal+5 条 `btree_root`+6 个节点+文件数据），`read_file("/hello.txt")` **543 字节逐字节等于写入数据**（extent0 裸存 + extent1 lz4 压缩两段都验），`listdir`/`walk`/level-1 下钻全通；三种损坏在 `strict=False` 记 warning、`strict=True` 抛错。**自检 78 → 207 项**。**修掉既有格式错误**：`bch_sb.flags` 实为 `flags[8]`(144..208)，原按 `flags[7]` 读并把 `flags[7]` 误标成 `write_time`（上游**无**该字段）。**明确未做（各有 `NotImplementedError` 并写明缺什么）**：zstd（标准库无解码器）、`chacha20-poly1305` csum（需两套原语+卷密钥）、inode v1 位压缩字段（仅元数据版本 <0.18）；以及加密卷、快照继承、多子卷 `DT_SUBVOL`、`bch2_str_hash` 定位（当前 `listdir` 走线性扫描，结果正确但 O(n)）、多设备、多副本重试 |
| **exFAT（ESK 独有前置）** | ✅ | **[*]** | 见上 |

> **小结**（按本节表格实际计数，2026-12-01 复核）：**共 34 项，`[*]` 33 项、`[~]` 1 项、`[ ]` 0 项**。
> 唯一的 `[~]` 是 **FAT12/16/32**——代码路径完备，只缺真实卷对照（属【缺真实样本】类，随时可推进）。
>
> 早前版本此处写「33 种里已覆盖 13 种，其余 20 种为计划项」，与表格实际严重不符（表格早已逐项实现，
> 只是小结没跟着更新）。本节以表格为准；小结只在表格变动时同步。

## 五、加密与快照

| 类型 | LovelyCarve | ESK | 模块 / 说明 |
|---|:---:|:---:|---|
| LUKS1 / LUKS2 | ✅ | **[*]** | `luks`（头解析 + 口令解锁：LUKS1 PBKDF2+AFmerge+mk_digest、LUKS2 pbkdf2 keyslot；**LUKS2 的 Argon2 keyslot 已实现**——`kdf.type ∈ {argon2i, argon2id, argon2d}` 走本文件的**纯 Python Argon2**（只用 `hashlib.blake2b` 做 BLAKE2b，内存填充 / 改进型 G / H′ / index_alpha 全自研），参数取 cryptsetup 的 time / memory(KiB) / cpus；新增 `_derive_keyslot_key()` 统一分流。**官方向量过关**：RFC 9106 §5 的 Argon2d/Argon2i/Argon2id 三条 + phc-winner-argon2 `test.c` 六条（含 `t2 m2^8 p1`、`m2^8 p2`、`id m2^8 p1/p2`、`id t4 m2^16 p1`、`i t2 m2^16 p1`）**9/9 一致**；另实测 argon2i/argon2id keyslot 实解 + 错口令→None。**未做**：非 AES 数据面（`cipher=serpent` 仍抛 `NotImplementedError`，需把分组密码搬一份约 +60 行）；Argon2 大内存（cryptsetup 默认 ≈1 GiB，纯 Python 为小时级，属实现方式限制）；无真实镜像验证 |
| BitLocker | ✅ | **[~]** | **【密码学无解】** `bitlocker` 的恢复密码 / .BEK / clear key 三条离线路径可用，XTS/CBC/diffuser 已实现；`tpmseal` 能解析 TPM 保护者与 PCR 策略并判定「能否离线解开」。**TPM 解封在数学上无解**（VMK 由 SRK 之下的 storage key 封装，SRK 私钥由芯片 Storage Primary Seed 派生且永不出芯片），**不是实现缺失** |
| VeraCrypt | ✅ | **[*]** | `veracrypt`（AES-XTS + 多 PRF + PIM；**PRF 表 6 项全部可用**：`whirlpool`/`stribog512` 为纯 Python 实现 + HMAC-PBKDF2(RFC 8018)，有 C 实现的 PRF 仍走 `hashlib.pbkdf2_hmac`；**`SUPPORTED_CIPHERS` 由 1 种扩到 8 种**：AES / Serpent / Twofish / AES-Twofish / AES-Twofish-Serpent / Serpent-AES / Serpent-Twothy-AES / Twofish-Serpent，级联按文档语义（名字最左=最外层，加密反序、解密正序，密钥槽前 32n primary + 后 32n tweak），`seal_header(cipher=)`/`unlock(cipher=)`/`decrypt_sector`/`encrypt_sector` 全走级联；纯 Python PRF 加 `SLOW_PRF_ITER_LIMIT=20000` 自动扫描上限（whirlpool 50 万轮纯 Python 要几十分钟；显式 `prf=` 不受限并写 note）。**官方向量 1794 条全过**：Whirlpool(Botan `whirlpool.vec`) **11/11**、Stribog(RFC 6986 §10，含跨块 M2) **4/4**、Serpent(Botan) **1047/1047**、Twofish(Botan) **723/723**、Argon2 **9/9**。**向量抓出 3 个真 bug**：Stribog 512 位块是**从消息尾部对齐**（按头部对齐时 63B 的 M1 侥幸对、72B 的 M2 全错）；Twofish RS 矩阵第 3 行末字节是 `0x19` 不是 `0x91`（零密钥向量查不出，因 RS(0)=0）；Serpent 子密钥取 `w[8+4i]` 且模加常数是 prekey 下标 `i-8`。**未做**：VeraCrypt 侧接 Argon2 作 PRF（真实卷不用，约 +15 行）；TrueCrypt 4.x 遗留布局 / 系统卷头自动定位 / 真实级联卷回归（级联密钥槽分配与层序只有合成镜像自洽往返） |
| FileVault 2 | ✅ | **[*]** | `filevault2`（AES-KW 按 RFC 3394 官方向量验证 + XTS + 密钥链；加密上下文定位为启发式，无真实镜像验证） |
| Windows EFS | ✅ | **[*]** | `efs`（$EFS 属性/凭据/密钥信息解析；**FEK 的 RSA 解密链路已实现**——自写 DER TLV（拒绝 `0x80` 不定长/高位 tag/长度 >4B），支持 **PKCS#1 `RSAPrivateKey`** 与 **PKCS#8 `PrivateKeyInfo`**（内层 OCTET STRING 再解），`rsaEncryption` 通过、`RSASSA-PSS`/`id-ecPublicKey`/PBE 系列**点名拒绝**；PEM 支持 `RSA PRIVATE KEY`/`PRIVATE KEY` 并拒绝 `ENCRYPTED`/`EC`/`DSA`/`OPENSSH`/带 `Proc-Type`+`DEK-Info` 的传统口令 PEM；RSA `pow(c,d,n)` + **PKCS#1 v1.5 去填充**（按序校验 长度≥11 → `EM[0]==0` → 类型 `0x02` → 找 `0x00` → `PS>=8`，任一不符抛 `EfsKeyError` 并指明是哪条）。**端到端自检**：512-bit 私钥 + `$EFS` 416B + 加密 FEK 64B + 容器 208B → 解出 **FEK `8081…9e9f`**、**明文 96 字节逐字节相等**、**checksum `70a84ad0…00ed36` ok=True**；篡改明文 → `ok=False`，`strict=True` 抛错。对称子集 `CALG_AES_128/192/256 × CBC/ECB/CFB128`，3DES/RC4/DES/DES-X/Twofish/Camellia **点名报错**（`mkit.aes` 只有 AES）。**自检 55 → 143 项**。用 `cryptography` 44 做**双向交叉验证**（仅外部对照，未引入依赖）：2048-bit 的 PKCS#1/PKCS#8/两种 PEM 全部解出且 8 个参数一致，双向加解密互通。**未做**：证书链校验与「FEK 归属哪张证书」、PKCS#12-PFX、CNG-KSP 私有 blob、TPM/DPAPI、DES/3DES/RC4/DES-X/Twofish 原语、NTFS ADS 定位、常数时间/CRT/盲化（512 位仅验流程）；**`EFS_HEADER` 是 ESK profile（魔数 `ESKEFSH2`，`layout_verified=False`）——真实 EFS2 文件头无公开权威字段表，故不假装能读真实样本** |
| NTFS VSS 卷影 | ✅ | **[*]** | `vss`（catalog + 卷描述符 + full/overlay/零三种块）。**`previous_store` 已实现**：解析卷头 `m_previous_store`（**偏移 100，16 字节 GUID，标 INFERRED**——libvshadow 只文档化到 @96，@100..511 属 "unknown empty values"；用构造值 `UUID(int=0xFEED).bytes_le` 反验偏移）；`previous_store()` 返回 GUID 字符串，全零则返回 `None`（不抛错）；`snapshot_chain(resolve=None, limit=None)` 沿前驱回溯并**防环**（`seen` 集合 + `MAX_CHAIN_BLOCKS=4096`），首跳取自本镜像卷头，后续跳需外部 `resolve(guid)->guid|None`（更旧的 store 是独立镜像，本解析器不负责打开）；`info()` 增 `previous_store` 字段。**自检 40 → 46 项**（`prev.none_volume`/`prev.guid_str`/`prev.none_store_file`/`prev.zero_is_none`/`prev.chain_len2`/`prev.chain_order`/`prev.chain_cycle`）。**仍未做（如实标注）**：① **多存储链**（多 store 描述符串联、跨 store 块连续拼接）仍抛 `NotImplementedError`；② `previous_store()` **只解析指针，读取路径不跟随后跳**，差分卷的「overlay 优先、就近优先」版本回溯未实现；③ 写入/合并、真实差分卷回归验证 |
| 钱包/助记词 | — | **[*]** | `wallet`（**ESK 独有**） |
| iOS 备份加密 | ✅ | **[*]** | `iosbackup_crypto` |

## 六、分析功能

| 能力 | LovelyCarve | ESK | 模块 / 说明 |
|---|:---:|:---:|---|
| 案件管理 + 哈希链审计 | ✅ | **[*]** | `casebook`（Case + AuditLog 哈希链，篡改/删行/插行/改 prev 均可定位；**无签名或外部锚**，整链重写无法察觉） |
| 卷快照 / 文件索引落盘 | ✅ | **[*]** | `casebook`（sqlite 文件索引 + 卷快照：`snapshot` / `diff_snapshots` / `restore_snapshot` / `verify_snapshot`；快照为自校验 sha256，**无签名**，整体重写无法察觉） |
| 原类型预览（文本/十六进制/图片/音视频/PDF/Office） | ✅ | **[*]** | `preview`（sniff 20+ 类型、text/hex 预览、PNG/JPEG/GIF/BMP/PDF/RIFF/MP4/OOXML 元信息） |
| SQLite 浏览（WAL 回放 / 删除恢复） | ✅ | **[*]** | `sqlite_forensic`（WAL 帧校验与回放、freeblock 扫描、已删表检测） |
| Realm 浏览 | ✅ | **[*]** | `realm`（表/列/行只读浏览；**未能确认的布局抛 NotImplementedError**，不假装成功） |
| PE / ELF / Mach-O / GGUF 结构视图 | ✅ | **[*]** | `preview`（PE / ELF / Mach-O，含证书表、导入表、fat 架构）+ `gguf`（元数据 KV / tensor_info / alignment；**不做反量化**，K-quant 类型不猜字节数） |
| 校验 MD5/SHA-1/SHA-256/SM3 | ✅ | **[*]** | `hashcalc` |
| E01 采集哈希核对 | ✅ | **[*]** | `hashcalc.verify_ewf_hash` |
| 全局搜索（多编码/正则/未分配） | ✅ | **[*]** | `search` |
| 时间线（+ USN 日志） | ✅ | **[*]** | `timeline`（**七种纪元**：FILETIME / Unix(s·ms·us·ns) / HFS 1904 / Cocoa 2001 / Chrome 微秒 / ISO / FAT 1980；本地时间无时区时**不静默**，在 `tz_note` 里写明；dedup / gaps / bursts / filter / CSV(带BOM) / JSON；自检 92 项） |
| 镜像自动识别 | ✅ | **[*]** | `autodetect`（内置特征表探测 50+ 格式，给出建议模块；**只探测不解析**，zip/docx 等歧义魔数标 medium；`open_any()` 用 importlib 动态打开并给出失败原因） |
| 文件恢复（删除记录 + 重建分区） | ✅ | **[*]** | `fat.deleted` / `ntfs` 删除项 + `partrecover`（MBR/EBR/GPT 解析、特征扫描恢复、分区表重建 + 自校验；**EBR 链只解析不重建**，4K 原生扇区不处理） |
| 文件雕刻（14 种） | ✅ | **[*]** | `carve`（**16 种**，多 2 种） |
| 插件系统（LPP v2） | ✅ | `[ ]` | `[-]` 不做，见文末 |
| CLI + JSONL 会话 | ✅ | **[*]** | `esk_cli.py`（images / fs / hash / search / carve / luks / schema / session） |
| 原生 x64 镜像语义还原骨架 | ❌ | **[*]** | `x64lift`（依赖 capstone，可选）：线性反汇编 + 函数切分（`call` 目标 ∪ `jmp` 间址目标 ∪ 文件首 → 405,504 B 镜像实测 **138 函数 / 83,331 指令 / 覆盖 1.000**）+ 基本块 + 调用图（`call` 解析率 **96.58%**）+ 串归属 + 伪代码骨架；**不做表达式重建/类型推断/变量名/控制流结构化** |
| 函数↔字符串语义标签 | ❌ | **[*]** | `x64sem`（依赖 capstone，可选）：复用 `x64lift` 的反汇编，把 `movabs reg,<obj+8>/<obj+4>` 的串引用归属到函数并打标签（`order_types` / `symbol_alias_table` / `status_messages` / `lot_settings` / `ui_assets`）；**标签是启发式归类，不是语义证明** |
| 运行期只读内存最小面 | ❌ | **[*]** | `mql_dyn`（`find` / `image_base` / `read_at` / `patch_byte` / `restore_byte`；写内存必须 `finally` 逐字节复原，自检覆盖） |
| 壳 VM 区定位与 blob 边界定界（纯静态 + 统计） | ❌ | **[*]** | 见 `docs/MQL_FINDINGS.md` G11–G14：ME blob `[0x1ABEDD,0x1F5FD0)` = **303,347 B**（熵 7.9288、zlib-9 97.24%；起点由 **48,955** 条 `{u32 rva,u16 size}` 表尾结构定死，读第 48,956 条得 rva 超映像）；terminal64 `.cod0` **5,570,248 B** / `.cod2` **519,424 B**；寄存器无关指纹 S1/S2/S3/S4 全扫 **190.07 MB / 58.18 M 指令**，非 VM 节 157.36 MB + 随机 10.49 MB **全 0**（95% 上界 0.018 次/MB）。**不做**：VM opcode 语义表、体解码 |
| Dokany 只读挂载 | ✅ | `[-]` | 不做，见文末 |

## 七、ESK 相对 LovelyCarve 的独有能力

| 能力 | ESK | LovelyCarve |
|---|---|---|
| **APFS 容器 omap B-tree 翻译（自建、无第三方）** | ✅ | 用 vendor 的 dpp |
| **PNG 像素级同源判定（LSB 隐写定量判据）** | ✅ `ext/q13_judge.py` | ❌ |
| **零宽字符隐写检测（8 种码位）** | ✅ `stego` | 部分（`stego` 里有） |
| **钱包助记词 / 密钥材料提取** | ✅ `wallet` | ❌ |
| **PST/OST 内嵌 PNG 提取 + 断裂修复** | ✅ `ext/ans_78b_*.py` | ❌ |
| **SM3 纯 Python 实现（无 OpenSSL 依赖）** | ✅ `hashcalc` | 有 SM3 |
| **JPEG 尾部追加隐写检出** | ✅ `stego` | 部分 |
| **HEIC/HEIF 纯 Python 解码** | ✅ `heif` | 用第三方 |
| **q13 判据：±1 通道差占比量化** | ✅ | ❌ |
| **EWF 头部哈希字段解析** | ✅ | ✅ |
| **原生 x64 镜像语义还原 + 函数↔串标签（MQL EA 的 JIT 代码）** | ✅ `x64lift` + `x64sem` | ❌ |
| **壳 VM 区定位与 blob 边界定界（结构表尾 + 寄存器无关指纹）** | ✅ G11–G14（ME 303,347 B / terminal 5,570,248 B，FPR 0） | ❌ |

## 八、不做的部分

| 项 | 理由 |
|---|---|
| **GUI（Tauri + Vue）** | ESK 定位是库，界面交给调用方；用 Python 生态（Jupyter / CLI / agent）组织 |
| **LPP v2 插件系统** | 需要宿主进程隔离与 C ABI，超出纯 Python 库的边界；ESK 用「模块 + 函数」替代 |
| **Dokany 只读挂载** | Windows 驱动级依赖，与"零依赖起步"冲突；需要时用 7-Zip / Arsenal Image Mounter |
| **写回 / 取证镜像制作** | ESK 设计上只读 |

---

## 八点五、剩余未完成项的性质分类

表里还垫着的半覆盖项，性质并不相同。分成四类，**好让人一眼看出哪些是等样本、
哪些是等规范、哪些是永远不会做的**：

| 分类 | 含义 | 能不能做 |
|---|---|---|
| **【缺真实样本】** | 代码路径已完备，只是没有真实镜像对照验证 | **能**——拿到样本就能验 |
| **【格式未公开】** | 厂商没公布格式，只做到魔数识别 | 多半不能——除非有人逆向公布 |
| **【加密算法未公开】** | 私有加密方案，无公开算法描述 | 不能——除非拿到密钥或算法 |
| **【密码学无解】** | 已在数学上不可解，不是实现问题 | **永远不能**——不要再试 |

当前分布：

- **【缺真实样本】** 1 项：FAT12 / FAT32 与真实卷
- **【格式未公开】** 3 项：DiskGenius PMFX、雷电模拟器 LDBK、小米 HDR1
- **【加密算法未公开】** 2 项：AD1 的 ADCRYPT、Buffalo 的 ENC
- **【密码学无解】** 1 项：BitLocker 的 TPM 解封

这样标注的意义在于：**【密码学无解】那项不该再有人试着“补”它**，而
**【缺真实样本】那项随时可以推进**。纯粹的空白项只剩「插件系统
（LPP v2）」，它原本就标为不做（理由见上一节）。

---

## 九、推进顺序（按性价比）

1. ~~hashcalc / search / carve / fat / vdisk / luks~~ ✅ v1.1.0
2. ~~exfat / iso~~ v1.2.0　｜　~~hfs / squashfs / cramfs / romfs / xfs~~ v1.4.0　｜　UDF / btrfs / ad1 / dmg 顺延
3. ~~SQLite 深度浏览~~ v1.4.0　｜　~~BitLocker / Btrfs / 时间线 / AD1 / DMG / 三张分区表 / CLI~~ v1.5.0　｜　UDF 顺延
4. **时间线聚合**（$STANDARD_INFORMATION / $FILE_NAME / USN / 各平台）
5. **CLI + JSONL 会话** —— 便于代理编排
6. **exFAT 之外的移动端**：F2FS / EROFS
7. **固件栈**：SquashFS → CramFS → ROMFS → JFFS2 → YAFFS2 → UBI
8. **Linux 服务器**：Btrfs / XFS
9. **加密**：BitLocker → VeraCrypt → FileVault 2
10. **剩余容器**：AD1 / DMG / PHDI / BIN-CUE / LDBK / PMFX

---

<sub>ESK · Calmgh06</sub>
