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
| DMG（Apple） | ✅ | **[*]** | `dmg`（koly/plist/mish/zlib/bzip2/LZMA；ADC·LZFSE 未实现） |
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
| GPT | ✅ | **[*]** | `volume._gpt`（注意 `parse()` 有 bug） |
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
| FAT12/16/32 | ✅ | **[~]** | **【缺真实样本】** `fat` 的合成 FAT16 已测；**FAT12 / FAT32 与真实卷未验证**——代码路径都在，只差真实镜像对照 |
| exFAT | ✅ | **[*]** | `exfat`（VBR/簇堆/0x85-0xC0-0xC1 目录项，合成镜像已测） |
| APFS | ✅ | **[*]** | `ext/apfs_fs.py` + `apfs_map.py`（自建 omap 翻译） |
| HFS | ✅ | **[*]** | `hfs`（MDB 解析 + 经典 HFS Catalog B 树遍历与读写；超过 3 个 extent 的 Catalog 溢出部分不跟进） |
| HFS+ / HFSX | ✅ | **[*]** | `hfs.HfsPlus`（卷头/备份卷头、Catalog B-tree、extents overflow、UTF-16BE 名） |
| ISO 9660 | ✅ | **[*]** | `iso.Iso9660`（PVD/SVD/Joliet/Rock Ridge NM，合成镜像已测） |
| UDF | ✅ | **[*]** | `udf`（同上） |
| Btrfs | ✅ | **[*]** | `btrfs`（超级块 / chunk 树合并 / 目录遍历 / 读文件 / zlib） |
| ZFS | ✅ | **[*]** | `zfs`（uberblock/blkptr/fletcher4/ZAP/目录；**SA 未解，文件精确长度与 mtime 取不到**；无真实镜像验证） |
| XFS | ✅ | **[*]** | `xfs`（超级块/AG/inode/短格式与 dir2 目录/extent 与 **b-tree inode**，经 `xfs_bmap`；**attr fork 与 rmap 未做**） |
| ReFS | ✅ | **[*]** | `refs`（超级块 + 容器表 + 对象表 B+ 树） |
| SquashFS v1–v4 | ✅ | **[*]** | `squashfs`（v4）+ `squashfs_v123`（v1/v2/v3 大端 119 字节超级块、MSB-first 位域、ldir/lreg、fragment、CHECK_DATA，自检 14 项；**v1 目录结构为推断**，验证靠自建 writer↔parser 互证而非真样本；非 gzip/未压缩抛 NotImplementedError） |
| CramFS v2 | ✅ | **[*]** | `cramfs`（位域 inode、块指针表、zlib/未压缩/空洞/DIRECT_PTR） |
| ROMFS | ✅ | **[*]** | `romfs`（inode 链表、校验和、硬链接/符号链接） |
| MINIFS（VxWorks MiniFS，变体 A） | ✅ | **[*]** | `minifs`（`magic[16]+flag` + 88 B 明文目录项、路径内联、LZMA prop 0x5A/0x5D） |
| MINIFS（VxWorks MiniFS，变体 B） | ✅ | **[*]** | `minifs`（32 B 头 + ToN + 20 B 文件表 + 12 B 块表；一块多文件；名表非明文只硬解并记 notes） |
| F2FS | ✅ | **[*]** | `f2fs`（超级块/checkpoint/NAT/SIT/inode/目录；加密只识别） |
| EROFS | ✅ | **[*]** | `erofs`（FLAT_PLAIN/INLINE/COMPRESSED + 自实现 LZ4；CHUNK_BASED 与 LZMA/ZSTD 抛 NotImplementedError） |
| QNX4 / QNX6 | ✅ | **[*]** | `retrofs`（QNX4 64 B inode / QNX6 大端 @0x2000） |
| UBIFS v4/v5 | ✅ | **[*]** | `ubi`（顺序 LEB 扫描读文件；**未做 IDX 索引遍历**，GC 残留旧节点按 sqnum 取舍） |
| JFFS2 | ✅ | **[*]** | `flashfs`（日志式多版本重建 + unlink 取证；RTIME/RUBIN/LZO 未实现） |
| YAFFS1 / YAFFS2 | ✅ | **[*]** | `flashfs`（几何自动判定 + tags 解析；ECC 不校验） |
| Minix FS V1/V2/V3 | ✅ | **[*]** | `classicfs`（三级间接 + 16/32/64 B 目录项） |
| JFS | ✅ | **[*]** | `classicfs`（imap/dtree/xtree；压缩卷抛 NotImplementedError） |
| ReiserFS 3.5/3.6 | ✅ | **[*]** | `classicfs`（S+ 树整树遍历 + 双 key 编码） |
| Amiga OFS/FFS | ✅ | **[*]** | `retrofs`（根块/哈希表/OFS-FFS 两种数据块） |
| BeFS | ✅ | **[*]** | `retrofs`（超级块 @512 + inode + dirent） |
| GFS2 | ✅ | **[*]** | `gfs2`（超级块/资源组/dinode/stuffed 与 EXHASH 目录/元树；rindex 与 readlink 未做） |
| OCFS2 | ✅ | **[*]** | `ocfs2`（超级块/链列表/extent 与 extent 块树/线性目录；索引目录抛 NotImplementedError，位图不逐位解析） |
| NILFS2 | ✅ | **[*]** | `nilfs2`（段摘要/超级根/checkpoint/B-tree；SUFILE 语义与 ss_sumsum 强校验未做，无真实镜像验证） |
| bcachefs | ✅ | **[*]** | `bcachefs`（超级块/字段链/成员/journal；**btree 未实现，不能列目录或读文件**，jset csum 未校验） |
| **exFAT（ESK 独有前置）** | ✅ | **[*]** | 见上 |

> **小结**：文件系统 33 种里，ESK 已覆盖 13 种（NTFS / ext / FAT / exFAT / APFS / ISO9660 / UDF / HFS+ / XFS / SquashFS / CramFS / ROMFS / Btrfs），
> 其余 20 种为计划项。这是最大的差距，也是后续工作的主线。

## 五、加密与快照

| 类型 | LovelyCarve | ESK | 模块 / 说明 |
|---|:---:|:---:|---|
| LUKS1 / LUKS2 | ✅ | **[*]** | `luks`（头解析 + 口令解锁：LUKS1 PBKDF2+AFmerge+mk_digest、LUKS2 pbkdf2 keyslot；Argon2 与非 AES 抛 NotImplementedError；无真实镜像验证） |
| BitLocker | ✅ | **[~]** | **【密码学无解】** `bitlocker` 的恢复密码 / .BEK / clear key 三条离线路径可用，XTS/CBC/diffuser 已实现；`tpmseal` 能解析 TPM 保护者与 PCR 策略并判定「能否离线解开」。**TPM 解封在数学上无解**（VMK 由 SRK 之下的 storage key 封装，SRK 私钥由芯片 Storage Primary Seed 派生且永不出芯片），**不是实现缺失** |
| VeraCrypt | ✅ | **[*]** | `veracrypt`（AES-XTS + 多 PRF + PIM；whirlpool/stribog/Serpent/Twofish/Argon2id 抛 NotImplementedError，无真实卷验证） |
| FileVault 2 | ✅ | **[*]** | `filevault2`（AES-KW 按 RFC 3394 官方向量验证 + XTS + 密钥链；加密上下文定位为启发式，无真实镜像验证） |
| Windows EFS | ✅ | **[*]** | `efs`（$EFS 属性/凭据/密钥信息解析；**FEK 为 RSA 加密，decrypt_file() 抛 NotImplementedError**） |
| NTFS VSS 卷影 | ✅ | **[*]** | `vss`（catalog + 描述符 + full/overlay/零三种块；多存储链与 previous_store 抛 NotImplementedError） |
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
