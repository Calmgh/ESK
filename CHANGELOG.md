<!-- ESK · Calmgh06 -->
# Changelog

本项目遵循 [语义化版本](https://semver.org/lang/zh-CN/)。

## [1.7.38] - 2026-11-30

### `mql_header`：新增两字段 + 三条事实更正（实测口径）

样本口径：`_ex4samples` 全树重扫 **1,098 个**（116 ex4 / 982 ex5，含 GT 与 198 次本地编译产物），
真正用于统计分布的是 **78 EX4 / 101 EX5** 这一商业+GT 组。所有数字可用
`python -m mkit.mql_header` 自检复跑；全树统计口径为「对每个样本调一次
`mql_header.analyze(data, mtime=os.path.getmtime(path))`」。

#### 1. 新增 `compile_time` —— `u32@0xA0`，**EX4 / EX5 通用**

- GT 三连：`ts@0xA0 == 文件 mtime`，精确到秒 **3/3**；EX4 侧另 15 次重编验证 ⇒ **18/18**
- `analyze()` 返回 `compile_time = (unix_ts:int, iso8601:str)`，非 EX / 数据过短返回 `None`
- 新增 `COMPILE_TIME_OFF` / `COMPILE_TIME_RANGE`（2000–2100，只判「明显不合理」，不做拒绝条件）
- 可选参数 `analyze(data, mtime=...)`：传入文件 mtime 时做一次**秒级交叉校验**，只写备注、不改字段
- 实测全树：`ts == mtime` 命中 **ex4 34/116 · ex5 803/982**（其余为拷贝/重打包，差值多为 −1 秒）

#### 2. 新增 `ex4_build_nonce` —— `0x78..0x80` 8 B，**EX4 独有 per-build nonce**

- 两个 `u32le`；**每个 dword = 两个 15 位整数之积**：**160/160** 可分解，
  随机基线 **21.1%**，`p≈2e-107`；log2 分箱 `χ²≈6.3`、`df≈10`
- **碰撞实验**：同一 `~15.6 ms` tick（`GetTickCount` 粒度）内编译 → 8 字节**逐字节相同**；
  跨 tick → **不同**（Δmtime 4/16/32/50/80/120/250 ms 全不同；2.0 / 12.9 ms 相同）
- **PRNG 抽取流未还原**：MSVC `rand()` 的 LCG、`seed = tick ± 3000`、MT19937 三路 **0 命中**
  ⇒ **不能还原为时间**
- EX5 该区**恒零**：**101/101**，全树 **403/403**（本模块对 EX5 一律返回 `None`）
- 返回值 `{"u64", "nonce_lo", "nonce_hi"}`；EX4 该区全零时也判 `None`（不硬当 nonce）
- **docstring 明确限定用途**：可识别**同一编译批次**（同 tick 产物相同）；
  **不能用于排序 / 时间还原 / 唯一性判定**

#### 3. 新增 `platform_specific`（按 kind 汇总 EX4 独有字段）

| 键 | 内容 |
|---|---|
| `kind` | `ex4` / `ex5` |
| `u32@0x44` / `u32@0x44_marker` | **EX4 恒 553（78/78）、EX5 恒 0（101/101）⇒ 185/185** |
| `u16@8` / `u16@8_family` | EX4 `0x1000`×67 / `0x1800`×7 vs EX5 `0x440`×91 ⇒ **值域不重叠** |
| `u16@12` / `u16@12_grid_0x1000` | EX4 16 个值、步长 `0x1000`、76/78 非零；EX5 **恒 0** |
| `ex4_only` | 仅 EX4 非空（以上三项 + `u64@0x78`） |

#### 4. 三条事实更正（写进 docstring 与 `EVIDENCE`）

| # | 旧结论（作废） | 更正后 | 依据 |
|---|---|---|---|
| ① | `u16@4` 恒为 113 | **观测集合 `{112, 113}`**，不能当固定判据 | 商业 EX4 有 4 个是 **112**，**GT 三个全是 112**；EX4 `112×4/113×74`、EX5 `113×101` |
| ② | build「2418~2425」 | **四个值** `2402×1 / 2418×1 / 2423×7 / 2425×69`（78 EX4） | 早前写法漏掉 **2402** |
| ③ | EX4 独有字段语焉不详 / `u16@8`、`u16@12` 标「语义未定」 | **零误判的 kind 交叉判据**（见上表） | `u32@0x44` 185/185；`u16@8` 值域不重叠；`u16@12` EX4 网格 / EX5 恒 0 |

`u16@4 = 112` 现在**只留一条说明，不产生「异常」告警** —— 这是本轮修正的重点
（旧实现会对 GT 三个文件全部误报）。

#### 5. 自检：34 → **68** 项

新增 34 项，覆盖：`compile_time`（元组形状 / ISO / EX5 通用 / 区间 / 异常值只告警）、
`ex4_build_nonce`（u64 合成 / lo-hi 拆分 / EX5 恒 None / 全零判 None / 同批相同跨批不同）、
`platform_specific`（键齐全 / 553↔ex4 / 0↔ex5 / ex4_only 按 kind）、
**更正①（112 不告警 + 真偏离仍告警）**、更正②（四值 + 2402 不告警）、
更正③（值域不重叠 + u16@12 网格）、`mtime` 交叉校验，
以及 **docstring 非空 + 含三条更正 + 限定 nonce 用途**（防 `"""…""" % x` 丢 docstring 的历史 bug）。

#### 6. 同步

- `VERSION` / `mkit/__init__.py` → **1.7.38**；`MODULE_DOC["mql_header"]` 补齐新字段
- `selftest_new.py` 版本断言 → 1.7.38，新增 **VERSION 文件一致性**检查与 **第 8 节 mql_header**（26 项）
- `docs/MQL_FINDINGS.md`：A2/A3 就地更正；新增 **A11（编译时间通用）/ A12（EX4 批次 nonce）/
  A13（EX4 独有头部三家）**；字段布局速查表补 `0x08` / `0x0C` / `0x44` / `0x78`
- **禁改项零改动**：其它 `mkit/mql_*.py`、`x64*.py` 未触碰；未 commit

### 验证

```
$env:PYTHONIOENCODING='utf-8'; python -m mkit.mql_header        -> 68/68
$env:PYTHONIOENCODING='utf-8'; python selftest_new.py           -> OK 69 / FAIL 0
python selftest_all.py -q                                       -> 失败 0
```

## [1.7.37] - 2026-11-30

### `x64lift` 串归属四修 + R16/R17 入档

真实镜像口径：`dump_00000225278a0000_63000.bin`（405,504 B，基址 `0x225278A0000`），
池 `dump_0000022527903000_1d000.bin`（118,784 B，基址 `0x22527903000`）。
四条修的依据全部来自**实测反差**，不是重构偏好。

#### 1. 对象枚举交给 `pool_index`（旧自建枚举报 454，真值 496）

- `attribute_strings()` 新增 `pool=` 参数：给了池字节就调 `mkit.x64sem.pool_index` 的
  **结构扫描**（`type==2` 且 `1<=len<=0x400` 且文本完整在池内且 UTF-16LE 严格解码无 NUL），
  这是「用了多少个对象」的**唯一口径**；
- 仍接受调用方传索引/清单，但检测到**清单式输入**（记录序列、只有地址没有文本）时写入
  `attrib.warnings` 告警：清单只是见证集（本样清单只覆盖 `450/496` 对象），不是对象全集；
- 依据：旧自建枚举把对象数报成 **454**（少 42 个），结构扫描是 **496**。

#### 2. 护栏改判 `obj` 而不是 `imm`

旧判据 `pbase <= imm < pend` 会放过「对象基址在池外、`imm=obj+8` 恰好落进池内」的
**8 字节窗口**。改为解析出 `obj` 之后再判 `pbase <= obj < pend`。
自检第 9 项带正控：故意喂一个 `obj = pbase-8`（其 `+8 = pbase` 在池内）的站点，
现在**挡掉 0 泄漏**。

#### 3. 折叠改逐 site + field（161 条 `+4` 站点不再只剩 80 条）

旧实现把记录按 `(func, obj)` 折叠、`via` 取首见 ⇒ **161 条 `+4` 原始站点只剩 80 条带标签**。
现在每条 **site + field** 各留一条记录：

```
{"site": movabs 地址, "field": "+8" / "+4", "func": 函数起点, "obj": 对象基址,
 "text": 文本, "via": "obj+8"/"obj+4", "ref": 立即数, "addr": obj}
```

新增 `attribution_stats(attrib)` 出**四层分开**的计数，`StringAttribution`（`dict` 子类）
带 `.stats` / `.warnings`；老调用方按 `{func: [record]}` 取用不受影响。

#### 4. `text` 取值加类型守卫（不再静默塌成 1 个 `None`）

旧实现把任何非 `str` 值写成 `None`，于是喂 `{obj: (idx, text)}` 会**静默塌成一个 `None`**
（再按文本去重就只剩 1 条）——这是真 bug。现在 `_text_of()` 只在 `isinstance(v, str)` 时
取文本，元组/字典形态递归取其中的 `str`；取不到记 `None` 并**计入 `unknown` + 告警**，
不再冒充一个「空串」参与「不同串」计数。

#### 修后实测四层（同镜像同 138 切分，对照定稿口径）

| 层 | 定稿口径 | 实测（`x64lift`） | 一致 |
|---|---|---|---|
| 串对象（`pool_index` 结构扫描） | 496 | **496** | ✅ |
| 引用点 site | 455 | **455**（`+8` **270** / `+4` **185**） | ✅ |
| `(func,string)` 对 | 187 | **187**（`(func,obj)` 亦 187） | ✅ |
| 函数 / 不同串 | 39 / 132 | **39 / 132** | ✅ |
| `obj+0` | 0 | **0** | ✅ |

`x64lift` 与 `x64sem` 在同一索引下**逐 site 相等**（455/455 条 `(site, field, func, obj, text)`
五元组集合完全相同）。自检 10/10（含新增第 10 项四层锁死）。

#### 5. **R16 入档（作废）**：「返回地址可经 stub 反算」

- stub 前端是**单向代换**：`imm32 = (0x100000000-(site+5))`，
  `after_add = site+5+sext32(imm) = 0x100000000`（**所有站点同值，站点身份被设计性抹除**），
  `after_mov = sext32(K)`（per-site 句柄，**49 个互异**）；**5 站正控 5/5**；
- 深块 `0x1434A0C23` **不是纯函数**：31 步内 `[rsp]` 读 **0** 次，长跑 **4,001 步**仍 0 次，
  且读未映射内存崩（`0x1434A0C8C`）；同输入改上下文内存得 **4 种不同输出**；
- 实测槽值 `0x69755FE340` **≥ SizeOfImage `0x4460000`** ⇒ **根本不是 RVA**。
- 强度：**强**（`py311 r1_controls.py` 5/5、`py311 r2_inverse.py`）。

#### 6. **R17 入档（作废）**：「`.cod0` 栈链命中全是指令中间」

- `0x3477994` 是**真返回地址**（`call 0x1434bceb9` @ `0x14347798F`，+5）；
- `0x350E9C8` / `0x34D5ADF` / `0x34BCEC1` 亦为**相干返回地址**（各自 `call` 的 +5）；
- 但 `0x357CF25`（落在 `push rcx` @ `0x14357CF24` 之内）与 `0x35679CB`（落在
  `call 0x14341b0a0` @ `0x1435679ca` 之内）**确为非边界**，二者作废；
- 判据正控：真 `.text` 返回地址 **6/6**、随机 `.pdata begin` **8/8**。
- 读法更正：这 4 个是真地址，但指向 `.cod0` 的 **VM/thunk 层，不是序列化器** ⇒
  「栈链向上找序列化器」**彻底关闭**（理由从「值都是假的」改为「值是真的但指向 VM 层」）。
- 强度：**强**（`py311 r3d_definitive.py`）。

#### 附：`mkit/x64sem.py` 一处未提交改动一并入库

`_selftest()` 里 `hit, seen = _listing_cover(...)` 的未使用变量改名 `_covered`
（只消 lint 噪声，行为不变）。

### 验证

```
$env:PYTHONIOENCODING='utf-8'; python selftest_new.py   -> OK 45 / FAIL 0
python selftest_all.py -q                                -> 100 模块，失败 0
python mkit\x64lift.py                                   -> 10/10
python -m mkit.x64sem                                    -> 6/6
```

## [1.7.36] - 2026-11-30

### 八项改动：`x64sem` 登记、`x64lift` 切分修正、R10/R11 作废、两条思路否定

真实镜像口径：`dump_00000225278a0000_63000.bin`（405,504 B，基址 `0x225278A0000`），
池 `dump_0000022527903000_1d000.bin`（118,784 B，基址 `0x22527903000`）+ `pool_strings.txt`。
全部数字可用 `python mkit\x64lift.py` / `python -m mkit.x64sem` 复跑。

#### 1. `mkit/x64sem.py` 登记进包（编码层，非结论）

- `mkit/__init__.py` 的 `__all__` 与 `MODULE_DOC` **双处**登记，文案：**「函数↔字符串语义标签；capstone 可选依赖」**。
- 模块本版实测 **1,038 行、6 项自检**；复用 `x64lift.disasm` / `x64lift.find_functions`，不重写反汇编；
  缺 capstone 抛 `X64SemError`，**不静默降级**；公开 API `pool_index` / `attribute_strings` /
  `label_functions` / `summarize`；输出「函数 → 串 → 标签」字典，**不产出 MQL**。
- 强度：**强**（自检 6/6，真实镜像项：496 对象 / 455 引用点 / 187 对 / 39 函数 / 132 串）。

#### 2. `mkit/x64lift.py` 修正：函数数 231 → 138、call 解析率 96.58%

| 项 | 旧 | 新 | 实测 |
|---|---|---|---|
| 函数数 | 231（prologue 当起点） | **138** | `func_count = 138` |
| 边界集合 | prologue 字节模式 | **`call` 目标 ∪ `jmp` 间址目标 ∪ 文件首** | prologue 命中 **567** 处（边界上）/ 797 处（原始字节），只作 `evidence` |
| call 解析率 | 未统计 | **96.58%** | `5,786 / 5,991`（`call_resolve_rate = 0.965782`） |
| 镜像内落点 | — | **3,902** 条落到 **138** 个不同目标 | 其余 1,884 条目标在镜像外 |
| 新 API | — | `attribute_strings()` | 串归属 + `CONTEXT_HANDLE = 0x225332F2B60` 特判 |

其余不变：`insn_count = 83,331`、`coverage = 1.000`、`direct_call = 0`、`jmp = 1,795`（直接 1,763）、
`ret = 152`、`int3 = 83`、基本块 19,267。强度：**强**（`python mkit\x64lift.py` 9/9）。

#### 3. **R10 作废**：「偏移 1~15 的模式出现两次 ⇒ 体是 16 B 固定块 + 可变偏移」

182 文件 / **56.7 MB** 实测全否：

- 16 个 plane 的熵全在 `7.999942 ~ 7.999959`，**逐 plane 熵亏恰等于均匀分布理论值 `5.186e-5`**；
- **无恒零 lane、无恒常量 lane**；自相关 lag 16..256 全部 ≈ 白噪声；滑动窗口 0..15 无骤降；
- 原两条支撑证据实际只覆盖 **0.007%**（资源表）与 **0.14%**（共享 run）的字节。

强度：**强**。⇒ 体里不存在 16 B 块结构，白化是整段的（B1/B7）。

#### 4. **R11 作废**：「25 个函数体被加密，合计 8,730 B」

- 该数是**16 字节解码窗口的伪影**；按函数边界重算 = **13 个 anti-diff 死区（9,919 B）+ 27 个明文（4,372 B）**；
- **没有密文可解**：段内 `E8` → section 命中是随机期望的 **12~62×**；真指令**全聚尾部**（头 **74~97%** 是噪声）；
- 全镜像 **129,153 处** rip-relative 取址命中 blob 仅 **2 处**，且都是「取地址当函数指针」。

强度：**强**。

#### 5. 新资产：`.cod1`（0x1D90）= 882 条 8 B 入口索引表

- 形状 `{u32 RVA → .cod2, u32 0}`，882 × 8 = 7,056 B，余 512 B 表头 ⇒ **现成的 VM 入口枚举**。强度：**强**。
- **15 个共享 thunk** 落在 `.cod0` 的 **`0x14345C000`** 起单函数（**1,093,158 B**）内。强度：**中**。

#### 6. 串归属两家分歧：已定位为**索引层**差异，不是算法

| 索引构造 | 对象 | 引用点 | `(func,obj)` 对 | 函数 | 串 | 两模块 |
|---|---|---|---|---|---|---|
| `pool_strings.txt` 清单（`len>=2`） | 422 | **208**（+8 131 / +4 77） | **113** | **19** | **98** | 逐项一致 |
| 中间档（旧 lift 用，未留档） | ~454 | — | — | — | — | 旧记 387/161/**35**/119 落此档 |
| **结构扫描 `pool_index`（现行默认）** | **496** | **455**（+8 270 / +4 185） | **187** | **39** | **132** | **逐项一致** |

⇒ 208 → 455 的差 = 清单 `len>=2` 过滤丢掉 **74 个对象 / 247 个引用点**；35 → 39 同源。
**`obj+0` 两家一致 = 0**（两档均为 0）。口径已进两模块自检：索引用结构扫描、四层计数分列。
强度：**强**（两模块逐项对齐；仅有 454 档原始索引未留档，故旧 387 只能定位到档位）。

#### 7. 「内存抓解密体」思路不成立

- 全程对 `.text` / `.cod0` / `.cod2` 的**写入次数 = 0** ⇒ **反射式 loader + VM 解释执行，不回写明文**；
- Unicorn 步数 **324,629 → 200,000,001**（`STEP_CAP` 未崩），仍缺 **VM 算子表** + 真实 section 视图；
  全模块逐字节 GPA ≈ **1e9+ 步**。

强度：**强**（写入 0 次）/ **推断**（1e9 估算）。

#### 8. 「栈链找序列化器」不成立

- `WriteAll` 的 `frame+0x70` 槽 = **`0x69755FE340`**，**栈指针非代码**（不在任何映像区间）；
- `.cod0` 命中在 **16 种对齐**下**都不是指令边界**；**6 次运行** RVA 一个不差而 EX5 缓冲每次变 ⇒ **固定残留**；
- 更正：写函数**入口是 `+0x9C890`**（`0x9C8B7` 是循环体内偏移）；`[rbp+0x5C8]` / `[rbp+0x688]` 属**导入路径**，`/compile` **不走**。

强度：**强**。

### 验证

```
python selftest_new.py        -> OK 45 / FAIL 0
python selftest_all.py -q     -> 100 模块：直接通过 90 + 需 -m 8 + 命令行工具 2（不跑）+ 失败 0
python mkit\x64lift.py        -> 9/9
python -m mkit.x64sem         -> 6/6
```

`selftest_all.py` 需在 UTF-8 输出环境下跑（`PYTHONIOENCODING=utf-8`）：GBK 控制台会让
`mql_resource` / `mqldec` 打印的 `−`/`⟲` 抛 `UnicodeEncodeError`，那是控制台编码，不是模块缺陷。

### 1.7.24 – 1.7.35 版本轨迹（本条补记，内容取自对应 commit）

| 版本 | 主题 |
|---|---|
| 1.7.24 | 第 4 字节语义更正为程序类型（`01` 脚本 / `02` 专家 / `04` 指标），非格式版本 |
| 1.7.25 | `mql_load` / `mql_exec` / 阶段四态固化 + MQL_FINDINGS 结论汇编（96 模块 0 失败） |
| 1.7.26 | `mql_load` 改判据级复用 + evidence 分级 + 保护区不计入（31.1s → 0.85s） |
| 1.7.27 | `mql_pool` 补形态 B'（0x518 对象，标题交叉验证 + 严格槽距） |
| 1.7.28 | `mql_load` 修三处缺陷（候选步进 2B / 允许 CRLF / 只扫 private + unreadable 记账） |
| 1.7.29 | 记录 `mql_load` 实盘复验通过（TL 494 / 副本 jaccard 0.915；GT 20/20） |
| 1.7.30 | 记录壳解密实测：decryptor 是控制流扁平化算术块，无干净根解密器（静态不可行） |
| 1.7.31 | `mql_emit`：MQL 风格源码骨架（全注释占位，明确声明非反编译输出） |
| 1.7.32 | 导入表重新分类：`iCustom` 依赖靠运行时池可还原（9 条） |
| 1.7.33 | `x64lift`：原生 x64 语义还原骨架（当时 231 函数 / 83k 指令；call 全为寄存器间址） |
| 1.7.34 | `mql_dyn`：动态调试最小面（6 函数；patch/restore 逐字节复原自检） |
| 1.7.35 | 第二批作废 R6–R9（`.pdata` 明文 / 真写出点 `+0x9C8F7` / `WriteFile` diff=0 / 靶子 `0x6BF50` 选错） |

## [1.7.23] - 2026-11-29

### 把已确证的能力固化进 ESK（三个模块，均经真实样本校准）

这三个模块**不依赖未解问题**（体解码仍未解决），属于「可立即使用」的能力。

#### 1. `mkit/mql_resource.py`（956 行，自检 73 项）

EX4/EX5 **资源记录表**解析。真实布局（179 个样本实测，逐字节核对）：

| 偏移 | 字段 |
|---|---|
| `+0` | 名字槽 **128 字节**，UTF-16LE，NUL 结尾 |
| `+128` | u32 载荷偏移 |
| `+132` | u32 语义未定（只记录不解释） |
| `+136` | u32 载荷长度 |
| `+140` | u32 类型（2=BMP 资源，4=EX5 导入） |
| `+144` | u32 序号 |
| `+148` | 8 字节零尾 |

记录定长 **156 字节**（128+4+4+4+4+4+8），表头 28 字节。
（`128 + 28 = 156` 算术自洽。）

**必须记录的纠错**：早前流转的另一套偏移（名字@`+0x2A`、载荷偏移@`+14`、长度@`+22`、
类型@`+26`、序号@`+30`）**在真实样本上不成立** —— 那些字节落在 128 字节名字槽内部，
读出的是名字字符（如 `0x00660063`）。按那套布局解析 179 个真实样本得 **0 条记录**，
与「25 条、名字 25/25 可读」直接矛盾。本模块内置两套布局（slot128 为主、offset42 兼容），
运行期按合法记录数自动选，命中哪套写进 `table["layout"]`。

**实测结果（179 个样本全量）**：**5 表 / 25 条 / 25 名字可读**，23 条载荷熵
7.8907~7.9999（均值 7.9895）⇒ 载荷是密文。与独立实现的 `restab.json` **逐项一致**。

另一处纠正：**序号并不连续**（ColorFlip `[2..12,0,13]`、BigBull `[4,1,2,0]`、
Liquidity `[2,0,1]`）⇒ 模块如实记录并标 note，只有合成数据断言连续。

#### 2. `mkit/mql_pool.py`（712 行，自检 5 项）

EX5 **字符串池记录**解析（用于从内存 dump 取池）。

- A 形态真实骨架：`[u32 X][u32 0][u32 type=2][u32 字符数][UTF-16LE][...]`，
  其中 **X==0 与 X!=0 两档都真实存在**（208 / 207 条）；`u32(header+4)==0` 在
  **415/415** 条恒成立，可作硬判据。
- **对齐真值在记录头起点 16B 对齐**（type 在 `+8`、文本在 `+16`）；
  按字面「扫 16B 对齐位置找 type 字段」会 **0 命中**。
- B 形态（varint 表）去歧：A 的 `[u32 X]` 槽被 LEB128 重解会伪造 B 候选
  （原型里 260 条假命中，id 全是 0/64）。实现先跑 A，再剔除 type 位置已被 A 认领的
  B 候选，并明确写「**B 的存在性只由合成样本证明**」。
- 实测：31 个真实 dump 窗口 → 18 个含池表、**8 个命中 `GTSTR_ALPHA_7f3c`**；
  A 表 38 个 / 391 条；中文条目命中。

#### 3. `mkit/mql_gtcheck.py`（694 行，自检 7 项）

**ground truth 验收器** —— 用于验收任何解码/提取尝试，把口径钉死：

> 判定用「GT 已知字面量**命中率**」，**不用字节相等** ——
> 因为同一源码重复编译的字节与大小都会变（编译输出非确定性）。

- `load_manifest()` 兼容 ex5 `probes[].string_constants[]` 与 ex4
  `sources[].string_literals[]`；真实 manifest 抽出 **ex5 77 条 / ex4 90 条** needle
- `check()` 返回固定 6 键；`verdict()` 给 PASS/FAIL 并固定附上「不用字节相等」的理由
- 实测：以 `probe_a.ex5` 当 haystack，**文件体命中率 0.0260** ⇒ 量化印证「文件体近乎零明文」

### 验证

三个模块自检：73 / 5 / 7 项全过（真实样本不可用时打印「跳过」而非假通过）；
三个模块均已注册进 `__all__` 与 `MODULE_DOC`。

## [1.7.22] - 2026-11-29

### 用 99 次编译钉死体编码：**压缩 + 逐编译随机密钥**；并更正一条错误结论

#### 1. 结论（证据强度：很强，99 次编译做底）

EX5 体（0x2E8 之后）= **压缩 + 逐编译随机密钥/随机化编码**，另加
**每编译 U(0, ~1.4KB) 的随机长度分量**。

- **确定性否定**：同源连编 3 次 = 7614/8410/8186（3 个不同 sha256）；
  **99 次编译 → 99 个唯一 sha256、95 个唯一大小、0 碰撞**。
  已排除拷贝竞态（文件原子出现，−1 → 9000 无半写）。
- **差分在字节层失效**：同源两编的体区共享 8 字节串 **0/6843**
  （随机期望 2.4e−12）；同偏移 16B 块相等 **0/428**；单文件内重复 16B 块 **0**
  ⇒ 既不是 ECB，也不是固定密钥（固定密钥下对齐块必有命中）。
- **压缩确实存在**（长度差分斜率）：4000 个高熵字符 → 体 **+6070 B**
  （**1.52 B/char，线性**）；`"AB"×2000` → +191（0.05 B/char）；
  `"A"×4000` → ≈0。相对 0.74 B/char 的 Shannon 下限说明压缩器很弱
  （类 LZ77+Huffman，不是 LZMA）。
- **长度模型** `size = D(源码) + U(0,~1400)`，KS 检验通过 5% 临界值。
- **头区随机性只落在 33 字节**：`0x80..0xA0` = 32 字节每编随机（疑似 per-build seed）；
  `0xA0..0xA4` = Unix 时间戳（**同一秒两次编译仍不同** ⇒ 随机源不是时钟）；
  `0x20..0x30` = 16 字节，对同一程序名恒定、改名即变（per-name hash）。

#### 2. 更正：`u32@16` 不是源文件代码页

上一版把 `u32@16` 判为「源文件代码页」，并用「probe_c 含中文 → 936」当正控
—— **这是错的**。本机 **198 次编译**（纯 ASCII / UTF-8 / UTF-8-BOM / GBK+中文 /
CRLF 全试）**恒为 936**；商业样本 101/101 = 1252。
⇒ 该字段是**编译机器的系统 ANSI 代码页**，**与源文件是否含中文无关**。
可用它聚类「谁编译的」，不能用来判断源文件编码。

#### 3. 字符串池：动态路线已半个成功

`_gt\codec\out\mempoll*` 里 29 处 UTF-16 命中需重新分类：
- **21 处是 `.mq5` 源码文本**（前文 `const string P1 = "`）⇒ 进程里留存的源文件，
  **不是解出的串池**；商业目标没有源码，这类命中不会出现。
- **8 处是真 VM 字符串对象**，描述符实测：
  `[4B 变化][00 00 00 00][02 00 00 00][len:u32][UTF-16LE 数据]`
  （例：`GTMEMPOOL_ALPHA_7f3c9d` 前 16B = `5a010000|00000000|02000000|16000000`，
  len=0x16=22 = 字符数）。用该描述符写的提取器在 284 个 dump 上 **8/8 命中、0 误报**。
- 但每个窗口只含 1/4 个池成员 ⇒ 现有 mempoll 还不足以证明「能拿整池」。

**下一步**：只轮询 `terminal64.exe`（不扫 MetaEditor，否则必混源码文本）、
扫全部已提交可读区、判据换成这 16 字节描述符，用 `mp.mq5` 的 4 个串做 4/4 闭环。

### 验证

`mql_header` 自检、`mql` 聚合层、`selftest_new.py` 全过；本更正只改文档与告警文案，
不改任何解析逻辑（字段偏移未变，只改语义解释）。

## [1.7.21] - 2026-11-29

### 资源记录表字段解出；并纠正一条重要的假阴性根因

#### 1. 「体内找不到字符串」的真正原因（此前的判断错了）

早前结论是「体内 API 名 0 命中 ⇒ 体被加密」。这一轮用**误报模型闭合**的方式重测，
发现这个推论不成立：

- 21 个 MQL API 名 × 11 种编码变体（ascii / utf16le / utf16be / len_u8 / len_u16le /
  len_u16be / len_u32le / len_u32be / 两种前缀+UTF-16 组合 / 大小写不敏感）→ **各 0 命中**；
- 单字节 **XOR 全键（0x00~0xFF）**、**ADD 全键**、**ROL/ROR k=1..7** 全部穷尽 →
  非零键 **0 同键一致命中**（仅 4 条 `true` 的随机伪命中，键互不相同、无长度前缀自洽，
  实测 4 vs 解析期望 7.0，Poisson 一致）；
- 关键校准：最长可打印 ASCII 串实测 **18 字符**，随机期望 **18.01** ⇒ ASCII「串」是纯噪声；
  而最长 **UTF-16LE** 串实测 **63**，随机期望 **2.73** ⇒ **真结构，超出 23 倍**。

**结论**：MQL 原生 API 名**编译后根本不落盘**（没有名字可还原，不是被加密）；
而体部的明文信息是 **UTF-16LE** 编码。以后所有「找字符串」探针必须以
`(printable, 0x00)` 交替的 UTF-16LE 判据为主判据，否则会持续假阴性。

顺带纠正：头部 UTF-16BE 命中是「link 槽前 8 字节 0x00 造成的错位镜像」（167/167 条
都是 artifact），不能当独立证据。

#### 2. 资源记录表字段（156 字节定长，stride 0x9C）

在 11 个文件的体部定位到 **36 条明文名字**（去重 31）：27 条 `*.bmp`
（`bb_bg`/`bb_bull`/`bb_flame`/`bb_lava`/`bb_logo`、`cfp_coin00..11`、`cfp_logo`、
`gvp_logoA/B`、`ltp_logoA/B`）+ **9 条 `Indicators\*.ex5` 导入路径**（等于把 iCustom
依赖直接读出来，取证价值高）。

字段偏移（相对记录首地址，已交叉验证）：

| 偏移 | 含义 | 证据 |
|---|---|---|
| `+0` | 名字前缀（36 条里 25 条 `+0..+13` 全 0x00；不满足的 11 条**每文件恰 1 条且都是首条**） | 11/11 规律 |
| `+0x2A` | **名字本体，UTF-16LE，NUL 结尾** | 36/36 |
| `+14` | u32 **载荷偏移** | `cfp_coin01..11` 严格单调 65952→508736 |
| `+22` | u32 **载荷长度** | 65952+61955=127907，下一条偏移 127920（+13B 对齐） |
| `+26` | u32 **类型**：2 = BMP 资源，4 = EX5 程序导入 | 只出现这两个值 |
| `+30` | u32 **序号** | 连续无洞 |
| `+18` / `+20` | u16，**未解码**（同类型内近似常量 53446/3 与 12400/0） | 待定 |

**边界**：按 `+14`/`+22` 取出的载荷 熵 7.995~7.997、zlib 比 1.0004~1.0006、无 `BM`/`89 50 4E 47`
魔数 ⇒ **名字明文、载荷加密**。这一点与「尾部 BigBull PNG 明文」并不矛盾——那个 PNG 不在
记录表的偏移范围内。

#### 3. 字节频率与熵（复核）

- 单文件熵 均值 7.99897 / 最小 7.99220；χ²/df 均值 **1.034**、最大 5.689；
- 合并池 H=7.999993、χ²/df **2.157**；**唯一显著偏离的桶是 0x00**（+3.7%），
  全部来自资源表/导入表的零填充 ⇒ 不是「轻量变换后的明文」；
- 全语料 13,849 个 4KB 块，熵最低 4 块**全部**落在资源/导入表与零填充区
  （最低 `TL Color Flip Pro.ex5`@184320 熵 5.279，该块 45% 是零）。

### 验证

`mql_header` 34 项、`mql` 31 项、`mqldec` 102 项、`selftest_new` 45 项全过；
`mqldec` 已注册进 `__all__` 与 `MODULE_DOC`。

## [1.7.20] - 2026-11-29

### 事实修正：载荷起点是 **0x2E8**，不是 0x2D8

两条独立实验（179 个真实样本）同时指向这个修正：

- **真实头数据止于 0x2AE**，`0x2AE~0x2E8` 共 57 字节零填充；
- `0x2D8~0x2E8` 恰好 **16 字节全零**（176 个文件恰好 16 字节，3 个是 17）；
- **179/179 文件从 0x2E8 起才出现非零载荷**。

因此：`HEADER_SIZE = 0x2D8` 表示「属性区结束」，新增 **`BODY_START = 0x2E8`**
表示「载荷起点」，`body_offset` / `body_size` 改用后者。

**特别注意**：有 3 个文件在 0x2E8 处的字节是 `0x00`，所以**不能用「首个非零字节」
当体起点**，必须写死 0x2E8。这条已写进代码注释与自检。

### 这一轮用真实样本测出来的其他硬事实（都挂数字）

| 结论 | 证据（179 样本） |
|---|---|
| 非 ECB | 对齐/非对齐重复块比 **1.03~1.06**（真 ECB 应 10×+）；零块 354 个全是字面零，非零常量块 = 0 |
| 无周期分块 | 块熵方差 256→16384 单调塌缩 170×；自相关 max\|r\|=0.12 = 噪声地板 |
| 无第二层头 / 无索引表 | 体内 +0x00..0x7C 无任何恒定量；129 组「(off,size) 对」判据全 0/179，随机基线 0.0000 |
| 非标准压缩流 | 裸 deflate(-15)、LZMA(alone + raw 多组 lc/lp/pb)、bz2 从 0x2E8 及邻近 32 个起点**全失败** |
| 主区不可压 | `zlib.compress` 中位 **99.69%**；洗牌后回到 100.03% ⇒ 残留 0.03~0.69% 是**顺序相关**冗余 |
| 资源区是明文 | 156 字节定长记录（`name[128] UTF-16LE + offset + size + type==2 + id`），stride 恒 0x9C，name 在记录 +0x1C；明文名 `cfp_coin00..11.bmp`、`Indicators\TL_CF_GJ.ex5`；BigBull 资源清单 ex4/ex5 **780 字节完全相同** |
| 尾部无固定结构 | 末 4 字节 distinct 178/179；例外是 BigBull 尾部 4,357 字节**明文 PNG**（两平台相同，64×64 RGBA） |

### 字符串 ground truth 的现状：本地样本里不存在

- 179 个二进制 ↔ 282 个 `.mq5` 源码：**精确/归一化/相似度三路配对全 0 对**。
  根因在素材：`TL-Free-MT4-MT5-Tools/CLAUDE.md` 明文规定「Never add source code:
  no .mq4/.mq5/.mqh」，只放编译产物。
- 374 个源码字面量 × 8586 种编码组合 × 153 万次查找 → **体内命中 0**；
  **正控 523/523 命中**（头部三槽 UTF-16LE，偏移 0xA8/0x1A8/0x2A8）⇒ 编码矩阵本身是对的，
  是**体不可读**。
- 单字节 XOR 全键扫描（22 needle × 256 键）→ **非零键 0 命中** ⇒ 没有单字节 XOR 层。
- 旁证：仓库 `adoa10664-coder/ex5-decompiler` 的 5 份 `.mq5` 里，**3 份确定是反编译产物**
  （自述 "Decompile & Rewrite by @DRmu5avi"、`giN_M` 槽位伪注释、`gvN[...]`、双 `#property version`）。
  **说明市面上存在可运行的 EX5 反编译器**，只是没有公开算法。

### 验证

`mql_header` 自检项数随字段调整更新；179 个真实样本 body_offset 全部为 0x2E8。

## [1.7.19] - 2026-11-29

### 啃段表：从 179 个真实样本推出头部布局（0x2D8）

上一版只知道魔数/build/代码页。这一轮把头部结构做出来了，全部结论都有统计支撑。

#### 先排除了两条路

1. **找现成实现**：GitHub 上的 `ex4_to_mq4_cli`（⭐87）、`Ex4toMq4Decomplierpython`、
   `ex4-decompiler`、`ex5-decompiler` 等，逐个读过——**全是闭源 GUI 工具的
   自动化外壳**（把文件拖给 `ex4_to_mq4_demo.exe`），没有一行格式解析代码。
   结论：**EX4/EX5 没有公开格式规范**，只能自己从数据推。
2. **压缩假设**：扫全文件的 zlib/gzip/bz2/lzma 流并逐个尝试解压，**全部失败**；
   从 0x20~0x400 各偏移整段解压也全部失败。体是高熵（7.96~8.00）但我们
   **不清楚它用的压缩或加密方案**。

#### 用统计把头部拆出来了

对 179 个样本（78 ex4 + 101 ex5）逐 2 字节/4 字节偏移做恒定性统计，找到三个
**固定偏移的 UTF-16LE 文本槽**，槽位等距：

| 字段 | 偏移 | 槽位 | 提取率 |
|---|---|---|---|
| 描述 / 版权 | `0xA8` | 256 B | EX4 77/78、EX5 100/101 |
| 链接 / 官网 | `0x1A8` | 256 B | EX4 72/78、EX5 95/101，**全部以 http 开头** |
| **程序版本号** | `0x2A8` | 48 B | **EX4 78/78、EX5 101/101（100%）** |

`0xA8 + 0x100 = 0x1A8`，`0x1A8 + 0x100 = 0x2A8` —— 槽位严丝合缝。

再往上：`0x2B8 ~ 0x2D8` 这 32 字节在 **179/179 个文件里全为零**，因此
**头部总长 = 0x2D8（728 字节）**，体从 0x2D8 开始。这个判定会自检：
若某文件该区间非零，会输出「头部长度假设可能不适用此文件」的告警。

版本号实测取值分布（179 个）：`1.00`×142、`1.10`×15、`1.01`×6、`1.20`×3、
`1.09`×2、`4.00`×2、`1.12`×2、`1.02`×2、`7.00`×2、`1.04`×2、`3.00`×1 ——
都是像样的软件版本号，不是噪声。

#### 顺带修掉 IOC 里的假路径

上一版只过滤了域名/URL，`paths` 里还留着 `\YC`、`\\_h` 这类压缩噪声拼出的
假路径。加了路径合理性规则（必须是 `C:\...`、`\\server\share`、
`/Users/...`、`MQL4\...` 这类形态且长度/字符合法）。179 个样本合计丢弃
**2312 个假域名/URL/路径**，保留 345 个真域名；抽样样本的 IOC 从 7 条降到 3 条。

#### 现在能给出的鉴定事实（全部真实样本验证过）

```
程序版本号: 1.00
描述/版权: trader.lifestyle
官方链接: https://www.forexfactory.com/thread/1428808-free-eas-indicators-strategies-mt4
容器类型: EX4（MQL4 编译程序）
构建号: 2425        代码页: 1252        格式版本: 2/4
体偏移: 0x2D8
```

对取证来说，这一组已经能回答「这是什么程序、哪个版本、谁做的、官网在哪」。

### 仍然没做到的（如实）

- **体内部分段**：0x2D8 之后没有拆出段边界。段表的候选位置（`u16@8/10/12`）
  实测随文件变化、语义未定，`@10/@12` 是 4096 的倍数但常大于文件本身，
  更像是「未压缩大小」而非偏移；
- **体的压缩/加密方案**：未知，所以拿不到字符串表、导入表、字节码明文；
- **编译时间戳**：头部 0x00~0x2D8 内未找到可信时间字段；
- **opcode 真名**：0 条（未变）；
- **反编译**：不做。

### 验证

- `mql_header` 自检 34 项（新增 3 个字段的解码/非法码点返回 None/槽位等距/
  头部长度反证告警）；`mql` 聚合层自检 31 项
- 179 个真实样本：kind 179/179、版本号 179/179、描述 177/179、链接 167/179、
  body=0x2D8 合理 179/179；risk 分布 179×low

## [1.7.18] - 2026-11-29

### 用真实样本测试 EX4/EX5，修掉三个真实缺陷

样本：GitHub `kayzaa/TL-Free-MT4-MT5-Tools`（公开分发的免费 MT4/MT5 工具集），
本地实取 **77 个 .ex4 + 101 个 .ex5 = 178 个真实编译产物**，逐文件跑通流水线。

#### 缺陷 1：EX4 魔数写错了（严重）

原 `mql_container.HEADER_MAGICS` 用 `b"EX4\0"`，**真实文件里根本不存在**——
实测 EX4 的头是 `45 58 2d` = **`EX-`**。后果：**77 个 ex4 全部 `probe=None`**，
一个都认不出（ex5 只是恰好被 `b"EX5"` 兜底命中）。

新增 **`mkit/mql_header.py`**（自检 24 项），只收录**统计核实过的字段**：

| 字段 | 偏移/宽度 | 178 个样本的统计结果 |
|---|---|---|
| 魔数 EX4 | 0, 3B | `EX-` —— 77/77 |
| 魔数 EX5 | 0, 3B | `EX5` —— 101/101 |
| 格式版本 | 3, u8 | ∈ {0x02, 0x04}（EX4 46/31，EX5 65/36） |
| 头部版本 | 4, u16 LE | 113（EX5 全恒；EX4 74/77） |
| build | 6, u16 LE | EX4 2418/2423/2425；EX5 恒 6230 |
| 代码页 | 16, u32 LE | 1252 —— 178/178 |

**验证结果：178/178 全部识别正确，零误判。** 聚合层改为优先走
`mql_header`（`kind_confidence = "verified_header"`），`mql_container`
退回兜底。

#### 缺陷 2：熵判据对 EX4/EX5 恒定误报

178 个样本的香农熵：EX4 min 7.9571 / median 7.9990，EX5 min 7.9603 /
median 7.9978，**100% 超过 7.5 阈值**。于是每个合法 EA 都被判
`packed_suspect=True`、`encrypted=True` → `risk=high, score=5`。
**这个判据在 EX4/EX5 上完全不具区分力。**

修正：头部核实为真时，把「高熵」与「加密迹象」按**基线**处理，从可疑度评分中
剔除（原始信号仍保留在 `findings` 里）。结果：178/178 的 risk 从
`high(5)` 降为 `low(1)`，只剩「存在 URL/域名」这一条真实理由。

#### 缺陷 3：IOC 里混进大量假域名

压缩字节码噪声会拼出 `b.fg`、`w4.xj`、`y6.ru`、`9.or`、`cpt.su` 这类假域名。
修正：域名走 **TLD 白名单 + 标签规则**（单字符标签拒、纯数字标签拒、
2 字符标签含数字拒、字符集校验），URL 校验主机。178 个样本合计
**丢弃 2050 个假域名/URL，保留 344 个**，其中包括真域名
`trader.lifestyle`、`www.forexfactory.com`、`www.myfxbook.com`。

#### 缺陷 4（记录，未根治）：字符串提取 99.95% 是噪声

178 个样本共提取 **3,419,250** 条「字符串」，筛后「可信串」仅 **976 条
（0.03%）**；单样本抽查 7~14 条中仅 2 条为真（精度约 14~29%）。
已在 `notes` 里明写「仅限人工浏览，不可作为结论依据」——
不夸大，也不假装解决了。

#### 一条重要的反证

在 40 个真实文件里搜 `OrderSend` / `WebRequest` / `MetaTrader` / `MQL5` /
`MetaQuotes` / `iCustom` 等明文串，**命中 0 次**。说明 MQL 内置 API 名
**不以明文**存在于 EX4/EX5 中（被压缩或混淆）。因此：
- `mql_container` 的「内容路径」（靠 API 明文名判定）**对真实文件无效**；
- `mql_imports` 的名字表扫描**不能**直接作用于原始文件，必须先拿到解压/解密
  后的导入段。

### 仍然未做的（不要误读为已完成）

- **段表结构**：真实样本上仍未解析出来（`u16@8/10/12` 观测到随文件变化，
  语义未定，本模块只记录不解释）；
- **编译时间戳**：前 32 字节内没找到可信时间字段；
- **opcode 真名**：仍是 0 条；
- **真实加密方案**：仍未做（EX4/EX5 的体部不是明文，但具体方案未定）；
- **反编译**：不做。

### 验证

- `mql_header` 自检 24 项；`mql` 聚合层自检 31 项；8 个专科模块自检不变
- 真实样本：178/178 识别正确，risk 分布 178×low
- `selftest_new.py` 与 `selftest_all.py` 全量纳入新模块后仍 0 失败

### 说明

178 个样本共约 71 MB，存放在仓库外的
`E:\ALL\AAAI\Works\RE\_ex4samples`（不随仓库分发，避免体积与许可问题）；
复现命令见该目录下的来源说明。

## [1.7.17] - 2026-11-28

### 新增：EX4 / EX5（MetaTrader 4/5 编译程序）取证

EX4 / EX5 是 MQL4 / MQL5 编译出的**自定义虚拟机字节码**，不是 x86 原生代码，
所以 capstone 那套反汇编路线对它无效。这 9 个模块按「识别 → 内容 → 代码 →
保护 → 结论」分层，聚合层 `mql` 串成一条流水线。

- **`mkit/mql_container.py`**（703 行，自检 36 项）—— 容器识别与结构
  - `probe()` 返回 `ex4` / `ex5` / `mql` / `None`；`analyze()` 给
    kind/version/build/编译时间/段表/代码·字符串·导入·资源段定位/加密标志
  - **头部与段表偏移是「ESK-L0」自建模型，非真实格式**；`HEADER_MAGICS`
    用的是常见说法里的 `EX4\0` / `EX5\0`，未与样本核对
- **`mkit/mql_entropy.py`**（335 行，8 项）—— 香农熵 + 分块高熵占比 +
  加壳·加密的统计倾向；阈值（7.5 / 7.0 / 60% / 30%）**全是经验值未标定**
- **`mkit/mql_strings.py`**（约 492~619 行，7 项）—— ASCII + UTF-16LE 双相位
  扫描，去重保序；`classify()` 归 8 桶：url/domain/ip/email/symbol/messenger/
  account/path；UTF-16 有「强信号 + 弱边裁剪 + ASCII 误读过滤」
- **`mkit/mql_imports.py`**（384 行，11 项）—— 长度前缀表解析（u32/u16 可配）+
  35 个 MQL 内置 API 名表 + 危险分级（risk 0~3，`WebRequest`/`URLDownloadToFile`/
  `LoadLibrary`/`DllCall` 等记 3）；**清单来自公开文档而非样本，别名/封装名会漏标**
- **`mkit/mql_bytecode.py`**（365 行，47 项）—— 代码段切分与指令流导出；
  `split()` 每条给 offset/opcode/operands/width/known；未知 opcode 按
  `unknown_width` 前进，不死循环、不越界；**宽度表是栈式 VM 占位假设**
- **`mkit/mql_opcodes.py`**（311 行，8 项）—— opcode 名字表。
  **真名条目 0 条**：MQL 字节码编号没有官方文档，网上流传的表互相矛盾且基本是
  把语言层 `OP_*` 常量猜成字节码，够不上出处，因此一条没登；只有 `0x00~0x0F`
  十六个 `op_0xNN` 占位（confidence 全 low），其余 240 个 `"unknown"`。
  `coverage()` 里显式给 `authoritative: False`
- **`mkit/mql_crypt.py`**（669 行，8 项）—— 加密判定（整体/分块熵 + 明文特征 +
  头部标志）+ **仅 XOR / RC4（需密钥）**；RC4 过公开向量
  `BBF316E8D940AF0AD3`。**真实 EX4/EX5 加密方案（AES/RSA/字节码重排/授权绑定）
  一条都没做**——无资料、无样本，不写猜测式实现
- **`mkit/mql_report.py`**（520 行，8 项）—— 汇总成
  verdict / facts / iocs / risk / limits / text；风险评分权重 +3/+2/+2/+1/+1、
  阈值 5/2 均标注为经验值；**`limits` 强制汇总各节局限，报告自带免责**
- **`mkit/mql.py`**（聚合层，自检 24 项）—— `examine()` 依次调 7 个专科模块，
  结果喂给 `mql_report.build()`；**单节抛异常只记 `errors` 与 `limits`，
  其余节照跑**（自检里有注入故障验证）；`verdict()` / `to_json()` / `describe()`

### 诚实边界（这批最重要的一段，请勿拔高）

1. **本仓库没有任何真实 EX4/EX5 样本。** 全部结论来自「自建模型 + 合成数据自检
   + 公开资料整理的表与阈值」。
2. **不反编译、不还原 MQL 源码。** 那需要真实的 opcode 表与样本，两样都没有；
   `mql_opcodes` 真名为 0，`mql_bytecode` 只能保证「切分确定、可重复、不越界」，
   **不能声称与真实 VM 指令边界一致**。
3. **不解密真实加密 EA。** 只支持「已知密钥的 XOR/RC4」，`try_decrypt` 的
   `ok=True` 仅表示按给定算法算完，不代表「解开了」。
4. **`mql_container` 对真实文件预期只稳定给出 kind 与 size**，其余字段多为
   None——因为段表偏移是工作假设。
5. FEATURES 里这一项标 `[~]`（已实现未实测）：能力在，但没有真实样本验证过。

### 验证

- 8 个专科模块 + 聚合层，各自 `__main__` 自检全部 exit 0（连跑两次），
  合计 36+8+7+11+47+8+8+8+24 项断言
- `selftest_all.py` 全模块自检纳入新模块后仍需 0 失败

## [1.7.16] - 2026-11-27

### 新增 / 重写

- **`mkit/autodetect.py`**（新增，1067 行）—— 镜像自动识别入口
  - 内置特征表探测 **50+ 格式**（镜像容器 / 文件系统 / 归档 / 固件 / 模型文件），
    按 confidence 分 high / medium / low 三级
  - **只探测不解析**：探测函数自己读字节判断，不 import 重模块（自检断言
    `sys.modules` 里不出现 `mkit.ntfs` 等，除非调用了 `open_any()`）
  - 歧义魔数如实降级：`zip` 与 docx/apk 同魔数 → 标 `medium` 并在 note 里说明
  - `open_any()` 用 `importlib` 动态打开识别到的模块；失败时抛出**带原因**的异常，
    不静默返回 None
  - `describe()` 容错总入口，对空 / 全零 / 过短 / 全 0xFF / 随机都不抛
  - 自检全部通过

- **`mkit/timeline.py`**（**重写**，1454 → 1817 行，自检 **92 条断言**）

  这是**替换**了 v1.5.0 引入的那一版，旧版仍可从 git 取回
  （`git checkout 72ffc8c -- mkit/timeline.py`）。两版自检都 exit 0，
  新版是 API 超集，多出：`from_cocoa` / `from_chrome` / `TimelineEvent` /
  `describe` / `merge` / `bursts` / `to_json` / `filter` / `gaps` /
  `to_filetime` / `to_unix` / `extend_raw` / `notes()` 通道。

  核心价值在**时间语义**，不是排序：
  - 七种纪元换算，全部返回 tz-aware UTC 或 `None`：
    FILETIME（1601 起 100ns）、Unix（s/ms/us/ns）、HFS（**1904** 起秒）、
    Cocoa（2001 起秒）、Chrome/WebKit（1601 起**微秒**）、ISO 字符串、FAT（1980 基准，
    秒字段 2 秒粒度，位域 `date<<16|time`）
  - **FAT / HFS 的本地时间没有时区**：这是取证最容易错的地方。不给 `fat_tz` 就按
    UTC 处理，并且**每条事件的 `tz_note` 写明**「FAT 本地时间按 UTC 处理（未指定
    时区）」；给了时区则写「本地时间按 UTC+08:00 解释」。**绝不静默纠正**
  - 边界校验：负数 / 溢出 / 明显不可能的年份 → 返回 `None` 并记 note，不抛
  - 明确不做：缺失时间推断/插值（取证上等于造假）；流式外部排序（全内存，百万级
    以内，更大请分片后 `merge()`）；内置历史时区库（零依赖，靠系统 tzdata）
  - 已知硬限制写进自检断言：FILETIME 的 100ns 低位会被 Python `datetime`
    （微秒精度）截断，本模块**不静默补偿**，原值完整留在 `Event["raw_time"]`

### 与 LovelyCarve 对照后补的两块

本轮新增/重写的这两项，正是对照 LovelyCarve 最新版（AGPL-3.0，Rust + Tauri 桌面端）
之后确认 ESK 明显偏弱的环节：

- LovelyCarve 的时间线**自承「文件时间线目前只投影修改时间」**；ESK 这一版把
  created / modified / accessed / changed 四类与七种纪元都覆盖了，且对无时区的
  本地时间明确标注
- LovelyCarve 有统一的格式识别（Google Magika 等）；ESK 此前没有统一入口，
  拿到未知镜像只能靠人猜模块名

## [1.7.15] - 2026-11-17

### 文档：给剩余未完成项标注失败性质

表里还留着 `[~]` 的 7 项，性质并不相同，此前描述混在一起，看的人分不清哪些是
等样本、哪些是等规范、哪些是永远不会做的。现在逐项标上四类之一：

| 分类 | 项 |
|---|---|
| **【缺真实样本】** | FAT12 / FAT32 与真实卷（代码路径已完备，只差真实镜像对照） |
| **【格式未公开】** | DiskGenius PMFX、雷电模拟器 LDBK、小米 HDR1（只做到魔数识别） |
| **【加密算法未公开】** | AD1 的 ADCRYPT、Buffalo 的 ENC（私有方案，无公开算法） |
| **【密码学无解】** | BitLocker 的 TPM 解封（VMK 由 SRK 之下的 storage key 封装，SRK 私钥由芯片 Storage Primary Seed 派生且永不出芯片） |

FEATURES.md 里新增「八点五、剩余未完成项的性质分类」小节说明这个分类，并点明
**「【密码学无解】那项不该再有人试着补它」**、**「【缺真实样本】那项随时可以推进」**。

这不是文字游戏：之前那 7 行读起来像是「都还差点东西、都在同一个待办池里」，
实际上其中 1 项随时可做、2 项要等别人公布算法、1 项永远做不了。把性质分清，
比虚报覆盖率有用。

### 说明

本轮**没有改任何代码**，只改文档标注。剩余 `[ ]` 仍只有图例本身与「插件系统
（LPP v2）」——后者原本就标 `[-]` 不做。

## [1.7.14] - 2026-11-17

### 新增

- **`mkit/vhdx.py`** —— VHD 与 VHDX 虚拟磁盘的只读解析（自检 14 项）

  **VHD（页脚驱动，大端）**
  - 双页脚副本探测（文件末尾 / 偏移 0 / 末尾-1024 / -1536 / 512 全试），
    优先取 `checksum` 有效的那份，另一份作备份
  - 512 字节页脚全字段；checksum 按 `(~sum) & 0xFFFFFFFF` 自证
  - `cxsparse` 1024 字节头（含自身 checksum、`max_table_entries`、
    `block_size`、`parent_unique_id` / `parent_timestamp` /
    `parent_unicode_name`、`parent_locators` 平台码）
  - BAT 为大端 u32，值是扇区号（×512）；块布局 = **512 字节位图 + block_size 数据**
  - `fixed(2) / dynamic(3) / differencing(4)` 三种盘型全通；`read()` 对未分配块
    与位图未置位的扇区补零；`allocated_ranges()` 只报已分配

  **VHDX（小端）**
  - `vhdxfile` 标识 + creator（UTF-16LE）
  - **双头**（64KB / 128KB）各 4KB，CRC-32C 覆盖整段（校验字段置 0 后计算）；
    取 CRC 通过者中 sequence 较大的；单份损坏回退另一份；两份都坏则降级但
    报 `header_crc_ok=False` 并逐份记录
  - **双区域表**（192KB / 256KB，64KB CRC）同策略，能认出 `BAT` 与 `Metadata`
  - 元数据区 6 个 item：File Parameters（block_size、flags → HasParent）、
    Virtual Disk Size、Virtual Disk ID、Logical / Physical Sector Size、
    Parent Locator（只报长度与类型）
  - BAT 为 u64，位域 `state[0:3) / FileOffsetMB[3:20) / LengthMB[20:45)`；
    `chunk_ratio = block_size / logical_sector_size`，
    `bat_entry(block) = chunk*(1+chunk_ratio) + 1 + idx`（`+1` 跳过扇区位图块）
  - `read()` 按逻辑扇区查 chunk 位图；`ZERO` / `UNMAPPED` / `NOT_PRESENT`
    与位图未置位一律补零
  - `crc32c(b"123456789") == 0xE3069283`（标准校验值）在自检里被钉住

### 与任务书的差异（以规范/qemu 为准，如实记录）

1. **VHD 位图位序是 MSB-first**（第 0 扇区 = 首字节 bit7），与 qemu `vpc.c` 的
   `1<<(7-(sector&7))` 一致；任务书写的「bit0」是简化。已收敛到
   `_bitmap_get()` 单点 + 模块常量 `BITMAP_MSB_FIRST`，置 False 即切 LSB-first
2. **VHD 的 `parent_unicode_name` 按 UTF-16BE 解码**（规范与 qemu 都是 BE），
   任务书第 14 项写的是 LE；自检按 BE 往返验证中文名无损
3. CRC-32C **没有复用** `mkit/filevault2.py` 那份：那个是 PV 头的弱变体
   （`crc32c(b"123456789") == 0x1CF96D7C`，还需再取反才是标准值），
   所以本模块自带表驱动实现（`CRC32C_IMPL='builtin._crc32c_local'`），
   导入失败路径天然覆盖
4. 固定 VHD 的 `block_size` 用约定值 0x20000（页脚里没有这个字段）
5. VHDX 的 state 7 `PARTIALLY_PRESENT` 任务书未列，已补进名字表；
   `length_mb = 0`（小块）时 `allocated_ranges()` 回退用 block_size

### 未实现（docstring 已写明）

- **差分盘 / 父盘链只解析不合并**：`parent()` 只报告父盘的 unique_id、
  timestamp、名字与 locator，**不打开父盘**；父盘覆盖区读出来是零。
  返回里显式带 `merged: False`
- **不做 VHDX log 重放**（只用 `log_guid/log_version/log_length/log_offset`
  报告位置，不应用日志、不做一致性修复）
- 不写入、不修复、不重建 BAT、不处理 `saved_state` 的实质语义
- VHDX 读路径按逻辑扇区粒度（正确但非最快），未加块级缓冲；只做取证解析
- **VHDX 位图覆盖模型按任务书实现**（位图按「块内扇区号」索引、大小
  `ceil(chunk_ratio/8)` 取整到逻辑扇区），与 MS-VHDX 原文对 chunk 覆盖范围的
  表述有差异；该模型封装在 `_chunk_bitmap()` / `_logical_sector()` 两处，
  若要改成「位图覆盖整个 chunk」只需动这两处

### 验证

- `vhdx` 自检 14 项连跑两次 exit 0；`crc32c(b"123456789")` 与标准值
  `0xE3069283` 精确匹配
- `selftest_all.py` 全模块自检失败数回到 0
- 只在合成镜像上验证，没有真实 VHD/VHDX 样本可比对

## [1.7.13] - 2026-11-17

### 新增

- **`selftest_all.py`**（项目根目录）—— 全模块自检入口

  之前 `selftest_new.py` 是**项目级功能自检**（内联断言 + 只对 `vdisk`/`luks`
  起子进程），并不覆盖全部模块；而 ESK 的约定是「每个模块自带合成镜像自检」，
  所以缺一个能一次跑遍所有模块的入口。补上。

  按证据分四类，不猜：
  - `PASS` —— 直接 `python mkit/x.py` 就 exit 0
  - `PASS(-m)` —— 直接跑报 `attempted relative import`（模块用了包内相对导入），
    改 `python -m mkit.x` 就 exit 0。**这不是缺陷**，只说明需要包上下文
  - `SKIP(CLI)` —— 退出码 2 且输出里有 usage / 用法 / required / argument，
    说明它是 argparse 命令行工具、缺参数属正常
  - `FAIL` —— 以上都不成立的失败；有 FAIL 时脚本 exit 1

  支持 `-q` 只看汇总，以及只跑指定模块（`python selftest_all.py xfs ocfs2`）。

### 首跑结果（78 个模块，用时 20.9s，失败 0）

```
 直接通过        : 68
 需 -m 才能跑    : 8   appdata, image, iosart, mail, mobile, sysconf, volume, wallet
 跳过的命令行工具: 2   regf, revkit
 失败            : 0
```

那 8 个模块用的是包内相对导入（`from .mobile import ...`），其余 70 个都带
`try: from .x import ... / except ImportError: sys.path.insert(...)` 的回退，
所以只有它们不能直接当脚本跑。这是**写法不一致**，不是功能缺陷，已在输出里
明确说明「改 `python -m mkit.x` 即可」。

### 说明

`selftest_all.py` 与 `selftest_new.py` 分工不同：后者验的是跨模块功能
（CLI / 导出 / 哈希 / 搜索等内联断言），前者验的是每个模块自己的
`__main__` 自检。两者都要跑。

## [1.7.12] - 2026-11-17

### 补测

- **`mkit/squashfs_v123.py`** —— 自检从 12 项扩到 **14 项**，补的都是之前没覆盖的路径：
  - v3 的 **ldir(type 8) / lreg(type 9)** 扩展 inode（`file_size:27 + offset:13`
    跨字节、`i_count`、64 位 file_size 的内容比对）
  - **zlib 压缩的 metadata 表**（inode 表 + 目录表整体压缩），以及它与
    `CHECK_DATA` 的组合
  - 另外把 v3 的用例补全：两个满块 + fragment 尾块 + symlink + 恰好整块
    （无 fragment）+ 0 长度文件
  - v2 用例补上 `limit` 截断与 fragment 尾块
  - 端序证据加强：除「`u32@51` 大端 4096 / 小端 0x100000 不等」外，
    再验两条回退路径——`@51` 清零要回落到 `u16@32`，64 位地址字段清零要回落到
    `*_2@32`，两者都必须仍能读
  - `lookup_path` 补测 `/`、空串、尾斜杠、不存在、穿过普通文件；
    `readlink` 对普通文件要报错
  - 三种 `sub` 形态（bytes / 路径字符串 / 文件对象 / memoryview）各跑一次真实读取
  - metadata 流跨块：目录数据 > 8K（1201 项）连续跨块读取

### 验证方式说明（重要）

本机 `mksquashfs` 只产 v4，**无法本地生成 v1/v2/v3 真样本**。因此本模块的验证
方式是「严格按 squashfs-tools 3.2 的 `squashfs_fs.h` 布局自建 writer ↔ parser
互证」+ 端序/位序/跨块/畸形输入证据，**不是真样本对照**。拿到 squashfs-tools
3.x 产物后建议重点冒烟两处：v1 的目录数据（该处结构是推断）与 v2 的 fragment
尾块。

### 推断项（docstring 已标注）

1. v1 的目录数据按 v2 结构解析（v1 没有独立的目录项结构文档，用合成镜像验证
   自洽，未与真实 v1 镜像互证）
2. v1 ipc 的 `type:4 | offset:4` 只保留在 `raw`，不单独暴露字段
3. uid/guid 取 inode 内联位域，`uid_start/guid_start` 与 lookup_table 只报告不解析
4. v2/v1 的 `inode_number` 报 0（v2 base 无该字段、目录项也无相对号）属结构缺失
5. 目录项的 3 位 `type` 只作交叉参考，条目分类以 inode 的 `inode_type` 为准

## [1.7.11] - 2026-11-17

### 新增

- **`mkit/squashfs_v123.py`** —— SquashFS **v1 / v2 / v3** 只读解析（v4 仍由
  `mkit/squashfs.py` 负责，`probe()` 对 v4 明确返回 False，不抢）
  - 超级块 **119 字节、大端**，逐字段解析；64 位表起始偏移与 32 位 `_2` 字段
    互为回退（哪边自洽用哪边），`info()` 里注明取值来源
  - **位域按 MSB-first**取（`_bits()`），v1/v2/v3 三套 inode 头分别处理：
    v3 base 12 B、v2 base 4 B（无 mtime / 无 inode_number）、v1 base 3 B
    （uid/guid 各 4 位）
  - 覆盖 dir / ldir / reg / lreg / symlink / dev / ipc 全部 inode 类型
  - 目录：v3 `dir_header`(9 B) + `dir_entry`(5 B，inode_number 为 16 位相对值)、
    v2 `dir_header_2`(4 B) + `dir_entry_2`(3 B)；**v1 的目录结构按 v2 处理
    （推断，docstring 已注明）**
  - metadata 块按 u16 头（bit15 = 未压缩）解压；`SQUASHFS_CHECK_DATA` 置位时
    多跳 1 字节 check
  - 块表 u16（bit15 = 未压缩）拼装文件内容；支持 fragment 尾部
  - 自检 12 项

- **`mkit/tpmseal.py`** —— BitLocker TPM 相关**结构解析**（只判定，不解封）
  - PCR 选择 `TPML_PCR_SELECTION`：多算法、跨字节位图（如 PCR 0/7/11/17）
  - `TPM2B_PUBLIC`：RSA（keyBits/exponent，0 归一为 65537）与 ECC
    （curveID → NIST P256/P384/P521）
  - `TPM2B_PRIVATE`：integrity 的 TPM2B 长度与尾部残留
  - BitLocker 保护者类型 5 种（恢复密码 / TPM / 启动密钥 / 明文密钥 /
    用户密码 / 用户证书）
  - `can_unlock_offline()`：恢复密码 / 启动密钥 / 明文密钥 → True；
    TPM / 用户密码 / 证书 → False 并写清理由
  - 自检 11 项

### 明确不做（docstring 与自检都钉死了这条边界）

- **`tpmseal` 不解封**：TPM 解封需要芯片内部的 SRK / storage key，离线无解。
  本模块只把保护者链与 PCR 策略解析出来，让取证人员判断「这台机器的卷能不能用
  现有材料解开」，并**明确报告不能**。自检里断言模块内不存在任何解封入口。
- `squashfs_v123`：v1 的目录结构是推断（v1 太老、公开资料没有目录层定义）；
  只支持 gzip(zlib) 与未压缩，其它压缩算法抛 `NotImplementedError`。

### 验证

- `squashfs_v123` 自检 12 项、`tpmseal` 自检 11 项，各连跑两次均 exit 0
- 均只在合成镜像上验证，没有真实固件 / 真实 BitLocker 卷可比对

## [1.7.10] - 2026-11-17

fix(v1.7.10): 修通 DDF 布局名到条带几何的接缝

修掉一个真实缺陷：`raidmeta` 按 mdadm 的 layout_ddf2md 产出布局名，但这些名字
里有一半喂不进 `raid.py`，两半功能接不上。

实测（修复前）：
    lvl0  stripe                 -> RaidError: 未知条带布局 'stripe'
    lvl4  fixed-parity           -> RaidError: 未知条带布局 'fixed-parity'
    lvl6  rotating-n-restart     -> RaidError: 未知条带布局 'rotating-n-restart'
    lvl6  rotating-zero-restart  -> RaidError: 未知条带布局 'rotating-zero-restart'
    lvl6  rotating-n-continue    -> RaidError: 未知条带布局 'rotating-n-continue'
即 11 种 DDF 布局里有 5 种通道是断的——DDF 元数据能解析出来，却没法拿去重组。

修法：在 raid._LAYOUT_ALIASES 里补上这五个映射
    stripe                -> flat        （RAID0 无奇偶校验）
    fixed-parity          -> fixed       （RAID4 固定末位校验）
    rotating-n-restart    -> left-asym   （RAID6 左非对称）
    rotating-zero-restart -> right-asym  （RAID6 右非对称）
    rotating-n-continue   -> left        （RAID6 左对称）

并在 raid 自检里加一组永久断言：把 raidmeta 产出的 11 个布局名逐个过 _canon，
断言归一到名字都属于该级别的可选布局，防止以后再漂。

验证：raid 自检（现 12 组）连跑两次 exit 0，输出
「raidmeta 的 11 个 DDF 布局名全部能归一到合法条带布局」；raidmeta 自检仍 exit 0。

## [1.7.9] - 2026-11-17

### 新增 / 升级

- **`mkit/xfs_bmap.py`**（新增）—— XFS bmap b-tree 独立解析器
  - `decode_bmbt_rec` / `encode_bmbt_rec`：`xfs_bmbt_rec` 的位域编解码。
    **state 是 bit63 单比特**、startoff 是 bit9..62 共 **54 位**、
    startblock 52 位、blockcount 21 位
  - `read_bmap(reader, fork, blocksize, inode_size, core, forkoff=0)`：
    内联根 `xfs_bmdr_block` → 外部 `BMAP`(头 24 B) / `BMA3`(头 72 B) 块，
    多级下钻、visited 集合防环、深度上限、ptr 越界检查
  - **fork_len 的两种解释都当候选**：A = `(forkoff<<3) - core`（真实内核
    `XFS_DFORK_DSIZE` 语义）、B = `forkoff<<3`；先按
    `4 <= fork_len <= len(fork)` 过滤，再对每个候选跑**整棵树**，
    只有根与沿途所有子块的 magic / level / numrecs 全自洽才命中
  - 空 fork（`b""` / None / 全零）返回 `[]`，结构损坏才抛 `XfsBmapError`
  - 自检 12 项

- **`mkit/xfs.py`**（升级）—— 补上 **b-tree 格式 inode**（`di_format == 3`）
  - `inode()` 的 BTREE 分支不再抛 `NotImplementedError`，改为调
    `xfs_bmap.read_bmap` 展开成与 extent 相同的四元组
  - `read_file()` / `listdir()` 同时接受 EXTENTS 与 BTREE：按 startoff 排序后
    拼接；b-tree 目录的叶子记录指向目录数据块，逐块按 magic 判类型
  - 新增 **dir2 目录块解析**（`XD2B`/`XDB3` 块格式 + `XD2D`/`XDD3` 数据块）：
    数据项是 `u64 inumber + u8 namelen + name + u8 ftype`，按 8 字节对齐；
    空闲区以 freetag `0xFFFF` 开头。dir3 数据区起点有 64/56/48/16 几种可能，
    **不写死**，用「走完刚好到块尾」自校验挑
  - **修掉两处位域/偏移错误**：
    1. 时间戳原来读 24/32/40，把 v2 的 `di_pad` / v3 的 `di_big_nextents`
       当成了 atime；正确是 **32/40/48**
    2. `xfs_bmbt_rec` 原来按「2 位 state + 53 位 startoff」解，位宽错；
       改由 `decode_bmbt_rec` 统一处理（单比特 state + 54 位 startoff）
    3. v3 的 `nextents` 是 64 位：低 32 位在 `di_nextents@76`，
       高 32 位在 `di_big_nextents@24`
  - 自检扩充：b-tree 文件（内联根 level=1 → 外部叶块 2 条记录 → 4196 B
    逐字节比对）、b-tree 目录（叶块 → dir2 数据块，列出 2 项）、
    `bmbt_rec` 位域手算对拍 + 编解码互逆、时间戳偏移

### 未实现（docstring 已写明）

- **attr fork**（只按 `di_forkoff` 截断 data fork 长度，不解析属性 fork）
- **rmap / 其它 btree 类型**（只覆盖 bmap）
- **BMA3 的 crc / owner / uuid 不校验**，只按头部长度跳过
- keys 不做二分（按 numrecs 线性遍历 ptr，等价且 keys 全零也能解）
- 实时设备（realtime）、log 回放、写操作

### 验证

- `xfs_bmap` 自检 12 项、`xfs` 自检（含新增 b-tree 用例）各连跑两次均 exit 0
- 只在合成镜像上验证，没有真实 XFS 镜像可比对

## [1.7.8] - 2026-11-17

### 新增

- **`mkit/realm.py`** —— Realm 数据库只读浏览
  - 按文件标识定位，解析表、列与行；`tables()` / `schema()` / `rows()` / `find()`
  - 叶子判据按「`ref >= 32` 且节点可解析」收紧，避免把 inner 节点的 depth 字段
    误当成子引用；另加多级 inner node 的用例
  - **未能确认的布局一律抛 `NotImplementedError` 并说明卡在哪**，不返回空列表
    假装成功

- **`mkit/minifs.py`** —— VxWorks MiniFS（TP-Link / Mercusys 路由器固件的私有
  只读容器文件系统）
  - **查证结论：它既不是 Minix，也不是 UEFI EDK II**。另外反证了「MINIFS 是
    MINIX 3 的 minixfs 别名」这个假设：MINIX 3 的 `minix/fs/Makefile` 里只有
    `mfs`，没有 `minixfs/` 目录；而 Minix V1/V2/V3 早已由 `classicfs` 覆盖
  - **「v3」这个版本号在任何公开资料里都无法证实**。ARES 2024 那篇逆向论文里
    作者自己写的是「Hypothetically, one of the fields may contain the file
    system version」——他们也没识别出版本字段。所以本模块**不按版本号分支，
    而是按结构判别两套共存布局**
  - 变体 A（老布局）：`magic[16] + flag`，其后每项 **88 字节**
    `{size u32, offset u32（大端，相对首块）, name[80]}`，一块一文件
  - 变体 B（新布局）：**32 字节固定头**（`0x14` 文件数、`0x1C` 名表长度，
    `0x10`/`0x18` 用途未明，照实记录）+ ToN 名表 + **20 字节**文件表
    （`path_off/name_off/chunk_no/part_off/size`）+ **12 字节**块表
    （`chunk_off/chunk_size/decompressed_size`），**支持一块多文件切片**
  - 大小端自动判别（两变体各按结构自洽性打分，B 另要求表内 ≥90% 项合法）
  - LZMA-alone，配置字 **`0x5A000080`**（老）与 **`0x5D000080`**（新）都吃；
    兼容「未压缩长度 = 0xFFFFFFFF」与流被截断（保留已解出部分）；块表
    `decompressed_size` 与实际不符时记 notes
  - 变体 A 的块边界**不裸匹配 4 字节配置字**，而是校验 13 字节 LZMA-alone 头
    （`prop <= 224`、字典大小为 2^n 或 3·2^n、长度字段合法）再定界，避免在压缩
    流内部误命中
  - 魔数定位做整卷扫描、不假定对齐
  - 自检 47 项

### 未实现（docstring 已写明）

- `realm`：未能确认的布局抛 `NotImplementedError`；不做写入
- `minifs`：写操作（格式本身只读）；厂商若把块换成非 LZMA-alone（AES/zlib），
  公开资料只到「疑似加密」这句猜测、没有算法，**抛 `MinifsError` 并记 notes，
  不猜**；变体 B 名表若非明文，按 utf-8/replace 硬解并 warning，不实现厂商
  私有名字解密；硬链接/符号链接/权限/属主/时间戳——**格式里没有这些字段**
- `minifs` 变体 A 没有 `decompressed_size` 字段，故不对 A 做块表长度校验

### FEATURES 标注调整

`MINIFS v3` 这一行**拆成两行并去掉未经证实的「v3」**，改为按变体 A / B 分别标注，
免得继续传播一个查不到出处的版本号。

### 验证

- `realm` 全部自检通过、`minifs` 47 项通过，各连跑两次均为 0
- 均只在合成镜像上验证；`minifs` 的两套布局来自公开逆向资料，但没有真实固件
  样本可比对

## [1.7.7] - 2026-11-17

### 新增

- **`mkit/partrecover.py`** —— MBR / GPT 分区表解析、丢失分区恢复与分区表重建
  - **MBR**：0x1BE 起 4 个 16 字节分区项、签名 0x55AA；扩展分区
    （type 0x05 / 0x0F / 0x85）沿 **EBR 链**遍历，逻辑分区相对偏移正确累加
  - **GPT**：LBA1 的头（`EFI PART`）、分区项数组、**header CRC32 与 entries
    CRC32 双校验**、GUID 按 mixed-endian 格式化、分区名 UTF-16LE（中文无损）
  - 常见 MBR 类型与 GPT type GUID 的名字映射
  - **恢复**：`recover_partitions()` 依次试 MBR → GPT 主 → GPT 备份 →
    **1 MiB 步长特征扫描**（NTFS / FAT / exFAT / ext / XFS / HFS+ / HFSX / Btrfs），
    分区表被清零时靠特征把候选找回来
  - **重建**：`rebuild_table()` 生成可写回的分区表字节（MBR 512 字节 /
    GPT 头 + 项，CRC32 重算）；`verify_rebuild()` 把自己生成的表再解一遍
    与原布局比对，形成闭环自校验
  - 自检 45 项

### 设计说明与未实现（docstring 已写明）

- **扩展分区（EBR 链）只解析、不重建**：逻辑分区的 EBR 是链式结构，重建要对
  每一项单独写一个扇区；这里如实标注，不假装能重建。重建出的 MBR 会保留
  扩展分区容器项（type 0x0F），但里面的逻辑分区不会回来
- 全部按 **512 字节逻辑扇区**处理，**4K 原生扇区（512e / 4Kn）不处理**
- LVM / RAID 成员的自动识别与重组不在本模块（属 `mkit/vdisk.py` / `mkit/raid.py`）
- 不修改任何输入；`rebuild_table` 只返回字节，写回由调用方负责
- 特征扫描默认只扫前 256 MiB（`SCAN_MAX`），避免对整盘做线性遍历

### 验证

- `partrecover` 自检 45 项通过，连跑两次均为 0
- 只在合成镜像上验证；没有真实损坏分区表的磁盘样本可比对

## [1.7.6] - 2026-11-17

### 升级

- **`mkit/casebook.py`** —— 补上**卷快照**（此前只有文件索引落盘）
  - `Case.snapshot(label, note)`：把当前分析状态冻结成
    `snapshots/SNAP-0001/{meta.json, artifacts.jsonl}`。`meta.json` 记
    artifact 数、证据数、审计链长度与末尾哈希、以及 `artifacts.jsonl`
    自身的 sha256
  - `Case.snapshots()`：列出全部快照摘要，以磁盘上的 `meta.json` 为准
  - `Case.diff_snapshots(a, b)`：按 `evidence_id+path` 判等，返回
    `added` / `removed` / `changed` / `same_count`；`changed` 指同路径但
    sha256 / md5 / size 变了
  - `Case.restore_snapshot(id, replace=False)`：`replace=True` 清空重建，
    `replace=False` 只补快照里有、现在缺的条目，不删任何现有条目
  - `Case.verify_snapshot(id)`：重算 `artifacts.jsonl` 的 sha256 与
    `meta.json` 里记录的比对，并报告审计锚点是否已延伸（`audit_extended`）
  - 只读打开的案件上，`snapshot` 与 `restore_snapshot` 都抛 `CaseError`
  - 快照与恢复动作都进哈希链审计（`snapshot.create` / `snapshot.restore`）
  - 自检 11 项（原 10 项 + 卷快照一组），含「手工改快照文件一个字节 →
    `verify_snapshot` 必须报 ok=False」和「replace=False 只补不删」

### 设计说明

- 快照存的是**分析状态**（artifacts 索引与计数），不是证据镜像本身；
  证据完整性由 `manifest` / `verify_evidence` 负责，两件事分开
- `meta.json` 里同时记审计链长度与末尾哈希，所以「快照之后又发生了多少事」
  可以直接从 `verify_snapshot` 的 `audit_extended` 看出来
- 快照文件本身的完整性靠 sha256 自校验，**没有签名**——和审计链一样，
  整体重写依然能通过（哈希链/自校验的固有上限），这点在 docstring 里写明

## [1.7.5] - 2026-11-17

### 新增

- **`mkit/gguf.py`** —— GGUF（llama.cpp / ggml 模型文件）结构解析
  - 头部：magic `GGUF`（小端 u32 = 0x46554747）、version、tensor_count、
    metadata_kv_count
  - 元数据 KV：key 为 u64 长度 + UTF-8；值按 13 种类型解释（UINT8/INT8/
    UINT16/INT16/UINT32/INT32/FLOAT32/BOOL/STRING/ARRAY/UINT64/INT64/FLOAT64）。
    ARRAY 只展开到阈值（默认 1024），超过就只报元素类型与长度，
    避免把大词表全读进内存
  - tensor_info：name、n_dims、dims[]、type、offset（相对数据区起点）
  - `alignment` 取自 `general.alignment`，缺省 32；据此算出数据区起点
  - `read_tensor` 按偏移读**原始字节**，不做反量化
  - 常用 kv 便捷取值（架构、名字、分词器），取不到返回 None
  - 自检 43 项

### 与题述的差异 / 记下的坑

1. **张量类型与元数据值类型是两套编号**：张量的 `type` 是 `GGML_TYPE`
   （0=F32、1=F16、2=Q4_0 …），元数据的 `type` 是另一个枚举
   （0=UINT8、8=STRING、9=ARRAY …）。自检里一开始就是拿元数据表去查张量类型，
   于是 F32 被显示成 `UINT8`——这个错误是被自检抓出来的
2. **元数据之后的截断仍是合法文件**：构造时只解析头部与 tensor_info，不读张量
   数据，所以「元数据区之后被截断」的文件头部依然合法，只有真正去读张量时才
   报错。测试要分清这两种截断，别把合法头当坏文件

### 未实现（docstring 已写明）

- **反量化 / 张量数值还原**：本模块只给布局与原始字节，不给浮点数值。
  把 Q4_0 之类还原成 F32 需要 ggml 的量化表，本模块不做
- **`GGML_TYPE` 的完整 block 大小表**：只列出能在公开文档里逐一核对过的那一批
  （F32/F16/Q4_0/Q4_1/Q5_0/Q5_1/Q8_0/Q8_1/I8/I16/I32/I64/F64/BF16）。
  `Q2_K` 以上的 K-quant 与 IQ 系列**不在表内**，遇到时 `bytes` 与
  `block_size` 返回 `None` 并记 note，**不猜数值**
- 分片（`split.count` / 多文件）不合并，只按单文件解析
- 不校验 CRC（GGUF 本身没有校验字段）

### 验证

- `gguf` 自检 43 项通过，连跑两次均为 0
- 只在合成镜像上验证，没有真实 GGUF 模型文件可比对


## [1.7.4] - 2026-11-17

四个模块：经典 HFS 目录遍历、LUKS 解锁、Windows EFS、OCFS2。

### 新增 / 升级

- **`mkit/hfs.py`**（升级）—— 经典 HFS（HFS Standard）的 Catalog 遍历与文件读取
  - 此前 `Hfs.listdir` / `read_file` / `walk` 一律抛 `NotImplementedError`，
    只能读 MDB；现在补上 Catalog B 树解析
  - 分配块字节偏移 = `drAlBlSt × 512 + N × drAlBlkSiz`（注意只有基准乘 512，
    不是整个式子都乘——分配块通常远大于 512，写错会让各块互相重叠）
  - Catalog 定位：`drCTFlSize@0x92` / `drCTExtRec@0x96`（前 3 个 extent）
  - B 树：节点描述符 14 B（`fLink/bLink/kind/height/numRecords/reserved`），
    `nodeSize` 从头记录里的自洽值反推，记录偏移表在节点末尾
    `u16 at nodeSize-2*(i+1)`
  - Catalog 键 = `keyLength u8 + parentID u32 + Str31(32 B)`，键后按 2 字节对齐，
    记录体首字节是类型（1=cdrDirRec 2=cdrFilRec 3=cdrThdRec 4=cdrFThdRec）
  - **`cdrDirRec` 不含目录自身的 CNID**，目录身份由 `cdrThdRec` 承载，
    所以 `(parentID, name) → CNID` 必须反读一遍 thread 记录
  - `listdir` / `walk` / `lookup_path`（同时接受 `:` 与 `/`）/ `read_file`
    （数据叉与资源叉）/ `find` / `catalog_header`
  - 自检 48 项，含新增的合成 Catalog B 树（根 + 子目录 + 两个文件）
  - **未做**：超过 3 个 extent 的 Catalog 溢出部分不跟进（extents 溢出文件），
    会在 `self.notes` 里记一条；目录缓存块（T_DIRC）不解析（走哈希表等价）

- **`mkit/luks.py`**（升级）—— 从「只解头」到**口令解锁**
  - LUKS1：8 个键槽逐个尝试，`PBKDF2 → 用派生密钥解密键槽密钥材料
    （AES-XTS，tweak 基址 = `keyMaterialOffset`）→ AF_merge → mk_digest 校验`
  - LUKS2：解析 JSON 元数据，对 `pbkdf2` 类型的 keyslot 做同样的
    `解密 → AF_merge(4000 stripes) → digest 校验`；**Argon2 键槽抛
    `NotImplementedError`**
  - AFsplitter 的 `diffuse` 按 `H(be32(i) ‖ chunk)` 实现，与 cryptsetup
    `lib/luks1/af.c` 和 on-disk-format.pdf §2.4 的 `d0=0, dk=H(dk−1 XOR sk)` 一致
  - 新增 `decrypt_sector` / `encrypt_sector` / `read_decrypted`；
    **`read_decrypted` 必须整扇区解密后再切片**——XTS 逐 16 B 块依赖，
    截断密文会毁掉末块
  - 自检 10 段，含 NIST CAVP 的 XTS 已知答案向量
  - **未做**：Argon2 keyslot、非 AES 密码（serpent/twofish）、`lrw-benbi`/`benbi`、
    非 `luks1` 的 AF 类型、非 `pbkdf2` 的摘要；**没有真实 cryptsetup 生成的
    LUKS 镜像做回归**，验证依赖合成镜像 + 官方向量 + 源码/规范一致性

- **`mkit/efs.py`**（新增）—— Windows EFS `$EFS` 属性取证解析
  - 头部真实字段是 `length / state / version / crypto_api_version`，
    共 0x4C 字节；`0x08` 是 EFS 版本（通常 2），`0x0C` 是 CryptoAPI 版本。
    **没有 `type` / `data_len` 字段**——按 ntfs-3g `layout.h` 核对
  - `EFS_DF_ARRAY_HEADER` 4 B、`EFS_DF_HEADER` 0x14、
    `EFS_DF_CREDENTIAL_HEADER` 0x1C、`EFS_DF_CERTIFICATE_THUMBPRINT_HEADER` 0x14；
    `length ≤ 0x54 或 > 0x40000` 判为非法（ntfs.sys 的 BSOD 边界）
  - 凭据解析出 SID、用户名（UTF-16LE，含中文）、容器名、提供者名、
    证书指纹、公钥 blob 长度与 DER 前缀 OID
  - `decrypt_with_fek()` 支持 CBC/ECB/CFB128 往返；**`decrypt_file()` 直接抛
    `NotImplementedError`**——FEK 由用户 X.509 公钥 RSA 加密，没有私钥
    （PFX / 证书+私钥 / 域恢复代理私钥）就解不出，不做 RSA 解密、
    不做私钥恢复、不解析 X.509 内部
  - 自检 55 项；200 组随机数据 0 假阳性
  - **未做**：NTFS 集成（只接受**已是 `$EFS` 属性内容**的字节，ADS 定位属
    `mkit/ntfs.py`）；EFS 数据层的 IV 是否前置、是否带填充也未经查证，
    所以 IV/填充做成显式参数，不猜

- **`mkit/ocfs2.py`**（新增）—— OCFS2 只读解析
  - 超级块位于块 0，签名 `"OCFSV2  "`（8 字节、两个尾随空格），
    也接受 `"OCFSV2\0\0"`；候选偏移 0 / 1024 / 2048 / 4096 / 8192
    （`OCFS2_SUPER_BLOCK_BLKNO = 2` 以**块**为单位）
  - 超级块字段：版本、块大小位、簇大小位、max_slots、label（含中文）、uuid、
    root_blkno、system_dir_blkno、feature 位
  - 链列表：`cl_count` / `cl_next_free_rec` / `cl_recs[]`，组描述符
    `"GROUP01"` 的 `bg_blkno` / `bg_parent_dinode` / `bg_next_group` / 位图偏移；
    **位图不逐位解析**
  - inode：extent 列表（内联）与 extent 块树（`"EXBLK01"`）递归下钻；
    空指针与越界一律抛 `Ocfs2Error`
  - 目录：线性目录可遍历；**索引目录（`OCFS2_INDEXED_DIR_FL`）抛
    `NotImplementedError`**
  - 自检 50 项
  - **一个容易踩的坑（已修）**：OCFS2 的签名都是 `char sig[8]`，磁盘上第 8
    字节是 NUL。常量若只写 7 字节，会出现两个连锁问题——
    (a) 读端拿 8 字节切片去比 7 字节常量永远不等；
    (b) 构建端 `b[0:8] = SIG_xxx` 只写 7 字节，**bytearray 的切片赋值会把
    缓冲区缩短 1 字节**，导致之后所有字段偏移整体错位
  - **未做**：索引目录、位图的逐位解析（只报偏移）、多槽位组描述符的位图校验

### 验证

- `hfs` 自检 48 项、`luks` 通过、`efs` 55 项、`ocfs2` 50 项，各自连跑两次均为 0
- 四个模块都只在合成镜像上验证，没有对应的真实镜像可比对，各 docstring 已逐条标注


## [1.7.3] - 2026-11-16

### 新增

- **`mkit/bcachefs.py`** —— bcachefs 只读解析
  - 超级块位于偏移 0x1000（`BCH_SB_SECTOR = 8`，512 B 扇区）
  - 逐字段解析 `struct bch_sb`：csum(16) / version(16) / version_min(18) /
    pad(20) / **magic uuid(24)** / uuid(40) / user_uuid(56) / label[32](72) /
    offset(104) / seq(112) / block_size(120) / dev_idx(122) /
    nr_devices(123) / u64s(124) / time_base_lo(128) / time_base_hi(136) /
    time_precision(140) / flags[7](144) / write_time(200) /
    features[2](208) / compat[2](224) / layout(240, 512 B)，
    字段链从 **752** 起
  - 版本按 `BCH_VERSION = (major << 10) | minor` 反解；块大小是 512 B 扇区数，
    故 `block_size = 值 << 9`
  - 字段链按 `u32 u64s + u32 type` 步进，`u64s == 0` 结束，越界即抛；
    解析 16 种字段类型名
  - 成员：`members_v2` 优先、按 `member_bytes` 精确切分；`members_v1` 按 56 B，
    整除时回落 296 B；`struct bch_member` 296 B 逐字段；桶字节 =
    `bucket_size << 9`
  - journal：桶号取自 `journal`(type 0) 或 `journal_v2`(type 9) 的区间展开；
    jset magic = `le64(sb.uuid) ^ 0x245235c1a3625032`（也接受大端变体）；
    桶内按 `56 + u64s*8` 步进，magic 不符即停桶并记 warning
  - 自检 78 项

### 未实现（docstring 已写明，且 `info()` 里 `btree_available=False`）

- **btree 完全未实现**：`listdir()` / `read_file()` / `walk()` 一律抛
  `NotImplementedError`，因此**本模块不能列目录、不能读文件**，只到超级块、
  字段链、成员与 journal 头这一层。不返回空列表假装成功
- **jset 的 csum 未校验**（crc32c 与 chacha 变体都没实现），只如实上报
  `csum_type` 与原始值
- **加密 jset / entry 层解析 / journal 重放与选取最近 seq** 均未做

### 与题述格式的差异（按 2026 版头文件实现，已写入 docstring）

1. `BCHFS_MAGIC` 现在是 **16 字节 UUID**
   `c68573f6-66ce-90a9-d96a-60cf803df7ef`，不是 u64 `0xca451a4bc78044dd`；
   后者只保留为 probe 兼容分支，命中时明确抛「旧版定长布局未实现」
2. `struct bch_sb` 的真实字段顺序与旧布局不同（magic 是 uuid、seq 在 112、
   block_size 在 120），字段链起点是 752 而不是旧值
3. 没有 `block_size_bits` 字段；块大小由 512 B 扇区数推出

### 未坐实的推断

- `block_size` 的单位是 512 B 扇区（`super.c` / `super-io.c` 在 jsdelivr 上 404、
  GitHub raw 不通，没能看 `bch2_sb_validate` 坐实）
- journal 桶号是**绝对**桶索引、`offset = bucket * bucket_bytes`
- `members_v1` 项宽 56 B 时，第 48 字节之后的字段语义未解码

### 验证

- `bcachefs` 自检 78 项通过（连跑两次均 0）
- 只在合成镜像上验证，没有真实 bcachefs 镜像可比对


## [1.7.2] - 2026-11-16

加密与解读两类共六个模块。

### 新增

- **`mkit/veracrypt.py`** —— VeraCrypt / TrueCrypt 卷头解析与口令解锁
  - 头区 64 KiB：前 64 B 未加密 salt，其后 448 B 整体 AES-XTS 加密
  - 解密后字段为**大端**：magic@0x00 / version@0x04 / 密钥区 CRC@0x08 /
    隐藏卷大小@0x1C / 卷大小@0x24 / 加密区起止@0x2C@0x34 / 标志@0x3C /
    扇区大小@0x40 / **头 CRC@0xBC**（覆盖解密区 0x00..0xBB）/
    **主密钥区@0xC0**（即卷内 0x100）
  - PBKDF2 派生 192 B，AES-256 取前 64 B 作 XTS 密钥（32 主 + 32 tweak）
  - PRF：sha512 / sha256 / ripemd160 / blake2s；迭代表含 TrueCrypt
    1000/2000 与 VeraCrypt 500000、ripemd160 **655331**、系统卷 200000/327661
  - PIM：非系统 `15000 + PIM×1000`，系统 `PIM×2048`
  - 主头 / 备份头 / 隐藏头 / 隐藏备份头四个位置都扫；主头坏时从备份头解
  - 自检 62 项（含与 `mkit.bitlocker` 的 XTS 互校）
  - 未实现并明确抛 `NotImplementedError`：whirlpool / stribog512（本机
    hashlib 无实现）、Serpent / Twofish / 全部级联、Argon2id
  - **加密算法不存放在卷头里**，只能按 AES 试；别家算法需调用方显式指定
  - 未在真实卷上验证（无样本），`verified_on_real_volume` 恒为 False

- **`mkit/filevault2.py`** —— FileVault 2 / CoreStorage
  - 物理卷头（"CS"@0x58，弱 CRC-32C 覆盖 8..511）、元数据块头、
    0x0011 卷组 / 0x001a 逻辑卷 / 0x0019 加密上下文
  - **AES-KW 按 RFC 3394 自实现**，用 §4.1 / §4.3 / §4.6 三组官方向量验证
    （解出的 A 寄存器断言为 0xA6 全 8 字节）
  - 密钥链：口令 → PBKDF2-HMAC-SHA256 → AES-KW 解 KEK → AES-KW 解 VMK
  - 数据 AES-XTS：tweak 密钥 = SHA256(VMK‖familyUUID)[:16]
  - CRC-32C 弱校验、扇区往返与跨界读
  - 自检 8 节
  - 与题述不同（按 libfvde 文档）：**卷组描述符步长是 48 B 不是 24 B**；
    0x0011 的块内偏移基准文档没写，两个基准都试并记录 `plist_base`
  - **启发式部分**：加密元数据区里 0x0019 用 tweak=0 还是 tweak=块号无定论，
    靠块头 CRC + 块类型撞；多物理卷只解析不重组；系统卷必须 `wipekey=` 传入

- **`mkit/vss.py`** —— Windows VSS 卷影副本
  - 三种输入形态自动识别：卷镜像（卷头@0x1E00）/ 存储块文件 / catalog
  - 目录项 128 B（type 为 u64：1 未用 / 2 快照 / 3 存储挂接），快照时间与
    ID、卷大小、中文卷名
  - 块描述符 32 B、range 条目 24 B、bitmap（1 bit = 1 块 16384）；
    full / overlay / 零 三种读法实测
  - 自检 40 项
  - 未实现：跨存储 forwarder 与 `previous_store()` 抛 `NotImplementedError`；
    多存储链、previous bitmap 仲裁、NTFS 层、写入
  - 与题述不同（按 libvshadow 文档）：标识符是 **16 字节 GUID**
    `{3808876b-...}`（题述的 8 字节是它的前半）；所谓「文件头」实为
    **卷偏移 0x1E00 的卷头**；catalog 的 `type` 是 **u64@0**

- **`mkit/nilfs2.py`** —— NILFS2
  - 超级块主副本 @1024 + 备份 @`((devsize>>12)-1)<<12`；`s_sum` 按
    `~zlib.crc32(data, ~seed)` 实现，主块坏回退备份
  - 段摘要 magic **0x1eaffa11**；`s_last_pseg`→`ss_next` 串链并补扫段首；
    超级根是带 `SS_SR` 的摘要之后第一块，含 DAT / CPFILE / SUFILE 三个内联 inode
  - CPFILE 用**直接块寻址**（cpfile.c 的 tcno 算法，不是 palloc），从中取
    `cp_ifile_inode`；ifile 的 palloc 按 `epb/epg/gpd/bpg/bpd` 公式定位
  - inode 128 B；`i_bmap` 支持 direct 与 B-tree 双形态；虚块号先查 DAT，
    再回退段摘要日志映射
  - `listdir` / `walk` / `read_file` / `lookup_path` / `find`
  - 自检 45 项
  - 未做：SUFILE 段用途表语义、`ss_sumsum` 强制校验（提供 `verify_segsum()`
    但默认关闭）、写操作
  - 未在真实镜像上验证（无样本）；`ss_cycle`、`cp_pad`、`cp_dat_entry`、
    `i_atime` 在内核头文件中并不存在，已按真实字段实现

- **`mkit/casebook.py`** —— 取证案件管理 + 哈希链审计 + 文件索引落盘
  - `Case`：case.json + index.sqlite（artifacts 表按 path 与 sha256 建索引）、
    证据登记与整文件 sha256/md5、`Case.open` 只读打开
  - `AuditLog`：每条 `hash = sha256(规范化内容 + prev)`，首条 prev 为 64 个 0；
    `verify()` 能精确报出**单条篡改、删行、插行、改 prev、坏 JSON** 的断链位置
  - `ingest_tree`（适配 walk 的两种签名）、`export_csv`（带 BOM）/`export_json`、
    `manifest` 与 `verify_evidence`（改证据后报 sha256/md5/size 不一致）
  - 自检 10 项；额外用真实 ROMFS 镜像跑通 ingest_tree 端到端
  - 限制：真实镜像只验过 ROMFS；截断哈希（默认前 4 MiB）标 `hash_partial`
    且 `by_hash()` 不过滤；**审计链无签名/外部锚**，整链连同 hash 重算重写
    无法察觉（哈希链固有上限）；mtime 存 epoch 秒，亚秒精度不保留；不去重

- **`mkit/preview.py`** —— 原类型预览 + PE / ELF / Mach-O 结构视图
  - `sniff` 覆盖 20+ 魔数（pe/elf/macho/fatmacho/png/jpeg/gif/bmp/tiff/webp/
    pdf/zip/gzip/bz2/xz/7z/rar/tar/sqlite/regf/evtx/text/json/xml/html）
  - `text_preview`（UTF-8/GBK/UTF-16LE 自动尝试并标注编码、控制字符转义）、
    `hex_preview`、`media_info`（PNG/JPEG/GIF/BMP/PDF/RIFF/MP4/EBML/OOXML）
  - `pe_info`（DOS→COFF→Optional→节表→导入表→证书表/.NET 提示）、
    `elf_info`（class/endian/machine/程序头/节名）、`macho_info`
    （含 fat 架构、LC_SEGMENT_64、LC_MAIN、LC_LOAD_DYLIB）
  - 自检 301 项
  - 修正：ISO BMFF 的兼容 brand 在 `ftyp` box **内部**（偏移 16 到盒长），
    不是独立 box；PE 证书表判 PKCS#7 要取 **2 字节**切片比 `30 82`
    （取 4 字节永远不等于 2 字节常量）
  - 未做：GGUF 结构视图

### 验证

- `veracrypt` 62 项、`vss` 40 项、`casebook` 10 项、`nilfs2` 45 项、
  `preview` 301 项各自通过；`filevault2` 八节通过
- 六个模块都只在合成镜像上验证过，没有对应格式的真实样本可比对，
  各自 docstring 已逐条标注


## [1.7.1] - 2026-11-16

三个文件系统模块。

### 新增

- **`mkit/erofs.py`** —— EROFS（Android 只读分区）
  - 超级块 @1024、magic 0xE0F5E1E2；compact(32 B) 与 extended(64 B) inode
  - 布局：FLAT_PLAIN / FLAT_INLINE（含 i_size 超过块大小时的分段内联）/
    COMPRESSED_COMPACT / COMPRESSED_FULL
  - **自实现 LZ4 block 解码**（token 双 4 位 + 255 扩展 + 小端 16 位偏移 +
    末尾纯字面量序列 + 0padding 尾部零填充），压缩簇按 i_size 截断
  - 目录跨多块；中文文件名
  - 自检 51 项
  - 未实现并明确抛 `NotImplementedError`：CHUNK_BASED 布局、LZMA/DEFLATE/ZSTD、
    HEAD2、partial lcluster（clusterofs≠0）、新式 extent 索引、fragment/packed inode
  - 与常见描述不同（按 `erofs_fs.h` 核对后修正）：超级块 0x18 是 `epoch`(u64)，
    `build_time` 在 0x6C(u32)；0x24 是 `blocks_lo`，48BIT 时高位占用 0x0E；
    目录项名字按内核 strnlen 语义**不跨块**
  - LZ4 的多逻辑簇跨度与 BIG_PCLUSTER 只有代码路径，**没有真实 mkfs.erofs
    产物验证过**，docstring 如实标注

- **`mkit/zfs.py`** —— ZFS
  - uberblock：4 个 vdev label × 128 个环全扫，magic 校验后取最大 `ub_txg`
  - blkptr（含 embedded / hole / 三 DVA）、dnode（含 `dn_extra_slots`、
    bonus 越槽读取、多级 indirection、跨块切分、空洞补零）
  - 校验：`fletcher4`（自实现，32 位累加为主，另留 64 位兼容变体）与 sha256
  - 解压：none / gzip（zlib→raw deflate→gzip 头依次试）/ zle（自实现）/
    lzjb（自实现）；lz4 / zstd 抛 `NotImplementedError`
  - **ZAP 与目录做通**：microzap（0x40 起 64 B 条目）与 fat-ZAP
    （ZBT_HEADER / ZBT_LEAF，24 B chunk、21 B 数组链、embedded ptrtbl 与
    ptrtbl 块两条路径）；master node 的 "ROOT" → 根目录
  - 自检 12 项
  - **未实现（最大缺口）**：SA / 旧 znode bonus 未解析，因此**文件精确长度与
    mtime 取不到**；`read_file()` 返回按块对齐长度，调用方可用 `size=` 裁剪
  - 另外未做：label nvlist（无 pool 名 / pool guid / vdev 树）、多 vdev 与
    raidz 重组、gang block、ZIL 回放、快照遍历、加密数据集、dedup
  - 诚实标注：lzjb 按「2 位长度 / 14 位偏移」公式实现，只做过自造往返验证，
    没有真实 OpenZFS 镜像可比对；全部测试基于合成镜像

- **`mkit/gfs2.py`** —— GFS2
  - 超级块（272 B）+ 末尾副本回退；字段偏移按 `gfs2_ondisk.h` 查证
  - 资源组：头字段与位图，另有按块号反推（`rg_of_block`）
  - dinode（232 B）字段逐条查证
  - 目录：stuffed 与 EXHASH（depth=8 桶→叶子）两种都通，中文名
  - 读文件：内联 extent 通；height>0 元树为推断实现（仅合成镜像验证）
  - 自检 13 组
  - 未实现：rindex 链遍历（改用扫描 + `rg_skip`）、扩展属性、日志重放、
    readlink（`CAPS['readlink']=False`，调用即抛 `NotImplementedError`）
  - 诚实标注：`rg_fsck_error_flags` 在内核头文件里不存在（gfs1 遗留），
    改取 `rg_reserved[0:4]` 并在返回里标 `_source` 不可信；超级块备份偏移、
    depth>1 的 IN 下降、extent 槽布局均为**推断**，docstring 与 `CAPS` 注释已写明

### 验证

- `erofs` 自检 51 项、`zfs` 自检 12 项、`gfs2` 自检 13 组，各自连跑两次均为 0
- 三个模块都只在合成镜像上验证过，没有对应文件系统的真实镜像可比对，已逐个标注


## [1.7.0] - 2026-11-16

六个文件系统模块，十个 FEATURES 缺口。

### 新增

- **`mkit/f2fs.py`**（998 行）—— F2FS（Android 主力闪存文件系统）
  - 超级块两份副本（块内偏移 0x400，块 0 与块 1）+ CRC32；字段偏移逐条照
    `include/linux/f2fs_fs.h`（magic@0x00 / checksum_offset@0x20 /
    block_count u64@0x24 / uuid@0x6C / volume_name[512]@0x7C /
    extension_count@0x27C）
  - checkpoint：两份 pack 取 `checkpoint_ver` 更大者，CRC 校验，标志位解码
  - NAT（9 B 表项 / 每块 455 项）、SIT（70 B / 每块 58 项）
  - inode：`i_addr` 起点 360、`i_nid` 起点 4052、footer 4072
    （由 `DEF_ADDRS_PER_INODE = 923` 反推校验：360 + 923×4 = 4052，
     4052 + 5×4 = 4072，加 24 B footer 正好 4096）
  - inline 数据、直接块、一/二/三级间接（稀疏块补零）
  - 目录项：长名占**连续多个 8 字节槽位**，按槽位游标读取
  - 自检 45 项

- **`mkit/refs.py`**（1425 行）—— ReFS
  - 超级块、容器表、对象表（B+ 树）、目录项解析
  - 自检通过

- **`mkit/flashfs.py`**（1990 行）—— JFFS2 / YAFFS1 / YAFFS2
  - JFFS2：4 字节对齐全镜像扫描、7 种节点类型、hdr_crc 先过、
    多版本日志重建（同 inode 按 version 叠加 offset）、`(pino,name)` 取最大
    version、`ino==0` 判 unlink（`unlinked()` 取证）、cleanmarker 间距 GCD
    推断 erase_size
  - YAFFS2：7 种几何打分自动判定、tags2 小端 4×u32、pageGuard `spare[20:24]`、
    对象头 5 种候选布局打分两遍扫描、`(obj,chunk)` 取 seq 最大、
    旧块进 `deleted()`
  - YAFFS1：tags1 64 位位域解析、`deleted=1` 不进活文件、
    无 seqNumber 时退化为物理顺序、`parent_off=` 可手工覆盖
  - 压缩：NONE/COPY 直取、ZERO 补零、ZLIB 走 zlib；
    RTIME/RUBINMIPS/DYNRUBIN/LZO 抛 `NotImplementedError`
  - 与常见资料的差异（按内核源码纠正，已写入 docstring）：
    `jffs2_raw_dirent` 是 pino@0x0C / ino@0x14 / nsize@0x1C / name@0x28；
    `node_crc` 覆盖 0x00..0x3B（inode，含 hdr_crc）/ 0x00..0x1F（dirent），
    不是从 0x0C 起；压缩号 7 是 LZO 不是 RUBINMIPS

- **`mkit/classicfs.py`**（2054 行）—— Minix FS V1/V2/V3 · JFS · ReiserFS 3.5/3.6
  - Minix 完整：三种版本超级块（含 0x138F/0x2478 30 字符变体）、
    inode 表 `2+imap+zmap` 块、直接块 + 一/二/三级间接、
    16/32/64 B 三种目录项、listdir/walk/read_file/lookup_path/find
  - JFS：聚合 inode（AITBL_OFF 固定页）+ 文件集 inode（imap→iag→inoext→dinode）、
    xtree 读文件（空洞补零、快符号链接内联 ≤256 B）、dtree 目录 + UTF-16LE 名字
  - ReiserFS：S+ 树内部页下钻 + 叶子 item 枚举、3.5/3.6 双 key 编码、
    `reiserfs_de_head` 目录项、direct + indirect 读文件
  - 与任务书不一致处（按内核源码修正并写入 docstring）：
    **JFS 是小端**（不是大端）；JFS `s_size` 是 8 字节导致 s_bsize 在 0x10、
    s_agsize 0x20、s_flag 0x24、s_state 0x28；**Minix V2 inode 是 64 B**
    （i_zone[10] 为 u32），V1 才是 32 B；**ReiserFS key 16 B、item_head 24 B、
    block_head 24 B**；ReiserFS 超级块 blocksize@0x2C、magic@0x34、hash@0x40、
    height@0x44、version@0x48；内部节点是「keys 后接 children」不是交替

- **`mkit/retrofs.py`**（2599 行）—— Amiga OFS/FFS · BeFS · QNX4/QNX6
  - Amiga：引导块 DOS\x00..DOS\x07、根块 @512（sec_type=2）、哈希表、
    OFS 数据块 24 B 头 / FFS 无头、BSTR 名字 ≤30、Amiga 纪元 1978-01-01
  - BeFS：超级块 @512（magic1 0x42465331）、`befs_block_run`、inode、
    `befs_dirent` 目录
  - QNX4：超级块 @块 1、64 B inode、inode 号 = 块号、extent 链
  - QNX6：超级块 @0x2000（大端）、L1/L2 inode、`qnx6_dir_entry`
  - 自检通过

- **`mkit/containers.py`**（1162 行）—— 冷门镜像 / 固件容器
  - U-Boot uImage（64 B 大端头、ih_hcrc/ih_dcrc 校验、
    gzip/bzip2/lzma 解压、os/arch/type/comp 名称表）
  - Netgear CHK（40 B 头 + board_id，magic 0x2A23245E，
    reserved[0] 区域码 1=WW/2=NA，reserved[1..7] 版本 A–G）
  - TRX（`HDR0`，28 B，CRC32，loader/kernel/rootfs 分段）
  - Parallels PHD（`WithoutFreeSpace`/`WithouFreSpacExt`，
    `sizeof(ParallelsHeader)` = BASIC 56 / EXT 60，BAT 紧跟头部结构体，
    BAT 是「逻辑扇区→物理扇区」映射，未分配块返回零）
  - Sercomm（`sErCoMm` 在 0–6 **与** 63–69 各一次，512 B 头，
    偏移 511 的校验和 = 全镜像校验和取反）
  - TP-Link SafeLoader（512 B `fw_header`，`0xA5@0x90` 与 `0x55AA@0x8C`
    双重确认，按 kernel_ofs/rootfs_ofs/boot_ofs 切段）
  - Buffalo DNI（128 B ASCII 头，`device:/version:/region:/RootfsSize:/
    KernelSize:/InfoHeadSize:` 逐行解析）
  - PMFX / LDBK / HDR1：**没有公开规范，只做识别，`spec_known=False`，
    不给载荷段、不猜字段**
  - 自检 82 项

### 未实现（docstring 已写明）

- F2FS：加密（ICE / inline encryption）只报 `feature` 位与 `encryption_level`，
  不解密；压缩只报字段不解压；多设备分段不拼接；checkpoint 的 data summary
  与 journal 不解析
- JFFS2：summary 加速索引不解析（仅计数）；xattr/xref 不做语义合并；
  RTIME/RUBINMIPS/DYNRUBIN/LZO 抛 NotImplementedError
- YAFFS：tags 的 ECC 不校验（`yaffs_ECCOther` 是私有列/行奇偶，非标准 CRC，
  用字段合理性替代且不声称通过）；inband tags（无 OOB）不做；
  checkpoint/summary 对象只计数
- Serpent / Twofish 与 lz4 / zstd：标准库与纯 Python 依赖都不含，抛 NotImplementedError
- 全部写操作

### 验证

- `mkit/containers.py` 82 项、`mkit/f2fs.py` 45 项全过
- `mkit/flashfs.py` / `mkit/classicfs.py` / `mkit/refs.py` / `mkit/retrofs.py` 自检 EXIT=0
- `mkit/raid.py` 自检 11 组（GF 表 + 乘除互逆 + 6 个级别 + 9 种布局）
- 覆盖：`[ ]` 从 38 降到 28


## [1.6.1] - 2026-11-15

容器补 UBI / UBIFS。

### 新增

- **`mkit/ubi.py`** —— UBI 卷层与 UBIFS
  - UBI EC 头（64 B，大端，magic `0x55424923`）：version、ec、
    vid_hdr_offset、data_offset、image_seq、hdr_crc（CRC32）
  - UBI VID 头（64 B，magic `0x55424921`）：vol_type（动态/静态）、copy_flag、
    compat、vol_id、lnum、data_size、used_ebs、data_pad、data_crc、sqnum、hdr_crc
  - 逐 PEB 扫描并把空白块（全 0xFF）与坏块（头 CRC 不过）分开计数；
    同一 `(vol_id, lnum)` 取 `sqnum` 最大的一份
  - `volumes()` / `read_volume()` / `read_logical()` / `volume_sub()`；
    卷的逻辑视图是 `read(offset,size)+size` 鸭子类型，可直接喂 `Ubifs`
  - UBIFS 超级块解析：key_hash、key_fmt、min_io_size、leb_size、leb_cnt、
    max_leb_cnt、log_lebs / lpt_lebs / orph_lebs / jhead_cnt、fanout、
    fmt_version、default_compr、rp_uid / rp_gid / rp_size、time_gran、uuid
  - **顺序 LEB 扫描**取节点（INO / DATA / DENT），校验 CRC32，按节点长度
    跳到下一个 8 字节对齐位置
  - 目录树由 DENT 与 INO 关联得到；只有 DENT 没有 INO 时建存根并标
    `orphan_guess=True`
  - 去重：同 inode 取 `creat_sqnum` 最大者，同 `(inum, block)` 与
    `(parent, name)` 取 `sqnum` 最大者
  - `listdir()` / `walk()` / `read_file()` / `lookup_path()` / `find()`
  - 压缩：none 直取、zlib 用标准库、LZO 用自写 LZO1X 解码器（含 UBIFS 的
    `[总长 u16][压缩长 u16][数据]` 帧格式）、zstd 抛 `NotImplementedError`
  - 自检 43 项：EC/VID 头 CRC、空白与坏 PEB 计数、卷重组、超级块字段、
    根目录与子目录列表、inline 与跨块（含 zlib 块）逐字节还原、去重、
    orphan 标注、节点 CRC 坏时跳过、zstd 显式拒绝

### 未实现（docstring 已写明）

- **UBIFS 索引（IDX / TNC）遍历**：本模块用顺序 LEB 扫描。能恢复文件与
  目录，但不能区分垃圾回收残留的旧节点与当前有效节点，只能按 `sqnum`
  取最大者；已删除但仍残留数据块的 inode 会被列出并标 `orphan_guess=True`
- **LZO 解码器未用真实 LZO 压缩样本验证**：按 LZO1X 算法规范实现，
  自检只覆盖 none 与 zlib 两条路径，`info()` 里如实给出 `lzo_verified=False`
- UBIFS 认证节点（AUTH）与 HMAC、fastmap、日志重放、xattr 条目内容、
  UBI 的 fastmap 卷与 layout volume 卷表内容：均不做

### 验证

- `mkit/ubi.py` 自检 43 项全过
- `mkit` 53 个模块全部可导入；`selftest_new.py` 45 项通过


## [1.6.0] - 2026-11-15

归档、光盘、RAID 重组与 RAID 元数据。

### 新增

- **`mkit/archive.py`** —— 归档与逻辑包
  - TAR / TAR.GZ / TAR.BZ2 / TAR.XZ：ustar / GNU / PAX 三种头，全量成员含重复，
    真实 `offset` / `offset_data`，`duplicate` / `duplicate_of` / `superseded` /
    `supersedes` / `live`，`read(name, occurrence=n)` 可读任一历史副本
  - 7z：三处 CRC 校验、`kEncodedHeader` 解压、PackInfo / UnPackInfo /
    SubStreamsInfo / FilesInfo、solid 子流切分、Copy / LZMA / LZMA2 /
    BCJ(x86,PPC,IA64,ARM,ARMT,SPARC) / Delta、单 coder Deflate / BZip2
  - Docker / OCI：`manifest.json` 与 `index.json`+`oci-layout` 双路径、
    gzip 层、`.wh.<name>` 删除、`.wh..wh..opq` opaque、逐层变更留存
  - BCP：`.fmt` 10.0（宿主/文件列序、前缀长度、转义）、字符与原生定长模式、
    20 余种 SQL 类型、无 `.fmt` 时启发式推断并标 `inferred`
  - 小米 `.bak`：tar / 前置头 zip / gzip 探明、`descriptor.xml` 定位、加密抛错
  - 实测两个格式坑：7z 的 `Digests` 段**没有** NumDigests 字段（`kCRC` 后紧跟
    AllAreDefined）；多 pack 流的基准是 `32 + packPos + 前面所有流长度之和`
  - 未实现：GNU sparse 内容重组、zstd tar/层、7z 的 BCJ2 / PPMd / Deflate64 /
    AES-256、BCP 的 `-w` Unicode 全宽、小米加密备份解密

- **`mkit/bincue.py`** —— 光盘镜像
  - CUE 解析：`FILE` / `TRACK` / `INDEX 00/01` / `PREGAP` / `POSTGAP` / `REM` /
    `CATALOG` / CD-TEXT；多 `FILE` 多轨路由
  - 扇区模式 8 种：MODE1/2048、MODE1/2352、MODE2/2048、MODE2/2324、
    MODE2/2336、MODE2/2352、CDI/2336、CDI/2352；Form1/Form2 按子头第 3 字节
    bit5 判定
  - `read_data()` 给逻辑 2048 字节，可直接 `Iso9660(bc)`
  - CCD：INI 全解析、`AMSF−150` 与 `ALBA` 交叉校验、leadout(0xA2)
  - MDS：魔数与版本、会话表在 8 个候选偏移里按结构自校验定位，不命中只留头部
  - SUB：Q 通道含 MSF 与 CRC
  - 一处规格表会算错：MODE2/2336 写「偏移 8 / 长 2336」实际 8+2336=2344 越界，
    实现按 8+2328 拆
  - 未实现：CCD/IMG 与 MDS/MDF 的数据抽取、音频解码、WAVE/MOTOROLA 内嵌偏移

- **`mkit/raid.py`** —— RAID 重组
  - GF(2^8)：多项式 `0x11D`，exp/log 表实现乘、除、求逆、幂
  - RAID0 / RAID1 / RAID4 / RAID5（left、right）/ RAID6 / RAID10（near、offset）
  - RAID5 缺 1 盘用 XOR 重建
  - **RAID6 缺 2 盘用 P、Q 联立求解**：分三种情形（缺 P+数据盘、缺 Q+数据盘、
    缺两个数据盘），实测 5 盘 RAID6 的 **全部 10 种双盘缺失组合**逐字节还原正确
  - RAID1 / RAID10 读失败自动换副本并写告警（取证可追溯）
  - 未实现：写回与重同步、坏块级扇区重试、RAID7 / RAID-TP、RAID5E / 5EE

- **`mkit/raidmeta.py`** —— RAID 控制器元数据
  - Intel IMSM / VROC：尾部倒扫签名 + `mpb_size` 与校验和双重验证；
    MPB 两种拼接解释（签名处向后 / 窗口在签名扇区末尾收尾）都试，取校验和通过者
  - IMSM 全字段：`check_sum` / `mpb_size` / `family_num` / `generation_num` /
    `attributes` / `num_disks` / `num_raid_devs` / `cache_size` / `creation_time`；
    `imsm_disk` 48 B、`imsm_dev` 164+4×(n−1) B、`imsm_map` 与 `disk_ord_tbl`
  - IMSM 级别映射：`raid_level==1` 且成员数≠2 即 RAID10；chunk =
    `blocks_per_strip × 512`
  - SNIA DDF：最后 32 MiB 内扫 `0xDE11DE11`，按 `type` 区分 anchor/primary/
    secondary；头部 512 字节全字段；phys / virt / config 三段解析；
    `vd_config` 的 `prim_elmnt_count` / `chunk_shift` / `prl` / `rlq` /
    `srl` / `blocks` / `array_blocks` / `phys_refnum` / `lba_offset`
  - DDF 级别映射照 mdadm `layout_ddf2md`，13 种 prl/rlq/srl 组合逐一实测：
    RAID0、RAID1（2 盘/3 盘）、RAID1E→10、RAID4、RAID5 三种布局、
    RAID6 三种布局、sec_elmnt_count>1 的 RAID10
  - RAID3 / RAID5E / RAID5EE / CONCAT 判为不支持并给出原因，不假装能重组
  - 产出统一描述供 `mkit.raid.Raid` 直接消费
  - 未实现：写回、DDF 各 section 内部记录 CRC（只验头部，标
    `section_crc_verified=False`）、IMSM 迁移中的第二份 map、BBM 日志内容、
    SED / OPAL 加密状态

### 与常见二手资料的差异（本版以 mdadm 源码为准）

- IMSM `check_sum` 在 **0x20**、`mpb_size` 在 **0x24**、`family_num` 在 0x28；
  磁盘表从 **0xD8** 开始。`attributes` 的 0x80000000 位是「校验和需验证」，
  不是 family_id
- `imsm_disk` 里没有 `start_sector`，也没有 `vol_id[2]`；容量是
  `total_blocks_lo@0x10 | total_blocks_hi@0x20`
- `imsm_dev` 里没有 `password`、没有 `chunk_size` 字段；chunk 由
  `blocks_per_strip × 512` 得到
- `disk_ord_tbl` 是 u32（不是 u8[4]），最高字节是重建标志，低 24 位是盘号
- DDF 的 `vd_config` 没有单独 chunk 字段，是 `chunk_shift`
  （`chunk = 512 << chunk_shift`）

### 验证

- 四个新模块 `__main__` 自检全部通过：`archive` / `bincue` / `raid`
  （43 项，含 RAID6 全 10 种双盘缺失）/ `raidmeta`（74 项，含 13 种 DDF 级别映射）
- `mkit` 52 个模块全部可导入；`selftest_new.py` 45 项通过


## [1.5.1] - 2026-11-15

BitLocker 补上启动密钥（.BEK）。

### 新增

- **`mkit/bitlocker.py`** —— 启动密钥（.BEK / external key）
  - `parse_bek()`：解析 .BEK 文件（常见 156 字节）——48 字节头（版本 1、
    元数据长度、卷 GUID、next nonce、encryption method、创建时间）+
    FVE external key（value_type 0x0009 = GUID(16) + FILETIME(8) + 属性数组），
    从属性里 entry type 0 的条目取出 256 位未加密密钥材料
  - `BitLocker.unlock_with_startup_key()`：与恢复密码同一套 stretch + AES-CCM
    通路，只把 initial_sha256 换成 BEK 密钥材料；按 `SHA256(材料)` 与原始材料
    两种候选依次试解，成不成立由解密后密钥块的结构自校验决定
  - 自检新增第 12 节：合成 StartupKey 保护器 + 配套 .BEK，覆盖 bytes / dict /
    文件路径三种入参、错误 BEK 返回 None、5 类非法输入、无保护器时的报错

### 修复

- **卷内 `value_type 0x0009` 的语义弄错了。** 按 libbde「FVE External Key」
  一节，它是 `GUID(16) + FILETIME(8) + 属性数组` 的 .BEK **GUID 引用**，
  不是密文。原先写成 `protector.ciphertext = child.data`，当 0x0009 排在
  stretch key 之后时会把 stretch key 里正确的 CCM 密文覆盖掉。现改为记录到
  `KeyProtector.external_key_guid`。
- **`parse_bek()` 的兜底分支会把 GUID 当密钥。** BEK 里的密钥材料不足 32 字节时，
  兜底逻辑原先会取 0x0009 条目自身的前 32 字节（那里是 GUID + FILETIME），
  于是一个残缺的 BEK 会被当成解析成功。现改为跳过 `value_type 0x0009`。

### 边界

- 启动密钥路径按公开结构实现，但**没有真实 .BEK 文件与配套加密卷做回归**，
  结果只作参考；文档未写死 initial_sha256 的取法，所以实现里保留两种候选试解
- TPM / TPM+PIN / 用户口令保护器仍需外部密钥材料（TPM 密封数据、
  口令编码规则），只枚举不推导


## [1.5.0] - 2026-11-15

补 7 个模块：BitLocker、Btrfs、时间线、AD1、DMG、三张非 x86 分区表，以及 CLI。

### 新增

- **`mkit/bitlocker.py`** —— BitLocker
  - 元数据三处全扫：卷头 0x03 签名 + 指针、卷尾 `size-0x10000/-0x20000`、0x1000/0x2000/0x10000/0x20000 候选，各用签名+版本+尺寸三重自校验
  - 8 字节 entry 链（含 value_type）；VMK 内部属性（描述串 / stretch key / CCM 密钥）
  - **恢复密码真实解锁**：8×6 位 ÷11 → u16 LE×8 → SHA-256 → 0x100000 轮 stretch → AES-256-CCM-CTR → VMK
  - 自研原语并已对拍：AES-XTS（**NIST CAVP**）、AES-CCM（**RFC 3610 #1**）、CCM-CTR、Elephant diffuser A/B、CBC
  - 卷解密：XTS / CBC / CBC+diffuser，`decrypt_sector` / `read_decrypted`
  - 未实现：TPM / .BEK / 用户口令（需外部密钥材料，只枚举）；CCM 的 MAC 校验（AAD 无公开定义，与 libbde 一致只做 CTR，`tag_verified=False`）

- **`mkit/btrfs.py`** —— Btrfs
  - 超级块（偏移 0x10000，`_BHRfS_M`）全字段 + dev_item + incompat 位域；
    主副本缺失时回退 64M / 256G / 1T 三个镜像位置
  - `sys_chunk_array`（17B key + chunk 交替，无对齐）**并与 chunk 树合并**
    —— 数据 chunk 只存在于 chunk 树里，不合并读不到文件
  - 树节点：`btrfs_header`(0x65) / `btrfs_item`(25) / `btrfs_key_ptr`(33)；
    item 数据偏移以 leaf 数据区起点 0x65 为基准（不是节点起点）
  - **目录遍历与读文件已完成**：root tree → ROOT_ITEM → FS_TREE/子卷 →
    DIR_ITEM/DIR_INDEX 去重 → INODE_ITEM
  - `read_file()` 支持 INLINE / REG / PREALLOC、空洞补零、跨 chunk 拼接
  - **校验和全部实现**：crc32c（表驱动，独立于 zlib.crc32）/ xxhash64 /
    sha256 / blake2b-256；元数据覆盖 `node[0x20:]`（依据 `disk-io.c`
    `csum_tree_block`），数据走 csum 树（objectid = **-10**）逐扇区比对；
    `verify_extent()` / `verify_node()`
  - **多设备与副本重试**：`Btrfs(sub, devices={devid: sub})`；DUP / RAID1
    校验失败或短读会自动换镜像，并写告警留痕（取证上必须可追溯）
  - **RAID0/10/5/6 映射**对照 `volumes.c` 的 `map_blocks_*` 公式；
    RAID56 的 P 逐行轮转；RAID5 单条带丢失用 XOR 重建
  - **压缩**：zlib、LZO（按 `lzo1x_decompress_safe.c` 逐分支移植 + btrfs 封帧）、
    LZ4（标准块解码）；zstd 走 ctypes 加载本机 libzstd，缺库时明确抛
    `NotImplementedError`，**不静默降级**
  - 未实现：加密 extent、已删除文件恢复（Btrfs 删 inode 后 DIR_ITEM 直接消失、
    无墓碑）、extent / free-space / qgroup 语义、RAID6 的 Q 解码（不做 RS）

- **`mkit/timeline.py`** —— 跨平台时间线
  - 6 种时间戳换算：Unix / FILETIME / HFS(1904) / APFS 纳秒 / FAT DOS（含 `tz_assumed` 标注）/ ext4（秒+纳秒）
  - 时区归一：`tz_offset_hours` 把墙钟折算 UTC
  - 适配器：`from_fs`（任意 `walk()`）、`from_regf`（LastWriteTime）、`from_csv`、`from_json`
  - `Timeline`：排序、`(ts,source,path,action)` 去重（可关）、filter / stats / heatmap / gaps
  - 导出：CSV（`utf-8-sig`，Excel 中文不乱码）/ JSONL / SQLite（建表 + 4 索引）

- **`mkit/ad1.py`** —— AccessData AD1 逻辑镜像
  - 段发现（`.ad1…adN`、`.AD1`、`.ad01`，段号缺口即止）
  - 段头 `ADSEGMENTEDFILE`、`ADLOGICALIMAGE` 头、`ADCRYPT` 识别后抛 `NotImplementedError`
  - 条目树（48 字节头，兄弟链 + 子链，带环检测）、元数据链（大小 / 4 个时间戳 / MD5 / SHA-1）
  - 块表 + zlib 解压 + 跨段读取；设备对象 `size` / `read` / `entries` / `entry` / `sub`

- **`mkit/dmg.py`** —— Apple DMG（UDIF）
  - `koly` trailer 全字段；XML / binary plist；`blkx.Data` 为 bytes 或 base64
  - 单个 Data 内串联多张 `mish` 自动重同步
  - chunk 类型：zero / raw / ignore / comment / terminator / end / zlib / bzip2 / LZMA（三级级联）
  - 按扇区随机读 + LRU 缓存（上限 64 MiB），raw 块直读不缓存
  - ADC / LZFSE 抛 `NotImplementedError`

- **`mkit/parttable.py`** —— 非 x86 分区表
  - APM（DDM `sbSig=0x4552` + 逐块 `pmSig=0x504D`，块大小不固定）
  - BSD disklabel（偏移 512/0 双点探测，四项指标判端序，16 字节分区项）
  - Amiga RDB（`RDSK` + `PART` 链，环检测 + 越界保护 + 校验和验证）
  - `detect()` / `parse_any()` / `describe()`

- **`esk_cli.py`** —— 命令行入口
  - `<集合> <动词>` 结构：`images open` / `fs ls|tree|cat|find` / `hash` / `search` / `carve` / `luks` / `schema` / `session`
  - `FsAdapter` 抹平各文件系统接口差异（按路径 / 按 inode / 按 entry 三种）
  - `session` 读 stdin 的 JSONL，逐行执行并回 JSON——便于脚本与代理编排
  - 端到端验证：合成 FAT16 镜像上 `images open` → `fs ls` → `fs find` → `fs cat` → `hash` → `search` → `session` 全通

- **`mkit/udf.py`** —— UDF 1.02–2.01
  - VRS（BEA01 / NSR02 / NSR03 / TEA01）识别，扇区 512 与 2048 都支持
  - AVDP 主锚点（扇区 256）与尾部锚点，主锚点损坏可自动回退
  - PVD / PD / LVD / USD / Terminating 描述符；descriptorTag 校验和验证
  - FSD → 根 ICB → File Entry（tagId 261/266）→ FID 目录项
  - 分配描述符：short_ad / long_ad / embedded(inline) 三种
  - 文件名支持 8-bit 与 16-bit（compressed unicode），4 字节对齐填充
  - 稀疏文件（extent 类型 2/3）、中文文件名
  - `probe()` / `open_fs()` / `info()` / `listdir()` / `walk()` /
    `read_file()` / `lookup_path()` / `find()`

### 修复

DMG 有两处实测出来的真 bug：

- **`koly` / `mish` 是大端，不是小端。** 实测 `hfsplus_zlib.dmg` 与
  `CC-Switch-v3.18.0-macOS.dmg`：`version@0x004 = 00 00 00 04` → 大端 4（小端 67108864）；
  `headerSize@0x008 = 00 00 02 00` → 大端 512（小端 131072）。
  早期一版按小端实现，在上述真实镜像上直接崩（`MemoryError` / offset 溢出），已废弃。
- **BLKX 表头差 4 字节。** 真实 `Data=284 B` 且含 1 个 `mish`，284 = 0xCC + 40×2
  ⇒ `numberOfBlockChunks` 在 **0xC8**、chunks 从 **0xCC** 起（原写 0xCC / 0xD0）。
- **chunk 的 `sectorNumber` 是相对所属表 `firstSectorNumber` 的偏移**，不是绝对扇区。
  实测「GPT Header」表 `firstSector=1` 而 chunk `sector=0`；当绝对扇区用会让多张表挤到扇区 0 互相覆盖。

### 验证

- 19 个模块的 `__main__` 自检通过；`selftest_new.py` 45 项通过；`mkit.__all__` 47 个模块全部可导入
- **DMG 对真实镜像验到端到端**：`Dmg → GPT（分区 0 = Apple HFS+，LBA 40..3783）→ HFS+ 挂载 → 列出 5 项`，读到 `passwords.txt`、`a_directory`
- **BitLocker**：AES-XTS 对拍 NIST CAVP、AES-CCM 对拍 RFC 3610 #1；恢复密码走真实 0x100000 轮 stretch 后 VMK 匹配，错误密码返回 None

### 已知问题

- Btrfs 只有超级块 / chunk 映射 / 树节点，**不能列目录、不能读文件**
- BitLocker 不支持 TPM / BEK / 用户口令；CCM 的 MAC 未校验
- DMG 不支持 ADC / LZFSE 压缩、加密 DMG、`.dmgpart` 多段
- AD1 不支持 ADCRYPT 加密、v1/v2 老格式
- `volume._gpt()` 在 DMG 设备上返回不完整（同一 GPT 手工解析正常，问题在 volume 侧）

## [1.4.0] - 2026-11-15

补 6 个模块：4 个文件系统、1 个 SQLite 取证、1 个 XFS 重写。

### 新增

- **`mkit/squashfs.py`** —— SquashFS v4
  - 96 字节超级块，小端 `hsqs` / 大端 `sqsh` 两种魔数
  - 元数据块（2 字节头，bit15 未压缩，低 15 位长度，单块上限 8 KiB）
  - 14 种 inode（基础版 + 扩展版）：DIR/REG/SYMLINK/BLKDEV/CHRDEV/FIFO/SOCKET
  - 目录表 dir_header + dir_entry（inode 号差值编码）
  - 数据块（含稀疏块）、片段尾块、id 表、片段表（经 u64 指针数组定位）
  - 压缩：gzip（zlib）、xz（lzma）；其余算法抛 `NotImplementedError`

- **`mkit/cramfs.py`** —— CramFS v2
  - 76 字节超级块（64 + 根 inode），位域 inode 解包
  - 目录遍历（inode 流，namelen 存 len>>2，4 字节对齐）
  - 块指针表：指针报「块结束位置」，`block_len = ptr - prev`
  - 未压缩块 / zlib 块 / 空洞 / DIRECT_PTR
  - 注：块指针标志位在指针高位（`1<<31` 未压缩、`1<<30` DIRECT_PTR），
    不在 inode offset 的低 2 位

- **`mkit/romfs.py`** —— Linux ROMFS
  - `-rom1fs-` 头、大端字段、校验和验证
  - inode 链表遍历（`next` 串联同目录兄弟）、`spec_info & 7` 类型判定
  - 普通文件 / 符号链接 / 硬链接解析

- **`mkit/hfs.py`** —— HFS / HFS+ / HFSX
  - 卷头 @1024，主卷头坏时回退卷尾备份
  - 5 个特殊文件 fork、extent 读取、extents overflow B-tree 续链
  - Catalog B-tree：节点描述符、索引下钻、叶子 fLink 链、尾部逆序偏移表
  - 目录项 1/2/3/4，UTF-16BE 名、CNID、POSIX 权限、5 个时间戳（1904 纪元）
  - 经典 HFS：MDB 解析、分配块参数、内嵌 HFS+ wrapper 定位
  - 目录遍历与文件读取抛 `NotImplementedError`（经典 HFS）

- **`mkit/sqlite_forensic.py`** —— SQLite 取证
  - WAL 解析与回放（帧头校验、salt、坏帧跳过并计数）
  - 删除记录恢复（freeblock / freelist 扫描，带置信度与 partial 标记）
  - 已删除表检测（freelist 页里搜 `CREATE TABLE` 残留）
  - 结构浏览、元数据（页大小 / 编码 / journal_mode / freelist_count）

### 重写

- **`mkit/xfs.py`** —— XFS v4 / v5
  - 超级块全字段（大端）、v5 的 CRC / meta_uuid / features_*
  - AG 头 AGF / AGI 定位与关键字段
  - inode 定位 `agno = ino >> (agblklog + inopblog)`
  - 目录：短格式（local）与块格式（extent）
  - 文件：**extent 格式**（`di_format == 2`）
  - B-tree 格式 inode（`di_format == 3`）抛 `NotImplementedError`
  - 原 agent 版本被 PowerShell 编码问题损坏，本次整文件重写

### 验证

`selftest_new.py` 45 项通过；以下模块的 `__main__` 自检通过：
squashfs / cramfs / romfs / hfs / xfs / sqlite_forensic / hashcalc / search /
carve / vdisk / luks / iso / exfat。

APFS B-tree：`ext/test_apfs_btree.py` 25 项通过，FS 树 1,032,191 条记录，
相邻记录在 `jkey_cmp` 下 0 处逆序。

### 已知问题

- squashfs 只支持 gzip / xz，lzma / lzo / lz4 / zstd 需要额外依赖
- xfs 不支持 B-tree 格式 inode，大目录 / 大文件会抛异常
- hfs 经典版只解析 MDB，不能遍历
- sqlite 删除记录恢复：`secure_delete=ON` / 已 VACUUM / 页被整理后不可恢复；
  被删行的主键常因 freeblock 头覆盖而丢失（其余字段可恢复）
- 未实现：btrfs、ad1、dmg

## [1.3.0] - 2026-11-15

APFS B-tree 遍历。

### 新增

- **`ext/apfs_btree.py`** —— 真正的 APFS B-tree 遍历（替换原来的猜测式实现）
  - 算法依据 apfs-fuse `ApfsLib/BTree.cpp`，逐项在真实检材上验算
  - 键**向前**排（`keys_start + k_off`）、值**向后**排（`vals_start - v_off`）
  - root 节点末尾 40 字节 `btree_info_t`，定长节点的键长/值长从这里取
  - 定长节点 TOC = `kvoff_t`(4B)，变长 = `kvloc_t`(8B)
  - 内部节点值固定 8 字节子 oid；`BTOFF_INVALID=0xFFFF` 表示 ghost
  - `walk()` / `lookup()` / `count_nodes()` / `dump_node()`
  - `jkey_cmp()` / `jkey_make()`：APFS 文件系统树的键序比较器
  - `resolve_tree_root()`：从 `apfs_omap_phys` 对象取真树根

- **`ext/apfs_omap.py`** —— omap 高层封装 `Omap.build()` → oid→paddr 查表
  - 自动取同 oid 的 **最大 xid** 版本
  - 明确拒绝非物理 omap（不猜）

- **`ext/test_apfs_btree.py`** —— 真实 CM-02.E01 上的验证脚本

### 修复（都是会导致静默错误的 bug）

- **虚树 vs 物理树搞混**：文件系统树的内部节点值是 **oid**，不是 paddr。
  直接当 paddr 读会得到 `nkeys=0 flags=0x0000` 的「空节点」，遍历静默返回 0 条。
  现由 `walk(resolve=...)` / `lookup(resolve=...)` 显式要求传入 omap 翻译器。
- **B-tree 下降方向写反**：内部节点应下降到「最后一个 `key <= target`」的子节点，
  原实现取第一个 `>=`，导致走错分支、叶子层查不到键。
- **`OBJ_PHYSICAL` 常量错**：应为 `0x40000000`，旧代码写成 `0x80000000`（那是 `OBJ_EPHEMERAL`）。
- **`nx_omap_oid` 不是树根**：它指向 `apfs_omap_phys` 对象，真树根在 `om_tree_oid@0x30`。
- **卷超级块字段偏移**：`apfs_omap_oid@0x80`、`apfs_root_tree_oid@0x88`、`apfs_volname@0x2C0`
  （之前用 0xC0 / 0x2D0，读出来的卷名少了 15 个字符）。
- **顺带发现旧扫描法的 bug**：它记录「卷 371006 → paddr 876153」是错的，
  876153 实际属于卷 371217（System 卷）。正确值是 873588。

### 验证（真实检材 CM-02.E01）

| 检查项 | 结果 |
|---|---|
| 容器 omap 条目数 vs `btree_info.key_count` | 6 = 6 |
| 卷 omap 条目数 vs `key_count` | 22,060 = 22,060 |
| 卷 omap 节点数 vs `node_count` | 275 = 275 |
| 卷 omap 翻译 oid 371007 | → paddr 900504 |
| **FS 树遍历条数 vs `key_count`** | **1,032,191 = 1,032,191** |
| `lookup(oid=2, type=3)` | 命中，val_len=108 |

记录类型分布：inode 153,571 / xattr 69,209 / sibling_link 143,987 /
sibling_map 96,414 / file_extent 175,595 / drec 249,406 / dirstats 22 / snap_name 143,987。

### 已知问题

- `BTNODE_HASHED` / `BTNODE_NOHEADER` 分支未实现（当前检材未出现）
- 加密卷（`OBJ_ENCRYPTED`）的 B-tree 未处理
- 快照树 `apfs_snap_meta_tree_oid` 未接
- 100 万条遍历约 100 s，瓶颈在 omap 逐节点翻译，未优化

## [1.2.0] - 2026-11-15

继续对标 LovelyCarve 补文件系统与容器。

### 新增

- **mkit/exfat.py** —— exFAT
  - VBR 解析（含 4Kn 扇区、双 FAT 标记）
  - 目录项三种类型：0x85 文件项 / 0xC0 流扩展 / 0xC1 文件名
  - 长文件名、时间戳、删除标记（条目类型 bit7）
  - NoFatChain 连续分配与簇链两种读取路径
  - unallocated_ranges() 供雕刻

- **mkit/iso.py** —— ISO 9660（含 Joliet / Rock Ridge）
  - 卷描述符扫描，优先 Joliet（UCS-2BE 文件名）
  - 目录记录双端字段解析、;1 版本号剥离
  - Rock Ridge 的 NM 替代名（POSIX 长名）
  - 递归遍历、按路径查找

- **docs/FEATURES.md** —— 功能覆盖矩阵
  - 逐项对照 LovelyCarve v1.3.0 的容器/文件系统/加密/分析能力
  - 标注 [*] 已实现并测试 / [~] 已实现未实测 / [ ] 未实现 / [-] 不做
  - 当前：26 项已实现并测试，5 项部分实现，65 项计划
  - 附「ESK 独有能力」与「推进顺序」

### 修复

- exfat.py 目录项类型比较漏了 in-use 位掩码：etype & 0x7F 得到 0x05，
  却拿去和 0x85 比，导致根目录永远解析为 0 项。改为比较 ENTRY_FILE_M = 0x05。

### 已知问题

- HFS / HFS+ 未实现
- exFAT 只在合成镜像上验过

## [1.1.0] - 2026-11-15

补 6 个模块，主要对着 LovelyCarve 的能力面找自己的空白。

### 新增

- **`mkit/hashcalc.py`** —— 哈希与校验
  - MD5 / SHA-1 / SHA-256 / **SM3**（GB/T 32905-2016，纯 Python 实现）
  - `stream_hash()` 分块流式，任意大小的镜像都不吃内存
  - `verify_ewf_hash()` 读 EWF 头部记录的采集哈希并重新计算比对
  - `tree_hash()` 目录树哈希
  - SM3 通过三条标准测试向量

- **`mkit/search.py`** —— 多编码全局搜索
  - ASCII / UTF-8 / UTF-16LE / UTF-16BE / GBK
  - 关键词与正则，宽编码下按 2 字节步进换算偏移
  - 分块扫描 + overlap，跨块边界不漏命中
  - `to_csv()` 导出 Excel 友好格式

- **`mkit/carve.py`** —— 签名文件雕刻
  - 16 种格式：JPEG PNG GIF BMP PDF ZIP RAR 7z GZIP RTF SQLite OLE2 PE ELF MP4 RIFF
  - 三种定尾策略：**LENGTH**（从头部算长度，最可靠）/ **TAIL**（找结束标记 + 校验）/ **CAP**（截断并标记）
  - SQLite 用 page_size × page_count 精确算长；PE 用节表算真实大小
  - `carve_unallocated()` 接未分配区间迭代器

- **`mkit/fat.py`** —— FAT12/16/32
  - 标准簇数阈值判定类型（先用 fat16 试算，超 65525 才认 FAT32）
  - 簇链跟踪、8.3 短名 + VFAT 长名、已删除条目（首字节 0xE5）
  - `unallocated_ranges()` 供雕刻使用

- **`mkit/vdisk.py`** —— QCOW2 v2/v3 与 VirtualBox VDI
  - QCOW2：L1→L2→数据簇三级映射，稀疏块补零，标志位掩码 `& 0x00FFFFFFFFFFFE00`
  - VDI：block map 解析，`0xFFFFFFFF` 视为未分配
  - `open_disk()` 按魔数自动识别 VMDK / QCOW2 / VDI

- **`mkit/luks.py`** —— LUKS1 / LUKS2 头部解析
  - LUKS1：cipher / mode / hash / payload offset / 8 个密钥槽的激活状态与 PBKDF2 迭代
  - LUKS2：JSON 元数据（偏移 4096）里的 cipher / pbkdf / slots / digests / segments
  - `strength_note()` 按迭代次数给密码强度线索
  - **不解锁**：`af_split/af_merge` 未在真实卷上验证，见「已知问题」

### 修复

- `fat.py` 初版把 `fat_size` 无条件从偏移 36 读（那是 FAT16 的 EBPB `drive_number`），
  导致 FAT16 镜像被误判、`data_off` 算到 TB 级。改为标准算法：先按 fat16 试算簇数，超阈值才读 fat32。
- `fat.py` 的 `volume_id` 偏移写反了（FAT32 应是 67，FAT16 是 39）。
- `luks.py` LUKS2 的 JSON 元数据应从**偏移 4096**（二进制头之后）读，不是 `header_size`。
- `luks.py` LUKS2 的 JSON 数值有 int 和 str 两种写法，加了 `_int()` 归一。

### 已知问题

- LUKS 只做到头部，不解锁。
- FAT32 只在合成镜像上验过逻辑，无真实 FAT32 卷回归。
- exFAT / HFS+ / Btrfs / XFS / SquashFS 未实现。

## [1.0.0] - 2026-11-15

首个公开版本。全部内容沉淀自 2026 年美亚杯参赛过程。

### 核心库 `mkit/`（28 模块 / 25,982 行）

- **镜像层**：`image`（EWF/裸镜像统一加载 + `SubImage` 分区切片）、`ewf`、`ewf_external`
- **分区层**：`volume`（MBR/GPT）
- **文件系统**：`ntfs`（MFT/属性/ADS/`iter_mft`）、`ext4`
- **注册表**：`regf`
- **平台痕迹**：`winart`、`winacct`、`appdata`、`sysconf`、`netart`、`linuxart`、`macart`、`iosart`、`mobile`
- **专项**：`stego`（隐写）、`wallet`（钱包/助记词）、`mail`（邮件）、`heif`（HEIC）、
  `iosbackup_crypto`（iOS 备份解密）、`online`、`chain`（证据链）、`aes`、`revkit`、`zipview`

### 扩展 `ext/`（34 模块）

- **APFS 文件级读取**：`apfs_map`（容器 omap B-tree 翻译）+ `apfs_fs`（卷文件系统树）
  - 补 `mkit.macart` 只到 `info()`/`volumes()` 的空白
- **虚拟磁盘**：`ans_c02vm2`（拆分稀疏 VMDK）、`webvm3_dev`（单文件 VMDK）、
  `ans_c02h_vmdk`、`ans_c02h_webvm`（base+snapshot 链式读）
- **LVM2**：`ans_c02h_lvm`（PV 标签 + `pe_start`）
- **VHDX**：`ans_c02_vhdx`、`ans_c02r_lib`
- **RAID5**：`com03_raid2`（缺块 XOR 重建）、`com03_raidfs`（重建后挂 ext4）
- **图像分析**：`q13_judge`（PNG 像素级同源判定）、`ans_78b_png`（PST 内嵌 PNG 提取）、
  `ans_78b_zlib`（zlib 容错解压 + 逐行反滤波）
- **通用**：`ans_lib`（MFT 索引 / `path_of` / `mft_find` / `read` / `dump`）

### 示例 `examples/`（6 个）

- `00_selftest.py` 环境自检
- `01_mount_ewf.py` 装载镜像、识别分区
- `02_ntfs_walk.py` NTFS 完整路径重建
- `03_apfs_read.py` APFS 容器扫描与文件读取
- `04_vmdk_lvm.py` VMDK → GPT → LVM2 → ext4 全链路
- `05_raid5.py` mdraid RAID5 缺块重建

### 文档 `docs/`

- `APFS.md` — 容器/omap/B-tree 技术笔记（含未解决问题与补完建议）
- `VMDK-LVM2.md` — VMDK / LVM2 / VHDX 结构与踩坑
- `RAID5.md` — mdadm 超级块、XOR 重建、三重验证

### 已知问题

- APFS 完整 B-tree 遍历未完成（TOC `voff` 约定未收敛），现用按记录类型模式匹配绕过
- APFS 快照 / FileVault 不支持
- LVM2 元数据区常读为全零，采用「单 segment、`start_extent=0`」假设
- RAID5 只实现 left-symmetric
- VHDX 未实现日志回放

---

<sub>ESK · **Calmgh06**</sub>## [1.7.25] - 2026-11-29

### 收尾：把结论固化，并把「做不到」分成四种状态

#### 1. `mkit/mql_exec.py`（542 行，自检 5 项）

运行时**代码页/数据段定位**与画像：

- `code_page_from_pool(va)` = `(va & ~0xFFF) − 0x1000`；数据段 = 代码页 `+0x1000`
  （实测 4 次运行偏差 0）
- `page_metrics()`：熵 / zero_frac / zero_run_ratio / ndist / ptr_frac / printable / exec_hints
- `is_code_page()`：**七判据逐条返回 `{criterion, ok, value, threshold}`**，
  不只给 bool；`prot` 未传时第 6 条记 `unknown` 而**不算失败**（避免假阴性）
- 真实代码页 dump 实测 **7/7 全过**：`ent=5.4761`、`zero_frac=0.2466`、
  `zero_run_ratio=0.4653`、`ndist=196`、`ptr_frac=0.082`、`prot&0xF0=32`、`printable=0.3315`
- `compare_pages()` 用于「同程序 vs 换程序」判别（实测 9.3% vs 76.6%）
- 筛选强度：全快照 **32101 个 4KiB 块 → 1 个**；自检里断言「8 字节指针数组噪声块必须被挡住」

#### 2. `mkit/mql_load.py`（运行时只读取池）

只读扫描终端私有区取池；**复用 `mql_pool` 的解析，不重写**；无权限时抛
`MqlLoadError` 而**不返回空结果冒充「没找到池」**。

#### 3. `mkit/mqldec.py` 阶段真相表（691 → 943 行，自检 102 → 119 项）

新增 `status` 键，把「做不到」分成四种，**不再混为一谈**：

| status | 含义 | 对应阶段 |
|---|---|---|
| `done` | 已实证可用 | identify / extract_header / locate_body / detect_body_codec |
| `conditional` | 有前置条件但可做 | **recover_strings**（需进程在跑 + 池已解码驻留；商业 EA 另需 `AllowDllImport=1` + `Expert=`） |
| `not_applicable` | **目标物不存在** | **decode_bytecode**（build 6361 装入即 JIT，MQL VM 字节码从不存在） |
| `blocked` | 目标物存在但当前方法拿不到 | decode_body / recover_imports / emit_mql |

`SOURCE_LEVEL_REACHABLE = False` 常量固定导出；`MISSING_EVIDENCE` 语义按阶段分叉
（`decode_bytecode` 那 4 条是「目标物不存在」的**证明清单**，`recover_strings` 那 4 条是
**取池前置条件清单**）。新增 17 项断言含：`done ⟺ status=="done"`、
`decode_bytecode` 证明恰 4 条且含 25s/4/4、12ms/3/3、9.3%/76.6%、首 96B 可解码。

#### 4. `docs/MQL_FINDINGS.md`（182 行，49 项索引）

EX4/EX5 全套实测结论汇编：33 条编号结论（每条带证据强度与数字）+ 11 项交付边界
（8 可交付 / 3 不可交付）+ **5 条作废结论**（R1 `EX4\0` 魔数误写、R2 熵判据当加密证据、
R3 代码页当源文件编码、R4 `bb_bg.bmp` 当锚点、R5 代码镜像「不驻留」）。

### FEATURES 同步

`docs/FEATURES.md` 的 EX4/EX5 行按事实改写：明确列出三条**不可达**
（体解码 / VM 字节码 / 可读源码），不再用 `[~]` 暗示「待办」。

### 验证

`mql_exec` 5 项、`mqldec` 119 项、`mql_load` 自检、`mql_pool` 5 项、
`mql_resource` 73 项、`mql_gtcheck` 7 项；`selftest_new` 45 项；
`selftest_all` 全量纳入后须 0 失败。

## [1.7.35] - 2026-11-29

### 第二批作废结论（R6–R9）：改正文档里的四处事实错误

本轮 8 条授权路线全部走完，其中两个代理各自推翻了既有结论。已写入
`docs/MQL_FINDINGS.md` 第 10 节（含第 9 节两处更正）。

| # | 作废内容 | 实测 |
|---|---|---|
| **R6** | `.pdata` 被壳加密 ⇒ 拿不到函数边界 | **明文**，87,283 条 RUNTIME_FUNCTION 全合法；序列化器真实边界 **`0x6BF50..0x6C5DF = 0x68F`**，`0x119` 只是前缀；函数尾是明文 `lea rsp,[rsp+0x48]; call 0x14348A100`；unwind flags=`0x18`(EH\|UH)+handler ⇒ 壳以异常驱动流 |
| **R7** | 写盘走 `.rdata` 槽 `0x2DA8560` | 运行期 = **`ntdll+0x62A30` = `RtlInitializeCriticalSection`**，非写盘 API；真写出点 **`+0x9C8F7`** → IAT `0x3610128 → KERNEL32!WriteFile` |
| **R8** | buffer 与磁盘「94~97% 相同」 | WriteFile 时刻 **diff = 0**（10,952 B 与 1,733,950 B 双侧 sha256 相同）；旧的 94~97% 是跨 run 比较（同源连编 10,376/10,140/10,578 全不同） |
| **R9** | `0x14006BF50` 是 EX5 序列化器 | **靶子错**：该地址编译期**完全不被触碰**（74,319 次轮询 0 变化、页保护恒 `0x20` 未可写）；冷调挂死在 `.cod0` 混淆器。**从第 36 轮起所有解 `0x119` 的尝试都打错靶子** |

### 8 路授权路线的最终结果

| 路径 | 结果 |
|---|---|
| 静态逆向 | 判死：`e8 rel32` 全无（5,991 条 call 全寄存器间接）、反射式 loader 不用 IAT、25 个函数体加密（8,730 B） |
| Unicorn 模拟 | 324,629 步卡在壳自建上下文；对代码节写入 0 次 ⇒ 不在盘上解密 |
| **WriteFile 打桩** | **成功**（18 槽/13 模块，`restored_ok=18 mismatch=0`，`MetaEditor64.exe` SHA256 未变），但只拿到成品 ⇒ 中间态不存在于写盘时刻 |
| 动态下断 | 调试启动死锁 + 体页只读 + 冷调挂死 + 靶子错 |

**体解码未解，四条已授权路径全部走完并否定。**
唯一剩余路线（待裁定）：在真写出点 `+0x9C8F7` 打桩下断，沿调用栈向上找真序列化器。

### 附：本轮新增的两个可用成果

- `mkit/x64lift.py`（786 行/6 项）：原生 x64 语义还原骨架；真实镜像 **138 函数 / 83,331 指令 / 3,902 内部边**；`pseudo()` 出伪代码，断言不含 MQL 关键字。**已知缺陷**：函数计数 231 偏高（prologue 被当强线索，1,233 处 prologue 有 1,096 处在函数体内）；调用图需寄存器常量传播（镜像 0 条 `e8 rel32`）
- `mkit/mql_dyn.py`（469 行/6 项）：动态调试最小面；`patch_byte`/`restore_byte` 配对复原自检（含异常路径）；纠正了 `MODULEENTRY32W` 的 `szModule` 偏移（`0x30` 而非 `0x20`，后者是 `modBaseSize`）

## [1.7.34] - 2026-11-29

### 新增 `mkit/mql_dyn.py`：动态调试最小面（授权后新增）

负责人授权动态调试后新增。**只做 6 个函数**（`__all__` 恰 6 项），刻意不扩张：

| 函数 | 作用 |
|---|---|
| `MqlDynError(ValueError)` | 统一错误（带 `GetLastError` 原文） |
| `find_mt_process()` | **复用** `mql_load.list_mt_processes()`，筛 `metaeditor`/`terminal64` |
| `image_base(pid, module)` | Toolhelp32 模块快照取基址（ASLR 后必须运行期读） |
| `read_at(pid, va, n)` | `OpenProcess(VM_READ\|QUERY)` + `ReadProcessMemory` |
| `patch_byte(pid, va, new)` | **先读原字节再写**，返回 `{va, orig, new, restored: False}` |
| `restore_byte(pid, va, orig)` | 写回原字节 |

**写内存须在 `finally` 里复原** —— 这条写进了两个函数的 docstring，并有一条专门自检
（「patch 后中途 raise → finally 复原」）。实测复原证据：

```
before        = b'ABCDEFGH'
patched_read  = b'\xccBCDEFGH'      # 首字节 0xCC
after restore = b'ABCDEFGH'         # 逐字节相等
```

#### 纠正一处 ABI 错误（任务书写错的）

任务书说 `MODULEENTRY32W` 的 `szModule` 在偏移 `0x20` —— **实际 `0x20` 是 `modBaseSize`，
`szModule` 在 `0x30`**。若照字面硬编码会「把模块大小当模块名」。实现改用 `ctypes.Structure`
按真实 ABI 自动对齐，未硬编码。旁证：`image_base(自身, 'python.exe')` 与
`'python311.dll'` 均取到正确基址，查无模块时抛 `MqlDynError`。

#### 未做（刻意留给后续）

`set_sw_breakpoint` / `wait_debug_event` / `dump_function` / 反汇编 —— 本轮只要最小面跑通。

### 验证

`mql_dyn` 自检 6 项全过（含平台守卫、无进程跳过、自身标记读回、patch/restore 逐字节复原、
异常路径复原、非法 pid/va 各 2 例）；`selftest_all` 0 失败。

## [1.7.33] - 2026-11-29

### 新增 `mkit/x64lift.py`：原生 x64 镜像的语义还原骨架（授权后新路线）

负责人授权「允许第三方依赖 + 可转 x64 语义还原」后新增。**capstone 为可选依赖**
（`try: ... _CAPSTONE_OK`），缺失时抛 `X64LiftError` 而不静默降级 —— 包级「零第三方依赖」
契约未破。

- `disasm(data, base=0, limit=None)` / `find_functions(data, base=0)` /
  `basic_blocks(insns)` / `call_graph(funcs, insns)` / `pseudo(func, insns)` / `report_mirror()`
- 函数识别三线索并集：**prologue 模式 + `ret`/`int3` 收尾 + 直接 `call`/`jmp` 目标**
- `pseudo()` 输出**伪代码骨架**：逐基本块一行注释头 + 关键指令（call / 立即数 mov /
  cmp / test / 跳转 / ret）转可读行，其余折叠；**头部固定声明「伪代码」「不可编译」
  「不是 MQL」**，自检断言输出不含 `OnTick`/`OrderSend`/`#property`

#### 真实镜像实测（商业 EA，405,504 B，熵 6.095）

| 指标 | 值 |
|---|---|
| 函数数 | **231** |
| 指令数 | **83,331** |
| 基本块数 | **19,086** |
| 平均函数 | 1,733.0 B / 351.3 条 |
| 覆盖率 | **100%**（未解析 0 B） |
| `ret` / `int3` / `call` / `jmp` | 152 / 83 / 5,991 / 1,795 |

**一条关键实测**：两段真实代码里 **`call` 100% 是寄存器间址**（`call r8/rax/r9…`），
`e8 rel32` 直接调用 **= 0**。所以镜像的静态 `call_graph` 边为空是**真实形态而非缺陷**
—— JIT 产物不使用直接调用（地址编译期未知），函数切分只能靠 prologue/ret/int3/jmp 三线索。

4096 B 代码页（熵 5.476）另测：900 指令 / 5 函数 / 143 块。

#### 未还原的语义（docstring 明列，不含糊）

表达式重建 / AST、类型推断、变量名与函数名恢复、控制流结构化（if/while）、
数据流与常量传播、过程间完整调用图（`call reg` 多不可解析）、异常与展开段
（`.pdata`/`.xdata`）、代码数据分离（纯线性扫描）、浮点 SIMD 数值语义、可编译产物。

**范围 = 函数/基本块边界 + 关键调用/比较/分支的可读索引。** 它不是 MQL，也不承诺语义完整。

## [1.7.32] - 2026-11-29

### 重新分类：**导入表还原其实已部分达成**（此前误标为「未达成」）

与上一轮「骨架」同类的问题：我把「导入表还原」笼统标成未达成，但 MQL 程序的**导入表**主要有两类，
其中一类**已经在仓库里跑通了**：

| 导入类型 | 载体 | 状态 |
|---|---|---|
| **iCustom / 指标与 EA 依赖**（`Indicators\*.ex5`） | **运行时池**（`mql_load` harvest 到的解码串，D1/D3） | ✅ **可还原**：实测拿到 9 条 `Indicators\*.ex5` 明文路径 |
| 同上，但试图从**静态资源表** `type==4` 取 | 资源记录表 | ⚠️ **仅 2 条**且其中 1 条是 `cfp_logo.bmp` 占位（size=0），**不足以当导入表用** |
| DLL / Win32 API 名 | 体内部（随体被 RVA 混淆表 + 逐函数内联解密覆盖） | ❌ 静态不可行 |
| MQL 内置 API 名（`OrderSend` 等） | **编译后根本不落盘**（已实测：21 个名 × 11 种编码 × 全键 XOR/ADD/ROL 全 0 命中） | ❌ 目标物不存在 |

也就是说，取证上最有价值的那类导入 —— **「这个 EA 依赖哪些其它指标/EA」** —— **是拿得到的**。
`mql_emit.emit_skeleton()` 已经把它输出成 `// iCustom(...)` 注释行。

因此该项的正确标注是 **`[~]` 部分达成**，而非未达成：
- 已达成：iCustom 依赖清单（资源表 type==4，明文名可读）
- 不可达成：DLL/API 名（体解码 + 编译期不落盘，两条独立原因）

已同步更新 `docs/FEATURES.md` 与本文件的交付边界表述。

### 四件交付的更新终态

| 交付项 | 终态 |
|---|---|
| 字符串表还原 | ✅ 达成（实盘 494/副本、jaccard 0.915、GT 20/20） |
| **导入表还原** | 🟡 **部分达成**（iCustom 依赖可还原；DLL/API 名不可） |
| 字节码指令流 | ❌ 目标物不存在（装入即 JIT） |
| MQL 风格骨架 | ✅ 达成（`mql_emit`，全注释占位） |

## [1.7.31] - 2026-11-29

### 新增 `mkit/mql_emit.py`：把「骨架」这件可交付物做实（951 行 / 57 项自检）

此前把目标里「输出 MQL 风格源码的反编译骨架」与「反编译出源码」混为一谈，导致该项一直标未达成。
实际上**骨架可做**，源码不可做 —— 两者是两件事。

- `basis(findings)`：固定 7 项 `{what, present, count, note}`，**缺项也占位**；
  `pool` 空时明写「未取到运行时池：代码里的字面量无法还原」；
  `bytecode` / `symbols` 恒 `present=False`（依据 E1/E6/E7）
- `emit_skeleton(findings, style="mq5")`：六段固定结构
  1) 头注释块：**第一句就写「本文件是骨架，不是反编译输出」** + 生成依据 + 缺失项
  2) `#property` 段（**整段注释掉**）
  3) 资源/依赖：`// #resource "..."` 与 `// iCustom(...)` 注释行
  4) 常量区：池串里标识符/路径/URL → `// const string S_xxx = "...";`
  5) `OnInit/OnTick/OnStart` 三空壳 + 每个 3 条 TODO
  6) 不可达声明（VM 字节码/符号表不存在、JIT）+ A1–F11 依据编号索引
- **编号内容寻址**：`S_` + sha256 前 8 位。理由：按排序位置编号会被"插入一个串"整体推移，
  内容寻址则同串永远同号 —— 已实测「打乱池顺序编号不变、追加串不改旧编号」
- `emit_report()`：`{skeleton_chars, sections, missing, honest_notes, basis, counts, section_line_counts}`

### 防伪造的硬约束（写进自检）

- 断言输出**不含任何非注释行**
- 断言**不存在以 `void `/`int `/`double `/`bool `/`string ` 开头行**
- 断言**无 `if/for/while/switch` 行**
- `#property` 与三个入口**一律注释化** —— 若写成真 `void OnInit(){}` 或真 `#property`，
  会在 MQL 编辑器里冒充「可编译的真实程序」，违背「骨架 ≠ 输出」的定位

**这说明一件事**：`mqldec.emit_mql()` 仍抛 `NotImplementedError`（那才是"反编译出源码"，不可达），
而 `mql_emit.emit_skeleton()` 输出的是**另一件东西** —— 已确证信息的 MQL 风格轮廓。
两者不矛盾，前者是目标，后者是可交付的中间产物。

### 验证

`mql_emit` 57 项自检全过（空输入仍出 5067 字符骨架且列全缺失项；同输入两次逐字节一致；
中文与 `Indicators\X.ex5` 往返不破）；`selftest_new` 45 项；`selftest_all` 0 失败。

## [1.7.30] - 2026-11-29

### 壳解密实测：**静态不可行**（体解码的唯一入口已摸到底）

序列化器核心 callee = `0x14006BF50`（RVA 0x6BF50），**其函数体本身即被加密的 0x119 字节**
—— 这从反面证实「壳 stub 解密是读出序列化算法的唯一入口」。

**实测否证（全部有地址/字节证据）**

- 核心 decryptor `0x1434A0C23` **不是单字节 XOR 循环**，而是**控制流扁平化算术块**，
  按 4 字节字处理（`xor → bswap → ror → neg → xor`），密钥来自立即数 + 栈 + 寄存器；
  **未能化简成可逆闭式**（154 条反汇编已存档）
- 返回地址改写的 imm32 **既非密文偏移也非长度**（`0x14341E860 − 0x4357789F = 0xFFEA6FC1`
  不在镜像内，硬否证）；`lea rsp,[rsp+X]` 的 X 分布 0x08..0x48 共 510 处，每 stub 现场定参
- 尝试解 0x119 字节密文**失败**：单字节 XOR 全 256 键、立即数派生 key、4/8 字节周期 key
  全排除；解出物无 `push/sub rsp/call/ret` 结构
- **判据自否**：stub 改写返回地址 ⇒ 执行流不回该偏移，这段可能是**数据块而非逐指令代码**，
  因此「解出可执行 x64」这个判据本身可能不适用
- 写盘链路确认走 `.rdata` 混淆表：`0x141922261` → 槽 `0x142DA8560` → `0x2DAB3F8`
  → **熵 7.41 加密派发区**

**卡点五条**：选择性函数体加密 / 返回地址改写 + 计算跳转 / **TLS 自解密链本身又被 stub
包裹（层层自解，无干净根解密器）** / API 走 821 槽二级间接 / 壳体无明文↔密文对。

**出路两条，均越过本项目纪律**：动态调试（需注入）或 Unicorn 级模拟（需第三方依赖）。
两条都只到「体解码算法」，**都不会产出可读源码**。是否越界由项目负责人决定。

详见 `docs/MQL_FINDINGS.md` 第 9 节。

## [1.7.29] - 2026-11-29

### `mql_load` 实盘复验通过（唯一一个离线判据 → 真实环境闭环的模块）

用 shipped 默认参数（`CANDIDATE_STEP=2`、`only_private=True`，**零 monkeypatch**）在真实
`terminal64` 上跑 **5 次**（TL 商业 EA 3 次 / GT 脚本 2 次），`OpenProcess(VM_READ|QUERY)`
**5/5 err=0**。

#### 四项判据（旧 → 新）

| 判据 | 旧 | 新 | 判 |
|---|---|---|---|
| TL 池覆盖（目标 ~456/456） | align16：11/1 条、真链 0；align2 monkeypatch：456/456 | **每副本 491→494 单链**；离线同字节复算 R=466 → L=494、**R_missing=0** | 达标（高于目标） |
| GT 脚本池（目标 20/20） | 默认 **0/20** | **20/20 ×2**，`only_ref=0` | 达标 |
| `unreadable_regions`（预期 28–30） | 28–30 | TL 30/31/31、GT 29/29，`read_failures=0` | 上界 +1，已归因 |
| `evidence` | 全 `partial`、`verified=0` | **仍 `partial`、`verified=0`（5/5）** | 口径未放宽 |

#### 数字对照

- TL distinct：**72（旧默认）→ 504/504/505**（38 条含 `\t\r\n` 的多行串已回）
- TL 与参考池 **jaccard 0.9154 / 0.9154 / 0.9136**（旧 align2 为 0.699，旧默认为 0–2 条）
- TL 对 dump 全量池：**494/512 = 0.9464**
- `scan_process.pools`：21 → **982**；`harvest.pools`：518 → **1074**
- 扫描量：388 MB → **173 MB**（`only_private` 挡掉 417 个 `MEM_IMAGE` 区）
- 耗时：6.2 s（旧默认）/ 30.3 s（旧 align2） → **1.8–2.1 s**

#### 两处差异逐条查清（不是靠解释糊过去）

1. **`only_ref` 4 条**：`0ࣙƷ`、`⌥ঀ` 是低信号假串（`harvest.py` 收、新判据拒）；
   `TL Copy Matrix Pro`、`SENDER 0 broadcasting · ` 是**上一实例的运行时渲染串**，
   本实例只有模板 `TL Copy Matrix Pro v1.00` / `SENDER %I64d broadcasting · %s`
   ⇒ 进程状态差异，不是漏读。
2. **`unreadable` 31 从哪来**：只读探针证明 `PAGE_GUARD` 区 = 30，**全部 MEM_PRIVATE**
   （每区 `+0x3000` 栈保护页），**非保护区首屏读失败 = 0** ⇒ `unreadable` 100% 是私有
   保护页；30↔31 是同一进程相隔 ~2 s 采样时栈保护页数量的抖动。
   **`verified` 的 `unreadable_regions==0` 硬条件原样保留**，因此 `evidence` 仍是 `partial`。

#### 硬约束核验

ESK 下 20:19 之后**无任何文件 mtime 变化**；`mql_load.py` 仍为 20:15:33 / 78,658 B；
`__pycache__` 目录数 **0**；未 commit；目标进程只读（无 `WriteProcessMemory` /
`CreateRemoteThread` / hook / 注入）；`stdlib + ctypes`、不联网。

### 这条为什么值得单独记一笔

上一版 `mql_load` 是**离线自检 8 项全过、实盘一条真池都测不到**（与参考池 distinct 交集 0）。
根因是「记录头 16 字节对齐」这条判据在**进程内存里不成立**：池两块堆副本里 `type=2` 的
`pos%16` 分别是 ≡4（466/466）与 ≡0（466/466），而旧实现只枚举 16 的倍数 ⇒ 0/466 通过。

这正是本项目反复出现的模式：**离线/合成样本通过 ≠ 真实环境可用**。
`mql_load` 是第一个把这个缺口真正补上的模块。


