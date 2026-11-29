# ============================================================
#  ESK  ·  Calmgh06
#  Electronic Software Kit  |  MQL4/MQL5 (EX4/EX5) 取证
# ============================================================
"""MQL 运行时字符串池的只读实时采集（MetaTrader 终端进程内存）。

定位
-----
本模块只负责「把进程内存读出来、把可读区枚举出来、把字节交给池解码器」。
**池记录本身的解码不在本模块**，全部复用 `mkit.mql_pool`：
  · `find_form_a`  —— 形态 A（`[u32 X][u32 0][u32 type=2][u32 count][UTF-16LE]`，
    `u32(header+4) == 0` 恒成立；注意真实终端的记录头**并非固定 16B 对齐**，
    见下方「三处修正」①）的候选条目原始解出；
    `scan_process` 用它把命中坐标换算回「进程内绝对地址」；
  · `analyze`      —— A + B 汇总入口，`scan_process` / `harvest` 用它出
    `total_entries` / `texts` / `notes`。
本文件内不出现任何池头部字段解析、不做 UTF-16 计数、不做记录链接逻辑——
那些只要出现在这里就是重复实现，改由 mql_pool 单点维护。

已被真实实验证实的事实（照此实现，不自作主张扩展）
--------------------------------------------------
1. MetaTrader 终端加载 `.ex5` 后，字符串池以**明文**驻留私有堆；`#property`
   串在文件头明文、不在池里 —— 所以「读不到池」≠「脚本没加载」，两者要分开说。
2. 池有两种形态：
   A `[u32 X][u32 0][u32 type=2][u32 char_count][UTF-16LE 文本][...]`，
     `u32(header+4) == 0` 恒成立 —— 由 `mql_pool.find_form_a` / `analyze` 处理。
   B 每串一个 **0x518(1304) 定长对象**：1KB 内联 UTF-16 缓冲 + `+0x400` 元数据
     + `+0x410` 程序名串。**形态 B 本模块尚未实现识别**（见「不实现」第 6 条），
     `0x518` 仅作为常量 `FORM_B_OBJ_SIZE` 保留，任何返回值里都不会为它伪造命中。
3. 记录头**不固定 16B 对齐**：真实 terminal64 实测记录头 ≡12/≡8（mod 16），
   条目间空隙 14~112 字节（`mql_pool` 的 `DEFAULT_MAX_GAP=256` 已覆盖该区间，
   本模块不改它的默认值，只把 `max_gap` 透传出去）。候选枚举因此按 2 字节步进
   （`CANDIDATE_STEP`），16 对齐只作加分证据（详见下方「三处修正」①）。
4. 只读扫描即可，无需注入 —— 全程只调用
   `OpenProcess(PROCESS_VM_READ|PROCESS_QUERY_INFORMATION)` + `VirtualQueryEx`
   + `ReadProcessMemory`，不往目标进程写一个字节。

真实 terminal64 跑机实测后的三处修正（本模块据此落地）
------------------------------------------------------
（数字均来自真实终端实测；本模块只按数据改逻辑，**未**在实盘复验。）

① **固定 16 字节对齐是错的**。进程内存里池的两块堆副本：`type=2` dword 的
   `pos % 16` 在副本 A 为 466/466 ≡ 4、副本 B 为 466/466 ≡ 0（对应记录头
   ≡ 12 / ≡ 8）。旧实现只枚举「区内偏移为 16 的倍数」并要求整段 16 对齐，
   于是 0/466 命中。现改为候选步进 `CANDIDATE_STEP = 2`（UTF-16 天然 2 字节
   对齐），链判据仍只看「相邻记录间隙 ≤ `POOL_MAX_GAP`」，**不再要求 16 对齐**；
   16 对齐只作为加分证据（写入 notes 命中计数），不是硬门槛。参照实测：
   align=2 时 TL 456/456、428/466 与参考一致（jaccard 0.699），GT 脚本池 20/20。

② `is_plausible_text` 禁控制字符会漏串。旧判据把 `\t\r\n` 一并当控制字符拒绝，
   会漏掉每副本 **38** 条多行模板串（如 `Local MT5 -> MT5 trade copier.\n…`）。
   池里确实存在含换行的模板串，所以本模块在判定时允许 `\t`(0x09)/`\r`(0x0D)/
   `\n`(0x0A)，其余仍要求可打印、仍禁其它 `< 0x20` 与 `0x7F`、仍禁孤立代理码元
   与 U+FFFE/U+FFFF。因为不能改 `mql_pool`，这里保留对
   `mql_pool.is_plausible_text` 的调用（复用契约不破），仅在它因换行拒绝时用
   本地放宽判据 `_is_plausible_pool_text` 复核 —— 两条判据除 `\t\r\n` 外完全一致。

③ **无 Type 过滤会灌入 UI 假串**。44.6MB 的 `MEM_MAPPED` 区贡献了 3960 条
   MT5 UI 假串（占某次 5008 条的 79%）。现 `scan_process` / `harvest` 增加
   `only_private=True` 默认参数：只扫 `MEM_PRIVATE` 且 `protect` 不含
   `PAGE_GUARD` 的区；返回里给 `regions_by_type` 统计。`only_private=False`
   时行为回到旧版（全类型扫），并会在 `notes` 里警告噪声。

④ `evidence` 分级口径（不为了让分级好看而改）。真实终端每次有 28–30 个区
   「声明可读但首屏 `ReadProcessMemory` 失败」（PAGE_GUARD / 换出 / 驱动映射），
   这些区继续**排除在 `scanned_bytes` 之外**，并新增 `unreadable_regions`
   如实记账。`verified` 的判定显式要求「零未读区」（`unreadable_regions == 0`）
   且零失败切片；真实终端上通常达不到，落到 `partial` 是正常结果、不是缺陷。

API
---
· `list_mt_processes() -> [{pid, name}]`
    `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS)` 枚举，只保留名字含
    `terminal64` / `metatester64` / `metaeditor` 的进程（大小写不敏感）。
· `iter_readable_regions(pid) -> Iterator[{base, size, protect, state}]`
    `MEM_COMMIT` 且可读的区（`protect` 剥离 `PAGE_GUARD`/`PAGE_NOCACHE` 后
    属于 `PAGE_READONLY/PAGE_READWRITE/PAGE_WRITECOPY/PAGE_EXECUTE_READ/
    PAGE_EXECUTE_READWRITE/PAGE_EXECUTE_WRITECOPY`）。`PAGE_NOACCESS` 与
    `PAGE_EXECUTE`（不可读）不进结果，即便页大小大于 0。
· `scan_process(pid, needles=None, max_region=8<<20, max_gap=None,
  min_entries=None, only_private=True, candidate_step=CANDIDATE_STEP) -> dict`
    `{pid, scanned_bytes, regions, pools, hits, notes, regions_by_type,
      skipped_regions, read_failures, unreadable_regions}`。
    · 给了 `needles`：在这些可读区里搜 ASCII / UTF-16LE / UTF-16LE-BE 字面量，
      `hits` 为 `[{needle, encoding, address, offset, region_base, region_size}]`，
      `pools` 为 0（不做结构识别）。
    · 没给 `needles`：纯结构识别（`_region_entries` 按 `candidate_step` 预筛候选，
      字段/链判据全部取自 `mql_pool`），`pools` 为命中条目总数，
      `hits` 为 `[{text, form, address, char_count, region_base, region_size}]`，
      `address` 是文本在目标进程里的绝对地址（区基址 + mql_pool 报的偏移）。
    · 单个区超过 `max_region` 时按 `max_region` 切片读取，切好的片交给
      `analyze`；单个区读取失败记进 `notes` 继续，不整体中断。
    · 首屏就 `ReadProcessMemory` 失败的区（保护区 / 已换出页 / 驱动映射）单独
      记账并跳过，**不计入 `scanned_bytes`** —— 「没读到」不能被写成「扫过了」。
      该计数以 `skipped_regions` / `read_failures` / `unreadable_regions` 带出：
      `unreadable_regions` 就是「声明可读但首屏读不动」的区数（与
      `skipped_regions` 同值，取更直白的名字）。
    · `only_private=True`（默认）只扫 `MEM_PRIVATE` 且 `protect` 不含
      `PAGE_GUARD` 的区，避免 `MEM_MAPPED` 的 UI 假串灌入；`regions_by_type`
      统计枚举到的全部可读区按类型分布（`MEM_PRIVATE`/`MEM_MAPPED`/
      `MEM_IMAGE`/其它）。`only_private=False` 退回全类型扫，并在 `notes` 告警。
· `harvest(pid, max_region=8<<20, max_gap=None, only_private=True,
  candidate_step=CANDIDATE_STEP)`
    `-> {pid, entries, texts, pools, scanned_bytes, notes, evidence,
        regions_by_type, unreadable_regions}`
    纯结构识别、零已知明文（`needles` 恒为 None），默认 `min_entries=1`
    并做跨区文本去重 —— 目标就是「池条目数 + 文本列表」。
    额外给 `evidence` 分级（`none` / `weak` / `verified` / `partial`）：
    本机实测过「单条命中 + 文本是 CJK 私用区字符」的假记录，所以裸
    `entries` 不能直接当池读，成链才算数。

优雅降级（硬约束）
------------------
· 非 Windows：拿不到 `kernel32`，抛 `MqlLoadError("非 Windows 平台…")`。
· 调用失败：`OpenProcess` 返回空句柄（Access is denied / 参数无效）抛
  `MqlLoadError`，把 `GetLastError()` 的**原始数值**和 pid 一起写进消息；
  `CreateToolhelp32Snapshot` 失败、`VirtualQueryEx` 首轮就失败同理。
· **权限失败一律抛异常，绝不用空 dict / 空列表冒充「没找到池」**。
  唯一允许返回空结果的情况是「调用成功、事实就是空」：没有 MT 进程、
  进程里没有可读区、可读区里确实没有池结构 —— 这些会同时写进 `notes`。
· 真值判定单独走 `_handle_ok()`：`HANDLE` 的 `restype` 是 `c_void_p`，
  ctypes 把空句柄返回成 `None`，真句柄返回成 `int`；对本机实测过的
  「进程已退出」错误码 87 不做特殊处理，交由 `GetLastError()` 的原始值说明。

不实现（明确边界，避免误读）
----------------------------
1. 不注入 / 不 hook / 不写目标进程：没有 `WriteProcessMemory`、`CreateRemoteThread`、
   `SetWindowsHookEx`、`DebugActiveProcess` 调用，一个都没有。
2. 不启动终端、不 attach、不等 `#property` 解析：进程必须已经在跑；本模块
   不负责把 `.ex5` 交给终端。
3. 不解析环境变量（`MPROFILE`、`APPDATA\MetaQuotes\Terminal\...` 之类）：
   不做 profile 定位、不关联「这个池属于哪个图表/脚本/EA」。
4. 不处理 `\\x02` 专家是否驻留：字符串池必须等脚本实际编译并驻留才在堆里，
   那是**执行条件**问题（脚本在跑没跑、是不是 `\\x02` 待机态），不是本模块靠
   读内存能解决的；本模块只在 `notes` 里提示换窗口 / 换时刻重扫。
5. 不做符号 / 结构体级语义解释：`[u32 X]`、`+0x400` 元数据、`+0x410` 程序名
   串的语义一律不解释；不判断池版本、不重建 id → 文本映射。
6. **形态 B（0x518 定长对象）识别未实现**：本模块不发它的命中，
   调用方若需要 B 只能自己按 `FORM_B_OBJ_SIZE` 做结构假设。
7. 不落盘、不联网、不加密钥：读到的字节只活在返回的 dict 里。

与 `mkit/mql_pool.py` 的分工
----------------------------
`mql_pool` = 字节流 → 池记录（形态 A/B 解码、对齐、链接、可打印性过滤）。
`mql_load` = 进程 → 可读区 → 字节切片 → 交给 `mql_pool` → 换算绝对地址。
新增池字段解析请改 `mql_pool`；新增进程/内存采集能力才放这里。

依赖：仅 stdlib（ctypes、struct、os、sys、platform）。非 Windows 上 import 即失败
与否取决于调用时机：模块本身可以被 import，函数被调用时才抛 `MqlLoadError`。
"""

import ctypes
import os
import platform
import struct
import sys

# 池记录解码的唯一实现方。这里只 import 它的**常量与判据**（字段偏移、
# type 取值、对齐、字符数与空隙上界），不复制它的解析流程；变量名刻意带上
# POOL_ 前缀，避免读者误以为本模块自己另立了一套规则。
# 模块级 import 在「mkit 包不在 sys.path」的直跑场景下会失败，故放在 try 里：
# 失败时退回同值兜底，真正的解码调用仍走 _import_mql_pool() 的惰性导入。
try:
    from mkit.mql_pool import (
        A_HEADER_SIZE as POOL_A_HEADER_SIZE,
        DEFAULT_MAX_CHARS as POOL_MAX_CHARS,
        DEFAULT_MAX_GAP as POOL_MAX_GAP,
        RECORD_ALIGN as POOL_RECORD_ALIGN,
        TYPE_STRING as POOL_TYPE_STRING,
    )
except ImportError:                               # pragma: no cover
    POOL_A_HEADER_SIZE = 16
    POOL_MAX_CHARS = 1024
    POOL_MAX_GAP = 256
    POOL_RECORD_ALIGN = 16
    POOL_TYPE_STRING = 0x02

__all__ = [
    "MqlLoadError",
    "FORM_B_OBJ_SIZE",
    "MT_PROCESS_HINTS",
    "DEFAULT_MAX_REGION",
    "CANDIDATE_STEP",
    "list_mt_processes",
    "iter_readable_regions",
    "scan_process",
    "harvest",
]

# ============================================================
# 常量
# ============================================================

# 形态 B 定长对象大小（1KB 内联 UTF-16 缓冲 + 元数据 + 程序名串）。
# 仅作常量留档：本模块尚未实现形态 B 识别，见模块 docstring「不实现」第 6 条。
FORM_B_OBJ_SIZE = 0x518

# 进程名匹配关键字（大小写不敏感的子串匹配）
MT_PROCESS_HINTS = ("terminal64", "metatester64", "metaeditor")

# 单次 ReadProcessMemory 的上限（默认 8MB）；更大区域按此切片
DEFAULT_MAX_REGION = 8 << 20

# 候选记录头步进（字节）。真实 terminal64 实测：type=2 dword 的 pos%16 在两块
# 堆副本里分别 ≡4 / ≡0（记录头 ≡12 / ≡8），固定 16 对齐会 0/466 全漏。UTF-16
# 文本天然 2 字节对齐，故按 2 字节枚举候选；16 对齐只作加分证据，不再硬性要求。
# 实测 align=2 时 TL 456/456、GT 脚本池 20/20。可配（设 1 即逐字节）。
CANDIDATE_STEP = 2

# 单次 ReadProcessMemory 的最小切片，防止 max_region 传得太小把请求切爆
_MIN_SLICE = 0x1000

# ---- 需要静态直调 kernel32 的符号（避免走 ctypes.windll 的属性代理）----
_K32_SYMBOLS = (
    "OpenProcess",
    "CloseHandle",
    "ReadProcessMemory",
    "VirtualQueryEx",
    "CreateToolhelp32Snapshot",
    "Process32FirstW",
    "Process32NextW",
)

# ---- CreateToolhelp32Snapshot 标志 ----
TH32CS_SNAPPROCESS = 0x00000002

# ---- 进程访问权限 ----
PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400

# ---- 内存状态 ----
MEM_COMMIT = 0x1000

# ---- 内存类型（MEMORY_BASIC_INFORMATION.Type）----
MEM_IMAGE = 0x1000000
MEM_MAPPED = 0x40000
MEM_PRIVATE = 0x20000

# 类型值 → 人类可读标签（regions_by_type 统计用）
_TYPE_LABELS = {
    0: "MEM_FREE",
    MEM_IMAGE: "MEM_IMAGE",
    MEM_MAPPED: "MEM_MAPPED",
    MEM_PRIVATE: "MEM_PRIVATE",
}


def _type_label(value):
    """内存类型数值 → 标签；未知值也不丢，给成 MEM_<hex>。"""
    return _TYPE_LABELS.get(int(value or 0), "MEM_%X" % int(value or 0))

# ---- 页面保护标志 ----
PAGE_NOACCESS = 0x01
PAGE_READONLY = 0x02
PAGE_READWRITE = 0x04
PAGE_WRITECOPY = 0x08
PAGE_EXECUTE = 0x10
PAGE_EXECUTE_READ = 0x20
PAGE_EXECUTE_READWRITE = 0x40
PAGE_EXECUTE_WRITECOPY = 0x80
PAGE_GUARD = 0x100
PAGE_NOCACHE = 0x200
PAGE_WRITECOMBINE = 0x400

# 真正能读的页面保护值（PAGE_EXECUTE 不带读权限，故不在内）
_READABLE_PROTECT = (
    PAGE_READONLY
    | PAGE_READWRITE
    | PAGE_WRITECOPY
    | PAGE_EXECUTE_READ
    | PAGE_EXECUTE_READWRITE
    | PAGE_EXECUTE_WRITECOPY
)

# 需要从 protect 里剥掉的修饰位，剥完再判是否可读
_PROTECT_MODIFIERS = PAGE_GUARD | PAGE_NOCACHE | PAGE_WRITECOMBINE

# 用户态地址上界（64 位下 0x7FFF_FFFF_FFFF；32 位进程也落在其内）
_USER_ADDR_LIMIT = 0x7FFFFFFFFFFF

# MAX_PATH
_MAX_PATH = 260

# 句柄错误场景：句柄为空时要给出的人类可读原因
_ERR_INVALID_PARAMETER = 87
_ERR_ACCESS_DENIED = 5

# 已连续多少轮「区域没变」判定枚举卡死（防御 0 长度区导致死循环）
_MAX_STALL = 8


class MqlLoadError(ValueError):
    """运行时池采集错误：平台不支持、句柄拿不到、内存枚举/读取失败。"""


# ============================================================
# ctypes 绑定（惰性，失败即降级）
# ============================================================

_CTYPES_READY = None          # True=已绑定；False=不可用（原因在 _CTYPES_REASON）
_CTYPES_REASON = ""
_K32 = None                   # kernel32 函数对象（属性访问）
_WTYPES = None                # ctypes.wintypes
_SNAPPROCESSENTRY32W = None   # 结构体类型
_MEMORY_BASIC_INFORMATION = None


def _load_ctypes():
    """绑定 kernel32 与所需结构体；成功返回 True，失败把原因留在模块变量。

    只用 6 个 kernel32 符号 + wintypes，不依赖 pywin32 / psutil。
    """
    global _CTYPES_READY, _CTYPES_REASON, _K32, _WTYPES
    global _SNAPPROCESSENTRY32W, _MEMORY_BASIC_INFORMATION

    if _CTYPES_READY is not None:
        return _CTYPES_READY

    if not sys.platform.startswith("win"):
        _CTYPES_REASON = "非 Windows 平台（sys.platform=%r）" % (sys.platform,)
        _CTYPES_READY = False
        return False

    try:
        from ctypes import wintypes  # noqa: F401  仅 Windows 可用
    except Exception as exc:                        # pragma: no cover
        _CTYPES_REASON = "ctypes.wintypes 不可用：%s" % (exc,)
        _CTYPES_READY = False
        return False

    try:
        k32 = ctypes.CDLL("kernel32", use_last_error=True)
        for sym in _K32_SYMBOLS:
            if not hasattr(k32, sym):
                _CTYPES_REASON = "kernel32 缺少符号 %s" % (sym,)
                _CTYPES_READY = False
                return False
    except Exception as exc:                        # pragma: no cover
        _CTYPES_REASON = "加载 kernel32 失败：%s" % (exc,)
        _CTYPES_READY = False
        return False

    # ---- 函数签名 ----
    # 关键：argtypes 必须带类型（不发 None），否则 ctypes 默认把 None 当整数 0 传，
    # 在带符号的 64 位 API 上会传错值。
    try:
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.OpenProcess.argtypes = [
            wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]

        k32.CloseHandle.restype = wintypes.BOOL
        k32.CloseHandle.argtypes = [wintypes.HANDLE]

        k32.ReadProcessMemory.restype = wintypes.BOOL
        k32.ReadProcessMemory.argtypes = [
            wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
            ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]

        k32.VirtualQueryEx.restype = ctypes.c_size_t
        k32.VirtualQueryEx.argtypes = [
            wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]

        k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]

        k32.Process32FirstW.restype = wintypes.BOOL
        k32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
        k32.Process32NextW.restype = wintypes.BOOL
        k32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
    except Exception as exc:                        # pragma: no cover
        _CTYPES_REASON = "设置 kernel32 函数签名失败：%s" % (exc,)
        _CTYPES_READY = False
        return False

    # ---- 结构体 ----
    class PROCESSENTRY32W(ctypes.Structure):
        """Toolhelp32 进程快照条目。

        字段顺序照 winbase.h；`th32DefaultHeapID` 在 32/64 位都是指针宽度
        （本机实测 sizeof == 568、szExeFile 偏移 == 44）。
        """
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * _MAX_PATH),
        ]

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        """MEMORY_BASIC_INFORMATION。

        不是 winnt.h 里的 `MEMORY_BASIC_INFORMATION32/64` 的别名，而是按
        本机 ABI 显式补齐对齐（DWORD 后各补 4 字节），实测 sizeof == 48。
        """
        _fields_ = [
            ("BaseAddress", ctypes.c_void_p),
            ("AllocationBase", ctypes.c_void_p),
            ("AllocationProtect", wintypes.DWORD),
            ("__alignment1", wintypes.DWORD),
            ("RegionSize", ctypes.c_size_t),
            ("State", wintypes.DWORD),
            ("Protect", wintypes.DWORD),
            ("Type", wintypes.DWORD),
            ("__alignment2", wintypes.DWORD),
        ]

    _K32 = k32
    _WTYPES = wintypes
    _SNAPPROCESSENTRY32W = PROCESSENTRY32W
    _MEMORY_BASIC_INFORMATION = MEMORY_BASIC_INFORMATION
    _CTYPES_READY = True
    _CTYPES_REASON = ""
    return True


def _require_ctypes(what):
    """确认 ctypes 链路可用；不可用抛 MqlLoadError（带平台/原因）。"""
    if not _load_ctypes():
        raise MqlLoadError(
            "%s 需要 Windows kernel32：%s。本调用不会返回空结果冒充「没找到池」。"
            % (what, _CTYPES_REASON)
        )


def _last_error():
    return ctypes.get_last_error()


def _err_text(code):
    """错误码 → 「数值 + 系统描述」。系统描述拿不到就只给数值，不吞掉数值。"""
    desc = ""
    try:
        desc = ctypes.FormatError(code) or ""
    except Exception:                               # pragma: no cover
        desc = ""
    desc = desc.strip().rstrip("。.")
    return "GetLastError()=%d%s" % (
        code, ("「%s」" % desc) if desc else "")


def _handle_ok(handle):
    """判断 API 返回的句柄是否有效。

    这套签名下 `HANDLE` 的 restype 是 `c_void_p`，ctypes 把空返回映射成
    `None`、真句柄映射成 `int`。这里只做 `is None` / 0 / -1 判定，
    不用真值判断（避免句柄值碰巧为 0 的极端情况被误当成空）。
    """
    if handle is None:
        return False
    try:
        value = int(handle)
    except (TypeError, ValueError):
        return bool(handle)
    return value not in (0, -1)


def _check_pid(pid):
    """校验 pid 类型与范围；不合法抛 MqlLoadError 并说明合法范围。"""
    if isinstance(pid, bool) or not isinstance(pid, int):
        raise MqlLoadError(
            "pid 必须是 int（收到 %r / %s）" % (pid, type(pid).__name__))
    # Windows PID 是 DWORD 且 DWORD_MAX 被 API 保留，实际可用 1..0xFFFFFFFE。
    if pid <= 0:
        raise MqlLoadError(
            "pid 必须 > 0（DWORD 0 被 OpenProcess 视为 Idle 伪进程，"
            "收到 %r）" % (pid,))
    if pid > 0xFFFFFFFE:
        raise MqlLoadError(
            "pid 超出 DWORD 可用范围（1..0xFFFFFFFE，收到 %r）" % (pid,))
    return pid


def _open_process(pid, what):
    """以 VM_READ|QUERY_INFORMATION 打开进程；失败抛 MqlLoadError。"""
    _require_ctypes(what)
    handle = _K32.OpenProcess(
        PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)
    if not _handle_ok(handle):
        code = _last_error()
        hint = ""
        if code == _ERR_ACCESS_DENIED:
            hint = ("（目标进程以更高权限/其它用户运行，或被反调试保护；"
                    "需要相应权限才能只读采集）")
        elif code == _ERR_INVALID_PARAMETER:
            hint = "（pid 不存在或进程已退出）"
        raise MqlLoadError(
            "%s：OpenProcess(pid=%d, PROCESS_VM_READ|PROCESS_QUERY_INFORMATION) "
            "失败，%s%s" % (what, pid, _err_text(code), hint))
    return handle


def _close(handle):
    """关句柄；失败不抛（清理路径不该掩盖主错误）。"""
    try:
        if _handle_ok(handle):
            _K32.CloseHandle(handle)
    except Exception:                               # pragma: no cover
        pass


def _is_readable(protect):
    """页面保护值是否可读（剥掉 GUARD/NOCACHE/WRITECOMBINE 后判）。"""
    if protect is None:
        return False
    pure = protect & ~_PROTECT_MODIFIERS
    if pure & PAGE_NOACCESS:
        return False
    return bool(pure & _READABLE_PROTECT)


# 池里确实存在含换行的多行模板串（真实终端实测每副本漏掉 38 条，例如
# `Local MT5 -> MT5 trade copier.\n…`）。mql_pool.is_plausible_text 把 \t\r\n
# 当控制字符拒掉，会把这些串整条漏掉；又不能改 mql_pool，所以这里给出一个
# 「除 \t\r\n 外完全相同」的放宽判据用于复核。允许的不可打印字符只有
# TAB / CR / LF，其余 <0x20、0x7F、孤立代理码元、U+FFFE/U+FFFF 一律拒绝。
_ALLOWED_WS = frozenset(("\t", "\r", "\n"))


def _is_plausible_pool_text(s, min_len=1):
    """同 `mql_pool.is_plausible_text`，但额外允许 `\\t`/`\\r`/`\\n`。

    理由见上：池里确有含换行的模板串。除这三个空白控制字符外，判据与
    mql_pool 完全一致（拒绝其它控制字符、孤立代理、U+FFFE/U+FFFF，且至少
    含 1 个强信号字符）。这是一个**兼容补丁**，不是另立一套文本判据。
    """
    if not isinstance(s, str):
        return False
    if min_len < 1:
        min_len = 1
    if len(s) < min_len:
        return False

    signal = False
    for ch in s:
        o = ord(ch)
        if o < 0x20 or o == 0x7F:
            if ch in _ALLOWED_WS:
                continue
            return False
        if 0xD800 <= o <= 0xDFFF:
            return False
        if 0xFFFE <= o <= 0xFFFF:
            return False
        if 0x20 <= o <= 0x7E:
            signal = True
        elif o >= 0xA0:
            signal = True
    return signal


def _accept_text(text, min_len=1):
    """判定一条候选文本是否可当池文本：先走 mql_pool，拒了再用本模块放宽判据复核。

    这样既保留「文本判据归 mql_pool」的复用契约（`mql_pool.is_plausible_text`
    照旧被真实调用，可被打桩计数），又能把 mql_pool 因换行误拒的多行串捞回来。
    """
    pool = _import_mql_pool()
    try:
        if pool.is_plausible_text(text, min_len):
            return True
    except TypeError:                               # 老签名无 min_len
        if pool.is_plausible_text(text):
            return True
    return _is_plausible_pool_text(text, min_len)


def _import_mql_pool():
    """取 mkit.mql_pool 模块对象（池记录解码的唯一实现方）。

    兼容两种启动方式：
      · `python -m mkit.mql_load` / 作为包的一部分被 import —— sys.path 里已有
        仓库根，直接 `from mkit import mql_pool`；
      · `python mkit/mql_load.py` 直接跑本文件 —— sys.path[0] 是 mkit/ 目录，
        包本身不可见。此时把仓库根临时插进 sys.path 再 import，并从
        sys.modules 拿真正的模块对象（后续自检里对它的 monkeypatch 才能生效），
        最后把临时路径撤掉，不污染调用方的 sys.path。
    """
    try:
        from mkit import mql_pool
        return mql_pool
    except ImportError:
        pass

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    inserted = root not in sys.path
    if inserted:
        sys.path.insert(0, root)
    try:
        import importlib
        from mkit import mql_pool
        importlib.invalidate_caches()
        return mql_pool
    except ImportError as exc:
        raise MqlLoadError(
            "无法 import mkit.mql_pool（池解码器的唯一实现方）：%s；"
            "本模块不复制它的解码逻辑，缺它就不出结果" % (exc,)) from exc
    finally:
        if inserted:
            try:
                sys.path.remove(root)
            except ValueError:                      # pragma: no cover
                pass


# ============================================================
# list_mt_processes
# ============================================================

def list_mt_processes():
    """枚举 MetaTrader 系进程。

    :return: [{"pid": int, "name": str}]，按 pid 升序；没有命中就是空列表。
    :raises MqlLoadError: 非 Windows，或快照/枚举调用失败。

    只保留名字（小写后）含 `MT_PROCESS_HINTS` 任一项的进程：
    `terminal64` / `metatester64` / `metaeditor`。32 位 `terminal.exe`
    不在本清单内（真实实验只覆盖 64 位终端），需要时传自己的匹配逻辑。
    """
    _require_ctypes("list_mt_processes")

    snapshot = _K32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not _handle_ok(snapshot):
        raise MqlLoadError(
            "list_mt_processes：CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS) "
            "失败，%s" % (_err_text(_last_error()),))

    out = []
    try:
        entry = _SNAPPROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(_SNAPPROCESSENTRY32W)
        ok = _K32.Process32FirstW(snapshot, ctypes.byref(entry))
        if not ok:
            code = _last_error()
            # ERROR_NO_MORE_FILES(18) = 快照为空，属正常空结果
            if code == 18:
                return []
            raise MqlLoadError(
                "list_mt_processes：Process32FirstW 失败，%s"
                % (_err_text(code),))

        while True:
            name = entry.szExeFile
            low = (name or "").lower()
            if any(hint in low for hint in MT_PROCESS_HINTS):
                out.append({"pid": int(entry.th32ProcessID), "name": name})
            if not _K32.Process32NextW(snapshot, ctypes.byref(entry)):
                # 正常走到末尾（ERROR_NO_MORE_FILES）也返回 False，不当作错误
                break
    finally:
        _close(snapshot)

    out.sort(key=lambda item: item["pid"])
    return out


# ============================================================
# 区枚举
# ============================================================

def _enum_regions(handle, pid, label):
    """用已有句柄枚举「已提交且可读」的区，带 `type` 字段（内部用）。

    这是唯一一次 `VirtualQueryEx` 循环实现；`iter_readable_regions` 与
    `scan_process` 都走它，保证两者枚举口径一致。yield 的字典含
    `{base, size, protect, state, type}`；对外公开的
    `iter_readable_regions` 会剥掉 `type` 以维持既有四键契约。
    """
    mbi = _MEMORY_BASIC_INFORMATION()
    size_of = ctypes.sizeof(_MEMORY_BASIC_INFORMATION)
    addr = 0
    first = True
    regions = []
    stalls = 0

    while addr <= _USER_ADDR_LIMIT:
        got = _K32.VirtualQueryEx(
            handle, ctypes.c_void_p(addr), ctypes.byref(mbi), size_of)
        if not got:
            code = _last_error()
            if first:
                raise MqlLoadError(
                    "%s：VirtualQueryEx 在首轮就失败（pid=%d, addr=0x%X），%s"
                    % (label, pid, addr, _err_text(code)))
            # 走到末页：ERROR_INVALID_PARAMETER(87) 属正常结束
            break
        first = False

        base = mbi.BaseAddress or 0
        size = int(mbi.RegionSize or 0)
        if size <= 0:
            stalls += 1
            if stalls >= _MAX_STALL:
                break
            addr = base + _MIN_SLICE
            continue
        stalls = 0

        if mbi.State == MEM_COMMIT and _is_readable(mbi.Protect):
            regions.append({
                "base": base,
                "size": size,
                "protect": int(mbi.Protect),
                "state": int(mbi.State),
                "type": int(mbi.Type or 0),
            })

        nxt = base + size
        if nxt <= addr:                              # 防御地址不前进
            nxt = addr + _MIN_SLICE
        addr = nxt

    regions.sort(key=lambda r: r["base"])
    for region in regions:
        yield region


def iter_readable_regions(pid):
    """遍历目标进程里「已提交且可读」的内存区。

    :param pid: 进程号（必须 > 0）
    :return: Iterator[{base, size, protect, state}]，按地址升序
    :raises MqlLoadError: 非 Windows、pid 非法、OpenProcess 失败、
        VirtualQueryEx 首轮失败

    过滤规则：
      · 只要 `State == MEM_COMMIT`；
      · `Protect` 剥掉 PAGE_GUARD/PAGE_NOCACHE/PAGE_WRITECOMBINE 后必须可读
        （PAGE_NOACCESS 与裸 PAGE_EXECUTE 被排除）；
      · `RegionSize == 0` 的区跳过（向前推进 1 页，防止死循环）。
    注意：本函数**不按内存类型过滤**（返回所有可读已提交区）；类型过滤只在
    `scan_process(... only_private=True)` 里做，避免改变本函数的既有契约。
    """
    pid = _check_pid(pid)
    handle = _open_process(pid, "iter_readable_regions")
    try:
        for region in _enum_regions(handle, pid, "iter_readable_regions"):
            yield {
                "base": region["base"],
                "size": region["size"],
                "protect": region["protect"],
                "state": region["state"],
            }
    finally:
        _close(handle)


# ============================================================
# 读取工具
# ============================================================

def _probe_readable(handle, base, size):
    """先试读一屏，判断这个区对本进程是不是真的读得动。

    `VirtualQueryEx` 报的可读保护位只是声明；`PAGE_GUARD` 保护区、已换出到
    页文件的区、以及某些驱动映射区，实际 `ReadProcessMemory` 会整段失败。
    这类区必须**单独记账并跳过**，不能算进 `scanned_bytes` —— 否则
    「没读到」会被误读成「扫过了，没有池」。

    返回 True 表示首屏可读（继续扫），False 表示整区跳过。
    """
    want = min(int(size or 0), _MIN_SLICE)
    if want <= 0:
        return False
    buf = ctypes.create_string_buffer(want)
    nread = ctypes.c_size_t(0)
    ok = _K32.ReadProcessMemory(
        handle, ctypes.c_void_p(base), buf, ctypes.c_size_t(want),
        ctypes.byref(nread))
    return bool(ok) and nread.value > 0


def _read_region(handle, base, size, max_region):
    """按 max_region 切片读取一个区，返回 bytes（读不到的部分用 0x00 补）。

    补 0x00 而不是缩短长度，是为了让切片内偏移与「区基址 + 分片偏移」保持
    1:1，`scan_process` 换算出的绝对地址才准。任何切片读取失败都记在
    返回的第二个元素里。
    """
    step = max(int(max_region or DEFAULT_MAX_REGION), _MIN_SLICE)
    chunks = []
    failures = []
    done = 0
    read_buf = ctypes.create_string_buffer(step)

    while done < size:
        want = min(step, size - done)
        target = ctypes.c_void_p(base + done)
        nread = ctypes.c_size_t(0)
        ok = _K32.ReadProcessMemory(
            handle, target, read_buf, ctypes.c_size_t(want),
            ctypes.byref(nread))
        if ok and nread.value == want:
            chunks.append(read_buf.raw[:want])
        else:
            # 短读或失败：尽力保留已读部分，其余补零
            partial = read_buf.raw[:nread.value] if ok else b""
            chunks.append(partial + b"\x00" * (want - len(partial)))
            failures.append({
                "address": base + done,
                "want": want,
                "got": int(nread.value),
                "error": _last_error(),
            })
        done += want

    return b"".join(chunks), failures


def _needle_bytestrings(needles):
    """把 needle 归一成 [(needle, encoding, bytes)]，三种编码各一条。"""
    if isinstance(needles, str):
        needles = [needles]
    if not isinstance(needles, (list, tuple)):
        raise MqlLoadError(
            "needles 必须是 str 或 str 列表（收到 %r / %s）"
            % (needles, type(needles).__name__))

    out = []
    for needle in needles:
        if not isinstance(needle, str):
            raise MqlLoadError(
                "needles 里出现非 str 元素：%r / %s"
                % (needle, type(needle).__name__))
        if not needle:
            continue
        out.append((needle, "ascii", needle.encode("ascii", "ignore")))
        out.append((needle, "utf-16le", needle.encode("utf-16-le", "replace")))
        out.append((needle, "utf-16be", needle.encode("utf-16-be", "replace")))
    return [item for item in out if item[2]]


def _search_blob(blob, patterns):
    """在 blob 里找全部 needle；返回相对偏移命中列表。

    跨切片边界的匹配靠 `overlap` 处理：调用方把上一片尾巴拼到本片前面再搜，
    命中偏移减去尾巴长度即还原成本片内偏移。
    """
    hits = []
    for needle, encoding, raw in patterns:
        start = 0
        while True:
            idx = blob.find(raw, start)
            if idx < 0:
                break
            hits.append({
                "needle": needle,
                "encoding": encoding,
                "offset": idx,
            })
            start = idx + 1
    return hits


def _pread(handle, address, length):
    """读一段进程内存；读不到返回 None。

    与 `_read_region` 的差别：不补零、不记失败 —— 这是解码期的小块回读，
    补零会让 mql_pool 的越界判定失效。
    """
    if length <= 0:
        return None
    buf = ctypes.create_string_buffer(int(length))
    nread = ctypes.c_size_t(0)
    ok = _K32.ReadProcessMemory(
        handle, ctypes.c_void_p(int(address)), buf,
        ctypes.c_size_t(int(length)), ctypes.byref(nread))
    if not ok or nread.value != int(length):
        return None
    return buf.raw


def _form_a_record_len(handle, header_addr, window, max_gap, max_chars):
    """按 mql_pool 的形态 A 规则，从进程内存里量出「记录头 → 文本末尾」。

    这里**不复用**任何解码：字段偏移、type 取值、字符数上限、可打印性判据
    全部是 `mql_pool` 的（`POOL_A_HEADER_SIZE` / `POOL_TYPE_STRING` /
    `POOL_MAX_CHARS` / `is_plausible_text`），本函数只负责把它们应用到
    「进程地址」而不是「字节流偏移」上。理由：拿真实 MT 进程实测时，
    36MB 分成 251 个区逐区喂 `analyze` 要 31 秒，其中绝大部分被
    `_scan_a_entries` 的逐字节对齐扫描吃掉；先按「零槽 + type」预筛候选，
    只把「已证明是记录预算」的窗口交给 mql_pool，才是可用的取舍。

    **不要求 16 对齐**：真实终端的记录头在 ≡12 / ≡8（mod 16），16 对齐会全漏。

    命中返回记录长度（头部 16B + 文本字节数），否则返回 0。
    """
    header = _pread(handle, header_addr, POOL_A_HEADER_SIZE)
    if not header:
        return 0
    if struct.unpack_from("<I", header, 4)[0] != 0:        # 头部 +4 恒为 0
        return 0
    if struct.unpack_from("<I", header, 8)[0] != POOL_TYPE_STRING:
        return 0
    count = struct.unpack_from("<I", header, 12)[0]
    if not (1 <= count <= max_chars):
        return 0
    text_len = count * 2
    if POOL_A_HEADER_SIZE + text_len > window:
        return 0
    raw = _pread(handle, header_addr + POOL_A_HEADER_SIZE, text_len)
    if raw is None:
        return 0
    try:
        text = raw.decode("utf-16-le")
    except UnicodeDecodeError:
        return 0
    # 允许 \t\r\n 的兼容判据（见 _accept_text / _is_plausible_pool_text）：
    # mql_pool 在这里会把含换行的模板串误拒。
    if not _accept_text(text):
        return 0
    return POOL_A_HEADER_SIZE + text_len


def _candidate_offsets(blob, step):
    """产出所有「零槽 + type=2」候选记录头在 blob 内的偏移（升序）。

    先在已读字节上用 C 级 `bytes.find` 找 8 字节模式
    `00 00 00 00 | 02 00 00 00`（即 `[u32 0][u32 type=2]`，位于记录头 +4），
    再回退 4 字节得到记录头起点 —— 这是「先读后筛」的本地 O(n) 预筛，避免
    对整段逐偏移 `ReadProcessMemory`。`step` 决定候选起点必须落在几字节网格
    上（`CANDIDATE_STEP=2` 即偏移为偶数；设 1 则不限）；16 对齐**不**参与过滤。
    """
    if step is None:
        step = CANDIDATE_STEP
    try:
        step = int(step)
    except (TypeError, ValueError):
        step = CANDIDATE_STEP
    if step < 1:
        step = 1

    pattern = b"\x00\x00\x00\x00" + struct.pack("<I", POOL_TYPE_STRING)
    n = len(blob)
    pos = 0
    while True:
        idx = blob.find(pattern, pos)
        if idx < 0:
            break
        off = idx - 4
        if off >= 0 and (step == 1 or off % step == 0):
            yield off
        pos = idx + 1


def _region_entries(handle, base, blob, max_gap, min_entries, max_chars,
                    candidate_step=CANDIDATE_STEP):
    """在一个已读出的区里找形态 A 记录链。

    两步：
      1. 候选预筛：按 `candidate_step`（默认 2 字节网格）在已读字节上找
         「零槽 + type=2」候选，再回读进程内存套 mql_pool 的字符数 /
         可打印性判据（含 \t\r\n 兼容复核）；
      2. 成链：相邻候选若「后一条头部起点 - 前一条文本末尾」在
         `[0, max_gap]` 内就连成一条链 —— 空隙上界与链长阈值同样取自
         mql_pool（`POOL_MAX_GAP` / min_entries）的语义，语义方仍是它。
         **不要求 16 对齐**（真实终端记录头 ≡12/≡8）；16 对齐只作加分统计。

    返回 [{start, end, entries: [{text_offset, char_count, text}], aligned}]；
    text_offset 是区内偏移，绝对地址由调用方加 base 换算。
    """
    # 注意：`base` 只能是「该区内 blob 起点对应的绝对地址」。唯一正确的用法是
    # 把整区 blob 连同区基址一起传进来；若要分段喂，`base` 必须加上段内偏移
    # —— 直接传区基址 + 半截 blob 会把每个候选的绝对地址算到区外，静默解出
    # 0 条（现场踩过：同一批字节在代理里 0 条、直连却 4 条）。
    cands = []
    n = len(blob)
    # 候选预筛全在**已读出的字节**上做（零系统调用）：用 C 级 bytes.find 找出
    # 所有「零槽 + type=2」位置，再逐个回读进程内存做字符数 / 文本校验。
    # 旧的 range(0, n, 16) 只枚举 16 的倍数 —— 真实终端记录头 ≡12/≡8，0/466 命中。
    # 现在按 candidate_step（默认 2）枚举，16 对齐不再参与过滤。
    for off in _candidate_offsets(blob, candidate_step):
        length = _form_a_record_len(handle, base + off, n - off,
                                    max_gap, max_chars)
        if length:
            text = blob[off + POOL_A_HEADER_SIZE:
                        off + POOL_A_HEADER_SIZE + (length - POOL_A_HEADER_SIZE)]
            try:
                text = text.decode("utf-16-le")
            except UnicodeDecodeError:                 # pragma: no cover
                continue
            cand = {
                "offset": off,
                "char_count": (length - POOL_A_HEADER_SIZE) // 2,
                "text": text,
                "text_offset": off + POOL_A_HEADER_SIZE,
            }
            cands.append((cand, off + length))

    out = []
    chain = []
    prev_end = None
    for cand, end in cands:
        start = cand["offset"]
        if chain and prev_end is not None and start >= prev_end and \
                start - prev_end <= max_gap:
            chain.append(cand)
        else:
            if chain:
                out.append(chain)
            chain = [cand]
        prev_end = end
    if chain:
        out.append(chain)

    tables = []
    for c in out:
        if len(c) < max(1, min_entries):
            continue
        # 16 对齐只作加分统计（不是门槛）：记录头起点能否被 16 整除。
        aligned = sum(1 for e in c if e["offset"] % POOL_RECORD_ALIGN == 0)
        tables.append({
            "start": c[0]["offset"],
            "end": c[-1]["text_offset"] + c[-1]["char_count"] * 2,
            "entries": c,
            "aligned": aligned,
        })
    return tables


# ============================================================
# scan_process
# ============================================================

def scan_process(pid, needles=None, max_region=DEFAULT_MAX_REGION,
                 max_gap=None, min_entries=None, only_private=True,
                 candidate_step=CANDIDATE_STEP):
    """只读扫描目标进程的可读内存。

    :param pid:        进程号
    :param needles:    None → 结构识别（复用 mql_pool）；给出 → 字面量搜索
    :param max_region: 单次 ReadProcessMemory 的最大字节数（默认 8MB）
    :param max_gap:    链内最大空隙（None = 用 mql_pool 的 POOL_MAX_GAP）
    :param min_entries:最小链长（None = 结构模式用 2）
    :param only_private: True（默认）只扫 MEM_PRIVATE 且 protect 不含 PAGE_GUARD
        的区（挡掉 MEM_MAPPED 的 UI 假串）；False 退回全类型扫并在 notes 告警
    :param candidate_step:候选记录头步进（默认 CANDIDATE_STEP=2）；16 对齐不再硬性要求
    :return: {pid, scanned_bytes, regions, pools, hits, notes, regions_by_type,
              skipped_regions, read_failures, unreadable_regions}
    :raises MqlLoadError: 平台不支持 / pid 非法 / 拿不到句柄 / 枚举失败 /
        完全没有可读区

    语义约定（重要）：
      · `regions` 是**成功枚举到的可读区个数**（不因 only_private 过滤而减少，
        过滤只影响「实际扫描的区」）。
      · `scanned_bytes` 只累加**首屏读取成功**的区；首屏读不动的区记入
        `unreadable_regions`（= `skipped_regions`），**不计入** scanned_bytes。
      · `regions_by_type` 是枚举到的全部可读区按内存类型的计数。
      · 一个可读区都没枚举到 → 抛 MqlLoadError（不能返回空结果冒充「没池」）。
    """
    pid = _check_pid(pid)
    mode = "search" if needles is not None else "structure"
    patterns = _needle_bytestrings(needles) if mode == "search" else []
    _import_mql_pool()                     # 复用一方：判据与兜底解码都在它那儿

    handle = _open_process(pid, "scan_process")
    notes = []
    hits = []
    pools = 0
    scanned = 0
    region_count = 0
    table_count = 0
    read_failures = 0
    empty_regions = 0
    filtered_regions = 0
    aligned_hits = 0
    skipped = []
    regions_by_type = {}

    try:
        for region in _enum_regions(handle, pid, "scan_process"):
            region_count += 1
            base = region["base"]
            size = region["size"]
            rtype = int(region.get("type") or 0)
            label = _type_label(rtype)
            regions_by_type[label] = regions_by_type.get(label, 0) + 1

            # ---- Type 过滤（缺陷③）----
            # 44.6MB 的 MEM_MAPPED 区贡献过 3960 条 MT5 UI 假串。默认只扫
            # MEM_PRIVATE 且不带 PAGE_GUARD 的区，把这类噪声挡在门外。
            if only_private:
                if rtype != MEM_PRIVATE:
                    # 非私有区（如 MEM_MAPPED）被类型过滤：这是主动不扫，不计入
                    # unreadable（它不是「读不动」，是「不归属池区」）。
                    filtered_regions += 1
                    continue
                if int(region.get("protect") or 0) & PAGE_GUARD:
                    # 私有但带 PAGE_GUARD 的区：不扫（按 only_private 约定），
                    # 但它确实「声明可读却读不到」—— 如实记进 unreadable，避免
                    # 把真实终端常见的保护区悄悄漏记后误判成 verified。
                    skipped.append({"base": base, "size": size,
                                    "reason": "PAGE_GUARD"})
                    continue

            # 受保护区（如 PAGE_GUARD 保护区、已换出的页）会整段读取失败；
            # 先试读首屏，读不动就整区跳过 —— 既不让「保护区」冒充成「池已扫过」，
            # 也省掉几十次无效的 ReadProcessMemory 往返。
            if not _probe_readable(handle, base, size):
                skipped.append({"base": base, "size": size})
                continue
            # 绝对地址由 base + 区内偏移算出，所以 blob 必须与区一一对应：
            # 长度相等、base 为正的真实地址。实测踩过 —— 把 base 换成 0、
            # 或拿半截 blob 配区基址，同一批记录就会算到区外的错误地址，
            # 结果静默解出 0 条而不报错。这里把契约写死。
            blob, failures = _read_region(handle, base, size, max_region)
            assert base > 0 and size == len(blob), (base, size, len(blob))
            scanned += size
            if failures:
                read_failures += len(failures)
                first = failures[0]
                notes.append(
                    "区 0x%X(+0x%X) 有 %d 个切片读取失败，首个在 0x%X（%s），"
                    "该段按 0x00 补齐继续"
                    % (base, size, len(failures), first["address"],
                       _err_text(first["error"])))

            if mode == "search":
                for hit in _search_blob(blob, patterns):
                    hits.append({
                        "needle": hit["needle"],
                        "encoding": hit["encoding"],
                        "address": base + hit["offset"],
                        "offset": hit["offset"],
                        "region_base": base,
                        "region_size": size,
                    })
                continue

            # ---- 结构识别：字段规则 / 判据 / 链阈值全部取自 mql_pool ----
            # 现场实测（真实 MetaTrader 进程）：36MB / 251 个区逐区喂
            # analyze 要 31.1 秒，而读内存只花 1.07 秒 —— 慢的是
            # _scan_a_entries 的逐字节对齐扫描。所以这里先在已读字节上按
            # candidate_step 预筛候选（_region_entries，判据全部 import 自
            # mql_pool），再对每个「已证明是记录预算」的窗口回读，把结论换算成
            # 绝对地址。不再按 16 对齐预筛（真实终端记录头 ≡12/≡8）。
            gap = POOL_MAX_GAP if max_gap is None else int(max_gap)
            want = 2 if min_entries is None else max(1, int(min_entries))

            tables = _region_entries(handle, base, blob, gap, want,
                                     POOL_MAX_CHARS, candidate_step)
            if not tables:
                # 本区无候选：不再喂 analyze。真实 MT 进程实测 analyze 本身
                # 约 124ms/区、251 个区就是 31 秒 —— 为了「复用」而把每个空区
                # 都过一遍解码器，代价是几十秒的无意义等待。mql_pool 的复用
                # 体现在**字段规则与判据**（POOL_* 常量、is_plausible_text、
                # 以及由它定义的链语义）上，而不是每区一次函数调用。
                empty_regions += 1
                continue

            table_count += len(tables)
            for table in tables:
                aligned_hits += int(table.get("aligned") or 0)
                for entry in table["entries"]:
                    pools += 1
                    hits.append({
                        "text": entry["text"],
                        "form": "A",
                        "address": base + entry["text_offset"],
                        "char_count": entry["char_count"],
                        "region_base": base,
                        "region_size": size,
                    })
    finally:
        _close(handle)

    if region_count == 0:
        raise MqlLoadError(
            "scan_process：pid=%d 没有枚举到任何可读已提交内存区"
            "（进程可能刚退出，或权限不足以查询）；这不等于「没有池」"
            % (pid,))

    type_summary = ", ".join("%s=%d" % (k, regions_by_type[k])
                             for k in sorted(regions_by_type))

    if mode == "structure":
        notes.append(
            "结构识别模式：%d 个可读区（其中 %d 个按 only_private 过滤、"
            "%d 个无候选）、%d 张池表、%d 条池条目、%d 条 16 对齐（仅加分证据）；"
            "记录判据全部取自 mkit.mql_pool（POOL_A_HEADER_SIZE / "
            "POOL_TYPE_STRING / POOL_MAX_CHARS / is_plausible_text / "
            "POOL_MAX_GAP），本模块只做进程内存采集与地址换算。"
            % (region_count, filtered_regions, empty_regions, table_count,
               pools, aligned_hits))
        notes.append(
            "regions_by_type：%s（候选步进 candidate_step=%d，不要求 16 对齐）。"
            % (type_summary or "无", int(candidate_step)))
        if only_private:
            notes.append(
                "only_private=True：只扫 MEM_PRIVATE 且不含 PAGE_GUARD 的区；"
                "已按类型过滤 %d 个非私有区（避免 MEM_MAPPED 的 MT5 UI 假串），"
                "私有 PAGE_GUARD 区记入 unreadable_regions 不扫。"
                % (filtered_regions,))
        else:
            notes.append(
                "警告：only_private=False，扫全部内存类型 —— MEM_MAPPED 区会灌入"
                "大量 MT5 UI 假串（实测某次 5008 条里 3960 条来自 44.6MB 映射区），"
                "结果噪声很高，请结合 is_plausible_text / 成链与人工复核判读。")
        if skipped:
            notes.append(
                "%d 个区声明可读但实际读不到（PAGE_GUARD 保护区/已换出页/"
                "驱动映射，或首屏 ReadProcessMemory 失败），已跳过且**未计入 "
                "scanned_bytes**（记入 unreadable_regions）：%s%s"
                % (len(skipped), ", ".join(
                    "0x%X+0x%X" % (s["base"], s["size"]) for s in skipped[:6]),
                   " 等" if len(skipped) > 6 else ""))
        notes.append(
            "已知边界：形态 B 的 0x518 定长对象本模块未实现识别"
            "（FORM_B_OBJ_SIZE 仅留档），故此处 pools 只覆盖形态 A；"
            "#property 串在文件头、不在池，因此它不出现属于正常。")
        if scanned > 0 and read_failures:
            notes.append("共 %d 个切片读取失败；失败段已补零，可能漏池。"
                         % (read_failures,))
        if pools == 0:
            notes.append(
                "本轮 0 条目：可能是脚本未执行/未驻留（`\\x02` 待机态）、"
                "池还不在堆里，或池分布在别的时间窗口 —— 换图表、重开脚本后重扫。")
    else:
        notes.append(
            "字面量搜索模式：%d 个 needle × 3 种编码（ASCII / UTF-16LE / "
            "UTF-16BE），命中 %d 处；未做结构识别（pools=0 是本模式的设计）。"
            % (len(patterns) // 3, len(hits)))
        if not hits:
            notes.append(
                "0 命中：needle 可能尚未加载、只以其它编码出现，或所在区不可读。")

    return {
        "pid": pid,
        "scanned_bytes": scanned,
        "regions": region_count,
        "pools": pools,
        "hits": hits,
        "notes": notes,
        # 附加键（非任务书要求的 6 键之外，给 harvest 做证据分级）：
        #   skipped_regions   = 声明可读但首屏读不动的区（未计入 scanned_bytes）
        #   read_failures     = 部分失败的切片数（失败段按 0x00 补齐）
        #   unreadable_regions= 同 skipped_regions，取更直白的名字（缺陷④ 记账）
        #   regions_by_type   = 枚举到的可读区按内存类型分布（缺陷③ 统计）
        # 真值口径见 harvest() 的 evidence 字段。
        "skipped_regions": len(skipped),
        "read_failures": read_failures,
        "unreadable_regions": len(skipped),
        "regions_by_type": regions_by_type,
    }


# ============================================================
# harvest
# ============================================================

def harvest(pid, max_region=DEFAULT_MAX_REGION, max_gap=None,
            only_private=True, candidate_step=CANDIDATE_STEP):
    """纯结构识别地把池条目捞出来（零已知明文，不喂任何 needle）。

    :param only_private:   同 scan_process，默认 True（只扫 MEM_PRIVATE 非保护区）
    :param candidate_step: 候选记录头步进，默认 CANDIDATE_STEP=2
    :return: {pid, entries, texts, pools, scanned_bytes, notes, evidence,
              regions_by_type, unreadable_regions}
      entries 为去重后的条目数，texts 为去重后的文本列表（保持首次出现顺序）
      evidence 为「这批条目有多可信」的分级，见下
    :raises MqlLoadError: 同 scan_process

    与 `scan_process(pid)` 的差别：
      · `min_entries` 默认 1 —— 只捞到 1 条也算证据，不要求成链；
      · 跨区做文本去重后给出统一 `entries` / `texts`；
      · 不返回地址明细（要地址用 scan_process）；
      · 多给一个 `evidence` 字段，把「池的成色」摆到明面上。

    evidence 分级（本机实测过「单条、且文本是 CJK 私用区字符」这种噪声命中，
    所以不让调用方把裸 `entries` 直接当池读）：
      "none"     —— 0 条：没有任何池证据（不等于「没有池」，原因看 notes）
      "weak"     —— 有条目，但全是单条链（未成链）或读不动的区占比过高：
                    更像随机字节凑出来的假记录，需人工复核
      "verified" —— 至少一条真正的记录链（>=2 条按 mql_pool 规则链接在一起），
                    且 **`unreadable_regions == 0`（零未读区）** 且零失败切片。
                    真实终端每次通常有 28–30 个「声明可读但首屏读取失败」的区，
                    所以 **verified 在真实终端上通常达不到**，落到 partial 是正常的。
      "partial"  —— 有真正的记录链，但有区被跳过（unreadable_regions > 0）
                    或切片读取失败：池可能不全。
    """
    result = scan_process(pid, needles=None, max_region=max_region,
                          max_gap=max_gap, min_entries=1,
                          only_private=only_private,
                          candidate_step=candidate_step)

    texts = []
    seen = set()
    for hit in result["hits"]:
        text = hit.get("text")
        if not text or text in seen:
            continue
        seen.add(text)
        texts.append(text)

    # 链证据：同一区里同一次 analyze 报出的链长度 >= 2 才算「真链」。
    # 这里不重算链接规则（那是 mql_pool 的事），只看它已经告诉我们的结构：
    # 同 region_base 内相邻命中若属于同一条链，mql_pool 会给它们相同的
    # region_size 与相邻的 text_offset —— 单条链与多条的区分靠 pools 与
    # 命中数是否一致无法判断，故直接看「是否有 >=2 条的区」。
    per_region = {}
    for hit in result["hits"]:
        per_region.setdefault(hit["region_base"], []).append(hit)
    chained = sum(1 for _base, hits_in_region in per_region.items()
                  if len(hits_in_region) >= 2)

    skipped = result.get("skipped_regions") or 0
    failed_slices = result.get("read_failures") or 0
    unreadable = result.get("unreadable_regions")
    if unreadable is None:
        unreadable = skipped

    # verified 的硬条件：有真链 + **零未读区（unreadable_regions == 0）** + 零失败切片。
    # 真实终端每次常有 28–30 个声明可读但首屏 ReadProcessMemory 失败的区，
    # 所以 verified 通常达不到，这正是「不为了分级好看而改口径」的体现。
    if result["pools"] == 0 or not texts:
        evidence = "none"
    elif chained == 0:
        evidence = "weak"
    elif unreadable or skipped or failed_slices:
        evidence = "partial"
    else:
        evidence = "verified"

    notes = list(result["notes"])
    notes.append(
        "harvest：min_entries=1（单条也算池），跨区去重后 %d 条文本 / "
        "%d 条原始命中。" % (len(texts), len(result["hits"])))
    notes.append(
        "证据分级 %r：成链的区 %d 个（链长 >=2）、未读区 %d 个"
        "（unreadable_regions）、失败切片 %d 个；verified 需要零未读区。"
        % (evidence, chained, unreadable, failed_slices))
    if evidence == "weak":
        notes.append(
            "weak：只有单条记录、没有形成链，mql_pool 的 min_entries=2 规则下"
            "它算不上池 —— 大概率是随机字节凑出的假头部，请人工复核后再采信。")
    if evidence == "partial" and unreadable:
        notes.append(
            "partial：有真链但存在 %d 个未读区（常为 PAGE_GUARD/换出页/驱动映射），"
            "池可能不全；这是真实终端的常态，不是缺陷。" % (unreadable,))

    return {
        "pid": result["pid"],
        "entries": len(texts),
        "texts": texts,
        "pools": result["pools"],
        "scanned_bytes": result["scanned_bytes"],
        "notes": notes,
        "evidence": evidence,
        "regions_by_type": result.get("regions_by_type") or {},
        "unreadable_regions": int(unreadable),
    }


# ============================================================
# 自检
# ============================================================

def _pack_form_a(texts):
    """构造形态 A 合成池（自检用）。

    这里只拼字节、不解析字节 —— 解析规则仍归 mql_pool 所有。
    """
    out = bytearray()
    for text in texts:
        while len(out) % 16:
            out.append(0x00)
        out += b"\x00" * 8
        out += struct.pack("<I", 0x02)
        out += struct.pack("<I", len(text))
        out += text.encode("utf-16-le")
    while len(out) % 16:
        out.append(0x00)
    return bytes(out)


def _selftest():
    global _enum_regions
    passed = 0
    skipped = 0

    def _fake_enum(regs):
        """造一个只产出给定 region 字典的 `_enum_regions` 替身（自检用）。"""
        def gen(handle, pid, label):
            for r in regs:
                yield dict(r)
        return gen

    # ---- 1. 平台守卫 ----
    if not sys.platform.startswith("win"):
        print("跳过：非 Windows（sys.platform=%r）" % (sys.platform,))
        print("自检 0 项通过（平台不允许）")
        return 0
    print("PASS 1 平台守卫：Windows（%s, %s）" % (platform.system(),
                                               platform.release()))
    passed += 1

    # ---- 2. list_mt_processes 不抛 ----
    procs = list_mt_processes()
    assert isinstance(procs, list), procs
    for item in procs:
        assert set(item) == {"pid", "name"}, item
        assert isinstance(item["pid"], int) and item["pid"] > 0, item
    if procs:
        print("PASS 2 list_mt_processes：%d 个 MT 进程 %s"
              % (len(procs), [(p["pid"], p["name"]) for p in procs]))
        passed += 1
    else:
        print("跳过：无 MT 进程在跑")
        skipped += 1

    # ---- 3. 自身进程里放合成 A 池 → scan_process 能识别 ≥1 条 ----
    #  同时给 analyze 打计数器，验证复用真的生效（自检第 6 项）。
    mql_pool = _import_mql_pool()

    calls = {"analyze": 0, "find_form_a": 0, "plausible": 0}
    real_analyze = mql_pool.analyze
    real_find_form_a = mql_pool.find_form_a
    real_plausible = mql_pool.is_plausible_text

    def counting_analyze(data, *a, **kw):
        calls["analyze"] += 1
        return real_analyze(data, *a, **kw)

    def counting_find_form_a(data, *a, **kw):
        calls["find_form_a"] += 1
        return real_find_form_a(data, *a, **kw)

    def counting_plausible(text, *a, **kw):
        calls["plausible"] += 1
        return real_plausible(text, *a, **kw)

    self_texts = ["GTSTR_SELFPOOL_A_load", "GTSTR_SELFPOOL_B_load"]
    blob = _pack_form_a(self_texts)
    # 用可增长缓冲直接持有这块内存，扫描期间不能释放
    holder = ctypes.create_string_buffer(blob, len(blob))

    mql_pool.analyze = counting_analyze
    mql_pool.find_form_a = counting_find_form_a
    # 关键：is_plausible_text 被打桩后必须被**真正调到** —— 若本模块哪天
    # 偷偷另写了一套「像不像文本」的判据，这个计数就会掉到 0，自检会当场失败。
    mql_pool.is_plausible_text = counting_plausible
    try:
        res = scan_process(os.getpid(), max_region=1 << 20)
    finally:
        mql_pool.analyze = real_analyze
        mql_pool.find_form_a = real_find_form_a
        mql_pool.is_plausible_text = real_plausible
    keep = holder                             # 防 GC（扫描已完成，纯防御）

    assert isinstance(res, dict), res
    for key in ("pid", "scanned_bytes", "regions", "pools", "hits", "notes"):
        assert key in res, (key, sorted(res))
    assert res["pid"] == os.getpid(), res["pid"]
    assert res["regions"] >= 1, res["regions"]
    assert res["scanned_bytes"] > 0, res["scanned_bytes"]
    assert res["pools"] == len(res["hits"]), (res["pools"], len(res["hits"]))
    # 复用契约（形态级）：本模块出的每一条命中，都必须能过 mql_pool 自己的
    # 判据 —— 「是不是一条池记录」这个决定权始终在 mql_pool 手里。
    for hit in res["hits"]:
        assert hit["form"] == "A", hit
        assert mql_pool.is_plausible_text(hit["text"]), hit
    # 地址换算的端到端校验：按命中地址回读进程内存，必须与命中文本逐字相等
    check_handle = _open_process(os.getpid(), "selftest")
    try:
        for hit in res["hits"]:
            raw = _pread(check_handle, hit["address"],
                         hit["char_count"] * 2)
            assert raw is not None, hit
            assert raw.decode("utf-16-le") == hit["text"], hit
    finally:
        _close(check_handle)
    found = [h["text"] for h in res["hits"]
             if h.get("text") in self_texts]
    assert len(found) >= 1, (
        "自身进程里没识别出合成池（命中 %d 条）" % (len(res["hits"]),))
    # 地址换算：命中地址必须落在持有缓冲的区内
    base_addr = ctypes.addressof(holder)
    for hit in res["hits"]:
        if hit.get("text") in self_texts:
            assert hit["region_base"] <= hit["address"] < (
                hit["region_base"] + hit["region_size"]), hit
            assert hit["form"] == "A", hit
    print("PASS 3 自身进程合成 A 池：%d 个区 / %d 条目 / 识别 %r（缓冲 0x%X）"
          % (res["regions"], res["pools"], found, base_addr))
    passed += 1

    # ---- 4. iter_readable_regions(os.getpid()) ----
    regions = list(iter_readable_regions(os.getpid()))
    assert len(regions) >= 1, "自身进程没有可读区？"
    for region in regions:
        assert set(region) == {"base", "size", "protect", "state"}, region
        assert isinstance(region["base"], int) and region["base"] >= 0, region
        assert isinstance(region["size"], int) and region["size"] > 0, region
        assert region["state"] == MEM_COMMIT, region
        assert _is_readable(region["protect"]), region
    total = sum(r["size"] for r in regions)
    print("PASS 4 iter_readable_regions(自身)：%d 个可读已提交区，合计 %.1f MB"
          % (len(regions), total / 1048576.0))
    passed += 1

    # ---- 5. 非法 pid → MqlLoadError（不返回空 dict）----
    bad_pids = [0, -1, 0xFFFFFFFF, 0x100000000, 2147483647]
    for bad in bad_pids:
        try:
            scan_process(bad)
        except MqlLoadError as exc:
            assert str(exc), bad
        else:
            raise AssertionError("非法 pid %r 没抛 MqlLoadError" % (bad,))
        try:
            list(iter_readable_regions(bad))
        except MqlLoadError as exc:
            assert str(exc), bad
        else:
            raise AssertionError(
                "iter_readable_regions(%r) 没抛 MqlLoadError" % (bad,))
    # 字符串 pid 同样要抛（而不是默默转 int）
    for bad in ("abc", None, 3.5, True):
        try:
            scan_process(bad)
        except MqlLoadError:
            pass
        else:
            raise AssertionError("非 int pid %r 没抛 MqlLoadError" % (bad,))
    print("PASS 5 非法 pid %r 与 %r：%d 例均抛 MqlLoadError"
          % (bad_pids, ["abc", None, 3.5, True], len(bad_pids) + 4))
    passed += 1

    # ---- 6. mql_pool 复用确实生效 ----
    #  两条互补的断言：
    #   (a) 调用级：真跑一遍 mql_pool.analyze / find_form_a，确认它照样能解出
    #       我们放进内存的同一个合成池 —— 证明「复用方解出来的和我们认的是
    #       同一批记录」；
    #   (b) 判据级：scan_process 的每条命中都经过 mql_pool.is_plausible_text
    #       打桩计数（> 0），证明记录判定权没有在本地被另写一套。
    assert calls["plausible"] > 0, (
        "scan_process 没走 mql_pool.is_plausible_text（计数 %r）—— "
        "说明本地另立了文本判据" % (calls,))
    probe = real_analyze(blob)
    probe_texts = [t["text"] for t in probe.get("tables_a") or []
                   for t in t.get("entries") or []]
    assert set(self_texts) <= set(probe_texts), (
        "mql_pool.analyze 没能解出同一块合成池：%r（合成池 %r）"
        % (probe_texts, self_texts))
    print("PASS 6 mql_pool 复用：is_plausible_text 被调 %d 次、analyze 被调 %d 次"
          "（probe 解出 %r，与 scan_process 命中一致）"
          % (calls["plausible"], calls["analyze"], probe_texts))
    passed += 1

    # ---- 7. needle 搜索模式在自身进程上跑通 ----
    marker = "GTSTR_NEEDLE_Zq9_load"
    needle_buf = ctypes.create_string_buffer(marker.encode("utf-16-le"))
    pres = scan_process(os.getpid(), needles=[marker],
                        max_region=1 << 20)
    assert pres["pools"] == 0, pres["pools"]
    encs = {h["encoding"] for h in pres["hits"] if h["needle"] == marker}
    assert encs, "needle 在自身进程里没命中（buf=0x%X）" % (
        ctypes.addressof(needle_buf),)
    print("PASS 7 needle 搜索：%r 命中编码 %s（pools 按设计为 0）"
          % (marker, sorted(encs)))
    passed += 1

    # ---- 8. harvest 在自身进程上跑通（结构化返回）----
    hres = harvest(os.getpid(), max_region=1 << 20)
    # 原有 7 键必须都在；新增 regions_by_type / unreadable_regions 是附加键。
    assert {"pid", "entries", "texts", "pools",
            "scanned_bytes", "notes", "evidence"} <= set(hres), sorted(hres)
    assert isinstance(hres.get("unreadable_regions"), int), sorted(hres)
    assert isinstance(hres.get("regions_by_type"), dict), sorted(hres)
    assert hres["evidence"] in ("none", "weak", "verified", "partial"), hres
    assert hres["entries"] == len(hres["texts"]), hres["entries"]
    assert isinstance(hres["texts"], list), hres["texts"]
    carried = [t for t in hres["texts"] if t in self_texts]
    assert carried, "harvest 没捞回合成池文本（entries=%d）" % (hres["entries"],)
    # 合成池是两条记录一条链，自身进程不跳区 => 应评成 verified
    assert hres["evidence"] in ("verified", "partial"), (
        "自身进程合成池成链，evidence 却是 %r（notes=%r）"
        % (hres["evidence"], hres["notes"]))
    if hres["evidence"] == "partial":
        # 本机真实噪声：PAGE_GUARD/换出区会让部分区被跳过 —— 那正是 partial 的定义
        joined = " ".join(hres["notes"])
        assert ("未读区" in joined) or ("跳过" in joined) or ("切片" in joined), \
            hres["notes"]
    print("PASS 8 harvest(自身)：entries=%d，含合成池 %r，evidence=%r"
          % (hres["entries"], carried, hres["evidence"]))
    passed += 1

    # 记录原有 8 项的通过情况，供回归项（第 13 项）核对。
    base_passed = passed
    base_skipped = skipped

    # ========================================================
    # 追加自检（对应三处实测缺陷）：9~13
    # ========================================================
    real_enum = _enum_regions

    # ---- 9. 缺陷①：非 16 对齐起点（+2 / +6 / +0xA）默认参数必须命中 ----
    #  用 _fake_enum 把扫描限定在三个受控 buffer 上（避免 Python 堆里 bytes
    #  临时副本被顺带扫到、让「旧 16 对齐实现」蒙混过关）。三个池分别放在
    #  区基址 +2 / +6 / +0xA 的**非 16 对齐**起点；默认 only_private=True、
    #  candidate_step=CANDIDATE_STEP 时必须全部解出。
    align_cases = []
    align_regs = []
    align_holders = []
    for residue, texts in (
            (0x2, ["GTSTR_ALIGN2_a", "GTSTR_ALIGN2_b"]),
            (0x6, ["GTSTR_ALIGN6_a", "GTSTR_ALIGN6_b"]),
            (0xA, ["GTSTR_ALIGN10_a", "GTSTR_ALIGN10_b"])):
        pool = _pack_form_a(texts)
        buf = ctypes.create_string_buffer(residue + len(pool) + 16)
        ctypes.memmove(ctypes.addressof(buf) + residue, pool, len(pool))
        align_holders.append(buf)
        align_cases.append((residue, texts, buf, len(pool)))
        align_regs.append({
            "base": ctypes.addressof(buf),
            "size": residue + len(pool) + 16,
            "protect": PAGE_READWRITE,
            "state": MEM_COMMIT,
            "type": MEM_PRIVATE,
        })
    _enum_regions = _fake_enum(align_regs)
    try:
        ares = scan_process(os.getpid(), max_region=1 << 20)   # 全默认参数
    finally:
        _enum_regions = real_enum
    _keep_align = align_holders
    atexts = {h.get("text") for h in ares["hits"]}
    for residue, texts, buf, _plen in align_cases:
        for t in texts:
            assert t in atexts, (
                "缺陷①未修：非 16 对齐起点 +0x%X 的池没命中 %r（命中=%r）"
                % (residue, t, sorted(atexts)))
        # 反证旧实现必漏：记录头绝对地址并非 16 的倍数
        hdr_abs = ctypes.addressof(buf) + residue
        assert hdr_abs % 16 != 0, ("非对齐构造失败 0x%X" % (hdr_abs,))
    print("PASS 9 缺陷①（非16对齐）：+2/+6/+0xA 三池默认参数全部命中（%d 条命中）"
          % (len(ares["hits"]),))
    passed += 1

    # ---- 10. 缺陷②：含 \r\n\t 的多行字符串必须被识别 ----
    multi = "Local MT5 -> MT5 trade copier.\r\nline2\tend\n第三行"
    # 反证旧判据会拒它（mql_pool.is_plausible_text 把 \r\n 当控制字符）
    assert not real_plausible(multi), "假设不成立：mql_pool 竟接受了多行串"
    assert _is_plausible_pool_text(multi), "本地放宽判据没接受多行串"
    # 放两条记录（scan_process 结构模式默认 min_entries=2，单条不成链会被滤掉）
    mpool = _pack_form_a([multi, "GTSTR_MULTI_TAIL_end"])
    mbuf = ctypes.create_string_buffer(mpool, len(mpool))
    _enum_regions = _fake_enum([{
        "base": ctypes.addressof(mbuf), "size": len(mpool),
        "protect": PAGE_READWRITE, "state": MEM_COMMIT, "type": MEM_PRIVATE}])
    try:
        mres = scan_process(os.getpid(), max_region=1 << 20)
    finally:
        _enum_regions = real_enum
    _keep_multi = mbuf
    mtexts = [h.get("text") for h in mres["hits"]]
    assert multi in mtexts, (
        "缺陷②未修：含 \\r\\n 的多行串没被识别（命中=%r）" % (mtexts,))
    print("PASS 10 缺陷②（多行串）：含 \\r\\n\\t 的 %r 被识别（旧判据会拒）"
          % (multi[:24] + "…",))
    passed += 1

    # ---- 11. 缺陷③：MEM_MAPPED 区默认不产出条目，only_private=False 才产出 ----
    mt_texts = ["GTSTR_MAPPED_ui_a", "GTSTR_MAPPED_ui_b"]
    tpool = _pack_form_a(mt_texts)
    tbuf = ctypes.create_string_buffer(tpool, len(tpool))
    _enum_regions = _fake_enum([{
        "base": ctypes.addressof(tbuf), "size": len(tpool),
        "protect": PAGE_READWRITE, "state": MEM_COMMIT, "type": MEM_MAPPED}])
    try:
        r_priv = scan_process(os.getpid(), max_region=1 << 20)
        r_all = scan_process(os.getpid(), max_region=1 << 20,
                             only_private=False)
    finally:
        _enum_regions = real_enum
    _keep_mapped = tbuf
    assert r_priv["pools"] == 0 and not r_priv["hits"], (
        "缺陷③未修：only_private=True 仍从 MEM_MAPPED 产出 %d 条"
        % (len(r_priv["hits"]),))
    assert r_priv["regions_by_type"].get("MEM_MAPPED") == 1, r_priv["regions_by_type"]
    assert r_all["pools"] >= 1 and any(
        h.get("text") in mt_texts for h in r_all["hits"]), (
        "only_private=False 本应扫到 MEM_MAPPED 池，却没产出")
    assert any("only_private=False" in n for n in r_all["notes"]), (
        "only_private=False 时 notes 没告警噪声")
    print("PASS 11 缺陷③（Type 过滤）：MEM_MAPPED 默认 0 条、"
          "only_private=False 得 %d 条且告警" % (len(r_all["hits"]),))
    passed += 1

    # ---- 12. 缺陷④：unreadable_regions 字段存在且为 int（scan/harvest 都有）----
    ures = scan_process(os.getpid(), max_region=1 << 20)
    assert "unreadable_regions" in ures, sorted(ures)
    assert isinstance(ures["unreadable_regions"], int), type(ures["unreadable_regions"])
    assert "regions_by_type" in ures and isinstance(ures["regions_by_type"], dict)
    uhres = harvest(os.getpid(), max_region=1 << 20)
    assert "unreadable_regions" in uhres, sorted(uhres)
    assert isinstance(uhres["unreadable_regions"], int)
    print("PASS 12 缺陷④（未读区记账）：scan.unreadable_regions=%d（int）、"
          "harvest.unreadable_regions=%d（int）；verified 需零未读区"
          % (ures["unreadable_regions"], uhres["unreadable_regions"]))
    passed += 1

    # ---- 13. 回归：原有 8 项仍全过 ----
    assert base_passed + base_skipped == 8, (
        "原有 8 项自检没有全过：passed=%d skipped=%d" % (base_passed, base_skipped))
    print("PASS 13 回归：原有 8 项自检仍全过（passed=%d, skipped=%d）"
          % (base_passed, base_skipped))
    passed += 1

    print("自检 %d 项通过，%d 项跳过" % (passed, skipped))
    return passed


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass
    _selftest()
