# ============================================================
#  ESK  ·  Calmgh06
#  Electronic Software Kit  |  mql_dyn — MetaTrader 进程动态调试最小原语
# ============================================================
"""mkit.mql_dyn —— 对 MetaEditor64 / terminal64 的**只读+单字节改写**最小原语。

职责边界（与其它模块分工）
--------------------------
`mql_load`  = 进程枚举、可读区枚举、池字节采集（只读）。
`mql_dyn`   = 进程/模块基址定位、任意地址读取、单字节 patch/restore。
调用方拿到 `patch_byte` 的返回后，**必须在 finally 里调 `restore_byte` 复原**——
本模块不替你兜底复原，也不做断点、调试事件、反汇编（那些交给别的模块/后续轮次）。

本模块只提供 6 个公开符号：
  - MqlDynError      运行时错误（ValueError 子类）
  - find_mt_process  复用 mkit.mql_load.list_mt_processes()，筛 metaeditor/terminal64
  - image_base       Toolhelp32 模块快照 → 目标模块基址
  - read_at          OpenProcess + ReadProcessMemory
  - patch_byte       OpenProcess + 先读原字节 + 写新字节（返回 orig/restored=False）
  - restore_byte     写回原字节（True/False）

授权范围：负责人已授权对本机 `MetaEditor64.exe` / `terminal64.exe` 做动态调试与
内存注入（OpenProcess / ReadProcessMemory / WriteProcessMemory / DebugActiveProcess）。
本模块只做到 ReadProcessMemory / WriteProcessMemory 的原子原语，不碰真实 MT 也可自测。

依赖：仅 stdlib（ctypes / os / sys / struct），复用 mkt.mql_load 的 kernel32 绑定与错误
格式化工具，不重复加载 DLL、不另立一套错误文本。
"""

import ctypes
import os
import struct
import sys

# 复用 mql_load 的进程枚举与 kernel32 绑定/错误工具。
# 直跑（`python mkit/mql_dyn.py`）时 mkit 不在 sys.path，退回到把 ESK 根目录塞进去。
try:
    from mkit import mql_load as _ml
except ImportError:                               # pragma: no cover
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from mkit import mql_load as _ml

__all__ = [
    "MqlDynError",
    "find_mt_process",
    "image_base",
    "read_at",
    "patch_byte",
    "restore_byte",
]

# ============================================================
# 常量
# ============================================================

# ---- CreateToolhelp32Snapshot 标志 ----
TH32CS_SNAPMODULE = 0x00000008
TH32CS_SNAPMODULE32 = 0x00000010
_ERROR_NO_MORE_FILES = 18          # 快照枚举到末尾 / 空快照

# ---- OpenProcess 访问权限 ----
PROCESS_VM_OPERATION = 0x0008
PROCESS_VM_READ = 0x0010
PROCESS_VM_WRITE = 0x0020
PROCESS_QUERY_INFORMATION = 0x0400

# 进程访问权限组合
_READ_ACCESS = PROCESS_VM_READ | PROCESS_QUERY_INFORMATION
_WRITE_ACCESS = PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ

# ---- 本模块识别的 MT 目标进程名关键字（小写子串）----
_MT_NAME_HINTS = ("metaeditor", "terminal64")


class MqlDynError(ValueError):
    """mql_dyn 运行时错误：平台不支持、pid/va 非法、句柄拿不到、读写失败。"""


# ============================================================
# kernel32 绑定（复用 mql_load 的 CDLL，仅追加本模块需要的 3 个符号签名）
# ============================================================

_K32 = None                    # 已绑定的 kernel32 函数对象（与 mql_load 共用）
_MODULEENTRY32W = None         # 模块快照结构体类型（惰性构建）
_SIG_READY = False             # 追加签名是否已设置


def _load_kernel32():
    """确保 kernel32 + 所需结构体就绪；返回 kernel32 对象，否则抛 MqlDynError。

    复用 mql_load._load_ctypes()：它已用 use_last_error=True 加载 kernel32，
    并设好 OpenProcess / ReadProcessMemory / CreateToolhelp32Snapshot 等签名，
    因此 `ctypes.get_last_error()` 在两边取到的是同一份线程最后错误。
    这里只追加 WriteProcessMemory / Module32FirstW / Module32NextW 三个签名。
    """
    global _K32, _MODULEENTRY32W, _SIG_READY

    if not _ml._load_ctypes():
        raise MqlDynError(
            "mql_dyn 需要 Windows kernel32：%s" % (getattr(_ml, "_CTYPES_REASON", "未知原因"),))

    k32 = _ml._K32
    if _SIG_READY:
        return k32

    W = _ml._WTYPES

    # ---- 追加函数签名 ----
    k32.WriteProcessMemory.restype = W.BOOL
    k32.WriteProcessMemory.argtypes = [
        W.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
        ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]

    k32.Module32FirstW.restype = W.BOOL
    k32.Module32FirstW.argtypes = [W.HANDLE, ctypes.c_void_p]
    k32.Module32NextW.restype = W.BOOL
    k32.Module32NextW.argtypes = [W.HANDLE, ctypes.c_void_p]

    # ---- MODULEENTRY32W ----
    # 字段顺序照 winbase.h。64 位 ABI 下：
    #   dwSize 0x00 / th32ModuleID 0x04 / th32ProcessID 0x08 /
    #   GlblcntUsage 0x0C / ProccntUsage 0x10 / (补 4 字节) /
    #   modBaseAddr 0x18 / modBaseSize 0x20 / hModule 0x28 /
    #   szModule 0x30 / szExePath 0x230      —— sizeof == 0x438 (1080)
    # 说明：任务里写的「szModule 偏移 0x20」在标准 MODULEENTRY32W 中其实是
    # `modBaseSize` 的位置；此处按真实 ABI 用 ctypes 结构体自动对齐，不硬编码
    # 0x20（否则会把 modBaseSize 误当模块名）。modBaseAddr 的 0x18 用断言守住。
    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", W.DWORD),
            ("th32ModuleID", W.DWORD),
            ("th32ProcessID", W.DWORD),
            ("GlblcntUsage", W.DWORD),
            ("ProccntUsage", W.DWORD),
            ("modBaseAddr", ctypes.c_void_p),
            ("modBaseSize", W.DWORD),
            ("hModule", ctypes.c_void_p),
            ("szModule", W.WCHAR * 256),
            ("szExePath", W.WCHAR * 260),
        ]

    if MODULEENTRY32W.modBaseAddr.offset != 0x18:   # pragma: no cover - ABI 兜底
        raise MqlDynError(
            "MODULEENTRY32W.modBaseAddr 偏移异常：0x%X（应为 0x18）"
            % (MODULEENTRY32W.modBaseAddr.offset,))

    _K32 = k32
    _MODULEENTRY32W = MODULEENTRY32W
    _SIG_READY = True
    return k32


# ============================================================
# 参数校验 / 句柄工具
# ============================================================

def _check_pid(pid):
    """pid 必须是 int 且在 1..0xFFFFFFFE；非法抛 MqlDynError。"""
    if isinstance(pid, bool) or not isinstance(pid, int):
        raise MqlDynError(
            "pid 必须是 int（收到 %r / %s）" % (pid, type(pid).__name__))
    if pid <= 0:
        raise MqlDynError("pid 必须 > 0（收到 %r）" % (pid,))
    if pid > 0xFFFFFFFE:
        raise MqlDynError(
            "pid 超出 DWORD 可用范围 1..0xFFFFFFFE（收到 %r）" % (pid,))
    return pid


def _check_va(va):
    """va 必须是正的 int 地址；非法抛 MqlDynError。"""
    if isinstance(va, bool) or not isinstance(va, int):
        raise MqlDynError(
            "va 必须是 int 地址（收到 %r / %s）" % (va, type(va).__name__))
    if va <= 0:
        raise MqlDynError("va 必须是正地址（收到 %r）" % (va,))
    if va > 0xFFFFFFFFFFFFFFFF:
        raise MqlDynError("va 超出 64 位地址范围（收到 %r）" % (va,))
    return va


def _check_byte(value, name="new_byte"):
    """单字节值必须是 0..255 的 int；非法抛 MqlDynError。"""
    if isinstance(value, bool) or not isinstance(value, int):
        raise MqlDynError(
            "%s 必须是 int（收到 %r / %s）" % (name, value, type(value).__name__))
    if not (0 <= value <= 0xFF):
        raise MqlDynError("%s 必须在 0..255（收到 %r）" % (name, value))
    return value


def _open_process(pid, access, what):
    """以给定访问权打开进程；失败抛 MqlDynError（带 GetLastError）。"""
    _check_pid(pid)
    k32 = _load_kernel32()
    handle = k32.OpenProcess(access, False, pid)
    if not _ml._handle_ok(handle):
        code = _ml._last_error()
        hint = ""
        if code == 5:                                   # ERROR_ACCESS_DENIED
            hint = ("（目标进程权限更高或被反调试保护；本机同用户下自测正常）")
        elif code == 87:                                # ERROR_INVALID_PARAMETER
            hint = "（pid 不存在或进程已退出）"
        raise MqlDynError(
            "%s：OpenProcess(pid=%d, access=0x%X) 失败，%s%s"
            % (what, pid, access, _ml._err_text(code), hint))
    return handle


def _read_bytes(handle, pid, va, n, what):
    """用已打开的读句柄读 n 字节；失败/短读抛 MqlDynError。"""
    buf = ctypes.create_string_buffer(n)
    got = ctypes.c_size_t(0)
    ok = _K32.ReadProcessMemory(
        handle, ctypes.c_void_p(va), buf, n, ctypes.byref(got))
    if not ok:
        code = _ml._last_error()
        raise MqlDynError(
            "%s：ReadProcessMemory(pid=%d, va=0x%X, n=%d) 失败，%s"
            % (what, pid, va, n, _ml._err_text(code)))
    if got.value != n:
        raise MqlDynError(
            "%s：ReadProcessMemory(pid=%d, va=0x%X) 只读到 %d/%d 字节"
            % (what, pid, va, got.value, n))
    return buf.raw[:n]


def _write_bytes(handle, pid, va, data, what):
    """用已打开的写句柄写 len(data) 字节；失败/短写抛 MqlDynError。"""
    n = len(data)
    buf = ctypes.create_string_buffer(bytes(data), n)
    written = ctypes.c_size_t(0)
    ok = _K32.WriteProcessMemory(
        handle, ctypes.c_void_p(va), buf, n, ctypes.byref(written))
    if not ok:
        code = _ml._last_error()
        raise MqlDynError(
            "%s：WriteProcessMemory(pid=%d, va=0x%X, n=%d) 失败，%s"
            % (what, pid, va, n, _ml._err_text(code)))
    if written.value != n:
        raise MqlDynError(
            "%s：WriteProcessMemory(pid=%d, va=0x%X) 只写入 %d/%d 字节"
            % (what, pid, va, written.value, n))


# ============================================================
# 公开函数
# ============================================================

def find_mt_process():
    """定位本机第一个 MetaEditor64 / terminal64 进程。

    直接复用 `mkit.mql_load.list_mt_processes()`（它已筛 metaeditor / terminal64 /
    metatester64），这里再按本模块的 `_MT_NAME_HINTS` 过一遍，取首个。

    :return: {"pid": int, "name": str} 或 None（没有命中的 MT 进程）。
    :raises MqlDynError: 非 Windows 或快照枚举失败。
    """
    try:
        processes = _ml.list_mt_processes()
    except _ml.MqlLoadError as exc:
        raise MqlDynError("find_mt_process：枚举进程失败：%s" % (exc,)) from exc

    for proc in processes:
        name_low = (proc.get("name") or "").lower()
        if any(hint in name_low for hint in _MT_NAME_HINTS):
            return proc
    return None


def image_base(pid, module_name):
    """返回 pid 中指定模块的加载基址（int）。

    走 `CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32)` +
    `MODULEENTRY32W`，按 `szModule`（大小写不敏感）精确匹配。

    :raises MqlDynError: pid/module_name 非法、快照失败、或找不到模块。
    """
    _check_pid(pid)
    if not isinstance(module_name, str) or not module_name:
        raise MqlDynError(
            "module_name 必须是非空 str（收到 %r / %s）"
            % (module_name, type(module_name).__name__))

    k32 = _load_kernel32()
    snapshot = k32.CreateToolhelp32Snapshot(
        TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)
    if not _ml._handle_ok(snapshot):
        code = _ml._last_error()
        raise MqlDynError(
            "image_base：CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, pid=%d) 失败，%s"
            % (pid, _ml._err_text(code)))

    try:
        entry = _MODULEENTRY32W()
        entry.dwSize = ctypes.sizeof(_MODULEENTRY32W)
        if not k32.Module32FirstW(snapshot, ctypes.byref(entry)):
            code = _ml._last_error()
            if code == _ERROR_NO_MORE_FILES:
                raise MqlDynError(
                    "image_base：pid=%d 的模块快照为空（找不到 %r）"
                    % (pid, module_name))
            raise MqlDynError(
                "image_base：Module32FirstW 失败，%s" % (_ml._err_text(code),))

        target = module_name.lower()
        while True:
            name = entry.szModule or ""
            if name.lower() == target:
                base = entry.modBaseAddr
                if not base:
                    raise MqlDynError(
                        "image_base：模块 %r 的 modBaseAddr 为 0" % (module_name,))
                return int(base)
            if not k32.Module32NextW(snapshot, ctypes.byref(entry)):
                break

        raise MqlDynError(
            "image_base：pid=%d 中找不到模块 %r" % (pid, module_name))
    finally:
        _ml._close(snapshot)


def read_at(pid, va, n):
    """读取目标进程 va 处 n 字节。

    `OpenProcess(PROCESS_VM_READ|PROCESS_QUERY_INFORMATION)` + `ReadProcessMemory`。

    :return: bytes（长度 == n）。
    :raises MqlDynError: 参数非法、打开进程失败、读取失败或短读（带 GetLastError）。
    """
    if isinstance(n, bool) or not isinstance(n, int) or n <= 0:
        raise MqlDynError("n 必须是正整数（收到 %r）" % (n,))
    handle = _open_process(pid, _READ_ACCESS, "read_at")
    try:
        return _read_bytes(handle, pid, va, n, "read_at")
    finally:
        _ml._close(handle)


def patch_byte(pid, va, new_byte):
    """把目标进程 va 处的单字节改成 new_byte，返回原字节供复原。

    流程：`OpenProcess(PROCESS_VM_OPERATION|PROCESS_VM_WRITE|PROCESS_VM_READ)`
    → 先读回原字节（orig）→ 写入 new_byte。

    **调用方负责在 finally 里复原**：用返回的 `orig` 调 `restore_byte(pid, va, orig)`。
    本函数刻意不自动回滚——成对使用由调用方保证。

    :return: {"va": int, "orig": int, "new": int, "restored": False}
    :raises MqlDynError: 参数非法、打开进程失败、读原字节或写入失败。
    """
    _check_va(va)
    _check_byte(new_byte, "new_byte")
    handle = _open_process(pid, _WRITE_ACCESS, "patch_byte")
    try:
        orig = _read_bytes(handle, pid, va, 1, "patch_byte(读回原字节)")[0]
        _write_bytes(handle, pid, va, bytes((new_byte,)), "patch_byte(写入新字节)")
        return {"va": int(va), "orig": orig, "new": int(new_byte), "restored": False}
    finally:
        _ml._close(handle)


def restore_byte(pid, va, orig):
    """把 va 处的字节恢复成 orig（通常来自 patch_byte 的返回）。

    与 `patch_byte` **必须配对使用**；典型写法：

        info = patch_byte(pid, va, 0xCC)
        try:
            ...
        finally:
            restore_byte(pid, va, info["orig"])

    :return: True=写入成功；False=写回失败（句柄拿不到仍会抛 MqlDynError）。
    :raises MqlDynError: 参数非法或打开进程失败。
    """
    _check_va(va)
    _check_byte(orig, "orig")
    handle = _open_process(pid, _WRITE_ACCESS, "restore_byte")
    try:
        _write_bytes(handle, pid, va, bytes((orig,)), "restore_byte")
        return True
    except MqlDynError:
        return False
    finally:
        _ml._close(handle)


# ============================================================
# 自检（全部对本进程，无需真实 MT）
# ============================================================

def _pybytes_data_addr(data):
    """取 Python bytes 对象内部数据缓冲的真实地址（不复制）。"""
    pybytes_as_string = ctypes.pythonapi.PyBytes_AsString
    pybytes_as_string.restype = ctypes.c_void_p
    pybytes_as_string.argtypes = [ctypes.py_object]
    return int(pybytes_as_string(data))


def _selftest():
    """返回退出码：0=全绿（含跳过），1=有失败。"""
    results = []

    def run(name, fn):
        try:
            fn()
            print("  [ok]   %s" % name)
            results.append(True)
        except AssertionError as exc:
            print("  [FAIL] %s：%s" % (name, exc))
            results.append(False)
        except Exception as exc:                       # pragma: no cover
            print("  [FAIL] %s：%s: %s" % (name, type(exc).__name__, exc))
            results.append(False)

    print("mql_dyn 自检开始（pid=%d）" % (os.getpid(),))

    # 1) 平台守卫 ----------------------------------------------------
    if not sys.platform.startswith("win"):
        print("  [skip] 非 Windows 平台（sys.platform=%r），跳过全部自检" % (sys.platform,))
        return 0

    # 2) find_mt_process(): 无进程 → None + 跳过 --------------------
    def t_find():
        proc = find_mt_process()
        if proc is None:
            print("  [skip] find_mt_process() 未发现 metaeditor/terminal64 进程，跳过")
            return
        assert isinstance(proc.get("pid"), int) and proc["pid"] > 0, proc
        print("  [info] find_mt_process() = %r" % (proc,))
    run("find_mt_process()", t_find)

    pid = os.getpid()

    # 3) read_at 读自身 bytes 对象已知标记 ---------------------------
    def t_read_marker():
        marker = b"ESK_MQL_DYN_SELFTEST_MARKER_9f3c1a"
        addr = _pybytes_data_addr(marker)
        got = read_at(pid, addr, len(marker))
        assert got == marker, "读到的内容与标记不一致：%r != %r" % (got, marker)
    run("read_at 读自身 bytes 标记", t_read_marker)

    # 4) patch_byte + restore_byte 配对自测 -------------------------
    def t_patch_restore():
        buf = ctypes.create_string_buffer(b"ABCDEFGHIJKLMNOP", 16)
        addr = ctypes.addressof(buf)
        before = bytes(buf)
        info = patch_byte(pid, addr, 0xCC)
        try:
            assert info["orig"] == before[0], "orig=%#x 应为 %#x" % (info["orig"], before[0])
            assert info["new"] == 0xCC and info["restored"] is False, info
            # 读回确认已写入 0xCC（同时走 read_at 与本地缓冲两条路径）
            assert read_at(pid, addr, 16)[0] == 0xCC, "read_at 未读到 0xCC"
            assert bytes(buf)[0] == 0xCC, "本地缓冲首字节未被改为 0xCC"
        finally:
            ok = restore_byte(pid, addr, info["orig"])
            assert ok is True, "restore_byte 返回 %r" % (ok,)
        after = bytes(buf)
        # 逐字节相等
        assert len(after) == len(before)
        for i, (a, b) in enumerate(zip(after, before)):
            assert a == b, "第 %d 字节未复原：%#x != %#x" % (i, a, b)
    run("patch_byte + restore_byte 配对（逐字节复原）", t_patch_restore)

    # 4b) patch 后中途 raise，验证 finally 复原 --------------------
    def t_patch_restore_on_raise():
        buf = ctypes.create_string_buffer(b"0123456789abcdef", 16)
        addr = ctypes.addressof(buf)
        before = bytes(buf)
        info = None
        raised = False
        try:
            info = patch_byte(pid, addr, 0xCC)
            assert bytes(buf)[0] == 0xCC, "patch 未生效"
            raise RuntimeError("模拟处理中途异常")
        except RuntimeError:
            raised = True
        finally:
            if info is not None:
                restore_byte(pid, addr, info["orig"])
        assert raised, "异常未被复现"
        assert bytes(buf) == before, "finally 未能逐字节复原缓冲"
    run("patch 后 raise → finally 复原", t_patch_restore_on_raise)

    # 5) 非法 pid / 非法 va → MqlDynError（各 2 例）---------------
    def _expect_dynerror(fn, label):
        try:
            fn()
        except MqlDynError:
            return
        except Exception as exc:
            raise AssertionError("%s 抛了 %s 而非 MqlDynError：%s"
                                 % (label, type(exc).__name__, exc))
        raise AssertionError("%s 未抛 MqlDynError" % (label,))

    def t_invalid_pid():
        _expect_dynerror(lambda: read_at(-1, 0x1000, 4), "read_at(pid=-1)")
        _expect_dynerror(lambda: read_at(0, 0x1000, 4), "read_at(pid=0)")

    def t_invalid_va():
        _expect_dynerror(lambda: read_at(pid, -1, 4), "read_at(va=-1)")
        _expect_dynerror(lambda: read_at(pid, 0, 4), "read_at(va=0)")

    run("非法 pid → MqlDynError（2 例）", t_invalid_pid)
    run("非法 va  → MqlDynError（2 例）", t_invalid_va)

    passed = sum(1 for r in results if r)
    total = len(results)
    print("mql_dyn 自检：%d/%d 通过" % (passed, total))
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(_selftest())
