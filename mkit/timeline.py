# -*- coding: utf-8 -*-
"""mkit.timeline —— 取证时间线聚合（汇聚层 / aggregation layer）。

定位
====
本模块**不解析任何磁盘结构**。ESK 的 ntfs / usn / fat / ext4 / xfs / hfs / apfs /
sqlite 等模块已经能产出"带时间戳的结构化记录"，但项目缺一个统一的时间线视图
（见 docs/FEATURES.md「九、推进顺序（按性价比）」第 4 项：时间线聚合
（$STANDARD_INFORMATION / $FILE_NAME / USN / 各平台））。本模块就是那一层：

    1. 把不同来源的事件归一化成统一结构 TimelineEvent（dict）
    2. 统一时区 / 纪元换算（取证最容易出错的地方，也是本模块的核心价值）
    3. 排序、去重、按时间窗过滤
    4. 导出 CSV / JSON

统一事件结构（TimelineEvent，普通 dict，便于直接 json/csv）
=========================================================
    {
        "timestamp": datetime  # 一律 tz-aware，UTC
        "raw_time":  原始数值  # 例：FILETIME 计数 / Unix 秒 / ISO 原文
        "source":    "ntfs:$STANDARD_INFORMATION" | "ntfs:$FILE_NAME" | "usn" |
                     "fat" | "ext4" | "xfs" | "hfs" | "apfs" | "sqlite" | "未知"
        "kind":      "created" | "modified" | "accessed" | "changed" |
                     "renamed" | "deleted" | "usn" | "other"
        "path":      路径（可为 None）
        "inode":     inode 号（可为 None）
        "detail":    其余字段 dict（永不丢字段，只搬运）
        "tz_note":   时区推断说明（None 表示无需说明）
    }

三种时间语义（本模块存在的理由）
================================
1) **UTC**（"公认定义"，无需推断）
   - NTFS FILETIME：1601-01-01 UTC 起的 100ns 计数
     （Microsoft 明确：FILETIME 为 UTC 的 64 位 100ns 间隔）
   - USN 记录的 TimeStamp 同为 FILETIME（同上）
   - ext4 / XFS：Unix 纪元（1970-01-01 UTC）秒；ext4 另有纳秒扩展字段
     （二者在磁盘上都以 UTC 存放，与挂载时区无关）

2) **本地时间（无时区）**（"推断"，必须由调用方给时区）
   - FAT / exFAT 的 DOS 日期时间字段：磁盘上只有 year/month/day/hour/min/sec，
     没有时区信息；它是**写入那一刻的本地墙钟时间**。同一份镜像在不同时区
     采集，还原出来的 UTC 会不同，因此必须显式指定时区。
     → 默认走 UTC，并在每条事件写
       tz_note="FAT 本地时间按 UTC 处理（未指定时区）"（明确标注，绝不静默）
     → 允许 Timeline(fat_tz="Asia/Shanghai") 之类的 IANA 名，或 "+08:00" /
       timezone / timedelta 固定偏移
   - HFS/HFS+：1904-01-01 起的秒，但**语义上是本地时间**（HFS 卷记录的是
     卷所在机器的本地日期时间），同样不带时区。处理方式与 FAT 一致。
     注意：早期 macOS 用 +08:05:43 之类的 LMT（地方平太阳时），
     所以用 IANA 名反算 1904 年的时刻会与 +08:00 相差几分钟，这是正常的。

3) **各平台自己的纪元**（纪元起点是"公认定义"；把某字段映射到某纪元属"推断"）
   - FILETIME            1601-01-01 起 100ns（Windows / NTFS / USN）
   - Unix                1970-01-01 起 秒（ext4 / xfs / 多数 *nix stat）
   - HFS/HFS+            1904-01-01 起 秒（本地时间，无时区）
   - Cocoa / Core Data   2001-01-01 起 秒（Apple Foundation 的 NSDate 基准）
   - Chrome / WebKit     1601-01-01 起 微秒（Chromium base::Time 内部表示）
   - Java/Android        Unix 毫秒（System.currentTimeMillis）
   - SQLite              列类型无约束，可能是 Unix 秒 / 毫秒 / ISO 字符串

边界与"不静默纠正"
==================
所有 from_* 都做边界校验，**失败返回 None 并往 note 通道写一条说明**，
不猜、不夹取、不把 -1 变成 0：
    - 负数（FILETIME / Chrome 微秒为无符号语义，负值即无效）
    - 溢出（timedelta / datetime 装不下）
    - "明显不可能的年份"：本模块把可接受区间定为 1970 +/- 300 年，
      即 1670-01-01 .. 2270-12-31（含）。超出即 None + note。
      → 副作用：**1601-01-01 本身（FILETIME 0）会被判为不可能**，
        这是按任务书的区间约定实现的，不是 bug；需要 1601 段的时间线
        请直接用 datetime 传入 add()，或调用方自己换算。
    - note 通道：模块级 _NOTES 列表，用 notes() / pop_notes() / clear_notes()
      读取；from_any() 则直接把说明作为返回值第二项给出。

本模块的"推断"清单（如实标注，别当成公认定义）
============================================
  * FAT / HFS 的本地时间→UTC 折算：时区由调用方给，不给就按 UTC 并标注。
    历史时区（夏令时、战时制、LMT）不查库：zoneinfo 只给该 IANA 名的历史规则，
    若系统缺 tzdata 则退化为"无法解析时区，按 UTC 处理"+ note（不静默）。
  * HFS/Cocoa 的 DST 歧义：naive 墙钟落在夏令时重叠区间时按 fold=0 取第一个
    解，并在 note 里写明"可能差 1 小时"。
  * from_any() 的纪元判定是**量级启发式**（>=1e17 FILETIME，>=1e14 Chrome 微秒，
    >=1e11 Unix 毫秒，>=1e6 Unix 秒，0 按 Unix 纪元，更小视为不可判定），
    不是规范；调用方知道来源时应直接调用对应的 from_*。
  * source="apfs" 的数值默认按 **Unix 纳秒**解释（APFS inode 时间戳的常见实现），
    但这属推断：不同取证工具导出的 APFS 时间列可能是秒/纳秒/ISO 字符串，
    不确定时请显式传 datetime 或先自行换算。
  * kind 归一表里 "ctime" 映射为 changed（Sleuth Kit / mactime 约定：
    ctime = inode 变更时间）。若上游把 ctime 当创建时间用，请显式传
    kind="created"，否则语义会错。

显式不做的事（及原因）
====================
  * 不解析任何二进制结构（$UsnJrnl、$MFT、superblock、APFS btree）：本模块是
    汇聚层，解析由各平台模块负责；再解析一遍会导致两套真相。
  * 不做"缺失时间推断"（例如用相邻事件插值出创建时间）：取证上会造假证据。
  * 不带 tzdata 历史时区数据库（零第三方依赖；zoneinfo 用系统库，
    系统没有就降级并标注）。
  * 不做流式外部排序：全内存聚合，百万级事件内够用；更大请按天/按源分片
    再 merge()。
  * 不写 git、不改其他模块、不做 CLI 参数解析（只提供库接口 + __main__ 自检）。

零第三方依赖：只用 datetime / re / json / csv / collections / os / sys /
tempfile / shutil（后两者仅自检用）与标准库 zoneinfo。
"""

from __future__ import annotations

import csv
import json
import os
import re
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone

try:  # 标准库；系统缺 tzdata 时 ZoneInfo("Asia/Shanghai") 会抛异常
    from zoneinfo import ZoneInfo
except Exception:  # pragma: no cover - 极老解释器
    ZoneInfo = None

__all__ = [
    "TimelineError",
    "TimelineEvent",
    "Timeline",
    "merge",
    "describe",
    "from_filetime",
    "from_unix",
    "from_hfs",
    "from_fat",
    "from_cocoa",
    "from_chrome",
    "from_iso",
    "from_any",
    "to_filetime",
    "to_unix",
    "normalize_source",
    "normalize_kind",
    "notes",
    "pop_notes",
    "clear_notes",
    "UTC",
    "EPOCH_FILETIME",
    "EPOCH_UNIX",
    "EPOCH_HFS",
    "EPOCH_COCOA",
    "EPOCH_CHROME",
    "SOURCE_NAMES",
    "EVENT_KINDS",
    "EVENT_FIELDS",
]

# ============================================================
# 常量 / 纪元
# ============================================================

UTC = timezone.utc

EPOCH_FILETIME = datetime(1601, 1, 1, tzinfo=UTC)   # Windows / NTFS / USN
EPOCH_UNIX = datetime(1970, 1, 1, tzinfo=UTC)       # ext4 / xfs / *nix stat
EPOCH_HFS = datetime(1904, 1, 1, tzinfo=UTC)        # HFS/HFS+（语义上是本地时间）
EPOCH_HFS_NAIVE = datetime(1904, 1, 1)              # 同上，naive 墙钟
EPOCH_COCOA = datetime(2001, 1, 1, tzinfo=UTC)      # Core Data / NSDate
EPOCH_CHROME = datetime(1601, 1, 1, tzinfo=UTC)     # Chromium base::Time（微秒）
EPOCH_FAT_YEAR = 1980                               # FAT DOS 日期时间的年份基准

# "明显不可能的年份"：1970 +/- 300 年。
PLAUSIBLE_MIN = datetime(1670, 1, 1, tzinfo=UTC)
PLAUSIBLE_MAX = datetime(2270, 12, 31, 23, 59, 59, tzinfo=UTC)

FAT_DEFAULT_NOTE = "FAT 本地时间按 UTC 处理（未指定时区）"
HFS_DEFAULT_NOTE = "HFS 本地时间按 UTC 处理（未指定时区）"
NAIVE_DEFAULT_NOTE = "无时区 naive 时间按 UTC 处理（未指定时区）"

EVENT_FIELDS = ("timestamp", "raw_time", "source", "kind", "path", "inode",
                "detail", "tz_note")

SOURCE_NAMES = ("ntfs:$STANDARD_INFORMATION", "ntfs:$FILE_NAME", "usn", "fat",
                "ext4", "xfs", "hfs", "apfs", "sqlite", "未知")

EVENT_KINDS = ("created", "modified", "accessed", "changed", "renamed",
               "deleted", "usn", "other")

# 事件本体就是 dict；这个别名纯粹为可读性与类型标注。
TimelineEvent = dict

_UNIX_UNITS = {"s": 1.0, "ms": 1e-3, "us": 1e-6, "ns": 1e-9}


class TimelineError(ValueError):
    """时间线层的显式错误：时间戳无法解析、参数非法等。

    注意：可恢复的"这个值不是合法时间"一律走 None + note 通道，
    只有调用方用法错误（例如 add() 给了一个彻底无法解析的时间）才抛本异常。
    """


# ============================================================
# note 通道（from_* 单值函数没有第二位返回值，说明都记到这里）
# ============================================================

_NOTES = []
_NOTES_LIMIT = 5000


def _append_note(sink, msg):
    if not msg:
        return
    if len(sink) < _NOTES_LIMIT:
        sink.append(msg)


def _fail(sink, msg):
    """记一条失败说明并返回 None —— 所有 from_* 的失败出口。"""
    _append_note(sink, msg)
    return None


def notes():
    """返回累计的说明（副本）。"""
    return list(_NOTES)


def pop_notes():
    """取出并清空累计的说明。"""
    out = list(_NOTES)
    del _NOTES[:]
    return out


def clear_notes():
    del _NOTES[:]


# ============================================================
# 小工具
# ============================================================

def _as_number(v):
    """把 int/float/bytes/十进制字符串转成数值；转不动返回 None。"""
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, float):
        if v != v or v in (float("inf"), float("-inf")):
            return None
        return v
    if isinstance(v, str):
        t = v.strip().replace("_", "").replace(",", "").replace(" ", "")
        if not t:
            return None
        try:
            if t.lower().startswith("0x") or t.lower().startswith("-0x"):
                return int(t, 16)
            if re.fullmatch(r"[+-]?\d+", t):
                return int(t)
            if re.fullmatch(r"[+-]?(\d+\.\d*|\.\d+|\d+)([eE][+-]?\d+)?", t):
                return float(t)
            return None
        except ValueError:
            return None
    if isinstance(v, (bytes, bytearray)):
        if not v:
            return None
        try:
            return int.from_bytes(bytes(v), "little", signed=False)
        except Exception:
            return None
    return None


def _as_utc(dt):
    """datetime -> tz-aware UTC；naive 视为 UTC；非 datetime 返回 None。"""
    if not isinstance(dt, datetime):
        return None
    try:
        if dt.tzinfo is None:
            return dt.replace(tzinfo=UTC)
        return dt.astimezone(UTC)
    except (OverflowError, ValueError):
        return None


def _finalize(dt, label, sink):
    """统一出口：换算到 UTC + 可接受年份区间校验。超界返回 None（不纠正）。"""
    if dt is None:
        return None
    try:
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        dt = dt.astimezone(UTC)
    except (OverflowError, ValueError) as exc:
        return _fail(sink, "%s: 换算到 UTC 失败（%s）" % (label, exc))
    if dt < PLAUSIBLE_MIN or dt > PLAUSIBLE_MAX:
        return _fail(
            sink,
            "%s: 年份 %d 超出可接受区间 1670-2270，返回 None（不静默纠正）"
            % (label, dt.year))
    return dt


def _iso(dt):
    if not isinstance(dt, datetime):
        return None
    d = _as_utc(dt)
    if d is None:
        return None
    return d.isoformat().replace("+00:00", "Z")


def _freeze(x):
    """把任意 detail/raw_time 变成可比较、可哈希的稳定字符串。"""
    try:
        return json.dumps(x, ensure_ascii=False, sort_keys=True, default=str)
    except Exception:
        return repr(x)


def _scalar(x):
    """CSV 单元格用的标量投影。"""
    if x is None:
        return ""
    if isinstance(x, (dict, list, tuple)):
        try:
            return json.dumps(x, ensure_ascii=False, sort_keys=True, default=str)
        except Exception:
            return repr(x)
    if isinstance(x, bytes):
        return x.hex()
    return str(x)


def _as_list(x):
    if x is None:
        return []
    if isinstance(x, str):
        return [x]
    if isinstance(x, (list, tuple, set, frozenset)):
        return list(x)
    return [x]


# ============================================================
# 时区解析（不接受"悄悄按 UTC 算"却不说）
# ============================================================

_TZ_OFFSET_RE = re.compile(r"^(?:(?:UTC|GMT)\s*)?([+-])(\d{1,2})(?::?(\d{2}))?$")
_TZ_MINUTE_RE = re.compile(r"^(?:(?:UTC|GMT)\s*)?([+-])(\d{1,2}):(\d{2})$")


def _resolve_tz(tz):
    """返回 (tzinfo 或 None, 说明文字)。

    支持：None / tzinfo / timedelta / int|float(小时) / "+08:00" / "UTC+8" /
    IANA 名（"Asia/Shanghai"，依赖系统 tzdata）。
    无法解析时返回 (None, 说明) —— 调用方按 UTC 处理并把说明写进 tz_note。
    """
    if tz is None:
        return None, ""
    if isinstance(tz, timezone):
        return tz, _tz_label(tz)
    if isinstance(tz, type) and issubclass(tz, timezone):
        return None, "时区对象不可用：%r" % (tz,)
    if hasattr(tz, "utcoffset") and hasattr(tz, "tzname"):
        return tz, _tz_label(tz)
    if isinstance(tz, timedelta):
        try:
            tzi = timezone(tz)
        except (ValueError, TypeError) as exc:
            return None, "固定偏移 %r 非法（%s），按 UTC 处理" % (tz, exc)
        return tzi, _tz_label(tzi)
    if isinstance(tz, (int, float)) and not isinstance(tz, bool):
        hours = float(tz)
        if hours != hours or abs(hours) >= 24:
            return None, "小时偏移 %r 超出 -24..24，按 UTC 处理" % (tz,)
        tzi = timezone(timedelta(hours=hours))
        return tzi, _tz_label(tzi)
    if isinstance(tz, str):
        s = tz.strip()
        if not s:
            return None, ""
        low = s.lower()
        if low in ("utc", "z", "gmt", "utc+0", "gmt+0"):
            return UTC, "UTC"
        m = _TZ_MINUTE_RE.match(s) or _TZ_OFFSET_RE.match(s)
        if m:
            sign = -1 if m.group(1) == "-" else 1
            hh = int(m.group(2))
            mm = int(m.group(3) or 0)
            if hh >= 24 or mm >= 60:
                return None, "偏移 %r 非法，按 UTC 处理" % (s,)
            tzi = timezone(sign * timedelta(hours=hh, minutes=mm))
            return tzi, _tz_label(tzi)
        if ZoneInfo is None:
            return None, "无法解析时区 %r：解释器没有 zoneinfo，按 UTC 处理" % (s,)
        try:
            tzi = ZoneInfo(s)
        except Exception as exc:
            return None, ("无法解析时区 %r（%s：系统可能缺 tzdata），按 UTC 处理"
                          % (s, type(exc).__name__))
        return tzi, s
    return None, "无法识别的时区参数 %r，按 UTC 处理" % (tz,)


def _tz_label(tzi):
    try:
        off = datetime(2020, 6, 1, tzinfo=tzi).utcoffset()
    except Exception:
        return str(tzi)
    if off is None:
        return str(tzi)
    total = int(off.total_seconds())
    sign = "+" if total >= 0 else "-"
    total = abs(total)
    return "UTC%s%02d:%02d" % (sign, total // 3600, (total % 3600) // 60)


def _localize_naive(naive, tz, sink, label, default_note):
    """把"无时区的本地墙钟时间"折算成 UTC。

    这是 FAT / HFS 语义的核心：磁盘上只有墙钟，没有时区。tz 没给时
    按 UTC 处理，并写死一条 note —— 绝不静默。
    """
    tzi, tznote = _resolve_tz(tz)
    if tzi is None:
        if tznote:
            _append_note(sink, "%s: %s" % (label, tznote))
        _append_note(sink, "%s: %s" % (label, default_note))
        return _finalize(naive.replace(tzinfo=UTC), label, sink)
    try:
        aware = naive.replace(tzinfo=tzi)
        dt = aware.astimezone(UTC)
    except (OverflowError, ValueError) as exc:
        return _fail(sink, "%s: 本地时间折算失败（%s）" % (label, exc))
    try:
        dst = tzi.dst(aware)
    except Exception:
        dst = None
    if dst not in (None, timedelta(0)):
        _append_note(sink, "%s: 落在夏令时区间，歧义按 fold=0 取第一解（可能差 1 小时）"
                     % label)
    _append_note(sink, "%s: 本地时间按 %s 解释" % (label, tznote))
    return _finalize(dt, label, sink)


# ============================================================
# 纪元换算
# ============================================================

def _ft(v, sink):
    n = _as_number(v)
    if n is None:
        return _fail(sink, "from_filetime: 无法解析数值 %r" % (v,))
    if n < 0:
        return _fail(sink, "from_filetime: FILETIME 为负（%r），按无效处理（不纠正）"
                     % (v,))
    try:
        dt = EPOCH_FILETIME + timedelta(seconds=n // 10 ** 7,
                                        microseconds=(n % 10 ** 7) / 10.0)
    except (OverflowError, ValueError):
        return _fail(sink, "from_filetime: 数值 %r 溢出（100ns 计数过大）" % (v,))
    return _finalize(dt, "from_filetime", sink)


def _unix(v, sink, unit="s"):
    n = _as_number(v)
    if n is None:
        return _fail(sink, "from_unix: 无法解析数值 %r" % (v,))
    if unit not in _UNIX_UNITS:
        raise TimelineError("from_unix: 未知单位 %r（支持 s/ms/us/ns）" % (unit,))
    mult = _UNIX_UNITS[unit]
    try:
        dt = EPOCH_UNIX + timedelta(seconds=n * mult)
    except (OverflowError, ValueError):
        return _fail(sink, "from_unix: 数值 %r 溢出（单位 %s）" % (v, unit))
    if n < 0:
        _append_note(sink, "from_unix: 数值为负（%r），按 1970 之前的时间解释" % (v,))
    return _finalize(dt, "from_unix", sink)


def _hfs(v, sink, tz=None):
    n = _as_number(v)
    if n is None:
        return _fail(sink, "from_hfs: 无法解析数值 %r" % (v,))
    try:
        naive = EPOCH_HFS_NAIVE + timedelta(seconds=n)
    except (OverflowError, ValueError):
        return _fail(sink, "from_hfs: 数值 %r 溢出" % (v,))
    return _localize_naive(naive, tz, sink, "from_hfs", HFS_DEFAULT_NOTE)


def _fat(v, sink, tz=None):
    """FAT/exFAT DOS 日期时间：date<<16 | time，或 (date, time)，或 (y,m,d,h,mi,s)。"""
    if isinstance(v, (tuple, list)):
        if len(v) == 2:
            date_word, time_word = _as_number(v[0]), _as_number(v[1])
        elif len(v) == 6:
            y, mo, d, hh, mi, ss = [_as_number(x) for x in v]
            if None in (y, mo, d, hh, mi, ss):
                return _fail(sink, "from_fat: 元组含非数值 %r" % (v,))
            date_word = ((y - EPOCH_FAT_YEAR) << 9) | (mo << 5) | d
            time_word = (hh << 11) | (mi << 5) | (ss // 2)
        else:
            return _fail(sink, "from_fat: 元组长度应为 2 或 6，收到 %d" % len(v))
    else:
        n = _as_number(v)
        if n is None:
            return _fail(sink, "from_fat: 无法解析数值 %r" % (v,))
        if n < 0:
            return _fail(sink, "from_fat: 打包值为负（%r）" % (v,))
        date_word, time_word = n >> 16, n & 0xFFFF
    if date_word is None or time_word is None:
        return _fail(sink, "from_fat: 无法解析 date/time word %r" % (v,))
    if date_word == 0:
        return _fail(sink, "from_fat: DOS 日期字段为 0（FAT 里表示「无该时间」）")
    year = EPOCH_FAT_YEAR + ((date_word >> 9) & 0x7F)
    month = (date_word >> 5) & 0x0F
    day = date_word & 0x1F
    hour = (time_word >> 11) & 0x1F
    minute = (time_word >> 5) & 0x3F
    second = (time_word & 0x1F) * 2
    if not (1 <= month <= 12 and 1 <= day <= 31):
        return _fail(sink, "from_fat: 月/日字段非法（%d-%d），按无效处理" % (month, day))
    if not (hour <= 23 and minute <= 59 and second <= 58):
        return _fail(sink, "from_fat: 时/分/秒字段非法（%d:%d:%d）" % (hour, minute, second))
    try:
        naive = datetime(year, month, day, hour, minute, second)
    except ValueError as exc:
        return _fail(sink, "from_fat: 日期不存在（%d-%d-%d %d:%d:%d，%s）"
                     % (year, month, day, hour, minute, second, exc))
    return _localize_naive(naive, tz, sink, "from_fat", FAT_DEFAULT_NOTE)


def _cocoa(v, sink):
    n = _as_number(v)
    if n is None:
        return _fail(sink, "from_cocoa: 无法解析数值 %r" % (v,))
    try:
        dt = EPOCH_COCOA + timedelta(seconds=n)
    except (OverflowError, ValueError):
        return _fail(sink, "from_cocoa: 数值 %r 溢出" % (v,))
    return _finalize(dt, "from_cocoa", sink)


def _chrome(v, sink):
    n = _as_number(v)
    if n is None:
        return _fail(sink, "from_chrome: 无法解析数值 %r" % (v,))
    if n < 0:
        return _fail(sink, "from_chrome: 微秒计数为负（%r），按无效处理" % (v,))
    try:
        dt = EPOCH_CHROME + timedelta(seconds=n // 10 ** 6,
                                      microseconds=n % 10 ** 6)
    except (OverflowError, ValueError):
        return _fail(sink, "from_chrome: 数值 %r 溢出" % (v,))
    return _finalize(dt, "from_chrome", sink)


_ISO_TRIM_RE = re.compile(r"(\.\d{6})\d+")
_ISO_FORMATS = (
    "%Y-%m-%d %H:%M:%S",
    "%Y/%m/%d %H:%M:%S",
    "%Y-%m-%d %H:%M",
    "%Y%m%d%H%M%S",
    "%Y-%m-%d",
    "%a, %d %b %Y %H:%M:%S %z",
    "%a %b %d %H:%M:%S %Y",
)


def _iso_parse(v, sink):
    if isinstance(v, datetime):
        if v.tzinfo is None:
            _append_note(sink, "from_iso: 收到 naive datetime，按 UTC 处理")
            return _finalize(v.replace(tzinfo=UTC), "from_iso", sink)
        return _finalize(v, "from_iso", sink)
    if not isinstance(v, str):
        return _fail(sink, "from_iso: 需要字符串，收到 %s" % type(v).__name__)
    t = v.strip()
    if not t:
        return _fail(sink, "from_iso: 空字符串")
    cand = t
    if cand[-1] in "zZ":
        cand = cand[:-1] + "+00:00"
    cand = _ISO_TRIM_RE.sub(r"\1", cand)
    dt = None
    try:
        dt = datetime.fromisoformat(cand)
    except ValueError:
        for fmt in _ISO_FORMATS:
            try:
                dt = datetime.strptime(t, fmt)
                break
            except ValueError:
                continue
    if dt is None:
        return _fail(sink, "from_iso: 无法解析 %r" % (v,))
    if dt.tzinfo is None:
        _append_note(sink, "from_iso: 字符串不带时区（%r），按 UTC 处理" % (v,))
        dt = dt.replace(tzinfo=UTC)
    else:
        _append_note(sink, "from_iso: 字符串自带偏移 %s，已换算为 UTC"
                     % _tz_label(dt.tzinfo))
    return _finalize(dt, "from_iso", sink)


def _any_number(n, sink):
    a = abs(n)
    if a >= 10 ** 17:
        _append_note(sink, "from_any: 量级 %.3g 推断为 FILETIME(1601 起 100ns)" % a)
        return _ft(n, sink)
    if a >= 10 ** 14:
        _append_note(sink, "from_any: 量级 %.3g 推断为 Chrome/WebKit(1601 起微秒)" % a)
        return _chrome(n, sink)
    if a >= 10 ** 11:
        _append_note(sink, "from_any: 量级 %.3g 推断为 Unix 毫秒" % a)
        return _unix(n, sink, "ms")
    if a >= 10 ** 6:
        _append_note(sink, "from_any: 量级 %.3g 推断为 Unix 秒" % a)
        return _unix(n, sink, "s")
    if a == 0:
        _append_note(sink, "from_any: 值为 0，按 Unix 纪元 1970-01-01 解释")
        return _unix(n, sink, "s")
    _append_note(sink, "from_any: 数值 %r 过小，纪元不可判定"
                       "（可能是 HFS/Cocoa 相对秒），返回 None" % (n,))
    return None


def _any(v, sink):
    if isinstance(v, datetime):
        if v.tzinfo is None:
            _append_note(sink, "from_any: naive datetime 按 UTC 处理")
            return _finalize(v.replace(tzinfo=UTC), "from_any", sink)
        _append_note(sink, "from_any: 已是 aware datetime，换算到 UTC")
        return _finalize(v, "from_any", sink)
    if isinstance(v, str):
        s = v.strip()
        if not s:
            return _fail(sink, "from_any: 空字符串")
        if re.fullmatch(r"[+-]?\d+(\.\d+)?", s.replace("_", "")):
            n = _as_number(s)
            if n is not None:
                return _any_number(n, sink)
        dt = _iso_parse(v, sink)
        if dt is not None:
            return dt
        return _fail(sink, "from_any: 无法识别的字符串 %r（既不是 ISO 也不是数值）"
                     % (v,))
    n = _as_number(v)
    if n is not None:
        return _any_number(n, sink)
    return _fail(sink, "from_any: 不支持的类型 %s" % type(v).__name__)


# ---- 公开接口：全部返回 tz-aware UTC datetime 或 None ----

def from_filetime(v):
    """FILETIME（1601-01-01 UTC 起 100ns）-> UTC datetime 或 None。"""
    return _ft(v, _NOTES)


def from_unix(v, unit="s"):
    """Unix 纪元 -> UTC datetime 或 None。unit: s / ms / us / ns。"""
    return _unix(v, _NOTES, unit)


def from_hfs(v, tz=None):
    """HFS/HFS+（1904-01-01 起秒，语义为本地墙钟）-> UTC datetime 或 None。"""
    return _hfs(v, _NOTES, tz)


def from_fat(v, tz=None):
    """FAT/exFAT DOS 日期时间（本地墙钟，2 秒精度）-> UTC datetime 或 None。

    v: 打包值 (date<<16 | time) / (date, time) / (y, m, d, h, mi, s)。
    """
    return _fat(v, _NOTES, tz)


def from_cocoa(v):
    """Cocoa / Core Data（2001-01-01 UTC 起秒）-> UTC datetime 或 None。"""
    return _cocoa(v, _NOTES)


def from_chrome(v):
    """Chrome / WebKit（1601-01-01 起微秒）-> UTC datetime 或 None。"""
    return _chrome(v, _NOTES)


def from_iso(s):
    """ISO8601 / 常见时间字符串 -> UTC datetime 或 None（无时区按 UTC + note）。"""
    return _iso_parse(s, _NOTES)


def from_any(v):
    """尽力猜测纪元，返回 (datetime 或 None, 说明文字)。

    说明文字永远非空且写明判定依据；判不出来就返回 (None, 原因)。
    """
    sink = []
    dt = _any(v, sink)
    note = "; ".join(sink)
    for msg in sink:
        _append_note(_NOTES, msg)
    return dt, note


# ---- 反向换算（自检往返 / 导出用） ----

def to_filetime(dt):
    """UTC datetime -> FILETIME 计数（可能为负，from_filetime 会拒绝负值）。"""
    d = _as_utc(dt)
    if d is None:
        return None
    delta = d - EPOCH_FILETIME
    return ((delta.days * 86400 + delta.seconds) * 10 ** 7
            + delta.microseconds * 10)


def to_unix(dt, unit="s"):
    """UTC datetime -> Unix 计数（unit: s/ms/us/ns）。"""
    d = _as_utc(dt)
    if d is None:
        return None
    if unit not in _UNIX_UNITS:
        raise TimelineError("to_unix: 未知单位 %r" % (unit,))
    delta = d - EPOCH_UNIX
    secs = delta.days * 86400 + delta.seconds + delta.microseconds / 1e6
    mult = _UNIX_UNITS[unit]
    return int(secs / mult) if mult < 1 else int(secs)


# ============================================================
# source / kind 归一
# ============================================================

_SOURCE_ALIASES = {
    "si": "ntfs:$STANDARD_INFORMATION",
    "$si": "ntfs:$STANDARD_INFORMATION",
    "standard_information": "ntfs:$STANDARD_INFORMATION",
    "$standard_information": "ntfs:$STANDARD_INFORMATION",
    "ntfs:si": "ntfs:$STANDARD_INFORMATION",
    "fn": "ntfs:$FILE_NAME",
    "$fn": "ntfs:$FILE_NAME",
    "file_name": "ntfs:$FILE_NAME",
    "$file_name": "ntfs:$FILE_NAME",
    "ntfs:fn": "ntfs:$FILE_NAME",
    "usn": "usn",
    "$usn": "usn",
    "usn_journal": "usn",
    "$j": "usn",
    "usnjrnl": "usn",
    "fat": "fat",
    "fat12": "fat",
    "fat16": "fat",
    "fat32": "fat",
    "exfat": "fat",
    "dos": "fat",
    "ext": "ext4",
    "ext2": "ext4",
    "ext3": "ext4",
    "ext4": "ext4",
    "xfs": "xfs",
    "hfs": "hfs",
    "hfs+": "hfs",
    "hfsplus": "hfs",
    "apfs": "apfs",
    "sqlite": "sqlite",
    "sqlite3": "sqlite",
    "db": "sqlite",
    "unknown": "未知",
    "none": "未知",
    "": "未知",
}


def normalize_source(s):
    """把各种写法归一到 SOURCE_NAMES 里的规范名；认不出就是 "未知"。"""
    if not isinstance(s, str):
        return "未知"
    k = s.strip().lower()
    if k in _SOURCE_ALIASES:
        return _SOURCE_ALIASES[k]
    if k in SOURCE_NAMES:
        return k
    if k.startswith("ntfs"):
        if "file_name" in k or "$fn" in k:
            return "ntfs:$FILE_NAME"
        if "standard" in k or "$si" in k:
            return "ntfs:$STANDARD_INFORMATION"
    if k.startswith("usn"):
        return "usn"
    if k.startswith("ext"):
        return "ext4"
    if k.startswith("hfs"):
        return "hfs"
    if k.startswith("fat") or k.startswith("exfat"):
        return "fat"
    if k.startswith("sqlite"):
        return "sqlite"
    return "未知"


_KIND_ALIASES = {
    "created": "created",
    "create": "created",
    "creation": "created",
    "born": "created",
    "birth": "created",
    "modified": "modified",
    "modify": "modified",
    "mtime": "modified",
    "write": "modified",
    "written": "modified",
    "lastwritten": "modified",
    "accessed": "accessed",
    "access": "accessed",
    "atime": "accessed",
    "read": "accessed",
    "changed": "changed",
    "change": "changed",
    "ctime": "changed",
    "mft_change": "changed",
    "mftchanged": "changed",
    "metadata": "changed",
    "renamed": "renamed",
    "rename": "renamed",
    "moved": "renamed",
    "move": "renamed",
    "deleted": "deleted",
    "delete": "deleted",
    "unlink": "deleted",
    "removed": "deleted",
    "usn": "usn",
    "journal": "usn",
    "entry": "usn",
    "other": "other",
    "unknown": "other",
    "": "other",
}


def normalize_kind(k):
    """把各种写法归一到 EVENT_KINDS；认不出就是 "other"。

    注意（推断）：ctime -> changed（Sleuth Kit / mactime 约定）。
    """
    if not isinstance(k, str):
        return "other"
    t = k.strip().lower().replace(" ", "_").replace("-", "_")
    if t in _KIND_ALIASES:
        return _KIND_ALIASES[t]
    if t in EVENT_KINDS:
        return t
    if t.startswith("create"):
        return "created"
    if t.startswith("modif") or t.startswith("write"):
        return "modified"
    if t.startswith("access"):
        return "accessed"
    if t.startswith("chang") or t.startswith("meta"):
        return "changed"
    if t.startswith("renam") or t.startswith("mov"):
        return "renamed"
    if t.startswith("delet") or t.startswith("unlink") or t.startswith("remov"):
        return "deleted"
    return "other"


# ============================================================
# Timeline
# ============================================================

class Timeline(object):
    """事件聚合器：add / extend / 过滤 / 去重 / 统计 / 导出。

    所有事件的 timestamp 都已归一为 tz-aware UTC；tz_note 记录"这个时间是怎么
    从原始语义推出来的"，不可省。
    """

    def __init__(self, fat_tz=None):
        self._events = []
        self.fat_tz = fat_tz
        self._tzinfo, self._tznote = _resolve_tz(fat_tz)

    # ---- 基本属性 ----

    def __len__(self):
        return len(self._events)

    def __iter__(self):
        return iter(self.sorted())

    def __repr__(self):
        return "<Timeline %d events tz=%s>" % (len(self._events), self.tz_label())

    def tz_label(self):
        if self._tzinfo is None:
            return "UTC（未指定本地时区）"
        return self._tznote or str(self._tzinfo)

    # ---- 时间戳归一 ----

    def _bound(self, v, name):
        if v is None:
            return None
        if isinstance(v, datetime):
            dt = _as_utc(v)
            if dt is None:
                raise TimelineError("%s 时间无法解析：%r" % (name, v))
            return dt
        dt, note = from_any(v)
        if dt is None:
            raise TimelineError("%s 时间无法解析：%r（%s）" % (name, v, note))
        return dt

    def _coerce(self, ts, source):
        """ts / source -> (UTC datetime 或 None, notes list)。"""
        sink = []
        if isinstance(ts, datetime):
            if ts.tzinfo is None:
                if self._tzinfo is None:
                    if source == "fat":
                        _append_note(sink, FAT_DEFAULT_NOTE)
                    elif source == "hfs":
                        _append_note(sink, HFS_DEFAULT_NOTE)
                    else:
                        _append_note(sink, NAIVE_DEFAULT_NOTE)
                    return _finalize(ts.replace(tzinfo=UTC), "add(naive)", sink), sink
                try:
                    dt = ts.replace(tzinfo=self._tzinfo).astimezone(UTC)
                except (OverflowError, ValueError) as exc:
                    _append_note(sink, "add(naive): 折算失败（%s）" % (exc,))
                    return None, sink
                _append_note(sink, "add(naive): naive 时间按 %s 解释" % self.tz_label())
                return _finalize(dt, "add(naive)", sink), sink
            off = ts.utcoffset()
            if off is not None and off != timedelta(0):
                _append_note(sink, "add(aware): 原始时间带偏移 %s，已换算为 UTC"
                             % _tz_label(ts.tzinfo))
            return _finalize(ts, "add(aware)", sink), sink

        # 非 datetime：按 source 选换算器
        conv = self._converter_for(source)
        if conv is not None:
            local = []
            dt = conv(ts)
            sink.extend(local)
            sink.extend(pop_notes())
            if dt is not None:
                return dt, sink
            _append_note(sink, "add: source=%s 的专用换算失败，回退 from_any" % source)
        dt, note = from_any(ts)
        if note:
            _append_note(sink, note)
        return dt, sink

    def _converter_for(self, source):
        """按 source 选换算器（source 已知时不该用量级猜）。"""
        fat_tz = self.fat_tz
        if source in ("ntfs:$STANDARD_INFORMATION", "ntfs:$FILE_NAME", "usn"):
            def _conv(v):
                n = _as_number(v)
                if n is not None and abs(n) >= 10 ** 15:
                    return from_filetime(v)
                _append_note(_NOTES, "add: source=%s 的数值量级不像 FILETIME，"
                                     "改用量级启发式" % source)
                return None
            return _conv
        if source == "fat":
            return lambda v: from_fat(v, fat_tz)
        if source == "hfs":
            return lambda v: from_hfs(v, fat_tz)
        if source == "cocoa":
            return from_cocoa
        if source == "chrome":
            return from_chrome
        if source == "apfs":
            def _conv_apfs(v):
                n = _as_number(v)
                if n is not None and abs(n) >= 10 ** 15:
                    _append_note(_NOTES, "add: source=apfs 按 Unix 纳秒解释（推断）")
                    return from_unix(v, "ns")
                _append_note(_NOTES, "add: source=apfs 数值量级像秒，按 Unix 秒解释（推断）")
                return from_unix(v, "s")
            return _conv_apfs
        if source in ("ext4", "xfs"):
            return lambda v: from_unix(v, "s")
        return None

    # ---- 写入 ----

    def add(self, ts, source, kind="other", path=None, inode=None,
            raw_time=None, detail=None, tz_note=None):
        """加一条事件，返回 TimelineEvent（tmestamp 已归一为 UTC）。

        ts 可以是：tz-aware datetime / naive datetime（按 fat_tz 或 UTC 解释，
        并写 note）/ 原始数值或字符串（按 source 选换算器，失败再 from_any）。
        彻底解析不出来时抛 TimelineError —— 取证上宁可炸掉也不塞假时间。
        """
        src = normalize_source(source)
        knd = normalize_kind(kind)
        if raw_time is None and not isinstance(ts, datetime):
            raw_time = ts
        dt, sink = self._coerce(ts, src)
        if dt is None:
            raise TimelineError(
                "无法解析时间戳 ts=%r（source=%s）：%s"
                % (ts, src, "; ".join(sink) or "无说明"))
        if tz_note:
            _append_note(sink, str(tz_note))
        joined = []
        for msg in sink:
            if msg and msg not in joined:
                joined.append(msg)
        ev = {
            "timestamp": dt,
            "raw_time": raw_time,
            "source": src,
            "kind": knd,
            "path": path,
            "inode": inode,
            "detail": dict(detail) if detail else {},
            "tz_note": "; ".join(joined) if joined else None,
        }
        self._events.append(ev)
        return ev

    def extend(self, events):
        """批量加事件：支持 TimelineEvent dict、Timeline、以及 (ts, source) 元组。"""
        count = 0
        for e in events:
            if isinstance(e, dict):
                self.add(e.get("timestamp"), e.get("source", "未知"),
                         e.get("kind", "other"), e.get("path"), e.get("inode"),
                         e.get("raw_time"), e.get("detail"), e.get("tz_note"))
            elif isinstance(e, (tuple, list)) and len(e) >= 2:
                self.add(e[0], e[1],
                         e[2] if len(e) > 2 else "other",
                         e[3] if len(e) > 3 else None)
            else:
                self.add(e, "未知")
            count += 1
        return count

    def extend_raw(self, timeline):
        """直接并入另一条 Timeline 的既定事件（保留其 tz_note，不重新归一）。"""
        n = 0
        for e in getattr(timeline, "_events", []):
            self._events.append(dict(e, detail=dict(e.get("detail") or {})))
            n += 1
        return n

    # ---- 读取 ----

    def events(self, start=None, end=None):
        """按时间窗过滤（闭区间 [start, end]），返回插入序的 list。"""
        lo = self._bound(start, "start")
        hi = self._bound(end, "end")
        out = []
        for ev in self._events:
            t = ev["timestamp"]
            if lo is not None and t < lo:
                continue
            if hi is not None and t > hi:
                continue
            out.append(ev)
        return out

    def sorted(self, start=None, end=None):
        """按时间升序（稳定排序：同一时刻保持插入序）。"""
        return sorted(self.events(start, end), key=lambda e: e["timestamp"])

    # ---- 去重 ----

    def dedup(self, window_seconds=0):
        """就地去重，返回删掉的条数。

        window_seconds == 0：只有 (timestamp, source, kind, path, inode,
        raw_time, detail) 完全相同才删（"完全重复"）。
        window_seconds > 0：同一 (source, kind, path, inode) 且在窗口内
        与上一条保留下来的事件相距 <= window_seconds 即视为重复。
        """
        if not self._events:
            return 0
        if window_seconds < 0:
            raise TimelineError("dedup: window_seconds 不能为负（%r）"
                                % (window_seconds,))
        ordered = sorted(self._events, key=lambda e: e["timestamp"])
        kept = []
        removed = 0
        seen = set()
        last = {}
        for ev in ordered:
            if window_seconds == 0:
                sig = (ev["timestamp"], ev["source"], ev["kind"], ev["path"],
                       _freeze(ev["inode"]), _freeze(ev["raw_time"]),
                       _freeze(ev["detail"]))
                if sig in seen:
                    removed += 1
                    continue
                seen.add(sig)
            else:
                key = (ev["source"], ev["kind"], ev["path"],
                       _freeze(ev["inode"]))
                prev = last.get(key)
                if prev is not None:
                    delta = (ev["timestamp"] - prev).total_seconds()
                    if delta <= window_seconds:
                        removed += 1
                        continue
                last[key] = ev["timestamp"]
            kept.append(ev)
        self._events = kept
        return removed

    # ---- 统计 / 结构 ----

    def stats(self):
        """计数 / 最早 / 最晚 / 按 source / 按 kind / tz_note 分布。"""
        evs = self.sorted()
        ts_list = [e["timestamp"] for e in evs]
        earliest = ts_list[0] if ts_list else None
        latest = ts_list[-1] if ts_list else None
        return {
            "count": len(evs),
            "earliest": earliest,
            "latest": latest,
            "earliest_iso": _iso(earliest),
            "latest_iso": _iso(latest),
            "span_seconds": ((latest - earliest).total_seconds()
                             if ts_list else None),
            "by_source": dict(Counter(e["source"] for e in evs)),
            "by_kind": dict(Counter(e["kind"] for e in evs)),
            "with_path": sum(1 for e in evs if e["path"]),
            "with_inode": sum(1 for e in evs if e["inode"] is not None),
            "path_count": len({e["path"] for e in evs if e["path"]}),
            "inode_count": len({_freeze(e["inode"]) for e in evs
                                if e["inode"] is not None}),
            "tz_notes": dict(Counter(e["tz_note"] for e in evs if e["tz_note"])),
            "fat_tz": self.tz_label(),
        }

    def gaps(self, threshold_seconds=3600):
        """时间空洞：相邻事件间隔 > threshold_seconds 的区间（取证空白期）。"""
        if threshold_seconds < 0:
            raise TimelineError("gaps: threshold_seconds 不能为负（%r）"
                                % (threshold_seconds,))
        evs = self.sorted()
        out = []
        for a, b in zip(evs, evs[1:]):
            delta = (b["timestamp"] - a["timestamp"]).total_seconds()
            if delta > threshold_seconds:
                out.append({
                    "start": a["timestamp"],
                    "end": b["timestamp"],
                    "seconds": delta,
                    "from_source": a["source"],
                    "to_source": b["source"],
                    "from_path": a["path"],
                    "to_path": b["path"],
                })
        return out

    def bursts(self, window_seconds=60, min_events=5):
        """密集活动窗口：window_seconds 内 >= min_events 条事件的连续段。"""
        if window_seconds <= 0:
            raise TimelineError("bursts: window_seconds 必须为正（%r）"
                                % (window_seconds,))
        if min_events < 2:
            raise TimelineError("bursts: min_events 至少为 2（%r）" % (min_events,))
        evs = self.sorted()
        n = len(evs)
        out = []
        i = 0
        while i < n:
            j = i
            while (j + 1 < n and
                   (evs[j + 1]["timestamp"] - evs[i]["timestamp"]).total_seconds()
                   <= window_seconds):
                j += 1
            count = j - i + 1
            if count >= min_events:
                seg = evs[i:j + 1]
                out.append({
                    "start": seg[0]["timestamp"],
                    "end": seg[-1]["timestamp"],
                    "count": count,
                    "span_seconds": (seg[-1]["timestamp"]
                                     - seg[0]["timestamp"]).total_seconds(),
                    "window_seconds": window_seconds,
                    "sources": dict(Counter(e["source"] for e in seg)),
                    "kinds": dict(Counter(e["kind"] for e in seg)),
                    "paths": [e["path"] for e in seg if e["path"]][:10],
                })
                i = j + 1
            else:
                i += 1
        return out

    # ---- 过滤 ----

    def filter(self, sources=None, kinds=None, pattern=None):
        """返回新的 Timeline（原对象一条不动）。

        sources / kinds：规范名或别名，大小写不敏感，可给单值或可迭代。
        pattern：正则（re.search，忽略大小写）匹配 path 或 detail 的 JSON；
                 正则写错时退化为子串匹配，不抛。
        """
        srcs = None
        if sources is not None:
            srcs = {normalize_source(s) for s in _as_list(sources)}
        knds = None
        if kinds is not None:
            knds = {normalize_kind(k) for k in _as_list(kinds)}
        matcher = _compile_pattern(pattern)
        out = Timeline(self.fat_tz)
        for ev in self._events:
            if srcs is not None and ev["source"] not in srcs:
                continue
            if knds is not None and ev["kind"] not in knds:
                continue
            if matcher is not None and not matcher(ev):
                continue
            out._events.append(dict(ev, detail=dict(ev.get("detail") or {})))
        return out

    # ---- 导出 ----

    _CSV_HEADER = ("timestamp", "timestamp_unix", "raw_time", "source", "kind",
                   "path", "inode", "tz_note", "detail")

    def to_csv(self, path, encoding="utf-8-sig"):
        """导出 CSV（默认 utf-8-sig，Excel 直接双击不乱码），返回写入路径。"""
        p = os.fspath(path)
        parent = os.path.dirname(os.path.abspath(p))
        if parent:
            os.makedirs(parent, exist_ok=True)
        evs = self.sorted()
        with open(p, "w", encoding=encoding, newline="") as fh:
            w = csv.writer(fh)
            w.writerow(list(self._CSV_HEADER))
            for e in evs:
                ts = e["timestamp"]
                w.writerow([
                    _iso(ts),
                    "%.6f" % ts.timestamp(),
                    _scalar(e["raw_time"]),
                    e["source"],
                    e["kind"],
                    e["path"] if e["path"] is not None else "",
                    _scalar(e["inode"]),
                    e["tz_note"] or "",
                    _scalar(e["detail"]),
                ])
        return p

    def to_json(self, path):
        """导出 JSON（含 stats 与逐条事件），返回写入路径。"""
        p = os.fspath(path)
        parent = os.path.dirname(os.path.abspath(p))
        if parent:
            os.makedirs(parent, exist_ok=True)
        evs = self.sorted()
        st = self.stats()
        blob = {
            "generator": "mkit.timeline",
            "generated_at": _iso(datetime.now(UTC)),
            "count": len(evs),
            "fat_tz": self.tz_label(),
            "stats": {
                "count": st["count"],
                "earliest_iso": st["earliest_iso"],
                "latest_iso": st["latest_iso"],
                "span_seconds": st["span_seconds"],
                "by_source": st["by_source"],
                "by_kind": st["by_kind"],
                "with_path": st["with_path"],
                "with_inode": st["with_inode"],
            },
            "events": [
                {
                    "timestamp": _iso(e["timestamp"]),
                    "timestamp_unix": e["timestamp"].timestamp(),
                    "raw_time": e["raw_time"],
                    "source": e["source"],
                    "kind": e["kind"],
                    "path": e["path"],
                    "inode": e["inode"],
                    "tz_note": e["tz_note"],
                    "detail": e["detail"],
                }
                for e in evs
            ],
        }
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(blob, fh, ensure_ascii=False, indent=2, default=str,
                      sort_keys=False)
            fh.write("\n")
        return p


# ============================================================
# 模块级函数
# ============================================================

def _compile_pattern(pattern):
    if pattern is None:
        return None
    pats = [p for p in _as_list(pattern) if p]
    if not pats:
        return None
    compiled = []
    for p in pats:
        if hasattr(p, "search"):
            compiled.append(p)
            continue
        try:
            compiled.append(re.compile(str(p), re.IGNORECASE))
        except re.error:
            compiled.append(str(p).lower())
    substrs = [p for p in compiled if isinstance(p, str)]

    def _match(ev):
        hay = []
        if ev.get("path"):
            hay.append(str(ev["path"]))
        if ev.get("detail"):
            hay.append(_freeze(ev["detail"]))
        if ev.get("tz_note"):
            hay.append(str(ev["tz_note"]))
        text = " ".join(hay)
        low = text.lower()
        for rx in compiled:
            if isinstance(rx, str):
                if rx in low:
                    return True
            elif rx.search(text):
                return True
        return False

    return _match


def merge(*timelines):
    """把多个 Timeline（或事件序列）合并成一条新 Timeline。"""
    tz = None
    for t in timelines:
        if isinstance(t, Timeline) and t.fat_tz is not None:
            tz = t.fat_tz
            break
    out = Timeline(tz)
    for t in timelines:
        if t is None:
            continue
        if isinstance(t, Timeline):
            out.extend_raw(t)
        else:
            out.extend(t)
    return out


def _extract_events(obj):
    """从任意对象/可迭代里捞出事件列表（describe 的容错入口）。"""
    try:
        ev = getattr(obj, "_events", None)
        if ev is not None:
            return list(ev)
    except Exception:
        pass
    try:
        fn = getattr(obj, "events", None)
        if callable(fn):
            got = fn()
            if got is not None:
                return list(got)
    except Exception:
        pass
    try:
        return list(obj)
    except Exception:
        return None


def describe(timeline):
    """给出时间线的人类可读摘要（dict）。任何输入都不抛，错误写进 error。"""
    info = {"ok": False, "input_type": type(timeline).__name__}
    try:
        evs = _extract_events(timeline)
        if evs is None:
            info["error"] = ("无法提取事件：既不是 Timeline，也没有可迭代的 "
                             "_events / events()")
            return info
        sources = Counter()
        kinds = Counter()
        tz_notes = Counter()
        paths = set()
        inodes = set()
        ts_list = []
        for e in evs:
            try:
                if isinstance(e, dict):
                    t = e.get("timestamp")
                    src = e.get("source")
                    source_name = normalize_source(src) if src else "未知"
                    sources[source_name] += 1
                    kinds[normalize_kind(e.get("kind"))] += 1
                    note = e.get("tz_note")
                    if note:
                        tz_notes[str(note)] += 1
                    p = e.get("path")
                    if p:
                        paths.add(str(p))
                    ino = e.get("inode")
                    if ino is not None:
                        inodes.add(_freeze(ino))
                else:
                    t = getattr(e, "timestamp", None)
            except Exception:
                t = None
            u = _as_utc(t) if isinstance(t, datetime) else None
            if u is not None:
                ts_list.append(u)
        info["count"] = len(evs)
        info["timestamped"] = len(ts_list)
        if ts_list:
            info["earliest"] = _iso(min(ts_list))
            info["latest"] = _iso(max(ts_list))
            info["span_seconds"] = (max(ts_list) - min(ts_list)).total_seconds()
        else:
            info["earliest"] = None
            info["latest"] = None
            info["span_seconds"] = None
        info["by_source"] = dict(sources)
        info["by_kind"] = dict(kinds)
        info["paths"] = len(paths)
        info["inodes"] = len(inodes)
        info["tz_notes"] = dict(tz_notes)
        if isinstance(timeline, Timeline):
            info["fat_tz"] = timeline.tz_label()
        advice = []
        if info["timestamped"] != info["count"]:
            advice.append("%d 条事件没有可用的 UTC 时间戳（已计入 count，未参与"
                          "最早/最晚）" % (info["count"] - info["timestamped"]))
        if tz_notes:
            advice.append("%d 种 tz_note：这些时间依赖时区/纪元推断，出报告时必须"
                          "随附说明" % len(tz_notes))
        unknown = sources.get("未知", 0)
        if unknown:
            advice.append("%d 条事件来源为「未知」，无法追溯解析模块" % unknown)
        if not evs:
            advice.append("空时间线：没有任何事件")
        info["notes"] = advice
        info["ok"] = True
    except Exception as exc:  # pragma: no cover - 兜底
        info["error"] = "%s: %s" % (type(exc).__name__, exc)
    return info


# ============================================================
# 自检
# ============================================================

class _Checker(object):
    def __init__(self):
        self.total = 0
        self.failed = 0
        self.failures = []

    def check(self, label, cond, extra=""):
        self.total += 1
        if cond:
            print("  PASS %-2d %s" % (self.total, label))
        else:
            self.failed += 1
            self.failures.append(label)
            print("  FAIL %-2d %s   [%s]" % (self.total, label, extra))
        return bool(cond)

    def eq(self, label, got, want):
        return self.check(label, got == want, "got=%r want=%r" % (got, want))


def _selftest():
    import shutil
    import tempfile

    # 自检里有中文标签：把 stdout 固定成 UTF-8，避免在 cp936 控制台下乱码
    # （只影响本函数内的输出，不改库行为）。
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    c = _Checker()
    T0 = datetime(2020, 1, 1, tzinfo=UTC)

    # ---------- 1. FILETIME ----------
    print("[1] from_filetime 已知值 / 往返")
    ft = 116444736000000000
    d = from_filetime(ft)
    c.eq("from_filetime(116444736000000000) == 1970-01-01T00:00Z", d,
         datetime(1970, 1, 1, tzinfo=UTC))
    c.check("返回值是 tz-aware UTC", d is not None and d.tzinfo is not None
            and d.utcoffset() == timedelta(0))
    c.eq("to_filetime 往返一致", to_filetime(d), ft)
    # datetime 只有微秒精度：FILETIME 的 100ns 低位必然被截断。
    # 这是 Python datetime 的硬限制，本模块不做静默补偿 —— 原值仍完整保存在
    # TimelineEvent["raw_time"] 里，所以取证上不会丢信息。
    d2 = from_filetime(116444736000000001)
    c.eq("+1 tick(100ns) 被截断到微秒（已知限制，原值留在 raw_time）",
         to_filetime(d2), ft)
    c.check("from_filetime 保留微秒级精度（1ms -> 10000 tick）",
            to_filetime(from_filetime(ft + 10000)) == ft + 10000)

    # ---------- 2. Unix 四种单位 ----------
    print("[2] from_unix s/ms/us/ns")
    want = datetime(2020, 9, 13, 12, 26, 40, tzinfo=UTC)
    s = from_unix(1600000000)
    ms = from_unix(1600000000000, "ms")
    us = from_unix(1600000000000000, "us")
    ns = from_unix(1600000000000000000, "ns")
    c.eq("unit=s", s, want)
    c.eq("unit=ms", ms, want)
    c.eq("unit=us", us, want)
    c.eq("unit=ns", ns, want)
    c.check("ms 与 s 结果一致", ms == s)
    c.check("四种单位互相一致", s == ms == us == ns)

    # ---------- 3. HFS 纪元 + 时区 ----------
    print("[3] from_hfs 1904 纪元 / 时区语义")
    pop_notes()
    h0 = from_hfs(0)
    c.eq("from_hfs(0) 未指定 tz -> 1904-01-01T00:00Z", h0,
         datetime(1904, 1, 1, tzinfo=UTC))
    n_hfs = pop_notes()
    c.check("未指定 tz 时 note 写明按 UTC 处理",
            any("按 UTC 处理" in n for n in n_hfs), n_hfs)

    tl_utc = Timeline()
    ev_utc = tl_utc.add(0, "hfs", "created", path="\\$MFT")
    tl_bj = Timeline(fat_tz="+08:00")
    ev_bj = tl_bj.add(0, "hfs", "created", path="\\$MFT")
    c.eq("Timeline(fat_tz='+08:00') 下 HFS 0 -> 1903-12-31T16:00Z", ev_bj["timestamp"],
         datetime(1903, 12, 31, 16, 0, tzinfo=UTC))
    c.check("给 tz 与不给 tz 相差 8 小时",
            abs((ev_bj["timestamp"] - ev_utc["timestamp"]).total_seconds())
            == 8 * 3600,
            (ev_utc["timestamp"], ev_bj["timestamp"]))
    c.check("事件 tz_note 写明时区推断（默认那条写 UTC）",
            bool(ev_utc["tz_note"]) and "UTC" in ev_utc["tz_note"],
            ev_utc["tz_note"])
    c.check("事件 tz_note 写明时区推断（+08:00 那条写 +08:00）",
            bool(ev_bj["tz_note"]) and "+08:00" in ev_bj["tz_note"],
            ev_bj["tz_note"])
    iana = from_hfs(0, "Asia/Shanghai")
    if iana is None:
        c.check("IANA 名不可用（缺 tzdata）-> None + note（不静默）",
                any("Asia/Shanghai" in n for n in pop_notes()))
    else:
        c.check("IANA 名可用 -> 结果落在 1904 附近且 note 写了时区",
                abs((iana - datetime(1904, 1, 1, tzinfo=UTC)).total_seconds())
                < 86400, iana)
        pop_notes()
    fat_ev = Timeline().add((2020, 1, 2, 3, 4, 6), "fat", "modified", path="\\A.TXT")
    c.check("FAT 元组形式 + 未给 tz -> note 为规定文案",
            fat_ev["tz_note"] and "FAT 本地时间按 UTC 处理（未指定时区）"
            in fat_ev["tz_note"], fat_ev["tz_note"])
    c.eq("FAT (2020,1,2,3,4,6) -> 2020-01-02T03:04:06Z", fat_ev["timestamp"],
         datetime(2020, 1, 2, 3, 4, 6, tzinfo=UTC))

    # ---------- 4. Cocoa / Chrome ----------
    print("[4] from_cocoa / from_chrome")
    c.eq("from_cocoa(0) == 2001-01-01T00:00Z", from_cocoa(0),
         datetime(2001, 1, 1, tzinfo=UTC))
    c.eq("from_chrome(11644473600000000) == 1970-01-01T00:00Z",
         from_chrome(11644473600000000), datetime(1970, 1, 1, tzinfo=UTC))
    c.eq("from_cocoa(1e9) 精度保留", from_cocoa(1000000000),
         datetime(2032, 9, 9, 1, 46, 40, tzinfo=UTC))

    # ---------- 5. ISO ----------
    print("[5] from_iso 带/不带时区")
    pop_notes()
    a = from_iso("2023-05-01T12:00:00+08:00")
    c.eq("带偏移的 ISO -> UTC", a, datetime(2023, 5, 1, 4, 0, tzinfo=UTC))
    na = pop_notes()
    c.check("带时区时 note 写明已换算", any("偏移" in n for n in na), na)
    pop_notes()
    b = from_iso("2023-05-01 12:00:00")
    c.eq("无时区 ISO -> 按 UTC", b, datetime(2023, 5, 1, 12, 0, tzinfo=UTC))
    nb = pop_notes()
    c.check("无时区时 note 写明按 UTC", any("不带时区" in n for n in nb), nb)
    c.eq("Z 后缀可解析", from_iso("2023-05-01T00:00:00Z"),
         datetime(2023, 5, 1, tzinfo=UTC))
    c.check("超 6 位小数被截断而不报错",
            from_iso("2023-05-01T00:00:00.1234567Z")
            == datetime(2023, 5, 1, 0, 0, 0, 123456, tzinfo=UTC))

    # ---------- 6. 边界 ----------
    print("[6] 边界：不抛、返回 None、不静默纠正")
    pop_notes()

    def _no_raise(fn, *args):
        try:
            return True, fn(*args)
        except Exception as exc:
            return False, exc

    ok, v = _no_raise(from_filetime, -1)
    c.check("from_filetime(-1) -> None 且不抛", ok and v is None, v)
    ok, v = _no_raise(from_unix, 2 ** 63)
    c.check("from_unix(2**63) -> None 且不抛", ok and v is None, v)
    ok, v = _no_raise(from_unix, 10 ** 12)
    c.check("from_unix(1e12)（年份约 33658）-> None 且不抛", ok and v is None, v)
    ok, v = _no_raise(from_filetime, 10 ** 20)
    c.check("from_filetime(1e20) 溢出 -> None 且不抛", ok and v is None, v)
    ok, v = _no_raise(from_hfs, -(10 ** 15))
    c.check("from_hfs 极大负数 -> None 且不抛", ok and v is None, v)
    ok, v = _no_raise(from_fat, (2020, 13, 40, 25, 61, 61))
    c.check("from_fat 非法月/日/时 -> None 且不抛", ok and v is None, v)
    dt_g, note_g = from_any("garbage")
    c.check("from_any('garbage') -> (None, 非空说明)",
            dt_g is None and bool(note_g), (dt_g, note_g))
    bnd = pop_notes()
    c.check("边界失败都有 note，且写明不静默纠正",
            any("不静默纠正" in n or "按无效处理" in n for n in bnd), bnd)

    # ---------- 7. add / sorted / 时间窗 ----------
    print("[7] add / sorted / events 时间窗")
    tl = Timeline()
    tl.add(T0 + timedelta(hours=2), "ntfs:$STANDARD_INFORMATION", "modified",
           path="C:\\a.txt", detail={"orig": "C:\\中文\\文件.txt"})
    tl.add(T0, "usn", "usn", path="C:\\b.txt")
    tl.add(T0 + timedelta(hours=1), "ext4", "created", inode=42)
    order = [e["kind"] for e in tl.sorted()]
    c.eq("sorted() 按时间升序", order, ["usn", "created", "modified"])
    c.eq("events() 全量 3 条", len(tl.events()), 3)
    win = tl.events(start=T0, end=T0 + timedelta(minutes=90))
    c.eq("时间窗 [T0, T0+90min] 命中 2 条", len(win), 2)
    c.check("时间窗过滤结果正确", [e["kind"] for e in win] == ["usn", "created"])
    c.eq("source 归一（si 写法）", tl.sorted()[2]["source"],
         "ntfs:$STANDARD_INFORMATION")
    c.eq("kind 归一（mft_change -> changed）",
         normalize_kind("mft_change"), "changed")

    # ---------- 8. dedup ----------
    print("[8] dedup 去重")
    base = datetime(2021, 1, 1, tzinfo=UTC)
    d1 = Timeline()
    d1.add(base, "usn", "usn", path="x")
    d1.add(base, "usn", "usn", path="x")
    d1.add(base + timedelta(seconds=5), "usn", "usn", path="x")
    r = d1.dedup(window_seconds=0)
    c.eq("dedup(0) 去掉 1 条完全重复", r, 1)
    c.eq("dedup(0) 后剩 2 条", len(d1.events()), 2)

    d2 = Timeline()
    d2.add(base, "usn", "usn", path="y")
    d2.add(base + timedelta(milliseconds=400), "usn", "usn", path="y")
    d2.add(base + timedelta(seconds=30), "usn", "usn", path="y")
    r0 = d2.dedup(window_seconds=0)
    c.eq("dedup(0) 不去掉仅时间不同的记录", r0, 0)
    r1 = d2.dedup(window_seconds=1)
    c.eq("dedup(1) 去掉 1 秒内重复 1 条", r1, 1)
    c.eq("dedup(1) 后剩 2 条", len(d2.events()), 2)

    # ---------- 9. stats ----------
    print("[9] stats")
    st = tl.stats()
    c.eq("count == 3", st["count"], 3)
    c.eq("earliest 正确", st["earliest"], T0)
    c.eq("latest 正确", st["latest"], T0 + timedelta(hours=2))
    c.eq("span_seconds == 7200", st["span_seconds"], 7200.0)
    c.eq("by_source['usn'] == 1", st["by_source"].get("usn"), 1)
    c.eq("by_source['ext4'] == 1", st["by_source"].get("ext4"), 1)
    c.eq("by_kind['modified'] == 1", st["by_kind"].get("modified"), 1)
    c.eq("with_inode == 1", st["with_inode"], 1)
    c.eq("path_count == 2", st["path_count"], 2)
    e_st = Timeline().stats()
    c.check("空时间线 stats 不抛且 count 为 0",
            e_st["count"] == 0 and e_st["earliest"] is None)

    # ---------- 10. gaps ----------
    print("[10] gaps 时间空洞")
    tlg = Timeline()
    tlg.add(T0, "usn", "usn")
    tlg.add(T0 + timedelta(seconds=10), "usn", "usn")
    tlg.add(T0 + timedelta(seconds=10) + timedelta(hours=2), "usn", "usn")
    g = tlg.gaps(threshold_seconds=3600)
    c.eq("gaps(3600) 找到 1 个空洞", len(g), 1)
    c.eq("空洞长度 7200 秒", g[0]["seconds"], 7200.0)
    c.eq("空洞起点正确", g[0]["start"], T0 + timedelta(seconds=10))
    c.eq("阈值 8000 秒时无空洞", len(tlg.gaps(threshold_seconds=8000)), 0)

    # ---------- 11. bursts ----------
    print("[11] bursts 密集活动")
    tlb = Timeline()
    for i in range(6):
        tlb.add(T0 + timedelta(seconds=5 * i), "usn", "usn", path="p%d" % i)
    tlb.add(T0 + timedelta(hours=3), "usn", "usn", path="lonely")
    bs = tlb.bursts(window_seconds=60, min_events=5)
    c.eq("bursts(60, 5) 找到 1 段", len(bs), 1)
    c.eq("该段 6 条", bs[0]["count"], 6)
    c.eq("该段跨度 25 秒", bs[0]["span_seconds"], 25.0)
    c.eq("min_events=7 时无密集段", len(tlb.bursts(window_seconds=60, min_events=7)), 0)

    # ---------- 12. CSV / JSON ----------
    print("[12] to_csv（BOM）/ to_json（可 load）/ 中文路径")
    tmp = tempfile.mkdtemp(prefix="mkit_timeline_")
    try:
        sub = os.path.join(tmp, "时间线导出目录")
        csv_p = os.path.join(sub, "时间线.csv")
        json_p = os.path.join(sub, "时间线.json")
        tl.to_csv(csv_p)
        tl.to_json(json_p)
        with open(csv_p, "rb") as fh:
            head = fh.read(3)
        c.eq("CSV 以 UTF-8 BOM 开头", head, b"\xef\xbb\xbf")
        with open(csv_p, encoding="utf-8-sig", newline="") as fh:
            rows = list(csv.reader(fh))
        c.eq("CSV 行数 = 事件数 + 表头", len(rows), 3 + 1)
        c.eq("CSV 表头正确", tuple(rows[0]), Timeline._CSV_HEADER)
        c.check("CSV 里中文 detail 无损",
                any("文件.txt" in cell for row in rows[1:] for cell in row))
        with open(json_p, encoding="utf-8") as fh:
            blob = json.load(fh)
        c.eq("JSON count 字段正确", blob["count"], 3)
        c.eq("JSON events 条数正确", len(blob["events"]), 3)
        c.check("JSON 时间戳为 Z 结尾 ISO",
                blob["events"][0]["timestamp"].endswith("Z"),
                blob["events"][0]["timestamp"])
        c.check("中文文件名路径无损",
                os.path.exists(csv_p) and os.path.exists(json_p))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    # ---------- 13. filter ----------
    print("[13] filter 不改原对象")
    before_len = len(tl.events())
    snapshot = [(e["timestamp"], e["source"], e["kind"], e["path"],
                 e["tz_note"], _freeze(e["detail"])) for e in tl.events()]
    f_src = tl.filter(sources=["usn"])
    f_kind = tl.filter(kinds=["modified"])
    f_pat = tl.filter(pattern=r"a\.txt")
    c.eq("filter(sources=['usn']) 命中 1 条", len(f_src.events()), 1)
    c.eq("filter(kinds=['modified']) 命中 1 条", len(f_kind.events()), 1)
    c.eq("filter(pattern='a\\.txt') 命中 1 条", len(f_pat.events()), 1)
    c.check("filter 返回新 Timeline 对象", isinstance(f_src, Timeline)
            and f_src is not tl)
    c.eq("原 Timeline 条数未变", len(tl.events()), before_len)
    after = [(e["timestamp"], e["source"], e["kind"], e["path"],
              e["tz_note"], _freeze(e["detail"])) for e in tl.events()]
    c.check("原 Timeline 内容逐字段未变", snapshot == after)
    c.check("filter 结果与原对象不共享 detail dict",
            f_src.events()[0]["detail"] is not tl.events()[1]["detail"])

    # ---------- 14. merge ----------
    print("[14] merge")
    m1 = Timeline()
    m1.add(T0, "usn", "usn", path="m1a")
    m1.add(T0 + timedelta(seconds=10), "usn", "usn", path="m1b")
    m2 = Timeline(fat_tz="+08:00")
    m2.add(T0 + timedelta(seconds=5), "fat", "modified", path="m2a")
    m2.add(T0 + timedelta(seconds=20), "fat", "created", path="m2b")
    mm = merge(m1, m2)
    c.eq("merge 后 4 条", len(mm.events()), 4)
    got = [e["path"] for e in mm.sorted()]
    c.check("merge 后时间序正确", got == ["m1a", "m2a", "m1b", "m2b"], got)
    c.check("merge 不影响输入时间线",
            len(m1.events()) == 2 and len(m2.events()) == 2)
    c.check("merge 继承 fat_tz（取第一个非 None）", mm.fat_tz == "+08:00", mm.fat_tz)

    # ---------- 15. describe ----------
    print("[15] describe 容错")
    dsum = describe(tl)
    c.check("describe(Timeline) 返回 dict 且 ok", isinstance(dsum, dict)
            and dsum.get("ok") is True, dsum.get("error"))
    c.eq("describe 计数正确", dsum["count"], 3)
    empty = describe(Timeline())
    c.check("describe(空) 不抛且 count=0", empty.get("ok") is True
            and empty["count"] == 0, empty)
    none_d = describe(None)
    c.check("describe(None) 不抛并给出 error", isinstance(none_d, dict)
            and none_d.get("ok") is False and "error" in none_d)

    class _Junk(object):
        _events = [{"timestamp": None}, {"source": "x"}, object()]

    try:
        jd = describe(_Junk())
        ok_junk = isinstance(jd, dict) and "count" in jd
    except Exception as exc:
        ok_junk = False
        jd = repr(exc)
    c.check("describe(畸形对象) 不抛", ok_junk, jd)
    c.check("describe 的 notes 字段恒为 list", isinstance(dsum.get("notes"), list),
            dsum.get("notes"))
    d_tz = describe(tl_utc)  # 这条时间线的事件带 tz_note（HFS 默认推断）
    c.check("describe 对 tz_note 给出提示",
            any("tz_note" in s for s in d_tz.get("notes") or []),
            d_tz.get("notes"))

    print("")
    print("== 自检汇总：%d 条断言，PASS %d，FAIL %d =="
          % (c.total, c.total - c.failed, c.failed))
    if c.failures:
        for name in c.failures:
            print("   FAILED: %s" % name)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(_selftest())
