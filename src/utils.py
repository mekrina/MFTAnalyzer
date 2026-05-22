"""NTFS 时间戳转换工具 & 常量定义.

NTFS 使用 64 位时间戳表示自 1601-01-01 00:00:00 UTC 以来的
100 纳秒间隔数. 本模块提供与 Python datetime 的双向转换.
"""

from datetime import datetime, timezone

# 1601-01-01 到 1970-01-01 的百纳秒数
NTFS_EPOCH_OFFSET = 116444736000000000


def win_to_datetime(ts: int):
    """将 NTFS 时间戳(百纳秒)转换为 UTC datetime 对象.
    
    Args:
        ts: Windows NTFS 64-bit 时间戳, 0 表示空值.
    
    Returns:
        datetime 对象 (带 UTC 时区), 或 None (输入为 0 或溢出).
    """
    if ts == 0:
        return None
    seconds = (ts - NTFS_EPOCH_OFFSET) / 10_000_000.0
    try:
        return datetime.fromtimestamp(seconds, tz=timezone.utc)
    except (OSError, ValueError, OverflowError):
        return None


def datetime_to_win(dt: datetime) -> int:
    """将 datetime 对象转换为 NTFS 时间戳(百纳秒).
    
    Args:
        dt: 带时区的 datetime 对象.
    
    Returns:
        64-bit NTFS 时间戳.
    """
    delta = dt - datetime(1601, 1, 1, tzinfo=timezone.utc)
    return int(delta.total_seconds() * 10_000_000)


def format_dt(dt) -> str:
    """将 datetime 格式化为 ISO 8601 字符串 (精度到毫秒).
    
    Args:
        dt: datetime 对象或 None.
    
    Returns:
        格式化的时间字符串, 如 "2025-06-10T12:00:00.000Z". None 返回空串.
    """
    if dt is None:
        return ""
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def format_size(size_bytes: int) -> str:
    """将字节数转换为人类可读的大小字符串.
    
    Args:
        size_bytes: 字节数.
    
    Returns:
        如 "1.5 MB", "340 KB", "0 B".
    """
    sz = float(size_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if sz < 1024:
            return f"{sz:.1f} {unit}"
        sz /= 1024
    return f"{sz:.1f} EB"


def classify_file(name: str) -> str:
    """根据文件名扩展名对文件进行分类.
    
    Args:
        name: 文件名 (含扩展名).
    
    Returns:
        分类标签: 文档/图片/可执行/压缩包/数据库/系统/邮件/代码/其他.
    """
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    categories = {
        "文档": {"doc", "docx", "xls", "xlsx", "ppt", "pptx", "pdf",
                 "txt", "rtf", "odt", "csv", "wps"},
        "图片": {"jpg", "jpeg", "png", "gif", "bmp", "tiff", "tif",
                 "ico", "webp", "svg", "psd", "raw"},
        "可执行": {"exe", "dll", "sys", "bat", "cmd", "ps1", "vbs",
                  "msi", "scr", "com"},
        "压缩包": {"zip", "rar", "7z", "tar", "gz", "bz2", "xz", "cab", "iso"},
        "数据库": {"db", "sqlite", "sqlite3", "mdb", "accdb", "sql",
                   "mdf", "ldf"},
        "系统": {"log", "ini", "cfg", "conf", "reg", "dat", "bin",
                 "dmp", "evt", "evtx"},
        "邮件": {"pst", "ost", "eml", "msg", "mbox"},
        "代码": {"py", "js", "java", "c", "cpp", "h", "cs", "go",
                 "rs", "php", "rb", "sh", "pl", "swift"},
    }
    for cat, exts in categories.items():
        if ext in exts:
            return cat
    return "其他"
