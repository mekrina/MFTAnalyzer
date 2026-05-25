"""NTFS $MFT 底层解析模块.

实现 MFT 记录的二进制解析, 包括:
- Update Sequence Array (USA) 修复
- $STANDARD_INFORMATION (0x10) 属性解析
- $FILE_NAME (0x30) 属性解析
- $DATA (0x80) 属性解析 (驻留/非驻留)
- 单条记录解析入口
- 完整 MFT 文件批量扫描
"""

import struct
import logging

from src.utils import win_to_datetime

logger = logging.getLogger(__name__)

# MFT 魔数和常量
MFT_MAGIC = b'FILE'
ATTR_END = 0xFFFFFFFF
DEFAULT_REC_SIZE = 1024

# MFT 记录头标志位
FLAG_INUSE = 0x0001
FLAG_DIR = 0x0002

# 文件名命名空间
NS_MAP = {0: "POSIX", 1: "Win32", 2: "DOS", 3: "Win32&DOS"}


def apply_fixup(data: bytes) -> bytes:
    """修复 MFT 记录的 Update Sequence Array.
    
    MFT 记录的每个 512 字节扇区末尾 2 字节被替换为序列号,
    原始值保存在 USA 中. 此函数将原始值还原.
    
    Args:
        data: 原始 MFT 记录字节 (1024 或 4096 字节).
    
    Returns:
        修复后的记录字节. 若 USA 偏移异常则返回原数据.
    """
    if len(data) < 48:
        return data
    usa_off = struct.unpack_from('<H', data, 4)[0]
    usa_cnt = struct.unpack_from('<H', data, 6)[0]
    # 校验 USA 位置合法性: 偏移非零, 至少 2 个条目, 不越界
    if not usa_off or usa_cnt < 2 or usa_off + usa_cnt * 2 > len(data):
        logger.debug("USA 偏移异常: off=%d cnt=%d len=%d", usa_off, usa_cnt, len(data))
        return data

    buf = bytearray(data)
    for i in range(1, usa_cnt):
        sector_end = i * 512          # 第 i 个扇区的结束位置
        src = usa_off + i * 2         # 原始值在 USA 中的偏移
        if sector_end >= 2 and sector_end <= len(buf) and src + 2 <= len(data):
            buf[sector_end - 2:sector_end] = data[src:src + 2]
    return bytes(buf)


def parse_si(content: bytes) -> dict:
    """解析 $STANDARD_INFORMATION 属性 (类型 0x10).
    
    该属性包含文件的四组核心时间戳和 USN 日志序号.
    属性大小: NTFS 3.0 为 48 字节, NTFS 3.1+ 为 72 字节.
    
    Args:
        content: 属性内容字节.
    
    Returns:
        包含时间戳和标志位的字典.
    """
    if len(content) < 48:
        return {}
    ctime, mtime, altime, atime = struct.unpack_from('<QQQQ', content, 0)
    # 注意: 字段顺序为 创建/修改/MFT修改/访问 (别名 C/M/E/A)
    flags, = struct.unpack_from('<I', content, 32)
    result = {
        "created":     win_to_datetime(ctime),
        "modified":    win_to_datetime(mtime),
        "mft_modified": win_to_datetime(altime),
        "accessed":    win_to_datetime(atime),
        "attr_flags":  flags,
    }
    if len(content) >= 72:
        usn, = struct.unpack_from('<Q', content, 64)
        result["usn"] = usn
    return result


def parse_fn(content: bytes) -> dict:
    """解析 $FILE_NAME 属性 (类型 0x30).
    
    每个文件可拥有多个 $FILE_NAME 属性 (如 Win32 长文件名
    和 DOS 8.3 短文件名). 属性包含独立的时间戳副本和父目录引用.
    
    Args:
        content: 属性内容字节.
    
    Returns:
        包含文件名、时间戳、父目录引用、大小、标志位的字典.
    """
    if len(content) < 66:
        return {}

    # 父目录引用: 低 16 位 = 序列号, 高位 = MFT 记录号
    parent_ref = struct.unpack_from('<Q', content, 0)[0]
    parent_seq = parent_ref & 0xFFFF
    parent_mft = parent_ref >> 16

    # 四组时间戳 (与 SI 独立存储, 是反取证检测的关键)
    cr_time, mf_time, al_time, ac_time = struct.unpack_from('<QQQQ', content, 8)
    alloc_sz, real_sz = struct.unpack_from('<QQ', content, 40)
    file_flags = struct.unpack_from('<I', content, 56)[0]
    name_len = content[64]         # 文件名长度 (Unicode 字符数)
    namespace = content[65]        # 命名空间: 0=POSIX, 1=Win32, 2=DOS, 3=Win32&DOS

    if len(content) < 66 + name_len * 2:
        return {}
    try:
        filename = content[66:66 + name_len * 2].decode('utf-16-le')
    except UnicodeDecodeError:
        filename = "(解码失败)"

    return {
        "name": filename,
        "namespace": NS_MAP.get(namespace, f"ns_{namespace}"),
        "parent_mft": parent_mft,
        "parent_seq": parent_seq,
        "created":     win_to_datetime(cr_time),
        "modified":    win_to_datetime(mf_time),
        "mft_modified": win_to_datetime(al_time),
        "accessed":    win_to_datetime(ac_time),
        "alloc_size": alloc_sz,
        "real_size": real_sz,
        "file_flags": file_flags,
        "is_dir": bool(file_flags & 0x10000000),
    }


def _parse_data_runs(run_data: bytes) -> list:
    """解析数据运行链 (cluster runs).
    
    NTFS 用变长编码描述文件数据在磁盘上的簇分布:
    首字节 F 分解为: 低 4 位 = 长度字段字节数(L), 高 4 位 = 偏移字段字节数(S).
    随后 L 字节为本次运行的簇数(无符号), S 字节为起始 LCN 相对上一段的偏移(有符号).
    首字节为 0x00 时终止.
    
    Args:
        run_data: 数据运行原始字节 (从 runs_off 处开始).
    
    Returns:
        [{"clusters": N, "lcn": M}, ...] 列表, LCN 为绝对逻辑簇号.
    """
    runs = []
    pos = 0
    prev_lcn = 0
    while pos < len(run_data):
        header = run_data[pos]
        if header == 0:
            break
        len_sz = header & 0x0F          # 簇数字段字节数
        lcn_sz = (header >> 4) & 0x0F   # LCN 偏移字段字节数
        pos += 1
        if pos + len_sz > len(run_data):
            break
        run_len = int.from_bytes(run_data[pos:pos + len_sz], 'little', signed=False)
        pos += len_sz
        if lcn_sz > 0 and pos + lcn_sz <= len(run_data):
            lcn_delta = int.from_bytes(run_data[pos:pos + lcn_sz], 'little', signed=True)
            pos += lcn_sz
            prev_lcn += lcn_delta
            runs.append({"clusters": run_len, "lcn": prev_lcn})
        else:
            # 稀疏文件: 偏移字段长度为 0, 表示未分配物理簇
            runs.append({"clusters": run_len, "lcn": None})
    return runs


def parse_data_attr(attr_start: int, data: bytes) -> dict:
    """解析 $DATA 属性 (类型 0x80).
    
    驻留 $DATA: 文件内容直接存储在 MFT 记录中 (小文件, <~700字节).
    非驻留 $DATA: 文件内容存储在磁盘簇中, 由数据运行链描述分布.
    
    Args:
        attr_start: 属性在记录中的起始偏移量.
        data: 完整 MFT 记录字节.
    
    Returns:
        包含驻留标志、数据大小及(非驻留时)簇运行链的字典.
    """
    nr = data[attr_start + 8]
    if nr == 0:
        content_sz = struct.unpack_from('<I', data, attr_start + 16)[0]
        return {"data_resident": True, "data_size": content_sz}

    # 非驻留属性头 64 字节
    alloc_sz = struct.unpack_from('<Q', data, attr_start + 40)[0]
    real_sz = struct.unpack_from('<Q', data, attr_start + 48)[0]
    runs_off = struct.unpack_from('<H', data, attr_start + 32)[0]

    result = {
        "data_resident": False,
        "data_size": real_sz,
        "data_alloc": alloc_sz,
    }

    # 解析数据运行链
    if runs_off > 0 and attr_start + runs_off < len(data):
        run_bytes = data[attr_start + runs_off:]
        runs = _parse_data_runs(run_bytes)
        if runs:
            valid_runs = [r for r in runs if r["lcn"] is not None]
            result["data_runs"] = runs
            result["data_fragments"] = len(runs)
            result["data_first_lcn"] = valid_runs[0]["lcn"] if valid_runs else None
            result["data_total_clusters"] = sum(r["clusters"] for r in runs)

    return result


def parse_record(data: bytes, rec_no: int) -> dict:
    """解析单条 MFT 记录.
    
    遍历记录中的所有属性, 提取 SI、FN、DATA 三类关键属性.
    非驻留非 DATA 的属性 (如 $INDEX_ROOT, $BITMAP) 会被跳过.
    
    Args:
        data: MFT 记录原始字节 (通常 1024 字节).
        rec_no: 记录在 MFT 中的序号.
    
    Returns:
        结构化记录字典. 若魔数不匹配或记录头损坏返回 None.
    """
    if len(data) < 48 or data[:4] != MFT_MAGIC:
        return None

    data = apply_fixup(data)

    seq, = struct.unpack_from('<H', data, 16)
    link_cnt, = struct.unpack_from('<H', data, 18)
    first_attr, = struct.unpack_from('<H', data, 20)
    flags, = struct.unpack_from('<H', data, 22)
    real_sz, = struct.unpack_from('<I', data, 24)
    base_ref, = struct.unpack_from('<Q', data, 32)

    record = {
        "rec_no": rec_no,
        "seq": seq,
        "link_count": link_cnt,
        "flags": flags,
        "in_use": bool(flags & FLAG_INUSE),
        "is_dir": bool(flags & FLAG_DIR),
        "real_size": real_sz,
        "base_ref": base_ref,
        "si": {},
        "file_names": [],
        "data": {},
    }

    pos = first_attr
    while pos + 8 <= min(len(data), real_sz):
        attr_type, = struct.unpack_from('<I', data, pos)
        if attr_type == ATTR_END:
            break
        attr_len, = struct.unpack_from('<I', data, pos + 4)
        if attr_len < 8 or pos + attr_len > len(data):
            break

        nr = data[pos + 8]

        if nr == 0:  # 驻留属性分支
            content_sz = struct.unpack_from('<I', data, pos + 16)[0]
            content_off = struct.unpack_from('<H', data, pos + 20)[0]
            cstart = pos + content_off
            cend = cstart + content_sz
            if cstart < cend <= len(data):
                content = data[cstart:cend]
                if attr_type == 0x10:
                    record["si"] = parse_si(content)
                elif attr_type == 0x30:
                    fn = parse_fn(content)
                    if fn:
                        record["file_names"].append(fn)
                elif attr_type == 0x80:
                    record["data"] = {"data_resident": True, "data_size": len(content)}
        elif attr_type == 0x80:  # 非驻留 $DATA
            record["data"] = parse_data_attr(pos, data)

        pos += attr_len

    return record


def scan_mft(filepath: str, rec_sz: int = DEFAULT_REC_SIZE,
             progress_callback=None) -> list:
    """扫描完整的 $MFT 文件, 返回所有有效记录的列表.
    
    Args:
        filepath: $MFT 文件路径.
        rec_sz: 每条 MFT 记录的大小 (默认 1024, 也可为 4096).
        progress_callback: 可选进度回调, 签名为 callback(current, total).
    
    Returns:
        解析后的记录列表.
    """
    with open(filepath, 'rb') as f:
        raw_data = f.read()

    file_sz = len(raw_data)
    total_recs = file_sz // rec_sz
    records = []

    logger.info("开始解析 %s (%s, %d 个记录位, 记录大小=%d)",
                filepath, _human_size(file_sz), total_recs, rec_sz)

    # 进度回调频率: 小文件每 5% 一次, 大文件每 1% 一次
    report_step = max(1, total_recs // 100)
    if total_recs < 100:
        report_step = total_recs + 1  # 小文件不显示进度

    for i in range(total_recs):
        chunk = raw_data[i * rec_sz:(i + 1) * rec_sz]
        if chunk[:4] != MFT_MAGIC:
            continue
        rec = parse_record(chunk, i)
        if rec:
            records.append(rec)
        if progress_callback and i % report_step == 0:
            progress_callback(i, total_recs)

    logger.info("解析完成: %d 条有效记录 (共扫描 %d 个槽位)", len(records), total_recs)
    return records


def _human_size(n: int) -> str:
    for u in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n}{u}" if u == "B" else f"{n:.1f} {u}"
        n /= 1024
    return f"{n:.1f} TB"
