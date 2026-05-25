"""取证分析模块 — 路径重建、时间戳篡改检测、时间线生成.

本模块对已解析的 MFT 记录进行二次分析, 提供取证实战中的
关键分析功能:
- 递归目录树重建 (处理孤立文件和循环引用)
- SI/FN 时间戳比对 (检测 timestomping 反取证行为)
- 文件类型自动分类
- 按时间排序的时间线视图
"""

import heapq
import logging
from collections import defaultdict

from src.utils import format_dt, classify_file

logger = logging.getLogger(__name__)


def reconstruct_paths(records: list) -> dict:
    """递归重建文件系统完整路径.
    
    通过每个文件的 parent_mft 引用向上追溯, 直到根目录
    (记录号 5). 处理以下异常情况:
    - 父目录记录不存在 (孤立文件, 标记为 \\<孤立>\\)
    - 自引用或引用为 0 (标记为根层级)
    - 递归深度过大 (标记为 \\<递归过深>)
    
    Args:
        records: MFT 记录列表.
    
    Returns:
        {rec_no: "完整路径"} 的映射字典.
    """
    # 构建快速查找映射
    name_map = {}   # rec_no -> 文件名
    parent_map = {}  # rec_no -> 父目录 rec_no
    
    for r in records:
        fns = r.get("file_names") or []
        name_map[r["rec_no"]] = fns[0]["name"] if fns else f"<{r['rec_no']}>"
        parent_map[r["rec_no"]] = fns[0].get("parent_mft", 5) if fns else 5

    cache = {}
    
    def resolve(rec_no: int, depth: int = 0) -> str:
        if rec_no in cache:
            return cache[rec_no]
        if depth > 50:
            cache[rec_no] = "\\<递归过深>"
            return cache[rec_no]
        if rec_no == 5:  # 根目录
            cache[rec_no] = "\\"
            return "\\"
        
        parent = parent_map.get(rec_no, 5)
        # 处理自引用或父记录为 0 的情况
        if parent == rec_no or parent == 0:
            cache[rec_no] = "\\" + name_map.get(rec_no, f"<{rec_no}>")
            return cache[rec_no]
        # 父目录不在已解析记录中 (可能被删除或未解析)
        if parent not in name_map and parent != 5:
            cache[rec_no] = f"\\<孤立>\\{name_map.get(rec_no, f'<{rec_no}>')}"
            return cache[rec_no]
        
        parent_path = resolve(parent, depth + 1)
        name = name_map.get(rec_no, f"<{rec_no}>")
        full = parent_path + ("\\" if parent_path != "\\" else "") + name
        cache[rec_no] = full
        return full

    paths = {}
    for r in records:
        paths[r["rec_no"]] = resolve(r["rec_no"])
    
    logger.info("路径重建完成: %d 条记录", len(paths))
    return paths


def detect_timestomp(records: list, threshold: float = 2.0,
                     suspect_only: bool = False) -> list:
    """检测 SI/FN 时间戳不一致 (反取证标志).
    
    Timestomping 是攻击者在入侵后修改文件时间戳以隐藏痕迹的
    常见手法. SI 时间戳可由用户态程序 (如 timestomp.exe) 修改,
    而 FN 时间戳由 NTFS 驱动维护, 较难伪造. 两者显著不一致
    是反取证行为的重要指标.
    
    Args:
        records: MFT 记录列表.
        threshold: 时间差阈值 (秒), 超过此值视为可疑.
        suspect_only: 为 True 时只返回可疑记录, 适合大型 HTML 报告.
    
    Returns:
        可疑记录列表, 每条包含 rec_no, name, suspect, detail.
    """
    hits = []
    comparison_keys = [
        ("创建时间", "created", "created"),
        ("修改时间", "modified", "modified"),
        ("访问时间", "accessed", "accessed"),
    ]
    
    for r in records:
        si = r.get("si") or {}
        fns = r.get("file_names") or []
        if not si or not fns:
            continue
        
        fn0 = fns[0]
        suspect = False
        details = []
        
        for label, si_key, fn_key in comparison_keys:
            si_val = si.get(si_key)
            fn_val = fn0.get(fn_key)
            if si_val and fn_val:
                diff = abs((si_val - fn_val).total_seconds())
                if diff > threshold:
                    suspect = True
                    details.append(
                        f"{label}: SI={format_dt(si_val)}, "
                        f"FN={format_dt(fn_val)}, Δ={diff:.0f}s"
                    )
        
        if suspect_only and not suspect:
            continue

        hits.append({
            "rec_no": r["rec_no"],
            "name": fn0.get("name", ""),
            "suspect": suspect,
            "detail": " | ".join(details),
        })
    
    suspect_count = sum(1 for h in hits if h["suspect"])
    logger.info("时间戳检测: %d 条记录, %d 条可疑", len(hits), suspect_count)
    return hits


def generate_timeline(records: list, sort_by: str = "created",
                      limit: int = None) -> list:
    """生成按时间排序的文件操作时间线.
    
    Args:
        records: MFT 记录列表.
        sort_by: 排序基准时间 - "created" / "modified" / "accessed".
        limit: 仅保留最近 N 条. None 表示不限制.
    
    Returns:
        按指定时间降序排列的记录列表, 每项含分类信息和路径占位.
    """
    def iter_items():
        for r in records:
            si = r.get("si") or {}
            ts = si.get(sort_by)
            if not ts:
                continue

            fns = r.get("file_names") or []
            name = fns[0].get("name", "") if fns else ""
            category = classify_file(name)

            yield {
                "timestamp": ts,
                "ts_str": format_dt(ts),
                "rec_no": r["rec_no"],
                "name": name,
                "in_use": r["in_use"],
                "is_dir": r.get("is_dir", False),
                "category": category,
                "real_size": fns[0].get("real_size", 0) if fns else 0,
            }

    if limit is not None and limit <= 0:
        return []
    if limit:
        timeline = heapq.nlargest(limit, iter_items(), key=lambda x: x["timestamp"])
    else:
        timeline = list(iter_items())
        timeline.sort(key=lambda x: x["timestamp"], reverse=True)

    logger.info("时间线生成: %d 条事件 (按 %s)", len(timeline), sort_by)
    return timeline


def category_stats(records: list) -> dict:
    """生成文件类型分类统计.
    
    Args:
        records: MFT 记录列表.
    
    Returns:
        {分类标签: {"count": 数量, "size": 总字节数}} 的字典.
    """
    stats = defaultdict(lambda: {"count": 0, "size": 0})
    
    for r in records:
        fns = r.get("file_names") or []
        if not fns:
            continue
        name = fns[0].get("name", "")
        if r.get("is_dir"):
            cat = "目录"
        else:
            cat = classify_file(name)
        stats[cat]["count"] += 1
        stats[cat]["size"] += fns[0].get("real_size", 0)
    
    return dict(sorted(stats.items(), key=lambda x: -x[1]["count"]))
