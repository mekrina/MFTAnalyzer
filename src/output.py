"""格式化输出模块 — JSON, CSV, 终端表格, HTML 取证报告.

所有输出格式统一从展平后的记录列表 (list of flat dicts) 生成.
展平操作将嵌套的 SI/FN/DATA 属性合并到顶层字段.
"""

import json
import csv
import io
import logging
from typing import List

from src.utils import format_dt, format_size, classify_file

logger = logging.getLogger(__name__)


def flatten_record(rec: dict, path: str = "") -> dict:
    """将嵌套的 MFT 记录展平为单层字典, 方便输出.
    
    合并 SI 时间戳、FN 时间戳、DATA 信息和路径到一个平面结构.
    多 $FILE_NAME 属性合并: 首个为主名称, 其余用 | 连接放入 alt_names.
    
    Args:
        rec: 原始 MFT 记录 (来自 mft_parser.parse_record).
        path: 文件完整路径 (来自 forensic.reconstruct_paths).
    
    Returns:
        展平后的字典, 所有值为 JSON 可序列化类型.
    """
    si = rec.get("si") or {}
    fns = rec.get("file_names") or []
    primary = fns[0] if fns else {}
    alt_names = " | ".join(f.get("name", "") for f in fns[1:])
    name = primary.get("name", "")
    data = rec.get("data") or {}
    cat = classify_file(name) if name else ""

    return {
        "rec_no": rec["rec_no"],
        "seq": rec["seq"],
        "in_use": rec["in_use"],
        "is_dir": rec["is_dir"],
        "name": name,
        "alt_names": alt_names,
        "path": path,
        "parent_mft": primary.get("parent_mft", 0),
        "namespace": primary.get("namespace", ""),
        "category": cat if not rec.get("is_dir") else "目录",
        # SI 时间戳 (用户态可修改, 取证中需与 FN 比对)
        "si_created":     format_dt(si.get("created")),
        "si_modified":    format_dt(si.get("modified")),
        "si_mft_modified": format_dt(si.get("mft_modified")),
        "si_accessed":    format_dt(si.get("accessed")),
        # FN 时间戳 (内核级, 较难篡改)
        "fn_created":     format_dt(primary.get("created")),
        "fn_modified":    format_dt(primary.get("modified")),
        "fn_mft_modified": format_dt(primary.get("mft_modified")),
        "fn_accessed":    format_dt(primary.get("accessed")),
        # 文件大小信息
        "real_size": primary.get("real_size", 0),
        "alloc_size": primary.get("alloc_size", 0),
        "size_human": format_size(primary.get("real_size", 0)),
        # 标志和序列号
        "si_flags": si.get("attr_flags", 0),
        "usn": si.get("usn", 0),
        # $DATA 属性
        "data_resident": data.get("data_resident"),
        "data_size": data.get("data_size", 0),
        "data_alloc": data.get("data_alloc", 0),
        "data_fragments": data.get("data_fragments"),
        "data_first_lcn": data.get("data_first_lcn"),
        "data_total_clusters": data.get("data_total_clusters"),
    }


def flatten_records(records: list, paths: dict) -> List[dict]:
    """对所有记录执行展平操作并附加路径.
    
    Args:
        records: MFT 记录列表.
        paths: rec_no -> 完整路径的映射.
    
    Returns:
        展平后的记录列表.
    """
    return [flatten_record(r, paths.get(r["rec_no"], "")) for r in records]


# ─── JSON 输出 ──────────────────────────────────────────────

def output_json(flat_records: list, filepath: str = None) -> str:
    """以 JSON 格式输出展平后的记录.
    
    Args:
        flat_records: 展平记录列表.
        filepath: 可选输出文件路径, 不指定则返回字符串.
    
    Returns:
        JSON 字符串.
    """
    out = json.dumps(flat_records, indent=2, ensure_ascii=False, default=str)
    if filepath:
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(out)
        logger.info("JSON 输出已写入: %s (%d 条记录)", filepath, len(flat_records))
    return out


# ─── CSV 输出 ───────────────────────────────────────────────

def output_csv(flat_records: list, filepath: str = None) -> str:
    """以 CSV 格式输出展平后的记录.
    
    首行写入 UTF-8 BOM (\\ufeff) 确保 Excel 正确识别中文.
    
    Args:
        flat_records: 展平记录列表.
        filepath: 可选输出文件路径.
    
    Returns:
        CSV 字符串.
    """
    if not flat_records:
        return ""
    buf = io.StringIO()
    buf.write('\ufeff')  # UTF-8 BOM
    writer = csv.DictWriter(buf, fieldnames=flat_records[0].keys(),
                            extrasaction='ignore')
    writer.writeheader()
    writer.writerows(flat_records)
    out = buf.getvalue()
    if filepath:
        with open(filepath, 'w', encoding='utf-8', newline='') as f:
            f.write(out)
        logger.info("CSV 输出已写入: %s", filepath)
    return out


# ─── 终端表格输出 ──────────────────────────────────────────

def output_table(flat_records: list, show_path: bool = False):
    """以对齐的终端表格格式输出记录.
    
    自动根据终端宽度和 --show-path 标志调整列布局:
    - 无路径模式: 显示 Rec#、状态、类型、文件名、大小、SI 时间戳
    - 有路径模式: 显示 Rec#、状态、类型、文件名、大小、路径
    
    Args:
        flat_records: 展平记录列表.
        show_path: 是否显示完整路径列.
    """
    if not flat_records:
        print("(无记录)")
        return

    if show_path:
        hdr = (f" {'Rec#':>6} {'状态':>5} {'类型':>4}  {'文件名':<38} "
               f"{'大小':>10}  {'路径':<50}")
        print(hdr)
        print("-" * len(hdr))
        for f in flat_records:
            st = "使用" if f["in_use"] else "已删"
            tp = "目录" if f["is_dir"] else "文件"
            nm = f["name"] or "(无名)"
            nm = nm[:35] + "..." if len(nm) > 38 else nm
            pp = f["path"] or ""
            pp = pp[:47] + "..." if len(pp) > 50 else pp
            sz = format_size(f["real_size"])
            print(f" {f['rec_no']:>6} {st:>5} {tp:>4}  {nm:<38} "
                  f"{sz:>10}  {pp:<50}")
    else:
        hdr = (f" {'Rec#':>6} {'状态':>5} {'类型':>4}  {'文件名':<36} "
               f"{'大小':>10} {'分类':<6}  {'SI-创建时间':<24}")
        print(hdr)
        print("-" * len(hdr))
        for f in flat_records:
            st = "使用" if f["in_use"] else "已删"
            tp = "目录" if f["is_dir"] else "文件"
            nm = f["name"] or "(无名)"
            nm = nm[:33] + "..." if len(nm) > 36 else nm
            sz = format_size(f["real_size"])
            cat = f.get("category", "")
            print(f" {f['rec_no']:>6} {st:>5} {tp:>4}  {nm:<36} "
                  f"{sz:>10} {cat:<6}  {f['si_created']:<24}")


# ─── HTML 取证报告 ─────────────────────────────────────────

def _inline_css() -> str:
    """返回自包含的 HTML 报告 CSS 样式."""
    return """
    *{margin:0;padding:0;box-sizing:border-box}
    body{font:14px/1.6 'Segoe UI',Arial,sans-serif;background:#1a1a2e;color:#e0e0e0;padding:20px}
    h1{color:#e94560;border-bottom:2px solid #e94560;padding-bottom:8px;margin-bottom:16px}
    h2{color:#0f3460;background:#16213e;padding:8px 16px;border-radius:4px;margin:24px 0 12px}
    .summary{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:20px}
    .card{background:#16213e;border-radius:8px;padding:16px;min-width:140px;flex:1;text-align:center}
    .card .num{font-size:28px;font-weight:bold;color:#e94560}
    .card .label{font-size:12px;color:#a0a0a0;margin-top:4px}
    table{width:100%;border-collapse:collapse;font-size:13px;margin:8px 0}
    th{background:#0f3460;color:#e94560;padding:8px 6px;text-align:left;position:sticky;top:0}
    td{padding:6px;border-bottom:1px solid #333}
    tr.deleted td{color:#ff6b6b}
    tr.dir td{color:#48dbfb}
    tr:hover{background:#1a1a3e}
    .alert{background:#3d1a1a;border-left:3px solid #e94560;padding:8px 12px;margin:4px 0;border-radius:4px}
    .alert .rec{color:#e94560;font-weight:bold}
    .timeline-item{background:#16213e;border-radius:4px;padding:8px 12px;margin:4px 0;display:flex;gap:12px;align-items:center}
    .timeline-item .ts{color:#48dbfb;min-width:180px;font:13px monospace}
    .timeline-item .cat{background:#0f3460;padding:2px 8px;border-radius:3px;font-size:11px;white-space:nowrap}
    .timeline-item.del{opacity:.6}
    .section{margin-bottom:32px}
    """


def _escape(text: str) -> str:
    """HTML 实体转义."""
    return (text.replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


def output_html(flat_records: list, timestomp_hits: list,
                timeline: list, cat_stats: dict,
                filepath: str = None, max_rows: int = 5000,
                timeline_limit: int = 200,
                summary_stats: dict = None) -> str:
    """生成自包含的 HTML 取证报告.
    
    报告包含五个部分:
    1. 摘要统计卡片 (总数/使用中/已删除/可疑)
    2. 文件分类统计表
    3. 完整文件清单 (可搜索, 已删除文件红色高亮)
    4. Timestomp 检测告警
    5. 时间线视图 (最新 200 条)
    
    Args:
        flat_records: 展平后的记录列表.
        timestomp_hits: detect_timestomp 返回的可疑记录.
        timeline: generate_timeline 返回的时间线列表.
        cat_stats: category_stats 返回的分类统计.
        filepath: 输出文件路径.
        max_rows: HTML 文件清单最多写入的记录数, 防止真实 MFT 生成超大报告.
        timeline_limit: 时间线最多写入的记录数.
        summary_stats: 全量摘要统计. 传入时摘要不依赖文件清单行数.
    
    Returns:
        HTML 字符串.
    """
    if summary_stats:
        total = summary_stats["total"]
        active = summary_stats["active"]
        deleted = summary_stats["deleted"]
        total_size = format_size(summary_stats["total_size"])
    else:
        total = len(flat_records)
        active = sum(1 for r in flat_records if r["in_use"])
        deleted = total - active
        total_size = format_size(sum(r["real_size"] for r in flat_records))
    suspect_count = sum(1 for h in timestomp_hits if h["suspect"])

    html_parts = [
        "<!DOCTYPE html><html lang='zh'><head>",
        "<meta charset='UTF-8'><title>MFT 取证报告</title>",
        f"<style>{_inline_css()}</style></head><body>",
        "<h1>NTFS $MFT 数字取证分析报告</h1>",
        
        # ── 摘要卡片 ──
        "<div class='summary'>",
        f"<div class='card'><div class='num'>{total}</div><div class='label'>MFT 记录总数</div></div>",
        f"<div class='card'><div class='num'>{active}</div><div class='label'>使用中</div></div>",
        f"<div class='card'><div class='num'>{deleted}</div><div class='label'>已删除</div></div>",
        f"<div class='card'><div class='num'>{suspect_count}</div><div class='label'>可疑时间戳</div></div>",
        f"<div class='card'><div class='num'>{total_size}</div><div class='label'>文件总大小</div></div>",
        "</div>",
        
        # ── 分类统计 ──
        "<div class='section'><h2>文件类型分类</h2><table>",
        "<tr><th>类别</th><th>数量</th><th>总大小</th></tr>",
    ]
    for cat, info in cat_stats.items():
        html_parts.append(
            f"<tr><td>{_escape(cat)}</td>"
            f"<td>{info['count']:,}</td>"
            f"<td>{format_size(info['size'])}</td></tr>"
        )
    html_parts.append("</table></div>")

    # ── 文件清单 ──
    html_parts.append("<div class='section'><h2>文件清单</h2>")
    if max_rows and total > len(flat_records):
        html_parts.append(
            f"<p style='color:#a0a0a0;margin:8px 0'>"
            f"文件清单仅显示前 {len(flat_records):,} 条记录；完整结果请使用 CSV 或 JSON 导出。"
            f"</p>"
        )
    html_parts.append("<table>")
    html_parts.append(
        "<tr><th>Rec#</th><th>名称</th><th>路径</th><th>大小</th>"
        "<th>分类</th><th>SI-创建时间</th><th>SI-修改时间</th></tr>"
    )
    for f in flat_records:
        row_class = "deleted" if not f["in_use"] else ("dir" if f["is_dir"] else "")
        html_parts.append(
            f"<tr class='{row_class}'>"
            f"<td>{f['rec_no']}</td>"
            f"<td>{_escape(f['name'])}</td>"
            f"<td>{_escape(f['path'])}</td>"
            f"<td>{f['size_human']}</td>"
            f"<td>{f['category']}</td>"
            f"<td>{f['si_created']}</td>"
            f"<td>{f['si_modified']}</td>"
            f"</tr>"
        )
    html_parts.append("</table></div>")

    # ── Timestomp 告警 ──
    if suspect_count > 0:
        html_parts.append("<div class='section'><h2>时间戳篡改检测 (Timestomp)</h2>")
        html_parts.append(
            "<p style='color:#a0a0a0;margin-bottom:8px'>"
            "SI 与 FN 时间戳不一致可能表示反取证行为 (timestomping). "
            "阈值: &gt;2 秒差异.</p>"
        )
        for h in timestomp_hits:
            if h["suspect"]:
                html_parts.append(
                    f"<div class='alert'>"
                    f"<span class='rec'>#{h['rec_no']}</span> "
                    f"<strong>{_escape(h['name'])}</strong><br>"
                    f"<span style='font-size:12px;color:#ffaaaa'>{_escape(h['detail'])}</span>"
                    f"</div>"
                )
        html_parts.append("</div>")

    # ── 时间线 ──
    if timeline:
        html_parts.append(f"<div class='section'><h2>活动时间线 (最近 {timeline_limit} 条)</h2>")
        html_parts.append(
            "<p style='color:#a0a0a0;margin-bottom:8px'>按 SI 创建时间降序排列</p>"
        )
        for item in timeline[:timeline_limit]:
            cls = "del" if not item["in_use"] else ""
            html_parts.append(
                f"<div class='timeline-item {cls}'>"
                f"<span class='ts'>{item['ts_str']}</span>"
                f"<span class='cat'>{item['category']}</span>"
                f"<span>{_escape(item['name'])}</span>"
                f"<span style='color:#888;margin-left:auto'>{format_size(item['real_size'])}</span>"
                f"</div>"
            )
        html_parts.append("</div>")

    html_parts.append("</body></html>")
    html = "\n".join(html_parts)

    if filepath:
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(html)
        logger.info("HTML 报告已写入: %s", filepath)

    return html
