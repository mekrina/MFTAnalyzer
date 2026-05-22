#!/usr/bin/env python3
"""NTFS $MFT 取证分析工具 — 命令行入口.

支持功能:
- MFT 二进制解析 (SI/FN/DATA 属性)
- 目录路径重建 & 孤立文件检测
- SI/FN 时间戳比对 (反取证 timestomp 检测)
- 文件类型自动分类统计
- 活动时间线生成
- 多格式输出: 表格 / JSON / CSV / HTML 报告
- 批量处理多个 MFT 文件
- 可配置日志记录 & 进度显示
"""

import argparse
import logging
import os
import sys
import time
import glob as globmod

from src.mft_parser import scan_mft, DEFAULT_REC_SIZE
from src.forensic import (reconstruct_paths, detect_timestomp,
                           generate_timeline, category_stats)
from src.output import (flatten_records, output_json, output_csv,
                         output_table, output_html)


def setup_logging(level: str = "WARNING", logfile: str = None):
    """配置日志系统.
    
    Args:
        level: 日志级别 (DEBUG/INFO/WARNING/ERROR).
        logfile: 日志文件路径 (可选).
    """
    fmt = logging.Formatter(
        '%(asctime)s [%(levelname)-5s] %(name)s: %(message)s',
        datefmt='%H:%M:%S'
    )
    handlers = [logging.StreamHandler(sys.stderr)]
    if logfile:
        handlers.append(logging.FileHandler(logfile, encoding='utf-8'))

    for h in handlers:
        h.setFormatter(fmt)

    root = logging.getLogger()
    root.setLevel(getattr(logging, level.upper(), logging.WARNING))
    for h in handlers:
        root.addHandler(h)


def _progress_callback(current: int, total: int):
    """文本进度条, 输出到 stderr, 不影响 stdout 中的 JSON/CSV."""
    elapsed = time.time() - _progress_callback.start_time
    pct = current * 100 // total
    bar_width = 30
    filled = int(bar_width * current / total) if total > 0 else 0
    bar = "#" * filled + "-" * (bar_width - filled)
    rate = current / elapsed if elapsed > 0 else 0
    eta = (total - current) / rate if rate > 0 else 0
    print(f"\r[*] |{bar}| {pct:>3}% ({current:,}/{total:,})  "
          f"{rate:,.0f} rec/s  ETA {eta:.0f}s", end="", file=sys.stderr)


_progress_callback.start_time = 0.0


def process_single_file(filepath: str, args, all_records_storage: list = None):
    """处理单个 MFT 文件并输出结果.
    
    Args:
        filepath: MFT 文件路径.
        args: 解析后的命令行参数.
        all_records_storage: 批量模式下的累积列表 (可选).
    
    Returns:
        解析到的记录数.
    """
    # 扫描 MFT
    _progress_callback.start_time = time.time()
    records = scan_mft(filepath, args.rec_size, _progress_callback)
    if not records:
        print(f"[!] {filepath}: 未发现有效 MFT 记录", file=sys.stderr)
        return 0
    if args.rec_size == DEFAULT_REC_SIZE:
        print(f"\r[*] {filepath}: {len(records)} 条记录", file=sys.stderr)

    if all_records_storage is not None:
        all_records_storage.extend(records)

    # 过滤
    filtered = records
    if args.deleted_only:
        filtered = [r for r in filtered if not r["in_use"]]
    if args.active_only:
        filtered = [r for r in filtered if r["in_use"]]
    if args.files_only:
        filtered = [r for r in filtered if not r.get("is_dir")]
    if args.dirs_only:
        filtered = [r for r in filtered if r.get("is_dir")]
    if args.min_size is not None:
        filtered = [r for r in filtered
                    if (r.get("file_names") or [{}])[0].get("real_size", 0) >= args.min_size]
    if args.search:
        kw = args.search.lower()
        filtered = [r for r in filtered
                    if any(kw in fn.get("name", "").lower()
                           for fn in r.get("file_names", []))]
    if filtered != records:
        print(f"[*] 过滤后: {len(filtered)} 条", file=sys.stderr)

    # 取证分析
    do_paths = args.show_path or args.format in ("html", "json", "csv")
    paths = reconstruct_paths(records if do_paths else filtered) if do_paths else {}
    timestomp_hits = detect_timestomp(
        filtered, suspect_only=(args.format == "html")
    ) if args.detect_timestomp else []
    timeline = generate_timeline(
        filtered, limit=args.timeline_limit
    ) if args.format == "html" else []
    cat_stats_data = category_stats(filtered) if args.format == "html" else {}

    # 展平 + 输出
    if args.format == "html" and args.html_max_rows > 0:
        flat_source = filtered[:args.html_max_rows]
    else:
        flat_source = filtered
    flat = flatten_records(flat_source, paths)

    if args.format == "json":
        result = output_json(flat, args.output)
        if not args.output:
            print(result)
        else:
            print(f"[OK] {args.output}")
    elif args.format == "csv":
        result = output_csv(flat, args.output)
        if not args.output:
            print(result)
        else:
            print(f"[OK] {args.output}")
    elif args.format == "html":
        summary_stats = {
            "total": len(filtered),
            "active": sum(1 for r in filtered if r["in_use"]),
            "deleted": sum(1 for r in filtered if not r["in_use"]),
            "total_size": sum((r.get("file_names") or [{}])[0].get("real_size", 0)
                              for r in filtered),
        }
        html = output_html(flat, timestomp_hits, timeline, cat_stats_data,
                           args.output, args.html_max_rows, args.timeline_limit,
                           summary_stats)
        if not args.output:
            print(html)
        else:
            print(f"[OK] HTML 报告: {args.output}")
    else:  # table
        output_table(flat, show_path=args.show_path)
        if args.output:
            output_json(flat, args.output)
            print(f"[OK] 同时保存 JSON: {args.output}")

    # 统计摘要
    if not args.no_stat and args.format != "html":
        print_stats(filtered, timestomp_hits)

    return len(filtered)


def print_stats(records: list, timestomp_hits: list):
    """打印统计摘要到终端."""
    total = len(records)
    active = sum(1 for r in records if r["in_use"])
    deleted = total - active
    dirs = sum(1 for r in records if r.get("is_dir"))
    files = total - dirs
    total_sz = sum((r.get("file_names") or [{}])[0].get("real_size", 0)
                   for r in records)

    from src.utils import format_size
    print(f"\n─── 统计 ───")
    print(f"  记录总数:  {total}  使用中: {active}  已删除: {deleted}")
    print(f"  目录: {dirs}  文件: {files}  总大小: {format_size(total_sz)}")

    suspect = sum(1 for t in timestomp_hits if t["suspect"])
    if suspect:
        print(f"  [!] SI/FN 时间戳不一致 (疑似反取证): {suspect} 条")
        for t in timestomp_hits:
            if t["suspect"]:
                print(f"      #{t['rec_no']:<6} {t['name'][:45]}: {t['detail']}")

    # 时间范围
    first_ts, last_ts = None, None
    for r in records:
        si = r.get("si") or {}
        for k in ("created", "modified", "accessed"):
            tv = si.get(k)
            if tv:
                if not first_ts or tv < first_ts:
                    first_ts = tv
                if not last_ts or tv > last_ts:
                    last_ts = tv
    if first_ts:
        from src.utils import format_dt
        print(f"  时间范围:  {format_dt(first_ts)} ~ {format_dt(last_ts)}")


def main():
    parser = argparse.ArgumentParser(
        description="NTFS $MFT 取证分析工具",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "使用示例:\n"
            "  python -m src.main mft.bin                              # 表格输出\n"
            "  python -m src.main mft.bin --deleted-only --show-path   # 已删除文件+路径\n"
            "  python -m src.main mft.bin --detect-timestomp            # 检测反取证\n"
            "  python -m src.main mft.bin -f html -o report.html       # HTML 报告\n"
            "  python -m src.main mft1.bin mft2.bin -f json -o out.json # 批量处理\n"
            "  python -m src.main 'data/*.mft' --log-level DEBUG        # 通配符批量\n"
        )
    )
    parser.add_argument("mft_files", nargs="+", help="$MFT 文件路径 (支持多个或通配符)")
    parser.add_argument("-r", "--rec-size", type=int, default=DEFAULT_REC_SIZE,
                        help=f"记录大小(字节), 默认 {DEFAULT_REC_SIZE}")
    parser.add_argument("-f", "--format", choices=["json", "csv", "table", "html"],
                        default="table", help="输出格式 [table|json|csv|html]")
    parser.add_argument("-o", "--output", help="输出到文件")
    # 过滤
    parser.add_argument("--deleted-only", action="store_true", help="仅已删除")
    parser.add_argument("--active-only", action="store_true", help="仅使用中")
    parser.add_argument("--files-only", action="store_true", help="仅文件")
    parser.add_argument("--dirs-only", action="store_true", help="仅目录")
    parser.add_argument("--min-size", type=int, help="最小文件大小(字节)")
    parser.add_argument("--search", help="文件名关键词搜索")
    # 取证分析
    parser.add_argument("--show-path", action="store_true", help="显示完整路径")
    parser.add_argument("--detect-timestomp", action="store_true",
                        help="检测 SI/FN 时间戳不一致 (反取证)")
    # 日志和输出控制
    parser.add_argument("--log-level", choices=["DEBUG","INFO","WARNING","ERROR"],
                        default="WARNING", help="日志级别 (默认 WARNING)")
    parser.add_argument("--log-file", help="日志输出到文件")
    parser.add_argument("--no-stat", action="store_true", help="不显示统计")
    parser.add_argument("--dump-record", type=int, help="十六进制 dump 指定记录号")
    parser.add_argument("--html-max-rows", type=int, default=5000,
                        help="HTML 文件清单最多写入多少条记录, 默认 5000, 0 表示不限制")
    parser.add_argument("--timeline-limit", type=int, default=200,
                        help="HTML 时间线最多写入多少条记录, 默认 200")

    args = parser.parse_args()

    # 设置日志
    setup_logging(args.log_level, args.log_file)
    logger = logging.getLogger("main")

    # 展开通配符
    file_list = []
    for pattern in args.mft_files:
        matched = globmod.glob(pattern)
        if matched:
            file_list.extend(matched)
        else:
            file_list.append(pattern)

    # 验证文件存在
    valid_files = []
    for fp in file_list:
        if os.path.isfile(fp):
            valid_files.append(fp)
        else:
            print(f"[!] 跳过 (不存在): {fp}", file=sys.stderr)

    if not valid_files:
        print("[!] 没有找到有效的 MFT 文件", file=sys.stderr)
        sys.exit(1)

    # hex dump 模式 (仅限单文件)
    if args.dump_record is not None:
        if len(valid_files) > 1:
            print("[!] --dump-record 仅支持单个文件", file=sys.stderr)
            sys.exit(1)
        with open(valid_files[0], 'rb') as f:
            raw = f.read()
        off = args.dump_record * args.rec_size
        if off + args.rec_size > len(raw):
            print(f"[!] 记录号 {args.dump_record} 超出范围", file=sys.stderr)
            sys.exit(1)
        chunk = raw[off:off + args.rec_size]
        for row in range(0, len(chunk), 16):
            hx = ' '.join(f"{b:02x}" for b in chunk[row:row + 16])
            asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk[row:row + 16])
            print(f"  {row:04x}  {hx:<48}  {asc}")
        sys.exit(0)

    # 提示记录大小
    if args.rec_size == DEFAULT_REC_SIZE:
        fsz = os.path.getsize(valid_files[0])
        if fsz % 4096 == 0 and fsz >= 4096:
            print(f"[*] 提示: 文件可被 4096 整除, 如记录数偏少请尝试 -r 4096",
                  file=sys.stderr)

    # 批量处理
    all_records = [] if len(valid_files) > 1 and args.format != "table" else None
    total_count = 0
    for i, fp in enumerate(valid_files):
        if len(valid_files) > 1:
            print(f"\n─── [{i+1}/{len(valid_files)}] {fp} ───", file=sys.stderr)
        count = process_single_file(fp, args, all_records)
        total_count += count

    # 批量模式汇总输出
    if all_records is not None and len(valid_files) > 1:
        paths = reconstruct_paths(all_records)
        flat = flatten_records(all_records, paths)
        logger.info("批量汇总: %d 个文件, %d 条记录", len(valid_files), len(all_records))
        if args.format == "json":
            output_json(flat, args.output)
        elif args.format == "csv":
            output_csv(flat, args.output)
        print(f"[OK] 批量完成: {total_count} 条记录 ({len(valid_files)} 个文件)")


if __name__ == "__main__":
    main()
