"""测试 forensic 模块 — 路径重建、时间戳检测、时间线生成."""

import unittest
from datetime import datetime, timezone

from src.forensic import (reconstruct_paths, detect_timestomp,
                           generate_timeline, category_stats)


def _make_record(rec_no, name, parent_mft, in_use=True, is_dir=False,
                 si_ts=None, fn_ts=None, real_size=0):
    """快速构造一条测试记录."""
    if si_ts is None:
        si_ts = datetime(2025, 1, 1, tzinfo=timezone.utc)
    if fn_ts is None:
        fn_ts = si_ts
    si = {"created": si_ts, "modified": si_ts,
          "mft_modified": si_ts, "accessed": si_ts}
    fn = {"name": name, "parent_mft": parent_mft, "parent_seq": 1,
          "created": fn_ts, "modified": fn_ts,
          "mft_modified": fn_ts, "accessed": fn_ts,
          "real_size": real_size, "alloc_size": real_size,
          "is_dir": is_dir, "namespace": "Win32"}
    return {"rec_no": rec_no, "in_use": in_use, "is_dir": is_dir,
            "si": si, "file_names": [fn], "data": {}}


class TestReconstructPaths(unittest.TestCase):
    """路径重建测试."""

    def setUp(self):
        self.records = [
            _make_record(5, ".", 5, is_dir=True),
            _make_record(24, "Documents", 5, is_dir=True),
            _make_record(36, "report.docx", 24, real_size=1024),
            _make_record(37, "notes.txt", 24, real_size=512),
            _make_record(50, "orphan.txt", 99, real_size=256),
        ]

    def test_root(self):
        paths = reconstruct_paths(self.records)
        self.assertEqual(paths[5], "\\")

    def test_subdirectory(self):
        paths = reconstruct_paths(self.records)
        self.assertEqual(paths[24], "\\Documents")

    def test_file_in_subdir(self):
        paths = reconstruct_paths(self.records)
        self.assertEqual(paths[36], "\\Documents\\report.docx")

    def test_orphan_file(self):
        """父目录不存在 -> 标记孤立."""
        paths = reconstruct_paths(self.records)
        self.assertIn("<孤立>", paths[50])

    def test_self_reference(self):
        """自引用 -> 根层级."""
        recs = [_make_record(0, "$MFT", 0)]
        paths = reconstruct_paths(recs)
        self.assertEqual(paths[0], "\\$MFT")


class TestDetectTimestomp(unittest.TestCase):
    """SI/FN 时间戳不一致检测."""

    def test_no_mismatch(self):
        si_ts = datetime(2025, 3, 1, tzinfo=timezone.utc)
        recs = [_make_record(10, "normal.txt", 5, si_ts=si_ts, fn_ts=si_ts)]
        hits = detect_timestomp(recs, threshold=2.0)
        self.assertFalse(hits[0]["suspect"])

    def test_mismatch_detected(self):
        """SI 被篡改为新时间, FN 保留原始."""
        si_fake = datetime(2025, 6, 1, tzinfo=timezone.utc)
        fn_real = datetime(2024, 1, 1, tzinfo=timezone.utc)
        recs = [_make_record(42, "hidden.exe", 5, si_ts=si_fake, fn_ts=fn_real)]
        hits = detect_timestomp(recs, threshold=2.0)
        self.assertTrue(hits[0]["suspect"])
        self.assertIn("创建时间", hits[0]["detail"])

    def test_threshold_respected(self):
        """小于阈值的差异不触发."""
        si_ts = datetime(2025, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
        fn_ts = datetime(2025, 6, 1, 12, 0, 1, tzinfo=timezone.utc)
        recs = [_make_record(10, "fine.txt", 5, si_ts=si_ts, fn_ts=fn_ts)]
        hits = detect_timestomp(recs, threshold=2.0)
        self.assertFalse(hits[0]["suspect"])

    def test_empty_records(self):
        self.assertEqual(detect_timestomp([]), [])


class TestGenerateTimeline(unittest.TestCase):
    """时间线生成测试."""

    def setUp(self):
        self.dt1 = datetime(2025, 1, 1, tzinfo=timezone.utc)
        self.dt2 = datetime(2025, 6, 1, tzinfo=timezone.utc)
        self.dt3 = datetime(2025, 3, 15, tzinfo=timezone.utc)
        self.records = [
            _make_record(1, "old.txt", 5, si_ts=self.dt1, real_size=100),
            _make_record(2, "new.txt", 5, si_ts=self.dt2, real_size=200),
            _make_record(3, "mid.docx", 5, si_ts=self.dt3, real_size=300),
        ]

    def test_timeline_sorted_desc(self):
        tl = generate_timeline(self.records)
        self.assertEqual(len(tl), 3)
        self.assertEqual(tl[0]["ts_str"], "2025-06-01T00:00:00.000Z")
        self.assertEqual(tl[2]["ts_str"], "2025-01-01T00:00:00.000Z")

    def test_category_in_timeline(self):
        tl = generate_timeline(self.records)
        self.assertEqual(tl[0]["category"], "文档")  # .txt


class TestCategoryStats(unittest.TestCase):
    """文件类型分类统计."""

    def setUp(self):
        self.records = [
            _make_record(1, "readme.txt", 5, real_size=100),
            _make_record(2, "photo.jpg", 5, real_size=5000),
            _make_record(3, "data.xlsx", 5, real_size=2000),
            _make_record(4, "Documents", 5, is_dir=True),
        ]

    def test_category_counts(self):
        stats = category_stats(self.records)
        self.assertEqual(stats["文档"]["count"], 2)
        self.assertEqual(stats["图片"]["count"], 1)
        self.assertEqual(stats["目录"]["count"], 1)

    def test_category_sizes(self):
        stats = category_stats(self.records)
        self.assertEqual(stats["文档"]["size"], 2100)
        self.assertEqual(stats["图片"]["size"], 5000)


if __name__ == "__main__":
    unittest.main()
