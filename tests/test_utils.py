"""测试 utils 模块 — 时间戳转换、大小格式化、文件分类."""

import unittest
from datetime import datetime, timezone

from src.utils import (win_to_datetime, datetime_to_win, format_dt,
                        format_size, classify_file)


class TestTimestampConversion(unittest.TestCase):
    """NTFS 时间戳 ↔ Python datetime 双向转换测试."""

    def test_win_to_datetime_zero(self):
        self.assertIsNone(win_to_datetime(0))

    def test_win_to_datetime_known(self):
        dt = win_to_datetime(133170048000000000)
        self.assertIsNotNone(dt)
        self.assertEqual(dt.year, 2023)
        self.assertEqual(dt.month, 1)

    def test_datetime_to_win_roundtrip(self):
        dt = datetime(2024, 6, 15, 12, 30, 0, tzinfo=timezone.utc)
        ts = datetime_to_win(dt)
        back = win_to_datetime(ts)
        self.assertEqual(dt, back)

    def test_format_dt_none(self):
        self.assertEqual(format_dt(None), "")

    def test_format_dt_normal(self):
        dt = datetime(2025, 1, 15, 14, 30, 45, 123456, tzinfo=timezone.utc)
        self.assertEqual(format_dt(dt), "2025-01-15T14:30:45.123Z")


class TestFormatSize(unittest.TestCase):
    """文件大小格式化测试."""

    def test_bytes(self):
        self.assertEqual(format_size(0), "0.0 B")
        self.assertEqual(format_size(500), "500.0 B")

    def test_kb(self):
        self.assertIn("KB", format_size(2048))

    def test_mb(self):
        self.assertIn("MB", format_size(5 * 1024 * 1024))

    def test_gb(self):
        self.assertIn("GB", format_size(3 * 1024 * 1024 * 1024))


class TestClassifyFile(unittest.TestCase):
    """文件类型分类测试."""

    def test_document(self):
        self.assertEqual(classify_file("report.docx"), "文档")
        self.assertEqual(classify_file("data.xlsx"), "文档")
        self.assertEqual(classify_file("readme.pdf"), "文档")

    def test_image(self):
        self.assertEqual(classify_file("photo.jpg"), "图片")
        self.assertEqual(classify_file("screenshot.png"), "图片")

    def test_executable(self):
        self.assertEqual(classify_file("setup.exe"), "可执行")
        self.assertEqual(classify_file("kernel.dll"), "可执行")

    def test_archive(self):
        self.assertEqual(classify_file("backup.zip"), "压缩包")

    def test_unknown(self):
        self.assertEqual(classify_file("unknown.xyz"), "其他")

    def test_no_extension(self):
        self.assertEqual(classify_file("README"), "其他")

    def test_case_insensitive(self):
        self.assertEqual(classify_file("IMAGE.JPG"), "图片")


if __name__ == "__main__":
    unittest.main()
