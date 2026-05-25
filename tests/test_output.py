"""测试 output 模块 — 展平、JSON、CSV、HTML 输出."""

import json
import io
import unittest
from datetime import datetime, timezone

from src.output import (flatten_record, flatten_records,
                         output_json, output_csv, output_table, output_html)


def _make_rec(rec_no, name, parent_mft=5, in_use=True, is_dir=False):
    dt = datetime(2025, 1, 1, tzinfo=timezone.utc)
    si = {"created": dt, "modified": dt,
          "mft_modified": dt, "accessed": dt, "attr_flags": 0}
    fn = {"name": name, "parent_mft": parent_mft, "parent_seq": 1,
          "namespace": "Win32", "is_dir": is_dir,
          "created": dt, "modified": dt, "mft_modified": dt, "accessed": dt,
          "real_size": 1024, "alloc_size": 4096, "file_flags": 0}
    return {"rec_no": rec_no, "seq": 1, "in_use": in_use, "is_dir": is_dir,
            "link_count": 1, "flags": 0, "real_size": 512, "alloc_size": 1024,
            "base_ref": 0, "si": si, "file_names": [fn], "data": {}}


class TestFlatten(unittest.TestCase):
    """展平记录测试."""

    def test_basic_flatten(self):
        rec = _make_rec(10, "test.txt")
        flat = flatten_record(rec, "\\Documents\\test.txt")
        self.assertEqual(flat["rec_no"], 10)
        self.assertEqual(flat["name"], "test.txt")
        self.assertEqual(flat["path"], "\\Documents\\test.txt")
        self.assertEqual(flat["real_size"], 1024)
        self.assertIn("si_created", flat)

    def test_flatten_deleted(self):
        rec = _make_rec(99, "deleted.doc", in_use=False)
        flat = flatten_record(rec)
        self.assertFalse(flat["in_use"])

    def test_flatten_records(self):
        recs = [_make_rec(1, "a.txt"), _make_rec(2, "b.jpg")]
        paths = {1: "\\a.txt", 2: "\\b.jpg"}
        flat = flatten_records(recs, paths)
        self.assertEqual(len(flat), 2)
        self.assertEqual(flat[1]["name"], "b.jpg")


class TestOutputJSON(unittest.TestCase):
    """JSON 输出测试."""

    def test_json_output(self):
        recs = [_make_rec(1, "file.txt")]
        flat = flatten_records(recs, {1: "\\file.txt"})
        out = output_json(flat)
        data = json.loads(out)
        self.assertEqual(len(data), 1)
        self.assertEqual(data[0]["rec_no"], 1)

    def test_json_output_file(self):
        recs = [_make_rec(1, "file.txt")]
        flat = flatten_records(recs, {1: "\\file.txt"})
        output_json(flat, "/tmp/test_json_out.json")
        with open("/tmp/test_json_out.json") as f:
            data = json.load(f)
        self.assertEqual(len(data), 1)


class TestOutputCSV(unittest.TestCase):
    """CSV 输出测试."""

    def test_csv_has_bom(self):
        recs = [_make_rec(1, "test.txt")]
        flat = flatten_records(recs, {1: "\\test.txt"})
        out = output_csv(flat)
        self.assertTrue(out.startswith('\ufeff'))

    def test_csv_empty(self):
        self.assertEqual(output_csv([]), "")

    def test_csv_contains_headers(self):
        recs = [_make_rec(1, "hello.txt")]
        flat = flatten_records(recs, {1: "\\hello.txt"})
        out = output_csv(flat)
        self.assertIn("rec_no", out)
        self.assertIn("hello.txt", out)


class TestOutputHTML(unittest.TestCase):
    """HTML 报告输出测试."""

    def setUp(self):
        self.recs = [_make_rec(1, "report.docx"),
                     _make_rec(2, "image.png", in_use=False)]
        self.paths = {1: "\\report.docx", 2: "\\image.png"}
        self.flat = flatten_records(self.recs, self.paths)
        self.timestomp = [{"rec_no": 1, "name": "report.docx",
                            "suspect": True, "detail": "SI!=FN"}]
        self.timeline = []
        self.cat_stats = {"文档": {"count": 1, "size": 1024},
                          "图片": {"count": 1, "size": 0}}

    def test_html_generates(self):
        html = output_html(self.flat, self.timestomp, self.timeline,
                           self.cat_stats)
        self.assertIn("<html", html)
        self.assertIn("MFT 取证报告", html)

    def test_html_contains_deleted(self):
        html = output_html(self.flat, self.timestomp, self.timeline,
                           self.cat_stats)
        self.assertIn("image.png", html)

    def test_html_contains_timestomp_alert(self):
        html = output_html(self.flat, self.timestomp, self.timeline,
                           self.cat_stats)
        self.assertIn("SI!=FN", html)


if __name__ == "__main__":
    unittest.main()
