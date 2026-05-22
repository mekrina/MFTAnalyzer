"""测试 mft_parser 模块 — MFT 二进制解析."""

import struct
import unittest
from datetime import datetime, timezone

from src.mft_parser import (apply_fixup, parse_si, parse_fn,
                              parse_data_attr, _parse_data_runs,
                              parse_record, scan_mft)
from src.utils import win_to_datetime, datetime_to_win


def _make_si_bytes(created, modified, accessed, mft_changed):
    """构造 72 字节的 $STANDARD_INFORMATION 属性内容."""
    ct = datetime_to_win(created)
    mt = datetime_to_win(modified)
    mc = datetime_to_win(mft_changed)
    at = datetime_to_win(accessed)
    data = struct.pack('<QQQQ', ct, mt, mc, at)
    data += struct.pack('<I', 0x20)  # flags
    data += b'\x00' * 36             # padding + USN
    return data


def _make_fn_bytes(name, parent_mft, parent_seq,
                   created, modified, accessed, mft_changed,
                   real_sz=0, alloc_sz=0, file_flags=0, ns=1):
    """构造 $FILE_NAME 属性内容."""
    ct = datetime_to_win(created)
    mt = datetime_to_win(modified)
    mc = datetime_to_win(mft_changed)
    at = datetime_to_win(accessed)
    parent_ref = (parent_mft << 16) | (parent_seq & 0xFFFF)
    name_enc = name.encode('utf-16-le')
    data = struct.pack('<Q', parent_ref)
    data += struct.pack('<QQQQ', ct, mt, mc, at)
    data += struct.pack('<Q', alloc_sz)
    data += struct.pack('<Q', real_sz)
    data += struct.pack('<I', file_flags)
    data += struct.pack('<I', 0)
    data += bytes([len(name)])
    data += bytes([ns])
    data += name_enc
    return data


def _make_resident_attr(attr_type, content, attr_id=0):
    """构造驻留属性 (22 字节头 + 内容)."""
    hdr_len = 22
    total = hdr_len + len(content)
    hdr = struct.pack('<I', attr_type)
    hdr += struct.pack('<I', total)
    hdr += b'\x00' * 2          # non_resident(1) + name_len(1)
    hdr += struct.pack('<H', 0)  # name_offset
    hdr += struct.pack('<H', 0)  # flags
    hdr += struct.pack('<H', attr_id)
    hdr += struct.pack('<I', len(content))
    hdr += struct.pack('<H', hdr_len)
    return hdr + content


class TestFixup(unittest.TestCase):
    """USA 修复功能测试."""

    def test_apply_fixup_no_usa(self):
        """无 USA 时原样返回."""
        data = b'FILE' + b'\x00' * 1020
        result = apply_fixup(data)
        self.assertEqual(result, data)

    def test_apply_fixup_valid(self):
        """标准 3 条目 USA 修复."""
        buf = bytearray(1024)
        buf[0:4] = b'FILE'
        struct.pack_into('<H', buf, 4, 48)   # usa_off
        struct.pack_into('<H', buf, 6, 3)    # usa_cnt
        # 设置要被替换的扇区末尾字节
        buf[510:512] = b'\x01\x02'
        buf[1022:1024] = b'\x03\x04'
        # 写 USA 条目
        struct.pack_into('<H', buf, 48, 0x55AA)
        buf[50:52] = b'\x99\x88'  # sector 0 原始
        buf[52:54] = b'\x77\x66'  # sector 1 原始
        result = apply_fixup(bytes(buf))
        self.assertEqual(result[510:512], b'\x99\x88')
        self.assertEqual(result[1022:1024], b'\x77\x66')


class TestParseSI(unittest.TestCase):
    """$STANDARD_INFORMATION 解析."""

    def setUp(self):
        self.dt = datetime(2025, 3, 15, 10, 0, 0, tzinfo=timezone.utc)
        self.content = _make_si_bytes(self.dt, self.dt, self.dt, self.dt)

    def test_basic(self):
        si = parse_si(self.content)
        self.assertEqual(si["created"], self.dt)
        self.assertEqual(si["modified"], self.dt)

    def test_too_short(self):
        self.assertEqual(parse_si(b'\x00' * 40), {})


class TestParseFN(unittest.TestCase):
    """$FILE_NAME 解析."""

    def setUp(self):
        self.dt = datetime(2025, 6, 1, 8, 0, 0, tzinfo=timezone.utc)

    def test_basic_filename(self):
        content = _make_fn_bytes(
            "test.txt", 24, 2,
            self.dt, self.dt, self.dt, self.dt,
            real_sz=4096, alloc_sz=8192
        )
        fn = parse_fn(content)
        self.assertEqual(fn["name"], "test.txt")
        self.assertEqual(fn["parent_mft"], 24)
        self.assertEqual(fn["parent_seq"], 2)
        self.assertEqual(fn["real_size"], 4096)
        self.assertEqual(fn["alloc_size"], 8192)
        self.assertEqual(fn["created"], self.dt)

    def test_chinese_filename(self):
        """UTF-16LE 中文文件名."""
        content = _make_fn_bytes(
            "机密文档.docx", 5, 1,
            self.dt, self.dt, self.dt, self.dt
        )
        fn = parse_fn(content)
        self.assertEqual(fn["name"], "机密文档.docx")

    def test_namespace(self):
        content = _make_fn_bytes("FILE.TXT", 5, 1,
                                  self.dt, self.dt, self.dt, self.dt, ns=2)
        fn = parse_fn(content)
        self.assertEqual(fn["namespace"], "DOS")

    def test_directory_flag(self):
        content = _make_fn_bytes("MyDir", 5, 1,
                                  self.dt, self.dt, self.dt, self.dt,
                                  file_flags=0x10000000)
        fn = parse_fn(content)
        self.assertTrue(fn["is_dir"])


class TestParseDataAttr(unittest.TestCase):
    """$DATA 属性解析."""

    def test_resident_data(self):
        content = b"Hello World"
        attr = _make_resident_attr(0x80, content)
        result = parse_data_attr(0, attr)
        self.assertTrue(result["data_resident"])
        self.assertEqual(result["data_size"], 11)

    def test_nonresident_data(self):
        """非驻留 $DATA 含数据运行链 0x21 0A E8 03 00."""
        clusters, lcn, csize = 10, 1000, 4096
        total_sz = clusters * csize
        run = bytes([0x21, 10, 0xE8, 0x03, 0x00])  # 10 簇 @ LCN=1000
        # 构造非驻留属性头 64 字节
        hdr = struct.pack('<I', 0x80)
        hdr += struct.pack('<I', 64 + len(run))
        hdr += b'\x01\x00' + struct.pack('<H', 0)  # nr=1, name_len=0, name_off=0
        hdr += struct.pack('<H', 0)                 # flags
        hdr += struct.pack('<H', 0)                 # attr_id
        hdr += struct.pack('<Q', 0)                 # start_vcn
        hdr += struct.pack('<Q', clusters - 1)       # last_vcn
        hdr += struct.pack('<H', 64)                # runs_off
        hdr += struct.pack('<H', 0)                 # comp_unit
        hdr += struct.pack('<I', 0)                 # padding
        hdr += struct.pack('<Q', total_sz)           # alloc_sz
        hdr += struct.pack('<Q', total_sz)           # real_sz
        hdr += struct.pack('<Q', total_sz)           # init_sz
        attr = hdr + run
        result = parse_data_attr(0, attr)
        self.assertFalse(result["data_resident"])
        self.assertEqual(result["data_size"], total_sz)
        self.assertEqual(result["data_fragments"], 1)
        self.assertEqual(result["data_first_lcn"], 1000)
        self.assertEqual(result["data_total_clusters"], 10)

    def test_data_runs_multi_fragment(self):
        """多片段数据运行: 21-0A-E8-03-21-05-00-04-00."""
        # 第1段: 10 簇 @ LCN=1000
        # 第2段: 5 簇 @ LCN=1004 (相对偏移 +4)
        run_bytes = bytes([0x21, 10, 0xE8, 0x03,
                           0x21, 5,  0x04, 0x00,
                           0x00])
        runs = _parse_data_runs(run_bytes)
        self.assertEqual(len(runs), 2)
        self.assertEqual(runs[0]["clusters"], 10)
        self.assertEqual(runs[0]["lcn"], 1000)
        self.assertEqual(runs[1]["clusters"], 5)
        self.assertEqual(runs[1]["lcn"], 1004)


class TestParseRecord(unittest.TestCase):
    """完整 MFT 记录解析."""

    def _build_record(self, si_content, fn_contents, flags=0x0001):
        """构造 1024 字节 MFT 记录."""
        buf = bytearray(1024)
        buf[0:4] = b'FILE'
        struct.pack_into('<H', buf, 4, 48)
        struct.pack_into('<H', buf, 6, 3)
        struct.pack_into('<H', buf, 16, 1)      # seq
        struct.pack_into('<H', buf, 18, 1)      # link count
        struct.pack_into('<H', buf, 20, 56)     # first attr
        struct.pack_into('<H', buf, 22, flags)
        pos = 56
        # SI
        attr = _make_resident_attr(0x10, si_content)
        buf[pos:pos + len(attr)] = attr
        pos += len(attr)
        # FN
        for aid, fn_content in enumerate(fn_contents, 1):
            attr = _make_resident_attr(0x30, fn_content, aid)
            buf[pos:pos + len(attr)] = attr
            pos += len(attr)
        # Terminator
        struct.pack_into('<I', buf, pos, 0xFFFFFFFF)
        pos += 8
        struct.pack_into('<I', buf, 24, pos)
        struct.pack_into('<I', buf, 28, 1024)
        # Fixup
        seq_val = 0x0007
        struct.pack_into('<H', buf, 48, seq_val)
        buf[50:52] = buf[510:512]
        buf[52:54] = buf[1022:1024]
        buf[510:512] = struct.pack('<H', seq_val)
        buf[1022:1024] = struct.pack('<H', seq_val)
        return bytes(buf)

    def setUp(self):
        self.dt = datetime(2025, 4, 1, 12, 0, 0, tzinfo=timezone.utc)
        self.si = _make_si_bytes(self.dt, self.dt, self.dt, self.dt)
        self.fn = _make_fn_bytes(
            "document.pdf", 5, 1,
            self.dt, self.dt, self.dt, self.dt,
            real_sz=10240, alloc_sz=16384
        )

    def test_basic_record(self):
        data = self._build_record(self.si, [self.fn])
        rec = parse_record(data, 42)
        self.assertIsNotNone(rec)
        self.assertEqual(rec["rec_no"], 42)
        self.assertTrue(rec["in_use"])
        self.assertEqual(len(rec["file_names"]), 1)
        self.assertEqual(rec["file_names"][0]["name"], "document.pdf")
        self.assertIsNotNone(rec["si"].get("created"))

    def test_deleted_record(self):
        """flags=0 表示已删除."""
        data = self._build_record(self.si, [self.fn], flags=0x0000)
        rec = parse_record(data, 99)
        self.assertFalse(rec["in_use"])

    def test_directory_record(self):
        """flags 包含目录位."""
        data = self._build_record(self.si, [self.fn], flags=0x0003)
        rec = parse_record(data, 5)
        self.assertTrue(rec["is_dir"])

    def test_multi_fn(self):
        """多 $FILE_NAME (长文件名 + DOS 短文件名)."""
        fn_long = _make_fn_bytes(
            "long_document_name.docx", 5, 1,
            self.dt, self.dt, self.dt, self.dt, ns=1
        )
        fn_short = _make_fn_bytes(
            "LONGD~1.DOC", 5, 1,
            self.dt, self.dt, self.dt, self.dt, ns=2
        )
        data = self._build_record(self.si, [fn_long, fn_short])
        rec = parse_record(data, 10)
        self.assertEqual(len(rec["file_names"]), 2)
        self.assertEqual(rec["file_names"][0]["namespace"], "Win32")
        self.assertEqual(rec["file_names"][1]["namespace"], "DOS")

    def test_bad_magic(self):
        """魔数不匹配返回 None."""
        self.assertIsNone(parse_record(b'\x00' * 1024, 0))


class TestScanMFT(unittest.TestCase):
    """scan_mft 端到端测试 — 使用预生成的 sample.mft."""

    def test_scan_sample(self):
        import os
        sample = os.path.join(
            os.path.dirname(__file__), "..", "示例数据", "sample.mft"
        )
        if not os.path.isfile(sample):
            self.skipTest("sample.mft 不存在")
        records = scan_mft(sample)
        self.assertGreaterEqual(len(records), 8)
        # 验证记录结构
        for r in records:
            self.assertIn("rec_no", r)
            self.assertIn("in_use", r)
            self.assertIn("file_names", r)


if __name__ == "__main__":
    unittest.main()
