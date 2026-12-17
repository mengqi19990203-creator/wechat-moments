import os
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from _fixtures import (
    EnvPatcher,
    build_contact_sqlite,
    build_sns_sqlite,
    encrypt_sqlite_file,
    make_fake_container,
)
from wechat_moments import crypto, keys, paths, winmem
from wechat_moments.errors import CaptureError


class WinMemTestBase(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)
        self.container, self.acct_root = make_fake_container(self.tmp)
        self.config_dir = self.tmp / "config"
        self.env = EnvPatcher(
            {
                "WECHAT_MOMENTS_CONTAINER": self.container,
                "WECHAT_MOMENTS_CONFIG_DIR": self.config_dir,
                "WECHAT_MOMENTS_DATA_DIR": self.tmp / "data",
            }
        )
        self.env.__enter__()
        self.acct = paths.account_from_root(self.acct_root, self.container)
        self.sns_salt = os.urandom(16)
        self.contact_salt = os.urandom(16)
        self.sns_key = os.urandom(32)
        self.contact_key = os.urandom(32)
        sns_plain = self.tmp / "sns_plain.db"
        contact_plain = self.tmp / "contact_plain.db"
        build_sns_sqlite(sns_plain, [])
        build_contact_sqlite(contact_plain, [])
        encrypt_sqlite_file(sns_plain, self.acct.sns_db, self.sns_key, self.sns_salt)
        encrypt_sqlite_file(contact_plain, self.acct.contact_db, self.contact_key, self.contact_salt)
        self.rel_by_name = {Path(d.rel).name: d.rel for d in keys.list_db_files(self.acct)}

    def tearDown(self):
        self.env.__exit__(None, None, None)
        self._td.cleanup()


class ParseCandidatesTest(unittest.TestCase):
    def test_96_hex_with_salt(self):
        key = bytes(range(32))
        salt = bytes(range(16))
        blob = b"\x00junk\x01x'" + key.hex().encode() + salt.hex().encode() + b"'\xffjunk"
        cand = winmem.parse_key_candidates(blob)
        self.assertEqual(cand.by_salt, {salt.hex(): key})
        self.assertEqual(cand.raw_keys, set())

    def test_uppercase_hex_normalized(self):
        key = b"\xab" * 32
        salt = b"\xcd" * 16
        text = ("x'" + key.hex().upper() + salt.hex().upper() + "'").encode()
        cand = winmem.parse_key_candidates(text)
        self.assertEqual(cand.by_salt, {salt.hex(): key})

    def test_64_hex_raw_key(self):
        key = bytes(range(32))
        cand = winmem.parse_key_candidates(b"x'" + key.hex().encode() + b"'")
        self.assertEqual(cand.raw_keys, {key})
        self.assertEqual(cand.by_salt, {})

    def test_invalid_and_multiple(self):
        k1, s1 = b"\x11" * 32, b"\x22" * 16
        k2 = b"\x33" * 32
        blob = (
            b"x'" + b"zz" * 48 + b"'"
            b" 'x'" + b"ab" * 31 + b"'"
            b"x'" + k1.hex().encode() + s1.hex().encode() + b"'"
            b"x'" + k2.hex().encode() + b"'"
            b"x'" + b"ab" * 47 + b"'"
        )
        cand = winmem.parse_key_candidates(blob)
        self.assertEqual(cand.by_salt, {s1.hex(): k1})
        self.assertEqual(cand.raw_keys, {k2})
        self.assertEqual(winmem.parse_key_candidates(b"no keys here").by_salt, {})


class VerifyCandidatesTest(WinMemTestBase):
    def test_verify_by_salt_and_raw(self):
        cand = winmem.CandidateKeys(
            by_salt={self.sns_salt.hex(): self.sns_key},
            raw_keys={self.contact_key},
        )
        verified = winmem.verify_candidates(self.acct, cand)
        self.assertEqual(verified[self.rel_by_name["sns.db"]], (self.sns_salt.hex(), self.sns_key))
        self.assertEqual(verified[self.rel_by_name["contact.db"]], (self.contact_salt.hex(), self.contact_key))

    def test_wrong_candidates_ignored(self):
        cand = winmem.CandidateKeys(
            by_salt={self.sns_salt.hex(): b"\x00" * 32, b"\xff" * 16: self.contact_key},
            raw_keys={b"\x00" * 32},
        )
        self.assertEqual(winmem.verify_candidates(self.acct, cand), {})

    def test_merge(self):
        a = winmem.CandidateKeys(by_salt={"s1": b"k1"}, raw_keys={b"r1"})
        b = winmem.CandidateKeys(by_salt={"s2": b"k2"}, raw_keys={b"r2"})
        a.merge(b)
        self.assertEqual(a.by_salt, {"s1": b"k1", "s2": b"k2"})
        self.assertEqual(a.raw_keys, {b"r1", b"r2"})


class ProcessHelpersTest(unittest.TestCase):
    def test_find_wechat_pids(self):
        csv_out = (
            '"Weixin.exe","1234","Console","1","100,000 K"\r\n'
            '"WeChat.exe","4321","Console","1","50 K"\r\n'
            '"chrome.exe","999","Console","1","10 K"\r\n'
            '"weixin.exe","77","Console","1","10 K"\r\n'
            '"bad","notapid","Console","1","1 K"\r\n'
        )
        proc = types.SimpleNamespace(stdout=csv_out)
        with mock.patch.object(winmem.subprocess, "run", return_value=proc) as run:
            self.assertEqual(winmem.find_wechat_pids(), [1234, 4321, 77])
        args = run.call_args[0][0]
        self.assertEqual(args[0], "tasklist")

    def test_find_wechat_pids_empty_on_error(self):
        with mock.patch.object(winmem.subprocess, "run", side_effect=OSError("no tasklist")):
            self.assertEqual(winmem.find_wechat_pids(), [])

    def test_kernel32_requires_windows(self):
        with mock.patch.object(winmem, "sys", types.SimpleNamespace(platform="darwin")):
            with self.assertRaises(CaptureError):
                winmem._kernel32()

    def test_is_readable(self):
        def mbi(state=winmem.MEM_COMMIT, protect=0x04):
            m = winmem._MemoryBasicInformation()
            m.State = state
            m.Protect = protect
            return m
        self.assertTrue(winmem._is_readable(mbi(protect=0x04)))
        self.assertTrue(winmem._is_readable(mbi(protect=0x02)))
        self.assertTrue(winmem._is_readable(mbi(protect=0x20)))
        self.assertFalse(winmem._is_readable(mbi(state=0x2000, protect=0x04)))
        self.assertFalse(winmem._is_readable(mbi(protect=0x04 | winmem.PAGE_GUARD)))
        self.assertFalse(winmem._is_readable(mbi(protect=winmem.PAGE_NOACCESS)))
        self.assertFalse(winmem._is_readable(mbi(protect=0x10)))  # execute only / not readable

    def test_bcrypt_lib_none_on_non_windows(self):
        with mock.patch.object(crypto, "sys", types.SimpleNamespace(platform="darwin")):
            self.assertIsNone(crypto._bcrypt_lib())


class ExtractAndSaveKeysTest(WinMemTestBase):
    def _win_sys(self):
        return types.SimpleNamespace(platform="win32")

    def test_rejects_non_windows(self):
        with mock.patch.object(winmem, "sys", types.SimpleNamespace(platform="darwin")):
            with self.assertRaises(CaptureError) as ctx:
                winmem.extract_and_save_keys(self.acct, pids=[1])
            self.assertIn("Windows", str(ctx.exception))

    def test_no_pids(self):
        with mock.patch.object(winmem, "sys", self._win_sys()):
            with mock.patch.object(winmem, "find_wechat_pids", return_value=[]):
                with self.assertRaises(CaptureError) as ctx:
                    winmem.extract_and_save_keys(self.acct)
                self.assertIn("未检测到", str(ctx.exception))

    def test_no_candidates(self):
        with mock.patch.object(winmem, "sys", self._win_sys()):
            with mock.patch.object(winmem, "scan_process", return_value=winmem.CandidateKeys()):
                with self.assertRaises(CaptureError) as ctx:
                    winmem.extract_and_save_keys(self.acct, pids=[10])
                self.assertIn("未在微信进程内存中找到", str(ctx.exception))

    def test_scan_errors_are_skipped(self):
        with mock.patch.object(winmem, "sys", self._win_sys()):
            with mock.patch.object(winmem, "scan_process", side_effect=CaptureError("拒绝访问")):
                logs = []
                with self.assertRaises(CaptureError) as ctx:
                    winmem.extract_and_save_keys(self.acct, pids=[10], log=logs.append)
                self.assertIn("未在微信进程内存中找到", str(ctx.exception))
                self.assertTrue(any("扫描失败" in line for line in logs))

    def test_success_saves_keys_without_leaking(self):
        cand = winmem.CandidateKeys(
            by_salt={self.sns_salt.hex(): self.sns_key},
            raw_keys={self.contact_key},
        )
        logs = []
        with mock.patch.object(winmem, "sys", self._win_sys()):
            with mock.patch.object(winmem, "scan_process", return_value=cand) as scan:
                result = winmem.extract_and_save_keys(self.acct, pids=[555], log=logs.append)
        scan.assert_called_once()
        self.assertEqual(scan.call_args.kwargs["stop_salts"], {self.sns_salt.hex(), self.contact_salt.hex()})
        self.assertEqual(result["verified"], 2)
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["databases"], sorted([self.rel_by_name["sns.db"], self.rel_by_name["contact.db"]]))

        cfg = keys.load_config()
        self.assertEqual(cfg["wxid"], self.acct.wxid)
        self.assertEqual(cfg["keys"][self.rel_by_name["sns.db"]]["enc_key"], self.sns_key.hex())
        self.assertEqual(cfg["keys"][self.rel_by_name["contact.db"]]["enc_key"], self.contact_key.hex())
        joined = "\n".join(logs) + repr(result)
        for secret in (self.sns_key.hex(), self.contact_key.hex()):
            self.assertNotIn(secret, joined)

    def test_partial_keys_still_saved(self):
        cand = winmem.CandidateKeys(by_salt={self.sns_salt.hex(): self.sns_key})
        with mock.patch.object(winmem, "sys", self._win_sys()):
            with mock.patch.object(winmem, "scan_process", return_value=cand):
                result = winmem.extract_and_save_keys(self.acct, pids=[555])
        self.assertEqual(result["verified"], 1)
        self.assertEqual(result["total"], 2)

    def test_multiple_pids_merged_stops_early(self):
        first = winmem.CandidateKeys(by_salt={self.sns_salt.hex(): self.sns_key})
        second = winmem.CandidateKeys(raw_keys={self.contact_key})
        with mock.patch.object(winmem, "sys", self._win_sys()):
            with mock.patch.object(winmem, "scan_process", side_effect=[first, second]) as scan:
                result = winmem.extract_and_save_keys(self.acct, pids=[1, 2])
        self.assertEqual(scan.call_count, 2)
        self.assertEqual(result["verified"], 2)

    def test_stops_after_all_salts_found(self):
        cand = winmem.CandidateKeys(
            by_salt={self.sns_salt.hex(): self.sns_key, self.contact_salt.hex(): self.contact_key}
        )
        with mock.patch.object(winmem, "sys", self._win_sys()):
            with mock.patch.object(winmem, "scan_process", return_value=cand) as scan:
                winmem.extract_and_save_keys(self.acct, pids=[1, 2])
        self.assertEqual(scan.call_count, 1)


if __name__ == "__main__":
    unittest.main()
