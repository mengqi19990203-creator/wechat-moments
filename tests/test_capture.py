import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from _fixtures import EnvPatcher
from wechat_moments import capture, paths
from wechat_moments.errors import CaptureError


class ShadowDirTest(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)
        self.addCleanup(self._td.cleanup)

    def test_default_shadow_dir_outside_library(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("WECHAT_MOMENTS_SHADOW_DIR", None)
            os.environ.pop("WECHAT_MOMENTS_DATA_DIR", None)
            sd = paths.shadow_support_dir()
        self.assertEqual(sd, Path.home() / ".local" / "share" / "wechat-moments" / "shadow")
        library = Path.home() / "Library"
        self.assertNotIn(library, sd.parents)
        self.assertNotIn(" ", str(sd))

    def test_validate_rejects_shadow_dir_under_library(self):
        bad = Path.home() / "Library" / "Application Support" / "wechat-moments-test-should-not-exist"
        with self.assertRaises(CaptureError) as cm:
            capture._validate_shadow_support_dir(bad)
        self.assertIn("~/Library", str(cm.exception))
        self.assertFalse(bad.exists())
        ok = self.tmp / "shadow"
        self.assertEqual(capture._validate_shadow_support_dir(ok), ok)

    def test_capture_rejects_library_shadow_dir_before_touching_wechat(self):
        bad = Path.home() / "Library" / "Application Support" / "wechat-moments-test-should-not-exist"
        fake_app = self.tmp / "NoSuchWeChat.app"
        acct = paths.Account(root=self.tmp / "acct", wxid="wxid_test")
        with EnvPatcher(
            {
                "WECHAT_MOMENTS_SHADOW_DIR": bad,
                "WECHAT_MOMENTS_WECHAT_APP": fake_app,
            }
        ):
            with self.assertRaises(CaptureError) as cm:
                capture.capture_keys(acct, assume_yes=True, log=lambda _m: None)
        self.assertIn("影子目录", str(cm.exception))
        self.assertFalse(bad.exists())

    def test_prepare_shadow_home_clones_and_links_documents(self):
        real = self.tmp / "real_container"
        (real / "Library" / "Caches").mkdir(parents=True)
        (real / "Library" / "Caches" / "big.bin").write_bytes(b"x")
        acct = real / "Documents" / "xwechat_files" / "wxid_a_abcd"
        (acct / "db_storage" / "sns").mkdir(parents=True)
        (acct / "db_storage" / "sns" / "sns.db").write_bytes(b"db")
        (acct / "cache").mkdir()
        (acct / "cache" / "c.bin").write_bytes(b"c")
        (acct / "config").mkdir()
        (acct / "config" / "c.dat").write_bytes(b"cfg")
        group = self.tmp / "group"
        (group / "sub").mkdir(parents=True)
        (group / "sub" / "g.dat").write_bytes(b"g")
        shadow = self.tmp / "shadow"
        with EnvPatcher({"WECHAT_MOMENTS_SHADOW_DIR": shadow}):
            home = capture.prepare_shadow_home(
                real_container=real, real_group=group, log=lambda _m: None
            )
        self.assertEqual(home, shadow / "WeChat-shadow-home")
        data = home / "Library" / "Containers" / "com.tencent.xinWeChat" / "Data"
        docs = data / "Documents"
        self.assertTrue(
            (docs / "xwechat_files" / "wxid_a_abcd" / "db_storage" / "sns" / "sns.db").is_file()
        )
        self.assertTrue((docs / "xwechat_files" / "wxid_a_abcd" / "config" / "c.dat").is_file())
        self.assertFalse((docs / "xwechat_files" / "wxid_a_abcd" / "cache").exists())
        self.assertFalse((data / "Library" / "Caches").exists())
        link = home / "Documents"
        self.assertTrue(link.is_symlink())
        self.assertEqual(link.resolve(), docs.resolve())
        self.assertTrue(
            (link / "xwechat_files" / "wxid_a_abcd" / "db_storage" / "sns" / "sns.db").is_file()
        )
        self.assertTrue(
            (
                home
                / "Library"
                / "Group Containers"
                / "5A4RE8SF68.com.tencent.xinWeChat"
                / "sub"
                / "g.dat"
            ).is_file()
        )


if __name__ == "__main__":
    unittest.main()


class ProbeScriptPathTest(unittest.TestCase):
    def test_source_probe_exists(self):
        self.assertTrue(capture.PROBE_SCRIPT.is_file())
        self.assertEqual(capture.PROBE_SCRIPT.name, "pbkdf_probe.py")

    def test_frozen_app_resources_fallback(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            res = root / "Contents" / "Resources" / "wechat_moments"
            res.mkdir(parents=True)
            probe = res / "pbkdf_probe.py"
            probe.write_text("# probe\n", encoding="utf-8")
            frameworks = root / "Contents" / "Frameworks"
            with mock.patch.object(capture, "__file__", str(frameworks / "wechat_moments" / "capture.pyc")), \
                 mock.patch.object(capture.sys, "_MEIPASS", str(frameworks), create=True), \
                 mock.patch.object(capture.sys, "frozen", True, create=True):
                found = capture._probe_script_path()
            self.assertEqual(found.resolve(), probe.resolve())

    def test_missing_probe_returns_package_default(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            frameworks = root / "Contents" / "Frameworks"
            with mock.patch.object(capture, "__file__", str(frameworks / "wechat_moments" / "capture.pyc")), \
                 mock.patch.object(capture.sys, "_MEIPASS", str(frameworks), create=True), \
                 mock.patch.object(capture.sys, "frozen", True, create=True):
                found = capture._probe_script_path()
            self.assertEqual(found.resolve(), (frameworks / "wechat_moments" / "pbkdf_probe.py").resolve())
