import os
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from _fixtures import EnvPatcher

from wechat_moments import paths
from wechat_moments.errors import AccountNotFoundError


def win_sys():
    return mock.patch.object(paths, "sys", types.SimpleNamespace(platform="win32"))


def mac_sys():
    return mock.patch.object(paths, "sys", types.SimpleNamespace(platform="darwin"))


class PlatformHelpersTest(unittest.TestCase):
    def test_is_windows(self):
        with win_sys():
            self.assertTrue(paths.is_windows())
        with mac_sys():
            self.assertFalse(paths.is_windows())

    def test_windows_process_pids_parsing(self):
        csv_out = (
            '"Weixin.exe","1234","Console","1","100,000 K"\r\n'
            '"WeChat.exe","4321","Console","1","50 K"\r\n'
            '"explorer.exe","77","Console","1","10 K"\r\n'
        )
        proc = types.SimpleNamespace(stdout=csv_out, returncode=0)
        # paths._windows_process_pids 内部 import subprocess，直接 patch subprocess.run
        import subprocess as real_subprocess

        with mock.patch.object(real_subprocess, "run", return_value=proc) as run:
            pids = paths._windows_process_pids({"weixin.exe", "wechat.exe"})
        self.assertEqual(pids, [1234, 4321])
        self.assertEqual(run.call_args[0][0][0], "tasklist")

    def test_windows_process_pids_error_returns_empty(self):
        import subprocess as real_subprocess

        with mock.patch.object(real_subprocess, "run", side_effect=OSError("no tasklist")):
            self.assertEqual(paths._windows_process_pids({"weixin.exe"}), [])


class WindowsPathsTest(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)

    def tearDown(self):
        self._td.cleanup()

    def test_wechat_app_path_prefers_existing_exe(self):
        pf = self.tmp / "PF"
        pfx = self.tmp / "PFX"
        exe = pf / "Tencent" / "WeChat" / "WeChat.exe"
        exe.parent.mkdir(parents=True)
        exe.write_bytes(b"MZ")
        env = {
            "ProgramFiles": str(pf),
            "ProgramFiles(x86)": str(pfx),
            "WECHAT_MOMENTS_WECHAT_APP": "",
        }
        with mock.patch.dict(os.environ, env, clear=False), win_sys():
            self.assertEqual(paths.wechat_app_path(), exe)

    def test_wechat_app_path_default_candidate_when_missing(self):
        pf = self.tmp / "PF"
        pfx = self.tmp / "PFX"
        env = {
            "ProgramFiles": str(pf),
            "ProgramFiles(x86)": str(pfx),
            "WECHAT_MOMENTS_WECHAT_APP": "",
        }
        with mock.patch.dict(os.environ, env, clear=False), win_sys():
            self.assertEqual(
                paths.wechat_app_path(), pf / "Tencent" / "Weixin" / "Weixin.exe"
            )

    def test_wechat_app_path_env_override(self):
        custom = self.tmp / "CustomWeChat.app"
        with mock.patch.dict(os.environ, {"WECHAT_MOMENTS_WECHAT_APP": str(custom)}, clear=False):
            self.assertEqual(paths.wechat_app_path(), custom)

    def test_container_and_xwechat_files_defaults_on_windows(self):
        env = {
            "HOME": str(self.tmp),
            "WECHAT_MOMENTS_CONTAINER": "",
            "WECHAT_MOMENTS_XWECHAT_FILES": "",
        }
        with mock.patch.dict(os.environ, env, clear=False), win_sys():
            self.assertEqual(paths.container_data_dir(), self.tmp)
            self.assertEqual(
                paths.wechat_files_dir(), self.tmp / "Documents" / "xwechat_files"
            )

    def test_xwechat_files_env_override(self):
        custom = self.tmp / "custom_files"
        env = {"WECHAT_MOMENTS_CONTAINER": "", "WECHAT_MOMENTS_XWECHAT_FILES": str(custom)}
        with mock.patch.dict(os.environ, env, clear=False), mac_sys():
            self.assertEqual(paths.wechat_files_dir(), custom)

    def test_config_and_data_dir_on_windows(self):
        roaming = self.tmp / "Roaming"
        local = self.tmp / "Local"
        env = {
            "APPDATA": str(roaming),
            "LOCALAPPDATA": str(local),
            "WECHAT_MOMENTS_CONFIG_DIR": "",
            "WECHAT_MOMENTS_DATA_DIR": "",
        }
        with mock.patch.dict(os.environ, env, clear=False), win_sys():
            self.assertEqual(paths.config_dir(), roaming / "wechat-moments")
            self.assertEqual(paths.data_dir(), local / "wechat-moments")
            self.assertEqual(paths.keys_path(), roaming / "wechat-moments" / "keys.json")


class DiscoveryOverrideTest(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)
        self.base = self.tmp / "custom_xwechat"
        self.acct_root = self.base / "wxid_testme01_abcd"
        (self.acct_root / "db_storage" / "sns").mkdir(parents=True)
        (self.acct_root / "db_storage" / "contact").mkdir(parents=True)
        (self.acct_root / "db_storage" / "sns" / "sns.db").write_bytes(b"x")
        (self.base / "all_users" / "login" / "wxid_testme01").mkdir(parents=True)

    def tearDown(self):
        self._td.cleanup()

    def test_discover_accounts_with_xwechat_files_override(self):
        env = {
            "WECHAT_MOMENTS_CONTAINER": "",
            "WECHAT_MOMENTS_XWECHAT_FILES": str(self.base),
        }
        with EnvPatcher(env):
            accounts = paths.discover_accounts()
            self.assertEqual(len(accounts), 1)
            self.assertEqual(accounts[0].root, self.acct_root)
            self.assertEqual(accounts[0].wxid, "wxid_testme01")
            self.assertEqual(paths.login_wxids(), {"wxid_testme01"})
            resolved = paths.resolve_account()
            self.assertEqual(resolved.root, self.acct_root)

    def test_resolve_account_by_path_and_wxid(self):
        with mac_sys():
            by_dir = paths.resolve_account(str(self.acct_root), container=self.tmp / "container")
            self.assertEqual(by_dir.root, self.acct_root)
            self.assertEqual(by_dir.wxid, "wxid_testme01")
            by_base = paths.resolve_account(str(self.base), container=self.tmp / "container")
            self.assertEqual(by_base.root, self.acct_root)
            by_sub = paths.resolve_account(str(self.acct_root / "db_storage"), container=self.tmp / "container")
            self.assertEqual(by_sub.root, self.acct_root)
            with self.assertRaises(AccountNotFoundError):
                paths.resolve_account(str(self.tmp / "nope"), container=self.tmp / "container")

    def test_sns_cache_roots_month_and_legacy(self):
        cache = self.acct_root / "cache"
        (cache / "2024-05" / "Sns").mkdir(parents=True)
        (cache / "Sns").mkdir(parents=True)
        acct = paths.account_from_root(self.acct_root)
        roots = paths.sns_cache_roots(acct)
        self.assertEqual(roots, sorted({cache / "Sns", cache / "2024-05" / "Sns"}))

    def test_missing_account_error_mentions_lookup_path(self):
        env = {
            "WECHAT_MOMENTS_CONTAINER": "",
            "WECHAT_MOMENTS_XWECHAT_FILES": str(self.tmp / "empty_here"),
        }
        with EnvPatcher(env), mac_sys():
            with self.assertRaises(AccountNotFoundError) as ctx:
                paths.resolve_account()
            self.assertIn("empty_here", str(ctx.exception))
            self.assertIn("桌面版微信", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
