import os
import tempfile
import unittest
from pathlib import Path

from _fixtures import (
    WXID,
    EnvPatcher,
    build_contact_sqlite,
    build_sns_sqlite,
    encrypt_sqlite_file,
    make_fake_container,
    make_sns_xml,
)
from wechat_moments import crypto, keys, paths, workflow
from wechat_moments.errors import KeyMissingError, NoPostsError, WeChatMomentsError

T0 = 1_700_000_000
FRIEND = "wxid_friend01"


class WorkflowTestBase(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)
        self.container, self.acct_root = make_fake_container(self.tmp)
        self.config_dir = self.tmp / "config"
        self.data_dir = self.tmp / "data"
        self.env = EnvPatcher(
            {
                "WECHAT_MOMENTS_CONTAINER": self.container,
                "WECHAT_MOMENTS_CONFIG_DIR": self.config_dir,
                "WECHAT_MOMENTS_DATA_DIR": self.data_dir,
                "WECHAT_MOMENTS_SHADOW_DIR": self.tmp / "shadow",
            }
        )
        self.env.__enter__()
        self.acct = paths.account_from_root(self.acct_root, self.container)
        self.master = os.urandom(32)
        self._install_dbs(own=True)

    def tearDown(self):
        self.env.__exit__(None, None, None)
        self._td.cleanup()

    def _install_dbs(self, own: bool = True):
        self.sns_salt = os.urandom(16)
        self.contact_salt = os.urandom(16)
        self.sns_key = crypto.derive_enc_key(self.master, self.sns_salt)
        self.contact_key = crypto.derive_enc_key(self.master, self.contact_salt)
        own_xml = make_sns_xml(
            "t1", WXID, T0, desc="我的第一条 & <朋友圈>", content_type=1, nickname="我的昵称"
        )
        friend_xml = make_sns_xml("t2", FRIEND, T0 + 1800, desc="好友的动态", content_type=2, nickname="好友")
        rows = [("t2", FRIEND, friend_xml)]
        if own:
            rows.insert(0, ("t1", WXID, own_xml))
        comments = [
            ("t1", T0 + 60, 1, FRIEND, "好友", "", "", "", 0),
            ("t1", T0 + 70, 2, FRIEND, "好友", WXID, "我", "真棒", 0),
        ]
        sns_plain = self.tmp / "sns_plain.db"
        build_sns_sqlite(sns_plain, rows, comments=comments)
        encrypt_sqlite_file(sns_plain, self.acct.sns_db, self.sns_key, self.sns_salt)

        contact_plain = self.tmp / "contact_plain.db"
        build_contact_sqlite(
            contact_plain,
            [(WXID, "我自己", "我的昵称"), (FRIEND, "好友备注", "好友昵称")],
        )
        encrypt_sqlite_file(contact_plain, self.acct.contact_db, self.contact_key, self.contact_salt)

    def import_master(self):
        return keys.import_keys(self.acct, passphrase=self.master.hex())


class KeyStateTest(WorkflowTestBase):
    def test_missing_then_verified_then_invalid_then_no_db(self):
        state = workflow.sns_key_state(self.acct)
        self.assertEqual(state["state"], "missing")

        self.import_master()
        state = workflow.sns_key_state(self.acct)
        self.assertEqual(state["state"], "verified")
        self.assertEqual(state["detail"], "密钥已就绪")

        # 同一盐但页面内容被篡改 → invalid
        self.acct.sns_db.write_bytes(self.sns_salt + b"\x00" * (crypto.PAGE_SIZE - 16))
        state = workflow.sns_key_state(self.acct)
        self.assertEqual(state["state"], "invalid")

        self.acct.sns_db.unlink()
        state = workflow.sns_key_state(self.acct)
        self.assertEqual(state["state"], "no_db")

    def test_sns_key_state_detail_has_no_key_material(self):
        self.import_master()
        self.acct.sns_db.write_bytes(self.sns_salt + b"\x00" * (crypto.PAGE_SIZE - 16))
        text = str(workflow.sns_key_state(self.acct))
        self.assertNotIn(self.sns_key.hex(), text)
        self.assertNotIn(self.master.hex(), text)


class ExportSummaryTest(WorkflowTestBase):
    def test_none_before_export(self):
        self.assertIsNone(workflow.export_summary(self.acct))

    def test_summary_after_scan(self):
        self.import_master()
        summary = workflow.scan_account(self.acct, include_media=False, fetch_missing=False)
        exp = workflow.export_summary(self.acct)
        self.assertIsNotNone(exp)
        self.assertEqual(exp["posts"], summary["posts"])
        self.assertEqual(exp["display_name"], "我自己")
        self.assertTrue(Path(exp["index_html"]).is_file())
        self.assertEqual(Path(exp["out_dir"]), workflow.default_out_dir(self.acct))
        self.assertTrue(exp["generated_at"])
        self.assertEqual(exp["recovered_deleted_posts"], 0)

    def test_account_status(self):
        self.import_master()
        status = workflow.account_status(self.acct)
        self.assertEqual(status["wxid"], WXID)
        self.assertTrue(status["sns_db"])
        self.assertEqual(status["key"]["state"], "verified")
        self.assertIsNone(status["export"])
        workflow.scan_account(self.acct, include_media=False, fetch_missing=False)
        status = workflow.account_status(self.acct)
        self.assertEqual(status["export"]["posts"], 1)


class ScanAccountTest(WorkflowTestBase):
    def test_scan_exports_and_returns_summary(self):
        self.import_master()
        logs = []
        summary = workflow.scan_account(
            self.acct, include_media=False, fetch_missing=False, log=logs.append
        )
        self.assertEqual(summary["wxid"], WXID)
        self.assertEqual(summary["me"], WXID)
        self.assertEqual(summary["display_name"], "我自己")
        self.assertEqual(summary["posts"], 1)
        self.assertEqual(summary["own_posts"], 1)
        self.assertEqual(summary["likes_total"], 1)
        self.assertEqual(summary["comments_total"], 1)
        self.assertEqual(summary["recovered_deleted_posts"], 0)
        self.assertEqual(summary["media_written"], 0)
        self.assertEqual(summary["image_key_present"], False)
        self.assertTrue(Path(summary["index_html"]).is_file())
        self.assertTrue(Path(summary["timeline_json"]).is_file())
        self.assertEqual(Path(summary["out_dir"]), workflow.default_out_dir(self.acct))
        self.assertTrue(any("导出完成" in line for line in logs))

        html = Path(summary["index_html"]).read_text(encoding="utf-8")
        self.assertIn("我的第一条", html)

        joined = "\n".join(logs) + repr(summary)
        self.assertNotIn(self.sns_key.hex(), joined)
        self.assertNotIn(self.contact_key.hex(), joined)
        self.assertNotIn(self.master.hex(), joined)

    def test_scan_with_custom_out_dir_and_me(self):
        self.import_master()
        out_dir = self.tmp / "custom_out"
        summary = workflow.scan_account(
            self.acct, me=WXID, out_dir=out_dir, include_media=False, fetch_missing=False
        )
        self.assertEqual(Path(summary["out_dir"]), out_dir)
        self.assertTrue((out_dir / "index.html").is_file())

    def test_scan_no_posts_raises_NoPostsError(self):
        self._install_dbs(own=False)
        self.import_master()
        with self.assertRaises(NoPostsError) as ctx:
            workflow.scan_account(self.acct, include_media=False, fetch_missing=False)
        self.assertIn("我的朋友圈", str(ctx.exception))

    def test_scan_without_key_raises_missing_or_scan_error(self):
        with self.assertRaises(KeyMissingError):
            workflow.scan_account(self.acct, include_media=False, fetch_missing=False)

    def test_default_out_dir_under_data_dir(self):
        out = workflow.default_out_dir(self.acct)
        self.assertEqual(out, self.data_dir / "exports" / WXID)


if __name__ == "__main__":
    unittest.main()
