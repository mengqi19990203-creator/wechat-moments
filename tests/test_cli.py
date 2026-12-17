import io
import json
import os
import sqlite3
import stat
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from _fixtures import (
    WXID,
    EnvPatcher,
    build_contact_sqlite,
    build_sns_sqlite,
    encrypt_sqlite_file,
    frames_for_pages,
    make_fake_container,
    make_image_media_xml,
    make_jpeg,
    make_mp4,
    make_png,
    make_sns_xml,
    make_v2_dat,
    make_video_media_xml,
    split_pages,
    to_reserve80,
    touch,
    wal_header,
)
from wechat_moments import cli, crypto, keys, paths

IMG_KEY = b"0123456789abcdef"
T0 = 1_700_000_000
FRIEND = "wxid_friend01"


def parse_summary(out: str) -> dict:
    idx = out.rfind("\n{\n")
    if idx >= 0:
        return json.loads(out[idx + 1 :])
    return json.loads(out)


class CliTestBase(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)
        self.container, self.acct_root = make_fake_container(self.tmp)
        self.config_dir = self.tmp / "config"
        self.data_dir = self.tmp / "data"
        self.shadow_dir = self.tmp / "shadow"
        self.fake_app = self.tmp / "NoSuchWeChat.app"
        self.env = EnvPatcher(
            {
                "WECHAT_MOMENTS_CONTAINER": self.container,
                "WECHAT_MOMENTS_CONFIG_DIR": self.config_dir,
                "WECHAT_MOMENTS_DATA_DIR": self.data_dir,
                "WECHAT_MOMENTS_SHADOW_DIR": self.shadow_dir,
                "WECHAT_MOMENTS_WECHAT_APP": self.fake_app,
            }
        )
        self.env.__enter__()
        self.acct = paths.account_from_root(self.acct_root, self.container)

        self.jpg = make_jpeg(800, 600, pad=100)
        self.png = make_png(320, 240, pad=40)
        self.mp4 = make_mp4(pad=200)
        self.video_md5 = "abcdef0123456789abcdef0123456789"
        img_dir = self.acct_root / "cache" / "2023-11" / "Sns" / "Img" / "aa"
        vid_dir = self.acct_root / "cache" / "2023-11" / "Sns" / "Video" / "bb"
        img_dir.mkdir(parents=True, exist_ok=True)
        vid_dir.mkdir(parents=True, exist_ok=True)
        p1 = img_dir / "plain"
        p1.write_bytes(self.jpg)
        touch(p1, T0)
        p2 = img_dir / "v2.dat"
        p2.write_bytes(make_v2_dat(self.png, IMG_KEY))
        touch(p2, T0 + 5)
        pv = vid_dir / (self.video_md5 + ".mp4")
        pv.write_bytes(self.mp4)
        touch(pv, T0 + 10)

        self.master = os.urandom(32)
        self.sns_salt = os.urandom(16)
        self.contact_salt = os.urandom(16)
        self.sns_key = crypto.derive_enc_key(self.master, self.sns_salt)
        self.contact_key = crypto.derive_enc_key(self.master, self.contact_salt)

        img_media = make_image_media_xml(
            800, 600, len(self.jpg), url="http://example.invalid/a.jpg", key="cdnkey"
        )
        img_media2 = make_image_media_xml(320, 240, len(self.png), url="http://example.invalid/b.png")
        vid_media = make_video_media_xml(
            1280, 720, len(self.mp4), md5=self.video_md5, duration=12,
            url="http://example.invalid/" + self.video_md5 + ".mp4",
        )
        self.own_xml = make_sns_xml(
            "t1", WXID, T0, desc="我的第一条 & <朋友圈>", content_type=1,
            nickname="我的昵称", media_xml=img_media + img_media2 + vid_media,
        )
        friend_xml = make_sns_xml("t2", FRIEND, T0 + 1800, desc="好友的动态", content_type=2, nickname="好友")
        self.wal_xml = make_sns_xml("t3", WXID, T0 + 3600, desc="只在 WAL 里的朋友圈", content_type=2, nickname="我的昵称")
        comments = [
            ("t1", T0 + 60, 1, FRIEND, "好友", "", "", "", 0),
            ("t1", T0 + 70, 2, FRIEND, "好友", WXID, "我", "真棒 <3", 0),
        ]
        self.base_plain = self.tmp / "sns_base_plain.db"
        self.full_plain = self.tmp / "sns_full_plain.db"
        build_sns_sqlite(self.base_plain, [("t1", WXID, self.own_xml)], comments=comments)
        build_sns_sqlite(
            self.full_plain,
            [("t1", WXID, self.own_xml), ("t2", FRIEND, friend_xml), ("t3", WXID, self.wal_xml)],
            comments=comments,
        )
        encrypt_sqlite_file(self.base_plain, self.acct.sns_db, self.sns_key, self.sns_salt)
        full_pages = split_pages(to_reserve80(self.full_plain.read_bytes()))
        wal = wal_header(salt1=1, salt2=2) + b"".join(
            frames_for_pages(full_pages, self.sns_key, self.sns_salt, layout="nosalt")
        )
        Path(str(self.acct.sns_db) + "-wal").write_bytes(wal)

        contact_plain = self.tmp / "contact_plain.db"
        build_contact_sqlite(
            contact_plain,
            [(WXID, "我自己", "我的昵称"), (FRIEND, "好友备注", "好友昵称")],
        )
        encrypt_sqlite_file(contact_plain, self.acct.contact_db, self.contact_key, self.contact_salt)

    def tearDown(self):
        self.env.__exit__(None, None, None)
        self._td.cleanup()

    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("sys.stdin", io.StringIO("")):
            with redirect_stdout(out), redirect_stderr(err):
                rc = cli.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def import_passphrase(self):
        rc, out, err = self.run_cli(["import-keys", "--passphrase", self.master.hex()])
        self.assertEqual(rc, 0, err)
        return out

    def write_wxkey_style_file(self) -> Path:
        kf = self.tmp / "wxkey_config.json"
        kf.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "wxid": WXID,
                    "keys": {
                        self.sns_salt.hex(): self.sns_key.hex(),
                        self.contact_salt.hex(): self.contact_key.hex(),
                    },
                    "image_key": IMG_KEY.decode(),
                    "image_xor_key": "0x88",
                }
            ),
            encoding="utf-8",
        )
        return kf


class DoctorTest(CliTestBase):
    def test_doctor_json_missing_key(self):
        rc, out, err = self.run_cli(["doctor", "--json"])
        self.assertEqual(rc, 1)
        data = json.loads(out)
        self.assertFalse(data["ok"])
        self.assertFalse(data["wechat_app_exists"])
        self.assertFalse(data["config_exists"])
        self.assertFalse(data["image_key"])
        self.assertEqual(len(data["accounts"]), 1)
        acct = data["accounts"][0]
        self.assertEqual(acct["wxid"], WXID)
        self.assertTrue(acct["sns_db"])
        self.assertEqual(acct["sns_key"], "missing")
        self.assertEqual(acct["sns_cache_images"], 2)
        self.assertEqual(acct["sns_cache_videos"], 1)
        self.assertIn("sns_key_detail", acct)
        self.assertEqual(err, "")

    def test_doctor_human_output(self):
        rc, out, _err = self.run_cli(["doctor"])
        self.assertEqual(rc, 1)
        self.assertIn("环境检查", out)
        self.assertIn("缺少密钥", out)
        self.assertIn("尚未就绪", out)

    def test_doctor_after_import(self):
        self.import_passphrase()
        rc, out, _err = self.run_cli(["doctor", "--json"])
        self.assertEqual(rc, 0)
        data = json.loads(out)
        self.assertTrue(data["ok"])
        self.assertTrue(data["config_exists"])
        self.assertEqual(data["config_keys"], 2)
        self.assertEqual(data["accounts"][0]["sns_key"], "verified")
        raw = (self.config_dir / "keys.json").read_text(encoding="utf-8")
        self.assertNotIn(self.master.hex(), out + raw)
        # 派生的 enc_key 存在 0600 配置里供解密使用，但不会出现在 doctor 输出中
        self.assertNotIn(self.sns_key.hex(), out)
        rc2, out2, _ = self.run_cli(["doctor"])
        self.assertEqual(rc2, 0)
        self.assertIn("就绪", out2)


class ImportKeysCliTest(CliTestBase):
    def test_import_passphrase_and_permissions(self):
        out = self.import_passphrase()
        self.assertIn("2/2", out)
        cfg_path = self.config_dir / "keys.json"
        self.assertTrue(cfg_path.exists())
        self.assertEqual(stat.S_IMODE(cfg_path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.config_dir.stat().st_mode), 0o700)
        cfg = keys.load_config()
        self.assertEqual(cfg["wxid"], WXID)
        self.assertEqual(cfg["keys"]["sns/sns.db"]["enc_key"], self.sns_key.hex())
        self.assertNotIn(self.master.hex(), out)

    def test_import_via_env_passphrase(self):
        with EnvPatcher({"WECHAT_MOMENTS_PASSPHRASE": self.master.hex()}):
            rc, out, err = self.run_cli(["import-keys"])
        self.assertEqual(rc, 0, err)
        self.assertIn("2/2", out)

    def test_import_keys_file_wxkey_style_with_image_key(self):
        kf = self.write_wxkey_style_file()
        rc, out, _err = self.run_cli(["import-keys", "--keys-file", str(kf)])
        self.assertEqual(rc, 0)
        self.assertIn("图片密钥", out)
        cfg = keys.load_config()
        self.assertEqual(cfg["image_key"], IMG_KEY.hex())
        self.assertEqual(cfg["image_xor_key"], 0x88)

    def test_import_single_db_key(self):
        rc, out, _err = self.run_cli(
            ["import-keys", "--db", "sns", "--key", self.sns_key.hex(), "--image-key", IMG_KEY.decode()]
        )
        self.assertEqual(rc, 0)
        self.assertIn("1/2", out)
        rc2, out2, _err2 = self.run_cli(["doctor", "--json"])
        self.assertEqual(rc2, 0)
        data = json.loads(out2)
        self.assertTrue(data["ok"])
        self.assertTrue(data["image_key"])

    def test_import_wrong_passphrase(self):
        rc, _out, err = self.run_cli(["import-keys", "--passphrase", (b"\x00" * 32).hex()])
        self.assertEqual(rc, 1)
        self.assertIn("错误:", err)
        self.assertFalse((self.config_dir / "keys.json").exists())

    def test_import_no_source_non_tty(self):
        rc, _out, err = self.run_cli(["import-keys"])
        self.assertEqual(rc, 1)
        self.assertIn("错误:", err)
        self.assertIn("--keys-file", err)

    def test_import_missing_keys_file(self):
        rc, _out, err = self.run_cli(["import-keys", "--keys-file", str(self.tmp / "nope.json")])
        self.assertEqual(rc, 1)
        self.assertIn("错误:", err)


class ScanCliTest(CliTestBase):
    def test_scan_end_to_end(self):
        self.import_passphrase()
        rc, out, err = self.run_cli(["scan", "--json", "--image-key", IMG_KEY.hex()])
        self.assertEqual(rc, 0, err)
        self.assertEqual(err, "")
        summary = parse_summary(out)
        self.assertEqual(summary["wxid"], WXID)
        self.assertEqual(summary["me"], WXID)
        self.assertEqual(summary["display_name"], "我自己")
        self.assertEqual(summary["posts"], 2)
        self.assertEqual(summary["own_posts"], 2)
        self.assertEqual(summary["media_written"], 3)
        self.assertEqual(summary["media_missing_image"], 0)
        self.assertEqual(summary["media_missing_video"], 0)
        self.assertEqual(summary["media_failed"], 0)
        self.assertEqual(summary["media_errors"], [])

        out_dir = self.data_dir / "exports" / WXID
        self.assertEqual(summary["out_dir"], str(out_dir))
        tl_path = out_dir / "timeline.json"
        html_path = out_dir / "index.html"
        self.assertEqual(summary["timeline_json"], str(tl_path))
        self.assertEqual(summary["index_html"], str(html_path))
        self.assertTrue(tl_path.exists() and html_path.exists())
        tl = json.loads(tl_path.read_text(encoding="utf-8"))
        self.assertEqual([p["tid"] for p in tl["posts"]], ["t1", "t3"])
        t1 = tl["posts"][0]
        self.assertEqual(t1["content_desc"], "我的第一条 & <朋友圈>")
        self.assertEqual(t1["comments_count"], 1)
        self.assertEqual(t1["likes_count"], 1)
        talks = [c for c in t1["comments"] if c["type"] == 2]
        self.assertEqual(len(talks), 1)
        self.assertEqual(talks[0]["from_display"], "好友备注")
        self.assertEqual(talks[0]["content"], "真棒 <3")
        self.assertEqual(talks[0]["to_display"], "我自己")
        self.assertTrue(all(m["file"] for m in t1["media_files"]))
        self.assertNotIn("cdnkey", tl_path.read_text(encoding="utf-8"))
        html = html_path.read_text(encoding="utf-8")
        self.assertIn("我的第一条 &amp; &lt;朋友圈&gt;", html)
        self.assertIn("只在 WAL 里的朋友圈", html)
        self.assertNotIn("好友的动态", html)

        # 解密后的数据库：含 WAL 行，权限 0600
        dec_dir = self.data_dir / "decrypted" / WXID
        dec_sns = dec_dir / "sns.db"
        dec_contact = dec_dir / "contact.db"
        self.assertTrue(dec_sns.exists() and dec_contact.exists())
        self.assertEqual(stat.S_IMODE(dec_sns.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(dec_contact.stat().st_mode), 0o600)
        conn = sqlite3.connect(f"file:{dec_sns}?mode=ro", uri=True)
        tids = sorted(r[0] for r in conn.execute("SELECT tid FROM SnsTimeLine"))
        conn.close()
        self.assertEqual(tids, ["t1", "t2", "t3"])
        # 临时目录已清理
        tmp_dir = self.data_dir / "tmp"
        self.assertEqual(list(tmp_dir.iterdir()), [])
        # WAL 提示输出在人类可读行里
        self.assertIn("回放 WAL", out)

    def test_scan_default_human_output(self):
        self.import_passphrase()
        rc, out, err = self.run_cli(["scan"])
        self.assertEqual(rc, 0, err)
        self.assertIn("导出完成: 2 条朋友圈", out)
        self.assertIn("离线页面:", out)
        self.assertIn("媒体: 写入 2 个（匹配图片 1 / 视频 1，CDN 下载 0（失败 0），未缓存 图片 1 / 视频 0", out)
        self.assertIn("V2", out)  # 无 image_key 提示被跳过的 V2 缓存
        # 没有图片密钥：明文图片和视频仍会写入，V2 那张跳过
        out_dir = self.data_dir / "exports" / WXID
        tl = json.loads((out_dir / "timeline.json").read_text(encoding="utf-8"))
        mfs = tl["posts"][0]["media_files"]
        self.assertEqual([bool(m["file"]) for m in mfs], [True, False, True])

    def test_scan_with_image_key_flag(self):
        self.import_passphrase()
        rc, out, _err = self.run_cli(["scan", "--json", "--image-key", IMG_KEY.hex().upper()])
        self.assertEqual(rc, 0)
        s = parse_summary(out)
        self.assertEqual(s["media_written"], 3)

    def test_scan_uses_keys_file_image_key(self):
        kf = self.write_wxkey_style_file()
        rc, _out, err = self.run_cli(["import-keys", "--keys-file", str(kf)])
        self.assertEqual(rc, 0, err)
        rc, out, _err = self.run_cli(["scan", "--json"])
        self.assertEqual(rc, 0)
        s = parse_summary(out)
        self.assertEqual(s["media_written"], 3)
        tl = json.loads(Path(s["timeline_json"]).read_text(encoding="utf-8"))
        files = [m["file"] for m in tl["posts"][0]["media_files"]]
        for rel in files:
            fp = Path(s["out_dir"]) / rel
            self.assertTrue(fp.exists())
            self.assertEqual(stat.S_IMODE(fp.stat().st_mode), 0o600)
        self.assertEqual((Path(s["out_dir"]) / files[1]).read_bytes(), self.png)

    def test_scan_all_and_no_media_and_custom_out(self):
        self.import_passphrase()
        out_dir = self.tmp / "custom_out"
        rc, out, _err = self.run_cli(["scan", "--all", "--no-media", "--out", str(out_dir), "--json"])
        self.assertEqual(rc, 0)
        s = parse_summary(out)
        self.assertEqual(s["posts"], 3)
        self.assertEqual(s["own_posts"], 2)
        self.assertEqual(s["media_written"], 0)
        self.assertFalse((out_dir / "media").exists())
        html = (out_dir / "index.html").read_text(encoding="utf-8")
        self.assertIn("好友的动态", html)
        self.assertIn('<div class="author">好友备注</div>', html)
        tl = json.loads((out_dir / "timeline.json").read_text(encoding="utf-8"))
        self.assertEqual([p["tid"] for p in tl["posts"]], ["t1", "t2", "t3"])

    def test_scan_zero_own_posts_exit_2(self):
        # 只有好友动态、没有本人动态
        zero_plain = self.tmp / "zero.db"
        build_sns_sqlite(
            zero_plain,
            [("t2", FRIEND, make_sns_xml("t2", FRIEND, T0, desc="好友", content_type=2, nickname="好友"))],
        )
        encrypt_sqlite_file(zero_plain, self.acct.sns_db, self.sns_key, self.sns_salt)
        Path(str(self.acct.sns_db) + "-wal").unlink()
        self.import_passphrase()
        rc, out, err = self.run_cli(["scan"])
        self.assertEqual(rc, 2)
        self.assertIn("我的朋友圈", out)
        self.assertIn("滚动", out)
        self.assertIn("python3 -m wechat_moments scan", out)
        self.assertEqual(err, "")
        self.assertFalse((self.data_dir / "exports" / WXID).exists())

    def test_scan_wrong_key_exit_1(self):
        self.import_passphrase()
        # 同 salt 但换 key 重加密 → page-1 HMAC 失败
        encrypt_sqlite_file(self.base_plain, self.acct.sns_db, os.urandom(32), self.sns_salt)
        rc, _out, err = self.run_cli(["scan"])
        self.assertEqual(rc, 1)
        self.assertIn("错误:", err)
        self.assertIn("密钥校验失败", err)

    def test_scan_missing_key_exit_1(self):
        rc, _out, err = self.run_cli(["scan"])
        self.assertEqual(rc, 1)
        self.assertIn("错误:", err)
        self.assertIn("密钥", err)

    def test_scan_without_contact_key_warns_and_continues(self):
        rc, out, err = self.run_cli(["import-keys", "--db", "sns", "--key", self.sns_key.hex()])
        self.assertEqual(rc, 0, err)
        rc, out, err = self.run_cli(["scan", "--json"])
        self.assertEqual(rc, 0, err)
        self.assertIn("contact.db", out)
        s = parse_summary(out)
        self.assertEqual(s["posts"], 2)

    def test_scan_invalid_image_key_flag(self):
        self.import_passphrase()
        rc, _out, err = self.run_cli(["scan", "--image-key", "bad"])
        self.assertEqual(rc, 1)
        self.assertIn("错误:", err)


class CaptureCliTest(CliTestBase):
    def test_capture_missing_app_fails_safely(self):
        rc, out, err = self.run_cli(["capture", "--yes"])
        self.assertEqual(rc, 1)
        self.assertIn("错误:", err)
        self.assertFalse(self.shadow_dir.exists())
        self.assertFalse((self.config_dir / "keys.json").exists())

    def test_help_without_command(self):
        rc, out, _err = self.run_cli([])
        self.assertEqual(rc, 0)
        self.assertIn("doctor", out)
        self.assertIn("scan", out)


if __name__ == "__main__":
    unittest.main()
