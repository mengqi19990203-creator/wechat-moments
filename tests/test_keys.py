import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from _fixtures import (
    EnvPatcher,
    WXID,
    build_contact_sqlite,
    build_sns_sqlite,
    encrypt_sqlite_file,
    make_fake_container,
    make_sns_xml,
)
from wechat_moments import crypto, keys, paths
from wechat_moments.errors import ConfigError, KeyMissingError, KeyVerifyError


class KeysHelpersTest(unittest.TestCase):
    def test_parse_hex_bytes(self):
        self.assertEqual(keys.parse_hex_bytes("00ff"), b"\x00\xff")
        self.assertEqual(keys.parse_hex_bytes("0x00FF"), b"\x00\xff")
        for bad in ("", "zz", "abc"):
            with self.assertRaises(ConfigError):
                keys.parse_hex_bytes(bad)

    def test_parse_passphrase(self):
        self.assertEqual(keys.parse_passphrase("ab" * 32), b"\xab" * 32)
        self.assertEqual(keys.parse_passphrase("0x" + "cd" * 32), b"\xcd" * 32)
        self.assertEqual(keys.parse_passphrase("hello"), b"hello")
        self.assertEqual(len(keys.parse_passphrase("ab" * 16)), 16)

    def test_normalize_image_key(self):
        self.assertEqual(keys.normalize_image_key("0123456789abcdef"), b"0123456789abcdef".hex())
        self.assertEqual(keys.normalize_image_key("ABCDEF" * 5 + "AB"), "abcdef" * 5 + "ab")
        self.assertEqual(keys.normalize_image_key(b"0123456789abcdef"), b"0123456789abcdef".hex())
        self.assertIsNone(keys.normalize_image_key(None))
        self.assertIsNone(keys.normalize_image_key("short"))
        self.assertIsNone(keys.normalize_image_key("not-a-key"))
        self.assertIsNone(keys.normalize_image_key(123))

    def test_image_key_bytes(self):
        cfg = {"image_key": "0123456789abcdef"}
        self.assertEqual(keys.image_key_bytes(cfg), b"0123456789abcdef")
        self.assertIsNone(keys.image_key_bytes({"image_key": None}))

    def test_normalize_xor_key(self):
        self.assertEqual(keys.normalize_xor_key(0x88), 0x88)
        self.assertEqual(keys.normalize_xor_key("0x88"), 0x88)
        self.assertEqual(keys.normalize_xor_key("136"), 136)
        self.assertEqual(keys.normalize_xor_key(0x1FF), 0xFF)
        self.assertIsNone(keys.normalize_xor_key(None))
        self.assertIsNone(keys.normalize_xor_key(True))
        self.assertIsNone(keys.normalize_xor_key("abc"))


class ConfigIoTest(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)

    def tearDown(self):
        self._td.cleanup()

    def test_save_load_roundtrip_and_permissions(self):
        cfg_path = self.tmp / "cfgdir" / "keys.json"
        cfg = keys.empty_config()
        cfg["wxid"] = "wxid_abc"
        cfg["keys"]["sns/sns.db"] = {"salt_hex": "AB" * 16, "enc_key": "CD" * 32}
        cfg["keys"]["bad"] = "ignored"
        cfg["image_key"] = "0123456789abcdef"
        cfg["image_xor_key"] = 0x88
        saved = keys.save_config(cfg, cfg_path)
        self.assertEqual(saved, cfg_path)
        self.assertEqual(stat.S_IMODE(cfg_path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(cfg_path.parent.stat().st_mode), 0o700)
        loaded = keys.load_config(cfg_path)
        self.assertEqual(loaded["wxid"], "wxid_abc")
        self.assertEqual(loaded["keys"]["sns/sns.db"]["salt_hex"], "ab" * 16)
        self.assertEqual(loaded["keys"]["sns/sns.db"]["enc_key"], "cd" * 32)
        self.assertNotIn("bad", loaded["keys"])
        self.assertEqual(loaded["image_key"], "0123456789abcdef")
        self.assertEqual(loaded["image_xor_key"], 0x88)
        self.assertIn("updated_at", loaded)

    def test_load_missing_returns_empty(self):
        cfg = keys.load_config(self.tmp / "nope.json")
        self.assertEqual(cfg["keys"], {})
        self.assertIsNone(cfg["wxid"])

    def test_load_invalid_config_raises(self):
        p = self.tmp / "bad.json"
        p.write_text("{not json", encoding="utf-8")
        with self.assertRaises(ConfigError):
            keys.load_config(p)
        p.write_text("[1,2]", encoding="utf-8")
        with self.assertRaises(ConfigError):
            keys.load_config(p)


class DbDiscoveryTest(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)
        self.container, self.acct_root = make_fake_container(self.tmp)
        self.acct = paths.account_from_root(self.acct_root, self.container)
        self.key = os.urandom(32)
        p = self.tmp / "plain_sns.db"
        build_sns_sqlite(p, [("t1", WXID, make_sns_xml("t1", WXID, 1700000000))])
        encrypt_sqlite_file(p, self.acct.sns_db, self.key)
        p2 = self.tmp / "plain_contact.db"
        build_contact_sqlite(p2, [(WXID, "我", "me")])
        self.contact_salt = encrypt_sqlite_file(p2, self.acct.contact_db, self.key)

    def tearDown(self):
        self._td.cleanup()

    def test_list_db_files_filters(self):
        db_storage = self.acct.db_storage
        (db_storage / "sns" / "sns.db-wal").write_bytes(b"\x00" * 4096)
        (db_storage / "sns" / "small.db").write_bytes(b"\x01" * 100)
        (db_storage / "plain.db").write_bytes((self.tmp / "plain_sns.db").read_bytes())
        (db_storage / "sns" / ".factory").mkdir()
        (db_storage / "sns" / ".factory" / "x.db").write_bytes(b"\x02" * 4096)
        rels = [d.rel for d in keys.list_db_files(self.acct)]
        self.assertEqual(rels, ["contact/contact.db", "sns/sns.db"])

    def test_find_db_file(self):
        self.assertEqual(keys.find_db_file(self.acct, "sns").rel, "sns/sns.db")
        self.assertEqual(keys.find_db_file(self.acct, "sns.db").rel, "sns/sns.db")
        self.assertEqual(keys.find_db_file(self.acct, "sns/sns.db").rel, "sns/sns.db")
        self.assertEqual(keys.find_db_file(self.acct, "contact").rel, "contact/contact.db")
        self.assertIsNone(keys.find_db_file(self.acct, "nope"))

    def test_find_db_file_salt(self):
        sns = keys.find_db_file(self.acct, "sns")
        with open(sns.path, "rb") as fh:
            salt = fh.read(16)
        self.assertEqual(sns.salt_hex, salt.hex())

    def test_discover_and_resolve_account(self):
        accts = paths.discover_accounts(self.container)
        self.assertEqual(len(accts), 1)
        self.assertEqual(accts[0].wxid, WXID)
        self.assertEqual(paths.resolve_account(None, self.container).wxid, WXID)
        self.assertEqual(paths.resolve_account(WXID, self.container).wxid, WXID)
        self.assertEqual(paths.resolve_account(str(self.acct_root), self.container).wxid, WXID)
        self.assertEqual(paths.resolve_account("wxid_test", self.container).wxid, WXID)


class KeysFileParsingTest(unittest.TestCase):
    def test_our_config_format(self):
        salt = "ab" * 16
        key = "cd" * 32
        data = {"schema_version": 1, "keys": {"sns/sns.db": {"salt_hex": salt, "enc_key": key}}}
        out = keys.parse_keys_data(data)
        self.assertEqual(out.by_rel["sns/sns.db"], bytes.fromhex(key))
        self.assertEqual(out.by_salt[salt], bytes.fromhex(key))

    def test_wxkey_config_format(self):
        salt = "11" * 16
        key = "22" * 32
        data = {
            "schema_version": 1,
            "wxid": "wxid_x",
            "keys": {salt: key},
            "image_key": "0123456789abcdef",
            "image_xor_key": "0x88",
        }
        out = keys.parse_keys_data(data)
        self.assertEqual(out.by_salt[salt], bytes.fromhex(key))
        self.assertEqual(out.image_key, b"0123456789abcdef".hex())
        self.assertEqual(out.image_xor_key, 0x88)

    def test_all_keys_json_style(self):
        key = "ef" * 32
        out = keys.parse_keys_data({"sns/sns.db": {"enc_key": key}, "contact/contact.db": {"key": key}})
        self.assertEqual(out.by_rel["sns/sns.db"], bytes.fromhex(key))
        self.assertEqual(out.by_rel["contact/contact.db"], bytes.fromhex(key))

    def test_results_list_and_verified_flag(self):
        key = "aa" * 32
        out = keys.parse_keys_data(
            {
                "results": [
                    {"path": "/x/db_storage/sns/sns.db", "key": key, "salt": "33" * 16},
                    {"path": "/x/db_storage/contact/contact.db", "key": "bb" * 32, "verified": False},
                ]
            }
        )
        self.assertEqual(out.by_rel["sns/sns.db"], bytes.fromhex(key))
        self.assertEqual(out.by_salt["33" * 16], bytes.fromhex(key))
        self.assertNotIn("contact/contact.db", out.by_rel)
        self.assertNotIn("contact.db", out.by_rel)

    def test_plain_list_and_bad_json(self):
        key = "44" * 32
        out = keys.parse_keys_data([{"rel": "sns.db", "enc_key": key}])
        self.assertEqual(out.by_rel["sns.db"], bytes.fromhex(key))
        with self.assertRaises(ConfigError):
            keys.parse_keys_data("not json")
        with self.assertRaises(ConfigError):
            keys.parse_keys_data(123)


class ImportFlowTest(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)
        self.container, self.acct_root = make_fake_container(self.tmp)
        self.env = EnvPatcher(
            {
                "WECHAT_MOMENTS_CONTAINER": self.container,
                "WECHAT_MOMENTS_CONFIG_DIR": self.tmp / "config",
                "WECHAT_MOMENTS_DATA_DIR": self.tmp / "data",
            }
        )
        self.env.__enter__()
        self.acct = paths.account_from_root(self.acct_root, self.container)
        self.master = os.urandom(32)
        self.sns_plain = self.tmp / "sns_plain.db"
        self.contact_plain = self.tmp / "contact_plain.db"
        build_sns_sqlite(self.sns_plain, [("t1", WXID, make_sns_xml("t1", WXID, 1700000000))])
        build_contact_sqlite(self.contact_plain, [(WXID, "我", "me")])
        self.sns_salt = encrypt_sqlite_file(
            self.sns_plain, self.acct.sns_db, crypto.derive_enc_key(self.master, b"\x01" * 16), b"\x01" * 16
        )
        self.contact_salt = encrypt_sqlite_file(
            self.contact_plain, self.acct.contact_db, crypto.derive_enc_key(self.master, b"\x02" * 16), b"\x02" * 16
        )

    def tearDown(self):
        self.env.__exit__(None, None, None)
        self._td.cleanup()

    def test_import_with_passphrase(self):
        stats = keys.import_keys(self.acct, passphrase=self.master.hex())
        self.assertEqual(stats.total, 2)
        self.assertEqual(stats.verified, 2)
        self.assertEqual(stats.failed, 0)
        cfg = keys.load_config()
        self.assertEqual(cfg["wxid"], WXID)
        self.assertEqual(cfg["keys"]["sns/sns.db"]["salt_hex"], self.sns_salt.hex())
        self.assertEqual(cfg["keys"]["contact/contact.db"]["salt_hex"], self.contact_salt.hex())
        self.assertNotIn(self.master.hex(), json.dumps(cfg))

    def test_import_wrong_passphrase(self):
        with self.assertRaises(KeyVerifyError):
            keys.import_keys(self.acct, passphrase=(b"\x00" * 32).hex())
        self.assertFalse(paths.keys_path().exists())

    def test_import_single_key(self):
        sns_key = crypto.derive_enc_key(self.master, b"\x01" * 16)
        stats = keys.import_keys(self.acct, single_db="sns", single_key=sns_key.hex())
        self.assertEqual(stats.verified, 1)
        self.assertEqual(stats.missing, 1)
        self.assertEqual(stats.missing_names, ["contact/contact.db"])
        cfg = keys.load_config()
        self.assertIn("sns/sns.db", cfg["keys"])
        self.assertNotIn("contact/contact.db", cfg["keys"])

    def test_import_single_key_requires_db(self):
        with self.assertRaises(ConfigError):
            keys.import_keys(self.acct, single_key="aa" * 32)

    def test_import_no_source(self):
        with self.assertRaises(ConfigError):
            keys.import_keys(self.acct)

    def test_import_keys_file_with_image_key(self):
        kf = self.tmp / "keys.json"
        data = {
            "keys": {
                "sns/sns.db": {
                    "salt_hex": self.sns_salt.hex(),
                    "enc_key": crypto.derive_enc_key(self.master, b"\x01" * 16).hex(),
                }
            },
            "image_key": "0123456789abcdef",
            "image_xor_key": 0x88,
        }
        kf.write_text(json.dumps(data), encoding="utf-8")
        stats = keys.import_keys(self.acct, keys_file=kf)
        self.assertEqual(stats.verified, 1)
        self.assertTrue(stats.image_key)
        cfg = keys.load_config()
        self.assertEqual(cfg["image_key"], b"0123456789abcdef".hex())
        self.assertEqual(cfg["image_xor_key"], 0x88)

    def test_import_keys_file_missing(self):
        with self.assertRaises(ConfigError):
            keys.import_keys(self.acct, keys_file=self.tmp / "nope.json")

    def test_get_key_for_db_ok_and_salt_change(self):
        sns_key = crypto.derive_enc_key(self.master, b"\x01" * 16)
        keys.import_keys(self.acct, single_db="sns", single_key=sns_key.hex())
        cfg = keys.load_config()
        db = keys.find_db_file(self.acct, "sns")
        self.assertEqual(keys.get_key_for_db(cfg, db), sns_key)
        # 重建数据库（新 salt）后旧密钥必须报错
        other_key = os.urandom(32)
        encrypt_sqlite_file(self.sns_plain, self.acct.sns_db, other_key, os.urandom(16))
        db2 = keys.find_db_file(self.acct, "sns")
        with self.assertRaises(KeyMissingError) as cm:
            keys.get_key_for_db(cfg, db2)
        self.assertIn("salt", str(cm.exception))

    def test_get_key_missing(self):
        cfg = keys.empty_config()
        db = keys.find_db_file(self.acct, "sns")
        with self.assertRaises(KeyMissingError):
            keys.get_key_for_db(cfg, db)

    def test_update_config_clears_on_account_change(self):
        cfg = keys.empty_config()
        keys.update_config_with_keys(cfg, self.acct, {"sns/sns.db": (self.sns_salt.hex(), b"\x11" * 32)})
        other = paths.Account(root=self.acct.root, wxid="wxid_other", container=self.container)
        keys.update_config_with_keys(cfg, other, {"sns/sns.db": (self.sns_salt.hex(), b"\x22" * 32)})
        self.assertEqual(cfg["wxid"], "wxid_other")
        self.assertEqual(cfg["keys"]["sns/sns.db"]["enc_key"], "22" * 32)


if __name__ == "__main__":
    unittest.main()
