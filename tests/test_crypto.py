import hashlib
import hmac
import os
import sqlite3
import struct
import tempfile
import unittest
from pathlib import Path

from _fixtures import (
    build_plain_sqlite,
    encrypt_page,
    encrypt_pages,
    encrypt_sqlite_file,
    frames_for_pages,
    split_pages,
    to_reserve80,
    wal_frame,
    wal_header,
)
from wechat_moments import crypto
from wechat_moments.errors import CryptoError, DecryptError, KeyVerifyError


def _sample_db(path: Path, rows: int = 3) -> Path:
    return build_plain_sqlite(
        path,
        ["CREATE TABLE t (id INTEGER PRIMARY KEY, x TEXT)"],
        [("INSERT INTO t(x) VALUES (?)", [(f"row{i}-" + "a" * 40,) for i in range(rows)])],
    )


class AesPrimitivesTest(unittest.TestCase):
    def test_cbc_roundtrip(self):
        key = os.urandom(32)
        iv = os.urandom(16)
        data = os.urandom(16 * 7)
        ct = crypto.aes_cbc_encrypt(key, iv, data)
        self.assertNotEqual(ct, data)
        self.assertEqual(crypto.aes_cbc_decrypt(key, iv, ct), data)

    def test_ecb_roundtrip(self):
        key = os.urandom(16)
        data = os.urandom(16 * 5)
        ct = crypto.aes_ecb_encrypt(key, data)
        self.assertEqual(crypto.aes_ecb_decrypt(key, ct), data)

    def test_invalid_lengths(self):
        with self.assertRaises(CryptoError):
            crypto.aes_cbc_encrypt(b"short", os.urandom(16), b"0" * 16)
        with self.assertRaises(CryptoError):
            crypto.aes_cbc_encrypt(os.urandom(32), os.urandom(8), b"0" * 16)
        with self.assertRaises(CryptoError):
            crypto.aes_cbc_encrypt(os.urandom(32), os.urandom(16), b"0" * 15)

    def test_pkcs7_roundtrip(self):
        for n in (0, 1, 15, 16, 17, 31, 32):
            data = os.urandom(n)
            padded = crypto.pkcs7_pad(data)
            self.assertEqual(len(padded) % 16, 0)
            self.assertEqual(crypto.pkcs7_unpad(padded), data)

    def test_pkcs7_unpad_rejects_bad(self):
        with self.assertRaises(CryptoError):
            crypto.pkcs7_unpad(b"")
        with self.assertRaises(CryptoError):
            crypto.pkcs7_unpad(b"a" * 15)
        with self.assertRaises(CryptoError):
            crypto.pkcs7_unpad(b"a" * 15 + b"\x02")
        with self.assertRaises(CryptoError):
            crypto.pkcs7_unpad(b"a" * 15 + b"\x00")
        with self.assertRaises(CryptoError):
            crypto.pkcs7_unpad(b"a" * 15 + b"\x11")


class KdfTest(unittest.TestCase):
    def test_derive_enc_key_matches_pbkdf2(self):
        pw = bytes(range(32))
        salt = bytes(range(16))
        want = hashlib.pbkdf2_hmac("sha512", pw, salt, 1000, dklen=32)
        self.assertEqual(crypto.derive_enc_key(pw, salt, 1000), want)
        self.assertEqual(crypto.KDF_ITERATIONS, 256000)

    def test_derive_mac_key_matches_formula(self):
        enc = os.urandom(32)
        salt = os.urandom(16)
        msalt = bytes(b ^ 0x3A for b in salt)
        want = hashlib.pbkdf2_hmac("sha512", enc, msalt, 2, dklen=32)
        self.assertEqual(crypto.derive_mac_key(enc, salt), want)


class SqlcipherDecryptTest(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)

    def tearDown(self):
        self._td.cleanup()

    def test_roundtrip_and_sqlite_readable(self):
        plain = _sample_db(self.tmp / "plain.db", rows=5)
        key = os.urandom(32)
        salt = encrypt_sqlite_file(plain, self.tmp / "sns.db", key)
        converted = to_reserve80(plain.read_bytes())
        with open(self.tmp / "sns.db", "rb") as fh:
            page1 = fh.read(crypto.PAGE_SIZE)
        self.assertTrue(crypto.verify_page1(key, page1))
        self.assertFalse(crypto.verify_page1(os.urandom(32), page1))
        self.assertEqual(page1[:16], salt)

        out = self.tmp / "out" / "sns.db"
        res = crypto.decrypt_database_with_wal(self.tmp / "sns.db", out, key)
        self.assertFalse(res.wal_present)
        self.assertEqual(res.pages, len(converted) // 4096)
        self.assertEqual(out.read_bytes(), converted)
        self.assertEqual(out.stat().st_mode & 0o777, 0o600)
        conn = sqlite3.connect(str(out))
        try:
            self.assertEqual(conn.execute("SELECT count(*) FROM t").fetchone()[0], 5)
        finally:
            conn.close()

    def test_wrong_key_raises_key_verify(self):
        plain = _sample_db(self.tmp / "plain.db")
        encrypt_sqlite_file(plain, self.tmp / "sns.db", os.urandom(32))
        with self.assertRaises(KeyVerifyError):
            crypto.decrypt_database_with_wal(self.tmp / "sns.db", self.tmp / "out.db", os.urandom(32))
        self.assertFalse((self.tmp / "out.db").exists())

    def test_plaintext_input_rejected(self):
        plain = _sample_db(self.tmp / "plain.db")
        with self.assertRaises(DecryptError):
            crypto.decrypt_database_with_wal(plain, self.tmp / "out.db", os.urandom(32))

    def test_too_small_rejected(self):
        small = self.tmp / "small.db"
        small.write_bytes(b"\x00" * 100)
        with self.assertRaises(DecryptError):
            crypto.decrypt_database_with_wal(small, self.tmp / "out.db", os.urandom(32))

    def test_tampered_page_raises(self):
        plain = _sample_db(self.tmp / "plain.db", rows=3)
        key = os.urandom(32)
        raw = encrypt_pages(to_reserve80(plain.read_bytes()), key)
        tampered = bytearray(raw)
        self.assertGreater(len(tampered), 4096 + 100)
        tampered[4096 + 100] ^= 0x01  # 第 2 页密文区
        db = self.tmp / "bad.db"
        db.write_bytes(bytes(tampered))
        with self.assertRaises(KeyVerifyError) as cm:
            crypto.decrypt_database_with_wal(db, self.tmp / "out.db", key)
        self.assertIn("第 2 页", str(cm.exception))

    def _base_and_modified(self, n_base: int, n_mod: int):
        base = _sample_db(self.tmp / "base_plain.db", rows=n_base)
        mod = _sample_db(self.tmp / "mod_plain.db", rows=n_mod)
        key = os.urandom(32)
        salt = os.urandom(16)
        base_enc = self.tmp / "live.db"
        base_enc.write_bytes(encrypt_pages(to_reserve80(base.read_bytes()), key, salt))
        mod_pages = split_pages(to_reserve80(mod.read_bytes()))
        base_pages = split_pages(to_reserve80(base.read_bytes()))
        return base_enc, key, salt, base_pages, mod_pages

    def _read_rows(self, path: Path):
        conn = sqlite3.connect(str(path))
        try:
            return conn.execute("SELECT x FROM t ORDER BY id").fetchall()
        finally:
            conn.close()

    def test_wal_replay_salt_prefixed_page1(self):
        live, key, salt, _base_pages, mod_pages = self._base_and_modified(1, 4)
        frames = frames_for_pages(mod_pages, key, salt, layout="salt")
        wal = self.tmp / "live.db-wal"
        wal.write_bytes(wal_header() + b"".join(frames))
        out = self.tmp / "out.db"
        res = crypto.decrypt_database_with_wal(live, out, key, wal_path=wal)
        self.assertTrue(res.wal_present)
        self.assertEqual(res.wal_frames_applied, len(mod_pages))
        self.assertEqual(len(self._read_rows(out)), 4)

    def test_wal_replay_no_salt_prefix(self):
        live, key, salt, _base_pages, mod_pages = self._base_and_modified(1, 4)
        frames = frames_for_pages(mod_pages, key, salt, layout="nosalt")
        wal = self.tmp / "live.db-wal"
        wal.write_bytes(wal_header(magic=0x377F0683) + b"".join(frames))
        out = self.tmp / "out.db"
        res = crypto.decrypt_database_with_wal(live, out, key, wal_path=wal)
        self.assertEqual(res.wal_frames_applied, len(mod_pages))
        self.assertEqual(len(self._read_rows(out)), 4)

    def test_wal_auto_discovers_sidecar(self):
        live, key, salt, _base_pages, mod_pages = self._base_and_modified(1, 2)
        frames = frames_for_pages(mod_pages, key, salt, layout="salt")
        Path(str(live) + "-wal").write_bytes(wal_header() + b"".join(frames))
        out = self.tmp / "out.db"
        res = crypto.decrypt_database_with_wal(live, out, key)
        self.assertTrue(res.wal_present)
        self.assertEqual(len(self._read_rows(out)), 2)

    def test_wal_stale_salt_frames_ignored(self):
        live, key, salt, _base_pages, mod_pages = self._base_and_modified(1, 4)
        frames = []
        for i, pt in enumerate(mod_pages):
            frames.append(
                wal_frame(pt, i + 1, key, salt, layout="salt", commit_size=len(mod_pages), salt1=99, salt2=98)
            )
        wal = self.tmp / "live.db-wal"
        wal.write_bytes(wal_header(salt1=1, salt2=2) + b"".join(frames))
        out = self.tmp / "out.db"
        res = crypto.decrypt_database_with_wal(live, out, key, wal_path=wal)
        self.assertEqual(res.wal_frames_applied, 0)
        self.assertEqual(len(self._read_rows(out)), 1)

    def test_wal_uncommitted_frames_ignored(self):
        live, key, salt, _base_pages, mod_pages = self._base_and_modified(1, 4)
        frames = [wal_frame(pt, i + 1, key, salt, layout="salt", commit_size=0) for i, pt in enumerate(mod_pages)]
        wal = self.tmp / "live.db-wal"
        wal.write_bytes(wal_header() + b"".join(frames))
        out = self.tmp / "out.db"
        res = crypto.decrypt_database_with_wal(live, out, key, wal_path=wal)
        self.assertEqual(res.wal_frames_applied, 0)
        self.assertTrue(any("没有已提交" in w for w in res.warnings))
        self.assertEqual(len(self._read_rows(out)), 1)

    def test_wal_stops_at_bad_hmac_after_commit(self):
        live, key, salt, _base_pages, mod_pages = self._base_and_modified(1, 4)
        good = frames_for_pages(mod_pages, key, salt, layout="salt")
        # 在已提交帧之后追加一个损坏帧
        bad_pt = bytearray(mod_pages[0])
        bad = bytearray(wal_frame(bytes(bad_pt), 1, key, salt, layout="salt", commit_size=0))
        bad[-10] ^= 0xFF
        wal = self.tmp / "live.db-wal"
        wal.write_bytes(wal_header() + b"".join(good) + bytes(bad))
        out = self.tmp / "out.db"
        res = crypto.decrypt_database_with_wal(live, out, key, wal_path=wal)
        self.assertEqual(res.wal_frames_applied, len(mod_pages))
        self.assertTrue(any("HMAC" in w for w in res.warnings))
        self.assertEqual(len(self._read_rows(out)), 4)

    def test_wal_commit_truncates_pages(self):
        # 3 页库：page1 sqlite_master, page2 table a, page3 table b
        plain = build_plain_sqlite(
            self.tmp / "three.db",
            ["CREATE TABLE a (x TEXT)", "CREATE TABLE b (y TEXT)"],
            [("INSERT INTO a(x) VALUES (?)", [("a" * 3000,)]), ("INSERT INTO b(y) VALUES (?)", [("b" * 100,)])],
        )
        key = os.urandom(32)
        salt = os.urandom(16)
        pages = split_pages(to_reserve80(plain.read_bytes()))
        self.assertGreaterEqual(len(pages), 2)
        live = self.tmp / "three_enc.db"
        live.write_bytes(encrypt_pages(b"".join(pages[:2]), key, salt))
        # WAL 写入第 2 页且提交后总页数为 2
        wal = self.tmp / "three_enc.db-wal"
        wal.write_bytes(wal_header() + wal_frame(pages[1], 2, key, salt, layout="nosalt", commit_size=2))
        out = self.tmp / "out.db"
        res = crypto.decrypt_database_with_wal(live, out, key, wal_path=wal)
        self.assertEqual(res.pages, 2)
        self.assertEqual(out.stat().st_size, 2 * 4096)

    def test_wal_empty_preallocated_ignored(self):
        live, key, salt, base_pages, _mod_pages = self._base_and_modified(1, 4)
        wal = self.tmp / "live.db-wal"
        wal.write_bytes(wal_header(salt1=0, salt2=0) + b"\x00" * 8192)
        out = self.tmp / "out.db"
        res = crypto.decrypt_database_with_wal(live, out, key, wal_path=wal)
        self.assertEqual(res.wal_frames_applied, 0)
        self.assertEqual(out.read_bytes(), b"".join(base_pages))

    def test_wal_bad_magic_ignored(self):
        live, key, salt, base_pages, mod_pages = self._base_and_modified(1, 4)
        wal = self.tmp / "live.db-wal"
        wal.write_bytes(wal_header(magic=0x12345678) + b"".join(frames_for_pages(mod_pages, key, salt, "salt")))
        out = self.tmp / "out.db"
        res = crypto.decrypt_database_with_wal(live, out, key, wal_path=wal)
        self.assertTrue(any("魔数" in w for w in res.warnings))
        self.assertEqual(out.read_bytes(), b"".join(base_pages))

    def test_wal_wrong_key_frame_hmac_fails(self):
        live, key, salt, _base_pages, mod_pages = self._base_and_modified(1, 4)
        other_key = os.urandom(32)
        # 用正确 salt 加密（主库校验通过），但 WAL 帧用别的 key 加密
        frames = frames_for_pages(mod_pages, other_key, salt, layout="salt")
        wal = self.tmp / "live.db-wal"
        wal.write_bytes(wal_header() + b"".join(frames))
        out = self.tmp / "out.db"
        res = crypto.decrypt_database_with_wal(live, out, key, wal_path=wal)
        self.assertEqual(res.wal_frames_applied, 0)
        self.assertTrue(any("HMAC" in w for w in res.warnings))

    def test_single_page_wal_frame_page1_only(self):
        # 仅替换第 1 页且无 commit 大小变化的边界：验证 page 1 帧解密正确性
        live, key, salt, _base_pages, mod_pages = self._base_and_modified(1, 2)
        frame = wal_frame(mod_pages[0], 1, key, salt, layout="salt", commit_size=len(mod_pages))
        wal = self.tmp / "live.db-wal"
        wal.write_bytes(wal_header() + frame)
        out = self.tmp / "out.db"
        res = crypto.decrypt_database_with_wal(live, out, key, wal_path=wal)
        self.assertEqual(res.wal_frames_applied, 1)
        self.assertEqual(len(self._read_rows(out)), 1)


if __name__ == "__main__":
    unittest.main()
