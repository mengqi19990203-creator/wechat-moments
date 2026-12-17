import struct
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from _fixtures import (
    make_jpeg,
    make_mp4,
    make_old_xor,
    make_png,
    make_v1_dat,
    make_v2_dat,
    touch,
)
from wechat_moments import media

IMG_KEY = b"0123456789abcdef"


def make_jpeg_sof_late(w: int, h: int, pre_pad: int = 2000, post_pad: int = 64) -> bytes:
    """构造 SOF 位于偏移 pre_pad 之后的 JPEG（SOF 可落在 .dat 的 XOR 尾段）。"""
    app_payload = b"\x00" * pre_pad
    app = b"\xff\xe1" + struct.pack(">H", len(app_payload) + 2) + app_payload
    sof = b"\xff\xc0" + struct.pack(">HBHHB", 17, 8, h, w, 3) + b"\x01\x22\x00\x02\x11\x01\x03\x11\x01"
    return b"\xff\xd8" + app + sof + b"\x00" * post_pad + b"\xff\xd9"


def make_gif(w=12, h=34) -> bytes:
    return b"GIF89a" + struct.pack("<HH", w, h) + b"\x00" * 20


def make_bmp(w=100, h=50, pad=64) -> bytes:
    data_offset = 54
    total = data_offset + pad
    hdr = b"BM" + struct.pack("<IHHI", total, 0, 0, data_offset) + struct.pack("<IiiHHIIiiII", 40, w, -h, 1, 24, 0, pad, 2835, 2835, 0, 0)
    return hdr + b"\x00" * pad


def make_webp_vp8x(w=300, h=200) -> bytes:
    body = b"VP8X" + b"\x00" * 8 + (w - 1).to_bytes(3, "little") + (h - 1).to_bytes(3, "little") + b"\x00" * 2
    return b"RIFF" + struct.pack("<I", len(body) + 4) + b"WEBP" + body


class FormatTest(unittest.TestCase):
    def test_aligned_aes_block_size(self):
        self.assertEqual(media.aligned_aes_block_size(0), 16)
        self.assertEqual(media.aligned_aes_block_size(1), 16)
        self.assertEqual(media.aligned_aes_block_size(15), 16)
        self.assertEqual(media.aligned_aes_block_size(16), 32)
        self.assertEqual(media.aligned_aes_block_size(17), 32)
        self.assertEqual(media.aligned_aes_block_size(32), 48)

    def test_detect_image_format(self):
        self.assertEqual(media.detect_image_format(make_jpeg()[:16]), "jpg")
        self.assertEqual(media.detect_image_format(make_png()[:16]), "png")
        self.assertEqual(media.detect_image_format(make_gif()[:16]), "gif")
        self.assertEqual(media.detect_image_format(make_bmp()[:16]), "bmp")
        self.assertEqual(media.detect_image_format(make_webp_vp8x()[:16]), "webp")
        self.assertEqual(media.detect_image_format(b"II*\x00" + b"\x00" * 12), "tif")
        self.assertEqual(media.detect_image_format(b"wxgf" + b"\x00" * 12), "hevc")
        self.assertEqual(media.detect_image_format(make_mp4()[:16]), "mp4")
        self.assertEqual(media.detect_image_format(b"RIFF\x00\x00\x00\x00WAVE"), "bin")
        self.assertEqual(media.detect_image_format(b"random bytes here"), "bin")

    def test_detect_xor_key(self):
        jpg = make_jpeg()
        xored = make_old_xor(jpg, 0x5A)
        self.assertEqual(media.detect_xor_key(xored[:16], len(xored)), 0x5A)
        png_x = make_old_xor(make_png(), 0x88)
        self.assertEqual(media.detect_xor_key(png_x[:16], len(png_x)), 0x88)
        bmp = make_bmp()
        bmp_x = make_old_xor(bmp, 0x33)
        self.assertEqual(media.detect_xor_key(bmp_x[:16], None), 0x33)
        self.assertEqual(media.detect_xor_key(bmp_x[:16], len(bmp_x)), 0x33)
        self.assertEqual(media.detect_xor_key(bmp_x[:16], len(bmp_x) + 5000), None)
        self.assertIsNone(media.detect_xor_key(b"abc"))
        self.assertIsNone(media.detect_xor_key(b"\x01\x02\x03\x04\x05\x06\x07\x08"))

    def test_image_dimensions(self):
        self.assertEqual(media.image_dimensions(make_jpeg(800, 600)), (800, 600))
        self.assertEqual(media.image_dimensions(make_png(320, 240)), (320, 240))
        self.assertEqual(media.image_dimensions(make_gif(12, 34)), (12, 34))
        self.assertEqual(media.image_dimensions(make_bmp(100, 50)), (100, 50))
        self.assertEqual(media.image_dimensions(make_webp_vp8x(300, 200)), (300, 200))
        self.assertEqual(media.image_dimensions(b"short"), (0, 0))
        self.assertEqual(media.image_dimensions(b"\x89PNG" + b"\x00" * 30), (0, 0))

    def test_normalize_image_key_bytes(self):
        self.assertEqual(media.normalize_image_key_bytes(IMG_KEY), IMG_KEY)
        self.assertEqual(media.normalize_image_key_bytes(IMG_KEY.hex()), IMG_KEY)
        self.assertEqual(media.normalize_image_key_bytes(IMG_KEY.hex().upper()), IMG_KEY)
        self.assertEqual(media.normalize_image_key_bytes("0123456789abcdef"), IMG_KEY)
        self.assertEqual(media.normalize_image_key_bytes(bytearray(IMG_KEY)), IMG_KEY)
        self.assertEqual(media.normalize_image_key_bytes("x" * 40), b"x" * 16)
        self.assertIsNone(media.normalize_image_key_bytes(None))
        self.assertIsNone(media.normalize_image_key_bytes("too-short"))

    def test_is_video_media(self):
        self.assertTrue(media.is_video_media({"type": "4"}))
        self.assertTrue(media.is_video_media({"type": "6"}))
        self.assertTrue(media.is_video_media({"type": "2", "video_duration": "12"}))
        self.assertTrue(media.is_video_media({"type": "", "url": "http://x/y.MP4?token=1"}))
        self.assertFalse(media.is_video_media({"type": "2", "video_duration": "0", "url": "http://x/y.jpg"}))
        self.assertFalse(media.is_video_media({}))


class DecryptDatTest(unittest.TestCase):
    def test_empty(self):
        plain, fmt, err = media.decrypt_dat_bytes(b"")
        self.assertIsNone(plain)
        self.assertIn("空", err)

    def test_plain_passthrough(self):
        jpg = make_jpeg()
        self.assertEqual(media.decrypt_dat_bytes(jpg), (jpg, "jpg", None))
        mp4 = make_mp4()
        self.assertEqual(media.decrypt_dat_bytes(mp4), (mp4, "mp4", None))
        png = make_png()
        self.assertEqual(media.decrypt_dat_bytes(png), (png, "png", None))

    def test_old_xor(self):
        jpg = make_jpeg()
        enc = make_old_xor(jpg, 0x5A)
        plain, fmt, err = media.decrypt_dat_bytes(enc)
        self.assertIsNone(err)
        self.assertEqual(fmt, "jpg")
        self.assertEqual(plain, jpg)

    def test_unknown_garbage(self):
        plain, fmt, err = media.decrypt_dat_bytes(b"\x01" * 64)
        self.assertIsNone(plain)
        self.assertIn("无法识别", err)

    def test_v2_requires_key(self):
        dat = make_v2_dat(make_jpeg(), IMG_KEY)
        plain, fmt, err = media.decrypt_dat_bytes(dat, image_key=None)
        self.assertIsNone(plain)
        self.assertIn("V2", err)
        plain, fmt, err = media.decrypt_dat_bytes(dat, image_key=b"short")
        self.assertIsNone(plain)
        self.assertIn("长度不足", err)

    def test_v2_roundtrip(self):
        jpg = make_jpeg(800, 600, pad=500)
        dat = make_v2_dat(jpg, IMG_KEY)
        plain, fmt, err = media.decrypt_dat_bytes(dat, image_key=IMG_KEY)
        self.assertIsNone(err)
        self.assertEqual(fmt, "jpg")
        self.assertEqual(plain, jpg)

    def test_v2_with_raw_segment_and_custom_xor(self):
        jpg = make_jpeg(800, 600, pad=400)
        dat = make_v2_dat(jpg, IMG_KEY, xor_key=0x5A, raw_size=100)
        plain, fmt, err = media.decrypt_dat_bytes(dat, image_key=IMG_KEY, xor_key=0x5A)
        self.assertIsNone(err)
        self.assertEqual(fmt, "jpg")
        self.assertEqual(plain, jpg)

    def test_v2_wrong_xor_key(self):
        jpg = make_jpeg(800, 600, pad=300)
        dat = make_v2_dat(jpg, IMG_KEY, xor_key=0x5A)
        plain, fmt, err = media.decrypt_dat_bytes(dat, image_key=IMG_KEY, xor_key=0x11)
        self.assertIsNone(plain)
        self.assertIn("XOR", err)

    def test_v2_jpeg_trailing_metadata(self):
        jpg = make_jpeg(800, 600, pad=300) + b"\x5c\x8a\xa9\xc0" + b"\x00" * 4 + bytes(range(16))
        dat = make_v2_dat(jpg, IMG_KEY)
        plain, fmt, err = media.decrypt_dat_bytes(dat, image_key=IMG_KEY)
        self.assertIsNone(err)
        self.assertEqual((fmt, plain), ("jpg", jpg))
        long_tail = make_jpeg(800, 600, pad=300) + b"\x00" * 100
        dat2 = make_v2_dat(long_tail, IMG_KEY)
        plain2, _fmt2, err2 = media.decrypt_dat_bytes(dat2, image_key=IMG_KEY)
        self.assertIsNone(plain2)
        self.assertIn("XOR", err2)

    def test_v2_wrong_key(self):
        jpg = make_jpeg(800, 600, pad=300)
        dat = make_v2_dat(jpg, IMG_KEY)
        plain, fmt, err = media.decrypt_dat_bytes(dat, image_key=b"fedcba9876543210")
        self.assertIsNone(plain)
        self.assertTrue(err)

    def test_v2_png_and_png_bad_xor(self):
        png = make_png(320, 240, pad=200)
        dat = make_v2_dat(png, IMG_KEY)
        plain, fmt, err = media.decrypt_dat_bytes(dat, image_key=IMG_KEY)
        self.assertIsNone(err)
        self.assertEqual((fmt, plain), ("png", png))
        plain, fmt, err = media.decrypt_dat_bytes(dat, image_key=IMG_KEY, xor_key=0x11)
        self.assertIsNone(plain)
        self.assertIn("XOR", err)

    def test_v1_fixed_key(self):
        jpg = make_jpeg(640, 480, pad=200)
        dat = make_v1_dat(jpg)
        plain, fmt, err = media.decrypt_dat_bytes(dat, image_key=None)
        self.assertIsNone(err)
        self.assertEqual((fmt, plain), ("jpg", jpg))
        # V1 不依赖 image_key，即使传入其他 key 也走固定 key
        plain2, fmt2, err2 = media.decrypt_dat_bytes(dat, image_key=b"ffffffffffffffff")
        self.assertIsNone(err2)
        self.assertEqual(plain2, jpg)

    def test_truncated_and_bad_header(self):
        dat = make_v2_dat(make_jpeg(), IMG_KEY)
        plain, fmt, err = media.decrypt_dat_bytes(dat[:20], image_key=IMG_KEY)
        self.assertIsNone(plain)
        self.assertIn("截断", err)
        bad = b"\x07\x08V2\x08\x07" + struct.pack("<LL", 32, 999999) + b"\x00" + b"\x00" * 48
        plain, fmt, err = media.decrypt_dat_bytes(bad, image_key=IMG_KEY)
        self.assertIsNone(plain)
        self.assertIn("损坏", err)

    def test_decrypt_media_file(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "a.dat"
            p.write_bytes(make_v2_dat(make_jpeg(), IMG_KEY))
            plain, fmt, err = media.decrypt_media_file(p, image_key=IMG_KEY)
            self.assertIsNone(err)
            self.assertEqual(fmt, "jpg")
            plain, fmt, err = media.decrypt_media_file(Path(td) / "missing")
            self.assertIsNone(plain)
            self.assertIn("读取", err)


class IndexAndMatchTest(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)

    def tearDown(self):
        self._td.cleanup()

    def _write(self, name: str, data: bytes, mtime: float) -> Path:
        p = self.tmp / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        touch(p, mtime)
        return p

    def test_build_image_index_with_and_without_key(self):
        p_plain = self._write("plain", make_jpeg(800, 600, pad=100), 1000)
        p_v1 = self._write("v1.dat", make_v1_dat(make_jpeg(640, 480, pad=100)), 2000)
        p_v2 = self._write("v2.dat", make_v2_dat(make_jpeg(320, 240, pad=100), IMG_KEY), 3000)
        p_xor = self._write("xor.dat", make_old_xor(make_png(200, 160, pad=50), 0x88), 1500)
        self._write("junk", b"\x01\x02\x03\x04" * 100, 4000)
        self._write("tiny", b"abc", 4000)

        entries, stats = media.build_image_index(
            [p_plain, p_v1, p_v2, p_xor, self.tmp / "junk", self.tmp / "tiny"], image_key=IMG_KEY
        )
        self.assertEqual(stats.files, 6)
        self.assertEqual(stats.indexed, 4)
        self.assertEqual(stats.skipped, 2)
        self.assertEqual(stats.v2_locked, 0)
        self.assertEqual([e.path.name for e in entries], ["plain", "xor.dat", "v1.dat", "v2.dat"])
        by_name = {e.path.name: e for e in entries}
        self.assertEqual((by_name["plain"].fmt, by_name["plain"].width, by_name["plain"].height), ("jpg", 800, 600))
        self.assertEqual(by_name["plain"].est_dec_size, p_plain.stat().st_size)
        self.assertEqual((by_name["v1.dat"].width, by_name["v1.dat"].height), (640, 480))
        self.assertEqual((by_name["v2.dat"].width, by_name["v2.dat"].height), (320, 240))
        self.assertEqual((by_name["xor.dat"].fmt, by_name["xor.dat"].width, by_name["xor.dat"].height), ("png", 200, 160))
        # 估算解密后大小 = 原始图片大小
        self.assertEqual(by_name["v1.dat"].est_dec_size, len(make_jpeg(640, 480, pad=100)))
        self.assertEqual(by_name["v2.dat"].est_dec_size, len(make_jpeg(320, 240, pad=100)))

        entries2, stats2 = media.build_image_index([p_plain, p_v1, p_v2, p_xor], image_key=None)
        self.assertEqual(stats2.indexed, 3)
        self.assertEqual(stats2.v2_locked, 1)
        self.assertEqual(stats2.skipped, 1)
        self.assertNotIn("v2.dat", [e.path.name for e in entries2])

    def test_build_image_index_missing_file(self):
        entries, stats = media.build_image_index([self.tmp / "nope"])
        self.assertEqual(entries, [])
        self.assertEqual(stats.skipped, 1)

    def test_build_image_index_decodes_dimensions_from_xor_tail(self):
        # 真实缓存 AES 段可能只有 1024 字节，SOF 落在 raw/XOR 尾段；
        # 必须用配置的 xor_key 解开尾段才能拿到宽高，否则会得到 (0, 0)。
        plain = make_jpeg_sof_late(1080, 1920, pre_pad=2000, post_pad=64)
        dat = make_v2_dat(plain, IMG_KEY, xor_key=0x5A, aes_size=1024, raw_size=512)
        p = self._write("v2tail.dat", dat, 5000)

        entries, stats = media.build_image_index([p], image_key=IMG_KEY, xor_key=0x5A)
        self.assertEqual(stats.indexed, 1)
        e = entries[0]
        self.assertEqual((e.fmt, e.width, e.height), ("jpg", 1080, 1920))
        self.assertEqual(e.est_dec_size, len(plain))

        # 传错 xor_key 时解析不出尺寸（旧实现即如此），宽高保持 0 而不是乱猜
        entries_wrong, _ = media.build_image_index([p], image_key=IMG_KEY, xor_key=0x88)
        self.assertEqual(entries_wrong[0].width, 0)
        self.assertEqual(entries_wrong[0].height, 0)

    def test_build_video_index(self):
        md = "a" * 32
        v1 = self._write("vid/" + "aa/" + md + ".jpg", make_jpeg(), 100)
        v2 = self._write("vid/" + "aa/" + md + ".mp4", make_mp4(), 200)
        v3 = self._write("vid/" + "bb/" + "B" * 32 + ".MP4", make_mp4(), 300)
        entries = media.build_video_index([v1, v2, v3])
        self.assertEqual([e.stem for e in entries], [md, md, "b" * 32])
        self.assertEqual(entries[0].ext, ".jpg")
        self.assertEqual(entries[1].ext, ".mp4")
        self.assertEqual(entries[1].size, v2.stat().st_size)
        self.assertEqual(entries[2].ext, ".mp4")

    def _image_fixture(self):
        jpg_a = make_jpeg(800, 600, pad=100)
        jpg_b = make_jpeg(400, 300, pad=60)
        png_c = make_png(320, 240, pad=40)
        pa = self._write("cache/a.jpg", jpg_a, 100_000)
        pb = self._write("cache/b.jpg", jpg_b, 200_000)
        pc = self._write("cache/c.png", png_c, 100_010)
        entries, _ = media.build_image_index([pa, pb, pc])
        return entries, {"a": pa, "b": pb, "c": pc}

    def test_match_image_by_size_and_time(self):
        entries, paths = self._image_fixture()
        media_item = {"type": "2", "width": "400", "height": "300", "total_size": str(len(make_jpeg(400, 300, pad=60)))}
        out = media.match_media(200_500, [media_item], entries)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0].path, paths["b"])
        self.assertEqual(out[0].fmt, "jpg")
        self.assertEqual(out[0].kind, "image")

    def test_match_image_small_size_ignored(self):
        entries, paths = self._image_fixture()
        # total_size 为 0 时不做大小过滤，按时间最近匹配
        media_item = {"type": "2", "width": "320", "height": "240", "total_size": "0"}
        out = media.match_media(100_011, [media_item], entries)
        self.assertEqual(out[0].path, paths["c"])
        self.assertEqual(out[0].fmt, "png")

    def test_match_image_full_index_fallback_when_window_empty(self):
        entries, paths = self._image_fixture()
        media_item = {"type": "2", "width": "400", "height": "300", "total_size": str(len(make_jpeg(400, 300, pad=60)))}
        out = media.match_media(200_000 + media.TIME_WINDOW + 1000, [media_item], entries)
        self.assertEqual(out[0].path, paths["b"])

    def test_match_image_no_fallback_when_window_has_non_matching(self):
        entries, _paths = self._image_fixture()
        media_item = {"type": "2", "width": "400", "height": "300", "total_size": "99999999"}
        out = media.match_media(100_005, [media_item], entries)
        self.assertIsNone(out[0].path)

    def test_match_image_dimension_mismatch(self):
        entries, _paths = self._image_fixture()
        media_item = {"type": "2", "width": "999", "height": "888", "total_size": "0"}
        out = media.match_media(100_005, [media_item], entries)
        self.assertIsNone(out[0].path)

    def test_match_image_rejects_unknown_dimensions(self):
        # 只有 JPEG 魔数、解析不出尺寸的缓存条目，不能凭大小比例匹配带宽高的动态
        img = b"\xff\xd8\xff" + b"\x00" * 500
        p = self._write("bad_dims.jpg", img, 100_000)
        entries, _ = media.build_image_index([p])
        self.assertEqual((entries[0].width, entries[0].height), (0, 0))
        item = {"type": "2", "width": "1080", "height": "1920", "total_size": str(len(img) + 100)}
        out = media.match_media(100_000, [item], entries)
        self.assertIsNone(out[0].path)
        # 动态本身没给宽高时，仍允许按大小在时间窗内匹配
        out2 = media.match_media(
            100_000,
            [{"type": "2", "width": "0", "height": "0", "total_size": str(len(img) + 100)}],
            entries,
        )
        self.assertEqual(out2[0].path, p)

    def test_match_image_fallback_rejects_loose_size_ratio(self):
        img = make_jpeg(400, 300, pad=60)
        p = self._write("small.jpg", img, 200_000)
        entries, _ = media.build_image_index([p])
        far = 200_000 + media.TIME_WINDOW + 1000
        # 尺寸一致但大小比例约 0.35：时间窗内阈值 0.3 可通过，全量回退阈值 0.5 应拒绝
        item = {"type": "2", "width": "400", "height": "300", "total_size": str(int(len(img) / 0.35))}
        out = media.match_media(far, [item], entries)
        self.assertIsNone(out[0].path)

    def test_match_image_shared_used_across_posts(self):
        img = make_jpeg(800, 600, pad=100)
        p = self._write("only.jpg", img, 100_000)
        entries, _ = media.build_image_index([p])
        item1 = {"type": "2", "width": "800", "height": "600", "total_size": str(len(img))}
        item2 = {"type": "2", "width": "800", "height": "600", "total_size": str(len(img) + 100)}
        used = set()
        out1 = media.match_media(100_000, [item1], entries, used_image=used)
        out2 = media.match_media(100_001, [item2], entries, used_image=used)
        self.assertEqual(out1[0].path, p)
        # 同一缓存文件不能跨动态复用
        self.assertIsNone(out2[0].path)

    def test_match_image_no_reuse_and_multiple(self):
        img = make_jpeg(800, 600, pad=100)
        p1 = self._write("d1.jpg", img, 100_000)
        p2 = self._write("d2.jpg", img, 100_001)
        entries, _ = media.build_image_index([p1, p2])
        item = {"type": "2", "width": "800", "height": "600", "total_size": str(len(img))}
        out = media.match_media(100_000, [item, dict(item)], entries)
        self.assertEqual(len(out), 2)
        self.assertIsNotNone(out[0].path)
        self.assertIsNotNone(out[1].path)
        self.assertNotEqual(out[0].path, out[1].path)
        # 只有一张可用时，第二条不能复用
        entries_one, _ = media.build_image_index([p1])
        out2 = media.match_media(100_000, [item, dict(item)], entries_one)
        self.assertEqual(out2[0].path, p1)
        self.assertIsNone(out2[1].path)

    def test_match_image_with_explicit_mtimes(self):
        entries, paths = self._image_fixture()
        mtimes = [e.mtime for e in entries]
        item = {"type": "2", "width": "800", "height": "600", "total_size": str(len(make_jpeg(800, 600, pad=100)))}
        out = media.match_media(100_000, [item], entries, image_mtimes=mtimes)
        self.assertEqual(out[0].path, paths["a"])

    def test_match_image_empty_index_and_empty_media(self):
        self.assertEqual(media.match_media(1, [], []), [])
        out = media.match_media(1, [{"type": "2", "width": "10", "height": "10"}], [])
        self.assertIsNone(out[0].path)

    def test_match_non_image_non_video_type(self):
        entries, _paths = self._image_fixture()
        out = media.match_media(100_000, [{"type": "3", "width": "800", "height": "600"}], entries)
        self.assertIsNone(out[0].path)
        self.assertEqual(out[0].kind, "image")

    def test_media_int(self):
        self.assertEqual(media._media_int({"x": " 42 "}, "x"), 42)
        self.assertEqual(media._media_int({"x": "bad"}, "x"), 0)
        self.assertEqual(media._media_int({}, "x"), 0)
        self.assertEqual(media._media_int({"x": None}, "x"), 0)

    def test_match_video_by_md5_prefers_mp4(self):
        md = "0123456789abcdef0123456789abcdef"
        cover = self._write("v/" + md + ".jpg", make_jpeg(), 100_000)
        vid = self._write("v/" + md + ".mp4", make_mp4(pad=200), 100_000)
        vindex = media.build_video_index([cover, vid])
        entries, _ = self._image_fixture()
        item = {"type": "4", "url_md5": md, "url": "http://example.invalid/" + md + ".mp4", "total_size": "1000"}
        out = media.match_media(100_000, [item], entries, video_index=vindex)
        self.assertEqual(out[0].kind, "video")
        self.assertEqual(out[0].path, vid)
        self.assertEqual(out[0].fmt, "mp4")
        self.assertEqual(out[0].index, 0)

    def test_match_video_by_url_basename_and_thumb_key(self):
        stem = "abcdef1234567890"
        vid = self._write("v/" + stem + ".mp4", make_mp4(), 100_000)
        vindex = media.build_video_index([vid])
        entries, _ = self._image_fixture()
        item = {"type": "4", "url": "http://example.invalid/path/" + stem + ".mp4?token=x", "total_size": "1000"}
        out = media.match_media(100_000, [item], entries, video_index=vindex)
        self.assertEqual(out[0].path, vid)
        stem2 = "zzzzzzzzzzzz9999"
        vid2 = self._write("v/" + stem2 + ".mp4", make_mp4(), 100_000)
        vindex2 = media.build_video_index([vid2])
        item2 = {"type": "4", "thumb_key": stem2, "url": "http://example.invalid/video.mp4", "total_size": "1000"}
        out2 = media.match_media(100_000, [item2], entries, video_index=vindex2)
        self.assertEqual(out2[0].path, vid2)

    def test_match_video_cover_only(self):
        stem = "coveronly1234567890"
        cover = self._write("v/" + stem + ".jpg", make_jpeg(), 100_000)
        vindex = media.build_video_index([cover])
        entries, _ = self._image_fixture()
        item = {"type": "4", "url_md5": stem, "total_size": "1000"}
        out = media.match_media(100_000, [item], entries, video_index=vindex)
        self.assertEqual(out[0].path, cover)
        self.assertEqual(out[0].fmt, "jpg")

    def test_match_video_time_fallback(self):
        vid = self._write("v/ffffffffffffffff.mp4", make_mp4(pad=500), 100_000)
        vindex = media.build_video_index([vid])
        entries, _ = self._image_fixture()
        item = {"type": "4", "url": "http://example.invalid/nomatch.mp4", "total_size": str(vid.stat().st_size)}
        out = media.match_media(100_010, [item], entries, video_index=vindex)
        self.assertEqual(out[0].path, vid)
        # 超出时间窗
        out2 = media.match_media(100_000 + media.TIME_WINDOW + 100, [item], entries, video_index=vindex)
        self.assertIsNone(out2[0].path)
        # 大小差异太大
        item_big = dict(item, total_size=str(vid.stat().st_size * 100))
        out3 = media.match_media(100_010, [item_big], entries, video_index=vindex)
        self.assertIsNone(out3[0].path)

    def test_match_video_no_reuse_and_no_index(self):
        md = "1234567890abcdef1234567890abcdef"
        vid = self._write("v/" + md + ".mp4", make_mp4(), 100_000)
        vindex = media.build_video_index([vid])
        entries, _ = self._image_fixture()
        item = {"type": "4", "url_md5": md, "total_size": "1000"}
        out = media.match_media(100_000, [item, dict(item)], entries, video_index=vindex)
        self.assertEqual(out[0].path, vid)
        self.assertIsNone(out[1].path)
        item2 = {"type": "4", "url_md5": md, "total_size": "1000"}
        out2 = media.match_media(100_000, [item2], entries, video_index=None)
        self.assertIsNone(out2[0].path)


class _FakeResponse:
    def __init__(self, data: bytes, status: int = 200):
        self._data = data
        self.status = status

    def read(self, n: int = -1) -> bytes:
        return self._data if n < 0 else self._data[:n]

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _FakeOpener:
    def __init__(self, result):
        self._result = result
        self.requests = []

    def open(self, req, timeout=None):
        self.requests.append((req, timeout))
        if isinstance(self._result, Exception):
            raise self._result
        return self._result


class RemoteTest(unittest.TestCase):
    def test_remote_media_url_allowed(self):
        self.assertTrue(media.remote_media_url_allowed("http://shmmsns.qpic.cn/mmsns/abc/0"))
        self.assertTrue(media.remote_media_url_allowed("https://mmbiz.qpic.cn/x.jpg"))
        self.assertTrue(media.remote_media_url_allowed("https://qpic.cn/x"))
        self.assertFalse(media.remote_media_url_allowed("file:///etc/passwd"))
        self.assertFalse(media.remote_media_url_allowed("ftp://shmmsns.qpic.cn/x"))
        self.assertFalse(media.remote_media_url_allowed("http://example.com/x.jpg"))
        self.assertFalse(media.remote_media_url_allowed("http://qpic.cn.evil.com/x.jpg"))
        self.assertFalse(media.remote_media_url_allowed("http://user:pass@shmmsns.qpic.cn/x"))
        self.assertFalse(media.remote_media_url_allowed(""))
        self.assertFalse(media.remote_media_url_allowed(None))

    def test_fetch_remote_image_success(self):
        jpg = make_jpeg(64, 32, pad=16)
        opener = _FakeOpener(_FakeResponse(jpg))
        with mock.patch.object(urllib.request, "build_opener", return_value=opener):
            data, fmt, err = media.fetch_remote_image("http://shmmsns.qpic.cn/mmsns/abc/0")
        self.assertEqual(data, jpg)
        self.assertEqual(fmt, "jpg")
        self.assertIsNone(err)
        self.assertEqual(len(opener.requests), 1)
        req, _ = opener.requests[0]
        self.assertEqual(req.full_url, "http://shmmsns.qpic.cn/mmsns/abc/0")
        self.assertIn("wechat-moments", req.get_header("User-agent"))

    def test_fetch_remote_image_missing_url_never_opens(self):
        opener = _FakeOpener(_FakeResponse(b""))
        with mock.patch.object(urllib.request, "build_opener", return_value=opener):
            data, fmt, err = media.fetch_remote_image("http://example.com/x.jpg")
        self.assertIsNone(data)
        self.assertIsNone(fmt)
        self.assertIn("qpic.cn", err)
        self.assertEqual(opener.requests, [])
        # 错误信息不得包含原始 URL 里的密钥路径
        self.assertNotIn("example.com", err)

    def test_fetch_remote_image_http_error(self):
        exc = urllib.error.HTTPError("http://shmmsns.qpic.cn/x", 404, "Not Found", {}, None)
        opener = _FakeOpener(exc)
        with mock.patch.object(urllib.request, "build_opener", return_value=opener):
            data, fmt, err = media.fetch_remote_image("http://shmmsns.qpic.cn/mmsns/secret/0")
        self.assertIsNone(data)
        self.assertIn("HTTP 404", err)
        self.assertNotIn("secret", err)

    def test_fetch_remote_image_network_error(self):
        opener = _FakeOpener(urllib.error.URLError("timed out"))
        with mock.patch.object(urllib.request, "build_opener", return_value=opener):
            data, fmt, err = media.fetch_remote_image("http://shmmsns.qpic.cn/x")
        self.assertIsNone(data)
        self.assertIn("网络错误", err)
        self.assertNotIn("timed out", err)

    def test_fetch_remote_image_rejects_non_image(self):
        opener = _FakeOpener(_FakeResponse(b"<html>gone</html>"))
        with mock.patch.object(urllib.request, "build_opener", return_value=opener):
            data, fmt, err = media.fetch_remote_image("http://shmmsns.qpic.cn/x")
        self.assertIsNone(data)
        self.assertIn("不是可识别的图片", err)

    def test_fetch_remote_image_rejects_empty_and_oversized(self):
        opener = _FakeOpener(_FakeResponse(b""))
        with mock.patch.object(urllib.request, "build_opener", return_value=opener):
            _, _, err = media.fetch_remote_image("http://shmmsns.qpic.cn/x")
        self.assertIn("空内容", err)
        jpg = make_jpeg(64, 32, pad=64)
        opener = _FakeOpener(_FakeResponse(jpg))
        with mock.patch.object(urllib.request, "build_opener", return_value=opener):
            data, _, err = media.fetch_remote_image("http://shmmsns.qpic.cn/x", max_bytes=10)
        self.assertIsNone(data)
        self.assertIn("过大", err)

    def test_redirect_handler_blocks_non_qpic(self):
        handler = media._SafeRedirectHandler()
        with self.assertRaises(urllib.error.URLError):
            handler.redirect_request(
                urllib.request.Request("http://shmmsns.qpic.cn/x"),
                None,
                302,
                "Found",
                {},
                "http://127.0.0.1/internal",
            )


if __name__ == "__main__":
    unittest.main()
