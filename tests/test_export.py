import json
import os
import stat
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from _fixtures import (
    WXID,
    make_fake_container,
    make_jpeg,
    make_mp4,
    make_png,
    make_v1_dat,
    make_v2_dat,
    touch,
)
from wechat_moments import export, paths
from wechat_moments.sns import ScanData, ScanStats

IMG_KEY = b"0123456789abcdef"
T0 = 1_700_000_000
DAY = 86400


def make_post(tid, create_time, desc="", content_type=2, media=None, **kw):
    ts_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(create_time))
    post = {
        "tid": tid,
        "id": tid,
        "username": WXID,
        "db_user_name": WXID,
        "nickname": "我",
        "create_time": create_time,
        "create_time_str": ts_str,
        "date": ts_str[:10],
        "content_desc": desc,
        "content_type": content_type,
        "content_type_name": {1: "图文", 2: "纯文本", 15: "视频"}.get(content_type, "未知"),
        "is_private": False,
        "location": None,
        "media": media or [],
        "link": None,
        "comments": [],
        "likes_count": 0,
        "comments_count": 0,
    }
    post.update(kw)
    return post


class ExportTest(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)
        self.container, self.acct_root = make_fake_container(self.tmp)
        self.acct = paths.account_from_root(self.acct_root, self.container)
        self.out = self.tmp / "out"
        self.img_dir = self.acct_root / "cache" / "2023-11" / "Sns" / "Img" / "ab"
        self.vid_dir = self.acct_root / "cache" / "2023-11" / "Sns" / "Video" / "cd"
        self.img_dir.mkdir(parents=True, exist_ok=True)
        self.vid_dir.mkdir(parents=True, exist_ok=True)

        self.jpg = make_jpeg(800, 600, pad=100)
        self.png = make_png(320, 240, pad=40)
        self.mp4 = make_mp4(pad=200)
        self.video_md5 = "abcdef0123456789abcdef0123456789"

        self.p_plain = self.img_dir / "p1"
        self.p_plain.write_bytes(self.jpg)
        touch(self.p_plain, T0 + 10)
        self.p_v2 = self.img_dir / "p2"
        self.p_v2.write_bytes(make_v2_dat(self.png, IMG_KEY))
        touch(self.p_v2, T0 + 20)
        self.p_vid = self.vid_dir / (self.video_md5 + ".mp4")
        self.p_vid.write_bytes(self.mp4)
        touch(self.p_vid, T0 + 30)
        self.p_cover = self.vid_dir / (self.video_md5 + ".jpg")
        self.p_cover.write_bytes(make_jpeg(640, 360, pad=30))
        touch(self.p_cover, T0 + 30)

    def tearDown(self):
        self._td.cleanup()

    def _media_list(self):
        return [
            {
                "type": "2",
                "sub_type": "0",
                "video_duration": "0",
                "thumb_url": "http://example.invalid/t.jpg",
                "thumb_key": "SECRET_THUMB_KEY",
                "thumb_token": "SECRET_THUMB_TOKEN",
                "url": "http://example.invalid/full.jpg",
                "url_md5": "md5jpg",
                "url_key": "SECRET_URL_KEY",
                "url_token": "SECRET_URL_TOKEN",
                "width": "800",
                "height": "600",
                "total_size": str(len(self.jpg)),
            },
            {
                "type": "2",
                "sub_type": "0",
                "video_duration": "0",
                "url": "http://example.invalid/full.png",
                "width": "320",
                "height": "240",
                "total_size": str(len(self.png)),
            },
            {
                "type": "4",
                "sub_type": "0",
                "video_duration": "12",
                "url": "http://example.invalid/" + self.video_md5 + ".mp4",
                "url_md5": self.video_md5,
                "width": "1280",
                "height": "720",
                "total_size": str(len(self.mp4)),
            },
        ]

    def _scan(self, posts=None):
        if posts is None:
            posts = [
                make_post(
                    "t1",
                    T0,
                    desc="第一条 <script>alert('x')</script> & 你好",
                    content_type=1,
                    media=self._media_list(),
                    location={"latitude": "31.2", "longitude": "121.4", "poi_name": "外滩 <b>"},
                    link={"title": "标题<script>", "description": "摘要 & 说明", "url": "http://example.invalid/news", "appname": "App"},
                    is_private=True,
                    comments=[
                        {
                            "create_time": T0 + 60,
                            "create_time_str": "2023-11-15 06:14:20",
                            "type": 1,
                            "type_name": "点赞",
                            "from_username": "wxid_friend",
                            "from_nickname": "好友<b>",
                            "to_username": "",
                            "to_nickname": "",
                            "content": "",
                            "from_display": "好友备注",
                        },
                        {
                            "create_time": T0 + 70,
                            "create_time_str": "2023-11-15 06:14:30",
                            "type": 2,
                            "type_name": "评论",
                            "from_username": "wxid_friend",
                            "from_nickname": "好友",
                            "to_username": WXID,
                            "to_nickname": "我",
                            "content": "<img src=x onerror=alert(1)> 好看",
                            "from_display": "好友备注",
                            "to_display": "我自己",
                        },
                    ],
                    likes_count=1,
                    comments_count=1,
                ),
                make_post("t2", T0 - 365 * DAY, desc="去年 & 更早", content_type=2),
            ]
        st = ScanStats(total_rows=len(posts) + 1, parsed_ok=len(posts) + 1, own_posts=len(posts))
        return ScanData(me=WXID, display_name="我自己", posts=posts, contacts={}, stats=st)

    def test_export_full_with_media(self):
        scan = self._scan()
        stats = export.export_posts(scan, self.out, self.acct, image_key=IMG_KEY)
        self.assertEqual(stats.posts, 2)
        self.assertEqual(stats.media_written, 3)
        self.assertEqual(stats.media_matched_image, 2)
        self.assertEqual(stats.media_matched_video, 1)
        self.assertEqual(stats.media_missing_image, 0)
        self.assertEqual(stats.media_missing_video, 0)
        self.assertEqual(stats.media_failed, 0)
        self.assertEqual(stats.media_v2_locked, 0)
        self.assertEqual(stats.media_errors, [])

        tl_path = stats.timeline_json
        html_path = stats.index_html
        self.assertEqual(tl_path, self.out / "timeline.json")
        self.assertEqual(html_path, self.out / "index.html")
        self.assertTrue(tl_path.exists() and html_path.exists())
        self.assertEqual(stat.S_IMODE(tl_path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(html_path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.out.stat().st_mode), 0o700)

        tl = json.loads(tl_path.read_text(encoding="utf-8"))
        self.assertEqual(tl["schema_version"], 1)
        self.assertEqual(tl["me"], WXID)
        self.assertEqual(tl["display_name"], "我自己")
        self.assertEqual(tl["count"], 2)
        self.assertEqual(tl["stats"]["own_posts"], 2)
        self.assertIn("generated_at", tl)
        p1 = [p for p in tl["posts"] if p["tid"] == "t1"][0]
        self.assertNotIn("_post_key", p1)
        self.assertEqual(len(p1["media_files"]), 3)
        files = [m["file"] for m in p1["media_files"]]
        self.assertTrue(all(f and f.startswith("media/") for f in files))
        self.assertEqual([m["format"] for m in p1["media_files"]], ["jpg", "png", "mp4"])
        self.assertEqual([m["kind"] for m in p1["media_files"]], ["image", "image", "video"])
        # 媒体文件内容与权限
        for rel, expected in zip(files, [self.jpg, self.png, self.mp4]):
            fp = self.out / rel
            self.assertTrue(fp.exists())
            self.assertEqual(fp.read_bytes(), expected)
            self.assertEqual(stat.S_IMODE(fp.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(fp.parent.stat().st_mode), 0o700)
        # 导出 JSON 不含 CDN key/token
        raw_json = tl_path.read_text(encoding="utf-8")
        for secret in ("SECRET_URL_KEY", "SECRET_THUMB_KEY", "SECRET_URL_TOKEN", "SECRET_THUMB_TOKEN"):
            self.assertNotIn(secret, raw_json)
        self.assertNotIn("url_key", raw_json)
        self.assertNotIn("thumb_key", raw_json)
        self.assertEqual(p1["media"][0]["url"], "http://example.invalid/full.jpg")

        html = html_path.read_text(encoding="utf-8")
        self.assertIn('http-equiv="Content-Security-Policy"', html)
        self.assertIn("default-src 'none'", html)
        self.assertIn("img-src 'self' file:", html)
        self.assertIn('rel="noopener"', html)
        # 注入内容必须被转义
        self.assertNotIn("<script>alert", html)
        self.assertNotIn("<img src=x onerror", html)
        self.assertIn("&lt;script&gt;alert", html)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", html)
        self.assertIn("第一条 &lt;script&gt;", html)
        self.assertIn("外滩 &lt;b&gt;", html)
        self.assertIn("标题&lt;script&gt;", html)
        self.assertIn("好友&lt;b&gt;", html)
        # 媒体标签与年份导航
        for rel in files:
            self.assertIn(rel, html)
        self.assertIn("<img loading=\"lazy\"", html)
        self.assertIn("<video controls", html)
        self.assertIn("视频 · 0:12", html)
        self.assertIn("仅自己可见", html)
        self.assertIn("2023 年（1）", html)
        self.assertIn("2022 年（1）", html)
        self.assertIn("♥", html)
        # 按时间倒序：t1 在 t2 之前
        self.assertLess(html.index('id="p-t1"'), html.index('id="p-t2"'))
        # 不引用外部资源
        self.assertNotIn('src="http', html)
        self.assertNotIn("<link", html)

    def test_export_without_image_key_locks_v2(self):
        scan = self._scan()
        stats = export.export_posts(scan, self.out, self.acct, image_key=None)
        self.assertEqual(stats.media_v2_locked, 1)
        self.assertEqual(stats.media_written, 2)  # 明文 jpg + 视频
        self.assertEqual(stats.media_missing_image, 1)
        tl = json.loads(stats.timeline_json.read_text(encoding="utf-8"))
        p1 = [p for p in tl["posts"] if p["tid"] == "t1"][0]
        missing = [m for m in p1["media_files"] if not m["matched"]]
        self.assertEqual(len(missing), 1)
        self.assertEqual(missing[0]["index"], 1)
        self.assertEqual(missing[0]["kind"], "image")
        html = stats.index_html.read_text(encoding="utf-8")
        self.assertIn("图片未在本地缓存或无法解密", html)

    def _cdn_post(self, **media_kw):
        item = {
            "type": "2",
            "sub_type": "0",
            "video_duration": "0",
            "url": "http://shmmsns.qpic.cn/mmsns/full/0",
            "thumb_url": "http://shmmsns.qpic.cn/mmsns/thumb/150",
            "url_md5": "md5cdn",
            "width": "333",
            "height": "222",
            "total_size": "12345",
        }
        item.update(media_kw)
        return make_post("t9", T0, desc="only cdn", content_type=7, media=[item])

    def test_fetch_missing_off_by_default(self):
        scan = self._scan([self._cdn_post()])
        with mock.patch.object(export.media_mod, "fetch_remote_image", side_effect=AssertionError("no network")):
            stats = export.export_posts(scan, self.out, self.acct, image_key=IMG_KEY)
        self.assertEqual(stats.media_missing_image, 1)
        self.assertEqual(stats.media_downloaded, 0)
        self.assertEqual(stats.media_download_failed, 0)
        self.assertEqual(stats.media_written, 0)

    def test_fetch_missing_falls_back_to_thumb_url(self):
        jpg = make_jpeg(333, 222, pad=40)
        calls = []

        def fake_fetch(url, *args, **kwargs):
            calls.append(url)
            if url.endswith("/0"):
                return None, None, "CDN 返回 HTTP 400"
            return jpg, "jpg", None

        scan = self._scan([self._cdn_post()])
        with mock.patch.object(export.media_mod, "fetch_remote_image", side_effect=fake_fetch):
            stats = export.export_posts(scan, self.out, self.acct, image_key=IMG_KEY, fetch_missing=True)
        self.assertEqual(calls, ["http://shmmsns.qpic.cn/mmsns/full/0", "http://shmmsns.qpic.cn/mmsns/thumb/150"])
        self.assertEqual(stats.media_downloaded, 1)
        self.assertEqual(stats.media_download_failed, 0)
        self.assertEqual(stats.media_written, 1)
        self.assertEqual(stats.media_missing_image, 0)
        self.assertEqual(stats.media_errors, [])
        tl = json.loads(stats.timeline_json.read_text(encoding="utf-8"))
        mf = tl["posts"][0]["media_files"][0]
        self.assertEqual(mf["source"], "cdn")
        self.assertEqual(mf["kind"], "image")
        self.assertEqual(mf["index"], 0)
        self.assertFalse(mf["matched"])
        self.assertEqual(mf["format"], "jpg")
        target = self.out / mf["file"]
        self.assertTrue(target.is_file())
        self.assertEqual(target.read_bytes(), jpg)
        self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o600)
        html = stats.index_html.read_text(encoding="utf-8")
        self.assertIn(f'<img loading="lazy" src="{mf["file"]}"', html)
        self.assertNotIn("图片未在本地缓存或无法解密", html)

    def test_fetch_missing_failure_recorded(self):
        calls = []

        def fake_fetch(url, *args, **kwargs):
            calls.append(url)
            return None, None, "CDN 返回 HTTP 400"

        scan = self._scan([self._cdn_post()])
        with mock.patch.object(export.media_mod, "fetch_remote_image", side_effect=fake_fetch):
            stats = export.export_posts(scan, self.out, self.acct, image_key=IMG_KEY, fetch_missing=True)
        self.assertEqual(len(calls), 2)
        self.assertEqual(stats.media_downloaded, 0)
        self.assertEqual(stats.media_download_failed, 1)
        self.assertEqual(stats.media_missing_image, 1)
        self.assertEqual(stats.media_written, 0)
        self.assertIn("CDN 返回 HTTP 400（1 个）", stats.media_errors)
        tl = json.loads(stats.timeline_json.read_text(encoding="utf-8"))
        mf = tl["posts"][0]["media_files"][0]
        self.assertIsNone(mf["file"])
        self.assertEqual(mf["error"], "CDN 返回 HTTP 400")
        html = stats.index_html.read_text(encoding="utf-8")
        self.assertIn("CDN 返回 HTTP 400", html)

    def test_fetch_missing_dedupes_urls_and_skips_video(self):
        calls = []

        def fake_fetch(url, *args, **kwargs):
            calls.append(url)
            return None, None, "CDN 返回 HTTP 400"

        post = self._cdn_post(thumb_url="http://shmmsns.qpic.cn/mmsns/full/0")
        scan = self._scan([post])
        with mock.patch.object(export.media_mod, "fetch_remote_image", side_effect=fake_fetch):
            stats = export.export_posts(scan, self.out, self.acct, image_key=IMG_KEY, fetch_missing=True)
        self.assertEqual(calls, ["http://shmmsns.qpic.cn/mmsns/full/0"])
        self.assertEqual(stats.media_download_failed, 1)

        vpost = make_post(
            "t10",
            T0,
            desc="video",
            content_type=15,
            media=[{"type": "4", "video_duration": "5", "url": "http://shmmsns.qpic.cn/x.mp4", "total_size": "999999"}],
        )
        scan = self._scan([vpost])
        calls.clear()
        with mock.patch.object(export.media_mod, "fetch_remote_image", side_effect=fake_fetch):
            stats = export.export_posts(scan, self.out, self.acct, image_key=IMG_KEY, fetch_missing=True)
        self.assertEqual(calls, [])
        self.assertEqual(stats.media_missing_video, 1)
        self.assertEqual(stats.media_downloaded, 0)

    def test_export_does_not_reuse_cache_across_posts(self):
        # 两条动态的尺寸/大小相近，但缓存里只有一张图（属于第一条）；
        # 第二条不能复用第一条的缓存文件，否则页面会出现重复图片。
        img = make_jpeg(500, 400, pad=100)
        p = self.img_dir / "shared.jpg"
        p.write_bytes(img)
        touch(p, T0 + 10)
        item1 = {"type": "2", "width": "500", "height": "400", "total_size": str(len(img))}
        item2 = {"type": "2", "width": "500", "height": "400", "total_size": str(len(img) + 50)}
        posts = [
            make_post("t1", T0 + 10, desc="first", content_type=7, media=[item1]),
            make_post("t2", T0 + 20, desc="second", content_type=7, media=[item2]),
        ]
        scan = self._scan(posts)
        stats = export.export_posts(scan, self.out, self.acct, image_key=IMG_KEY)
        self.assertEqual(stats.media_matched_image, 1)
        self.assertEqual(stats.media_missing_image, 1)
        tl = json.loads(stats.timeline_json.read_text(encoding="utf-8"))
        by_tid = {p["tid"]: p for p in tl["posts"]}
        self.assertTrue(by_tid["t1"]["media_files"][0]["file"])
        self.assertIsNone(by_tid["t2"]["media_files"][0]["file"])
        self.assertEqual(len(list((self.out / "media").rglob("*.jpg"))), 1)

    def test_export_include_media_false(self):
        scan = self._scan()
        stats = export.export_posts(scan, self.out, self.acct, include_media=False)
        self.assertEqual(stats.media_written, 0)
        self.assertFalse((self.out / "media").exists())
        tl = json.loads(stats.timeline_json.read_text(encoding="utf-8"))
        p1 = [p for p in tl["posts"] if p["tid"] == "t1"][0]
        self.assertEqual(p1["media_files"], [])
        html = stats.index_html.read_text(encoding="utf-8")
        self.assertIn("图片未在本地缓存或无法解密", html)

    def test_export_media_decrypt_failure_recorded(self):
        # 用 V1 + 自定义 XOR key 写入缓存；导出时传错 xor_key → 匹配成功但解密失败
        img = make_jpeg(640, 480, pad=120)
        p = self.img_dir / "v1.dat"
        p.write_bytes(make_v1_dat(img, xor_key=0x5A))
        touch(p, T0 + 5)
        media_list = [
            {"type": "2", "width": "640", "height": "480", "total_size": str(len(img)), "url_key": "k"}
        ]
        scan = self._scan([make_post("t1", T0, desc="x", content_type=1, media=media_list)])
        stats = export.export_posts(scan, self.out, self.acct, image_key=IMG_KEY, xor_key=0x11)
        self.assertEqual(stats.media_matched_image, 1)
        self.assertEqual(stats.media_failed, 1)
        self.assertEqual(stats.media_written, 0)
        self.assertTrue(stats.media_errors)
        self.assertNotIn("5a", " ".join(stats.media_errors).lower())
        tl = json.loads(stats.timeline_json.read_text(encoding="utf-8"))
        mf = tl["posts"][0]["media_files"][0]
        self.assertTrue(mf["matched"])
        self.assertIsNone(mf["file"])
        self.assertIn("error", mf)
        html = stats.index_html.read_text(encoding="utf-8")
        self.assertIn("XOR", html)
        # 正确 xor_key 可解密
        stats2 = export.export_posts(scan, self.tmp / "out2", self.acct, image_key=IMG_KEY, xor_key=0x5A)
        self.assertEqual(stats2.media_written, 1)
        self.assertEqual(stats2.media_failed, 0)

    def test_post_key_unique_for_same_timestamp(self):
        posts = [make_post("a", T0, desc="a"), make_post("b", T0, desc="b")]
        scan = self._scan(posts)
        stats = export.export_posts(scan, self.out, self.acct, include_media=False)
        tl = json.loads(stats.timeline_json.read_text(encoding="utf-8"))
        keys = [export._post_key(p, set()) for p in posts]
        self.assertNotEqual(keys[0], keys[1])
        self.assertEqual(stats.posts, 2)

    def test_render_html_empty(self):
        scan = ScanData(me=WXID, display_name="我自己", posts=[], stats=ScanStats())
        html = export.render_html(scan)
        self.assertIn("没有可显示的朋友圈", html)
        self.assertIn("Content-Security-Policy", html)

    def test_render_deleted_recovered_post(self):
        deleted = make_post(
            "-3439960192111529401",
            1788948044,
            desc="",
            content_type=-1,
            content_type_name="已删除 · 仅恢复互动",
            deleted=True,
            recovered_from="notifications",
            comments=[
                {
                    "create_time": 1788948140,
                    "create_time_str": "2026-09-09 18:02:20",
                    "type": 1,
                    "type_name": "点赞",
                    "from_username": "wxid_friend",
                    "from_nickname": "好友",
                    "to_username": WXID,
                    "to_nickname": "我",
                    "content": "",
                    "from_display": "好友备注",
                },
                {
                    "create_time": 1788950100,
                    "create_time_str": "2026-09-09 18:35:00",
                    "type": 2,
                    "type_name": "评论",
                    "from_username": "wxid_friend",
                    "from_nickname": "好友",
                    "to_username": WXID,
                    "to_nickname": "我",
                    "content": "测试评论",
                    "from_display": "好友备注",
                    "to_display": "我自己",
                },
            ],
            likes_count=1,
            comments_count=1,
        )
        scan = self._scan([deleted, make_post("t1", T0, desc="现存帖子")])
        scan.stats.recovered_deleted_posts = 1
        stats = export.export_posts(scan, self.out, self.acct, include_media=False)
        html = stats.index_html.read_text(encoding="utf-8")
        self.assertIn('class="badge deleted"', html)
        self.assertIn("已删除 · 仅恢复互动", html)
        self.assertIn("原文与图片已删除", html)
        self.assertIn("含 1 条已删除恢复", html)
        self.assertIn("测试评论", html)
        self.assertNotIn("图片未在本地缓存", html)
        tl = json.loads(stats.timeline_json.read_text(encoding="utf-8"))
        self.assertEqual(tl["stats"]["recovered_deleted_posts"], 1)
        pd = [p for p in tl["posts"] if p["tid"] == "-3439960192111529401"][0]
        self.assertTrue(pd["deleted"])
        self.assertEqual(pd["recovered_from"], "notifications")
        self.assertEqual(pd["content_desc"], "")

    def test_render_html_include_author_for_all_mode(self):
        other = make_post("f1", T0, desc="好友动态")
        other["username"] = "wxid_friend"
        other["db_user_name"] = "wxid_friend"
        other["nickname"] = "好友"
        scan = self._scan([make_post("t1", T0 - 1, desc="我的"), other])
        scan.stats.other_posts = 2
        scan.contacts = {"wxid_friend": {"remark": "", "nick_name": "好友", "display_name": "好友昵称"}}
        html = export.render_html(scan)
        self.assertIn('<div class="author">好友昵称</div>', html)
        self.assertNotIn('<div class="author">我</div>', html)

    def test_esc_helper(self):
        self.assertEqual(export._esc('a "b" <c> &'), "a &quot;b&quot; &lt;c&gt; &amp;")
        self.assertEqual(export._esc(None), "")


if __name__ == "__main__":
    unittest.main()
