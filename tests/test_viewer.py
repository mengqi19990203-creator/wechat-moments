import io
import json
import tempfile
import time
import unittest
from pathlib import Path

from wechat_moments import viewer


class LoadTimelineTest(unittest.TestCase):
    def test_missing_returns_none(self):
        with tempfile.TemporaryDirectory() as td:
            self.assertIsNone(viewer.load_timeline(Path(td)))

    def test_invalid_json_returns_none(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "timeline.json").write_text("{not json", encoding="utf-8")
            self.assertIsNone(viewer.load_timeline(Path(td)))

    def test_wrong_shape_returns_none(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "timeline.json").write_text(json.dumps({"posts": "x"}), encoding="utf-8")
            self.assertIsNone(viewer.load_timeline(Path(td)))

    def test_valid_timeline(self):
        with tempfile.TemporaryDirectory() as td:
            data = {"posts": [], "count": 0, "display_name": "我"}
            (Path(td) / "timeline.json").write_text(json.dumps(data), encoding="utf-8")
            self.assertEqual(viewer.load_timeline(Path(td)), data)


class ArchiveHeaderTest(unittest.TestCase):
    def test_title_with_name(self):
        self.assertEqual(viewer.archive_title({"display_name": "小明"}), "我的朋友圈 · 小明")

    def test_title_without_name(self):
        self.assertEqual(viewer.archive_title({}), "我的朋友圈")
        self.assertEqual(viewer.archive_title({"display_name": "  "}), "我的朋友圈")

    def test_meta_counts_and_range(self):
        t1 = 1615190400
        t2 = 1793000000
        timeline = {
            "count": 3,
            "generated_at": "2026-12-17T04:22:31.123456",
            "stats": {"recovered_deleted_posts": 2},
            "posts": [
                {"create_time": t1, "deleted": True},
                {"create_time": t2, "deleted": True},
                {"create_time": t1},
            ],
        }
        meta = viewer.archive_meta(timeline)
        self.assertIn("共 3 条朋友圈", meta)
        self.assertIn("含 2 条已删除恢复", meta)
        self.assertIn("生成于 2026-12-17 04:22:31", meta)
        self.assertIn(time.strftime("%Y-%m-%d", time.localtime(t1)), meta)
        self.assertIn(time.strftime("%Y-%m-%d", time.localtime(t2)), meta)

    def test_meta_falls_back_to_stats(self):
        timeline = {"count": 1, "stats": {"recovered_deleted_posts": 1}, "posts": [{"create_time": 0}]}
        meta = viewer.archive_meta(timeline)
        self.assertIn("共 1 条朋友圈", meta)
        self.assertIn("含 1 条已删除恢复", meta)
        self.assertNotIn("生成于", meta)

    def test_meta_empty(self):
        self.assertEqual(viewer.archive_meta({"posts": [], "count": 0}), "共 0 条朋友圈")


class GroupPostsTest(unittest.TestCase):
    def test_groups_desc_by_year(self):
        posts = [
            {"id": "a", "create_time": 1600000000, "create_time_str": "2020-09-13 20:00:00"},
            {"id": "b", "create_time": 1700000000, "create_time_str": "2023-11-14 22:13:20"},
            {"id": "c", "create_time": 1650000000, "create_time_str": "2022-04-15 10:00:00"},
            {"id": "d", "create_time": 1610000000, "create_time_str": "2021-01-07 08:00:00"},
        ]
        groups = viewer.group_posts_by_year(posts)
        self.assertEqual([y for y, _ in groups], ["2023", "2022", "2021", "2020"])
        self.assertEqual([p["id"] for _, items in groups for p in items], ["b", "c", "d", "a"])

    def test_fallbacks_to_timestamp_and_unknown(self):
        posts = [
            {"id": "x", "create_time": 0},
            {"id": "y", "create_time": 1700000000},
        ]
        groups = dict(viewer.group_posts_by_year(posts))
        self.assertIn("未知", groups)
        self.assertIn(time.strftime("%Y", time.localtime(1700000000)), groups)


class InteractionsTest(unittest.TestCase):
    def test_split_likes_and_talks(self):
        post = {
            "comments": [
                {"type": 1, "from_nickname": "甲"},
                {"type": 2, "from_nickname": "乙", "content": "好看"},
                {"type": 1, "from_display": "丙"},
                "garbage",
            ]
        }
        likes, talks = viewer.split_interactions(post)
        self.assertEqual([viewer.interaction_name(x) for x in likes], ["甲", "丙"])
        self.assertEqual(len(talks), 1)

    def test_comment_line_plain_and_reply(self):
        self.assertEqual(
            viewer.comment_line({"from_nickname": "甲", "content": "好看"}),
            "甲：好看",
        )
        self.assertEqual(
            viewer.comment_line({"from_nickname": "甲", "to_nickname": "乙", "content": "谢谢"}),
            "甲 回复 乙：谢谢",
        )

    def test_comment_line_uses_display_and_username_fallbacks(self):
        self.assertEqual(
            viewer.comment_line({"from_display": "显示名", "to_display": "对方", "content": "hi"}),
            "显示名 回复 对方：hi",
        )
        self.assertEqual(viewer.comment_line({"from_username": "wxid_x", "content": ""}), "wxid_x：")
        self.assertEqual(viewer.comment_line({"content": "x"}), "未知：x")


class BadgesLocationLinkTest(unittest.TestCase):
    def test_badges_normal_type(self):
        badges = viewer.post_badges({"content_type": 1, "content_type_name": "图片"})
        self.assertEqual(badges, [("图片", "normal")])

    def test_badges_skips_text_and_links(self):
        self.assertEqual(viewer.post_badges({"content_type": 0, "content_type_name": "文字"}), [])
        self.assertEqual(viewer.post_badges({"content_type": 2, "content_type_name": "链接"}), [])

    def test_badges_deleted_and_private(self):
        badges = viewer.post_badges(
            {"deleted": True, "is_private": True, "content_type": 1, "content_type_name": "图片"}
        )
        self.assertEqual(badges, [("已删除 · 仅恢复互动", "deleted"), ("仅自己可见", "private")])

    def test_location(self):
        self.assertEqual(viewer.format_location(None), "")
        self.assertEqual(viewer.format_location({}), "")
        self.assertEqual(viewer.format_location({"poi_name": "西湖"}), "📍 西湖")
        self.assertEqual(
            viewer.format_location({"poi_name": "西湖", "latitude": "30.2", "longitude": "120.1"}),
            "📍 西湖",
        )
        self.assertEqual(
            viewer.format_location({"latitude": "30.2", "longitude": "120.1"}), "📍 30.2, 120.1"
        )
        self.assertEqual(viewer.format_location({"latitude": "0", "longitude": "0"}), "")

    def test_link_fields(self):
        self.assertIsNone(viewer.link_fields(None))
        self.assertIsNone(viewer.link_fields({}))
        link = {
            "title": "文章",
            "description": "摘要",
            "appname": "公众号",
            "url": "https://example.com/a",
        }
        self.assertEqual(
            viewer.link_fields(link),
            {
                "title": "文章",
                "desc": "摘要",
                "appname": "公众号",
                "url": "https://example.com/a",
            },
        )
        music = {"song_title": "歌名", "music_url": "https://example.com/m.mp3", "source_name": "音乐"}
        self.assertEqual(
            viewer.link_fields(music),
            {"title": "歌名", "desc": "", "appname": "音乐", "url": "https://example.com/m.mp3"},
        )


class MediaItemsTest(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.dir = Path(self._td.name)
        (self.dir / "media").mkdir()

    def tearDown(self):
        self._td.cleanup()

    def test_image_video_missing_and_traversal(self):
        (self.dir / "media" / "a.jpg").write_bytes(b"x")
        (self.dir / "media" / "v.mp4").write_bytes(b"v")
        post = {
            "media": [
                {"type": 1, "width": "800", "height": "600"},
                {"type": 4, "video_duration": "125"},
                {"type": 1},
                {"type": 1},
            ],
            "media_files": [
                {"index": 0, "kind": "image", "file": "media/a.jpg"},
                {"index": 1, "kind": "video", "file": "media/v.mp4"},
                {"index": 2, "kind": "image", "file": "../../etc/passwd"},
                {"index": 3, "kind": "image", "file": "media/nope.jpg", "error": "解密失败"},
            ],
        }
        items = viewer.media_items(post, self.dir)
        self.assertEqual(len(items), 4)
        self.assertEqual(items[0]["kind"], "image")
        self.assertEqual(items[0]["path"], (self.dir / "media" / "a.jpg").resolve())
        self.assertEqual(items[0]["width"], 800)
        self.assertEqual(items[1]["kind"], "video")
        self.assertEqual(items[1]["duration"], "2:05")
        self.assertEqual(items[2]["kind"], "missing")
        self.assertIn("未在本地缓存", items[2]["note"])
        self.assertEqual(items[3]["kind"], "missing")
        self.assertEqual(items[3]["note"], "解密失败")

    def test_video_detected_by_duration(self):
        (self.dir / "media" / "v.mp4").write_bytes(b"v")
        post = {
            "media": [{"type": 1, "video_duration": "12"}],
            "media_files": [{"index": 0, "file": "media/v.mp4"}],
        }
        items = viewer.media_items(post, self.dir)
        self.assertEqual(items[0]["kind"], "video")
        self.assertEqual(items[0]["duration"], "0:12")

    def test_format_media_duration(self):
        self.assertEqual(viewer.format_media_duration("125"), "2:05")
        self.assertEqual(viewer.format_media_duration(0), "")
        self.assertEqual(viewer.format_media_duration("bad"), "")
        self.assertEqual(viewer.format_media_duration("59.9"), "0:59")


class ThumbnailTest(unittest.TestCase):
    def test_thumbnail_and_preview_png(self):
        if not viewer.HAS_PIL:
            self.skipTest("Pillow 未安装")
        from PIL import Image

        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "pic.png"
            Image.new("RGB", (900, 600), (10, 120, 200)).save(path)
            thumb = viewer.make_thumbnail(path, max_w=200, max_h=200, square=True)
            self.assertIsNotNone(thumb)
            self.assertTrue(thumb.startswith(b"\x89PNG"))
            with Image.open(io.BytesIO(thumb)) as im:
                self.assertEqual(im.size, (200, 200))
            wide = viewer.make_thumbnail(path, max_w=300, max_h=180, square=False)
            self.assertIsNotNone(wide)
            with Image.open(io.BytesIO(wide)) as im:
                self.assertLessEqual(im.size[0], 300)
                self.assertLessEqual(im.size[1], 180)
                self.assertEqual(im.size, (270, 180))
            preview = viewer.make_preview(path, max_w=400, max_h=300)
            self.assertIsNotNone(preview)
            with Image.open(io.BytesIO(preview)) as im:
                self.assertEqual(im.size, (400, 267))

    def test_bad_image_returns_none(self):
        if not viewer.HAS_PIL:
            self.skipTest("Pillow 未安装")
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "bad.jpg"
            path.write_bytes(b"not an image")
            self.assertIsNone(viewer.make_thumbnail(path))
            self.assertIsNone(viewer.make_preview(path))


if __name__ == "__main__":
    unittest.main()
