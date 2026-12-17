import base64
import sqlite3
import tempfile
import unittest
from pathlib import Path

from _fixtures import (
    WXID,
    build_contact_sqlite,
    build_sns_sqlite,
    make_image_media_xml,
    make_sns_xml,
    make_video_media_xml,
)
from wechat_moments import sns
from wechat_moments.errors import ScanError

try:
    from compression import zstd as _zstd

    def zstd_compress(data: bytes) -> bytes:
        return _zstd.compress(data)
except ImportError:  # pragma: no cover
    try:
        import zstandard as _zs

        def zstd_compress(data: bytes) -> bytes:
            return _zs.ZstdCompressor().compress(data)
    except ImportError:
        zstd_compress = None

FRIEND = "wxid_friend01"
_FULL_MASK = (1 << 64) - 1


def _make_tid(ts_sec: int, low: int = 0) -> int:
    unsigned = ((int(ts_sec) * 1000) << 23) | (low & ((1 << 23) - 1))
    return unsigned - (1 << 64) if unsigned >= (1 << 63) else unsigned


def _user_comment_xml(
    ctype: int,
    username: str,
    nickname: str,
    ctime: int,
    content: str = "",
    comment_id: str = "0",
    ref_id: str = "0",
    ref_username: str = "",
    deleted: int = 0,
) -> str:
    ref_user = f"<ref_username>{ref_username}</ref_username>" if ref_username else ""
    return (
        "<user_comment>"
        f"<comment_id>{comment_id}</comment_id>"
        f"<username>{username}</username><nickname>{nickname}</nickname>"
        f"<content>{content}</content><type>{ctype}</type>"
        f"<create_time>{ctime}</create_time>"
        f"<ref_comment_id>{ref_id}</ref_comment_id>{ref_user}"
        f"<b_deleted>{deleted}</b_deleted>"
        "</user_comment>"
    )


class DecodeContentTest(unittest.TestCase):
    SAMPLE = make_sns_xml("t1", WXID, 1700000000, desc="hello", content_type=2)

    def test_none_and_empty(self):
        self.assertEqual(sns.decode_content_blob(None), "")
        self.assertEqual(sns.decode_content_blob(""), "")
        self.assertEqual(sns.decode_content_blob(b""), "")

    def test_plain_str_and_bytes(self):
        self.assertEqual(sns.decode_content_blob(self.SAMPLE), self.SAMPLE)
        self.assertEqual(sns.decode_content_blob(self.SAMPLE.encode("utf-8")), self.SAMPLE)
        self.assertEqual(sns.decode_content_blob(bytearray(self.SAMPLE.encode())), self.SAMPLE)

    def test_html_unescape_str(self):
        escaped = self.SAMPLE.replace("hello", "a &lt; b &amp; c")
        out = sns.decode_content_blob(escaped)
        self.assertIn("a < b & c", out)

    def test_hex_and_base64(self):
        raw = self.SAMPLE.encode("utf-8")
        self.assertEqual(sns.decode_content_blob(raw.hex()), self.SAMPLE)
        self.assertEqual(sns.decode_content_blob(" " + raw.hex().upper() + "\n"), self.SAMPLE)
        b64 = base64.b64encode(raw).decode("ascii")
        self.assertEqual(sns.decode_content_blob(b64), self.SAMPLE)

    def test_plain_text_passthrough(self):
        self.assertEqual(sns.decode_content_blob("just some text"), "just some text")
        self.assertEqual(sns.decode_content_blob("a & b"), "a & b")

    @unittest.skipIf(zstd_compress is None, "当前 Python 无 zstd 支持")
    def test_zstd_blob(self):
        compressed = zstd_compress(self.SAMPLE.encode("utf-8"))
        self.assertTrue(compressed.startswith(b"\x28\xb5\x2f\xfd"))
        self.assertEqual(sns.decode_content_blob(compressed), self.SAMPLE)
        self.assertTrue(sns.zstd_available())

    def test_corrupt_zstd_raises(self):
        with self.assertRaises(ScanError):
            sns.decode_content_blob(b"\x28\xb5\x2f\xfd" + bytes(range(256))[:80])


class SanitizeTest(unittest.TestCase):
    def test_control_chars_and_bare_amp(self):
        out = sns.sanitize_pseudo_xml("<a>x\x01y & z</a>")
        self.assertNotIn("\x01", out)
        self.assertIn("&amp;", out)
        self.assertEqual(sns.sanitize_pseudo_xml("<a>&amp;</a>"), "<a>&amp;</a>")

    def test_cdata_preserved(self):
        src = '<contentDesc><![CDATA[<b>hi</b> & stuff]]></contentDesc>'
        self.assertEqual(sns.sanitize_pseudo_xml(src), src)

    def test_text_only_node_lt_gt_escaped(self):
        out = sns.sanitize_pseudo_xml("<contentDesc>a < b > c</contentDesc>")
        self.assertEqual(out, "<contentDesc>a &lt; b &gt; c</contentDesc>")

    def test_cdata_mixed_with_text(self):
        src = "<contentDesc>head <![CDATA[<i>x</i>]]> tail & more</contentDesc>"
        out = sns.sanitize_pseudo_xml(src)
        self.assertEqual(out, "<contentDesc>head <![CDATA[<i>x</i>]]> tail &amp; more</contentDesc>")


class ParseTimelineXmlTest(unittest.TestCase):
    def test_full_post(self):
        media = make_image_media_xml(
            800, 600, 12345, url="http://example.invalid/a.jpg", md5="abc123", key="k1", thumb_key="tk1"
        )
        loc = '<location latitude="31.23" longitude="121.47" poiName="外滩"/>'
        link = (
            "<title>文章标题</title><description>摘要</description>"
            "<url>http://example.invalid/post</url><appname>某App</appname><sourceName>来源</sourceName>"
        )
        xml = make_sns_xml(
            "t1", WXID, 1700000000, desc="今天天气不错 & <好>", content_type=1,
            nickname="小明", media_xml=media, location_xml=loc, private=1, link_xml=link,
        )
        p = sns.parse_timeline_xml(xml)
        self.assertIsNotNone(p)
        self.assertEqual(p["id"], "t1")
        self.assertEqual(p["username"], WXID)
        self.assertEqual(p["nickname"], "小明")
        self.assertEqual(p["create_time"], 1700000000)
        self.assertEqual(p["date"], sns._fmt_date(1700000000))
        self.assertRegex(p["date"], r"^2023-11-1[45]$")
        self.assertEqual(p["content_desc"], "今天天气不错 & <好>")
        self.assertEqual(p["content_type"], 1)
        self.assertEqual(p["content_type_name"], "图文")
        self.assertTrue(p["is_private"])
        self.assertEqual(p["location"], {"latitude": "31.23", "longitude": "121.47", "poi_name": "外滩"})
        self.assertEqual(len(p["media"]), 1)
        m = p["media"][0]
        self.assertEqual(m["type"], "2")
        self.assertEqual(m["thumb_url"], "http://example.invalid/thumb.jpg")
        self.assertEqual(m["thumb_key"], "tk1")
        self.assertEqual(m["url"], "http://example.invalid/a.jpg")
        self.assertEqual(m["url_md5"], "abc123")
        self.assertEqual(m["url_key"], "k1")
        self.assertEqual((m["width"], m["height"], m["total_size"]), ("800", "600", "12345"))
        self.assertEqual(p["link"]["title"], "文章标题")
        self.assertEqual(p["link"]["url"], "http://example.invalid/post")
        self.assertEqual(p["link"]["source_name"], "来源")

    def test_video_media(self):
        media = make_video_media_xml(1280, 720, 999999, md5="vidmd5", duration=25)
        xml = make_sns_xml("t2", WXID, 1700000100, desc="视频", content_type=15, media_xml=media)
        p = sns.parse_timeline_xml(xml)
        self.assertEqual(p["content_type_name"], "视频")
        self.assertEqual(p["media"][0]["type"], "4")
        self.assertEqual(p["media"][0]["video_duration"], "25")
        self.assertEqual(p["media"][0]["url_md5"], "vidmd5")
        self.assertFalse(p["is_private"])
        self.assertIsNone(p["location"])
        self.assertIsNone(p["link"])

    def test_bare_amp_and_angle_in_desc(self):
        xml = make_sns_xml("t3", WXID, 1700000200, raw_desc="a & b < c > d")
        p = sns.parse_timeline_xml(xml)
        self.assertEqual(p["content_desc"], "a & b < c > d")

    def test_cdata_desc(self):
        xml = make_sns_xml("t4", WXID, 1700000200, raw_desc="<![CDATA[<b>bold</b> & raw]]>")
        p = sns.parse_timeline_xml(xml)
        self.assertEqual(p["content_desc"], "<b>bold</b> & raw")

    def test_html_escaped_content_column(self):
        xml = make_sns_xml("t5", WXID, 1700000200, desc="x")
        escaped_xml = xml.replace("<contentDesc>x</contentDesc>", "<contentDesc>&lt;em&gt;y&lt;/em&gt;</contentDesc>")
        p = sns.parse_timeline_xml(escaped_xml)
        self.assertEqual(p["content_desc"], "<em>y</em>")

    def test_username_fallback_userName_element(self):
        xml = (
            "<TimelineObject><id>t6</id><userName>" + FRIEND + "</userName>"
            "<createTime>1700000300</createTime><contentDesc>hi</contentDesc>"
            "<ContentObject><type>2</type></ContentObject></TimelineObject>"
        )
        p = sns.parse_timeline_xml(xml)
        self.assertEqual(p["username"], FRIEND)

    def test_unknown_content_type(self):
        xml = make_sns_xml("t7", WXID, 1700000400, desc="x", content_type=99)
        self.assertEqual(sns.parse_timeline_xml(xml)["content_type_name"], "未知(99)")

    def test_xxe_rejected(self):
        evil = (
            '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
            "<TimelineObject><id>x</id><username>" + WXID + "</username>"
            "<createTime>1</createTime><contentDesc>&xxe;</contentDesc></TimelineObject>"
        )
        self.assertIsNone(sns.parse_timeline_xml(evil))
        self.assertIsNone(sns.parse_timeline_xml(evil.encode("utf-8")))
        self.assertIsNone(sns.parse_timeline_xml(base64.b64encode(evil.encode()).decode()))

    def test_too_large_rejected(self):
        big = make_sns_xml("big", WXID, 1, raw_desc="a" * (sns.XML_MAX_LEN + 10))
        self.assertGreater(len(big), sns.XML_MAX_LEN)
        self.assertIsNone(sns.parse_timeline_xml(big))
        edge = make_sns_xml("edge", WXID, 1, raw_desc="a" * (sns.XML_MAX_LEN - 260))
        self.assertLessEqual(len(edge), sns.XML_MAX_LEN)
        self.assertIsNotNone(sns.parse_timeline_xml(edge))

    def test_image_only_content_type(self):
        media = make_image_media_xml(1000, 900, 1234, url="http://example.invalid/p.jpg")
        xml = make_sns_xml("t8", WXID, 1700000500, desc="", content_type=7, media_xml=media)
        p = sns.parse_timeline_xml(xml)
        self.assertEqual(p["content_type_name"], "图片")
        self.assertEqual(len(p["media"]), 1)
        self.assertEqual(p["embedded_comments"], [])

    def test_finder_feed_media_not_mixed_into_post_media(self):
        finder = (
            "<finderFeed><nickname>视频号</nickname><mediaList><media>"
            "<mediaType>4</mediaType><url>http://example.invalid/f.mp4</url>"
            "</media></mediaList></finderFeed>"
        )
        xml = make_sns_xml("t9", WXID, 1700000600, desc="视频号", content_type=28, link_xml=finder)
        p = sns.parse_timeline_xml(xml)
        self.assertEqual(p["content_type_name"], "短视频")
        self.assertEqual(p["media"], [])

    def test_embedded_likes_and_comments(self):
        likes = _user_comment_xml(1, FRIEND, "好友", 1700000010)
        comments = "".join(
            [
                _user_comment_xml(2, FRIEND, "好友", 1700000020, "真好看", comment_id="3"),
                _user_comment_xml(
                    2, WXID, "我", 1700000030, "谢谢", comment_id="4",
                    ref_id="3", ref_username=FRIEND,
                ),
                _user_comment_xml(2, FRIEND, "好友", 1700000040, "撤回的", comment_id="5", deleted=1),
            ]
        )
        xml = make_sns_xml(
            "t10", WXID, 1700000000, desc="hi", content_type=2,
            local_extra_xml=(
                f"<like_user_list>{likes}</like_user_list>"
                f"<comment_user_list>{comments}</comment_user_list>"
            ),
        )
        p = sns.parse_timeline_xml(xml)
        ec = p["embedded_comments"]
        self.assertEqual(len(ec), 3)
        self.assertEqual(ec[0]["type"], 1)
        self.assertEqual(ec[0]["from_username"], FRIEND)
        self.assertEqual(ec[0]["type_name"], "点赞")
        reply = ec[2]
        self.assertEqual(reply["type"], 2)
        self.assertEqual(reply["content"], "谢谢")
        self.assertEqual(reply["to_username"], FRIEND)
        self.assertEqual(reply["to_nickname"], "好友")
        self.assertEqual(reply["type_name"], "评论")
        self.assertEqual(reply["create_time_str"], sns._fmt_time(1700000030))

    def test_malformed_and_empty(self):
        self.assertIsNone(sns.parse_timeline_xml("<TimelineObject><id>x"))
        self.assertIsNone(sns.parse_timeline_xml("<Other><id>x</id></Other>"))
        self.assertIsNone(sns.parse_timeline_xml(""))
        self.assertIsNone(sns.parse_timeline_xml(None))


class CollectPostsTest(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)
        self.sns_db = self.tmp / "sns.db"
        self.contact_db = self.tmp / "contact.db"
        build_contact_sqlite(
            self.contact_db,
            [
                (WXID, "我自己", "我的昵称"),
                (FRIEND, "好友备注", "好友昵称"),
                ("wxid_other", "", "路人"),
            ],
        )

    def tearDown(self):
        self._td.cleanup()

    def _build(self, **kw):
        media = make_image_media_xml(800, 600, 1000, url="http://example.invalid/1.jpg")
        own_media = make_sns_xml("t1", WXID, 1700000000, desc="我的图文", content_type=1, nickname="我的昵称", media_xml=media)
        own_text = make_sns_xml("t2", WXID, 1700000500, desc="我的纯文本", content_type=2, nickname="我的昵称")
        friend_text = make_sns_xml("t3", FRIEND, 1700001000, desc="好友的", content_type=2, nickname="好友")
        rows = [
            ("t1", WXID, own_media),
            ("t2", WXID, own_text),
            ("t3", FRIEND, friend_text),
            ("t4", WXID, b"not xml at all"),
        ]
        comments = [
            ("t1", 1700000010, 1, FRIEND, "好友", "", "", "", 0),
            ("t1", 1700000020, 2, FRIEND, "好友", WXID, "我", "真好看", 0),
            ("t1", 1700000030, 2, WXID, "我", FRIEND, "好友", "已删评论", 1),
            ("t1", 1700000020, 2, FRIEND, "好友", WXID, "我", "真好看", 0),
            ("t2", 1700000050, 1, "wxid_other", "路人", "", "", "", 0),
        ]
        build_sns_sqlite(self.sns_db, rows, comments=comments, **kw)

    def test_filter_own_posts(self):
        self._build()
        data = sns.collect_posts(self.sns_db, self.contact_db, me=WXID)
        tids = [p["tid"] for p in data.posts]
        self.assertEqual(tids, ["t1", "t2"])
        self.assertEqual(data.stats.own_posts, 2)
        self.assertEqual(data.stats.other_posts, 1)
        self.assertEqual(data.stats.parse_failed, 1)
        self.assertEqual(data.stats.parsed_ok, 3)
        self.assertEqual(data.display_name, "我自己")
        p1 = data.posts[0]
        self.assertEqual(p1["likes_count"], 1)
        self.assertEqual(p1["comments_count"], 1)
        c = [x for x in p1["comments"] if x["type"] == 2][0]
        self.assertEqual(c["content"], "真好看")
        self.assertEqual(c["from_display"], "好友备注")
        self.assertEqual(c["to_display"], "我自己")
        self.assertEqual(data.stats.likes_total, 2)
        self.assertEqual(data.stats.comments_total, 1)
        p2 = data.posts[1]
        self.assertEqual(p2["likes_count"], 1)
        self.assertEqual(p2["comments"][0]["from_display"], "路人")

    def test_include_all(self):
        self._build()
        data = sns.collect_posts(self.sns_db, self.contact_db, me=WXID, include_all=True)
        self.assertEqual([p["tid"] for p in data.posts], ["t1", "t2", "t3"])
        self.assertEqual(data.stats.own_posts, 2)

    def test_no_me_keeps_all(self):
        self._build()
        data = sns.collect_posts(self.sns_db, None)
        self.assertEqual(len(data.posts), 3)
        self.assertEqual(data.display_name, "朋友圈")
        self.assertEqual(data.me, "")

    def test_extra_timeline_table_and_dedupe(self):
        dup = make_sns_xml("t1", WXID, 1700000000, desc="重复")
        extra = make_sns_xml("t9", WXID, 1700002000, desc="临时表", content_type=2, nickname="我的昵称")
        self._build(timeline_extra_rows=[("t1", WXID, dup), ("t9", WXID, extra)])
        data = sns.collect_posts(self.sns_db, self.contact_db, me=WXID)
        self.assertEqual(data.stats.timeline_tables, ["SnsTimeLine", "SnsTimeLine_tmp"])
        self.assertEqual(data.stats.duplicates, 1)
        self.assertEqual([p["tid"] for p in data.posts], ["t1", "t2", "t9"])
        self.assertEqual(data.posts[-1]["source_table"], "SnsTimeLine_tmp")

    def test_invalid_contact_db_ignored(self):
        self._build()
        bad = self.tmp / "bad_contact.db"
        bad.write_bytes(b"junk")
        data = sns.collect_posts(self.sns_db, bad, me=WXID)
        self.assertEqual(data.contacts, {})
        self.assertEqual(len(data.posts), 2)
        self.assertEqual(data.display_name, "我的昵称")

    def test_missing_files_and_no_table(self):
        with self.assertRaises(ScanError):
            sns.collect_posts(self.tmp / "nope.db", None, me=WXID)
        empty = self.tmp / "empty.db"
        conn = sqlite3.connect(str(empty))
        conn.execute("CREATE TABLE other (x)")
        conn.commit()
        conn.close()
        with self.assertRaises(ScanError):
            sns.collect_posts(empty, None, me=WXID)

    def test_zstd_rows_in_db(self):
        if zstd_compress is None:
            self.skipTest("当前 Python 无 zstd 支持")
        xml = make_sns_xml("tz", WXID, 1700003000, desc="压缩的", content_type=2, nickname="我的昵称")
        build_sns_sqlite(self.sns_db, [("tz", WXID, zstd_compress(xml.encode("utf-8")))])
        data = sns.collect_posts(self.sns_db, self.contact_db, me=WXID)
        self.assertEqual(len(data.posts), 1)
        self.assertEqual(data.posts[0]["content_desc"], "压缩的")

    def test_integer_feed_id_matches_string_tid(self):
        xml = make_sns_xml("123456", WXID, 1700000000, desc="整数 tid", content_type=2, nickname="我的昵称")
        db = self.tmp / "intsns.db"
        conn = sqlite3.connect(str(db))
        conn.execute("CREATE TABLE SnsTimeLine (tid INTEGER, user_name TEXT, content BLOB)")
        conn.execute(
            "CREATE TABLE SnsMessage_tmp3 (feed_id INTEGER, create_time INTEGER, type INTEGER,"
            " from_username TEXT, from_nickname TEXT, to_username TEXT, to_nickname TEXT,"
            " content TEXT, del_status INTEGER)"
        )
        conn.execute("INSERT INTO SnsTimeLine(tid, user_name, content) VALUES (?,?,?)", (123456, WXID, xml))
        conn.execute(
            "INSERT INTO SnsMessage_tmp3 VALUES (?,?,?,?,?,?,?,?,?)",
            (123456, 1700000050, 1, FRIEND, "好友", "", "", "", 0),
        )
        conn.execute(
            "INSERT INTO SnsMessage_tmp3 VALUES (?,?,?,?,?,?,?,?,?)",
            (123456, 1700000060, 2, FRIEND, "好友", WXID, "我", "不错", 0),
        )
        conn.commit()
        conn.close()
        data = sns.collect_posts(db, self.contact_db, me=WXID)
        self.assertEqual(len(data.posts), 1)
        p = data.posts[0]
        self.assertEqual(p["likes_count"], 1)
        self.assertEqual(p["comments_count"], 1)
        self.assertEqual(p["comments"][1]["content"], "不错")

    def test_embedded_comments_merged_and_deduped(self):
        likes = _user_comment_xml(1, FRIEND, "好友", 1700000010)
        comment_xml = _user_comment_xml(2, FRIEND, "好友", 1700000020, "内嵌评论", comment_id="3")
        own = make_sns_xml(
            "t1", WXID, 1700000000, desc="我的图文", content_type=2, nickname="我的昵称",
            local_extra_xml=(
                f"<like_user_list>{likes}</like_user_list>"
                f"<comment_user_list>{comment_xml}</comment_user_list>"
            ),
        )
        comments = [
            ("t1", 1700000010, 1, FRIEND, "好友", WXID, "我", "", 0),
            ("t1", 1700000020, 2, FRIEND, "好友", WXID, "我", "内嵌评论", 0),
            ("t1", 1700000030, 2, "wxid_other", "路人", WXID, "我", "数据库评论", 0),
        ]
        build_sns_sqlite(self.sns_db, [("t1", WXID, own)], comments=comments)
        data = sns.collect_posts(self.sns_db, self.contact_db, me=WXID)
        p = data.posts[0]
        self.assertEqual(p["likes_count"], 1)
        self.assertEqual(p["comments_count"], 2)
        self.assertNotIn("embedded_comments", p)
        contents = [c["content"] for c in p["comments"] if c["type"] == 2]
        self.assertEqual(contents, ["内嵌评论", "数据库评论"])

    def test_text_column_and_null_content(self):
        self._build()
        conn = sqlite3.connect(str(self.sns_db))
        conn.execute("UPDATE SnsTimeLine SET content = CAST(content AS TEXT) WHERE tid = 't2'")
        conn.commit()
        conn.close()
        data = sns.collect_posts(self.sns_db, self.contact_db, me=WXID)
        self.assertEqual(len(data.posts), 2)
        self.assertEqual(data.posts[1]["content_desc"], "我的纯文本")

    def test_tid_to_timestamp(self):
        self.assertEqual(sns.tid_to_timestamp(_make_tid(1700001000, low=5)), 1700001000)
        self.assertEqual(sns.tid_to_timestamp("not-a-tid"), 0)
        self.assertEqual(sns.tid_to_timestamp(None), 0)
        # 真实已删除本人帖 tid（2026-09-09）应落在合理时间范围
        ts = sns.tid_to_timestamp(-3439960192111529401)
        self.assertGreater(ts, 1700000000)

    def test_recover_deleted_own_post_from_notifications(self):
        present_tid = _make_tid(1700000000, low=1)
        deleted_tid = _make_tid(1700001000, low=5)
        friend_tid = _make_tid(1700002000, low=7)
        reply_tid = _make_tid(1700003000, low=9)
        xml = make_sns_xml(
            str(present_tid), WXID, 1700000000, desc="现存帖子", content_type=2, nickname="我的昵称"
        )
        db = self.tmp / "deleted_sns.db"
        conn = sqlite3.connect(str(db))
        conn.execute("CREATE TABLE SnsTimeLine (tid INTEGER, user_name TEXT, content BLOB)")
        conn.execute(
            "CREATE TABLE SnsMessage_tmp3 (feed_id INTEGER, create_time INTEGER, type INTEGER,"
            " from_username TEXT, from_nickname TEXT, to_username TEXT, to_nickname TEXT,"
            " content TEXT, del_status INTEGER, is_relative_me INTEGER, comment_flag INTEGER)"
        )
        conn.execute("INSERT INTO SnsTimeLine(tid, user_name, content) VALUES (?,?,?)", (present_tid, WXID, xml))
        rows = [
            # 现存帖子的点赞应合并到时间线帖子，而不是重复恢复
            (present_tid, 1700000010, 1, FRIEND, "好友", WXID, "我", "", 0, 1, 131072),
            # 已删除本人帖：20 个赞里简化成 1 赞 + 1 评论（含重复与撤回）
            (deleted_tid, 1700001010, 1, FRIEND, "好友", WXID, "我", "", 0, 1, 131072),
            (deleted_tid, 1700001020, 2, FRIEND, "好友", WXID, "我", "测试评论", 0, 1, 131072),
            (deleted_tid, 1700001020, 2, FRIEND, "好友", WXID, "我", "测试评论", 0, 1, 131072),
            (deleted_tid, 1700001030, 2, "wxid_other", "路人", WXID, "我", "已撤回", 1, 1, 131072),
            # 朋友帖子上的评论：rel=0, flag=0，不应被当成已删除本人帖
            (friend_tid, 1700002010, 2, FRIEND, "好友", WXID, "我", "朋友帖评论", 0, 0, 0),
            # 回复本人评论：rel=1 但 flag 无 131072，也不应恢复
            (reply_tid, 1700003010, 2, FRIEND, "好友", WXID, "我", "回复评论", 0, 1, 0),
            (reply_tid, 1700003020, 1, FRIEND, "好友", WXID, "我", "", 0, 0, 0),
        ]
        conn.executemany("INSERT INTO SnsMessage_tmp3 VALUES (?,?,?,?,?,?,?,?,?,?,?)", rows)
        conn.commit()
        conn.close()

        data = sns.collect_posts(db, self.contact_db, me=WXID)
        self.assertEqual([p["tid"] for p in data.posts], [str(present_tid), str(deleted_tid)])
        self.assertEqual(data.stats.recovered_deleted_posts, 1)
        self.assertEqual(data.stats.own_posts, 2)
        self.assertEqual(data.stats.other_posts, 0)
        self.assertEqual(data.stats.likes_total, 2)
        self.assertEqual(data.stats.comments_total, 1)

        present = data.posts[0]
        self.assertFalse(present.get("deleted"))
        self.assertEqual(present["likes_count"], 1)

        p = data.posts[1]
        self.assertTrue(p["deleted"])
        self.assertEqual(p["recovered_from"], "notifications")
        self.assertEqual(p["id"], str(deleted_tid & _FULL_MASK))
        self.assertEqual(p["create_time"], 1700001000)
        self.assertEqual(p["content_type"], -1)
        self.assertEqual(p["content_type_name"], "已删除 · 仅恢复互动")
        self.assertEqual(p["content_desc"], "")
        self.assertEqual(p["media"], [])
        self.assertEqual(p["likes_count"], 1)
        self.assertEqual(p["comments_count"], 1)
        talk = [c for c in p["comments"] if c["type"] == 2][0]
        self.assertEqual(talk["content"], "测试评论")
        self.assertEqual(talk["from_display"], "好友备注")
        self.assertEqual(talk["to_display"], "我自己")

        # 不提供 me 时不做已删除恢复
        all_data = sns.collect_posts(db, None)
        self.assertEqual(all_data.stats.recovered_deleted_posts, 0)
        self.assertEqual([p["tid"] for p in all_data.posts], [str(present_tid)])


if __name__ == "__main__":
    unittest.main()
