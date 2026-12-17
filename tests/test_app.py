import unittest

from _fixtures import WXID

from wechat_moments import app, paths


class StatusDisplayTest(unittest.TestCase):
    def test_verified(self):
        color, text = app.status_display({"state": "verified", "detail": "密钥已就绪"})
        self.assertEqual(color, app.COLORS["green"])
        self.assertIn("就绪", text)

    def test_missing(self):
        color, text = app.status_display({"state": "missing", "detail": "x"})
        self.assertEqual(color, app.COLORS["orange"])
        self.assertIn("尚未提取密钥", text)

    def test_invalid_includes_detail(self):
        color, text = app.status_display({"state": "invalid", "detail": "不匹配"})
        self.assertEqual(color, app.COLORS["red"])
        self.assertIn("不匹配", text)

    def test_no_db(self):
        color, text = app.status_display({"state": "no_db", "detail": "缺少 sns.db"})
        self.assertEqual(color, app.COLORS["red"])
        self.assertIn("缺少 sns.db", text)

    def test_unknown(self):
        color, text = app.status_display({})
        self.assertEqual(color, app.COLORS["red"])
        self.assertIn("未知", text)


class TextFormattingTest(unittest.TestCase):
    def test_account_display(self):
        acct = paths.Account(root=paths.Path("/tmp/wxid_abc_1234"), wxid="wxid_abc")
        text = app.account_display(acct)
        self.assertIn("wxid_abc", text)
        self.assertIn("wxid_abc_1234", text)

    def test_format_export_line_none(self):
        self.assertIn("尚未导出", app.format_export_line(None))

    def test_format_export_line_with_summary(self):
        line = app.format_export_line(
            {
                "generated_at": "2026-12-17T10:20:30+08:00",
                "posts": 8,
                "recovered_deleted_posts": 1,
            }
        )
        self.assertIn("2026-12-17 10:20:30", line)
        self.assertIn("8 条朋友圈", line)
        self.assertIn("已删除恢复 1 条", line)

    def test_format_export_line_without_recovered(self):
        line = app.format_export_line({"generated_at": "2026-12-17T10:20:30", "posts": 2})
        self.assertIn("2 条朋友圈", line)
        self.assertNotIn("已删除恢复", line)

    def test_format_summary_full(self):
        summary = {
            "posts": 8,
            "recovered_deleted_posts": 1,
            "likes_total": 81,
            "comments_total": 14,
            "parsed_ok": 30,
            "parse_failed": 2,
            "media_written": 6,
            "media_downloaded": 3,
            "media_missing_image": 1,
            "media_missing_video": 2,
            "media_failed": 0,
            "media_download_failed": 4,
            "media_v2_locked": 5,
            "media_errors": ["boom"],
        }
        text = app.format_summary(summary)
        self.assertIn("8 条朋友圈", text)
        self.assertIn("已删除恢复 1 条", text)
        self.assertIn("赞 81 · 评论 14", text)
        self.assertIn("失败 2 行", text)
        self.assertIn("写入 6 个", text)
        self.assertIn("CDN 补全 3 个", text)
        self.assertIn("缺失/失败 7 个", text)
        self.assertIn("V2 加密未解密 5 个", text)
        self.assertIn("boom", text)

    def test_format_summary_minimal(self):
        text = app.format_summary({"posts": 0})
        self.assertIn("0 条朋友圈", text)
        self.assertNotIn("CDN", text)
        self.assertNotIn("V2", text)
        self.assertEqual(len(text.splitlines()), 3)


class AutoFlowActionTest(unittest.TestCase):
    def test_mac_verified_generates(self):
        self.assertEqual(app.auto_flow_action("verified", is_mac=True, is_win=False), "generate")

    def test_mac_missing_or_invalid_captures(self):
        for kind in ("missing", "invalid", None):
            self.assertEqual(app.auto_flow_action(kind, is_mac=True, is_win=False), "capture")

    def test_win_verified_scans(self):
        self.assertEqual(app.auto_flow_action("verified", is_mac=False, is_win=True), "scan")

    def test_win_missing_extracts(self):
        for kind in ("missing", "invalid", None):
            self.assertEqual(app.auto_flow_action(kind, is_mac=False, is_win=True), "extract")

    def test_no_db_any_platform(self):
        self.assertEqual(app.auto_flow_action("no_db", is_mac=True, is_win=False), "no_db")
        self.assertEqual(app.auto_flow_action("no_db", is_mac=False, is_win=True), "no_db")

    def test_other_platform(self):
        self.assertEqual(app.auto_flow_action("verified", is_mac=False, is_win=False), "generate")
        self.assertEqual(app.auto_flow_action("missing", is_mac=False, is_win=False), "manual_keys")


if __name__ == "__main__":
    unittest.main()
