import types
import unittest
from unittest import mock

from wechat_moments import macui
MacUiError = macui.MacUiError


class FakeClock:
    def __init__(self):
        self.now = 0.0

    def time(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


class ParseWindowsTest(unittest.TestCase):
    def test_parse_windows(self):
        out = (
            "WeChat|0|0|1000|800\n"
            "Moments|656|215|492|678\n"
            "bad line\n"
            "NoCoords|a|b|c|d\n"
            "Zero|1|2|0|10\n"
            "  Spaced | 10 | 20 | 30 | 40  \n"
        )
        windows = macui.parse_windows(out)
        self.assertEqual(
            windows,
            [
                macui.WindowInfo("WeChat", 0, 0, 1000, 800),
                macui.WindowInfo("Moments", 656, 215, 492, 678),
                macui.WindowInfo("Spaced", 10, 20, 30, 40),
            ],
        )

    def test_find_moments_window(self):
        main = macui.WindowInfo("WeChat", 0, 0, 1000, 800)
        small = macui.WindowInfo("朋友圈", 100, 100, 300, 300)
        big = macui.WindowInfo("Moments", 656, 215, 492, 678)
        self.assertIsNone(macui.find_moments_window([main]))
        self.assertEqual(macui.find_moments_window([main, small, big]), big)
        self.assertEqual(macui.find_moments_window([main, small]), small)

    def test_avatar_click_point_matches_verified_layout(self):
        moments = macui.WindowInfo("Moments", 656, 215, 492, 678)
        x, y = macui.avatar_click_point(moments)
        self.assertAlmostEqual(x, 1130.0, places=3)
        self.assertAlmostEqual(y, 434.672, places=3)
        # 小窗口使用 18px 最小边距
        x2, _ = macui.avatar_click_point(macui.WindowInfo("Moments", 0, 0, 300, 400))
        self.assertEqual(x2, 282.0)

    def test_profile_card_rect_new_window(self):
        moments = macui.WindowInfo("Moments", 656, 215, 492, 678)
        main = macui.WindowInfo("WeChat", 0, 0, 1000, 800)
        card = macui.WindowInfo("WeChat", 1152, 388, 328, 328)
        before = [main, moments]
        after = [main, moments, card]
        self.assertEqual(macui.profile_card_rect(moments, before, after), card)

    def test_profile_card_rect_fallback_layout(self):
        moments = macui.WindowInfo("Moments", 656, 215, 492, 678)
        before = [macui.WindowInfo("WeChat", 0, 0, 1000, 800), moments]
        card = macui.profile_card_rect(moments, before, list(before))
        self.assertEqual((card.x, card.y, card.w, card.h), (1152.0, 388.0, 328.0, 328.0))
        self.assertEqual(card.center, (1316.0, 552.0))


class PlatformGuardTest(unittest.TestCase):
    def test_accessibility_false_off_darwin(self):
        with mock.patch.object(macui, "sys", types.SimpleNamespace(platform="win32")):
            self.assertFalse(macui.accessibility_trusted())

    def test_load_my_moments_off_darwin(self):
        with mock.patch.object(macui, "sys", types.SimpleNamespace(platform="linux")):
            with self.assertRaises(MacUiError) as ctx:
                macui.load_my_moments(log=lambda _m: None)
            self.assertIn("macOS", str(ctx.exception))

    def test_load_my_moments_without_accessibility(self):
        with mock.patch.object(macui, "sys", types.SimpleNamespace(platform="darwin")):
            with mock.patch.object(macui, "accessibility_trusted", return_value=False):
                with self.assertRaises(MacUiError) as ctx:
                    macui.load_my_moments(log=lambda _m: None)
                self.assertIn("辅助功能", str(ctx.exception))


class LoadMyMomentsFlowTest(unittest.TestCase):
    def setUp(self):
        self.main = macui.WindowInfo("WeChat", 0, 0, 1000, 800)
        self.moments = macui.WindowInfo("Moments", 656, 215, 492, 678)
        self.card = macui.WindowInfo("WeChat", 1152, 388, 328, 328)
        self.clock = FakeClock()
        self.logs = []

    def _patch_common(self, get_windows_side_effect, open_side_effect=None):
        patches = [
            mock.patch.object(macui, "sys", types.SimpleNamespace(platform="darwin")),
            mock.patch.object(macui, "accessibility_trusted", return_value=True),
            mock.patch.object(macui, "_ensure_wechat_running"),
            mock.patch.object(macui, "_wait_for_wechat_window", return_value="WeChat"),
            mock.patch.object(macui, "get_windows", side_effect=get_windows_side_effect),
            mock.patch.object(macui, "post_click"),
            mock.patch.object(macui, "post_scroll"),
            mock.patch.object(macui, "time", self.clock),
        ]
        if open_side_effect is not None:
            patches.append(mock.patch.object(macui, "_open_moments_menu", side_effect=open_side_effect))
        else:
            patches.append(mock.patch.object(macui, "_open_moments_menu"))
        started = [p.start() for p in patches]
        for p in patches:
            self.addCleanup(p.stop)
        click = started[-4]
        scroll = started[-3]
        open_menu = started[-1]
        return click, scroll, open_menu

    def test_full_flow(self):
        click, scroll, open_menu = self._patch_common(
            [
                [self.main, self.moments],
                [self.main, self.moments, self.card],
                [self.moments],
            ]
        )
        macui.load_my_moments(log=self.logs.append, scroll_rounds=3, scroll_lines=-30)
        open_menu.assert_called_once_with("WeChat")
        self.assertEqual(click.call_count, 2)
        # 先点头像，再点资料卡中心
        first = click.call_args_list[0].args
        second = click.call_args_list[1].args
        self.assertAlmostEqual(first[0], 1130.0, places=3)
        self.assertAlmostEqual(first[1], 434.672, places=3)
        self.assertEqual(second, (1316.0, 552.0))
        self.assertEqual(scroll.call_count, 3)
        self.assertEqual(scroll.call_args.args, (902.0, 554.0, -30))
        self.assertTrue(any("自动滚动完成" in line for line in self.logs))

    def test_open_menu_retries_then_succeeds(self):
        click, _scroll, open_menu = self._patch_common(
            [
                [self.main, self.moments],
                [self.main, self.moments, self.card],
                [self.moments],
            ],
            open_side_effect=[MacUiError("busy"), MacUiError("busy"), None],
        )
        macui.load_my_moments(log=self.logs.append, scroll_rounds=1)
        self.assertEqual(open_menu.call_count, 3)

    def test_open_menu_failure_raises(self):
        _click, _scroll, open_menu = self._patch_common(
            [[self.main, self.moments]], open_side_effect=MacUiError("no menu")
        )
        with self.assertRaises(MacUiError) as ctx:
            macui.load_my_moments(log=self.logs.append, scroll_rounds=1)
        self.assertIn("no menu", str(ctx.exception))
        self.assertEqual(open_menu.call_count, 3)

    def test_missing_moments_window_raises(self):
        self._patch_common([[self.main], [self.main]])
        with self.assertRaises(MacUiError) as ctx:
            macui.load_my_moments(log=self.logs.append, scroll_rounds=1)
        self.assertIn("朋友圈", str(ctx.exception))

    def test_wait_for_wechat_window_timeout(self):
        clock = FakeClock()
        with mock.patch.object(macui, "time", clock):
            with mock.patch.object(macui, "_process_name", return_value="WeChat"):
                with mock.patch.object(macui, "get_windows", return_value=[]):
                    with self.assertRaises(MacUiError) as ctx:
                        macui._wait_for_wechat_window(timeout=2.0)
        self.assertIn("超时", str(ctx.exception))

    def test_wait_for_wechat_window_success(self):
        clock = FakeClock()
        calls = {"n": 0}

        def get_windows(_proc):
            calls["n"] += 1
            return [self.main] if calls["n"] >= 2 else []

        with mock.patch.object(macui, "time", clock):
            with mock.patch.object(macui, "_process_name", return_value="WeChat"):
                with mock.patch.object(macui, "get_windows", side_effect=get_windows):
                    self.assertEqual(macui._wait_for_wechat_window(timeout=5.0), "WeChat")
        self.assertEqual(calls["n"], 2)

    def test_wait_for_wechat_window_reports_last_error(self):
        clock = FakeClock()
        with mock.patch.object(macui, "time", clock):
            with mock.patch.object(macui, "_process_name", side_effect=MacUiError("not running")):
                with self.assertRaises(MacUiError) as ctx:
                    macui._wait_for_wechat_window(timeout=1.5)
        self.assertIn("not running", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
