"""macOS 辅助自动化：打开「我的朋友圈」并向下滚动加载历史（尽力而为）。

微信没有开放朋友圈历史 API，本工具只能读取客户端已经加载进本地缓存的
时间线。此模块通过 System Events 菜单 + CoreGraphics 鼠标/滚轮事件，
自动完成「窗口 → Moments → 封面头像 → 资料卡 Moments 缩略图 → 滚动到最早」。
需要「辅助功能（Accessibility）」权限；任何一步失败都会抛出 ``MacUiError``，
由界面提示用户改为手动操作。
"""

from __future__ import annotations

import ctypes
import subprocess
import sys
import time
from dataclasses import dataclass
from typing import Callable, List, Optional, Sequence

from . import paths


class MacUiError(Exception):
    """macOS 界面自动化失败（可回退到手动操作）。"""


@dataclass
class WindowInfo:
    name: str
    x: float
    y: float
    w: float
    h: float

    @property
    def center(self) -> tuple:
        return (self.x + self.w / 2.0, self.y + self.h / 2.0)


def parse_windows(output: str) -> List[WindowInfo]:
    """解析 AppleScript 返回的 ``name|x|y|w|h`` 行。"""
    out: List[WindowInfo] = []
    for line in output.splitlines():
        parts = line.strip().split("|")
        if len(parts) < 5:
            continue
        try:
            x, y, w, h = (float(parts[i]) for i in range(1, 5))
        except ValueError:
            continue
        if w <= 0 or h <= 0:
            continue
        out.append(WindowInfo(parts[0].strip(), x, y, w, h))
    return out


def find_moments_window(windows: Sequence[WindowInfo]) -> Optional[WindowInfo]:
    named = [
        w for w in windows
        if w.name.lower() in ("moments", "朋友圈") or "moments" in w.name.lower() or "朋友圈" in w.name
    ]
    if named:
        return max(named, key=lambda w: w.w * w.h)
    return None


def avatar_click_point(moments: WindowInfo) -> tuple:
    """朋友圈窗口封面右下角本人头像的点击坐标（相对窗口自适应）。"""
    return (
        moments.x + moments.w - max(18.0, moments.w * 0.036),
        moments.y + moments.h * 0.324,
    )


def profile_card_rect(
    moments: WindowInfo,
    before: Sequence[WindowInfo],
    after: Sequence[WindowInfo],
) -> WindowInfo:
    """定位点击头像后弹出的个人资料卡窗口；找不到时按已知布局推算。"""
    known = {(round(w.x), round(w.y), round(w.w), round(w.h)) for w in before}
    for w in after:
        key = (round(w.x), round(w.y), round(w.w), round(w.h))
        if key in known:
            continue
        if 250 <= w.w <= 420 and 250 <= w.h <= 420:
            return w
    for w in after:
        if 280 <= w.w <= 380 and 280 <= w.h <= 380 and w.name.lower() not in ("moments", "weixin", "wechat"):
            return w
    return WindowInfo(
        name="ProfileCard",
        x=moments.x + moments.w + 4.0,
        y=moments.y + 173.0,
        w=328.0,
        h=328.0,
    )


# ------------------------------------------------------------ AppleScript

def _osascript(script: str, timeout: float = 12.0) -> str:
    try:
        proc = subprocess.run(
            ["/usr/bin/osascript", "-e", script],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise MacUiError(f"调用 osascript 失败: {exc}") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or "").strip().splitlines()[-1:] or ["未知错误"]
        raise MacUiError(f"AppleScript 执行失败: {detail[0]}")
    return proc.stdout


def _process_name() -> str:
    out = _osascript(
        'tell application "System Events"\n'
        '  if exists application process "WeChat" then return "WeChat"\n'
        '  if exists application process "Weixin" then return "Weixin"\n'
        '  return ""\n'
        'end tell'
    ).strip()
    if not out:
        raise MacUiError("微信没有在运行，请先打开并登录微信。")
    return out


def get_windows(process: str) -> List[WindowInfo]:
    script = f'''
tell application "System Events"
  tell application process "{process}"
    set out to ""
    repeat with w in windows
      try
        set wname to ""
        try
          set wname to (name of w) as text
        end try
        set wp to position of w
        set ws to size of w
        set out to out & wname & "|" & (item 1 of wp) & "|" & (item 2 of wp) & "|" & (item 1 of ws) & "|" & (item 2 of ws) & linefeed
      end try
    end repeat
    return out
  end tell
end tell
'''
    return parse_windows(_osascript(script))


def _open_moments_menu(process: str) -> None:
    last_err: Optional[Exception] = None
    for menu_bar, item in (("Window", "Moments"), ("窗口", "朋友圈")):
        script = f'''
tell application "System Events"
  tell application process "{process}"
    set frontmost to true
    click menu item "{item}" of menu 1 of menu bar item "{menu_bar}" of menu bar 1
  end tell
end tell
'''
        try:
            _osascript(script)
            return
        except MacUiError as exc:
            last_err = exc
    raise MacUiError(f"无法通过菜单打开「朋友圈」窗口: {last_err}")


# ------------------------------------------------------------ CoreGraphics

_CG = None
_CF = None


class _CGPoint(ctypes.Structure):
    _fields_ = [("x", ctypes.c_double), ("y", ctypes.c_double)]


def _cg():
    global _CG, _CF
    if _CG is not None:
        return _CG, _CF
    try:
        cg = ctypes.CDLL("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics")
        cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
    except OSError as exc:
        raise MacUiError(f"无法加载 CoreGraphics: {exc}") from exc
    vp = ctypes.c_void_p
    cg.CGEventCreateMouseEvent.argtypes = [vp, ctypes.c_uint32, _CGPoint, ctypes.c_uint32]
    cg.CGEventCreateMouseEvent.restype = vp
    cg.CGEventCreateScrollWheelEvent2.argtypes = [
        vp, ctypes.c_uint32, ctypes.c_uint32,
        ctypes.c_int32, ctypes.c_int32, ctypes.c_int32,
    ]
    cg.CGEventCreateScrollWheelEvent2.restype = vp
    cg.CGEventPost.argtypes = [ctypes.c_uint32, vp]
    cg.CGEventPost.restype = None
    cf.CFRelease.argtypes = [vp]
    cf.CFRelease.restype = None
    _CG, _CF = cg, cf
    return _CG, _CF


def accessibility_trusted() -> bool:
    if sys.platform != "darwin":
        return False
    try:
        lib = ctypes.CDLL(
            "/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices"
        )
        lib.AXIsProcessTrusted.restype = ctypes.c_bool
        return bool(lib.AXIsProcessTrusted())
    except (OSError, AttributeError):
        return False


def _post_mouse(mouse_type: int, x: float, y: float) -> None:
    cg, cf = _cg()
    ev = cg.CGEventCreateMouseEvent(None, mouse_type, _CGPoint(x, y), 0)
    if ev:
        cg.CGEventPost(0, ev)  # kCGHIDEventTap
        cf.CFRelease(ev)


def post_click(x: float, y: float) -> None:
    _post_mouse(5, x, y)  # mouseMoved
    time.sleep(0.08)
    _post_mouse(1, x, y)  # leftMouseDown
    time.sleep(0.06)
    _post_mouse(2, x, y)  # leftMouseUp


def post_scroll(x: float, y: float, lines: int) -> None:
    _post_mouse(5, x, y)
    time.sleep(0.08)
    cg, cf = _cg()
    ev = cg.CGEventCreateScrollWheelEvent2(None, 1, 1, int(lines), 0, 0)
    if ev:
        cg.CGEventPost(0, ev)
        cf.CFRelease(ev)


def _ensure_wechat_running() -> None:
    try:
        running = paths.running_wechat_pids()
    except Exception:
        running = []
    if running:
        return
    app = paths.wechat_app_path()
    if app.exists():
        subprocess.run(["/usr/bin/open", str(app)], check=False)
        time.sleep(2.5)


def _wait_for_wechat_window(timeout: float = 20.0) -> str:
    """等待微信进程注册到 System Events 且出现窗口，返回进程名。"""
    deadline = time.time() + max(1.0, timeout)
    last_err: Optional[Exception] = None
    while time.time() < deadline:
        try:
            process = _process_name()
            if get_windows(process):
                return process
        except MacUiError as exc:
            last_err = exc
        time.sleep(0.8)
    if last_err is not None:
        raise MacUiError(
            f"无法连接微信窗口（{last_err}）。请确认微信已登录并显示主窗口后重试；"
            "也可以直接在微信里手动打开「我的朋友圈」并滚动到最早一条。"
        )
    raise MacUiError("等待微信窗口超时。请确认微信已登录并显示主窗口后重试；也可以手动打开「我的朋友圈」并滚动。")


def load_my_moments(
    log: Optional[Callable[[str], None]] = print,
    scroll_rounds: int = 16,
    scroll_lines: int = -30,
) -> None:
    """自动打开「我的朋友圈」并向下滚动加载历史；失败时抛出 ``MacUiError``。"""
    def emit(msg: str) -> None:
        if log is not None:
            log(msg)

    if sys.platform != "darwin":
        raise MacUiError("自动加载仅支持 macOS；请手动在微信中打开「我的朋友圈」并向下滚动到最早一条。")
    if not accessibility_trusted():
        raise MacUiError(
            "当前程序没有「辅助功能」权限，无法自动点击微信窗口。"
            "请在「系统设置 → 隐私与安全性 → 辅助功能」中勾选本程序（从终端启动时勾选「终端」），"
            "然后重试；也可以直接在微信里手动打开「我的朋友圈」并滚动到最早一条。"
        )
    _ensure_wechat_running()
    process = _wait_for_wechat_window(20.0)
    emit("正在打开微信「朋友圈」…")
    last_err: Optional[Exception] = None
    for _attempt in range(3):
        try:
            _open_moments_menu(process)
            last_err = None
            break
        except MacUiError as exc:
            last_err = exc
            time.sleep(1.0)
    if last_err is not None:
        raise last_err
    time.sleep(1.6)

    before = get_windows(process)
    moments = find_moments_window(before)
    if moments is None:
        time.sleep(1.0)
        before = get_windows(process)
        moments = find_moments_window(before)
    if moments is None:
        raise MacUiError("没有找到「朋友圈」窗口，请确认微信已登录且窗口可以正常打开。")
    ax, ay = avatar_click_point(moments)
    emit("正在打开个人资料卡…")
    post_click(ax, ay)
    time.sleep(1.3)

    after = get_windows(process)
    card = profile_card_rect(moments, before, after)
    cx, cy = card.center
    emit("正在进入「我的朋友圈」…")
    post_click(cx, cy)
    time.sleep(1.8)

    windows = get_windows(process)
    album = find_moments_window(windows) or moments
    sx, sy = album.center
    emit(f"已进入「我的朋友圈」，正在向下滚动加载历史（{scroll_rounds} 次）…")
    for _ in range(max(1, scroll_rounds)):
        post_scroll(sx, sy, scroll_lines)
        time.sleep(0.45)
    emit("自动滚动完成。")
