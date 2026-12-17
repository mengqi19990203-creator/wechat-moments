"""桌面 App（Tkinter）：打开即自动读取本机朋友圈缓存，并在应用内直接浏览存档。

支持 macOS（完整流程：影子微信扫码捕获密钥 + 自动打开/滚动「我的朋友圈」 +
应用内信息流页面）与 Windows（尽力而为：扫描微信进程内存提取数据库密钥并读取
已缓存的朋友圈；图片密钥暂无法自动获取，可导入已有 keys 文件）。

默认启动后无需点击任何按钮：自动查找账号 → 密钥可用则直接刷新存档；密钥缺失时
macOS 自动启动影子微信等待手机扫码，完成后自动继续；Windows 自动尝试提取密钥并扫描。
只有扫码、系统权限弹窗等无法绕过的步骤需要用户参与。
"""

from __future__ import annotations

import os
import queue
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import tkinter as tk
import tkinter.font as tkfont
from tkinter import filedialog, messagebox, ttk

from . import __version__, capture as capture_mod, keys as keys_mod, macui, paths, viewer as viewer_mod, winmem, workflow
from .errors import NoPostsError, WeChatMomentsError

COLORS = {
    "bg": "#F2F3F5",
    "card": "#FFFFFF",
    "border": "#E5E6EB",
    "text": "#1D2129",
    "muted": "#86909C",
    "primary": "#07C160",
    "primary_hover": "#06AD56",
    "primary_active": "#059B4D",
    "ghost_hover": "#F2F3F5",
    "ghost_active": "#E5E6EB",
    "disabled_bg": "#C9CDD4",
    "log_bg": "#1E1E1E",
    "log_fg": "#D4D4D4",
    "green": "#07C160",
    "orange": "#FF7D00",
    "red": "#F53F3F",
}


# --------------------------------------------------------------- 纯函数（可单测）

def status_display(state: Dict[str, Any]) -> Tuple[str, str]:
    """把 workflow.sns_key_state 的结果转成 (颜色, 显示文本)。"""
    kind = (state or {}).get("state")
    detail = (state or {}).get("detail") or ""
    if kind == "verified":
        return COLORS["green"], "● 密钥已就绪，可以直接生成存档"
    if kind == "missing":
        return COLORS["orange"], "● 尚未提取密钥：点击「生成我的朋友圈存档」扫码登录"
    if kind == "invalid":
        return COLORS["red"], f"● 密钥不可用：{detail}"
    if kind == "no_db":
        return COLORS["red"], f"● 未找到朋友圈数据库：{detail}"
    return COLORS["red"], f"● 状态未知：{detail}"


def account_display(account: paths.Account) -> str:
    return f"{account.wxid}  ·  {account.root}"


def format_export_line(summary: Optional[Dict[str, Any]]) -> str:
    if not summary:
        return "尚未导出过存档。"
    generated = str(summary.get("generated_at") or "").replace("T", " ")
    if len(generated) >= 19:
        generated = generated[:19]
    line = f"上次导出：{generated or '未知时间'} · {int(summary.get('posts') or 0)} 条朋友圈"
    recovered = int(summary.get("recovered_deleted_posts") or 0)
    if recovered:
        line += f"（含已删除恢复 {recovered} 条）"
    return line


def auto_flow_action(state_kind: Optional[str], *, is_mac: bool, is_win: bool) -> str:
    """根据密钥状态与平台决定启动时自动执行的动作。

    返回值：generate（密钥可用直接生成）/ capture（macOS 影子微信扫码捕获）/
    extract（Windows 提取进程密钥）/ scan（Windows 直接扫描）/
    no_db（无数据库）/ manual_keys（其他平台缺少密钥，需手动导入）。
    """
    if state_kind == "no_db":
        return "no_db"
    if is_mac:
        return "generate" if state_kind == "verified" else "capture"
    if is_win:
        return "scan" if state_kind == "verified" else "extract"
    return "generate" if state_kind == "verified" else "manual_keys"


def format_summary(summary: Dict[str, Any]) -> str:
    """把 scan_account 的返回值格式化成日志摘要（不含任何正文/密钥）。"""
    posts = int(summary.get("posts") or 0)
    recovered = int(summary.get("recovered_deleted_posts") or 0)
    first = f"导出完成：{posts} 条朋友圈"
    if recovered:
        first += f"（其中已删除恢复 {recovered} 条）"
    lines = [first]
    lines.append(
        f"赞 {int(summary.get('likes_total') or 0)} · 评论 {int(summary.get('comments_total') or 0)}"
        f" · 时间线解析成功 {int(summary.get('parsed_ok') or 0)} 行"
        + (f"（失败 {int(summary.get('parse_failed') or 0)} 行）" if summary.get("parse_failed") else "")
    )
    media = f"媒体：写入 {int(summary.get('media_written') or 0)} 个"
    downloaded = int(summary.get("media_downloaded") or 0)
    if downloaded:
        media += f"（CDN 补全 {downloaded} 个）"
    missing = (
        int(summary.get("media_missing_image") or 0)
        + int(summary.get("media_missing_video") or 0)
        + int(summary.get("media_failed") or 0)
        + int(summary.get("media_download_failed") or 0)
    )
    if missing:
        media += f"，缺失/失败 {missing} 个"
    locked = int(summary.get("media_v2_locked") or 0)
    if locked:
        media += f"，V2 加密未解密 {locked} 个"
    lines.append(media)
    if summary.get("media_errors"):
        errs = summary["media_errors"]
        if isinstance(errs, list) and errs:
            lines.append("媒体错误示例：" + str(errs[0])[:200])
    return "\n".join(lines)


# ------------------------------------------------------------------ 自定义控件

class ActionButton(tk.Label):
    """跨平台扁平按钮（Label 实现，macOS/Windows 外观一致）。"""

    def __init__(
        self,
        master: tk.Misc,
        text: str,
        command: Callable[[], None],
        *,
        kind: str = "primary",
        font: Optional[tkfont.Font] = None,
        padx: int = 18,
        pady: int = 9,
    ) -> None:
        self._kind = kind
        self._command = command
        self._enabled = True
        self._hover = False
        self._pressed = False
        super().__init__(master, text=text, font=font, padx=padx, pady=pady, bd=0, cursor="hand2")
        self._apply()
        self.bind("<Button-1>", self._on_press)
        self.bind("<ButtonRelease-1>", self._on_release)
        self.bind("<Enter>", self._on_enter)
        self.bind("<Leave>", self._on_leave)

    def _apply(self) -> None:
        kind = self._kind
        if not self._enabled:
            bg = COLORS["disabled_bg"] if kind == "primary" else COLORS["card"]
            fg = "#FFFFFF" if kind == "primary" else COLORS["disabled_bg"]
        elif kind == "primary":
            bg = COLORS["primary_active"] if self._pressed else (COLORS["primary_hover"] if self._hover else COLORS["primary"])
            fg = "#FFFFFF"
        else:  # ghost
            bg = COLORS["ghost_active"] if (self._pressed or self._hover) else COLORS["card"]
            fg = COLORS["text"] if kind == "ghost" else COLORS["primary"]
        self.configure(bg=bg, fg=fg)

    def set_enabled(self, enabled: bool) -> None:
        self._enabled = bool(enabled)
        self.configure(cursor="hand2" if self._enabled else "arrow")
        self._apply()

    def set_text(self, text: str) -> None:
        self.configure(text=text)

    def _on_enter(self, _event: Any) -> None:
        self._hover = True
        self._apply()

    def _on_leave(self, _event: Any) -> None:
        self._hover = False
        self._pressed = False
        self._apply()

    def _on_press(self, _event: Any) -> None:
        if not self._enabled:
            return
        self._pressed = True
        self._apply()

    def _on_release(self, event: Any) -> None:
        if not self._enabled:
            return
        was_pressed = self._pressed
        self._pressed = False
        self._apply()
        if not was_pressed:
            return
        # 仅当松开时鼠标仍在按钮内才触发
        try:
            inside = 0 <= event.x <= self.winfo_width() and 0 <= event.y <= self.winfo_height()
        except Exception:
            inside = True
        if inside:
            self._command()


class Card(tk.Frame):
    """白底卡片容器，返回可放内容的 inner 区域。"""

    def __init__(self, parent: tk.Misc, app: "App", title: Optional[str] = None) -> None:
        super().__init__(
            parent,
            bg=COLORS["card"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
            bd=0,
        )
        self.pack(fill="x", pady=(0, 12))
        self.inner = tk.Frame(self, bg=COLORS["card"])
        self.inner.pack(fill="x", padx=18, pady=14)
        if title:
            tk.Label(
                self.inner,
                text=title,
                font=app.f_h2,
                bg=COLORS["card"],
                fg=COLORS["text"],
            ).pack(anchor="w", pady=(0, 10))


# ----------------------------------------------------------------------- App

class App:
    POLL_MS = 80

    def __init__(self, root: tk.Tk, auto_start: bool = True) -> None:
        self.root = root
        self.is_mac = sys.platform == "darwin"
        self.is_win = sys.platform.startswith("win")
        self.auto_start = bool(auto_start)
        self._auto_started = False
        self.accounts: List[paths.Account] = []
        self._account_by_label: Dict[str, paths.Account] = {}
        self._queue: "queue.Queue[Tuple[Any, ...]]" = queue.Queue()
        self._busy = False
        self._last_summary: Optional[Dict[str, Any]] = None
        self._action_buttons: List[ActionButton] = []
        self._loading_accounts = False
        self._page = "setup"
        self._archive_timeline: Optional[Dict[str, Any]] = None
        self._archive_out_dir: Optional[Path] = None
        self._archive_root: Optional[Path] = None
        self._banner_kind = ""

        self._setup_window()
        self._setup_fonts()
        self._build_ui()
        self._show_accounts_loading()
        self._poll_queue()
        # 账号发现放到窗口显示之后并在线程中执行：首次访问微信目录时 macOS 可能弹出
        # 「访问其他 App 的数据」权限提示，阻塞目录读取，不能卡住界面初始化。
        self.root.after(150, lambda: self._load_accounts(initial=True))

    # ------------------------------------------------------------ 初始化
    def _setup_window(self) -> None:
        self.root.title("我的朋友圈存档")
        self.root.configure(bg=COLORS["bg"])
        self.root.geometry("920x760")
        self.root.minsize(800, 660)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    def _setup_fonts(self) -> None:
        families = set(tkfont.families(self.root))
        if self.is_mac:
            prefer = ["PingFang SC", "Hiragino Sans GB", "Heiti SC", "STHeiti"]
            mono_prefer = ["Menlo", "SF Mono", "Monaco"]
        elif self.is_win:
            prefer = ["Microsoft YaHei UI", "Microsoft YaHei", "SimHei"]
            mono_prefer = ["Consolas", "Cascadia Mono", "Courier New"]
        else:
            prefer = ["Noto Sans CJK SC", "WenQuanYi Micro Hei", "DejaVu Sans"]
            mono_prefer = ["DejaVu Sans Mono", "Liberation Mono"]
        family = next((f for f in prefer if f in families), None)
        mono = next((f for f in mono_prefer if f in families), None)

        def ui(size: int, weight: str = "normal") -> tkfont.Font:
            if family:
                return tkfont.Font(family=family, size=size, weight=weight)
            return tkfont.Font(size=size, weight=weight)

        self.f_title = ui(22, "bold")
        self.f_h2 = ui(14, "bold")
        self.f_bold = ui(12, "bold")
        self.f_post = ui(13)
        self.f_body = ui(12)
        self.f_button = ui(13, "bold")
        self.f_small = ui(10)
        self.f_tiny = ui(9)
        self.f_mono = tkfont.Font(family=mono, size=11) if mono else tkfont.Font(size=11)
        self.viewer_fonts = {
            "h2": self.f_h2,
            "bold": self.f_bold,
            "post": self.f_post,
            "body": self.f_body,
            "button": self.f_button,
            "small": self.f_small,
            "tiny": self.f_tiny,
            "mono": self.f_mono,
        }

    def _build_ui(self) -> None:
        # ---- 顶栏
        header = tk.Frame(self.root, bg=COLORS["card"])
        header.pack(fill="x")
        head_inner = tk.Frame(header, bg=COLORS["card"])
        head_inner.pack(fill="x", padx=24, pady=16)
        tk.Label(
            head_inner,
            text="我的朋友圈存档",
            font=self.f_title,
            bg=COLORS["card"],
            fg=COLORS["text"],
        ).pack(side="left")
        tk.Label(
            head_inner,
            text=f"v{__version__}",
            font=self.f_small,
            bg=COLORS["card"],
            fg=COLORS["muted"],
        ).pack(side="right", anchor="s", pady=(0, 6))
        tk.Label(
            self.root,
            text="打开即自动读取本机已缓存的朋友圈 → 生成离线存档 → 直接在应用内浏览",
            font=self.f_small,
            bg=COLORS["bg"],
            fg=COLORS["muted"],
            anchor="w",
        ).pack(fill="x", padx=24, pady=(8, 0))
        tk.Frame(self.root, bg=COLORS["border"], height=1).pack(fill="x", pady=(8, 0))

        # ---- 底栏（先 pack 保证可见）
        footer = tk.Label(
            self.root,
            text="本工具只读本机微信缓存，所有解密与导出都在本机完成，不会上传任何内容。请仅用于自己的账号。",
            font=self.f_small,
            bg=COLORS["bg"],
            fg=COLORS["muted"],
        )
        footer.pack(side="bottom", fill="x", padx=24, pady=(0, 10))

        self.content = tk.Frame(self.root, bg=COLORS["bg"])
        self.content.pack(fill="both", expand=True)
        self.setup_page = tk.Frame(self.content, bg=COLORS["bg"])
        self.archive_page = tk.Frame(self.content, bg=COLORS["bg"])
        self.setup_page.pack(fill="both", expand=True)
        body = tk.Frame(self.setup_page, bg=COLORS["bg"])
        body.pack(fill="both", expand=True, padx=18, pady=14)

        # ---- 账号卡片
        account_card = Card(body, self, title="账号")
        inner = account_card.inner
        row = tk.Frame(inner, bg=COLORS["card"])
        row.pack(fill="x")
        tk.Label(row, text="当前账号", font=self.f_body, bg=COLORS["card"], fg=COLORS["muted"]).pack(
            side="left", padx=(0, 10)
        )
        self.account_var = tk.StringVar(value="")
        self.combo = ttk.Combobox(
            row,
            textvariable=self.account_var,
            state="readonly",
            font=self.f_body,
            width=52,
        )
        self.combo.pack(side="left", fill="x", expand=True)
        self.combo.bind("<<ComboboxSelected>>", lambda _e: self._on_account_changed())
        self.btn_pick_dir = ActionButton(
            row, "选择账号目录…", self._on_pick_dir_click, kind="ghost", font=self.f_small, padx=10, pady=6
        )
        self.btn_pick_dir.pack(side="left", padx=(8, 0))
        self.btn_refresh = ActionButton(
            row, "刷新", self._on_refresh_click, kind="ghost", font=self.f_small, padx=10, pady=6
        )
        self.btn_refresh.pack(side="left", padx=(4, 0))

        self.status_label = tk.Label(
            inner, text="", font=self.f_body, bg=COLORS["card"], fg=COLORS["text"], anchor="w", justify="left"
        )
        self.status_label.pack(fill="x", pady=(10, 0))
        self.export_label = tk.Label(
            inner, text="", font=self.f_small, bg=COLORS["card"], fg=COLORS["muted"], anchor="w", justify="left"
        )
        self.export_label.pack(fill="x", pady=(4, 0))

        # ---- 操作卡片
        action_card = Card(body, self, title="操作")
        inner = action_card.inner
        self.auto_var = tk.BooleanVar(value=self.is_mac)
        self.media_var = tk.BooleanVar(value=True)

        if self.is_mac:
            tk.Checkbutton(
                inner,
                text="生成前自动打开「我的朋友圈」并向下滚动加载历史（需要「辅助功能」权限；失败时可手动滚动）",
                variable=self.auto_var,
                bg=COLORS["card"],
                activebackground=COLORS["card"],
                highlightthickness=0,
                font=self.f_body,
                fg=COLORS["text"],
                anchor="w",
                justify="left",
                wraplength=820,
            ).pack(anchor="w", pady=(0, 4))
        tk.Checkbutton(
            inner,
            text="同时导出图片/视频（解密本地缓存；缺失时尝试从 CDN 补全）",
            variable=self.media_var,
            bg=COLORS["card"],
            activebackground=COLORS["card"],
            highlightthickness=0,
            font=self.f_body,
            fg=COLORS["text"],
            anchor="w",
            justify="left",
        ).pack(anchor="w", pady=(0, 10))

        btn_row = tk.Frame(inner, bg=COLORS["card"])
        btn_row.pack(fill="x")
        self.btn_generate = ActionButton(
            btn_row,
            "生成我的朋友圈存档",
            self._on_generate_click,
            kind="primary",
            font=self.f_button,
            padx=24,
            pady=10,
        )
        self.btn_generate.pack(side="left")
        self.btn_view_archive = ActionButton(
            btn_row, "查看应用内存档", self._on_view_archive_click, kind="ghost", font=self.f_body, padx=12, pady=9
        )
        self.btn_view_archive.pack(side="left", padx=(10, 0))
        self.btn_open = ActionButton(btn_row, "用浏览器打开", self._on_open_html, kind="ghost", font=self.f_body, padx=12, pady=9)
        self.btn_open.pack(side="left", padx=(4, 0))
        self.btn_folder = ActionButton(btn_row, "导出文件夹", self._on_open_folder, kind="ghost", font=self.f_body, padx=12, pady=9)
        self.btn_folder.pack(side="left", padx=(4, 0))
        self._action_buttons.extend([self.btn_generate, self.btn_view_archive, self.btn_open, self.btn_folder])

        extra_row = tk.Frame(inner, bg=COLORS["card"])
        extra_row.pack(fill="x", pady=(8, 0))
        self.btn_recapture: Optional[ActionButton] = None
        self.btn_extract: Optional[ActionButton] = None
        if self.is_mac:
            self.btn_recapture = ActionButton(
                extra_row, "重新扫码登录（更新密钥）", self._on_recapture_click, kind="ghost", font=self.f_small, padx=10, pady=6
            )
            self.btn_recapture.pack(side="left")
            self._action_buttons.append(self.btn_recapture)
        if self.is_win:
            self.btn_extract = ActionButton(
                extra_row, "从微信进程提取密钥", self._on_extract_click, kind="ghost", font=self.f_small, padx=10, pady=6
            )
            self.btn_extract.pack(side="left")
            self._action_buttons.append(self.btn_extract)
        self.btn_import = ActionButton(
            extra_row, "导入已有密钥（JSON）…", self._on_import_click, kind="ghost", font=self.f_small, padx=10, pady=6
        )
        self.btn_import.pack(side="left", padx=(6, 0))
        self._action_buttons.append(self.btn_import)

        if self.is_mac:
            hint = (
                "打开 App 后会自动完成：查找账号 → 密钥已就绪则直接刷新存档；首次使用会自动启动影子微信，"
                "只需在影子微信窗口点「进入微信」并在手机上扫码确认，之后程序自动提取密钥、加载「我的朋友圈」、"
                "生成并在本页显示存档。影子微信只读写副本，不会修改官方微信数据。"
            )
        elif self.is_win:
            hint = (
                "打开 App 后会自动完成：查找账号 → 从正在运行的微信进程提取数据库密钥 → 读取本机已缓存的朋友圈"
                "并在应用内显示。请先扫码登录 Windows 版微信；如需补全更早历史，请在微信「朋友圈 → 我的朋友圈」"
                "中滚动到最早一条后点「重新生成」（Windows 暂不支持自动滚动）。"
                "Windows 暂不支持自动获取图片密钥（image_key），可通过「导入已有密钥」导入。"
            )
        else:
            hint = "当前系统仅支持在已导入密钥的情况下生成存档；扫码登录与自动提取密钥仅支持 macOS / Windows。"
        self.hint_label = tk.Label(
            inner,
            text=hint,
            font=self.f_small,
            bg=COLORS["card"],
            fg=COLORS["muted"],
            anchor="w",
            justify="left",
            wraplength=820,
        )
        self.hint_label.pack(fill="x", pady=(10, 0))
        inner.bind("<Configure>", self._on_inner_resize)

        self.progress = ttk.Progressbar(inner, mode="indeterminate")

        # ---- 日志卡片
        log_card = tk.Frame(
            body,
            bg=COLORS["card"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
            bd=0,
        )
        log_card.pack(fill="both", expand=True)
        log_head = tk.Frame(log_card, bg=COLORS["card"])
        log_head.pack(fill="x", padx=18, pady=(12, 8))
        tk.Label(log_head, text="运行日志", font=self.f_h2, bg=COLORS["card"], fg=COLORS["text"]).pack(side="left")
        self.btn_clear_log = ActionButton(
            log_head, "清空日志", self._clear_log, kind="ghost", font=self.f_small, padx=8, pady=4
        )
        self.btn_clear_log.pack(side="right")
        log_wrap = tk.Frame(log_card, bg=COLORS["log_bg"])
        log_wrap.pack(fill="both", expand=True, padx=14, pady=(0, 14))
        self.log_text = tk.Text(
            log_wrap,
            height=10,
            bg=COLORS["log_bg"],
            fg=COLORS["log_fg"],
            insertbackground="#FFFFFF",
            relief="flat",
            bd=0,
            highlightthickness=0,
            font=self.f_mono,
            wrap="word",
            padx=10,
            pady=8,
            state="disabled",
        )
        scroll = ttk.Scrollbar(log_wrap, orient="vertical", command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.log_text.pack(side="left", fill="both", expand=True)

        # ---- 应用内存档页（信息流）
        topbar = tk.Frame(self.archive_page, bg=COLORS["card"])
        topbar.pack(fill="x")
        topbar_inner = tk.Frame(topbar, bg=COLORS["card"])
        topbar_inner.pack(fill="x", padx=18, pady=10)
        row = tk.Frame(topbar_inner, bg=COLORS["card"])
        row.pack(fill="x")
        self.archive_title = tk.Label(
            row, text="我的朋友圈", font=self.f_h2, bg=COLORS["card"], fg=COLORS["text"], anchor="w"
        )
        self.archive_title.pack(side="left", fill="x", expand=True)
        self.btn_archive_setup = ActionButton(
            row, "设置 / 日志", self._on_show_setup_click, kind="ghost", font=self.f_small, padx=10, pady=5
        )
        self.btn_archive_setup.pack(side="right")
        self.btn_archive_html = ActionButton(
            row, "用浏览器打开", self._on_open_html, kind="ghost", font=self.f_small, padx=10, pady=5
        )
        self.btn_archive_html.pack(side="right", padx=(0, 6))
        self.btn_archive_folder = ActionButton(
            row, "导出文件夹", self._on_open_folder, kind="ghost", font=self.f_small, padx=10, pady=5
        )
        self.btn_archive_folder.pack(side="right", padx=(0, 6))
        self.btn_archive_regen = ActionButton(
            row, "重新生成", self._on_generate_click, kind="primary", font=self.f_small, padx=12, pady=5
        )
        self.btn_archive_regen.pack(side="right", padx=(0, 6))
        self.archive_meta = tk.Label(
            topbar_inner, text="", font=self.f_small, bg=COLORS["card"], fg=COLORS["muted"], anchor="w", justify="left"
        )
        self.archive_meta.pack(fill="x", pady=(4, 0))
        tk.Frame(self.archive_page, bg=COLORS["border"], height=1).pack(fill="x")
        self.banner_label = tk.Label(
            self.archive_page,
            text="",
            font=self.f_small,
            anchor="w",
            justify="left",
            padx=14,
            pady=8,
            wraplength=800,
        )
        self.viewer = viewer_mod.TimelineView(
            self.archive_page,
            colors=COLORS,
            fonts=self.viewer_fonts,
            on_open_file=self._open_path,
        )
        self.viewer.pack(fill="both", expand=True, padx=10, pady=(8, 0))
        self.archive_page.bind("<Configure>", self._on_archive_resize)

    def _on_archive_resize(self, event: Any) -> None:
        width = max(240, int(event.width) - 80)
        try:
            self.banner_label.configure(wraplength=width)
            self.archive_meta.configure(wraplength=width)
        except Exception:
            pass

    def _on_inner_resize(self, event: Any) -> None:
        width = max(300, int(event.width) - 10)
        try:
            self.hint_label.configure(wraplength=width)
        except Exception:
            pass

    # ------------------------------------------------------------ 账号与状态
    def _current_account(self) -> Optional[paths.Account]:
        label = self.account_var.get()
        acct = self._account_by_label.get(label)
        if acct is not None:
            return acct
        return self.accounts[0] if self.accounts else None

    def _show_accounts_loading(self, show_lookup: bool = True) -> None:
        self.status_label.configure(
            text="● 正在查找微信账号…（如系统弹出访问微信数据的权限提示，请点击「允许」）",
            fg=COLORS["muted"],
        )
        if show_lookup:
            self.export_label.configure(text=f"查找位置：{paths.wechat_files_dir()}")

    def _load_accounts(self, initial: bool = False) -> None:
        if self._loading_accounts:
            return
        prev = self._current_account()
        prev_root = prev.root if prev is not None else None
        self._loading_accounts = True
        self._show_accounts_loading(show_lookup=prev is None)

        def worker() -> None:
            found: List[paths.Account] = []
            error: Optional[BaseException] = None
            try:
                found = paths.discover_accounts()
            except BaseException as exc:  # noqa: BLE001 - 传回主线程处理
                error = exc
            self._queue.put(("accounts", initial, prev_root, found, error))

        threading.Thread(target=worker, name="wechat-moments-accounts", daemon=True).start()

    def _apply_accounts(
        self,
        initial: bool,
        prev_root: Optional[Path],
        found: List[paths.Account],
        error: Optional[BaseException],
    ) -> None:
        if error is not None:
            self._append_log(f"扫描微信账号目录失败：{type(error).__name__}: {error}")
        prev_acct = next((a for a in self.accounts if a.root == prev_root), None) if prev_root is not None else None
        accounts = list(found)
        if prev_acct is not None and all(a.root != prev_acct.root for a in accounts):
            accounts.append(prev_acct)
        self.accounts = accounts
        if not accounts:
            searched = paths.wechat_files_dir()
            if error is None and initial:
                self._append_log(f"未在 {searched} 找到含 sns.db 的微信账号目录。")
            self._append_log(
                "请确认：1) 已登录桌面版微信 4.x；2) 若系统弹出「访问其他 App 的数据」提示请点击「允许」；"
                "3) 若曾拒绝，请到「系统设置 → 隐私与安全性 → 完全磁盘访问权限」勾选本程序后点「刷新」；"
                "也可以点「选择账号目录…」手动指定。"
            )
        self._refresh_account_choices(select_root=prev_root)
        if self.accounts:
            if initial:
                if self._show_archive_for_current(switch=True):
                    self._append_log("已加载上次的存档到应用页面。")
            else:
                self._show_archive_for_current(switch=False)
            self._maybe_schedule_auto_start()

    def _maybe_schedule_auto_start(self) -> None:
        if not self.auto_start or self._auto_started or not self.accounts:
            return
        self._auto_started = True
        try:
            self.root.after(350, self._auto_start)
        except tk.TclError:
            pass

    def _on_account_changed(self) -> None:
        if self._busy:
            return
        self._refresh_status()
        self._show_archive_for_current(switch=True)

    def _refresh_account_choices(self, select_root: Optional[Path] = None) -> None:
        self._account_by_label = {}
        labels: List[str] = []
        seen = set()
        for acct in self.accounts:
            if acct.root in seen:
                continue
            seen.add(acct.root)
            label = account_display(acct)
            labels.append(label)
            self._account_by_label[label] = acct
        self.combo.configure(values=labels)
        if not labels:
            self.account_var.set("")
        else:
            chosen = labels[0]
            if select_root is not None:
                for label, acct in self._account_by_label.items():
                    if acct.root == select_root:
                        chosen = label
                        break
            self.account_var.set(chosen)
        self._refresh_status()

    def _refresh_status(self) -> None:
        acct = self._current_account()
        if acct is None:
            self.status_label.configure(text="● 未找到微信账号数据目录", fg=COLORS["red"])
            self.export_label.configure(
                text=f"查找位置：{paths.wechat_files_dir()}。请先登录电脑版微信 4.x，或点击「选择账号目录…」指定账号目录。"
            )
            self._last_summary = None
            self._update_open_buttons()
            return
        try:
            state = workflow.sns_key_state(acct)
        except Exception as exc:
            state = {"state": "invalid", "detail": f"{type(exc).__name__}: {exc}"}
        color, text = status_display(state)
        self.status_label.configure(text=text, fg=color)
        summary = workflow.export_summary(acct)
        self._last_summary = summary
        self.export_label.configure(text=format_export_line(summary))
        self._update_open_buttons()

    # ------------------------------------------------------------ 应用内存档页
    def _show_page(self, page: str) -> None:
        if page == self._page:
            return
        try:
            if page == "archive":
                self.setup_page.pack_forget()
                self.archive_page.pack(fill="both", expand=True)
            else:
                self.archive_page.pack_forget()
                self.setup_page.pack(fill="both", expand=True)
        except tk.TclError:
            return
        self._page = page

    def _set_banner(self, text: str, kind: str = "info") -> None:
        palette = {
            "info": ("#E8F8EF", "#059B4D"),
            "warn": ("#FFF7E8", "#B25E00"),
            "error": ("#FDECEC", "#C92A2A"),
            "busy": ("#E8F3FF", "#165DFF"),
        }
        self._banner_kind = kind if text else ""
        try:
            if not text:
                self.banner_label.pack_forget()
                return
            bg, fg = palette.get(kind, palette["info"])
            self.banner_label.configure(text=text, bg=bg, fg=fg)
            if not self.banner_label.winfo_manager():
                self.banner_label.pack(fill="x", padx=18, pady=(10, 0), before=self.viewer)
        except tk.TclError:
            pass

    def _clear_archive(self, *, switch: bool = False) -> None:
        self._archive_timeline = None
        self._archive_out_dir = None
        self._archive_root = None
        try:
            self.viewer.show_empty("还没有可显示的存档。")
            self.archive_title.configure(text="我的朋友圈")
            self.archive_meta.configure(text="")
        except tk.TclError:
            pass
        if switch and self._page == "archive":
            self._show_page("setup")
        self._update_open_buttons()

    def _show_archive_dir(
        self,
        out_dir: Path,
        *,
        root: Optional[Path],
        switch: bool = True,
        force: bool = False,
    ) -> bool:
        out_dir = Path(out_dir)
        if (
            not force
            and self._archive_timeline is not None
            and self._archive_out_dir == out_dir
            and self._archive_root == root
        ):
            if switch:
                self._show_page("archive")
            self._update_open_buttons()
            return True
        try:
            timeline = self.viewer.load(out_dir)
        except Exception as exc:  # noqa: BLE001 - 渲染失败不应中断任务回调
            self._append_log(f"存档页面渲染失败：{type(exc).__name__}: {exc}")
            timeline = None
        if timeline is None:
            self._archive_timeline = None
            self._archive_out_dir = None
            self._archive_root = root
            try:
                self.viewer.show_empty("还没有可显示的存档。")
                self.archive_title.configure(text="我的朋友圈")
                self.archive_meta.configure(text="")
            except tk.TclError:
                pass
            self._set_banner("存档加载失败：未找到 timeline.json。", "error")
            self._update_open_buttons()
            return False
        self._archive_timeline = timeline
        self._archive_out_dir = out_dir
        self._archive_root = root
        try:
            self.archive_title.configure(text=viewer_mod.archive_title(timeline))
            self.archive_meta.configure(text=viewer_mod.archive_meta(timeline))
        except tk.TclError:
            pass
        self._set_banner("", "info")
        if switch:
            self._show_page("archive")
        self._update_open_buttons()
        return True

    def _show_archive_for_current(self, *, switch: bool) -> bool:
        acct = self._current_account()
        if acct is None:
            return False
        summary = self._last_summary
        if not summary or not summary.get("out_dir"):
            try:
                summary = workflow.export_summary(acct)
            except Exception:
                summary = None
            self._last_summary = summary
        out_dir_str = summary.get("out_dir") if summary else None
        if not out_dir_str:
            self._clear_archive(switch=switch)
            return False
        out_dir = Path(str(out_dir_str))
        if not (out_dir / "timeline.json").is_file():
            self._clear_archive(switch=switch)
            return False
        return self._show_archive_dir(out_dir, root=acct.root, switch=switch, force=False)

    def _on_view_archive_click(self) -> None:
        if self._busy:
            return
        if self._archive_timeline is not None:
            self._show_page("archive")
            return
        if self._show_archive_for_current(switch=True):
            return
        messagebox.showinfo("还没有存档", "还没有可显示的存档，请先点击「生成我的朋友圈存档」。", parent=self.root)

    def _on_show_setup_click(self) -> None:
        self._show_page("setup")

    def _update_open_buttons(self) -> None:
        summary = self._last_summary
        can_open_html = bool(
            not self._busy and summary and summary.get("index_html") and Path(str(summary["index_html"])).is_file()
        )
        can_open_folder = bool(
            not self._busy and summary and summary.get("out_dir") and Path(str(summary["out_dir"])).is_dir()
        )
        self.btn_open.set_enabled(can_open_html)
        self.btn_folder.set_enabled(can_open_folder)
        self.btn_archive_html.set_enabled(can_open_html)
        self.btn_archive_folder.set_enabled(can_open_folder)
        has_archive = self._archive_timeline is not None
        self.btn_view_archive.set_enabled(has_archive)
        try:
            self.btn_archive_regen.set_enabled(not self._busy)
        except tk.TclError:
            pass

    # ------------------------------------------------------------ 日志
    def _log(self, msg: Any) -> None:
        """线程安全：工作线程调用时写入队列，由主线程追加显示。"""
        self._queue.put(("log", str(msg)))

    def _append_log(self, msg: str) -> None:
        try:
            self.log_text.configure(state="normal")
            self.log_text.insert("end", msg + "\n")
            self.log_text.see("end")
            self.log_text.configure(state="disabled")
        except tk.TclError:
            pass

    def _clear_log(self) -> None:
        try:
            self.log_text.configure(state="normal")
            self.log_text.delete("1.0", "end")
            self.log_text.configure(state="disabled")
        except tk.TclError:
            pass

    # ------------------------------------------------------------ 任务调度
    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        skip = (
            self.btn_open,
            self.btn_folder,
            self.btn_view_archive,
            self.btn_archive_html,
            self.btn_archive_folder,
        )
        for btn in self._action_buttons:
            if btn in skip:
                continue
            btn.set_enabled(not busy)
        self.btn_refresh.set_enabled(not busy)
        self.btn_pick_dir.set_enabled(not busy)
        try:
            self.combo.configure(state="disabled" if busy else "readonly")
            self.btn_archive_regen.set_enabled(not busy)
        except tk.TclError:
            pass
        if busy:
            self.btn_generate.set_text("正在处理，请稍候…")
            self.btn_archive_regen.set_text("正在更新…")
            self._set_banner("正在更新存档…首次使用会启动影子微信等待扫码，完成后自动显示。", "busy")
            if not self.progress.winfo_manager():
                self.progress.pack(fill="x", pady=(10, 0))
            self.progress.start(12)
        else:
            self.progress.stop()
            self.progress.pack_forget()
            self.btn_generate.set_text("生成我的朋友圈存档")
            self.btn_archive_regen.set_text("重新生成")
            if self._banner_kind == "busy":
                self._set_banner("", "info")
        self._update_open_buttons()

    def _run_async(
        self,
        label: str,
        task: Callable[[], Any],
        on_done: Callable[[Any], None],
        *,
        quiet: bool = False,
    ) -> None:
        if self._busy:
            return
        self._set_busy(True)
        self._append_log(f"▶ {label}")

        def worker() -> None:
            try:
                result = task()
            except BaseException as exc:  # noqa: BLE001 - 传回主线程处理
                self._queue.put(("error", label, exc, quiet))
            else:
                self._queue.put(("done", label, on_done, result, quiet))

        threading.Thread(target=worker, name="wechat-moments-worker", daemon=True).start()

    def _poll_queue(self) -> None:
        try:
            while True:
                item = self._queue.get_nowait()
                kind = item[0]
                if kind == "log":
                    self._append_log(str(item[1]))
                elif kind == "done":
                    _, label, on_done, result, quiet = item
                    self._set_busy(False)
                    self._refresh_status()
                    try:
                        on_done(result)
                    except Exception as exc:
                        self._handle_error(label, exc, quiet=quiet)
                elif kind == "error":
                    _, label, exc, quiet = item
                    self._set_busy(False)
                    self._refresh_status()
                    self._handle_error(label, exc, quiet=quiet)
                elif kind == "accounts":
                    _, initial, prev_root, found, error = item
                    self._loading_accounts = False
                    self._apply_accounts(initial, prev_root, found, error)
        except queue.Empty:
            pass
        except tk.TclError:
            return
        try:
            self.root.after(self.POLL_MS, self._poll_queue)
        except tk.TclError:
            pass

    def _handle_error(self, label: str, exc: BaseException, *, quiet: bool = False) -> None:
        if isinstance(exc, WeChatMomentsError):
            msg = str(exc)
        else:
            msg = f"{type(exc).__name__}: {exc}"
        self._append_log(f"✗ {label}失败：{msg}")
        if quiet:
            # 自动流程不弹窗打断；把错误显示在存档页横幅和设置页状态行
            try:
                self._set_banner(f"{label}失败：{msg}", "error")
                self.status_label.configure(text=f"● {label}失败：{msg}", fg=COLORS["red"])
            except tk.TclError:
                pass
            return
        try:
            if isinstance(exc, NoPostsError):
                messagebox.showinfo("没有找到可导出的朋友圈", msg, parent=self.root)
            elif isinstance(exc, macui.MacUiError):
                messagebox.showwarning("自动加载未完成", msg, parent=self.root)
            else:
                messagebox.showerror(f"{label}失败", msg, parent=self.root)
        except tk.TclError:
            pass

    def _on_close(self) -> None:
        if self._busy:
            if not messagebox.askyesno(
                "任务进行中",
                "后台任务尚未完成，现在退出可能导致影子微信或临时文件未清理。\n确定要退出吗？",
                parent=self.root,
            ):
                return
        try:
            self.root.destroy()
        except tk.TclError:
            pass

    # ------------------------------------------------------------ 平台动作回调
    def _on_refresh_click(self) -> None:
        if self._busy:
            return
        self._append_log("已刷新账号与状态。")
        self._load_accounts()

    def _on_pick_dir_click(self) -> None:
        if self._busy:
            return
        chosen = filedialog.askdirectory(
            parent=self.root,
            title="选择微信账号目录（包含 db_storage 的目录，或 xwechat_files 目录）",
        )
        if not chosen:
            return
        try:
            acct = paths.resolve_account(chosen)
        except WeChatMomentsError as exc:
            messagebox.showerror("无法识别账号目录", str(exc), parent=self.root)
            return
        if all(a.root != acct.root for a in self.accounts):
            self.accounts.append(acct)
        self._refresh_account_choices(select_root=acct.root)
        self._append_log(f"已选择账号：{acct.wxid}（{acct.root}）")
        self._show_archive_for_current(switch=True)
        self._maybe_schedule_auto_start()

    def _on_open_html(self) -> None:
        acct = self._current_account()
        summary = self._last_summary
        if (not summary or not summary.get("index_html")) and acct is not None:
            summary = workflow.export_summary(acct)
        path_str = summary.get("index_html") if summary else None
        if not path_str or not Path(path_str).is_file():
            messagebox.showwarning("还没有存档", "尚未生成存档页面，请先点击「生成我的朋友圈存档」。", parent=self.root)
            return
        self._open_path(Path(str(path_str)))

    def _on_open_folder(self) -> None:
        acct = self._current_account()
        summary = self._last_summary
        if summary and summary.get("out_dir") and Path(str(summary["out_dir"])).is_dir():
            self._open_path(Path(str(summary["out_dir"])))
            return
        if acct is not None:
            out_dir = workflow.default_out_dir(acct)
            if out_dir.is_dir():
                self._open_path(out_dir)
                return
        messagebox.showinfo("还没有导出", "还没有导出目录，请先生成一次存档。", parent=self.root)

    def _open_path(self, path: Path) -> None:
        self._append_log(f"正在打开：{path}")
        try:
            if self.is_win:
                os.startfile(str(path))  # type: ignore[attr-defined]
            elif self.is_mac:
                subprocess.Popen(["/usr/bin/open", str(path)])
            else:
                subprocess.Popen(["xdg-open", str(path)])
        except Exception as exc:
            messagebox.showwarning("无法打开", f"请手动打开以下路径：\n{path}\n\n（{exc}）", parent=self.root)

    # ------------------------------------------------------------ 自动与生成流程
    def _auto_start(self) -> None:
        if self._busy:
            return
        acct = self._current_account()
        if acct is None:
            return
        try:
            state = workflow.sns_key_state(acct)
        except Exception as exc:
            state = {"state": "invalid", "detail": f"{type(exc).__name__}: {exc}"}
        action = auto_flow_action(state.get("state"), is_mac=self.is_mac, is_win=self.is_win)
        include_media = bool(self.media_var.get())
        self._append_log("自动流程：已启动（无需点击任何按钮）。")
        if action == "generate":
            self._append_log("自动流程：密钥已就绪，开始加载「我的朋友圈」并刷新存档…")
            self._start_generate_task(
                acct,
                need_capture=False,
                auto_load=bool(self.auto_var.get()) if self.is_mac else False,
                include_media=include_media,
                quiet=True,
            )
        elif action == "capture":
            self._append_log(
                "自动流程：首次使用，自动启动影子微信。请留意弹出的影子微信窗口（必要时点「进入微信」）"
                "并在手机上扫码确认；完成后程序会自动继续，无需其他操作。"
            )
            self._start_generate_task(
                acct,
                need_capture=True,
                auto_load=bool(self.auto_var.get()),
                include_media=include_media,
                quiet=True,
            )
        elif action == "extract":
            self._append_log("自动流程：正在从微信进程提取数据库密钥（请保持 Windows 微信已登录并运行）…")
            self._run_async(
                "提取密钥",
                lambda: winmem.extract_and_save_keys(acct, log=self._log),
                lambda result: self._after_win_extract(
                    acct, include_media, result, from_generate=True, quiet=True
                ),
                quiet=True,
            )
        elif action == "scan":
            self._append_log("自动流程：密钥已就绪，开始生成存档…")
            self._start_win_scan(acct, include_media, quiet=True)
        elif action == "no_db":
            self._append_log("自动流程未启动：未找到朋友圈数据库（sns.db），请先登录桌面版微信 4.x。")
        else:
            self._append_log("自动流程未启动：缺少数据库密钥，请点击「导入已有密钥（JSON）…」导入。")

    def _start_generate_task(
        self,
        acct: paths.Account,
        *,
        need_capture: bool,
        auto_load: bool,
        include_media: bool,
        quiet: bool,
    ) -> None:
        try:
            self._run_async(
                "生成朋友圈存档",
                lambda: self._generate_task(acct, need_capture, auto_load, include_media),
                lambda summary: self._on_generate_done(summary),
                quiet=quiet,
            )
        except Exception as exc:
            self._set_busy(False)
            self._handle_error("生成朋友圈存档", exc, quiet=quiet)

    def _on_generate_click(self) -> None:
        if self._busy:
            return
        acct = self._current_account()
        if acct is None:
            messagebox.showwarning(
                "未找到微信账号",
                "未检测到微信账号数据目录。\n请先登录电脑版微信 4.x，或点击「选择账号目录…」指定账号目录。",
                parent=self.root,
            )
            return
        try:
            state = workflow.sns_key_state(acct)
        except Exception as exc:
            state = {"state": "invalid", "detail": f"{type(exc).__name__}: {exc}"}
        include_media = bool(self.media_var.get())

        if self.is_win:
            self._win_generate(acct, state, include_media)
            return

        need_capture = state.get("state") != "verified"
        if need_capture and not self.is_mac:
            messagebox.showwarning(
                "缺少数据库密钥",
                "尚未导入该账号的数据库密钥。\n请点击「导入已有密钥（JSON）…」导入密钥文件（例如 wxkey 的配置文件）。",
                parent=self.root,
            )
            return
        if need_capture:
            self._append_log("正在启动影子微信，请在弹出的影子微信窗口点击「进入微信」并用手机扫码确认…")
        auto_load = bool(self.auto_var.get()) if self.is_mac else False
        self._start_generate_task(
            acct,
            need_capture=need_capture,
            auto_load=auto_load,
            include_media=include_media,
            quiet=False,
        )

    def _generate_task(
        self,
        acct: paths.Account,
        need_capture: bool,
        auto_load: bool,
        include_media: bool,
    ) -> Dict[str, Any]:
        """工作线程：扫码捕获密钥（可选）→ 自动加载历史 → 扫描导出。"""
        if need_capture:
            self._log("将退出当前微信并启动影子微信，请留意弹出的影子微信窗口，点击「进入微信」并用手机确认登录…")
            result = capture_mod.capture_keys(acct, timeout=300, assume_yes=True, log=self._log)
            self._log(f"密钥捕获完成：校验通过 {result.keys_verified}/{result.db_total} 个数据库。")
            for warning in result.warnings:
                self._log("提示：" + warning)
            # 等原微信重新启动稳定
            time.sleep(2.0)
        if self.is_mac and auto_load:
            try:
                macui.load_my_moments(log=self._log)
            except macui.MacUiError as exc:
                self._log("自动加载「我的朋友圈」未完成：" + str(exc))
                self._log(
                    "将直接尝试读取本机已缓存的朋友圈；如果历史不全，请在微信中手动打开「朋友圈 → 我的朋友圈」"
                    "并一直滚动到最早一条，然后再次点击「生成」。"
                )
            except Exception as exc:  # noqa: BLE001 - 自动加载失败不应中断生成
                self._log(f"自动加载「我的朋友圈」出错（已忽略）：{type(exc).__name__}: {exc}")
        return workflow.scan_account(
            acct,
            include_media=include_media,
            fetch_missing=True,
            log=self._log,
        )

    def _on_generate_done(self, summary: Dict[str, Any]) -> None:
        self._last_summary = {
            "out_dir": summary.get("out_dir"),
            "index_html": summary.get("index_html"),
            "generated_at": summary.get("generated_at") or "",
            "posts": summary.get("posts"),
            "recovered_deleted_posts": summary.get("recovered_deleted_posts"),
        }
        try:
            self._last_summary = workflow.export_summary(self._current_account()) or self._last_summary
        except Exception:
            pass
        summary_text = format_summary(summary)
        for line in summary_text.splitlines():
            self._append_log("  " + line)
        self._append_log(f"存档目录：{summary.get('out_dir')}")
        if summary.get("media_v2_locked") and not summary.get("image_key_present"):
            self._append_log(
                "提示：未导入图片密钥（image_key），V2 加密的图片未能解密；"
                "可准备包含 image_key 的密钥 JSON 后用「导入已有密钥」导入，再重新生成。"
            )
        self._refresh_status()
        acct = self._current_account()
        out_dir_str = summary.get("out_dir")
        if out_dir_str and (Path(str(out_dir_str)) / "timeline.json").is_file():
            ok = self._show_archive_dir(
                Path(str(out_dir_str)),
                root=acct.root if acct else None,
                switch=True,
                force=True,
            )
            if ok:
                self._append_log("存档已加载到应用页面（右上角「用浏览器打开」可查看离线网页版）。")
                if self.is_win:
                    self._set_banner(
                        "已显示本机已缓存的朋友圈。Windows 暂不支持自动滚动微信；如历史不全，"
                        "请在微信「我的朋友圈」中滚动到最早一条后点「重新生成」。",
                        "info",
                    )
                elif summary.get("media_v2_locked") and not summary.get("image_key_present"):
                    self._set_banner(
                        "部分 V2 加密图片因缺少图片密钥未能解密；可在「设置 / 日志 → 导入已有密钥」"
                        "导入包含 image_key 的 JSON 后重新生成。",
                        "warn",
                    )
                else:
                    self._set_banner("", "info")
            else:
                self._append_log("存档已生成，但未能加载到应用页面。")
        else:
            index_html = summary.get("index_html")
            if index_html and Path(str(index_html)).is_file():
                self._append_log("存档已生成，但未找到 timeline.json，无法在应用内显示；可点「用浏览器打开」。")
            else:
                messagebox.showwarning("生成完成", "存档已生成，但未找到 index.html，请查看日志。", parent=self.root)

    # ------------------------------------------------------------ macOS 重新扫码
    def _on_recapture_click(self) -> None:
        if self._busy:
            return
        acct = self._current_account()
        if acct is None:
            messagebox.showwarning("未找到微信账号", "请先登录电脑版微信 4.x，或选择账号目录。", parent=self.root)
            return
        if not self.is_mac:
            return
        self._append_log("正在启动影子微信，请在弹出的影子微信窗口点击「进入微信」并用手机扫码确认…")
        self._run_async(
            "更新密钥",
            lambda: capture_mod.capture_keys(acct, timeout=300, assume_yes=True, log=self._log),
            self._on_recapture_done,
        )

    def _on_recapture_done(self, result: Any) -> None:
        self._append_log(f"密钥更新完成：校验通过 {result.keys_verified}/{result.db_total} 个数据库。")
        for warning in result.warnings:
            self._append_log("提示：" + warning)
        self._refresh_status()
        messagebox.showinfo(
            "密钥更新完成",
            f"已校验并保存 {result.keys_verified}/{result.db_total} 个数据库密钥。",
            parent=self.root,
        )

    # ------------------------------------------------------------ Windows 流程
    def _win_generate(self, acct: paths.Account, state: Dict[str, Any], include_media: bool) -> None:
        if state.get("state") != "verified":
            if not self.is_win:
                return
            self._append_log("正在从 Windows 微信进程提取数据库密钥（请确保已扫码登录并保持运行）…")
            self._run_async(
                "提取密钥",
                lambda: winmem.extract_and_save_keys(acct, log=self._log),
                lambda result: self._after_win_extract(acct, include_media, result, from_generate=True, quiet=False),
            )
            return
        self._start_win_scan(acct, include_media, quiet=False)

    def _start_win_scan(self, acct: paths.Account, include_media: bool, *, quiet: bool) -> None:
        self._append_log(
            "开始读取本机已缓存的朋友圈"
            "（Windows 如需补全更早历史，请在微信「我的朋友圈」中滚动加载后点「重新生成」）…"
        )
        self._run_async(
            "生成朋友圈存档",
            lambda: workflow.scan_account(acct, include_media=include_media, fetch_missing=True, log=self._log),
            self._on_generate_done,
            quiet=quiet,
        )

    def _on_extract_click(self) -> None:
        if self._busy:
            return
        acct = self._current_account()
        if acct is None:
            messagebox.showwarning("未找到微信账号", "请先登录 Windows 版微信 4.x，或选择账号目录。", parent=self.root)
            return
        self._append_log("正在从 Windows 微信进程提取数据库密钥（请确保已扫码登录并保持运行）…")
        self._run_async(
            "提取密钥",
            lambda: winmem.extract_and_save_keys(acct, log=self._log),
            lambda result: self._after_win_extract(
                acct, bool(self.media_var.get()), result, from_generate=False, quiet=False
            ),
        )

    def _after_win_extract(
        self,
        acct: paths.Account,
        include_media: bool,
        result: Dict[str, Any],
        *,
        from_generate: bool,
        quiet: bool = False,
    ) -> None:
        self._append_log(f"密钥提取完成：校验通过 {result.get('verified')}/{result.get('total')} 个数据库。")
        self._refresh_status()
        if from_generate:
            self._start_win_scan(acct, include_media, quiet=quiet)
        elif not quiet:
            messagebox.showinfo(
                "密钥提取完成",
                f"已校验并保存 {result.get('verified')}/{result.get('total')} 个数据库密钥。",
                parent=self.root,
            )

    # ------------------------------------------------------------ 导入密钥
    def _on_import_click(self) -> None:
        if self._busy:
            return
        acct = self._current_account()
        if acct is None:
            messagebox.showwarning("未找到微信账号", "请先登录电脑版微信 4.x，或选择账号目录。", parent=self.root)
            return
        chosen = filedialog.askopenfilename(
            parent=self.root,
            title="选择密钥 JSON 文件（例如 wxkey 的 config.json）",
            filetypes=[("JSON 文件", "*.json"), ("所有文件", "*.*")],
        )
        if not chosen:
            return
        path = Path(chosen)

        def task() -> Any:
            return keys_mod.import_keys(acct, keys_file=path)

        self._run_async("导入密钥", task, self._on_import_done)

    def _on_import_done(self, stats: Any) -> None:
        self._append_log(
            f"密钥导入完成：校验通过 {stats.verified}/{stats.total} 个数据库"
            f"（失败 {stats.failed}，缺少 {stats.missing}）。"
        )
        if stats.image_key:
            self._append_log("密钥文件中检测到图片密钥（image_key）。")
        else:
            self._append_log("提示：密钥文件中未包含图片密钥（image_key），V2 加密的图片可能无法解密。")
        self._refresh_status()
        extra = ""
        if stats.failed or stats.missing:
            extra = f"\n失败 {stats.failed} 个，缺少 {stats.missing} 个。"
        messagebox.showinfo(
            "导入完成",
            f"已校验并保存 {stats.verified}/{stats.total} 个数据库密钥。{extra}",
            parent=self.root,
        )


# ----------------------------------------------------------------------- 入口

def main(argv: Optional[List[str]] = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(prog="wechat-moments-app", description="我的朋友圈存档（桌面版）")
    parser.add_argument("--smoke", action="store_true", help="启动后自动关闭，用于打包/环境冒烟测试（不触发自动流程）")
    parser.add_argument("--no-auto", action="store_true", help="启动时不自动执行读取/扫码/生成流程（用于调试）")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args(argv)

    try:
        root = tk.Tk()
    except tk.TclError as exc:
        sys.stderr.write(f"无法启动图形界面：{exc}\n")
        return 1
    auto_start = not (args.smoke or args.no_auto)
    App(root, auto_start=auto_start)
    if args.smoke:
        root.after(600, root.destroy)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
