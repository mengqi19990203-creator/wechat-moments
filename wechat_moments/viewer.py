"""应用内「我的朋友圈」存档页面：用 Tkinter 原生控件渲染 timeline.json 与 media/。

- 纯逻辑函数（年份分组、互动拆分、元信息等）可单独单元测试
- ``TimelineView`` 是可嵌入 App 的可滚动信息流；图片缩略图在后台线程用 Pillow
  解码为 PNG 后交给 Tk PhotoImage（不需要 ImageTk），点击图片弹出应用内预览窗口
- 无 Pillow 或图片损坏时退化为占位文本，不影响文字与互动展示
"""

from __future__ import annotations

import base64
import io
import json
import queue
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import tkinter as tk
from tkinter import ttk

try:  # Pillow 仅用于图片缩略图/预览；没有也能运行
    from PIL import Image, ImageOps
    from PIL import GifImagePlugin, JpegImagePlugin, PngImagePlugin  # noqa: F401

    HAS_PIL = True
except Exception:  # pragma: no cover - 取决于运行环境是否安装 Pillow
    Image = None  # type: ignore[assignment]
    ImageOps = None  # type: ignore[assignment]
    HAS_PIL = False


# --------------------------------------------------------------- 纯函数（可单测）

def load_timeline(out_dir: Path) -> Optional[Dict[str, Any]]:
    """读取导出目录下的 timeline.json；缺失或格式无效返回 None。"""
    path = Path(out_dir) / "timeline.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("posts"), list):
        return None
    return data


def archive_title(timeline: Dict[str, Any]) -> str:
    name = str(timeline.get("display_name") or "").strip()
    return f"我的朋友圈 · {name}" if name else "我的朋友圈"


def _fmt_ts(ts: Any) -> str:
    try:
        value = int(ts)
    except (TypeError, ValueError):
        return ""
    if value <= 0:
        return ""
    try:
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(value))
    except (OverflowError, OSError, ValueError):
        return ""


def format_generated_at(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    return text.replace("T", " ")[:19]


def archive_meta(timeline: Dict[str, Any]) -> str:
    """存档页标题旁的一行摘要：时间范围、条数、已删除恢复、生成时间。"""
    posts = [p for p in (timeline.get("posts") or []) if isinstance(p, dict)]
    parts: List[str] = []
    times: List[int] = []
    for p in posts:
        try:
            ts = int(p.get("create_time") or 0)
        except (TypeError, ValueError):
            ts = 0
        if ts > 0:
            times.append(ts)
    if times:
        oldest = _fmt_ts(min(times))[:10]
        newest = _fmt_ts(max(times))[:10]
        if oldest and newest:
            parts.append(f"{oldest} ~ {newest}")
    try:
        count = int(timeline.get("count")) if timeline.get("count") is not None else len(posts)
    except (TypeError, ValueError):
        count = len(posts)
    parts.append(f"共 {count} 条朋友圈")
    recovered = sum(1 for p in posts if p.get("deleted"))
    if not recovered:
        stats = timeline.get("stats") if isinstance(timeline.get("stats"), dict) else {}
        try:
            recovered = int(stats.get("recovered_deleted_posts") or 0)
        except (TypeError, ValueError):
            recovered = 0
    if recovered:
        parts.append(f"含 {recovered} 条已删除恢复")
    generated = format_generated_at(timeline.get("generated_at"))
    if generated:
        parts.append(f"生成于 {generated}")
    return " · ".join(parts)


def group_posts_by_year(posts: List[Dict[str, Any]]) -> List[Tuple[str, List[Dict[str, Any]]]]:
    """按发布时间倒序分组，返回 [(年份, [帖子...]), ...]；年份倒序。"""
    ordered = sorted(posts, key=lambda p: int(p.get("create_time") or 0), reverse=True)
    groups: Dict[str, List[Dict[str, Any]]] = {}
    for post in ordered:
        year = str(post.get("create_time_str") or "")[:4]
        if not year:
            year = _fmt_ts(post.get("create_time"))[:4] or "未知"
        groups.setdefault(year, []).append(post)
    return sorted(groups.items(), key=lambda kv: kv[0], reverse=True)


def split_interactions(post: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """把 comments 数组拆成 (点赞列表, 评论/回复列表)。"""
    comments = post.get("comments") or []
    likes: List[Dict[str, Any]] = []
    talks: List[Dict[str, Any]] = []
    for item in comments:
        if not isinstance(item, dict):
            continue
        if str(item.get("type")) == "1":
            likes.append(item)
        else:
            talks.append(item)
    return likes, talks


def interaction_name(item: Dict[str, Any]) -> str:
    return str(
        item.get("from_nickname") or item.get("from_display") or item.get("from_username") or "未知"
    )


def comment_line(item: Dict[str, Any]) -> str:
    name = interaction_name(item)
    to_name = str(item.get("to_nickname") or item.get("to_display") or item.get("to_username") or "")
    content = str(item.get("content") or "")
    if to_name:
        return f"{name} 回复 {to_name}：{content}"
    return f"{name}：{content}"


def post_badges(post: Dict[str, Any]) -> List[Tuple[str, str]]:
    """返回 [(文本, 样式)]；样式：normal / private / deleted。"""
    badges: List[Tuple[str, str]] = []
    if post.get("deleted"):
        badges.append(("已删除 · 仅恢复互动", "deleted"))
    else:
        try:
            ctype = int(post.get("content_type") or 0)
        except (TypeError, ValueError):
            ctype = 0
        type_name = str(post.get("content_type_name") or "")
        if ctype not in (0, 2) and type_name:
            badges.append((type_name, "normal"))
    if post.get("is_private"):
        badges.append(("仅自己可见", "private"))
    return badges


def format_location(loc: Any) -> str:
    if not isinstance(loc, dict) or not loc:
        return ""
    poi = str(loc.get("poi_name") or "").strip()
    lat = str(loc.get("latitude") or "").strip()
    lon = str(loc.get("longitude") or "").strip()
    if not poi and (not lat or lat == "0"):
        return ""
    coord = f"{lat}, {lon}" if lat and lon else ""
    return "📍 " + (poi or coord)


def link_fields(link: Any) -> Optional[Dict[str, str]]:
    if not isinstance(link, dict) or not link:
        return None
    title = str(link.get("title") or link.get("song_title") or "")
    desc = str(link.get("description") or "")
    appname = str(link.get("appname") or link.get("source_name") or "")
    url = str(link.get("url") or link.get("music_url") or "")
    if not any((title, desc, appname, url)):
        return None
    return {"title": title, "desc": desc, "appname": appname, "url": url}


def format_media_duration(value: Any) -> str:
    try:
        sec = int(float(str(value).strip() or 0))
    except (TypeError, ValueError):
        return ""
    if sec <= 0:
        return ""
    return f"{sec // 60}:{sec % 60:02d}"


def _is_video_media(media: Dict[str, Any]) -> bool:
    if str(media.get("type", "")) in ("4", "6"):
        return True
    duration = str(media.get("video_duration", "0") or "0")
    return duration not in ("", "0")


def _int_or_none(value: Any) -> Optional[int]:
    try:
        n = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return n if n > 0 else None


def media_items(post: Dict[str, Any], out_dir: Path) -> List[Dict[str, Any]]:
    """把帖子的 media + media_files 合并成渲染项（只接受导出目录内的文件）。"""
    media_list = [m for m in (post.get("media") or []) if isinstance(m, dict)]
    files: Dict[int, Dict[str, Any]] = {}
    for mf in post.get("media_files") or []:
        if not isinstance(mf, dict):
            continue
        try:
            idx = int(mf.get("index"))
        except (TypeError, ValueError):
            continue
        files[idx] = mf
    base = Path(out_dir).resolve()
    items: List[Dict[str, Any]] = []
    for i, media in enumerate(media_list):
        mf = files.get(i) or {}
        file_rel = mf.get("file")
        is_video = mf.get("kind") == "video" or _is_video_media(media)
        path: Optional[Path] = None
        if file_rel:
            candidate = (Path(out_dir) / str(file_rel)).resolve()
            try:
                candidate.relative_to(base)
            except ValueError:
                candidate = None  # 防目录穿越
            if candidate is not None and candidate.is_file():
                path = candidate
        if path is None:
            note = str(mf.get("error") or "").strip()
            if not note:
                note = "视频未缓存或无法解密" if is_video else "图片未在本地缓存或无法解密"
            items.append({"kind": "missing", "note": note})
        elif is_video:
            items.append(
                {
                    "kind": "video",
                    "path": path,
                    "file_rel": str(file_rel),
                    "duration": format_media_duration(media.get("video_duration")),
                }
            )
        else:
            items.append(
                {
                    "kind": "image",
                    "path": path,
                    "file_rel": str(file_rel),
                    "width": _int_or_none(media.get("width")),
                    "height": _int_or_none(media.get("height")),
                }
            )
    return items


def make_thumbnail(path: Path, max_w: int = 200, max_h: int = 200, square: bool = True) -> Optional[bytes]:
    """生成 PNG 缩略图字节；square=True 时居中裁剪为 max_w×max_h 方图。"""
    if not HAS_PIL:
        return None
    try:
        with Image.open(path) as im:  # type: ignore[union-attr]
            try:
                im = ImageOps.exif_transpose(im)  # type: ignore[union-attr]
            except Exception:
                pass
            if getattr(im, "is_animated", False):
                try:
                    im.seek(0)
                except Exception:
                    pass
            im = im.convert("RGB")
            resample = Image.Resampling.LANCZOS  # type: ignore[union-attr]
            if square:
                side = max(16, int(min(max_w, max_h)))
                im = ImageOps.fit(im, (side, side), method=resample)  # type: ignore[union-attr]
            else:
                im.thumbnail((max(16, int(max_w)), max(16, int(max_h))), resample)
            buf = io.BytesIO()
            im.save(buf, format="PNG")
            return buf.getvalue()
    except Exception:
        return None


def make_preview(path: Path, max_w: int = 1100, max_h: int = 760) -> Optional[bytes]:
    """生成应用内大图预览的 PNG 字节。"""
    if not HAS_PIL:
        return None
    try:
        with Image.open(path) as im:  # type: ignore[union-attr]
            try:
                im = ImageOps.exif_transpose(im)  # type: ignore[union-attr]
            except Exception:
                pass
            if getattr(im, "is_animated", False):
                try:
                    im.seek(0)
                except Exception:
                    pass
            im = im.convert("RGB")
            im.thumbnail((max(64, int(max_w)), max(64, int(max_h))), Image.Resampling.LANCZOS)  # type: ignore[union-attr]
            buf = io.BytesIO()
            im.save(buf, format="PNG")
            return buf.getvalue()
    except Exception:
        return None


# --------------------------------------------------------------- Tk 组件

class TimelineView(tk.Frame):
    """可滚动的朋友圈信息流（原生 Tk 控件，不依赖 WebView/浏览器）。"""

    SINGLE_MAX_W = 360
    GRID_THUMB = 160
    GRID_GAP = 6

    def __init__(
        self,
        master: tk.Misc,
        *,
        colors: Dict[str, str],
        fonts: Dict[str, Any],
        on_open_file: Optional[Callable[[Path], None]] = None,
    ) -> None:
        super().__init__(master, bg=colors["bg"])
        self.colors = colors
        self.fonts = fonts
        self.on_open_file = on_open_file
        self._mac = sys.platform == "darwin"
        self._win = sys.platform.startswith("win")

        self.timeline: Optional[Dict[str, Any]] = None
        self.out_dir: Optional[Path] = None
        self._content_width = 720
        self._wrap_labels: List[Tuple[tk.Label, int]] = []
        self._images: List[tk.PhotoImage] = []
        self._jobs: Dict[int, tk.Label] = {}
        self._job_counter = 0
        self._job_gen = 0
        self._worker_active = False
        self._queue: "queue.Queue[Tuple[int, int, Optional[bytes]]]" = queue.Queue()
        self._poll_after: Optional[str] = None

        self.canvas = tk.Canvas(self, bg=colors["bg"], highlightthickness=0, bd=0)
        self.scroll = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=self.scroll.set)
        self.scroll.pack(side="right", fill="y")
        self.canvas.pack(side="left", fill="both", expand=True)

        self.inner = tk.Frame(self.canvas, bg=colors["bg"])
        self._win = self.canvas.create_window((0, 0), window=self.inner, anchor="nw")
        self.inner.bind("<Configure>", self._on_inner_configure)
        self.canvas.bind("<Configure>", self._on_canvas_configure)
        self._bind_wheel()

    # ------------------------------------------------------------ 滚动与布局
    def _bind_wheel(self) -> None:
        try:
            top = self.winfo_toplevel()
            top.bind_all("<MouseWheel>", self._on_mousewheel, add="+")
            top.bind_all("<Button-4>", self._on_mousewheel, add="+")
            top.bind_all("<Button-5>", self._on_mousewheel, add="+")
        except tk.TclError:
            pass

    def _on_mousewheel(self, event: Any) -> None:
        try:
            if not self.winfo_exists() or not self.winfo_ismapped():
                return
        except tk.TclError:
            return
        num = getattr(event, "num", None)
        if num == 4:
            delta = -3
        elif num == 5:
            delta = 3
        else:
            d = int(getattr(event, "delta", 0) or 0)
            if d == 0:
                return
            if self._mac:
                delta = -d if abs(d) < 20 else -int(d / 10)
            else:
                steps = int(round(abs(d) / 120.0 * 3)) or 1
                delta = -steps if d > 0 else steps
        if delta:
            try:
                self.canvas.yview_scroll(delta, "units")
            except tk.TclError:
                pass

    def _on_inner_configure(self, _event: Any) -> None:
        self._update_scrollregion()

    def _on_canvas_configure(self, event: Any) -> None:
        width = max(280, int(event.width))
        content = min(width - 24, 780)
        if content < 240:
            content = max(200, width - 8)
        self._content_width = content
        x = max(0, (width - content) // 2)
        try:
            self.canvas.itemconfigure(self._win, width=content)
            self.canvas.coords(self._win, x, 0)
        except tk.TclError:
            return
        self._refresh_wrap_labels()
        self._update_scrollregion()

    def _update_scrollregion(self) -> None:
        try:
            bbox = self.canvas.bbox("all")
            if bbox:
                self.canvas.configure(scrollregion=bbox)
        except tk.TclError:
            pass

    def _wrap(self, label: tk.Label, pad: int = 0) -> tk.Label:
        self._wrap_labels.append((label, pad))
        try:
            label.configure(wraplength=self._wrap_width(pad))
        except tk.TclError:
            pass
        return label

    def _wrap_width(self, pad: int = 0) -> int:
        return max(120, self._content_width - 64 - pad)

    def _refresh_wrap_labels(self) -> None:
        for label, pad in self._wrap_labels:
            try:
                if label.winfo_exists():
                    label.configure(wraplength=self._wrap_width(pad))
            except tk.TclError:
                pass

    # ------------------------------------------------------------ 加载与清理
    def clear(self) -> None:
        self._job_gen += 1
        self._jobs.clear()
        self._images.clear()
        self._wrap_labels.clear()
        self._worker_active = False
        self.timeline = None
        self.out_dir = None
        try:
            for child in list(self.inner.winfo_children()):
                child.destroy()
        except tk.TclError:
            pass
        self._update_scrollregion()

    def show_empty(self, text: str = "还没有可显示的存档。") -> None:
        self.clear()
        self._render_empty(text)
        self._update_scrollregion()

    def load(self, out_dir: Path) -> Optional[Dict[str, Any]]:
        """加载并渲染导出目录；timeline.json 不存在/无效时返回 None。"""
        self.clear()
        self._queue = queue.Queue()
        timeline = load_timeline(out_dir)
        if timeline is None:
            self._render_empty("还没有可显示的存档。")
            self._update_scrollregion()
            return None
        self.timeline = timeline
        self.out_dir = Path(out_dir)
        posts = [p for p in (timeline.get("posts") or []) if isinstance(p, dict)]
        feed = tk.Frame(self.inner, bg=self.colors["bg"])
        feed.pack(fill="both", expand=True, padx=12, pady=10)
        jobs: List[Tuple[int, Path, int, int, bool]] = []
        if not posts:
            self._render_empty("没有可显示的朋友圈。")
        else:
            for year, year_posts in group_posts_by_year(posts):
                self._render_year_head(feed, year)
                for post in year_posts:
                    self._render_post(feed, post, jobs)
        self._refresh_wrap_labels()
        self.inner.update_idletasks()
        self._update_scrollregion()
        try:
            self.canvas.yview_moveto(0)
        except tk.TclError:
            pass
        if jobs:
            self._start_thumb_worker(jobs)
        return timeline

    def _render_empty(self, text: str) -> None:
        holder = tk.Frame(self.inner, bg=self.colors["bg"])
        holder.pack(fill="both", expand=True, pady=60)
        tk.Label(
            holder,
            text=text,
            font=self.fonts["body"],
            bg=self.colors["bg"],
            fg=self.colors["muted"],
        ).pack()

    # ------------------------------------------------------------ 缩略图异步加载
    def _start_thumb_worker(self, jobs: List[Tuple[int, Path, int, int, bool]]) -> None:
        gen = self._job_gen
        q = self._queue
        self._worker_active = True

        def worker() -> None:
            for job_id, path, max_w, max_h, square in jobs:
                data = make_thumbnail(path, max_w=max_w, max_h=max_h, square=square)
                q.put((gen, job_id, data))
            q.put((gen, -1, None))

        threading.Thread(target=worker, name="wechat-moments-thumbs", daemon=True).start()
        self._schedule_poll()

    def _schedule_poll(self) -> None:
        if self._poll_after is not None:
            return
        try:
            self._poll_after = self.after(70, self._poll_thumbs)
        except tk.TclError:
            self._poll_after = None

    def _poll_thumbs(self) -> None:
        self._poll_after = None
        gen = self._job_gen
        try:
            while True:
                item_gen, job_id, data = self._queue.get_nowait()
                if item_gen != gen:
                    continue
                if job_id == -1:
                    self._worker_active = False
                    for label in list(self._jobs.values()):
                        try:
                            label.configure(text="图片无法显示")
                        except tk.TclError:
                            pass
                    self._jobs.clear()
                    break
                label = self._jobs.pop(job_id, None)
                if label is None:
                    continue
                try:
                    if not label.winfo_exists():
                        continue
                    if data:
                        img = tk.PhotoImage(data=base64.b64encode(data).decode("ascii"))
                        self._images.append(img)
                        label.configure(image=img, text="")
                    else:
                        label.configure(text="图片无法显示")
                except tk.TclError:
                    pass
        except queue.Empty:
            pass
        except tk.TclError:
            return
        if self._jobs or self._worker_active:
            self._schedule_poll()

    # ------------------------------------------------------------ 渲染卡片
    def _render_year_head(self, parent: tk.Misc, year: str) -> None:
        colors = self.colors
        row = tk.Frame(parent, bg=colors["bg"])
        row.pack(fill="x", pady=(14, 6))
        tk.Label(row, text=f"{year} 年", font=self.fonts["h2"], bg=colors["bg"], fg=colors["muted"]).pack(side="left")
        tk.Frame(row, bg=colors["border"], height=1).pack(side="left", fill="x", expand=True, padx=(10, 0), pady=(6, 0))

    def _render_badge(self, parent: tk.Misc, text: str, kind: str) -> None:
        colors = self.colors
        if kind == "deleted":
            bg, fg = "#FDECEC", "#C92A2A"
            extra: Dict[str, Any] = {}
        elif kind == "normal":
            bg, fg = "#E8F8EF", colors["primary"]
            extra = {}
        else:
            bg, fg = colors["card"], colors["muted"]
            extra = {"highlightbackground": colors["border"], "highlightthickness": 1}
        tk.Label(
            parent,
            text=text,
            font=self.fonts["tiny"],
            bg=bg,
            fg=fg,
            padx=7,
            pady=1,
            **extra,
        ).pack(side="left", padx=(8, 0))

    def _render_link(self, parent: tk.Misc, fields: Dict[str, str]) -> None:
        colors = self.colors
        box = tk.Frame(parent, bg=colors["bg"], highlightbackground=colors["border"], highlightthickness=1)
        box.pack(fill="x", pady=(2, 8))
        inner = tk.Frame(box, bg=colors["bg"])
        inner.pack(fill="x", padx=10, pady=8)
        if fields["title"]:
            lbl = tk.Label(inner, text=fields["title"], font=self.fonts["bold"], bg=colors["bg"], fg=colors["text"], anchor="w", justify="left")
            lbl.pack(fill="x")
            self._wrap(lbl)
        if fields["desc"]:
            lbl = tk.Label(inner, text=fields["desc"], font=self.fonts["small"], bg=colors["bg"], fg=colors["muted"], anchor="w", justify="left")
            lbl.pack(fill="x", pady=(2, 0))
            self._wrap(lbl)
        if fields["appname"]:
            tk.Label(inner, text=fields["appname"], font=self.fonts["small"], bg=colors["bg"], fg=colors["primary"], anchor="w").pack(fill="x", pady=(4, 0))
        if fields["url"]:
            lbl = tk.Label(inner, text=fields["url"], font=self.fonts["tiny"], bg=colors["bg"], fg=colors["muted"], anchor="w", justify="left")
            lbl.pack(fill="x", pady=(2, 0))
            self._wrap(lbl)

    def _make_thumb_label(
        self, parent: tk.Misc, width: int, height: int, text: str = "加载中…"
    ) -> Tuple[tk.Frame, tk.Label]:
        box = tk.Frame(
            parent,
            width=width,
            height=height,
            bg="#EEF0F3",
            highlightbackground=self.colors["border"],
            highlightthickness=1,
            bd=0,
        )
        box.pack_propagate(False)
        label = tk.Label(box, text=text, font=self.fonts["small"], bg="#EEF0F3", fg=self.colors["muted"])
        label.pack(fill="both", expand=True)
        return box, label

    def _render_media(self, parent: tk.Misc, post: Dict[str, Any], jobs: List[Tuple[int, Path, int, int, bool]]) -> None:
        if self.out_dir is None:
            return
        colors = self.colors
        items = media_items(post, self.out_dir)
        if not items:
            return
        grid = tk.Frame(parent, bg=colors["card"])
        grid.pack(fill="x", pady=(2, 6))
        wrap_width = self._wrap_width(0)
        cols = 1 if len(items) == 1 else (2 if len(items) == 2 else 3)
        rows: List[tk.Frame] = []
        current_row: Optional[tk.Frame] = None
        col = 0
        for item in items:
            if cols == 1:
                current_row = grid
                col = 0
            elif col == 0:
                current_row = tk.Frame(grid, bg=colors["card"])
                current_row.pack(fill="x", anchor="w", pady=(0, self.GRID_GAP))
                rows.append(current_row)
            assert current_row is not None
            if item["kind"] == "image":
                path: Path = item["path"]
                if cols == 1:
                    w0 = item.get("width") or 4
                    h0 = item.get("height") or 3
                    box_w = min(self.SINGLE_MAX_W, max(160, wrap_width - 4))
                    box_h = int(round(box_w * h0 / max(1, w0)))
                    box_h = max(120, min(420, box_h))
                    max_w, max_h, square = box_w, box_h, False
                else:
                    box_w = box_h = self.GRID_THUMB
                    max_w = max_h = self.GRID_THUMB
                    square = True
                box, label = self._make_thumb_label(current_row, box_w, box_h)
                box.configure(cursor="hand2")
                label.configure(cursor="hand2")
                for widget in (box, label):
                    widget.bind("<Button-1>", lambda _e, p=path: self._open_preview(p))
                self._job_counter += 1
                jid = self._job_counter
                self._jobs[jid] = label
                jobs.append((jid, path, max_w, max_h, square))
            elif item["kind"] == "video":
                path = item["path"]
                dur = f" · {item['duration']}" if item.get("duration") else ""
                if cols == 1:
                    box_w = min(560, max(220, wrap_width - 4))
                else:
                    box_w = self.GRID_THUMB * 2 + self.GRID_GAP
                box_h = int(round(box_w * 9 / 16))
                warn = "（未缓存或无法解密）" if not path.is_file() else ""
                text = f"▶ 视频{dur}{warn}\n点击用系统播放器播放"
                box, label = self._make_thumb_label(current_row, box_w, box_h, text=text)
                box.configure(cursor="hand2")
                label.configure(cursor="hand2")
                for widget in (box, label):
                    widget.bind("<Button-1>", lambda _e, p=path: self._open_external(p))
            else:
                note = item.get("note") or "图片未在本地缓存或无法解密"
                if cols == 1:
                    box_w = min(280, max(180, wrap_width - 4))
                else:
                    box_w = self.GRID_THUMB
                box, label = self._make_thumb_label(
                    current_row, box_w, 120 if cols == 1 else self.GRID_THUMB, text=note
                )
                label.configure(wraplength=box_w - 16, justify="center")
            if cols > 1:
                box.pack(side="left", padx=(0, self.GRID_GAP))
            else:
                box.pack(anchor="w")
            col += 1
            if col >= cols:
                col = 0
        # 去掉最后一行的额外底部间距
        if rows:
            try:
                rows[-1].pack_configure(pady=0)
            except tk.TclError:
                pass

    def _render_post(self, parent: tk.Misc, post: Dict[str, Any], jobs: List[Tuple[int, Path, int, int, bool]]) -> None:
        colors = self.colors
        card = tk.Frame(
            parent,
            bg=colors["card"],
            highlightbackground=colors["border"],
            highlightthickness=1,
            bd=0,
        )
        card.pack(fill="x", pady=(0, 12))
        inner = tk.Frame(card, bg=colors["card"])
        inner.pack(fill="x", padx=16, pady=14)

        # 头部：时间 + 徽标
        head = tk.Frame(inner, bg=colors["card"])
        head.pack(fill="x", pady=(0, 8))
        ts = str(post.get("create_time_str") or _fmt_ts(post.get("create_time")) or "")
        tk.Label(head, text=ts, font=self.fonts["small"], bg=colors["card"], fg=colors["muted"]).pack(side="left")
        for btext, bkind in post_badges(post):
            self._render_badge(head, btext, bkind)

        desc = str(post.get("content_desc") or "")
        if desc:
            lbl = tk.Label(
                inner,
                text=desc,
                font=self.fonts["post"],
                bg=colors["card"],
                fg=colors["text"],
                anchor="w",
                justify="left",
            )
            lbl.pack(fill="x", pady=(0, 8))
            self._wrap(lbl)

        if post.get("deleted"):
            lbl = tk.Label(
                inner,
                text="原文与图片已删除，本条仅由本机残留的点赞/评论通知恢复，原内容无法找回。",
                font=self.fonts["small"],
                bg=colors["card"],
                fg=colors["muted"],
                anchor="w",
                justify="left",
            )
            lbl.pack(fill="x", pady=(0, 6))
            self._wrap(lbl)

        link = link_fields(post.get("link"))
        if link:
            self._render_link(inner, link)

        self._render_media(inner, post, jobs)

        loc = format_location(post.get("location"))
        if loc:
            lbl = tk.Label(inner, text=loc, font=self.fonts["small"], bg=colors["card"], fg=colors["muted"], anchor="w", justify="left")
            lbl.pack(fill="x", pady=(4, 0))
            self._wrap(lbl)

        likes, talks = split_interactions(post)
        if likes or talks:
            tk.Frame(inner, bg=colors["border"], height=1).pack(fill="x", pady=(10, 8))
            if likes:
                names = "、".join(interaction_name(c) for c in likes)
                lbl = tk.Label(
                    inner,
                    text="♥ " + names,
                    font=self.fonts["small"],
                    bg=colors["card"],
                    fg="#2563EB",
                    anchor="w",
                    justify="left",
                )
                lbl.pack(fill="x", pady=(0, 4))
                self._wrap(lbl)
            for talk in talks:
                lbl = tk.Label(
                    inner,
                    text=comment_line(talk),
                    font=self.fonts["body"],
                    bg=colors["card"],
                    fg=colors["text"],
                    anchor="w",
                    justify="left",
                )
                lbl.pack(fill="x", pady=1)
                self._wrap(lbl)

    # ------------------------------------------------------------ 图片预览/外部打开
    def _open_external(self, path: Path) -> None:
        if self.on_open_file is not None:
            self.on_open_file(path)

    def _open_preview(self, path: Path) -> None:
        if not HAS_PIL:
            self._open_external(path)
            return
        data = make_preview(path)
        if not data:
            self._open_external(path)
            return
        win = tk.Toplevel(self)
        win.title(f"图片预览 · {path.name}")
        win.configure(bg="#111111")
        try:
            img = tk.PhotoImage(data=base64.b64encode(data).decode("ascii"))
        except tk.TclError:
            try:
                win.destroy()
            except tk.TclError:
                pass
            self._open_external(path)
            return
        label = tk.Label(win, image=img, bg="#111111", bd=0)
        label.image = img  # type: ignore[attr-defined]
        label.pack(padx=10, pady=(10, 6))
        close_btn = tk.Label(win, text="关闭", font=self.fonts["small"], bg="#222222", fg="#FFFFFF", padx=14, pady=4, cursor="hand2")
        close_btn.pack(pady=(0, 10))
        close_btn.bind("<Button-1>", lambda _e: win.destroy())
        win.bind("<Escape>", lambda _e: win.destroy())
        win.update_idletasks()
        try:
            x = max(0, (win.winfo_screenwidth() - win.winfo_reqwidth()) // 2)
            y = max(0, (win.winfo_screenheight() - win.winfo_reqheight()) // 2)
            win.geometry(f"+{x}+{y}")
        except tk.TclError:
            pass
