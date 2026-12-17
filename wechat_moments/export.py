"""把扫描结果导出为本地离线档案：timeline.json + index.html + media/。

- 纯静态 HTML，无 JavaScript、无外部资源（CSP 仅允许同目录图片/视频与内联样式）
- 所有文本做 HTML 转义，防止朋友圈内容注入
- 导出文件权限 0600，媒体子目录 0700
"""

from __future__ import annotations

import hashlib
import html
import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import media as media_mod
from .paths import (
    Account,
    ensure_private_dir,
    sns_cache_image_files,
    sns_cache_video_files,
)
from .sns import ScanData, ScanStats

EXPORT_SCHEMA_VERSION = 1

# 只允许同目录 / 本地 file: 资源（双击打开 index.html 时 'self' 在部分浏览器不匹配 file:），
# 不允许任何网络请求、脚本、外链样式。
_CSP = (
    "default-src 'none'; img-src 'self' file:; media-src 'self' file:; "
    "style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"
)


@dataclass
class ExportStats:
    out_dir: Path
    posts: int = 0
    media_written: int = 0
    media_bytes: int = 0
    media_matched_image: int = 0
    media_matched_video: int = 0
    media_missing_image: int = 0
    media_missing_video: int = 0
    media_failed: int = 0
    media_downloaded: int = 0
    media_download_failed: int = 0
    media_v2_locked: int = 0
    media_errors: List[str] = field(default_factory=list)
    timeline_json: Optional[Path] = None
    index_html: Optional[Path] = None


def _atomic_write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(str(tmp), str(path))
    finally:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _post_key(post: Dict[str, Any], used: set) -> str:
    ts = post.get("create_time") or 0
    try:
        base = time.strftime("%Y%m%d%H%M%S", time.localtime(int(ts))) if int(ts) > 0 else "00000000000000"
    except (OverflowError, OSError, ValueError):
        base = "00000000000000"
    tid = str(post.get("tid") or post.get("id") or "")
    digest = hashlib.md5(tid.encode("utf-8", errors="ignore")).hexdigest()[:6]
    key = f"{base}_{digest}"
    n = 1
    while key in used:
        key = f"{base}_{digest}_{n}"
        n += 1
    used.add(key)
    return key


def _clean_media(media: Dict[str, Any]) -> Dict[str, Any]:
    """去掉微信 CDN 的 key/token 字段后再写入导出 JSON（url/md5/尺寸保留）。"""
    drop = {"thumb_key", "thumb_token", "url_key", "url_token"}
    return {k: v for k, v in media.items() if k not in drop}


def _clean_post_for_export(post: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(post)
    out["media"] = [_clean_media(m) for m in post.get("media", [])]
    out["media_files"] = post.get("media_files", [])
    out.pop("_post_key", None)
    return out


# --------------------------------------------------------------- export

def export_posts(
    scan: ScanData,
    out_dir: Path,
    account: Account,
    image_key: Optional[bytes] = None,
    xor_key: int = media_mod.DEFAULT_XOR_KEY,
    include_media: bool = True,
    fetch_missing: bool = False,
) -> ExportStats:
    out_dir = Path(out_dir).expanduser()
    existed = out_dir.exists()
    out_dir.mkdir(parents=True, exist_ok=True)
    if not existed:
        try:
            os.chmod(out_dir, 0o700)
        except OSError:
            pass
    stats = ExportStats(out_dir=out_dir, posts=len(scan.posts))

    image_index: List[media_mod.CacheEntry] = []
    video_index: List[media_mod.VideoEntry] = []
    index_stats = media_mod.IndexStats()
    if include_media:
        try:
            img_files = sns_cache_image_files(account)
            image_index, index_stats = media_mod.build_image_index(img_files, image_key, xor_key=xor_key)
        except OSError:
            image_index = []
        try:
            video_index = media_mod.build_video_index(sns_cache_video_files(account))
        except OSError:
            video_index = []
        stats.media_v2_locked = index_stats.v2_locked
    image_mtimes = [e.mtime for e in image_index]
    media_root = out_dir / "media"
    used_keys: set = set()
    used_image: set = set()
    used_video: set = set()
    error_counts: Dict[str, int] = {}

    def _note_error(msg: str) -> None:
        error_counts[msg] = error_counts.get(msg, 0) + 1

    for post in scan.posts:
        post_key = _post_key(post, used_keys)
        post["_post_key"] = post_key
        media_list = post.get("media", []) or []
        media_files: List[Dict[str, Any]] = []
        if not include_media or not media_list:
            post["media_files"] = media_files
            continue

        matches = media_mod.match_media(
            int(post.get("create_time") or 0),
            media_list,
            image_index,
            image_mtimes=image_mtimes,
            video_index=video_index,
            used_image=used_image,
            used_video=used_video,
        )
        for match in matches:
            idx = match.index
            kind = match.kind
            if match.path is None:
                last_err: Optional[str] = None
                if fetch_missing and kind == "image":
                    item = media_list[idx] if idx < len(media_list) else {}
                    data: Optional[bytes] = None
                    fmt: Optional[str] = None
                    tried: set = set()
                    for key in ("url", "thumb_url"):
                        url = str(item.get(key) or "").strip()
                        if not url or url in tried:
                            continue
                        tried.add(url)
                        data, fmt, last_err = media_mod.fetch_remote_image(url)
                        if data is not None:
                            break
                    if data is not None:
                        safe_fmt = fmt if fmt and fmt.isalnum() else "bin"
                        rel = f"media/{post_key}/{idx}.{safe_fmt}"
                        _atomic_write_private(out_dir / rel, data)
                        stats.media_downloaded += 1
                        stats.media_written += 1
                        stats.media_bytes += len(data)
                        media_files.append(
                            {
                                "index": idx,
                                "kind": kind,
                                "file": rel,
                                "matched": False,
                                "source": "cdn",
                                "format": safe_fmt,
                            }
                        )
                        continue
                    stats.media_download_failed += 1
                    if last_err:
                        _note_error(last_err)
                if kind == "video":
                    stats.media_missing_video += 1
                else:
                    stats.media_missing_image += 1
                entry: Dict[str, Any] = {"index": idx, "kind": kind, "file": None, "matched": False}
                if last_err:
                    entry["error"] = last_err
                media_files.append(entry)
                continue
            if kind == "video":
                stats.media_matched_video += 1
            else:
                stats.media_matched_image += 1
            plain, fmt, err = media_mod.decrypt_media_file(match.path, image_key, xor_key)
            if plain is None:
                stats.media_failed += 1
                if err:
                    _note_error(err)
                media_files.append(
                    {"index": idx, "kind": kind, "file": None, "matched": True, "error": err or "解密失败"}
                )
                continue
            safe_fmt = fmt if fmt and fmt.isalnum() else "bin"
            rel = f"media/{post_key}/{idx}.{safe_fmt}"
            target = out_dir / rel
            _atomic_write_private(target, plain)
            stats.media_written += 1
            stats.media_bytes += len(plain)
            media_files.append({"index": idx, "kind": kind, "file": rel, "matched": True, "format": safe_fmt})
        post["media_files"] = media_files

    # timeline.json
    tl = {
        "schema_version": EXPORT_SCHEMA_VERSION,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "me": scan.me,
        "display_name": scan.display_name,
        "count": len(scan.posts),
        "stats": {
            "total_rows": scan.stats.total_rows,
            "parsed_ok": scan.stats.parsed_ok,
            "parse_failed": scan.stats.parse_failed,
            "duplicates": scan.stats.duplicates,
            "own_posts": scan.stats.own_posts,
            "other_posts": scan.stats.other_posts,
            "recovered_deleted_posts": scan.stats.recovered_deleted_posts,
        },
        "posts": [_clean_post_for_export(p) for p in scan.posts],
    }
    timeline_path = out_dir / "timeline.json"
    _atomic_write_private(
        timeline_path, (json.dumps(tl, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    )
    stats.timeline_json = timeline_path

    html_text = render_html(scan)
    html_path = out_dir / "index.html"
    _atomic_write_private(html_path, html_text.encode("utf-8"))
    stats.index_html = html_path

    stats.media_errors = [f"{msg}（{n} 个）" for msg, n in sorted(error_counts.items(), key=lambda kv: -kv[1])[:20]]
    return stats


# ----------------------------------------------------------------- HTML

def _esc(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def _fmt_date_full(ts: int) -> str:
    try:
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(int(ts)))
    except (OverflowError, OSError, ValueError):
        return ""


def _render_media_block(post: Dict[str, Any]) -> str:
    media_list = post.get("media", []) or []
    media_files = {m.get("index"): m for m in (post.get("media_files") or [])}
    if not media_list:
        return ""
    items: List[str] = []
    for i, m in enumerate(media_list):
        mf = media_files.get(i, {})
        file_rel = mf.get("file")
        kind = mf.get("kind") or ("video" if media_mod._is_video_media(m) else "image")
        if file_rel:
            href = _esc(file_rel)
            if kind == "video" or str(m.get("type", "")) in ("4", "6") or m.get("video_duration", "0") not in ("", "0"):
                dur = ""
                try:
                    sec = int(m.get("video_duration") or 0)
                    if sec > 0:
                        dur = f" · {sec // 60}:{sec % 60:02d}"
                except ValueError:
                    dur = ""
                items.append(
                    f'<div class="media-item video"><video controls preload="metadata" src="{href}"></video>'
                    f'<div class="media-cap">视频{dur}</div></div>'
                )
            else:
                items.append(
                    f'<a class="media-item" href="{href}" target="_blank" rel="noopener">'
                    f'<img loading="lazy" src="{href}" alt="朋友圈图片 {i + 1}"></a>'
                )
        else:
            note = "视频未缓存或无法解密" if kind == "video" else "图片未在本地缓存或无法解密"
            if mf.get("error"):
                note = str(mf["error"])
            items.append(f'<div class="media-item missing"><span>{_esc(note)}</span></div>')
    return '<div class="media-grid">' + "".join(items) + "</div>"


def _render_link_block(post: Dict[str, Any]) -> str:
    link = post.get("link")
    if not link:
        return ""
    title = link.get("title") or link.get("song_title") or ""
    desc = link.get("description") or ""
    appname = link.get("appname") or link.get("source_name") or ""
    url = link.get("url") or link.get("music_url") or ""
    parts = ['<div class="link-card">']
    if title:
        parts.append(f'<div class="link-title">{_esc(title)}</div>')
    if desc:
        parts.append(f'<div class="link-desc">{_esc(desc)}</div>')
    if appname:
        parts.append(f'<div class="link-src">{_esc(appname)}</div>')
    if url:
        # 不自动加载外部资源；仅显示来源文本，避免离线档案发起网络请求
        parts.append(f'<div class="link-url">{_esc(url)}</div>')
    parts.append("</div>")
    return "".join(parts)


def _render_comments(post: Dict[str, Any]) -> str:
    comments = post.get("comments") or []
    if not comments:
        return ""
    likes = [c for c in comments if c.get("type") == 1]
    talks = [c for c in comments if c.get("type") != 1]
    parts = ['<div class="interactions">']
    if likes:
        names = []
        for c in likes:
            name = c.get("from_nickname") or c.get("from_display") or c.get("from_username") or "未知"
            names.append(_esc(name))
        parts.append('<div class="likes"><span class="heart">♥</span> ' + "、".join(names) + "</div>")
    if talks:
        parts.append('<ul class="comments">')
        for c in talks:
            name = c.get("from_nickname") or c.get("from_display") or c.get("from_username") or "未知"
            to_name = c.get("to_nickname") or c.get("to_display") or c.get("to_username") or ""
            content = c.get("content") or ""
            reply = f'<span class="reply-to">回复 {_esc(to_name)}</span>：' if to_name else "："
            parts.append(
                f'<li><span class="c-name">{_esc(name)}</span>{reply}'
                f'<span class="c-text">{_esc(content)}</span></li>'
            )
        parts.append("</ul>")
    parts.append("</div>")
    return "".join(parts)


def _render_post(post: Dict[str, Any], author: Optional[str] = None) -> str:
    ts = post.get("create_time") or 0
    date_str = post.get("create_time_str") or _fmt_date_full(int(ts) if ts else 0)
    ctype = post.get("content_type") or 0
    type_name = post.get("content_type_name") or ""
    is_deleted = bool(post.get("deleted"))
    badges: List[str] = []
    if is_deleted:
        badges.append('<span class="badge deleted">已删除 · 仅恢复互动</span>')
    elif ctype not in (0, 2) and type_name:
        badges.append(f'<span class="badge">{_esc(type_name)}</span>')
    if post.get("is_private"):
        badges.append('<span class="badge private">仅自己可见</span>')
    loc = post.get("location")
    loc_html = ""
    if loc and (loc.get("poi_name") or loc.get("latitude") != "0"):
        poi = loc.get("poi_name") or ""
        lat, lon = loc.get("latitude", ""), loc.get("longitude", "")
        coord = f"{lat}, {lon}" if lat and lon else ""
        loc_html = f'<div class="loc">📍 {_esc(poi or coord)}</div>'

    desc = post.get("content_desc") or ""
    desc_html = f'<div class="text">{_esc(desc)}</div>' if desc else ""
    if is_deleted:
        desc_html += (
            '<div class="deleted-note">原文与图片已删除，本条仅由本机残留的点赞/评论通知恢复，'
            "原内容无法找回。</div>"
        )

    author_html = ""
    if author:
        author_html = f'<div class="author">{_esc(author)}</div>'
    return (
        f'<article class="post" id="p-{_esc(post.get("tid") or "")}">'
        f'<header class="post-head"><time datetime="{_esc(date_str)}">{_esc(date_str)}</time>'
        f'{"".join(badges)}{author_html}</header>'
        f"{desc_html}{_render_link_block(post)}{_render_media_block(post)}{loc_html}"
        f"{_render_comments(post)}"
        f"</article>"
    )


_CSS = """
:root{--bg:#f4f5f7;--card:#fff;--text:#1f2329;--muted:#6b7280;--line:#e5e7eb;--accent:#07c160;--accent-soft:#e8f8ef;--link:#2563eb}
@media (prefers-color-scheme:dark){:root{--bg:#111315;--card:#1b1e22;--text:#e8eaed;--muted:#9aa0a6;--line:#2b2f36;--accent:#2bd67b;--accent-soft:#16311f;--link:#7aa2ff}}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--text);font:15px/1.65 -apple-system,BlinkMacSystemFont,"PingFang SC","Hiragino Sans GB","Microsoft YaHei",sans-serif}
.wrap{max-width:720px;margin:0 auto;padding:28px 16px 64px}
header.top{padding:8px 4px 20px}
header.top h1{margin:0 0 6px;font-size:24px;font-weight:700;letter-spacing:.2px}
header.top .meta{color:var(--muted);font-size:13px}
.years{display:flex;flex-wrap:wrap;gap:8px;margin:18px 0 8px}
.years a{color:var(--text);text-decoration:none;font-size:13px;padding:4px 10px;border:1px solid var(--line);border-radius:999px;background:var(--card)}
.years a:hover{border-color:var(--accent);color:var(--accent)}
.year-head{display:flex;align-items:center;gap:12px;margin:28px 0 12px;color:var(--muted);font-size:14px;font-weight:600}
.year-head::after{content:"";flex:1;height:1px;background:var(--line)}
.post{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:16px 18px;margin:0 0 14px;box-shadow:0 1px 2px rgba(0,0,0,.03)}
.post-head{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin-bottom:8px;color:var(--muted);font-size:13px}
.post-head time{font-variant-numeric:tabular-nums}
.badge{font-size:12px;padding:1px 8px;border-radius:999px;background:var(--accent-soft);color:var(--accent)}
.badge.private{background:transparent;border:1px solid var(--line);color:var(--muted)}
.badge.deleted{background:rgba(229,72,77,.12);color:#c92a2a}
@media (prefers-color-scheme:dark){.badge.deleted{background:rgba(229,72,77,.18);color:#ff7b7b}}
.deleted-note{color:var(--muted);font-size:13px;margin:2px 0 8px;white-space:pre-wrap}
.author{margin-left:auto;color:var(--muted)}
.text{white-space:pre-wrap;word-break:break-word;font-size:15.5px;margin:2px 0 10px}
.loc{color:var(--muted);font-size:13px;margin-top:8px}
.media-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:6px;margin:8px 0 4px}
.media-grid:has(> :nth-child(1):last-child){grid-template-columns:minmax(0,340px)}
.media-grid:has(> :nth-child(2):last-child){grid-template-columns:repeat(2,minmax(0,1fr))}
.media-item{position:relative;display:block;aspect-ratio:1/1;border-radius:8px;overflow:hidden;background:var(--bg);border:1px solid var(--line)}
.media-item img{width:100%;height:100%;object-fit:cover;display:block}
.media-item.video{aspect-ratio:16/9;grid-column:span 3}
.media-item.video video{width:100%;height:100%;display:block;background:#000}
.media-cap{position:absolute;left:8px;bottom:8px;font-size:12px;color:#fff;background:rgba(0,0,0,.55);padding:1px 6px;border-radius:4px}
.media-item.missing{display:flex;align-items:center;justify-content:center;padding:10px;text-align:center;color:var(--muted);font-size:12px;border-style:dashed}
.link-card{border:1px solid var(--line);border-radius:10px;padding:10px 12px;margin:8px 0 4px;background:var(--bg)}
.link-title{font-weight:600;margin-bottom:2px}
.link-desc{color:var(--muted);font-size:13px;white-space:pre-wrap;word-break:break-word}
.link-src{color:var(--accent);font-size:12px;margin-top:4px}
.link-url{color:var(--muted);font-size:11px;word-break:break-all;margin-top:2px}
.interactions{margin-top:10px;padding-top:10px;border-top:1px solid var(--line);font-size:13.5px}
.likes{color:var(--link);margin-bottom:4px}
.likes .heart{color:#e5484d}
.comments{list-style:none;margin:0;padding:0}
.comments li{padding:2px 0;word-break:break-word}
.c-name{font-weight:600}
.reply-to{color:var(--muted)}
.c-text{white-space:pre-wrap}
footer.foot{margin-top:36px;text-align:center;color:var(--muted);font-size:12px}
.empty{padding:48px 16px;text-align:center;color:var(--muted)}
@media (max-width:520px){.wrap{padding:18px 10px 48px}.post{padding:14px}}
"""


def render_html(scan: ScanData) -> str:
    posts = sorted(scan.posts, key=lambda p: (p.get("create_time") or 0), reverse=True)
    include_author = bool(scan.stats.other_posts) or not scan.me
    years: Dict[str, List[Dict[str, Any]]] = {}
    for p in posts:
        year = (p.get("create_time_str") or "")[:4] or "未知"
        years.setdefault(year, []).append(p)
    year_order = sorted(years.keys(), reverse=True)

    range_text = ""
    if posts:
        oldest = min(p.get("create_time") or 0 for p in posts)
        newest = max(p.get("create_time") or 0 for p in posts)
        if oldest and newest:
            range_text = f"{_fmt_date_full(oldest)[:10]} ~ {_fmt_date_full(newest)[:10]} · "

    parts: List[str] = []
    parts.append("<!DOCTYPE html>")
    parts.append('<html lang="zh-CN"><head><meta charset="utf-8">')
    parts.append('<meta name="viewport" content="width=device-width,initial-scale=1">')
    parts.append(f'<meta http-equiv="Content-Security-Policy" content="{_CSP}">')
    parts.append('<meta name="referrer" content="no-referrer">')
    title = f"我的朋友圈 · {scan.display_name}" if scan.display_name else "我的朋友圈"
    parts.append(f"<title>{_esc(title)}</title>")
    parts.append(f"<style>{_CSS}</style></head><body><div class=\"wrap\">")
    parts.append('<header class="top">')
    parts.append(f"<h1>{_esc(title)}</h1>")
    recovered_count = sum(1 for p in posts if p.get("deleted"))
    recovered_text = f" · 含 {recovered_count} 条已删除恢复" if recovered_count else ""
    parts.append(
        f'<div class="meta">{range_text}共 {len(posts)} 条朋友圈{recovered_text}</div>'
    )
    if year_order:
        parts.append('<nav class="years">')
        for y in year_order:
            parts.append(f'<a href="#y-{_esc(y)}">{_esc(y)} 年（{len(years[y])}）</a>')
        parts.append("</nav>")
    parts.append("</header>")

    if not posts:
        parts.append('<div class="empty">没有可显示的朋友圈。</div>')
    else:
        for y in year_order:
            parts.append(f'<div class="year-head" id="y-{_esc(y)}">{_esc(y)} 年</div>')
            for p in years[y]:
                author = None
                if include_author and scan.me and p.get("username") != scan.me and p.get("db_user_name") != scan.me:
                    c = scan.contacts.get(p.get("username", ""))
                    author = (c or {}).get("display_name") or p.get("nickname") or p.get("username") or ""
                parts.append(_render_post(p, author=author))

    parts.append(
        '<footer class="foot">由 wechat-moments 在本机离线生成 · 仅包含你导出的朋友圈档案，请妥善保管</footer>'
    )
    parts.append("</div></body></html>\n")
    return "".join(parts)
