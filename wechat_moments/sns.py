"""解析解密后的 ``sns.db`` / ``contact.db``：内容解码、XML 清洗与解析、评论/点赞、
联系人显示名、筛选本人发布的朋友圈。

朋友圈 XML 属于不可信输入（可能来自他人），解析时必须：
- 限制长度（200KB）
- 拒绝 ``<!DOCTYPE`` / ``<!ENTITY``（XXE / 实体扩展）
- 剥除 XML 1.0 非法控制字符、转义老数据中的裸 ``&``/``<``/``>``
"""

from __future__ import annotations

import base64
import binascii
import html
import re
import sqlite3
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from .errors import ScanError

_ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_BASE64_RE = re.compile(r"^[A-Za-z0-9+/=]+$")

XML_MAX_LEN = 200_000
_XML_UNSAFE_RE = re.compile(r"<!DOCTYPE|<!ENTITY", re.IGNORECASE)
_INVALID_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_CDATA_BLOCK_RE = re.compile(r"<!\[CDATA\[.*?\]\]>", re.DOTALL)
_CDATA_SPLIT_RE = re.compile(r"(<!\[CDATA\[.*?\]\]>)", re.DOTALL)
_BARE_AMP_RE = re.compile(r"&(?!(amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);)")
_TEXT_ONLY_NODES = (
    "content", "title", "description", "nickname", "contentDesc",
    "appname", "sourceName", "sourcename", "poiName", "displayName",
    "feeddesc",
)
_TEXT_NODE_RE = re.compile(
    r"(<(" + "|".join(_TEXT_ONLY_NODES) + r")\b[^>]*>)(.*?)(</\2>)",
    re.DOTALL,
)

CONTENT_TYPES = {
    1: "图文",
    2: "纯文本",
    3: "链接",
    5: "视频链接",
    7: "图片",
    15: "视频",
    28: "短视频",
    30: "音乐",
    34: "笔记",
    42: "音乐分享",
    54: "直播",
}


# ------------------------------------------------------------------ zstd

def _zstd_decompress(data: bytes) -> Optional[bytes]:
    """用标准库 compression.zstd（Python 3.14+）或 zstandard 包解压；不可用返回 None。"""
    try:
        from compression import zstd as _std_zstd  # type: ignore

        dctx = _std_zstd.ZstdDecompressor()
        return dctx.decompress(data)
    except ImportError:
        pass
    except Exception:
        return None
    try:
        import zstandard as _zstd  # type: ignore

        return _zstd.ZstdDecompressor().decompress(data)
    except Exception:
        return None


def zstd_available() -> bool:
    try:
        from compression import zstd  # noqa: F401  # type: ignore
        return True
    except ImportError:
        pass
    try:
        import zstandard  # noqa: F401  # type: ignore
        return True
    except ImportError:
        return False


# ---------------------------------------------------------- content decoding

def decode_content_blob(value: Any) -> str:
    """把 SnsTimeLine.content 列（任意编码形态）转成 UTF-8 XML 字符串。

    形态：bytes（zstd 压缩或裸 UTF-8）、plain XML 字符串、hex 字符串、base64 字符串。
    """
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        if raw.startswith(_ZSTD_MAGIC):
            decompressed = _zstd_decompress(raw)
            if decompressed is not None:
                raw = decompressed
            else:
                raise ScanError(
                    "朋友圈内容为 zstd 压缩，但当前 Python 缺少 zstd 解压支持"
                    "（需要 Python 3.14+ 的 compression.zstd 或安装 zstandard 包）"
                )
        return html.unescape(raw.decode("utf-8", errors="ignore").strip())

    text = str(value).strip()
    if not text:
        return ""
    if text.lstrip().startswith("<"):
        return html.unescape(text)

    compact = "".join(text.split())
    if len(compact) >= 16 and len(compact) % 2 == 0 and _HEX_RE.match(compact):
        try:
            return decode_content_blob(bytes.fromhex(compact))
        except ValueError:
            pass
    if len(compact) >= 24 and len(compact) % 4 == 0 and _BASE64_RE.match(compact):
        try:
            return decode_content_blob(base64.b64decode(compact, validate=True))
        except (ValueError, binascii.Error):
            pass
    return html.unescape(text)


def sanitize_pseudo_xml(xml_text: str) -> str:
    """修复老朋友圈 XML 中 ElementTree 无法接受的字符（CDATA 内保持原样）。"""
    s = _INVALID_CTRL_RE.sub("", xml_text)
    parts: List[str] = []
    last = 0
    for m in _CDATA_BLOCK_RE.finditer(s):
        parts.append(_BARE_AMP_RE.sub("&amp;", s[last : m.start()]))
        parts.append(m.group(0))
        last = m.end()
    parts.append(_BARE_AMP_RE.sub("&amp;", s[last:]))
    out = "".join(parts)

    def _esc(m: "re.Match[str]") -> str:
        open_tag, _name, text, close_tag = m.group(1), m.group(2), m.group(3), m.group(4)
        chunks: List[str] = []
        for i, part in enumerate(_CDATA_SPLIT_RE.split(text)):
            if i % 2 == 1:
                chunks.append(part)  # CDATA 原样保留
            else:
                chunks.append(part.replace("<", "&lt;").replace(">", "&gt;"))
        return open_tag + "".join(chunks) + close_tag

    return _TEXT_NODE_RE.sub(_esc, out)


# ------------------------------------------------------------- XML parsing

def _fmt_time(ts: Any) -> str:
    try:
        t = int(ts)
    except (TypeError, ValueError):
        return ""
    if t <= 0:
        return ""
    try:
        return datetime.fromtimestamp(t).strftime("%Y-%m-%d %H:%M:%S")
    except (OverflowError, OSError, ValueError):
        return ""


def _fmt_date(ts: Any) -> str:
    s = _fmt_time(ts)
    return s[:10] if s else ""


def _parse_media_list(timeline_obj: ET.Element) -> List[Dict[str, Any]]:
    medias: List[Dict[str, Any]] = []
    # 只取 ContentObject 下的媒体；finderFeed（视频号）自带嵌套 mediaList，不能混入
    for media_el in timeline_obj.findall(".//ContentObject/mediaList/media"):
        info: Dict[str, Any] = {
            "type": media_el.findtext("type", "") or "",
            "sub_type": media_el.findtext("sub_type", "") or "",
            "video_duration": media_el.findtext("videoDuration", "0") or "0",
        }
        thumb_el = media_el.find("thumb")
        if thumb_el is not None:
            info["thumb_url"] = (thumb_el.text or "").strip()
            info["thumb_key"] = thumb_el.get("key", "")
            info["thumb_token"] = thumb_el.get("token", "")
        url_el = media_el.find("url")
        if url_el is not None:
            info["url"] = (url_el.text or "").strip()
            info["url_md5"] = url_el.get("md5", "")
            info["url_key"] = url_el.get("key", "")
            info["url_token"] = url_el.get("token", "")
        size_el = media_el.find("size")
        if size_el is not None:
            info["width"] = size_el.get("width", "")
            info["height"] = size_el.get("height", "")
            info["total_size"] = size_el.get("totalSize", "")
        medias.append(info)
    return medias


def _parse_location(timeline_obj: ET.Element) -> Optional[Dict[str, str]]:
    loc_el = timeline_obj.find(".//location")
    if loc_el is None:
        return None
    lat = loc_el.get("latitude", "0")
    lon = loc_el.get("longitude", "0")
    poi = loc_el.get("poiName", "") or (loc_el.findtext("poiName", "") or "")
    if lat in ("", "0") and lon in ("", "0") and not poi:
        return None
    return {"latitude": lat, "longitude": lon, "poi_name": poi}


def _parse_link(timeline_obj: ET.Element) -> Optional[Dict[str, str]]:
    link: Dict[str, str] = {}
    mapping = {
        "title": ".//ContentObject/title",
        "description": ".//ContentObject/description",
        "url": ".//ContentObject/url",
        "appname": ".//ContentObject/appname",
        "source_name": ".//ContentObject/sourceName",
        "song_title": ".//ContentObject/songTitle",
        "music_url": ".//ContentObject/musicUrl",
    }
    for key, path in mapping.items():
        val = timeline_obj.findtext(path, "") or ""
        if not val and key == "source_name":
            val = timeline_obj.findtext(".//ContentObject/sourcename", "") or ""
        if val:
            link[key] = val.strip()
    return link or None


def _parse_embedded_comments(root: ET.Element) -> List[Dict[str, Any]]:
    """解析 LocalExtraInfo 中内嵌的点赞（like_user_list）与评论（comment_user_list）。

    时间线 XML 自带一份互动快照；``SnsMessage_tmp3`` 只保存客户端收到的
    增量消息，因此两边需要合并去重。``type=1`` 为点赞、``2`` 为评论，
    ``b_deleted`` 非 0 的撤回条目会被跳过。
    """
    entries = root.findall(".//LocalExtraInfo/like_user_list/user_comment")
    entries += root.findall(".//LocalExtraInfo/comment_user_list/user_comment")
    if not entries:
        return []
    raw: List[Dict[str, Any]] = []
    by_id: Dict[str, Dict[str, Any]] = {}
    for el in entries:
        deleted = (el.findtext("b_deleted", "0") or "0").strip()
        if deleted not in ("", "0"):
            continue
        try:
            ctype = int((el.findtext("type", "0") or "0").strip())
        except ValueError:
            continue
        if ctype not in (1, 2):
            continue
        try:
            ctime = int((el.findtext("create_time", "0") or "0").strip())
        except ValueError:
            ctime = 0
        item = {
            "comment_id": (el.findtext("comment_id", "") or "").strip(),
            "ref_comment_id": (el.findtext("ref_comment_id", "0") or "0").strip(),
            "ref_username": (el.findtext("ref_username", "") or "").strip(),
            "username": (el.findtext("username", "") or "").strip(),
            "nickname": (el.findtext("nickname", "") or "").strip(),
            "content": el.findtext("content", "") or "",
            "type": ctype,
            "create_time": ctime,
        }
        raw.append(item)
        if item["comment_id"] and item["comment_id"] != "0":
            by_id.setdefault(item["comment_id"], item)
    out: List[Dict[str, Any]] = []
    for item in raw:
        to_username = item["ref_username"]
        to_nickname = ""
        ref_id = item["ref_comment_id"]
        if ref_id and ref_id != "0":
            parent = by_id.get(ref_id)
            if parent is not None:
                if not to_username:
                    to_username = parent["username"]
                to_nickname = parent["nickname"]
        out.append(
            {
                "create_time": item["create_time"],
                "create_time_str": _fmt_time(item["create_time"]),
                "type": item["type"],
                "type_name": "点赞" if item["type"] == 1 else "评论",
                "from_username": item["username"],
                "from_nickname": item["nickname"],
                "to_username": to_username,
                "to_nickname": to_nickname,
                "content": item["content"],
            }
        )
    return out


def _merge_comments(*groups: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """合并多份评论/点赞并按 (类型, 用户, 时间, 内容) 去重，按时间排序。"""
    merged: List[Dict[str, Any]] = []
    seen: Set[Tuple[Any, ...]] = set()
    for group in groups:
        for c in group:
            key = (
                c.get("type"),
                c.get("from_username"),
                c.get("create_time"),
                c.get("content"),
            )
            if key in seen:
                continue
            seen.add(key)
            merged.append(c)
    merged.sort(key=lambda c: (c.get("create_time") or 0, str(c.get("from_username") or "")))
    return merged


def parse_timeline_xml(content_xml: Any) -> Optional[Dict[str, Any]]:
    """解析 SnsTimeLine.content，返回结构化帖子（不含 tid；评论在 embedded_comments）。"""
    if not content_xml:
        return None
    try:
        decoded = decode_content_blob(content_xml)
    except ScanError:
        raise
    except Exception:
        return None
    if not decoded:
        return None
    if len(decoded) > XML_MAX_LEN:
        return None
    if _XML_UNSAFE_RE.search(decoded):
        # XXE 防护：拒绝 DOCTYPE/ENTITY，避免恶意 XML 做实体扩展或读取本地文件
        return None
    try:
        root = ET.fromstring(sanitize_pseudo_xml(decoded))
    except ET.ParseError:
        return None

    if root.tag == "TimelineObject":
        tl = root
    else:
        tl = root.find(".//TimelineObject")
    if tl is None:
        return None

    try:
        create_time = int((tl.findtext("createTime", "0") or "0").strip())
    except ValueError:
        create_time = 0
    try:
        content_type = int((tl.findtext(".//ContentObject/type", "0") or "0").strip())
    except ValueError:
        content_type = 0

    username = (tl.findtext("username", "") or "").strip()
    nickname = (root.findtext(".//LocalExtraInfo/nickname", "") or "").strip()
    if not username:
        user_name_el = tl.find("userName")
        if user_name_el is not None:
            username = (user_name_el.text or "").strip()

    return {
        "id": (tl.findtext("id", "") or "").strip(),
        "username": username,
        "nickname": nickname,
        "create_time": create_time,
        "create_time_str": _fmt_time(create_time),
        "date": _fmt_date(create_time),
        "content_desc": tl.findtext("contentDesc", "") or "",
        "content_type": content_type,
        "content_type_name": CONTENT_TYPES.get(content_type, f"未知({content_type})"),
        "is_private": (tl.findtext("private", "0") or "0").strip() == "1",
        "location": _parse_location(tl),
        "media": _parse_media_list(tl),
        "link": _parse_link(tl),
        "embedded_comments": _parse_embedded_comments(root),
    }


# --------------------------------------------------------------- database

def _connect_ro(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def _table_exists(conn: sqlite3.Connection, table: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type IN ('table','view') AND name = ?", (table,)
    ).fetchone()
    return row is not None


def _columns(conn: sqlite3.Connection, table: str) -> List[str]:
    try:
        return [r[1] for r in conn.execute(f'PRAGMA table_info("{table}")').fetchall()]
    except sqlite3.Error:
        return []


def _like_tables(conn: sqlite3.Connection, prefix: str) -> List[str]:
    rows = conn.execute(
        "SELECT name FROM sqlite_master WHERE type IN ('table','view') AND name LIKE ? ORDER BY name",
        (prefix + "%",),
    ).fetchall()
    return [r[0] for r in rows]


def _timeline_tables(conn: sqlite3.Connection) -> List[str]:
    tables: List[str] = []
    if _table_exists(conn, "SnsTimeLine"):
        tables.append("SnsTimeLine")
    for name in _like_tables(conn, "SnsTimeLine"):
        if name not in tables:
            cols = set(_columns(conn, name))
            if {"tid", "user_name", "content"}.issubset(cols):
                tables.append(name)
    return tables


def _comment_tables(conn: sqlite3.Connection) -> List[str]:
    tables: List[str] = []
    if _table_exists(conn, "SnsMessage_tmp3"):
        tables.append("SnsMessage_tmp3")
    for name in _like_tables(conn, "SnsMessage"):
        if name in tables:
            continue
        cols = set(_columns(conn, name))
        if {"feed_id", "type"}.issubset(cols):
            tables.append(name)
    return tables


def load_comments(conn: sqlite3.Connection) -> Tuple[Dict[str, List[Dict[str, Any]]], List[str]]:
    """加载评论/点赞，按 feed_id 分组。

    ``del_status != 0`` 表示已撤回，过滤掉；老 schema 缺列时宽松处理。
    """
    comments: Dict[str, List[Dict[str, Any]]] = {}
    warnings: List[str] = []
    seen: Set[Tuple[Any, ...]] = set()
    for table in _comment_tables(conn):
        cols = set(_columns(conn, table))
        needed = {"feed_id", "create_time", "type", "from_username", "from_nickname",
                  "to_username", "to_nickname", "content"}
        if not needed.issubset(cols):
            warnings.append(f"{table} 缺少预期列，已跳过评论表")
            continue
        where = " WHERE COALESCE(del_status, 0) = 0" if "del_status" in cols else ""
        sql = (
            "SELECT feed_id, create_time, type, from_username, from_nickname,"
            " to_username, to_nickname, content FROM \"%s\"%s ORDER BY create_time" % (table, where)
        )
        try:
            rows = conn.execute(sql).fetchall()
        except sqlite3.Error as exc:
            warnings.append(f"读取 {table} 失败: {exc}")
            continue
        for row in rows:
            feed_id = row["feed_id"]
            if not feed_id:
                continue
            # 真实库里 feed_id/tid 常为 INTEGER，而时间线分组键是字符串
            feed_id = str(feed_id)
            ctype = row["type"]
            content = row["content"] or ""
            if isinstance(content, (bytes, bytearray)):
                content = bytes(content).decode("utf-8", errors="replace")
            try:
                ctime = int(row["create_time"] or 0)
            except (TypeError, ValueError):
                ctime = 0
            dedupe_key = (feed_id, ctime, ctype, row["from_username"], content)
            if dedupe_key in seen:
                continue
            seen.add(dedupe_key)
            comments.setdefault(feed_id, []).append(
                {
                    "create_time": ctime,
                    "create_time_str": _fmt_time(ctime),
                    "type": ctype,
                    "type_name": "点赞" if ctype == 1 else "评论" if ctype == 2 else f"未知({ctype})",
                    "from_username": row["from_username"] or "",
                    "from_nickname": row["from_nickname"] or "",
                    "to_username": row["to_username"] or "",
                    "to_nickname": row["to_nickname"] or "",
                    "content": content,
                }
            )
    return comments, warnings


def load_contact_map(contact_db_path: Optional[Path]) -> Dict[str, Dict[str, str]]:
    """从 contact.db 加载 {username: {"remark", "nick_name", "display_name"}}。"""
    out: Dict[str, Dict[str, str]] = {}
    if not contact_db_path:
        return out
    path = Path(contact_db_path)
    if not path.exists():
        return out
    try:
        conn = _connect_ro(path)
    except sqlite3.Error:
        return out
    try:
        if not _table_exists(conn, "contact"):
            return out
        cols = set(_columns(conn, "contact"))
        if "username" not in cols:
            return out
        remark_expr = "remark" if "remark" in cols else "''"
        nick_expr = "nick_name" if "nick_name" in cols else ("nickname" if "nickname" in cols else "''")
        rows = conn.execute(
            f"SELECT username, {remark_expr} AS remark, {nick_expr} AS nick_name FROM contact"
        ).fetchall()
        for row in rows:
            uname = row["username"]
            if not uname:
                continue
            remark = row["remark"] or ""
            nick = row["nick_name"] or ""
            out[uname] = {
                "remark": remark,
                "nick_name": nick,
                "display_name": remark or nick or uname,
            }
    except sqlite3.Error:
        return out
    finally:
        conn.close()
    return out


_OWN_POST_FLAG = 131072  # comment_flag 中的本人朋友圈互动标记位


def tid_to_timestamp(tid: Any) -> int:
    """由朋友圈 feed id（tid）还原发布时间的 Unix 秒数。

    WeChat 朋友圈 tid 的低 64 位无符号值满足 ``tid = (createTime_ms << 23) | random``，
    高 42 位是毫秒时间戳，低 23 位为随机/序号。无法解析时返回 0。
    """
    try:
        value = int(str(tid).strip())
    except (TypeError, ValueError):
        return 0
    ms = (value & ((1 << 64) - 1)) >> 23
    return ms // 1000


def _norm_tid(value: Any) -> str:
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).decode("utf-8", errors="replace")
    return str(value).strip()


def recover_deleted_posts(
    conn: sqlite3.Connection,
    existing_tids: Iterable[str],
    me: Optional[str],
) -> List[Dict[str, Any]]:
    """从通知表残留恢复已删除的本人朋友圈（仅含点赞/评论，原文与图片无法恢复）。

    判定依据：``SnsMessage_*`` 中 ``is_relative_me=1`` 且 ``comment_flag`` 含
    ``131072`` 位，同时 ``feed_id`` 不在时间线表。本人现存的帖子会在时间线中直接
    出现，而朋友帖子上的评论/回复不具备该标记组合。老 schema 缺少这些列时跳过。
    """
    if not me:
        return []
    existing = {_norm_tid(t) for t in existing_tids}
    feeds: Dict[str, Dict[str, Any]] = {}
    for table in _comment_tables(conn):
        cols = set(_columns(conn, table))
        needed = {
            "feed_id", "create_time", "type", "from_username", "from_nickname",
            "to_username", "to_nickname", "content", "is_relative_me", "comment_flag",
        }
        if not needed.issubset(cols):
            continue
        where = " WHERE COALESCE(del_status, 0) = 0" if "del_status" in cols else ""
        sql = (
            "SELECT feed_id, create_time, type, from_username, from_nickname,"
            " to_username, to_nickname, content, is_relative_me, comment_flag"
            f' FROM "{table}"{where} ORDER BY create_time'
        )
        try:
            rows = conn.execute(sql).fetchall()
        except sqlite3.Error:
            continue
        for row in rows:
            feed_id = row["feed_id"]
            if feed_id is None or feed_id == "":
                continue
            key = _norm_tid(feed_id)
            if key in existing:
                continue
            try:
                rel = int(row["is_relative_me"] or 0)
                flag = int(row["comment_flag"] or 0)
            except (TypeError, ValueError):
                continue
            if rel != 1 or not (flag & _OWN_POST_FLAG):
                continue
            bucket = feeds.setdefault(key, {"table": table, "rows": [], "seen": set()})
            ctype = row["type"]
            content = row["content"] or ""
            if isinstance(content, (bytes, bytearray)):
                content = bytes(content).decode("utf-8", errors="replace")
            try:
                ctime = int(row["create_time"] or 0)
            except (TypeError, ValueError):
                ctime = 0
            dedupe_key = (ctime, ctype, row["from_username"], content)
            if dedupe_key in bucket["seen"]:
                continue
            bucket["seen"].add(dedupe_key)
            bucket["rows"].append(
                {
                    "create_time": ctime,
                    "create_time_str": _fmt_time(ctime),
                    "type": ctype,
                    "type_name": "点赞" if ctype == 1 else "评论" if ctype == 2 else f"未知({ctype})",
                    "from_username": row["from_username"] or "",
                    "from_nickname": row["from_nickname"] or "",
                    "to_username": row["to_username"] or "",
                    "to_nickname": row["to_nickname"] or "",
                    "content": content,
                }
            )

    recovered: List[Dict[str, Any]] = []
    for key, bucket in feeds.items():
        comments = bucket["rows"]
        if not comments:
            continue
        ts = tid_to_timestamp(key)
        if ts <= 0:
            times = [c["create_time"] for c in comments if c["create_time"]]
            ts = min(times) if times else 0
        try:
            unsigned_id = str(int(key) & ((1 << 64) - 1))
        except (TypeError, ValueError):
            unsigned_id = key
        recovered.append(
            {
                "id": unsigned_id,
                "username": me,
                "db_user_name": me,
                "nickname": "",
                "tid": key,
                "create_time": ts,
                "create_time_str": _fmt_time(ts),
                "date": _fmt_date(ts),
                "content_desc": "",
                "content_type": -1,
                "content_type_name": "已删除 · 仅恢复互动",
                "is_private": False,
                "location": None,
                "media": [],
                "link": None,
                "comments": comments,
                "likes_count": sum(1 for c in comments if c["type"] == 1),
                "comments_count": sum(1 for c in comments if c["type"] == 2),
                "source_table": bucket["table"],
                "deleted": True,
                "recovered_from": "notifications",
            }
        )
    recovered.sort(key=lambda p: (p.get("create_time") or 0, str(p.get("tid") or "")))
    return recovered


@dataclass
class ScanStats:
    timeline_tables: List[str] = field(default_factory=list)
    comment_tables: List[str] = field(default_factory=list)
    total_rows: int = 0
    parsed_ok: int = 0
    parse_failed: int = 0
    duplicates: int = 0
    own_posts: int = 0
    other_posts: int = 0
    comments_total: int = 0
    likes_total: int = 0
    recovered_deleted_posts: int = 0
    warnings: List[str] = field(default_factory=list)


@dataclass
class ScanData:
    me: str
    display_name: str
    posts: List[Dict[str, Any]] = field(default_factory=list)
    contacts: Dict[str, Dict[str, str]] = field(default_factory=dict)
    stats: ScanStats = field(default_factory=ScanStats)


def collect_posts(
    sns_db_path: Path,
    contact_db_path: Optional[Path] = None,
    me: Optional[str] = None,
    include_all: bool = False,
) -> ScanData:
    """读取解密后的 sns.db，解析时间线，按本人 wxid 过滤并组装帖子列表。"""
    sns_db_path = Path(sns_db_path)
    if not sns_db_path.exists():
        raise ScanError(f"朋友圈数据库不存在: {sns_db_path}")
    contacts = load_contact_map(contact_db_path)
    stats = ScanStats()

    try:
        conn = _connect_ro(sns_db_path)
    except sqlite3.Error as exc:
        raise ScanError(f"无法打开朋友圈数据库: {exc}") from exc
    try:
        tl_tables = _timeline_tables(conn)
        stats.timeline_tables = tl_tables
        if not tl_tables:
            raise ScanError(
                "sns.db 中没有找到 SnsTimeLine 表（账号可能尚未在本地加载过朋友圈）"
            )
        comment_tables = _comment_tables(conn)
        stats.comment_tables = comment_tables
        comments_map, cwarn = load_comments(conn)
        stats.warnings.extend(cwarn)

        rows: List[Tuple[Any, Any, Any, str]] = []
        for table in tl_tables:
            cols = set(_columns(conn, table))
            if not {"tid", "user_name", "content"}.issubset(cols):
                stats.warnings.append(f"{table} 缺少预期列，已跳过")
                continue
            try:
                for r in conn.execute(
                    f'SELECT tid, user_name, content FROM "{table}" WHERE content IS NOT NULL'
                ):
                    rows.append((r[0], r[1], r[2], table))
            except sqlite3.Error as exc:
                stats.warnings.append(f"读取 {table} 失败: {exc}")
        present_tids = {_norm_tid(r[0]) for r in rows if r[0] is not None and r[0] != ""}
        recovered = recover_deleted_posts(conn, present_tids, me)
    finally:
        conn.close()

    stats.total_rows = len(rows)
    posts: List[Dict[str, Any]] = []
    seen_tids: Set[str] = set()
    own_nickname = ""
    for tid, user_name, content_xml, table in rows:
        if not content_xml:
            continue
        try:
            post = parse_timeline_xml(content_xml)
        except ScanError:
            raise
        if not post:
            stats.parse_failed += 1
            continue
        stats.parsed_ok += 1
        tid_key = str(tid) if tid is not None else post.get("id", "")
        username = post.get("username") or (user_name or "")
        post["username"] = username
        post["db_user_name"] = user_name or ""
        post["tid"] = tid_key
        post["source_table"] = table

        if not include_all and me is not None:
            if username != me and (user_name or "") != me:
                stats.other_posts += 1
                continue

        if tid_key in seen_tids:
            stats.duplicates += 1
            continue
        seen_tids.add(tid_key)

        embedded = post.pop("embedded_comments", []) or []
        post_comments = _merge_comments(embedded, comments_map.get(tid_key, []))
        for c in post_comments:
            fu = c["from_username"]
            if fu in contacts:
                c["from_display"] = contacts[fu]["display_name"]
            if c["to_username"] in contacts:
                c["to_display"] = contacts[c["to_username"]]["display_name"]
        post["comments"] = post_comments
        post["likes_count"] = sum(1 for c in post_comments if c["type"] == 1)
        post["comments_count"] = sum(1 for c in post_comments if c["type"] == 2)
        stats.comments_total += sum(1 for c in post_comments if c["type"] == 2)
        stats.likes_total += sum(1 for c in post_comments if c["type"] == 1)
        if me and username == me and not own_nickname:
            own_nickname = post.get("nickname") or ""
        posts.append(post)

    # 已删除但留在本机通知表里的本人朋友圈（仅恢复互动记录）
    for post in recovered:
        tid_key = post["tid"]
        if tid_key in seen_tids:
            continue
        seen_tids.add(tid_key)
        for c in post["comments"]:
            fu = c["from_username"]
            if fu in contacts:
                c["from_display"] = contacts[fu]["display_name"]
            if c["to_username"] in contacts:
                c["to_display"] = contacts[c["to_username"]]["display_name"]
        if me in contacts:
            post["nickname"] = contacts[me].get("nick_name", "") or ""
        stats.recovered_deleted_posts += 1
        stats.comments_total += post["comments_count"]
        stats.likes_total += post["likes_count"]
        posts.append(post)

    posts.sort(key=lambda p: (p.get("create_time") or 0, str(p.get("tid") or "")))
    if me is not None:
        stats.own_posts = sum(
            1 for p in posts if p.get("username") == me or p.get("db_user_name") == me
        )
        if include_all:
            stats.other_posts = len(posts) - stats.own_posts
    else:
        stats.own_posts = len(posts)

    display_name = own_nickname
    if me and me in contacts:
        display_name = contacts[me]["display_name"] or display_name
    if not display_name:
        display_name = "朋友圈" if (include_all or not me) else "我"

    return ScanData(me=me or "", display_name=display_name, posts=posts, contacts=contacts, stats=stats)
