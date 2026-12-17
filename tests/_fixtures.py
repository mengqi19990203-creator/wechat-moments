"""测试夹具：构造合成 SQLite / SQLCipher 数据库、WAL、朋友圈 XML 与加密媒体文件。"""

from __future__ import annotations

import hashlib
import hmac
import os
import sqlite3
import struct
import sys
from pathlib import Path
from typing import Iterable, List, Optional, Sequence, Tuple
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from wechat_moments import crypto  # noqa: E402

PAGE = 4096
RESERVE = 80
SQLITE_HDR = b"SQLite format 3\x00"
WXID = "wxid_testme01"
ACCT_DIRNAME = WXID + "_abcd"

V2_MAGIC = b"\x07\x08V2\x08\x07"
V1_MAGIC = b"\x07\x08V1\x08\x07"


# ------------------------------------------------------------ SQLite -> reserve 80

def to_reserve80(raw: bytes) -> bytes:
    """把普通 SQLite 文件的每个 B-tree 页重排为 SQLCipher 的 reserve=80 布局。"""
    assert len(raw) % PAGE == 0, "SQLite 文件长度必须是页大小整数倍"
    out: List[bytes] = []
    for idx in range(len(raw) // PAGE):
        pgno = idx + 1
        p = raw[idx * PAGE : (idx + 1) * PAGE]
        hdr = 100 if pgno == 1 else 0
        ptype = p[hdr]
        if ptype not in (0x0D, 0x0A, 0x05, 0x02):
            raise ValueError(f"不支持的页面类型 {ptype:#x}（第 {pgno} 页）")
        hsize = 8 if ptype in (0x0D, 0x0A) else 12
        ncell = struct.unpack_from(">H", p, hdr + 3)[0]
        cstart = struct.unpack_from(">H", p, hdr + 5)[0]
        ptr_start = hdr + hsize
        new = bytearray(PAGE)
        new[:ptr_start] = p[:ptr_start]
        if cstart >= PAGE:
            new_cstart = PAGE - RESERVE
        else:
            if cstart < RESERVE:
                raise ValueError("cell content start too low")
            new[cstart - RESERVE : PAGE - RESERVE] = p[cstart:PAGE]
            new_cstart = cstart - RESERVE
        struct.pack_into(">H", new, hdr + 5, new_cstart)
        for i in range(ncell):
            off = struct.unpack_from(">H", p, ptr_start + 2 * i)[0]
            noff = off - RESERVE
            if noff < 0:
                raise ValueError("cell offset too low")
            struct.pack_into(">H", new, ptr_start + 2 * i, noff)
        new[PAGE - RESERVE : PAGE] = b"\x00" * RESERVE
        if pgno == 1:
            new[20] = RESERVE
        out.append(bytes(new))
    return b"".join(out)


def split_pages(raw: bytes) -> List[bytes]:
    return [raw[i : i + PAGE] for i in range(0, len(raw), PAGE)]


# ----------------------------------------------------------------- SQLCipher 加密

def encrypt_page(pt: bytes, pgno: int, enc_key: bytes, mac_key: bytes, salt: bytes, iv: Optional[bytes] = None) -> bytes:
    iv = iv or os.urandom(16)
    if pgno == 1:
        ct = crypto.aes_cbc_encrypt(enc_key, iv, pt[16 : PAGE - RESERVE])
        # HMAC 覆盖 ct+iv（不含 salt）
        tag = hmac.new(mac_key, ct + iv, hashlib.sha512)
        tag.update(struct.pack("<I", 1))
        return salt + ct + iv + tag.digest()
    ct = crypto.aes_cbc_encrypt(enc_key, iv, pt[: PAGE - RESERVE])
    tag = hmac.new(mac_key, ct + iv, hashlib.sha512)
    tag.update(struct.pack("<I", pgno))
    return ct + iv + tag.digest()


def encrypt_pages(plain_reserve80: bytes, enc_key: bytes, salt: Optional[bytes] = None) -> bytes:
    salt = salt or os.urandom(16)
    mac_key = crypto.derive_mac_key(enc_key, salt)
    pages = split_pages(plain_reserve80)
    return b"".join(encrypt_page(pt, i + 1, enc_key, mac_key, salt) for i, pt in enumerate(pages))


def encrypt_sqlite_file(plain_path: Path, out_path: Path, enc_key: bytes, salt: Optional[bytes] = None) -> bytes:
    raw = Path(plain_path).read_bytes()
    converted = to_reserve80(raw)
    salt = salt or os.urandom(16)
    Path(out_path).write_bytes(encrypt_pages(converted, enc_key, salt))
    return salt


# --------------------------------------------------------------------------- WAL

def wal_header(salt1: int = 1, salt2: int = 2, page_size: int = PAGE, magic: int = 0x377F0682) -> bytes:
    return struct.pack(">IIIIIIII", magic, 3007000, page_size, 0, salt1, salt2, 0, 0)


def wal_frame(
    pt: bytes,
    pgno: int,
    enc_key: bytes,
    salt: bytes,
    layout: str = "nosalt",
    commit_size: int = 0,
    salt1: int = 1,
    salt2: int = 2,
) -> bytes:
    """构造单个 WAL 帧（含 24 字节帧头 + 4096 字节加密页）。"""
    mac_key = crypto.derive_mac_key(enc_key, salt)
    iv = os.urandom(16)
    if pgno == 1 and layout == "salt":
        ct = crypto.aes_cbc_encrypt(enc_key, iv, pt[16 : PAGE - RESERVE])
        tag = hmac.new(mac_key, ct + iv, hashlib.sha512)
        tag.update(struct.pack("<I", 1))
        frame_data = salt + ct + iv + tag.digest()
    else:
        ct = crypto.aes_cbc_encrypt(enc_key, iv, pt[: PAGE - RESERVE])
        tag = hmac.new(mac_key, ct + iv, hashlib.sha512)
        tag.update(struct.pack("<I", pgno))
        frame_data = ct + iv + tag.digest()
    fh = struct.pack(">IIIIII", pgno, commit_size, salt1, salt2, 0, 0)
    return fh + frame_data


def frames_for_pages(
    plain_pages: Sequence[bytes],
    enc_key: bytes,
    salt: bytes,
    layout: str = "nosalt",
    commit_size: Optional[int] = None,
) -> List[bytes]:
    """为整份数据库页面列表构造提交帧（仅最后一帧带 commit_size）。"""
    if commit_size is None:
        commit_size = len(plain_pages)
    frames = []
    for i, pt in enumerate(plain_pages):
        frames.append(
            wal_frame(
                pt,
                i + 1,
                enc_key,
                salt,
                layout=layout,
                commit_size=commit_size if i == len(plain_pages) - 1 else 0,
            )
        )
    return frames


# -------------------------------------------------------------------------- SQLite

def build_plain_sqlite(path: Path, statements: Sequence[str], rows: Iterable[Tuple[str, Sequence[tuple]]] = ()) -> Path:
    path = Path(path)
    if path.exists():
        path.unlink()
    conn = sqlite3.connect(str(path))
    try:
        conn.execute("PRAGMA page_size=4096")
        for sql in statements:
            conn.execute(sql)
        for sql, params_list in rows:
            conn.executemany(sql, params_list)
        conn.commit()
    finally:
        conn.close()
    return path


def build_sns_sqlite(
    path: Path,
    rows: Sequence[Tuple[str, str, object]],
    comments: Sequence[tuple] = (),
    timeline_extra_rows: Sequence[Tuple[str, str, object]] = (),
) -> Path:
    stmts = [
        'CREATE TABLE SnsTimeLine (tid TEXT, user_name TEXT, content BLOB)',
        "CREATE TABLE SnsMessage_tmp3 (feed_id TEXT, create_time INTEGER, type INTEGER,"
        " from_username TEXT, from_nickname TEXT, to_username TEXT, to_nickname TEXT,"
        " content TEXT, del_status INTEGER)",
    ]
    data: List[Tuple[str, Sequence[tuple]]] = [
        ("INSERT INTO SnsTimeLine(tid, user_name, content) VALUES (?,?,?)", list(rows)),
        (
            "INSERT INTO SnsMessage_tmp3(feed_id, create_time, type, from_username,"
            " from_nickname, to_username, to_nickname, content, del_status) VALUES (?,?,?,?,?,?,?,?,?)",
            list(comments),
        ),
    ]
    if timeline_extra_rows:
        stmts.append("CREATE TABLE SnsTimeLine_tmp (tid TEXT, user_name TEXT, content BLOB)")
        data.append(
            ("INSERT INTO SnsTimeLine_tmp(tid, user_name, content) VALUES (?,?,?)", list(timeline_extra_rows))
        )
    return build_plain_sqlite(path, stmts, data)


def build_contact_sqlite(path: Path, rows: Sequence[Tuple[str, str, str]]) -> Path:
    return build_plain_sqlite(
        path,
        ["CREATE TABLE contact (username TEXT, remark TEXT, nick_name TEXT)"],
        [("INSERT INTO contact(username, remark, nick_name) VALUES (?,?,?)", list(rows))],
    )


# -------------------------------------------------------------------- 朋友圈 XML

def make_sns_xml(
    tid: str,
    username: str,
    create_time: int,
    desc: str = "",
    content_type: int = 2,
    nickname: str = "",
    media_xml: str = "",
    location_xml: str = "",
    private: int = 0,
    link_xml: str = "",
    raw_desc: Optional[str] = None,
    local_extra_xml: str = "",
) -> str:
    desc_el = raw_desc if raw_desc is not None else escape(desc)
    return (
        "<TimelineObject>"
        f"<id>{escape(tid)}</id>"
        f"<username>{escape(username)}</username>"
        f"<createTime>{int(create_time)}</createTime>"
        f"<contentDesc>{desc_el}</contentDesc>"
        f"<ContentObject><type>{int(content_type)}</type>{link_xml}{media_xml}</ContentObject>"
        f"{location_xml}"
        f"<private>{int(private)}</private>"
        f"<LocalExtraInfo><nickname>{escape(nickname)}</nickname>{local_extra_xml}</LocalExtraInfo>"
        "</TimelineObject>"
    )


def make_image_media_xml(
    width: int,
    height: int,
    total_size: int,
    url: str = "http://example.invalid/img.jpg",
    md5: str = "",
    key: str = "",
    thumb_key: str = "",
    mtype: str = "2",
) -> str:
    url_attrs = ""
    if md5:
        url_attrs += f' md5="{md5}"'
    if key:
        url_attrs += f' key="{key}"'
    thumb_attrs = f' key="{thumb_key}"' if thumb_key else ""
    return (
        "<mediaList><media>"
        f"<type>{escape(mtype)}</type>"
        "<sub_type>0</sub_type>"
        f"<thumb{thumb_attrs}>http://example.invalid/thumb.jpg</thumb>"
        f"<url{url_attrs}>{escape(url)}</url>"
        f'<size width="{width}" height="{height}" totalSize="{total_size}"/>'
        "</media></mediaList>"
    )


def make_video_media_xml(
    width: int,
    height: int,
    total_size: int,
    md5: str = "",
    duration: int = 12,
    url: str = "http://example.invalid/v.mp4",
) -> str:
    url_attrs = f' md5="{md5}"' if md5 else ""
    return (
        "<mediaList><media>"
        "<type>4</type>"
        "<sub_type>0</sub_type>"
        f"<videoDuration>{duration}</videoDuration>"
        f"<thumb>http://example.invalid/v_thumb.jpg</thumb>"
        f"<url{url_attrs}>{escape(url)}</url>"
        f'<size width="{width}" height="{height}" totalSize="{total_size}"/>'
        "</media></mediaList>"
    )


# ----------------------------------------------------------------------- 媒体文件

def make_jpeg(w: int = 800, h: int = 600, pad: int = 64) -> bytes:
    sof = b"\xff\xc0" + struct.pack(">HBHHB", 17, 8, h, w, 3) + b"\x01\x22\x00\x02\x11\x01\x03\x11\x01"
    return b"\xff\xd8" + sof + b"\x00" * pad + b"\xff\xd9"


def make_png(w: int = 320, h: int = 240, pad: int = 32) -> bytes:
    sig = b"\x89PNG\r\n\x1a\n"
    ihdr = struct.pack(">I", 13) + b"IHDR" + struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0) + b"\x00\x00\x00\x00"
    return sig + ihdr + b"\x00" * pad + b"IEND" + b"\x00\x00\x00\x00"


def make_mp4(pad: int = 128) -> bytes:
    return struct.pack(">I", 24) + b"ftypmp42" + b"\x00\x00\x00\x00" + b"mp42isom" + b"\x00" * pad


def _aligned(aes_size: int) -> int:
    if aes_size % 16:
        return aes_size + (16 - aes_size % 16)
    return aes_size + 16


def make_dat(
    plain: bytes,
    magic: bytes,
    key: bytes,
    xor_key: int = 0x88,
    aes_size: Optional[int] = None,
    raw_size: int = 0,
) -> bytes:
    """构造 V1/V2 .dat：15 字节头 + AES-ECB(PKCS7) 段 + raw 段 + XOR 段。"""
    if aes_size is None:
        aes_size = min(64, max(16, len(plain) // 2))
    rest = plain[aes_size:]
    raw = rest[:raw_size]
    tail = rest[raw_size:]
    aes_enc = crypto.aes_ecb_encrypt(key, crypto.pkcs7_pad(plain[:aes_size]))
    assert len(aes_enc) == _aligned(aes_size)
    xored = bytes(b ^ (xor_key & 0xFF) for b in tail)
    header = magic + struct.pack("<LL", aes_size, len(tail)) + b"\x00"
    return header + aes_enc + raw + xored


def make_v2_dat(plain: bytes, image_key: bytes, xor_key: int = 0x88, **kw) -> bytes:
    return make_dat(plain, V2_MAGIC, image_key, xor_key=xor_key, **kw)


def make_v1_dat(plain: bytes, xor_key: int = 0x88, **kw) -> bytes:
    return make_dat(plain, V1_MAGIC, b"cfcd208495d565ef", xor_key=xor_key, **kw)


def make_old_xor(plain: bytes, key: int) -> bytes:
    return bytes(b ^ key for b in plain)


def touch(path: Path, ts: float) -> None:
    os.utime(str(path), (ts, ts))


# -------------------------------------------------------------------- 假容器/账号

def make_fake_container(base: Path, wxid: str = WXID, dirname: str = ACCT_DIRNAME) -> Tuple[Path, Path]:
    """创建假的 `Container/Data` 目录结构与账号根目录，返回 (container, acct_root)。"""
    container = base / "container"
    acct = container / "Documents" / "xwechat_files" / dirname
    (container / "Documents" / "xwechat_files" / "all_users" / "login" / wxid).mkdir(parents=True, exist_ok=True)
    for sub in ("sns", "contact"):
        (acct / "db_storage" / sub).mkdir(parents=True, exist_ok=True)
    (acct / "cache").mkdir(parents=True, exist_ok=True)
    return container, acct


class EnvPatcher:
    """临时设置环境变量并在退出时恢复。"""

    def __init__(self, values: dict):
        self.values = values
        self._old = {}

    def __enter__(self):
        for k, v in self.values.items():
            self._old[k] = os.environ.get(k)
            os.environ[k] = str(v)
        return self

    def __exit__(self, *exc):
        for k, old in self._old.items():
            if old is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = old
        return False
