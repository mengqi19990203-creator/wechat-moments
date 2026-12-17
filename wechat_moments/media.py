"""朋友圈本地缓存媒体（图片/视频）的解密与匹配。

缓存位于 ``<账号>/cache/YYYY-MM/Sns/Img/<2hex>/<30hex>`` 与
``.../Sns/Video/<2hex>/<md5>.{mp4,jpg}``。

``.dat`` / 缓存文件可能为以下几种形态：
- **V2**（2025-08+）：``\\x07\\x08V2\\x08\\x07`` 头 + AES-128-ECB（需要 image_key）+ 裸数据 + XOR 段
- **V1**：``\\x07\\x08V1\\x08\\x07`` 头，AES key 固定 ``cfcd208495d565ef``
- **旧 XOR**：单字节 XOR，通过与已知图片 magic 对比自动检测 key
- 明文：直接是 jpg/png/gif/webp/mp4 等

V2 的 image_key 本工具不自行抓取：可用 ``--image-key`` 传入 16 字符密钥，
或从 wxkey 配置（``~/.config/wxcli/config.json`` 的 ``image_key``）导入。
"""

from __future__ import annotations

import bisect
import os
import re
import struct
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from . import crypto
from .errors import CryptoError

V2_MAGIC_FULL = b"\x07\x08V2\x08\x07"
V1_MAGIC_FULL = b"\x07\x08V1\x08\x07"
V1_AES_KEY = b"cfcd208495d565ef"
DEFAULT_XOR_KEY = 0x88

IMAGE_MAGICS = {
    "png": bytes([0x89, 0x50, 0x4E, 0x47]),
    "gif": b"GIF8",
    "tif": bytes([0x49, 0x49, 0x2A, 0x00]),
    "webp": b"RIFF",
    "jpg": bytes([0xFF, 0xD8, 0xFF]),
}

TIME_WINDOW = 72 * 3600
SIZE_RATIO_LOW = 0.3
SIZE_RATIO_HIGH = 3.0
# 缓存文件 mtime 不可靠（整批刷新为当前时间）时退回全量索引，使用更严格的
# 大小比例，避免只靠模糊尺寸/大小把同一张缓存误配到无关动态。
FALLBACK_SIZE_RATIO_LOW = 0.5
FALLBACK_SIZE_RATIO_HIGH = 2.0
_PREVIEW_SIZES = (4096, 65536, 262144, 1048576)
_VIDEO_EXTENSIONS = (".mp4", ".mov", ".m4v", ".avi", ".mkv", ".ts")


class MediaError(Exception):
    """媒体解密失败（消息不含密钥）。"""


def aligned_aes_block_size(aes_size: int) -> int:
    """V1/V2 .dat 的 AES 区段长度：PKCS7 总是至少补 1 字节（16 字节块）。"""
    if aes_size % 16:
        return aes_size + (16 - aes_size % 16)
    return aes_size + 16


# --------------------------------------------------------------- format

def detect_image_format(header: bytes) -> str:
    if header[:3] == b"\xff\xd8\xff":
        return "jpg"
    if header[:4] == bytes([0x89, 0x50, 0x4E, 0x47]):
        return "png"
    if header[:3] == b"GIF":
        return "gif"
    if header[:2] == b"BM":
        return "bmp"
    if header[:4] == b"RIFF" and len(header) >= 12 and header[8:12] == b"WEBP":
        return "webp"
    if header[:4] == bytes([0x49, 0x49, 0x2A, 0x00]):
        return "tif"
    if header[:4] == b"wxgf":
        return "hevc"
    if len(header) >= 8 and header[4:8] == b"ftyp":
        return "mp4"
    return "bin"


def detect_xor_key(header: bytes, file_size: Optional[int] = None) -> Optional[int]:
    """通过与已知图片 magic 对比自动检测单字节 XOR key。"""
    if len(header) < 4:
        return None
    for _fmt, magic in IMAGE_MAGICS.items():
        key = header[0] ^ magic[0]
        if all((header[i] ^ key) == magic[i] for i in range(1, min(len(magic), len(header)))):
            return key
    bmp_magic = b"BM"
    key = header[0] ^ bmp_magic[0]
    if len(header) >= 2 and (header[1] ^ key) == bmp_magic[1]:
        if len(header) >= 14:
            dec = bytes(b ^ key for b in header[:14])
            bmp_size = struct.unpack_from("<I", dec, 2)[0]
            bmp_offset = struct.unpack_from("<I", dec, 10)[0]
            if file_size is not None and abs(bmp_size - file_size) < 1024 and 14 <= bmp_offset <= 1078:
                return key
            if file_size is None and 14 <= bmp_offset <= 1078:
                return key
    return None


# ------------------------------------------------------------ dimensions

def image_dimensions(data: bytes) -> Tuple[int, int]:
    """从图片字节提取 (width, height)，失败返回 (0, 0)。"""
    if not data or len(data) < 24:
        return 0, 0
    if data[:4] == b"\x89PNG":
        return struct.unpack(">I", data[16:20])[0], struct.unpack(">I", data[20:24])[0]
    if data[:2] == b"\xff\xd8":
        i = 2
        n = len(data)
        while i < n - 9:
            if data[i] != 0xFF:
                break
            marker = data[i + 1]
            if marker in (0xD8, 0xD9) or 0xD0 <= marker <= 0xD7:
                i += 2
                continue
            if 0xC0 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC):
                h = struct.unpack(">H", data[i + 5 : i + 7])[0]
                w = struct.unpack(">H", data[i + 7 : i + 9])[0]
                return w, h
            if i + 4 > n:
                break
            seg_len = struct.unpack(">H", data[i + 2 : i + 4])[0]
            if seg_len < 2:
                break
            i += 2 + seg_len
        return 0, 0
    if data[:4] == b"RIFF" and len(data) >= 30 and data[8:12] == b"WEBP":
        chunk = data[12:16]
        if chunk == b"VP8 ":
            w = struct.unpack("<H", data[26:28])[0] & 0x3FFF
            h = struct.unpack("<H", data[28:30])[0] & 0x3FFF
            return w, h
        if chunk == b"VP8L" and len(data) >= 25:
            b = data[21:25]
            bits = struct.unpack("<I", b)[0]
            w = (bits & 0x3FFF) + 1
            h = ((bits >> 14) & 0x3FFF) + 1
            return w, h
        if chunk == b"VP8X" and len(data) >= 30:
            w = 1 + int.from_bytes(data[24:27], "little")
            h = 1 + int.from_bytes(data[27:30], "little")
            return w, h
    if data[:3] == b"GIF":
        w, h = struct.unpack("<HH", data[6:10])
        return w, h
    if data[:2] == b"BM" and len(data) >= 26:
        w, h = struct.unpack("<ii", data[18:26])
        return abs(w), abs(h)
    return 0, 0


# ------------------------------------------------------------- decrypt

def _parse_dat_header(data: bytes) -> Optional[Tuple[bytes, int, int]]:
    if len(data) < 15:
        return None
    sig = data[:6]
    if sig not in (V2_MAGIC_FULL, V1_MAGIC_FULL):
        return None
    aes_size, xor_size = struct.unpack_from("<LL", data, 6)
    return sig, aes_size, xor_size


def normalize_image_key_bytes(image_key: Any) -> Optional[bytes]:
    """把 16 字符 ASCII 或 32 位 hex 规范为 16 字节 AES key。"""
    if image_key is None:
        return None
    if isinstance(image_key, (bytes, bytearray)):
        raw = bytes(image_key)
        if len(raw) == 16:
            return raw
        image_key = raw.decode("ascii", errors="ignore")
    s = str(image_key).strip()
    if len(s) == 32 and re.fullmatch(r"[0-9a-fA-F]{32}", s):
        return bytes.fromhex(s)
    if len(s) == 16:
        return s.encode("ascii", errors="ignore")[:16]
    if len(s) >= 16:
        return s.encode("ascii", errors="ignore")[:16]
    return None


def decrypt_dat_bytes(
    data: bytes,
    image_key: Optional[bytes] = None,
    xor_key: int = DEFAULT_XOR_KEY,
) -> Tuple[Optional[bytes], Optional[str], Optional[str]]:
    """解密一个缓存文件内容。

    返回 ``(plaintext, fmt, error)``；失败时 plaintext 为 None，error 为中文原因。
    """
    if not data:
        return None, None, "文件为空"
    parsed = _parse_dat_header(data)
    if parsed is not None:
        sig, aes_size, xor_size = parsed
        key = V1_AES_KEY if sig == V1_MAGIC_FULL else image_key
        if key is None:
            return None, None, "V2 加密需要图片密钥（--image-key 或导入 wxkey 配置的 image_key）"
        if len(key) < 16:
            return None, None, "图片密钥长度不足 16 字节"
        aligned = aligned_aes_block_size(aes_size)
        if 15 + aligned > len(data):
            return None, None, "加密文件被截断（AES 区段超出文件长度）"
        if xor_size > len(data) - 15 - aligned:
            return None, None, "加密文件头损坏（XOR 区段长度异常）"
        aes_data = data[15 : 15 + aligned]
        try:
            dec_aes = crypto.pkcs7_unpad(crypto.aes_ecb_decrypt(key[:16], aes_data))
        except CryptoError:
            return None, None, "AES 解密失败（图片密钥不正确或文件损坏）"
        offset = 15 + aligned
        raw_end = len(data) - xor_size
        raw_data = data[offset:raw_end] if offset < raw_end else b""
        xor_data = data[raw_end:]
        dec_xor = bytes(b ^ (xor_key & 0xFF) for b in xor_data)
        decrypted = dec_aes + raw_data + dec_xor
        fmt = detect_image_format(decrypted[:16])
        if fmt == "bin":
            return None, None, "解密结果不是已知图片/视频格式（密钥错误或格式未知）"
        if xor_size >= 2:
            if fmt == "jpg":
                # 真实缓存图片可能在 EOI 后附带约 24 字节附加数据，允许少量尾部
                eoi = decrypted.rfind(b"\xff\xd9")
                if eoi < 0 or len(decrypted) - (eoi + 2) > 64:
                    return None, None, "XOR 段校验失败（xor_key 可能不正确）"
            elif fmt == "png" and b"IEND" not in decrypted[-12:]:
                return None, None, "XOR 段校验失败（xor_key 可能不正确）"
        return decrypted, fmt, None

    # 明文直接识别
    plain_fmt = detect_image_format(data[:16])
    if plain_fmt != "bin":
        return data, plain_fmt, None

    # 旧 XOR 格式
    key = detect_xor_key(data[:16], len(data))
    if key is None and xor_key is not None:
        candidate = data[0] ^ xor_key
        if all((data[i] ^ candidate) == IMAGE_MAGICS["jpg"][i] for i in range(3)) if len(data) >= 3 else False:
            key = candidate
    if key is None:
        return None, None, "无法识别文件格式（既不是已知图片明文，也未检测到 XOR key）"
    decrypted = bytes(b ^ key for b in data)
    fmt = detect_image_format(decrypted[:16])
    if fmt == "bin":
        return None, None, "XOR 解密后仍不是已知图片格式"
    return decrypted, fmt, None


def decrypt_media_file(
    path: Path,
    image_key: Optional[bytes] = None,
    xor_key: int = DEFAULT_XOR_KEY,
) -> Tuple[Optional[bytes], Optional[str], Optional[str]]:
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        return None, None, f"读取缓存文件失败: {exc}"
    return decrypt_dat_bytes(raw, image_key=image_key, xor_key=xor_key)


# --------------------------------------------------------------- remote

REMOTE_TIMEOUT = 15.0
REMOTE_MAX_BYTES = 50 * 1024 * 1024
_REMOTE_HOST_SUFFIX = ".qpic.cn"
_REMOTE_USER_AGENT = "wechat-moments/0.1"


def remote_media_url_allowed(url: str) -> bool:
    """只允许从微信图片 CDN（http/https + *.qpic.cn）下载，拒绝本地文件/内网/其它域名。"""
    if not isinstance(url, str):
        return False
    url = url.strip()
    if not url or len(url) > 2048:
        return False
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError:
        return False
    if parsed.scheme.lower() not in ("http", "https"):
        return False
    if parsed.username or parsed.password:
        return False
    host = (parsed.hostname or "").lower()
    return host == "qpic.cn" or host.endswith(_REMOTE_HOST_SUFFIX)


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not remote_media_url_allowed(newurl):
            raise urllib.error.URLError("redirect target not allowed")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_remote_image(
    url: str,
    timeout: float = REMOTE_TIMEOUT,
    max_bytes: int = REMOTE_MAX_BYTES,
) -> Tuple[Optional[bytes], Optional[str], Optional[str]]:
    """从朋友圈 CDN 下载原图（仅 *.qpic.cn）。返回 (data, fmt, error)，错误信息不含 URL/密钥。"""
    if not remote_media_url_allowed(url):
        return None, None, "图片链接不是 ^https?://*.qpic.cn，已跳过"
    req = urllib.request.Request(
        url.strip(),
        headers={"User-Agent": _REMOTE_USER_AGENT, "Accept": "image/*,*/*;q=0.8"},
    )
    opener = urllib.request.build_opener(_SafeRedirectHandler())
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            if status != 200:
                return None, None, f"CDN 返回 HTTP {status}"
            data = resp.read(max_bytes + 1)
    except urllib.error.HTTPError as exc:
        return None, None, f"CDN 返回 HTTP {exc.code}"
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return None, None, "CDN 下载失败（网络错误）"
    if not data:
        return None, None, "CDN 返回空内容"
    if len(data) > max_bytes:
        return None, None, "CDN 返回内容过大"
    fmt = detect_image_format(data[:16])
    if fmt == "bin":
        return None, None, "CDN 返回的内容不是可识别的图片"
    return data, fmt, None


# ------------------------------------------------------------- indexing

@dataclass
class CacheEntry:
    mtime: float
    path: Path
    est_dec_size: int
    fmt: str
    width: int = 0
    height: int = 0


@dataclass
class IndexStats:
    files: int = 0
    indexed: int = 0
    skipped: int = 0
    v2_locked: int = 0
    warnings: List[str] = field(default_factory=list)


def _peek_header(path: Path, size: int = 4096) -> bytes:
    with open(path, "rb") as fh:
        return fh.read(size)


def _dat_plain_prefix(
    fh,
    fsize: int,
    aes_size: int,
    xor_size: int,
    key: bytes,
    xor_key: int,
    want_len: int,
) -> Optional[bytes]:
    """按 .dat 布局只读取并解密明文前 want_len 字节（覆盖 AES 段、raw 段、XOR 尾段）。"""
    aligned = aligned_aes_block_size(aes_size)
    if 15 + aligned > fsize or xor_size > fsize - 15 - aligned:
        return None
    total = fsize - 15 - (aligned - aes_size)
    want = max(0, min(int(want_len), total))
    out = bytearray()
    aes_take = min(aes_size, want)
    if aes_take > 0:
        blocks = (aes_take + 15) // 16
        blocks = min(blocks, aligned // 16)
        if blocks <= 0:
            return None
        fh.seek(15)
        enc = fh.read(blocks * 16)
        if len(enc) < blocks * 16:
            return None
        try:
            dec = crypto.aes_ecb_decrypt(key[:16], enc)
        except CryptoError:
            return None
        out.extend(dec[:aes_take])
    remaining = want - len(out)
    if remaining <= 0:
        return bytes(out)
    raw_start = 15 + aligned
    raw_end = fsize - xor_size
    raw_len = max(0, raw_end - raw_start)
    if raw_len > 0 and remaining > 0:
        take = min(raw_len, remaining)
        fh.seek(raw_start)
        raw = fh.read(take)
        if len(raw) < take:
            return None
        out.extend(raw)
        remaining -= take
    if remaining > 0 and xor_size > 0:
        take = min(xor_size, remaining)
        fh.seek(raw_end)
        tail = fh.read(take)
        if len(tail) < take:
            return None
        xk = (xor_key if xor_key is not None else 0) & 0xFF
        out.extend(bytes(b ^ xk for b in tail))
    return bytes(out)


def _preview_entry(
    path: Path,
    image_key: Optional[bytes],
    xor_key: int = DEFAULT_XOR_KEY,
) -> Optional[CacheEntry]:
    try:
        st = path.stat()
        fsize = st.st_size
        mtime = st.st_mtime
    except OSError:
        return None
    if fsize < 15:
        return None
    try:
        with open(path, "rb") as fh:
            head = fh.read(15)
            if len(head) < 15:
                return None
            parsed = _parse_dat_header(head)
            prefix = b""
            fmt = "bin"
            est_dec_size = fsize
            if parsed is not None:
                sig, aes_size, xor_size = parsed
                k = V1_AES_KEY if sig == V1_MAGIC_FULL else image_key
                if k is None or len(k) < 16:
                    return None
                aligned = aligned_aes_block_size(aes_size)
                if 15 + aligned > fsize or xor_size > fsize - 15 - aligned:
                    return None
                est_dec_size = fsize - 15 - (aligned - aes_size)
                last_want = -1
                for want in _PREVIEW_SIZES:
                    want = min(want, est_dec_size)
                    if want <= last_want:
                        continue
                    last_want = want
                    prefix = _dat_plain_prefix(
                        fh, fsize, aes_size, xor_size, k, xor_key, want
                    )
                    if prefix is None:
                        return None
                    fmt = detect_image_format(prefix[:16])
                    if fmt == "bin":
                        return None
                    w_try, h_try = image_dimensions(prefix)
                    if w_try > 0 and h_try > 0:
                        break
            else:
                fh.seek(0)
                data = fh.read(min(fsize, _PREVIEW_SIZES[0]))
                if len(data) < 4:
                    return None
                if detect_image_format(data[:16]) != "bin":
                    def decode(chunk: bytes) -> bytes:
                        return chunk
                else:
                    xkey = detect_xor_key(data[:16], fsize)
                    if xkey is None:
                        return None

                    def decode(chunk: bytes, _k: int = xkey) -> bytes:
                        return bytes(b ^ _k for b in chunk)

                prefix = decode(data)
                fmt = detect_image_format(prefix[:16])
                if fmt == "bin":
                    return None
                if image_dimensions(prefix)[0] <= 0 or image_dimensions(prefix)[1] <= 0:
                    last_want = len(data)
                    for want in _PREVIEW_SIZES[1:]:
                        want = min(want, fsize)
                        if want <= last_want:
                            continue
                        last_want = want
                        fh.seek(0)
                        chunk = fh.read(want)
                        prefix = decode(chunk)
                        w_try, h_try = image_dimensions(prefix)
                        if w_try > 0 and h_try > 0:
                            break
    except OSError:
        return None
    w, h = image_dimensions(prefix)
    return CacheEntry(mtime=mtime, path=path, est_dec_size=est_dec_size, fmt=fmt, width=w, height=h)


def build_image_index(
    files: Iterable[Path],
    image_key: Optional[bytes] = None,
    xor_key: int = DEFAULT_XOR_KEY,
) -> Tuple[List[CacheEntry], IndexStats]:
    files = list(files)
    stats = IndexStats(files=len(files))
    entries: List[CacheEntry] = []
    for path in files:
        try:
            parsed = _parse_dat_header(_peek_header(path, 15))
        except OSError:
            stats.skipped += 1
            continue
        if parsed is not None and parsed[0] == V2_MAGIC_FULL and not image_key:
            stats.v2_locked += 1
            stats.skipped += 1
            continue
        entry = _preview_entry(path, image_key, xor_key)
        if entry is None:
            stats.skipped += 1
            continue
        entries.append(entry)
        stats.indexed += 1
    entries.sort(key=lambda e: e.mtime)
    return entries, stats


@dataclass
class VideoEntry:
    mtime: float
    path: Path
    stem: str
    ext: str
    size: int
    mtime_dt: str = ""


def build_video_index(files: Iterable[Path]) -> List[VideoEntry]:
    """索引 Sns/Video 缓存文件（<md5>.mp4 / <md5>.jpg 封面）。"""
    entries: List[VideoEntry] = []
    for path in files:
        p = Path(path)
        try:
            st = p.stat()
        except OSError:
            continue
        ext = p.suffix.lower()
        entries.append(VideoEntry(mtime=st.st_mtime, path=p, stem=p.stem.lower(), ext=ext, size=st.st_size))
    entries.sort(key=lambda e: e.mtime)
    return entries


# ------------------------------------------------------------- matching

@dataclass
class MediaMatch:
    path: Optional[Path] = None
    fmt: Optional[str] = None
    index: int = -1
    kind: str = "image"  # image / video


def _media_int(media: Dict[str, Any], key: str) -> int:
    try:
        return int(str(media.get(key, "0") or "0").strip())
    except ValueError:
        return 0


def is_video_media(media: Dict[str, Any]) -> bool:
    mtype = str(media.get("type", "") or "")
    if mtype in ("4", "6"):
        return True
    dur = str(media.get("video_duration", "0") or "0").strip()
    if dur not in ("", "0"):
        return True
    url = str(media.get("url", "") or "").split("?", 1)[0].split("#", 1)[0]
    return url.lower().endswith((".mp4", ".mov", ".m4v"))


_is_video_media = is_video_media


def match_media(
    create_time: int,
    media_list: List[Dict[str, Any]],
    image_index: Sequence[CacheEntry],
    image_mtimes: Optional[Sequence[float]] = None,
    video_index: Optional[Sequence[VideoEntry]] = None,
    time_window: int = TIME_WINDOW,
    used_image: Optional[set] = None,
    used_video: Optional[set] = None,
) -> List[MediaMatch]:
    """为一条动态的每个 media 项匹配本地缓存（图片按时间窗+尺寸+大小，视频按 md5/时间）。

    ``used_image`` / ``used_video`` 可由调用方跨多条动态共享，避免同一个缓存文件
    被重复分配给多条动态；不传时仅在本次调用内去重。
    """
    results: List[MediaMatch] = []
    if not media_list:
        return results
    if image_mtimes is None:
        image_mtimes = [e.mtime for e in image_index]
    if used_image is None:
        used_image = set()
    if used_video is None:
        used_video = set()
    video_by_stem: Dict[str, VideoEntry] = {}
    if video_index:
        for ve in video_index:
            # 同一 md5 可能有 .mp4 和 .jpg（封面）；优先保留视频本体
            old = video_by_stem.get(ve.stem)
            if old is None or (ve.ext in _VIDEO_EXTENSIONS and old.ext not in _VIDEO_EXTENSIONS):
                video_by_stem[ve.stem] = ve

    for idx, media in enumerate(media_list):
        if _is_video_media(media):
            matched = _match_video(media, create_time, video_by_stem, video_index or [], used_video, time_window)
            if matched is not None:
                matched.index = idx
                results.append(matched)
            else:
                results.append(MediaMatch(index=idx, kind="video"))
            continue

        mtype = str(media.get("type", "") or "")
        if mtype not in ("2", ""):
            results.append(MediaMatch(index=idx, kind="video" if mtype == "4" else "image"))
            continue
        want_w = _media_int(media, "width")
        want_h = _media_int(media, "height")
        want_size = _media_int(media, "total_size")

        if not image_index:
            results.append(MediaMatch(index=idx, kind="image"))
            continue
        t_low = create_time - time_window
        t_high = create_time + time_window
        lo = bisect.bisect_left(image_mtimes, t_low)
        hi = bisect.bisect_right(image_mtimes, t_high)
        in_window = lo < hi
        if not in_window:
            lo, hi = 0, len(image_index)
        want_dims = want_w > 0 and want_h > 0
        ratio_low = SIZE_RATIO_LOW if in_window else FALLBACK_SIZE_RATIO_LOW
        ratio_high = SIZE_RATIO_HIGH if in_window else FALLBACK_SIZE_RATIO_HIGH

        candidates = []
        for i in range(lo, hi):
            entry = image_index[i]
            if str(entry.path) in used_image:
                continue
            has_dims = entry.width > 0 and entry.height > 0
            if want_dims:
                # 动态里带有明确宽高时，尺寸未知的缓存条目不可信，不能靠大小比例硬配
                if not has_dims:
                    continue
                if entry.width != want_w or entry.height != want_h:
                    continue
            if want_size > 0:
                if entry.est_dec_size > want_size * ratio_high or entry.est_dec_size < want_size * ratio_low:
                    continue
            size_diff = abs(entry.est_dec_size - want_size) if want_size > 0 else 0
            time_diff = abs(entry.mtime - create_time)
            candidates.append((size_diff, time_diff, i))
        if candidates:
            candidates.sort(key=lambda x: (x[0], x[1]))
            best_idx = candidates[0][2]
            entry = image_index[best_idx]
            used_image.add(str(entry.path))
            results.append(MediaMatch(path=entry.path, fmt=entry.fmt, index=idx, kind="image"))
        else:
            results.append(MediaMatch(index=idx, kind="image"))
    return results


def _video_tokens(media: Dict[str, Any]) -> List[str]:
    tokens: List[str] = []
    for key in ("url_md5", "url_key", "thumb_key"):
        v = str(media.get(key, "") or "").strip().lower()
        if v:
            tokens.append(v)
    for key in ("url", "thumb_url"):
        v = str(media.get(key, "") or "").strip()
        if v:
            base = v.split("?", 1)[0].rsplit("/", 1)[-1]
            base = os.path.splitext(base)[0].lower()
            if base:
                tokens.append(base)
    return [t for t in tokens if len(t) >= 8]


def _match_video(
    media: Dict[str, Any],
    create_time: int,
    by_stem: Dict[str, VideoEntry],
    video_index: Sequence[VideoEntry],
    used_video: set,
    time_window: int,
) -> Optional[MediaMatch]:
    if not video_index:
        return None
    for token in _video_tokens(media):
        ve = by_stem.get(token)
        if ve is not None and str(ve.path) not in used_video:
            used_video.add(str(ve.path))
            return MediaMatch(path=ve.path, fmt=ve.ext.lstrip(".") or "mp4", kind="video")
    # 回退：时间窗口内最接近的 mp4
    want_size = _media_int(media, "total_size")
    best = None
    for ve in video_index:
        if ve.ext not in _VIDEO_EXTENSIONS or str(ve.path) in used_video:
            continue
        if abs(ve.mtime - create_time) > time_window:
            continue
        if want_size > 0 and (ve.size > want_size * 5 or ve.size < want_size * 0.2):
            continue
        score = (abs(ve.mtime - create_time), abs(ve.size - want_size) if want_size else 0)
        if best is None or score < best[0]:
            best = (score, ve)
    if best is not None:
        ve = best[1]
        used_video.add(str(ve.path))
        return MediaMatch(path=ve.path, fmt=ve.ext.lstrip(".") or "mp4", kind="video")
    return None
