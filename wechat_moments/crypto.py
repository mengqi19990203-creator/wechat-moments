"""加密原语与 SQLCipher 4 数据库解密（含 WAL 回放）。

微信 Mac 4.x 的数据库参数（经 REA 与公开实现交叉验证）：
  SQLCipher 4 / AES-256-CBC / HMAC-SHA512 / PBKDF2-HMAC-SHA512 256000 轮
  page_size=4096, reserve=80 (IV 16 + HMAC 64)
  page 1 前 16 字节是每个 DB 独立的 salt
  enc_key = PBKDF2-HMAC-SHA512(master_password, salt, 256000, 32)
  mac_key = PBKDF2-HMAC-SHA512(enc_key, salt ^ 0x3a, 2, 32)

AES 实现优先使用系统自带加密库（ctypes 调用，零依赖）：
macOS 用 CommonCrypto，Windows 用 CNG bcrypt.dll；
其他环境回退到 ``cryptography`` 或 PyCryptodome。
"""

from __future__ import annotations

import ctypes
import hashlib
import hmac
import os
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Tuple, Union

from .errors import CryptoError, DecryptError, KeyVerifyError

__all__ = [
    "PAGE_SIZE", "SALT_SIZE", "KEY_SIZE", "IV_SIZE", "HMAC_SIZE", "RESERVE_SIZE",
    "KDF_ITERATIONS", "SQLITE_HEADER", "CryptoError", "KeyVerifyError", "DecryptError",
    "derive_mac_key", "derive_enc_key", "verify_page1", "decrypt_page",
    "aes_cbc_decrypt", "aes_cbc_encrypt", "aes_ecb_decrypt", "aes_ecb_encrypt",
    "pkcs7_pad", "pkcs7_unpad", "decrypt_database_with_wal", "DecryptResult",
]

PAGE_SIZE = 4096
SALT_SIZE = 16
KEY_SIZE = 32
IV_SIZE = 16
HMAC_SIZE = 64
RESERVE_SIZE = 80  # IV(16) + HMAC(64)
KDF_ITERATIONS = 256000
SQLITE_HEADER = b"SQLite format 3\x00"

WAL_HEADER_SIZE = 32
WAL_FRAME_HEADER_SIZE = 24
WAL_MAGIC_LE = 0x377F0682
WAL_MAGIC_BE = 0x377F0683


# --------------------------------------------------------------------------- AES

def _cc_lib():
    try:
        lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
    except OSError:
        return None
    if not hasattr(lib, "CCCrypt"):
        return None
    crypt = lib.CCCrypt
    crypt.argtypes = [
        ctypes.c_uint32,  # op
        ctypes.c_uint32,  # alg
        ctypes.c_uint32,  # options
        ctypes.c_void_p,  # key
        ctypes.c_size_t,  # keyLength
        ctypes.c_void_p,  # iv
        ctypes.c_void_p,  # dataIn
        ctypes.c_size_t,  # dataInLength
        ctypes.c_void_p,  # dataOut
        ctypes.c_size_t,  # dataOutAvailable
        ctypes.POINTER(ctypes.c_size_t),  # dataOutMoved
    ]
    crypt.restype = ctypes.c_int32
    return crypt


_CC_CRYPT = _cc_lib()
_CC_NONE = None  # 0 = CBC, 2 = ECB  (kCCOptionECBMode)
_ECB_OPTION = 2


def _cc_aes(key: bytes, iv: Optional[bytes], data: bytes, encrypt: bool) -> bytes:
    crypt = _CC_CRYPT
    if crypt is None:  # pragma: no cover
        raise CryptoError("CommonCrypto 不可用")
    out = ctypes.create_string_buffer(len(data) + 16)
    moved = ctypes.c_size_t(0)
    key_buf = ctypes.create_string_buffer(key, len(key))
    data_buf = ctypes.create_string_buffer(data, len(data))
    iv_buf = ctypes.create_string_buffer(iv, len(iv)) if iv is not None else None
    status = crypt(
        0 if encrypt else 1,
        0,  # kCCAlgorithmAES
        _ECB_OPTION if iv is None else 0,
        ctypes.cast(key_buf, ctypes.c_void_p),
        len(key),
        ctypes.cast(iv_buf, ctypes.c_void_p) if iv_buf is not None else None,
        ctypes.cast(data_buf, ctypes.c_void_p),
        len(data),
        ctypes.cast(out, ctypes.c_void_p),
        len(data) + 16,
        ctypes.byref(moved),
    )
    if status != 0:
        raise CryptoError(f"CommonCrypto CCCrypt 失败 (status={status})")
    return out.raw[: moved.value]


def _bcrypt_lib():
    """加载 Windows CNG（bcrypt.dll）并声明 AES 相关函数签名。"""
    if not sys.platform.startswith("win"):
        return None
    try:
        lib = ctypes.WinDLL("bcrypt", use_last_error=True)  # type: ignore[attr-defined]
    except (OSError, AttributeError):
        return None
    u32 = ctypes.c_uint32
    vp = ctypes.c_void_p
    lib.BCryptOpenAlgorithmProvider.argtypes = [
        ctypes.POINTER(vp), ctypes.c_wchar_p, ctypes.c_wchar_p, u32,
    ]
    lib.BCryptOpenAlgorithmProvider.restype = ctypes.c_int32
    lib.BCryptSetProperty.argtypes = [vp, ctypes.c_wchar_p, vp, u32, u32]
    lib.BCryptSetProperty.restype = ctypes.c_int32
    lib.BCryptGenerateSymmetricKey.argtypes = [
        vp, ctypes.POINTER(vp), vp, u32, vp, u32, u32,
    ]
    lib.BCryptGenerateSymmetricKey.restype = ctypes.c_int32
    lib.BCryptEncrypt.argtypes = [
        vp, vp, u32, vp, vp, u32, vp, u32, ctypes.POINTER(u32), u32,
    ]
    lib.BCryptEncrypt.restype = ctypes.c_int32
    lib.BCryptDecrypt.argtypes = [
        vp, vp, u32, vp, vp, u32, vp, u32, ctypes.POINTER(u32), u32,
    ]
    lib.BCryptDecrypt.restype = ctypes.c_int32
    lib.BCryptDestroyKey.argtypes = [vp]
    lib.BCryptDestroyKey.restype = ctypes.c_int32
    lib.BCryptCloseAlgorithmProvider.argtypes = [vp, u32]
    lib.BCryptCloseAlgorithmProvider.restype = ctypes.c_int32
    return lib


def _bcrypt_aes(key: bytes, iv: Optional[bytes], data: bytes, encrypt: bool) -> bytes:
    lib = _bcrypt_lib()
    if lib is None:  # pragma: no cover
        raise CryptoError("Windows CNG（bcrypt.dll）不可用")
    h_alg = ctypes.c_void_p()
    h_key = ctypes.c_void_p()
    status = lib.BCryptOpenAlgorithmProvider(ctypes.byref(h_alg), "AES", None, 0)
    if status < 0:
        raise CryptoError(f"BCryptOpenAlgorithmProvider 失败 (status=0x{status & 0xffffffff:08x})")
    try:
        mode_buf = ctypes.create_unicode_buffer("ChainingModeECB" if iv is None else "ChainingModeCBC")
        status = lib.BCryptSetProperty(
            h_alg, "ChainingMode", ctypes.cast(mode_buf, ctypes.c_void_p),
            ctypes.sizeof(mode_buf), 0,
        )
        if status < 0:
            raise CryptoError(f"BCryptSetProperty 失败 (status=0x{status & 0xffffffff:08x})")
        key_buf = ctypes.create_string_buffer(key, len(key))
        status = lib.BCryptGenerateSymmetricKey(
            h_alg, ctypes.byref(h_key), None, 0,
            ctypes.cast(key_buf, ctypes.c_void_p), len(key), 0,
        )
        if status < 0:
            raise CryptoError(f"BCryptGenerateSymmetricKey 失败 (status=0x{status & 0xffffffff:08x})")
        data_buf = ctypes.create_string_buffer(data, len(data))
        out_buf = ctypes.create_string_buffer(len(data) + 16)
        iv_buf = ctypes.create_string_buffer(iv, 16) if iv is not None else None
        moved = ctypes.c_uint32(0)
        call = lib.BCryptEncrypt if encrypt else lib.BCryptDecrypt
        status = call(
            h_key,
            ctypes.cast(data_buf, ctypes.c_void_p), len(data),
            None,
            ctypes.cast(iv_buf, ctypes.c_void_p) if iv_buf is not None else None,
            len(iv) if iv is not None else 0,
            ctypes.cast(out_buf, ctypes.c_void_p), len(data) + 16,
            ctypes.byref(moved), 0,
        )
        if status < 0:
            raise CryptoError(f"BCrypt AES 失败 (status=0x{status & 0xffffffff:08x})")
        return out_buf.raw[: moved.value]
    finally:
        if h_key.value:
            lib.BCryptDestroyKey(h_key)
        if h_alg.value:
            lib.BCryptCloseAlgorithmProvider(h_alg, 0)


def _pycryptodome_aes(key: bytes, iv: Optional[bytes], data: bytes, encrypt: bool) -> bytes:
    from Crypto.Cipher import AES  # type: ignore

    if iv is None:
        cipher = AES.new(key, AES.MODE_ECB)
    else:
        cipher = AES.new(key, AES.MODE_CBC, iv)
    return cipher.encrypt(data) if encrypt else cipher.decrypt(data)


def _cryptography_aes(key: bytes, iv: Optional[bytes], data: bytes, encrypt: bool) -> bytes:
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # type: ignore
    except ImportError:  # pragma: no cover
        return _pycryptodome_aes(key, iv, data, encrypt)
    mode = modes.ECB() if iv is None else modes.CBC(iv)
    cipher = Cipher(algorithms.AES(key), mode)
    ctx = cipher.encryptor() if encrypt else cipher.decryptor()
    return ctx.update(data) + ctx.finalize()


def _aes_call(key: bytes, iv: Optional[bytes], data: bytes, encrypt: bool) -> bytes:
    if len(key) not in (16, 24, 32):
        raise CryptoError(f"AES 密钥长度无效: {len(key)} 字节（应为 16/24/32）")
    if len(data) % 16 != 0:
        raise CryptoError(f"AES 数据长度不是 16 的倍数: {len(data)}")
    if _CC_CRYPT is not None:
        return _cc_aes(key, iv, data, encrypt)
    if sys.platform.startswith("win") and _bcrypt_lib() is not None:
        return _bcrypt_aes(key, iv, data, encrypt)
    return _cryptography_aes(key, iv, data, encrypt)


def aes_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    if len(iv) != 16:
        raise CryptoError("AES-CBC IV 必须为 16 字节")
    return _aes_call(key, iv, data, encrypt=False)


def aes_cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    if len(iv) != 16:
        raise CryptoError("AES-CBC IV 必须为 16 字节")
    return _aes_call(key, iv, data, encrypt=True)


def aes_ecb_decrypt(key: bytes, data: bytes) -> bytes:
    return _aes_call(key, None, data, encrypt=False)


def aes_ecb_encrypt(key: bytes, data: bytes) -> bytes:
    return _aes_call(key, None, data, encrypt=True)


def pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    pad = block_size - (len(data) % block_size)
    if pad == 0:
        pad = block_size
    return data + bytes([pad]) * pad


def pkcs7_unpad(data: bytes, block_size: int = 16) -> bytes:
    if not data or len(data) % block_size != 0:
        raise CryptoError("PKCS7 数据长度无效")
    pad = data[-1]
    if pad < 1 or pad > block_size or data[-pad:] != bytes([pad]) * pad:
        raise CryptoError("PKCS7 填充无效")
    return data[:-pad]


# ------------------------------------------------------------------- SQLCipher 4

def derive_mac_key(enc_key: bytes, salt: bytes) -> bytes:
    mac_salt = bytes(b ^ 0x3A for b in salt)
    return hashlib.pbkdf2_hmac("sha512", enc_key, mac_salt, 2, dklen=KEY_SIZE)


def derive_enc_key(password: bytes, salt: bytes, iterations: int = KDF_ITERATIONS) -> bytes:
    return hashlib.pbkdf2_hmac("sha512", password, salt, iterations, dklen=KEY_SIZE)


def _page_body(page: bytes, pgno: int) -> bytes:
    if pgno == 1:
        return page[SALT_SIZE : PAGE_SIZE - HMAC_SIZE]
    return page[: PAGE_SIZE - HMAC_SIZE]


def _hmac_page(mac_key: bytes, body: bytes, pgno: int) -> bytes:
    h = hmac.new(mac_key, body, hashlib.sha512)
    h.update(struct.pack("<I", pgno))
    return h.digest()


def verify_page1(enc_key: bytes, page1: bytes) -> bool:
    """校验 enc_key 是否能解开该 DB 的第 1 页（salt + HMAC）。"""
    if len(enc_key) != KEY_SIZE or len(page1) < PAGE_SIZE:
        return False
    salt = page1[:SALT_SIZE]
    mac_key = derive_mac_key(enc_key, salt)
    expected = page1[PAGE_SIZE - HMAC_SIZE : PAGE_SIZE]
    actual = _hmac_page(mac_key, _page_body(page1, 1), 1)
    return hmac.compare_digest(actual, expected)


def decrypt_page(enc_key: bytes, mac_key: bytes, page: bytes, pgno: int) -> bytes:
    """解密并校验单个 4096 字节 SQLCipher 页，返回标准 SQLite 页。"""
    if len(page) < PAGE_SIZE:
        page = page + b"\x00" * (PAGE_SIZE - len(page))
    elif len(page) > PAGE_SIZE:
        page = page[:PAGE_SIZE]
    expected = page[PAGE_SIZE - HMAC_SIZE : PAGE_SIZE]
    actual = _hmac_page(mac_key, _page_body(page, pgno), pgno)
    if not hmac.compare_digest(actual, expected):
        raise KeyVerifyError(
            f"第 {pgno} 页 HMAC 校验失败：密钥错误、salt 已变化，或页面损坏/正在被写入"
        )
    iv = page[PAGE_SIZE - RESERVE_SIZE : PAGE_SIZE - RESERVE_SIZE + IV_SIZE]
    if pgno == 1:
        ct = page[SALT_SIZE : PAGE_SIZE - RESERVE_SIZE]
        pt = aes_cbc_decrypt(enc_key, iv, ct)
        result = SQLITE_HEADER + pt + b"\x00" * RESERVE_SIZE
    else:
        ct = page[: PAGE_SIZE - RESERVE_SIZE]
        pt = aes_cbc_decrypt(enc_key, iv, ct)
        result = pt + b"\x00" * RESERVE_SIZE
    return result


def _validate_decrypted_page1(page1: bytes, pgno: int = 1) -> None:
    if page1[:16] != SQLITE_HEADER:
        raise DecryptError("解密后的第 1 页不是 SQLite 数据库头（密钥或加密参数不匹配）")
    page_size = struct.unpack(">H", page1[16:18])[0]
    if page_size not in (4096, 1):  # 1 表示 65536，本工具只支持 4096
        raise DecryptError(f"不支持的 SQLite 页大小: {page_size}")
    if page_size != PAGE_SIZE:
        raise DecryptError("不支持 65536 字节页大小的数据库")


# ------------------------------------------------------------------------ WAL

def _decrypt_wal_frame(
    enc_key: bytes, mac_key: bytes, frame_data: bytes, pgno: int, salt: bytes
) -> Optional[bytes]:
    """尝试按 SQLCipher 的 WAL 帧布局解密一页；HMAC 不通过返回 None。

    普通页与主库一致：密文 4016 + IV 16 + HMAC 64。
    第 1 页在 WAL 帧里可能带 16 字节 salt 前缀（与主库 page 1 相同），
    也可能不带前缀（整页头从 0 开始加密）。两种布局都用 HMAC 严格判定。
    """
    if len(frame_data) < PAGE_SIZE:
        return None
    frame = frame_data[:PAGE_SIZE]
    expected = frame[PAGE_SIZE - HMAC_SIZE : PAGE_SIZE]

    def try_no_salt_prefix() -> Optional[bytes]:
        actual = _hmac_page(mac_key, frame[: PAGE_SIZE - HMAC_SIZE], pgno)
        if not hmac.compare_digest(actual, expected):
            return None
        iv = frame[PAGE_SIZE - RESERVE_SIZE : PAGE_SIZE - RESERVE_SIZE + IV_SIZE]
        ct = frame[: PAGE_SIZE - RESERVE_SIZE]
        try:
            pt = aes_cbc_decrypt(enc_key, iv, ct)
        except CryptoError:
            return None
        out = pt + b"\x00" * RESERVE_SIZE
        if pgno == 1 and out[:16] != SQLITE_HEADER:
            return None
        return out

    def try_salt_prefix() -> Optional[bytes]:
        if frame[:SALT_SIZE] != salt:
            return None
        actual = _hmac_page(mac_key, frame[SALT_SIZE : PAGE_SIZE - HMAC_SIZE], pgno)
        if not hmac.compare_digest(actual, expected):
            return None
        iv = frame[PAGE_SIZE - RESERVE_SIZE : PAGE_SIZE - RESERVE_SIZE + IV_SIZE]
        ct = frame[SALT_SIZE : PAGE_SIZE - RESERVE_SIZE]
        try:
            pt = aes_cbc_decrypt(enc_key, iv, ct)
        except CryptoError:
            return None
        out = SQLITE_HEADER + pt + b"\x00" * RESERVE_SIZE
        if out[:16] != SQLITE_HEADER:
            return None
        return out

    if pgno == 1:
        for fn in (try_salt_prefix, try_no_salt_prefix):
            out = fn()
            if out is not None:
                return out
        return None
    return try_no_salt_prefix()


@dataclass
class DecryptResult:
    pages: int = 0
    bytes_written: int = 0
    wal_present: bool = False
    wal_frames_scanned: int = 0
    wal_frames_valid: int = 0
    wal_frames_applied: int = 0
    wal_pages_applied: int = 0
    wal_commit_pages: int = 0
    warnings: List[str] = field(default_factory=list)


def _apply_wal(
    pages: List[bytes],
    wal_data: bytes,
    enc_key: bytes,
    mac_key: bytes,
    salt: bytes,
    result: DecryptResult,
) -> List[bytes]:
    if len(wal_data) < WAL_HEADER_SIZE + WAL_FRAME_HEADER_SIZE + PAGE_SIZE:
        return pages
    magic, _version, page_size, _ckpt, salt1, salt2, _c1, _c2 = struct.unpack(
        ">IIIIIIII", wal_data[:WAL_HEADER_SIZE]
    )
    if magic not in (WAL_MAGIC_LE, WAL_MAGIC_BE):
        result.warnings.append("WAL 文件头魔数无效，已忽略 WAL（仅使用主库）")
        return pages
    if page_size != PAGE_SIZE:
        result.warnings.append(f"WAL 页大小 {page_size} 不受支持，已忽略 WAL")
        return pages
    if salt1 == 0 and salt2 == 0:
        return pages  # 预分配的空 WAL

    frames: List[Tuple[int, bytes, int]] = []
    offset = WAL_HEADER_SIZE
    total = len(wal_data)
    while offset + WAL_FRAME_HEADER_SIZE + PAGE_SIZE <= total:
        fh = wal_data[offset : offset + WAL_FRAME_HEADER_SIZE]
        pgno, commit_size, fsalt1, fsalt2, _fc1, _fc2 = struct.unpack(">IIIIII", fh)
        if pgno == 0:
            break
        if fsalt1 != salt1 or fsalt2 != salt2:
            break  # 旧周期遗留帧或未写入区域
        frame_data = wal_data[
            offset + WAL_FRAME_HEADER_SIZE : offset + WAL_FRAME_HEADER_SIZE + PAGE_SIZE
        ]
        result.wal_frames_scanned += 1
        try:
            decrypted = _decrypt_wal_frame(enc_key, mac_key, frame_data, pgno, salt)
        except CryptoError as exc:
            result.warnings.append(f"WAL 第 {result.wal_frames_scanned} 帧解密失败: {exc}")
            break
        if decrypted is None:
            result.warnings.append(
                f"WAL 第 {result.wal_frames_scanned} 帧 HMAC 校验失败，停止读取后续帧"
            )
            break
        result.wal_frames_valid += 1
        frames.append((pgno, decrypted, commit_size))
        offset += WAL_FRAME_HEADER_SIZE + PAGE_SIZE

    if not frames:
        return pages
    last_commit_idx = -1
    commit_pages = 0
    for idx, (_pgno, _data, commit_size) in enumerate(frames):
        if commit_size > 0:
            last_commit_idx = idx
            commit_pages = commit_size
    if last_commit_idx < 0:
        result.warnings.append("WAL 中没有已提交的事务帧，已忽略 WAL")
        return pages

    out_pages = list(pages)
    for pgno, data, _commit_size in frames[: last_commit_idx + 1]:
        if pgno <= 0:
            continue
        while len(out_pages) < pgno:
            out_pages.append(b"\x00" * PAGE_SIZE)
        out_pages[pgno - 1] = data
        result.wal_pages_applied += 1
        result.wal_frames_applied += 1
    result.wal_commit_pages = commit_pages
    if commit_pages > 0:
        if len(out_pages) > commit_pages:
            out_pages = out_pages[:commit_pages]
        while len(out_pages) < commit_pages:
            out_pages.append(b"\x00" * PAGE_SIZE)
    # 页 1 必须仍然合法
    if out_pages[0][:16] != SQLITE_HEADER:
        result.warnings.append("WAL 回放后的第 1 页头部异常，已忽略 WAL")
        return pages
    return out_pages


def _atomic_write_private(out_path: Path, data: bytes) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(out_path.parent, 0o700)
    except OSError:
        pass
    tmp = out_path.with_name(out_path.name + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(str(tmp), str(out_path))
    finally:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass
    try:
        os.chmod(out_path, 0o600)
    except OSError:
        pass


def decrypt_database_with_wal(
    db_path: Path,
    out_path: Path,
    enc_key: bytes,
    wal_path: Optional[Path] = None,
) -> DecryptResult:
    """解密 SQLCipher 4 数据库并回放 ``-wal`` 中已提交的帧，写出明文 SQLite 文件。

    ``enc_key`` 是 32 字节的 post-PBKDF2 enc_key（不是 32 字节主密码）。
    输出文件权限 0600。
    """
    if len(enc_key) != KEY_SIZE:
        raise CryptoError("enc_key 必须为 32 字节")
    db_path = Path(db_path)
    out_path = Path(out_path)
    if not db_path.exists():
        raise DecryptError(f"数据库不存在: {db_path}")
    raw = db_path.read_bytes()
    if len(raw) < PAGE_SIZE:
        raise DecryptError(f"数据库文件太小: {db_path}")
    page1 = raw[:PAGE_SIZE]
    if page1[:16] == SQLITE_HEADER:
        raise DecryptError(f"数据库未加密或已是明文: {db_path}")
    salt = page1[:SALT_SIZE]
    if not verify_page1(enc_key, page1):
        raise KeyVerifyError(
            f"{db_path.name} 的 page-1 HMAC 校验失败：密钥不正确，或数据库已重建（salt 变化）"
        )
    mac_key = derive_mac_key(enc_key, salt)

    total_pages = (len(raw) + PAGE_SIZE - 1) // PAGE_SIZE
    pages: List[bytes] = []
    result = DecryptResult()
    for idx in range(total_pages):
        chunk = raw[idx * PAGE_SIZE : (idx + 1) * PAGE_SIZE]
        if len(chunk) < PAGE_SIZE:
            chunk = chunk + b"\x00" * (PAGE_SIZE - len(chunk))
        pages.append(decrypt_page(enc_key, mac_key, chunk, idx + 1))
        if idx == 0:
            _validate_decrypted_page1(pages[0], 1)

    if wal_path is None:
        wal_path = Path(str(db_path) + "-wal")
    wal_path = Path(wal_path)
    if wal_path.exists():
        try:
            wal_data = wal_path.read_bytes()
        except OSError as exc:
            result.warnings.append(f"读取 WAL 失败: {exc}")
            wal_data = b""
        if len(wal_data) > WAL_HEADER_SIZE:
            result.wal_present = True
            pages = _apply_wal(pages, wal_data, enc_key, mac_key, salt, result)

    result.pages = len(pages)
    blob = b"".join(pages)
    _atomic_write_private(out_path, blob)
    result.bytes_written = len(blob)
    return result
