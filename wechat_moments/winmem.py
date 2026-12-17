"""Windows 微信 4.x 内存扫描提取数据库密钥（纯 ctypes，尽力而为）。

思路（与公开实现一致）：WCDB 会把每个数据库的 raw key 以
``x'<64位hex enc_key><32位hex salt>'`` 的形式缓存在微信进程内存里。
本模块只读扫描 ``Weixin.exe``（兼容 ``WeChat.exe``）的可读内存，
提取候选密钥并用各数据库第 1 页的 HMAC-SHA512 校验，校验通过后写入
``keys.json``。不打印、不记录任何密钥内容。

注意：该路径与 macOS 的 LLDB 探针不同，需要在 Windows 实机上验证；
若微信版本改变了内存格式，可能提取不到密钥，此时仍可用 ``import-keys``
导入已有密钥文件。
"""

from __future__ import annotations

import csv
import ctypes
import io
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Set, Tuple

from . import crypto, keys as keys_mod, paths
from .errors import CaptureError

# ``x'<96 hex>'`` = 32 字节 enc_key + 16 字节 salt；``x'<64 hex>'`` = 仅 enc_key。
_KEY_RE = re.compile(rb"x'([0-9a-fA-F]{96}|[0-9a-fA-F]{64})'")

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
MEM_COMMIT = 0x1000
PAGE_GUARD = 0x100
PAGE_NOACCESS = 0x01
_READABLE_PROTECT = {0x02, 0x04, 0x08, 0x20, 0x40, 0x80}
CHUNK_SIZE = 8 * 1024 * 1024
OVERLAP = 256
MAX_RAW_CANDIDATES_CHECK = 4096


@dataclass
class CandidateKeys:
    by_salt: Dict[str, bytes] = field(default_factory=dict)
    raw_keys: Set[bytes] = field(default_factory=set)

    def merge(self, other: "CandidateKeys") -> None:
        self.by_salt.update(other.by_salt)
        self.raw_keys.update(other.raw_keys)


def parse_key_candidates(data: bytes) -> CandidateKeys:
    """从一段内存字节中提取 ``x'...'`` 形式的候选密钥（纯函数，可单测）。"""
    out = CandidateKeys()
    for m in _KEY_RE.finditer(data):
        text = m.group(1).decode("ascii").lower()
        if len(text) == 96:
            out.by_salt[text[64:]] = bytes.fromhex(text[:64])
        else:
            out.raw_keys.add(bytes.fromhex(text))
    return out


def find_wechat_pids() -> List[int]:
    """通过 ``tasklist`` 查找正在运行的 Windows 微信进程。"""
    pids: List[int] = []
    try:
        proc = subprocess.run(
            ["tasklist", "/FO", "CSV", "/NH"],
            capture_output=True,
            text=True,
            timeout=15,
        )
    except (OSError, subprocess.SubprocessError):
        return pids
    for row in csv.reader(io.StringIO(proc.stdout or "")):
        if len(row) < 2:
            continue
        if row[0].strip().lower() in ("weixin.exe", "wechat.exe"):
            try:
                pids.append(int(row[1].strip()))
            except ValueError:
                continue
    return pids


class _MemoryBasicInformation(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", ctypes.c_uint32),
        ("RegionSize", ctypes.c_size_t),
        ("State", ctypes.c_uint32),
        ("Protect", ctypes.c_uint32),
        ("Type", ctypes.c_uint32),
    ]


def _kernel32():
    if not sys.platform.startswith("win"):
        raise CaptureError("内存扫描仅支持 Windows")
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
    k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    k32.OpenProcess.restype = ctypes.c_void_p
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    k32.CloseHandle.restype = ctypes.c_int
    k32.VirtualQueryEx.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p,
        ctypes.POINTER(_MemoryBasicInformation), ctypes.c_size_t,
    ]
    k32.VirtualQueryEx.restype = ctypes.c_size_t
    k32.ReadProcessMemory.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
        ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t),
    ]
    k32.ReadProcessMemory.restype = ctypes.c_int
    return k32


def _is_readable(mbi: _MemoryBasicInformation) -> bool:
    if mbi.State != MEM_COMMIT:
        return False
    protect = mbi.Protect or 0
    if protect & PAGE_GUARD or protect & PAGE_NOACCESS:
        return False
    return (protect & 0xFF) in _READABLE_PROTECT


def scan_process(
    pid: int,
    progress: Optional[Callable[[int, int], None]] = None,
    stop_salts: Optional[Set[str]] = None,
) -> CandidateKeys:
    """只读扫描指定进程的所有可读已提交内存区域，提取候选密钥。"""
    k32 = _kernel32()
    handle = k32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid)
    if not handle:
        err = ctypes.get_last_error()
        raise CaptureError(
            f"无法读取微信进程内存 (pid={pid}, error={err})：请以管理员身份运行本程序后重试。"
        )
    result = CandidateKeys()
    try:
        address = 0
        mbi = _MemoryBasicInformation()
        mbi_size = ctypes.sizeof(mbi)
        limit = (1 << 47) if ctypes.sizeof(ctypes.c_void_p) == 8 else (1 << 31)
        scanned = 0
        buf = ctypes.create_string_buffer(CHUNK_SIZE)
        while address < limit:
            got = k32.VirtualQueryEx(handle, ctypes.c_void_p(address), ctypes.byref(mbi), mbi_size)
            if not got:
                break
            base = mbi.BaseAddress or 0
            size = mbi.RegionSize or 0
            if size == 0:
                break
            if _is_readable(mbi):
                offset = 0
                carry = b""
                while offset < size:
                    want = min(CHUNK_SIZE, size - offset)
                    if want <= 0:
                        break
                    read = ctypes.c_size_t(0)
                    ok = k32.ReadProcessMemory(
                        handle,
                        ctypes.c_void_p(base + offset),
                        ctypes.cast(buf, ctypes.c_void_p),
                        want,
                        ctypes.byref(read),
                    )
                    if not ok or read.value == 0:
                        break
                    chunk = buf.raw[: read.value]
                    result.merge(parse_key_candidates(carry + chunk))
                    carry = chunk[-OVERLAP:] if len(chunk) >= OVERLAP else (carry + chunk)[-OVERLAP:]
                    scanned += read.value
                    if progress is not None:
                        progress(scanned, len(result.by_salt) + len(result.raw_keys))
                    if stop_salts and stop_salts.issubset(result.by_salt):
                        return result
                    if read.value < want:
                        break
                    offset += max(1, read.value - OVERLAP)
            next_addr = base + size
            if next_addr <= address:
                break
            address = next_addr
    finally:
        k32.CloseHandle(handle)
    return result


def verify_candidates(
    account: paths.Account, candidates: CandidateKeys
) -> Dict[str, Tuple[str, bytes]]:
    """用各数据库 page-1 HMAC 校验候选密钥，返回 {rel: (salt_hex, enc_key)}。"""
    verified: Dict[str, Tuple[str, bytes]] = {}
    raw_list = list(candidates.raw_keys)
    if len(raw_list) > MAX_RAW_CANDIDATES_CHECK:
        raw_list = raw_list[:MAX_RAW_CANDIDATES_CHECK]
    for db in keys_mod.list_db_files(account):
        salt = db.salt_hex.lower()
        key = candidates.by_salt.get(salt)
        if key is not None:
            if keys_mod.verify_db_key(db, key):
                verified[db.rel] = (db.salt_hex, key)
            continue
        if not raw_list:
            continue
        try:
            with open(db.path, "rb") as fh:
                page1 = fh.read(crypto.PAGE_SIZE)
        except OSError:
            continue
        for cand in raw_list:
            if crypto.verify_page1(cand, page1):
                verified[db.rel] = (db.salt_hex, cand)
                break
    return verified


def extract_and_save_keys(
    account: paths.Account,
    log: Optional[Callable[[str], None]] = None,
    pids: Optional[Iterable[int]] = None,
) -> Dict[str, object]:
    """扫描微信进程内存 → 校验 → 合并写入 keys.json（不返回/打印密钥）。"""
    def emit(msg: str) -> None:
        if log is not None:
            log(msg)

    if not sys.platform.startswith("win"):
        raise CaptureError("内存扫描仅支持 Windows")
    pid_list = list(pids) if pids is not None else find_wechat_pids()
    if not pid_list:
        raise CaptureError(
            "未检测到正在运行的微信进程（Weixin.exe / WeChat.exe）。"
            "请先打开 Windows 版微信并扫码登录，保持微信运行后重试。"
        )
    dbs = keys_mod.list_db_files(account)
    if not dbs:
        raise CaptureError(f"账号目录下没有找到数据库: {account.db_storage}")
    stop_salts = {db.salt_hex.lower() for db in dbs}

    combined = CandidateKeys()
    for pid in pid_list:
        emit(f"正在扫描微信进程内存 (pid={pid})…")
        last_report = [0]

        def progress(scanned: int, found: int) -> None:
            mb = scanned // (1024 * 1024)
            if mb - last_report[0] >= 256:
                last_report[0] = mb
                emit(f"  已扫描 {mb} MB，候选密钥 {found} 个")

        try:
            cand = scan_process(pid, progress=progress, stop_salts=stop_salts)
        except CaptureError as exc:
            emit(f"  pid={pid} 扫描失败: {exc}")
            continue
        combined.merge(cand)
        emit(f"  pid={pid} 扫描完成：候选密钥 {len(cand.by_salt) + len(cand.raw_keys)} 个")
        if stop_salts.issubset(combined.by_salt):
            break

    if not combined.by_salt and not combined.raw_keys:
        raise CaptureError(
            "未在微信进程内存中找到数据库密钥（可能微信未完全登录，或版本内存格式不同）。"
            "请在微信中打开一次朋友圈后重试，或使用「导入已有密钥」功能。"
        )
    emit("正在校验候选密钥…")
    verified = verify_candidates(account, combined)
    if not verified:
        raise CaptureError(
            "扫描到了候选密钥但没有任何数据库通过校验：可能微信刚升级/重建了数据库，"
            "请重启微信后重试，或使用「导入已有密钥」。"
        )
    cfg = keys_mod.load_config()
    keys_mod.update_config_with_keys(cfg, account, verified)
    keys_mod.save_config(cfg)
    emit(f"已校验并保存 {len(verified)}/{len(dbs)} 个数据库密钥。")
    return {
        "verified": len(verified),
        "total": len(dbs),
        "databases": sorted(verified.keys()),
    }
