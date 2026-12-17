"""发现微信 macOS 4.x 的 App、容器、账号目录、缓存目录与本地配置路径。"""

from __future__ import annotations

import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, List, Optional, Set

from .errors import AccountNotFoundError

APP_DEFAULT = Path("/Applications/WeChat.app")
CONTAINER_BUNDLE_ID = "com.tencent.xinWeChat"
GROUP_CONTAINER_NAME = "5A4RE8SF68.com.tencent.xinWeChat"

_ACCOUNT_DIR_RE = re.compile(r"^(wxid_[A-Za-z0-9]+)_[0-9a-fA-F]{4}$")
_WXID_RE = re.compile(r"^wxid_[A-Za-z0-9]+$")


def is_windows() -> bool:
    return sys.platform.startswith("win")


def wechat_app_path() -> Path:
    override = os.environ.get("WECHAT_MOMENTS_WECHAT_APP")
    if override:
        return Path(override).expanduser()
    if is_windows():
        program_files = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
        program_files_x86 = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
        candidates = [
            program_files / "Tencent" / "Weixin" / "Weixin.exe",
            program_files / "Tencent" / "WeChat" / "WeChat.exe",
            program_files_x86 / "Tencent" / "Weixin" / "Weixin.exe",
            program_files_x86 / "Tencent" / "WeChat" / "WeChat.exe",
        ]
        for cand in candidates:
            if cand.exists():
                return cand
        return candidates[0]
    return APP_DEFAULT


def container_data_dir() -> Path:
    override = os.environ.get("WECHAT_MOMENTS_CONTAINER")
    if override:
        return Path(override).expanduser()
    if is_windows():
        # Windows 微信 4.x 默认数据目录是 %USERPROFILE%\Documents\xwechat_files；
        # 复用默认查找逻辑（container / "Documents" / "xwechat_files"）。
        return Path.home()
    return Path.home() / "Library" / "Containers" / CONTAINER_BUNDLE_ID / "Data"


def wechat_files_dir(container: Optional[Path] = None) -> Path:
    """``xwechat_files`` 根目录（含各账号目录与 all_users）。

    环境变量 ``WECHAT_MOMENTS_XWECHAT_FILES`` 可直接指向该目录（适用于
    Windows 微信自定义了文件保存位置的情况）。
    """
    override = os.environ.get("WECHAT_MOMENTS_XWECHAT_FILES")
    if container is None and override:
        return Path(override).expanduser()
    base = container or container_data_dir()
    return base / "Documents" / "xwechat_files"


def group_container_dir() -> Path:
    override = os.environ.get("WECHAT_MOMENTS_GROUP_CONTAINER")
    if override:
        return Path(override).expanduser()
    return Path.home() / "Library" / "Group Containers" / GROUP_CONTAINER_NAME


def config_dir() -> Path:
    override = os.environ.get("WECHAT_MOMENTS_CONFIG_DIR")
    if override:
        return Path(override).expanduser()
    if is_windows():
        appdata = os.environ.get("APPDATA")
        base = Path(appdata) if appdata else Path.home() / "AppData" / "Roaming"
        return base / "wechat-moments"
    return Path.home() / ".config" / "wechat-moments"


def data_dir() -> Path:
    override = os.environ.get("WECHAT_MOMENTS_DATA_DIR")
    if override:
        return Path(override).expanduser()
    if is_windows():
        local = os.environ.get("LOCALAPPDATA")
        base = Path(local) if local else Path.home() / "AppData" / "Local"
        return base / "wechat-moments"
    return Path.home() / ".local" / "share" / "wechat-moments"


def keys_path() -> Path:
    return config_dir() / "keys.json"


def decrypted_db_dir(wxid: str) -> Path:
    return data_dir() / "decrypted" / wxid


def shadow_support_dir() -> Path:
    override = os.environ.get("WECHAT_MOMENTS_SHADOW_DIR")
    if override:
        return Path(override).expanduser()
    # 不能放在 ~/Library 下（尤其是 Application Support）：影子微信以
    # CFFIXED_USER_HOME 指向该目录时，macOS 会把 home 重定向到
    # ~/Library/Containers/<目录名>/...，导致读不到克隆出来的账号数据。
    return data_dir() / "shadow"


@dataclass
class Account:
    root: Path
    wxid: str
    container: Optional[Path] = None

    @property
    def name(self) -> str:
        return self.root.name

    @property
    def sns_db(self) -> Path:
        return self.root / "db_storage" / "sns" / "sns.db"

    @property
    def contact_db(self) -> Path:
        return self.root / "db_storage" / "contact" / "contact.db"

    @property
    def db_storage(self) -> Path:
        return self.root / "db_storage"

    @property
    def cache_dir(self) -> Path:
        return self.root / "cache"


def _wxid_from_dir_name(name: str) -> str:
    m = _ACCOUNT_DIR_RE.match(name)
    if m:
        return m.group(1)
    if _WXID_RE.match(name):
        return name
    # 兜底：去掉末尾 _xxxx 后缀
    base = re.sub(r"_[0-9a-fA-F]{4}$", "", name)
    return base or name


def login_wxids(container: Optional[Path] = None) -> Set[str]:
    """``Documents/xwechat_files/all_users/login/<wxid>`` 目录名。"""
    out: Set[str] = set()
    login_dir = wechat_files_dir(container) / "all_users" / "login"
    try:
        for entry in login_dir.iterdir():
            if entry.is_dir() and _WXID_RE.match(entry.name):
                out.add(entry.name)
    except OSError:
        pass
    return out


def account_from_root(root: Path, container: Optional[Path] = None) -> Account:
    root = Path(root)
    wxid = _wxid_from_dir_name(root.name)
    if container is not None:
        logins = login_wxids(container)
        if logins and wxid not in logins:
            # 目录名是 wxid_xxx_abcd；若 login 里有前缀匹配则采用
            for cand in logins:
                if root.name.startswith(cand + "_"):
                    wxid = cand
                    break
    return Account(root=root, wxid=wxid, container=container)


def _discover_accounts_in_base(base: Path, container: Optional[Path]) -> List[Account]:
    accounts: List[Account] = []
    if not base.is_dir():
        return accounts
    logins: Set[str] = set()
    login_dir = base / "all_users" / "login"
    try:
        for entry in login_dir.iterdir():
            if entry.is_dir() and _WXID_RE.match(entry.name):
                logins.add(entry.name)
    except OSError:
        pass
    try:
        entries = sorted(base.iterdir(), key=lambda p: p.name)
    except OSError:
        return accounts
    for entry in entries:
        if not entry.is_dir():
            continue
        if entry.name in ("all_users", "Backup"):
            continue
        if not (entry / "db_storage").is_dir():
            continue
        wxid = _wxid_from_dir_name(entry.name)
        if logins and wxid not in logins:
            for cand in logins:
                if entry.name.startswith(cand + "_"):
                    wxid = cand
                    break
        if (entry / "db_storage" / "sns" / "sns.db").exists() or not logins or wxid in logins:
            accounts.append(Account(root=entry, wxid=wxid, container=container))
    return accounts


def discover_accounts(container: Optional[Path] = None) -> List[Account]:
    """扫描 ``Documents/xwechat_files/*`` 下所有含 sns.db 的账号目录。"""
    if container is None:
        # 未显式指定容器时允许 WECHAT_MOMENTS_XWECHAT_FILES 覆盖默认位置
        base = wechat_files_dir()
        container = container_data_dir()
    else:
        base = wechat_files_dir(container)
    return _discover_accounts_in_base(base, container)


def resolve_account(account_arg: Optional[str] = None, container: Optional[Path] = None) -> Account:
    """根据 ``--account``（路径 / wxid / wxid 前缀）或自动发现定位账号。"""
    container_arg = container
    container = container or container_data_dir()
    if account_arg:
        p = Path(account_arg).expanduser()
        if p.is_dir():
            # 可能是账号根目录，也可能是 xwechat_files 目录
            if (p / "db_storage").is_dir():
                return account_from_root(p, container)
            if (p / "Documents" / "xwechat_files").is_dir():
                accounts = discover_accounts(p)
                if len(accounts) == 1:
                    return accounts[0]
                raise AccountNotFoundError(
                    f"在 {p} 下找到 {len(accounts)} 个账号，请用 --account <wxid> 指定"
                )
            if (p / "all_users").is_dir():
                accounts = _discover_accounts_in_base(p, p)
                if len(accounts) == 1:
                    return accounts[0]
                raise AccountNotFoundError(
                    f"在 {p} 下找到 {len(accounts)} 个账号，请用 --account <wxid> 指定"
                )
            # 若是某个账号目录的子路径，向上找 db_storage
            for cand in [p] + list(p.parents)[:4]:
                if (cand / "db_storage").is_dir():
                    return account_from_root(cand, container)
            raise AccountNotFoundError(f"--account 指向的目录不包含 db_storage: {p}")

        accounts = discover_accounts(container_arg)
        matches = [a for a in accounts if a.wxid == account_arg or a.name == account_arg or a.wxid.startswith(account_arg)]
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            names = ", ".join(a.wxid for a in matches)
            raise AccountNotFoundError(f"--account {account_arg!r} 匹配到多个账号: {names}")
        raise AccountNotFoundError(f"未找到账号 {account_arg!r}（容器: {container}）")

    accounts = discover_accounts(container_arg)
    if not accounts:
        raise AccountNotFoundError(
            f"未找到微信账号数据目录。\n"
            f"  查找位置: {wechat_files_dir(container_arg)}\n"
            f"  请确认已安装并登录过桌面版微信 4.x；或用 --account 指定账号目录。"
        )
    if len(accounts) == 1:
        return accounts[0]
    names = ", ".join(a.wxid for a in accounts)
    raise AccountNotFoundError(f"发现多个微信账号: {names}；请用 --account <wxid> 指定要扫描的账号")


def sns_cache_roots(account: Account) -> List[Path]:
    """返回账号 cache 下所有 ``YYYY-MM/Sns``（或旧布局 ``cache/Sns``）目录。"""
    roots: List[Path] = []
    cache = account.cache_dir
    try:
        for month in cache.iterdir():
            sns = month / "Sns"
            if sns.is_dir():
                roots.append(sns)
            elif month.name == "Sns":
                roots.append(month)
    except OSError:
        pass
    return sorted(set(roots))


def sns_cache_image_files(account: Account) -> List[Path]:
    files: List[Path] = []
    for sns in sns_cache_roots(account):
        img = sns / "Img"
        if not img.is_dir():
            continue
        for dirpath, _dirnames, names in os.walk(img):
            for name in names:
                p = Path(dirpath) / name
                if p.is_file():
                    files.append(p)
    return sorted(files)


def sns_cache_video_files(account: Account) -> List[Path]:
    files: List[Path] = []
    for sns in sns_cache_roots(account):
        vid = sns / "Video"
        if not vid.is_dir():
            continue
        for dirpath, _dirnames, names in os.walk(vid):
            for name in names:
                p = Path(dirpath) / name
                if p.is_file():
                    files.append(p)
    return sorted(files)


def ensure_private_dir(path: Path) -> Path:
    """创建 0700 目录（已存在则收紧权限）。"""
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    return path


def _windows_process_pids(names: Set[str]) -> List[int]:
    import csv
    import io
    import subprocess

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
    for row in csv.reader(io.StringIO(proc.stdout)):
        if len(row) < 2:
            continue
        if row[0].strip().lower() in names:
            try:
                pid = int(row[1].strip())
            except ValueError:
                continue
            if pid != os.getpid():
                pids.append(pid)
    return pids


def running_wechat_pids(app_path: Optional[Path] = None) -> List[int]:
    """返回正在运行的官方微信主进程 PID（macOS 按可执行路径前缀，Windows 按进程名）。"""
    if is_windows():
        return _windows_process_pids({"weixin.exe", "wechat.exe"})
    app = str(app_path or wechat_app_path())
    prefix = app.rstrip("/") + "/"
    pids: List[int] = []
    try:
        out = os.popen("/bin/ps -axo pid=,comm=").read()
    except OSError:
        return pids
    for line in out.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) != 2:
            continue
        try:
            pid = int(parts[0])
        except ValueError:
            continue
        if parts[1].startswith(prefix) and pid != os.getpid():
            pids.append(pid)
    return pids
