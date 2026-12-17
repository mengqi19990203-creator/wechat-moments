"""macOS 密钥捕获：准备影子微信（ad-hoc 签名 + 克隆 home），用 LLDB 探针在
``CCKeyDerivationPBKDF`` 处捕获账号主口令并离线派生、校验全部 DB 密钥。

流程（与 wxkey 的公开思路一致，本文件独立实现）：
1. 退出正在运行的官方微信（结束后会重新打开）。
2. 复制 ``/Applications/WeChat.app`` 到 ``~/.local/share/wechat-moments/shadow/WeChat-shadow.app``
   并 ad-hoc 重签（不需要 sudo，也不修改官方 app）。影子目录不能放在 ``~/Library`` 下：
   macOS 会把该路径下的 CFFIXED_USER_HOME 重定向到 ``~/Library/Containers/<目录名>``，
   导致影子微信读不到克隆的账号数据。
3. 把真实容器的 Data 目录（跳过 ``Library/Caches`` 与账号下的 cache/msg/temp）
   及 Group Container 用 APFS clone 复制到影子 home（并在 home 下建立 ``Documents``
   软链接指向克隆的容器 Documents），影子微信只读写这份副本。
4. 用系统 Python + LLDB 启动影子微信，在 ``CCKeyDerivationPBKDF`` 下断点，
   捕获 256000 轮调用的 32 字节口令并离线派生所有 DB 的 enc_key，逐个做 page-1 HMAC 校验。
5. 清理影子进程/LaunchServices 记录/影子副本，把校验通过的密钥导入本地配置。
"""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import keys as keys_mod
from .errors import CaptureError
from .paths import (
    CONTAINER_BUNDLE_ID,
    GROUP_CONTAINER_NAME,
    Account,
    container_data_dir,
    data_dir,
    ensure_private_dir,
    group_container_dir,
    keys_path,
    running_wechat_pids,
    shadow_support_dir,
    wechat_app_path,
)

def _probe_script_path() -> Path:
    """定位 LLDB 探针脚本；兼容源码运行与 PyInstaller 冻结包（macOS 数据在 Resources）。"""
    candidates = [Path(__file__).resolve().with_name("pbkdf_probe.py")]
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        base = Path(meipass)
        candidates.extend([
            base / "Resources" / "wechat_moments" / "pbkdf_probe.py",
            base.parent / "Resources" / "wechat_moments" / "pbkdf_probe.py",
            base / "wechat_moments" / "pbkdf_probe.py",
        ])
    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        candidates.append(exe_dir.parent / "Resources" / "wechat_moments" / "pbkdf_probe.py")
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return candidates[0]


PROBE_SCRIPT = _probe_script_path()
PROBE_PYTHON = "/usr/bin/python3"
SYSTEM_LSAPPINFO = "/usr/bin/lsappinfo"
SYSTEM_CODESIGN = "/usr/bin/codesign"
SYSTEM_CP = "/bin/cp"
SYSTEM_PS = "/bin/ps"
SYSTEM_KILLALL = "/usr/bin/killall"
SYSTEM_OPEN = "/usr/bin/open"

_ACCOUNT_SKIP_DIRS = ("cache", "msg", "temp", "log", "logs")
_LS_ASN_RE = re.compile(r"ASN:(0x[0-9a-fA-F]+-0x[0-9a-fA-F]+)")


def _log(msg: str) -> None:
    print(msg, flush=True)


def _run(cmd: List[str], timeout: Optional[float] = None, env: Optional[Dict[str, str]] = None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout, env=env)


def _out_text(proc: subprocess.CompletedProcess) -> str:
    data = proc.stdout or b""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return str(data)


def _tail(text: str, lines: int = 20) -> str:
    parts = [ln for ln in text.strip().splitlines() if ln.strip()]
    return "\n".join(parts[-lines:])


# ------------------------------------------------------------------ shadow app

def shadow_app_path() -> Path:
    return shadow_support_dir() / "WeChat-shadow.app"


def shadow_home_path() -> Path:
    return shadow_support_dir() / "WeChat-shadow-home"


def _validate_shadow_support_dir(support: Optional[Path] = None) -> Path:
    """影子目录不能位于 ``~/Library`` 下，否则 CFFIXED_USER_HOME 会被 macOS 重定向。"""
    support = Path(support) if support is not None else shadow_support_dir()
    try:
        resolved = support.expanduser().resolve()
        library = (Path.home() / "Library").resolve()
    except OSError:
        resolved = support.expanduser()
        library = Path.home() / "Library"
    if resolved == library or library in resolved.parents:
        raise CaptureError(
            f"影子目录不能位于 ~/Library 下（macOS 会把 CFFIXED_USER_HOME 重定向到 "
            f"~/Library/Containers/<目录名>，影子微信将读不到克隆的账号数据）：{support}\n"
            f"请通过 WECHAT_MOMENTS_SHADOW_DIR 指定其他位置（默认 {data_dir() / 'shadow'}）。"
        )
    return support


def shadow_home_env(home: Path) -> List[str]:
    """影子微信的环境变量：把 HOME / CFFIXED_USER_HOME 指向克隆 home。"""
    return [f"HOME={home}", f"CFFIXED_USER_HOME={home}"]


def _is_adhoc_signed(app: Path) -> Tuple[bool, str]:
    proc = subprocess.run(
        [SYSTEM_CODESIGN, "-dv", "--verbose=4", str(app)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    raw = (proc.stderr or b"").decode("utf-8", errors="replace")
    return ("Signature=adhoc" in raw or "Signature=AdHoc" in raw), raw


def _cp_clone(src: Path, dst: Path, timeout: float = 900) -> None:
    """用 APFS clone（cp -cR）复制目录/文件，失败回退普通 cp -R。"""
    dst.parent.mkdir(parents=True, exist_ok=True)
    for flags in ("-cR", "-R"):
        if dst.exists() and flags == "-R":
            _rmtree(dst)
        proc = _run([SYSTEM_CP, flags, str(src), str(dst)], timeout=timeout)
        if proc.returncode == 0:
            return
        if flags == "-R":
            raise CaptureError(f"复制失败: {src} -> {dst}\n{_tail(_out_text(proc))}")


def _rmtree(path: Path) -> None:
    if path.is_symlink() or path.is_file():
        try:
            path.unlink()
        except OSError:
            pass
        return
    if path.is_dir():
        shutil.rmtree(path, ignore_errors=True)


def prepare_shadow_app(real_app: Optional[Path] = None, log: Callable[[str], None] = _log) -> Path:
    """复制并 ad-hoc 重签官方微信到影子目录（先写 staging 再原子改名）。"""
    real_app = real_app or wechat_app_path()
    if not Path(real_app).is_dir():
        raise CaptureError(f"未找到微信 App: {real_app}")
    _validate_shadow_support_dir()
    support = ensure_private_dir(shadow_support_dir())
    final = shadow_app_path()
    staging = support / f"WeChat-shadow.staging-{os.getpid()}"
    _rmtree(staging)
    _rmtree(final)

    log(f"复制微信到影子目录: {final}")
    try:
        _cp_clone(Path(real_app), staging)
        log("对影子微信做 ad-hoc 重签（可能需要几十秒）…")
        proc = _run([SYSTEM_CODESIGN, "--force", "--deep", "--sign", "-", str(staging)], timeout=900)
        if proc.returncode != 0:
            raise CaptureError(f"codesign 失败:\n{_tail(_out_text(proc))}")
        ok, raw = _is_adhoc_signed(staging)
        if not ok:
            raise CaptureError(f"重签后不是 ad-hoc 签名:\n{_tail(raw)}")
        os.replace(str(staging), str(final))
        return final
    except Exception:
        _rmtree(staging)
        raise


# ----------------------------------------------------------------- shadow home

def _clone_account_dir(src_acct: Path, dst_acct: Path) -> None:
    for entry in sorted(src_acct.iterdir()):
        if entry.name in _ACCOUNT_SKIP_DIRS:
            continue
        target = dst_acct / entry.name
        if entry.name == "db_storage" and entry.is_dir():
            # db_storage 下跳过 -wal/-shm？不必：完整 clone，体积不大且避免 WCDB 异常
            _cp_clone(entry, target)
        else:
            _cp_clone(entry, target)


def _clone_container_data(src_data: Path, dst_data: Path) -> None:
    dst_data.mkdir(parents=True, exist_ok=True)
    for entry in sorted(src_data.iterdir()):
        if entry.name == "Library":
            lib_dst = dst_data / "Library"
            lib_dst.mkdir(parents=True, exist_ok=True)
            for sub in sorted(entry.iterdir()):
                if sub.name == "Caches":
                    continue  # 最大且无需克隆的缓存
                _cp_clone(sub, lib_dst / sub.name)
        elif entry.name == "Documents":
            docs_dst = dst_data / "Documents"
            files_src = entry / "xwechat_files"
            if files_src.is_dir():
                files_dst = docs_dst / "xwechat_files"
                files_dst.mkdir(parents=True, exist_ok=True)
                for sub in sorted(files_src.iterdir()):
                    if sub.name == "all_users":
                        _cp_clone(sub, files_dst / sub.name)
                    elif sub.is_dir():
                        _clone_account_dir(sub, files_dst / sub.name)
                    else:
                        _cp_clone(sub, files_dst / sub.name)
            else:
                _cp_clone(entry, docs_dst)
        else:
            _cp_clone(entry, dst_data / entry.name)


def prepare_shadow_home(
    real_container: Optional[Path] = None,
    real_group: Optional[Path] = None,
    log: Callable[[str], None] = _log,
) -> Path:
    real_container = Path(real_container) if real_container else container_data_dir()
    real_group = Path(real_group) if real_group else group_container_dir()
    _validate_shadow_support_dir()
    support = ensure_private_dir(shadow_support_dir())
    home = shadow_home_path()
    _rmtree(home)
    (home / "tmp").mkdir(parents=True, exist_ok=True)

    if real_container.is_dir():
        dst = home / "Library" / "Containers" / CONTAINER_BUNDLE_ID / "Data"
        log("克隆真实容器数据到影子 home（跳过 Caches 与账号 cache/msg/temp）…")
        _clone_container_data(real_container, dst)
        docs = dst / "Documents"
        if docs.is_dir():
            # 让 HOME/Documents 与 HOME/Library/Containers/.../Data/Documents 指向同一份克隆数据。
            link = home / "Documents"
            if link.is_symlink() or link.is_file():
                link.unlink()
            elif link.is_dir():
                _rmtree(link)
            try:
                os.symlink(
                    os.path.join("Library", "Containers", CONTAINER_BUNDLE_ID, "Data", "Documents"),
                    link,
                )
            except OSError:
                pass
    if real_group.is_dir():
        dst = home / "Library" / "Group Containers" / GROUP_CONTAINER_NAME
        log("克隆 Group Container 到影子 home…")
        _clone_group(real_group, dst)
    return home


def _clone_group(src: Path, dst: Path) -> None:
    dst.mkdir(parents=True, exist_ok=True)
    for entry in sorted(src.iterdir()):
        if entry.name in ("Caches", ".com.apple.containermanagerd.metadata.plist"):
            continue
        _cp_clone(entry, dst / entry.name)


# -------------------------------------------------------------- process mgmt

def _pids_under_app(app: Path) -> List[int]:
    app_str = str(app).rstrip("/")
    prefix = app_str + "/"
    pids: List[int] = []
    try:
        proc = subprocess.run(
            [SYSTEM_PS, "-axo", "pid=,comm="], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
        )
    except OSError:
        return pids
    for line in _out_text(proc).splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) != 2:
            continue
        try:
            pid = int(parts[0])
        except ValueError:
            continue
        comm = parts[1].strip()
        if comm == app_str or comm.startswith(prefix):
            if pid != os.getpid():
                pids.append(pid)
    return pids


def _kill_pids(pids: List[int], sig: int) -> None:
    for pid in pids:
        try:
            os.kill(pid, sig)
        except OSError:
            pass


def kill_shadow_processes(app: Optional[Path] = None) -> None:
    app = app or shadow_app_path()
    pids = _pids_under_app(app)
    if pids:
        _kill_pids(pids, signal.SIGTERM)
        time.sleep(1.0)
        _kill_pids(pids, signal.SIGKILL)


def clear_stale_launch_services(app: Optional[Path] = None) -> None:
    """清除影子微信留下的 LaunchServices 记录（否则真实微信会以为已有实例）。"""
    app = app or shadow_app_path()
    try:
        proc = subprocess.run(
            [SYSTEM_LSAPPINFO, "find", f"bundlepath={app}"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return
    out = _out_text(proc)
    for m in _LS_ASN_RE.finditer(out):
        asn = f"ASN:{m.group(1)}:"
        try:
            subprocess.run(
                [SYSTEM_LSAPPINFO, "quit", "-asn", asn, "-exitstatus", "0"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=30,
            )
        except (OSError, subprocess.SubprocessError):
            pass


def _quit_wechat(real_app: Path, log: Callable[[str], None] = _log) -> bool:
    """退出正在运行的微信；返回它之前是否在运行。"""
    pids = running_wechat_pids(real_app)
    if not pids:
        return False
    log("正在退出官方微信（结束后会自动重新打开）…")
    try:
        subprocess.run([SYSTEM_KILLALL, "WeChat"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
    except (OSError, subprocess.SubprocessError):
        pass
    deadline = time.time() + 10
    while time.time() < deadline:
        if not running_wechat_pids(real_app):
            return True
        time.sleep(0.5)
    for pid in running_wechat_pids(real_app):
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
    time.sleep(2)
    for pid in running_wechat_pids(real_app):
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    time.sleep(1)
    return True


def _reopen_wechat(real_app: Path) -> None:
    try:
        subprocess.run([SYSTEM_OPEN, str(real_app)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
    except (OSError, subprocess.SubprocessError):
        pass


def _find_lldb() -> str:
    for cand in (shutil.which("lldb"), "/usr/bin/lldb", "/opt/homebrew/opt/llvm/bin/lldb"):
        if cand and Path(cand).exists():
            return cand
    raise CaptureError("未找到 lldb；请安装 Xcode Command Line Tools（xcode-select --install）")


def _lldb_pythonpath(lldb_bin: str) -> str:
    try:
        proc = _run([lldb_bin, "-P"], timeout=60)
    except (OSError, subprocess.SubprocessError) as exc:
        raise CaptureError(f"执行 lldb -P 失败: {exc}") from exc
    path = _out_text(proc).strip().splitlines()
    if proc.returncode != 0 or not path:
        raise CaptureError(f"lldb -P 失败:\n{_tail(_out_text(proc))}")
    return path[-1].strip()


def _check_probe_python(pythonpath: str) -> None:
    if not Path(PROBE_PYTHON).exists():
        raise CaptureError(f"未找到 {PROBE_PYTHON}")
    env = dict(os.environ)
    env["PYTHONPATH"] = pythonpath
    try:
        proc = _run([PROBE_PYTHON, "-c", "import lldb; print(lldb.__name__)"], timeout=60, env=env)
    except (OSError, subprocess.SubprocessError) as exc:
        raise CaptureError(f"检查 {PROBE_PYTHON} 的 lldb 模块失败: {exc}") from exc
    if proc.returncode != 0:
        raise CaptureError(
            f"{PROBE_PYTHON} 无法导入 lldb（PYTHONPATH={pythonpath}）:\n{_tail(_out_text(proc))}\n"
            "请确认已安装 Xcode / Command Line Tools。"
        )


# --------------------------------------------------------------------- probe

@dataclass
class ProbeOutcome:
    returncode: int
    stdout: str
    stderr: str
    result: Optional[Dict[str, Any]] = None


def run_probe(
    exe: Path,
    account_root: Path,
    out_path: Path,
    child_home: Path,
    timeout: float,
    log: Callable[[str], None] = _log,
) -> ProbeOutcome:
    lldb_bin = _find_lldb()
    pythonpath = _lldb_pythonpath(lldb_bin)
    _check_probe_python(pythonpath)
    env = dict(os.environ)
    env["PYTHONPATH"] = pythonpath
    cmd = [
        PROBE_PYTHON,
        str(PROBE_SCRIPT),
        "--exe",
        str(exe),
        "--root",
        str(account_root),
        "--out",
        str(out_path),
        "--timeout",
        str(int(timeout)),
        "--child-home",
        str(child_home),
    ]
    log("启动 LLDB 探针（等待 PBKDF 调用；影子微信需要已登录）…")
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    try:
        stdout_b, stderr_b = proc.communicate(timeout=timeout + 90)
    except subprocess.TimeoutExpired:
        proc.kill()
        try:
            stdout_b, stderr_b = proc.communicate(timeout=10)
        except Exception:
            stdout_b, stderr_b = b"", b""
        raise CaptureError("LLDB 探针超时未退出，已强制结束。请确认电脑未休眠并重试。")
    out_text = (stdout_b or b"").decode("utf-8", errors="replace")
    err_text = (stderr_b or b"").decode("utf-8", errors="replace")
    for line in err_text.splitlines():
        if line.startswith("[probe]"):
            log("  " + line)
    result = None
    if out_path.exists():
        try:
            result = json.loads(out_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            result = None
    return ProbeOutcome(returncode=proc.returncode, stdout=out_text, stderr=err_text, result=result)


def diagnose_probe_failure(result: Optional[Dict[str, Any]], timeout: float) -> str:
    if not result:
        return (
            "探针没有产出结果。常见原因：Xcode 命令行工具不完整、LLDB 无法启动程序，"
            "或影子微信启动即崩溃。"
        )
    c = result.get("counters") or {}
    hits = c.get("hits", 0)
    kdf_hits = c.get("kdf_256k_salt_hits", 0)
    mac_hits = c.get("mac_kdf_salt_hits", 0)
    base = (
        f"诊断: 本地加密 DB {result.get('db_count', 0)} 个 / 唯一 salt {result.get('unique_salts', 0)} 个，"
        f"断点命中 {c.get('stops', 0)} 次，PBKDF 调用 {hits} 次，匹配 salt 的 256000 轮调用 {kdf_hits} 次，"
        f"匹配 MAC salt 的 2 轮调用 {mac_hits} 次。"
    )
    if hits == 0:
        return (
            base
            + "\n影子微信没有进行数据库解密，通常是因为停在登录界面：请在弹出的影子微信窗口点击「进入微信」"
            "（或扫码）并在手机上确认登录，等待进入主界面后再让探针继续；"
            f"如机器较慢可增大 --timeout（当前 {int(timeout)} 秒）。"
        )
    if kdf_hits == 0 and mac_hits == 0:
        return (
            base
            + "\nPBKDF 被调用过，但 salt 与当前账号目录不匹配：可能选错了账号目录，请用 --account 指定正确的账号。"
        )
    return (
        base
        + "\nPBKDF 调用与 salt 匹配，但没有派生密钥通过 page-1 HMAC 校验："
        "该微信版本可能改了密钥派生方式，或数据库正在被写入。"
    )


# ------------------------------------------------------------------- capture

@dataclass
class CaptureResult:
    keys_found: int = 0
    keys_verified: int = 0
    db_total: int = 0
    probe_result: Optional[Dict[str, Any]] = None
    message: str = ""
    warnings: List[str] = field(default_factory=list)


def _confirm(prompt: str) -> bool:
    try:
        ans = input(prompt + " [y/N] ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    return ans in ("y", "yes", "是")


def capture_keys(
    account: Account,
    timeout: float = 300,
    keep_shadow: bool = False,
    assume_yes: bool = False,
    config_path: Optional[Path] = None,
    log: Callable[[str], None] = _log,
) -> CaptureResult:
    if sys.platform != "darwin":
        raise CaptureError("capture 仅支持 macOS（微信 Mac 4.x）")
    # 在退出官方微信之前先校验影子目录，避免路径不合法时白白打断微信。
    _validate_shadow_support_dir()
    real_app = wechat_app_path()
    if not real_app.is_dir():
        raise CaptureError(f"未找到微信 App: {real_app}")
    if not account.sns_db.exists():
        raise CaptureError(f"账号目录下未找到 sns.db: {account.sns_db}")
    if not assume_yes:
        log("")
        log("即将执行以下操作：")
        log("  1. 退出正在运行的微信（完成后会重新打开）；")
        log(f"  2. 把 {real_app} 复制到影子目录并 ad-hoc 重签（不修改官方 App，不需要管理员密码）；")
        log(f"  3. 克隆账号数据副本（不含 msg/cache）到影子 home，影子微信只读写这份副本；")
        log("  4. 启动影子微信，请在弹出的窗口点击「进入微信」并在手机上确认登录；")
        log("  5. 探针捕获密钥后自动关闭影子微信、清理副本并重新打开原微信。")
        log("")
        if not _confirm("确认继续？"):
            raise CaptureError("用户取消。")

    real_group = group_container_dir()
    support = ensure_private_dir(shadow_support_dir())
    probe_out = support / "keys_probe.json"
    # 安全确认：清理任何旧结果，避免二次导入过期密钥
    try:
        if probe_out.exists():
            probe_out.unlink()
    except OSError:
        pass

    was_running = False
    shadow_app: Optional[Path] = None
    shadow_home: Optional[Path] = None
    result = CaptureResult()
    try:
        was_running = _quit_wechat(real_app, log)

        shadow_app = prepare_shadow_app(real_app, log)
        shadow_home = prepare_shadow_home(container_data_dir(), real_group, log)
        exe = shadow_app / "Contents" / "MacOS" / "WeChat"
        if not exe.exists():
            # 兜底：读取 Info.plist 的 CFBundleExecutable
            plist_exe = shadow_app / "Contents" / "MacOS" / "WeChat"
            if not plist_exe.exists():
                candidates = sorted((shadow_app / "Contents" / "MacOS").glob("*"))
                if candidates:
                    exe = candidates[0]
                else:
                    raise CaptureError("影子微信缺少可执行文件")

        log("")
        log(">>> 如果弹出影子微信的登录窗口，请点击「进入微信」并在手机上确认登录。")
        log(f">>> 最长等待 {int(timeout)} 秒；探针拿到密钥后会自动结束。")
        log("")
        outcome = run_probe(exe, account.root, probe_out, shadow_home, timeout, log)
        result.probe_result = outcome.result
        if not outcome.result:
            raise CaptureError(diagnose_probe_failure(None, timeout))

        results = outcome.result.get("results") or []
        result.keys_found = len(results)
        if not results:
            raise CaptureError(diagnose_probe_failure(outcome.result, timeout))

        # 影子已结束（探针自行 Kill）；立即清理并恢复原微信，再导入
        try:
            kill_shadow_processes(shadow_app)
            clear_stale_launch_services(shadow_app)
        except Exception:
            pass
        if was_running:
            _reopen_wechat(real_app)

        log("")
        log(f"探针捕获到 {len(results)} 个数据库密钥，正在校验并导入配置…")
        stats = keys_mod.import_keys(account, keys_file=probe_out, config_path=config_path)
        result.keys_verified = stats.verified
        result.db_total = stats.total
        result.message = (
            f"已导入并校验 {stats.verified}/{stats.total} 个数据库密钥 -> {config_path or keys_path()}"
        )
        if not stats.image_key:
            result.warnings.append(
                "尚未导入图片解密密钥（image_key）；朋友圈图片若为 V2 加密格式将无法解密。"
                "如本机装过 wxkey，可执行: wechat-moments import-keys --keys-file ~/.config/wxcli/config.json"
            )
        return result
    finally:
        try:
            kill_shadow_processes(shadow_app or shadow_app_path())
        except Exception:
            pass
        try:
            clear_stale_launch_services(shadow_app or shadow_app_path())
        except Exception:
            pass
        if not keep_shadow:
            _rmtree(shadow_home_path())
            _rmtree(shadow_app_path())
        try:
            if probe_out.exists():
                probe_out.unlink()
        except OSError:
            pass
        if was_running:
            _reopen_wechat(real_app)
