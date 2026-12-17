"""命令行入口：doctor / import-keys / capture / scan。"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import plistlib
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __version__, capture as capture_mod, crypto, export as export_mod, keys as keys_mod
from . import media as media_mod, paths, sns
from .errors import (
    AccountNotFoundError,
    CaptureError,
    ConfigError,
    CryptoError,
    DecryptError,
    KeyMissingError,
    KeyVerifyError,
    ScanError,
    WeChatMomentsError,
)


def _print(msg: str = "") -> None:
    print(msg, flush=True)


def _wechat_version(app: Path) -> str:
    try:
        with open(app / "Contents" / "Info.plist", "rb") as fh:
            info = plistlib.load(fh)
        return f"{info.get('CFBundleShortVersionString', '?')} ({info.get('CFBundleVersion', '?')})"
    except Exception:
        return "未知"


def _get_db_file(account: paths.Account, query: str) -> Optional[keys_mod.DbFile]:
    return keys_mod.find_db_file(account, query)


# ------------------------------------------------------------------- doctor

def cmd_doctor(args: argparse.Namespace) -> int:
    app = paths.wechat_app_path()
    container = paths.container_data_dir()
    cfg = keys_mod.load_config()
    result: Dict[str, Any] = {
        "version": __version__,
        "platform": sys.platform,
        "wechat_app": str(app),
        "wechat_app_exists": app.is_dir(),
        "wechat_version": _wechat_version(app) if app.is_dir() else None,
        "container": str(container),
        "zstd": sns.zstd_available(),
        "config_path": str(paths.keys_path()),
        "config_exists": paths.keys_path().exists(),
        "config_wxid": cfg.get("wxid"),
        "config_keys": len(cfg.get("keys") or {}),
        "image_key": bool(keys_mod.image_key_bytes(cfg)),
        "accounts": [],
        "ok": False,
    }
    accounts: List[paths.Account] = []
    try:
        if args.account:
            accounts = [paths.resolve_account(args.account, container)]
        else:
            accounts = paths.discover_accounts(container)
    except AccountNotFoundError as exc:
        result["error"] = str(exc)

    for acct in accounts:
        info: Dict[str, Any] = {
            "wxid": acct.wxid,
            "name": acct.name,
            "root": str(acct.root),
            "sns_db": acct.sns_db.exists(),
            "sns_cache_images": len(paths.sns_cache_image_files(acct)),
            "sns_cache_videos": len(paths.sns_cache_video_files(acct)),
            "sns_key": "missing",
        }
        db = _get_db_file(acct, "sns")
        if db is not None and acct.sns_db.exists():
            try:
                key = keys_mod.get_key_for_db(cfg, db)
                with open(db.path, "rb") as fh:
                    page1 = fh.read(crypto.PAGE_SIZE)
                if crypto.verify_page1(key, page1):
                    info["sns_key"] = "verified"
                    result["ok"] = True
                else:
                    info["sns_key"] = "invalid"
            except (KeyMissingError, ConfigError, OSError) as exc:
                info["sns_key"] = "missing" if isinstance(exc, KeyMissingError) else "invalid"
                if isinstance(exc, KeyMissingError):
                    info["sns_key_detail"] = str(exc)
        result["accounts"].append(info)

    if args.json:
        _print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if result["ok"] else 1

    _print(f"wechat-moments {__version__} 环境检查")
    _print(f"  平台: {sys.platform}")
    if app.is_dir():
        _print(f"  微信 App: {app}  版本 {result['wechat_version']}")
    else:
        _print(f"  微信 App: 未找到 {app}")
    _print(f"  数据容器: {container}")
    _print(f"  zstd 支持: {'是' if result['zstd'] else '否（朋友圈内容若为 zstd 压缩将无法解析）'}")
    _print(
        f"  密钥配置: {result['config_path']} "
        f"({'已存在' if result['config_exists'] else '不存在'}，"
        f"已存 {result['config_keys']} 个 DB 密钥，图片密钥{'已' if result['image_key'] else '未'}配置)"
    )
    if "error" in result:
        _print(f"  账号: {result['error']}")
    elif not accounts:
        _print("  账号: 未发现（请确认 Mac 微信已登录过，或使用 --account 指定账号目录）")
    for info in result["accounts"]:
        _print(f"  账号 {info['wxid']}: {info['root']}")
        _print(
            f"    sns.db: {'存在' if info['sns_db'] else '缺失'}；"
            f"密钥状态: {info['sns_key']}；"
            f"缓存图片 {info['sns_cache_images']} 个 / 缓存视频 {info['sns_cache_videos']} 个"
        )
        if info.get("sns_key") == "invalid":
            _print("    -> 密钥校验失败：数据库可能已重建或密钥已失效，请重新导入/捕获密钥。")
        elif info.get("sns_key") == "missing":
            _print("    -> 缺少密钥：请运行 wechat-moments capture（或 import-keys 导入已有密钥）。")
    _print(f"  结论: {'就绪，可以运行 scan' if result['ok'] else '尚未就绪'}")
    return 0 if result["ok"] else 1


# ------------------------------------------------------------- import-keys

def cmd_import_keys(args: argparse.Namespace) -> int:
    account = paths.resolve_account(args.account)
    keys_file = Path(args.keys_file).expanduser() if args.keys_file else None
    passphrase = args.passphrase or os.environ.get("WECHAT_MOMENTS_PASSPHRASE")
    image_key = args.image_key
    single_db = args.db
    single_key = args.key

    if keys_file is None and not passphrase and not single_key:
        if sys.stdin.isatty():
            _print("提示：也可直接运行 wechat-moments capture 自动捕获；或提供 --keys-file / --passphrase。")
            secret = getpass.getpass("微信数据库主口令（32 字节 hex，输入不回显；留空取消）: ").strip()
            if not secret:
                _print("已取消。")
                return 1
            passphrase = secret
        else:
            raise ConfigError("需要提供 --keys-file、--passphrase（或环境变量 WECHAT_MOMENTS_PASSPHRASE）或 --db/--key")

    stats = keys_mod.import_keys(
        account,
        keys_file=keys_file,
        passphrase=passphrase,
        single_db=single_db,
        single_key=single_key,
        image_key=image_key,
        xor_key=args.xor_key,
    )
    _print(f"账号: {account.wxid}")
    _print(f"校验通过并写入: {stats.verified}/{stats.total} 个数据库密钥 -> {paths.keys_path()}")
    if stats.missing:
        sample = "、".join(stats.missing_names[:6]) + (" 等" if len(stats.missing_names) > 6 else "")
        _print(f"未提供密钥的数据库: {stats.missing} 个（{sample}）")
    if stats.failed:
        sample = "、".join(stats.failed_names[:6]) + (" 等" if len(stats.failed_names) > 6 else "")
        _print(f"校验失败的数据库: {stats.failed} 个（{sample}）")
    if stats.image_key:
        _print("图片密钥 image_key 已配置。")
    elif args.keys_file:
        _print("提示：密钥文件中没有图片密钥 image_key；V2 格式缓存图片将无法解密（可用 --image-key 单独指定）。")

    cfg = keys_mod.load_config()
    db = _get_db_file(account, "sns")
    if db is not None and db.rel not in (cfg.get("keys") or {}):
        try:
            key = keys_mod.get_key_for_db(cfg, db)
            with open(db.path, "rb") as fh:
                page1 = fh.read(crypto.PAGE_SIZE)
            if not crypto.verify_page1(key, page1):
                raise KeyVerifyError("sns.db 校验失败")
        except WeChatMomentsError:
            _print("警告: 朋友圈数据库 sns.db 的密钥未能通过校验，扫描将无法进行。")
            return 1
    return 0


# ------------------------------------------------------------------ capture

def cmd_capture(args: argparse.Namespace) -> int:
    account = paths.resolve_account(args.account)
    _print(f"目标账号: {account.wxid} ({account.root})")
    result = capture_mod.capture_keys(
        account,
        timeout=args.timeout,
        keep_shadow=args.keep_shadow,
        assume_yes=args.yes,
    )
    if result.message:
        _print(result.message)
    for w in result.warnings:
        _print("提示: " + w)
    _print("下一步: 运行 wechat-moments scan 扫描并导出你的朋友圈。")
    return 0 if result.keys_verified > 0 else 1


# --------------------------------------------------------------------- scan

def _snapshot_db(src: Path, tmp_dir: Path, name: str) -> tuple:
    """把加密 DB 及其 -wal 复制到临时目录（避免微信并发写入影响解密），返回 (db, wal)。"""
    dst_db = tmp_dir / name
    shutil.copy2(src, dst_db)
    src_wal = Path(str(src) + "-wal")
    dst_wal = Path(str(dst_db) + "-wal")
    has_wal = False
    if src_wal.exists():
        try:
            shutil.copy2(src_wal, dst_wal)
            has_wal = True
        except OSError:
            has_wal = False
    return dst_db, dst_wal if has_wal else None


def _decrypt_for_scan(
    account: paths.Account,
    cfg: Dict[str, Any],
    query: str,
    name: str,
    tmp_dir: Path,
    out_dir: Path,
) -> Dict[str, Any]:
    db = _get_db_file(account, query)
    if db is None:
        raise ScanError(f"账号目录下未找到 {query} 数据库")
    key = keys_mod.get_key_for_db(cfg, db)
    tmp_db, tmp_wal = _snapshot_db(db.path, tmp_dir, name)
    out_path = out_dir / name
    try:
        result = crypto.decrypt_database_with_wal(tmp_db, out_path, key, wal_path=tmp_wal)
    except KeyVerifyError as exc:
        msg = str(exc)
        if "page-1" in msg:
            raise ScanError(
                f"{db.rel} 密钥校验失败：密钥可能已失效或微信重建了数据库。请重新运行 capture 或 import-keys。"
            ) from exc
        raise ScanError(
            f"{db.rel} 解密校验失败（页面 HMAC 不匹配）。若微信正在运行，请退出微信后重试；否则请重新导入密钥。"
        ) from exc
    return {
        "rel": db.rel,
        "pages": result.pages,
        "wal_present": result.wal_present,
        "wal_frames_applied": result.wal_frames_applied,
        "wal_commit_pages": result.wal_commit_pages,
        "warnings": result.warnings,
        "decrypted_path": out_path,
    }


def cmd_scan(args: argparse.Namespace) -> int:
    account = paths.resolve_account(args.account)
    me = args.me or account.wxid
    cfg = keys_mod.load_config()
    out_dir = (
        Path(args.out).expanduser()
        if args.out
        else paths.data_dir() / "exports" / account.wxid
    )
    dec_dir = paths.ensure_private_dir(paths.decrypted_db_dir(account.wxid))
    tmp_parent = paths.ensure_private_dir(paths.data_dir() / "tmp")
    tmp_dir = Path(tempfile.mkdtemp(prefix="scan-", dir=str(tmp_parent)))
    try:
        os.chmod(tmp_dir, 0o700)
        _print(f"账号: {account.wxid}（本人过滤: {me}{'；包含全部好友' if args.all else ''}）")
        sns_info = _decrypt_for_scan(account, cfg, "sns", "sns.db", tmp_dir, dec_dir)
        _print(
            f"已解密 {sns_info['rel']}（{sns_info['pages']} 页"
            + (f"，回放 WAL {sns_info['wal_frames_applied']} 帧" if sns_info["wal_present"] else "")
            + "）"
        )
        for w in sns_info.get("warnings", []):
            _print("WAL 提示: " + w)

        contact_path: Optional[Path] = None
        try:
            contact_info = _decrypt_for_scan(account, cfg, "contact", "contact.db", tmp_dir, dec_dir)
            contact_path = contact_info["decrypted_path"]
        except KeyMissingError:
            _print("提示: 配置中没有 contact.db 密钥，评论显示名将退回昵称。")
        except ScanError as exc:
            _print(f"提示: contact.db 解密失败，评论显示名将退回昵称（{exc}）")

        scan_data = sns.collect_posts(
            sns_info["decrypted_path"],
            contact_db_path=contact_path,
            me=me,
            include_all=args.all,
        )
        st = scan_data.stats
        _print(
            f"时间线: 共 {st.total_rows} 行，解析成功 {st.parsed_ok}，解析失败 {st.parse_failed}，"
            f"重复 {st.duplicates}，本人 {st.own_posts}，其他 {st.other_posts}"
        )
        if st.recovered_deleted_posts:
            _print(
                f"已删除残留: 从本机点赞/评论通知中恢复 {st.recovered_deleted_posts} 条已删除朋友圈"
                "（仅含互动记录，原文与图片无法找回）"
            )
        for w in st.warnings:
            _print("提示: " + w)
        _print(
            "说明: 本地 sns.db 只保存微信客户端加载过的朋友圈；更早的内容需先在"
            "「朋友圈 → 我的朋友圈」滚动加载。已删除且本机无互动通知残留的朋友圈无法恢复。"
        )

        if not scan_data.posts:
            _print("")
            _print(f"没有找到{'可导出的' if args.all else '本人（%s）发布的' % me}朋友圈。")
            _print("本地 sns.db 只缓存微信客户端加载过的朋友圈时间线。请先在 Mac 微信中：")
            _print("  1. 打开「朋友圈」，进入「我的朋友圈」；")
            _print("  2. 持续向上滚动，直到加载出你最早的一条朋友圈；")
            _print("  3. 保持微信登录（本工具会连同 WAL 一起安全读取），然后重新运行:")
            _print("     python3 -m wechat_moments scan")
            return 2

        image_key = keys_mod.image_key_bytes(cfg)
        if args.image_key:
            image_key = media_mod.normalize_image_key_bytes(args.image_key)
            if image_key is None:
                raise ConfigError("--image-key 格式无效（需要 16 字符 ASCII 或 32 位 hex）")
        xor_key = args.xor_key
        if xor_key is None:
            xor_key = keys_mod.normalize_xor_key(cfg.get("image_xor_key"))
        if xor_key is None:
            xor_key = media_mod.DEFAULT_XOR_KEY

        exp = export_mod.export_posts(
            scan_data,
            out_dir,
            account,
            image_key=image_key,
            xor_key=xor_key,
            include_media=not args.no_media,
            fetch_missing=args.fetch_missing,
        )
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    summary = {
        "wxid": account.wxid,
        "me": me,
        "display_name": scan_data.display_name,
        "out_dir": str(exp.out_dir),
        "posts": len(scan_data.posts),
        "own_posts": st.own_posts,
        "recovered_deleted_posts": st.recovered_deleted_posts,
        "parsed_ok": st.parsed_ok,
        "parse_failed": st.parse_failed,
        "media_written": exp.media_written,
        "media_missing_image": exp.media_missing_image,
        "media_missing_video": exp.media_missing_video,
        "media_failed": exp.media_failed,
        "media_downloaded": exp.media_downloaded,
        "media_download_failed": exp.media_download_failed,
        "media_errors": exp.media_errors,
        "timeline_json": str(exp.timeline_json),
        "index_html": str(exp.index_html),
    }
    if args.json:
        _print(json.dumps(summary, ensure_ascii=False, indent=2))
        return 0

    _print("")
    recovered_note = (
        f"；其中已删除恢复 {st.recovered_deleted_posts} 条（仅互动）"
        if st.recovered_deleted_posts
        else ""
    )
    _print(
        f"导出完成: {len(scan_data.posts)} 条朋友圈"
        f"（含赞 {st.likes_total} / 评论 {st.comments_total}{recovered_note}）"
    )
    _print(f"  离线页面: {exp.index_html}")
    _print(f"  数据文件: {exp.timeline_json}")
    if not args.no_media:
        _print(
            f"  媒体: 写入 {exp.media_written} 个（匹配图片 {exp.media_matched_image} / 视频 {exp.media_matched_video}，"
            f"CDN 下载 {exp.media_downloaded}（失败 {exp.media_download_failed}），"
            f"未缓存 图片 {exp.media_missing_image} / 视频 {exp.media_missing_video}，解密失败 {exp.media_failed}）"
        )
        if exp.media_v2_locked and not image_key:
            _print(
                f"  提示: 有 {exp.media_v2_locked} 个 V2 加密图片缓存因缺少 image_key 被跳过；"
                "可用 --image-key 指定或从 wxkey 配置导入 image_key。"
            )
        for e in exp.media_errors:
            _print("  媒体提示: " + e)
    _print("")
    _print("用浏览器打开 index.html 即可离线浏览（或在导出目录运行 python3 -m http.server 后访问）。")
    return 0


# ------------------------------------------------------------------- parser

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="wechat-moments",
        description="扫描并导出你自己微信朋友圈的本地工具（macOS 微信 4.x，只读本机数据）",
    )
    p.add_argument("--version", action="version", version=f"wechat-moments {__version__}")
    sub = p.add_subparsers(dest="command", metavar="<command>")

    def add_account(sp: argparse.ArgumentParser) -> None:
        sp.add_argument(
            "--account",
            help="账号目录路径、wxid 或 wxid 前缀（默认自动发现）",
        )

    d = sub.add_parser("doctor", help="检查微信安装、账号目录、密钥配置与 sns.db 密钥状态")
    add_account(d)
    d.add_argument("--json", action="store_true", help="输出 JSON")
    d.set_defaults(func=cmd_doctor)

    ik = sub.add_parser("import-keys", help="导入已有密钥（keys 文件 / 主口令 / 单库密钥 / 图片密钥）")
    add_account(ik)
    ik.add_argument("--keys-file", help="密钥 JSON 文件（兼容本工具配置、wxkey 配置、all_keys.json、scan 输出）")
    ik.add_argument("--passphrase", help="32 字节主口令（64 位 hex；也可用环境变量 WECHAT_MOMENTS_PASSPHRASE 或交互输入）")
    ik.add_argument("--db", help="仅导入单个数据库的密钥，如 sns 或 sns/sns.db（需配合 --key）")
    ik.add_argument("--key", help="单库 32 字节 enc_key（64 位 hex）")
    ik.add_argument("--image-key", help="朋友圈图片密钥（16 字符 ASCII 或 32 位 hex）")
    ik.add_argument("--xor-key", type=lambda s: int(s, 0), help="V1/V2 .dat 的 XOR 段 key（默认 0x88）")
    ik.set_defaults(func=cmd_import_keys)

    cp = sub.add_parser(
        "capture",
        help="自动捕获密钥：启动影子微信 + LLDB 探针（会短暂退出并重新打开微信）",
    )
    add_account(cp)
    cp.add_argument("--timeout", type=float, default=300, help="等待登录/捕获的超时秒数（默认 300）")
    cp.add_argument("--keep-shadow", action="store_true", help="保留影子副本用于调试（默认清理）")
    cp.add_argument("--yes", action="store_true", help="跳过确认提示")
    cp.set_defaults(func=cmd_capture)

    sc = sub.add_parser("scan", help="解密 sns.db 并导出本人朋友圈（JSON + 离线 HTML + 缓存媒体）")
    add_account(sc)
    sc.add_argument("--me", help="本人 wxid（默认取账号目录对应的 wxid）")
    sc.add_argument("--all", action="store_true", help="导出时间线中的全部好友动态（默认只导出本人）")
    sc.add_argument("--out", help="导出目录（默认 ~/.local/share/wechat-moments/exports/<wxid>）")
    sc.add_argument("--no-media", action="store_true", help="不导出本地缓存图片/视频")
    sc.add_argument(
        "--fetch-missing",
        action="store_true",
        help="本地缓存匹配不到图片时，尝试从朋友圈 CDN 链接（仅 *.qpic.cn）下载原图",
    )
    sc.add_argument("--image-key", help="覆盖配置中的图片密钥（16 字符 ASCII 或 32 位 hex）")
    sc.add_argument("--xor-key", type=lambda s: int(s, 0), help="覆盖 V1/V2 .dat 的 XOR 段 key（默认 0x88）")
    sc.add_argument("--json", action="store_true", help="以 JSON 输出摘要")
    sc.set_defaults(func=cmd_scan)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return 0
    try:
        return int(args.func(args) or 0)
    except KeyboardInterrupt:
        _print("\n已取消。")
        return 130
    except (WeChatMomentsError, CryptoError) as exc:
        sys.stderr.write(f"错误: {exc}\n")
        return 1
    except BrokenPipeError:
        return 0
