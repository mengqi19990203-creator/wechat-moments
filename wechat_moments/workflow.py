"""桌面 App 与 CLI 共用的业务流程：状态检查、解密扫描、导出。"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from . import crypto, export as export_mod, keys as keys_mod, media as media_mod, paths, sns
from .errors import (
    ConfigError,
    KeyMissingError,
    KeyVerifyError,
    NoPostsError,
    ScanError,
    WeChatMomentsError,
)


def _noop(_msg: str) -> None:
    pass


def default_out_dir(account: paths.Account) -> Path:
    return paths.data_dir() / "exports" / account.wxid


def sns_key_state(account: paths.Account) -> Dict[str, Any]:
    """检查账号 sns.db 的密钥状态：verified / missing / invalid / no_db。"""
    if not account.sns_db.exists():
        return {"state": "no_db", "detail": f"未找到朋友圈数据库: {account.sns_db}"}
    try:
        cfg = keys_mod.load_config()
        db = keys_mod.find_db_file(account, "sns")
        if db is None:
            return {"state": "no_db", "detail": "账号 db_storage 下没有 sns.db"}
        key = keys_mod.get_key_for_db(cfg, db)
    except KeyMissingError:
        return {"state": "missing", "detail": "尚未捕获/导入本账号的数据库密钥"}
    except (ConfigError, WeChatMomentsError) as exc:
        return {"state": "invalid", "detail": str(exc)}
    try:
        with open(db.path, "rb") as fh:
            page1 = fh.read(crypto.PAGE_SIZE)
    except OSError as exc:
        return {"state": "invalid", "detail": f"sns.db 无法读取: {exc}"}
    if not crypto.verify_page1(key, page1):
        return {"state": "invalid", "detail": "已有密钥与当前 sns.db 不匹配（数据库可能已重建）"}
    return {"state": "verified", "detail": "密钥已就绪"}


def export_summary(account: paths.Account) -> Optional[Dict[str, Any]]:
    """读取上次导出摘要（没有导出过则返回 None）。"""
    out_dir = default_out_dir(account)
    timeline = out_dir / "timeline.json"
    index = out_dir / "index.html"
    if not timeline.is_file():
        return None
    try:
        data = json.loads(timeline.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    stats = data.get("stats") if isinstance(data.get("stats"), dict) else {}
    posts = data.get("posts") if isinstance(data.get("posts"), list) else []
    return {
        "out_dir": str(out_dir),
        "index_html": str(index) if index.is_file() else None,
        "generated_at": data.get("generated_at"),
        "display_name": data.get("display_name"),
        "posts": int(data.get("count") or len(posts)),
        "recovered_deleted_posts": int(stats.get("recovered_deleted_posts") or 0),
    }


def account_status(account: paths.Account) -> Dict[str, Any]:
    export = export_summary(account)
    return {
        "wxid": account.wxid,
        "name": account.name,
        "root": str(account.root),
        "sns_db": account.sns_db.exists(),
        "key": sns_key_state(account),
        "export": export,
    }


def _snapshot_db(src: Path, tmp_dir: Path, name: str) -> tuple:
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
    db = keys_mod.find_db_file(account, query)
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
                f"{db.rel} 密钥校验失败：密钥可能已失效或微信重建了数据库。请重新扫码登录/导入密钥。"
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


def scan_account(
    account: paths.Account,
    *,
    me: Optional[str] = None,
    include_all: bool = False,
    out_dir: Optional[Path] = None,
    include_media: bool = True,
    fetch_missing: bool = True,
    image_key: Optional[str] = None,
    xor_key: Optional[int] = None,
    log: Callable[[str], None] = _noop,
) -> Dict[str, Any]:
    """解密 sns.db/contact.db → 解析本人朋友圈 → 导出 HTML/JSON/媒体。"""
    me = me or account.wxid
    cfg = keys_mod.load_config()
    target_dir = Path(out_dir).expanduser() if out_dir else default_out_dir(account)
    dec_dir = paths.ensure_private_dir(paths.decrypted_db_dir(account.wxid))
    tmp_parent = paths.ensure_private_dir(paths.data_dir() / "tmp")
    tmp_dir = Path(tempfile.mkdtemp(prefix="scan-", dir=str(tmp_parent)))
    try:
        try:
            os.chmod(tmp_dir, 0o700)
        except OSError:
            pass
        log(f"账号: {account.wxid}（本人过滤: {me}）")
        sns_info = _decrypt_for_scan(account, cfg, "sns", "sns.db", tmp_dir, dec_dir)
        log(
            f"已解密 {sns_info['rel']}（{sns_info['pages']} 页"
            + (f"，回放 WAL {sns_info['wal_frames_applied']} 帧" if sns_info["wal_present"] else "")
            + "）"
        )
        for w in sns_info.get("warnings", []):
            log("WAL 提示: " + w)

        contact_path: Optional[Path] = None
        try:
            contact_info = _decrypt_for_scan(account, cfg, "contact", "contact.db", tmp_dir, dec_dir)
            contact_path = contact_info["decrypted_path"]
        except KeyMissingError:
            log("提示: 配置中没有 contact.db 密钥，评论显示名将退回昵称。")
        except ScanError as exc:
            log(f"提示: contact.db 解密失败，评论显示名将退回昵称（{exc}）")

        scan_data = sns.collect_posts(
            sns_info["decrypted_path"],
            contact_db_path=contact_path,
            me=me,
            include_all=include_all,
        )
        st = scan_data.stats
        log(
            f"时间线: 共 {st.total_rows} 行，解析成功 {st.parsed_ok}，解析失败 {st.parse_failed}，"
            f"重复 {st.duplicates}，本人 {st.own_posts}，其他 {st.other_posts}"
        )
        if st.recovered_deleted_posts:
            log(
                f"已删除残留: 从本机点赞/评论通知中恢复 {st.recovered_deleted_posts} 条已删除朋友圈"
                "（仅含互动记录，原文与图片无法找回）"
            )
        for w in st.warnings:
            log("提示: " + w)

        if not scan_data.posts:
            raise NoPostsError(
                f"没有找到{'可导出的' if include_all else '本人（%s）发布的' % me}朋友圈。\n"
                "本地 sns.db 只缓存微信客户端加载过的时间线。\n"
                "请先在微信中打开「朋友圈 → 我的朋友圈」，一直向下滚动加载到最早一条，"
                "保持微信登录后重新点击「生成」。"
            )

        resolved_image_key = keys_mod.image_key_bytes(cfg)
        if image_key:
            resolved_image_key = media_mod.normalize_image_key_bytes(image_key)
            if resolved_image_key is None:
                raise ConfigError("图片密钥格式无效（需要 16 字符 ASCII 或 32 位 hex）")
        resolved_xor = xor_key
        if resolved_xor is None:
            resolved_xor = keys_mod.normalize_xor_key(cfg.get("image_xor_key"))
        if resolved_xor is None:
            resolved_xor = media_mod.DEFAULT_XOR_KEY

        exp = export_mod.export_posts(
            scan_data,
            target_dir,
            account,
            image_key=resolved_image_key,
            xor_key=resolved_xor,
            include_media=include_media,
            fetch_missing=fetch_missing,
        )
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    summary: Dict[str, Any] = {
        "wxid": account.wxid,
        "me": me,
        "display_name": scan_data.display_name,
        "out_dir": str(exp.out_dir),
        "posts": len(scan_data.posts),
        "own_posts": st.own_posts,
        "recovered_deleted_posts": st.recovered_deleted_posts,
        "likes_total": st.likes_total,
        "comments_total": st.comments_total,
        "parsed_ok": st.parsed_ok,
        "parse_failed": st.parse_failed,
        "sns_pages": sns_info["pages"],
        "wal_frames_applied": sns_info.get("wal_frames_applied", 0),
        "media_written": exp.media_written,
        "media_missing_image": exp.media_missing_image,
        "media_missing_video": exp.media_missing_video,
        "media_failed": exp.media_failed,
        "media_downloaded": exp.media_downloaded,
        "media_download_failed": exp.media_download_failed,
        "media_v2_locked": exp.media_v2_locked,
        "media_errors": exp.media_errors,
        "image_key_present": bool(resolved_image_key),
        "timeline_json": str(exp.timeline_json),
        "index_html": str(exp.index_html),
    }
    log(
        f"导出完成: {summary['posts']} 条朋友圈"
        f"（赞 {st.likes_total} / 评论 {st.comments_total}；图片/视频写入 {exp.media_written} 个）"
    )
    return summary
