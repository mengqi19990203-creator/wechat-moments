"""数据库密钥的收集、校验、导入与本地保存。

密钥配置默认保存在 ``~/.config/wechat-moments/keys.json``（目录 0700、文件 0600），
格式::

    {
      "schema_version": 1,
      "wxid": "wxid_xxx",
      "account_root": "/.../xwechat_files/wxid_xxx_abcd",
      "keys": {
        "sns/sns.db": {"salt_hex": "...", "enc_key": "..."}
      },
      "image_key": "<16 字符 ASCII 或 32 位 hex>",
      "image_xor_key": 136,
      "updated_at": "2026-12-17T00:00:00Z"
    }

任何错误消息、日志与命令行输出都不会打印密钥或口令本身。
"""

from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from . import crypto
from .errors import ConfigError, KeyMissingError, KeyVerifyError
from .paths import Account, config_dir, ensure_private_dir, keys_path

CONFIG_SCHEMA_VERSION = 1
DEFAULT_IMAGE_XOR_KEY = 0x88

_HEX_RE = re.compile(r"^(?:0x)?[0-9a-fA-F]+$")


# ------------------------------------------------------------------ helpers

def _is_hex(s: str) -> bool:
    return bool(s) and bool(_HEX_RE.match(s)) and len(s.replace("0x", "").replace("0X", "")) % 2 == 0


def parse_hex_bytes(text: str) -> bytes:
    s = text.strip()
    if s.startswith(("0x", "0X")):
        s = s[2:]
    if not s or not _HEX_RE.match(s) or len(s) % 2:
        raise ConfigError("密钥必须是十六进制字符串")
    return bytes.fromhex(s)


def parse_passphrase(text: str) -> bytes:
    """把用户输入的口令文本转成 SQLCipher 主密码字节。

    微信 4.x 的 PBKDF2 口令是 32 字节二进制；接受 64 位 hex（可选 0x 前缀），
    也接受原始文本（按 UTF-8 编码，长度需为 16/24/32 或任意——交由校验阶段判定）。
    """
    t = text.strip()
    if _is_hex(t) and len(t.replace("0x", "").replace("0X", "")) in (32, 48, 64):
        try:
            return parse_hex_bytes(t)
        except ConfigError:
            pass
    return t.encode("utf-8")


def normalize_image_key(value: Any) -> Optional[str]:
    """规范化图片密钥：接受 16 字符 ASCII 或 32 位 hex，返回 32 位小写 hex。

    wxkey 里的 image_key 是 ``md5(code + wxid)[:16]`` 的 16 个 ASCII 字符，
    这 16 字节本身即 AES-128 密钥；也兼容直接提供 32 位 hex 的 16 字节密钥。
    无法识别时返回 None。
    """
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray)):
        try:
            value = bytes(value).decode("ascii")
        except UnicodeDecodeError:
            value = bytes(value).hex()
    if not isinstance(value, str):
        return None
    s = value.strip()
    if not s:
        return None
    if len(s) == 32 and _is_hex(s):
        return s.lower()
    if len(s) == 16:
        return s.encode("ascii", errors="strict").hex() if s.isascii() else None
    return None


def image_key_bytes(config: Dict[str, Any]) -> Optional[bytes]:
    """从配置取 16 字节 AES-128 图片密钥；未配置返回 None。"""
    norm = normalize_image_key(config.get("image_key"))
    if not norm:
        return None
    return bytes.fromhex(norm)


def normalize_xor_key(value: Any) -> Optional[int]:
    if value is None:
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value & 0xFF
    if isinstance(value, str):
        s = value.strip()
        if s.startswith(("0x", "0X")):
            try:
                return int(s, 16) & 0xFF
            except ValueError:
                return None
        try:
            return int(s, 10) & 0xFF
        except ValueError:
            return None
    return None


# ------------------------------------------------------------- DB enumeration

@dataclass
class DbFile:
    rel: str  # 相对 db_storage 的 POSIX 路径，例如 "sns/sns.db"
    path: Path
    salt_hex: str


def list_db_files(account: Account) -> List[DbFile]:
    """列出账号 ``db_storage`` 下所有可解密的 SQLCipher 数据库文件。"""
    base = account.db_storage
    out: List[DbFile] = []
    if not base.is_dir():
        return out
    for dirpath, dirnames, names in os.walk(base):
        dirnames[:] = sorted(d for d in dirnames if d not in (".factory", "fts5_index"))
        for name in sorted(names):
            if name.endswith(("-wal", "-shm", "-journal")):
                continue
            p = Path(dirpath) / name
            if not p.is_file():
                continue
            try:
                size = p.stat().st_size
                if size < crypto.PAGE_SIZE:
                    continue
                with open(p, "rb") as fh:
                    head = fh.read(crypto.SALT_SIZE)
            except OSError:
                continue
            if len(head) != crypto.SALT_SIZE:
                continue
            if head[: len(crypto.SQLITE_HEADER)] == crypto.SQLITE_HEADER:
                continue  # 明文 SQLite 不需要密钥（例如 fts5_index 等）
            rel = p.relative_to(base).as_posix()
            out.append(DbFile(rel=rel, path=p, salt_hex=head.hex()))
    return out


def find_db_file(account: Account, name_or_rel: str) -> Optional[DbFile]:
    """按相对路径、文件名（如 ``sns.db``）或目录名（``sns``）查找 DB。"""
    dbs = list_db_files(account)
    q = name_or_rel.strip().lstrip("./")
    for db in dbs:
        if db.rel == q:
            return db
    base = os.path.basename(q)
    if not base.endswith(".db"):
        base += ".db"
    for db in dbs:
        if os.path.basename(db.rel) == base:
            return db
    return None


# ---------------------------------------------------------------- config I/O

def empty_config() -> Dict[str, Any]:
    return {
        "schema_version": CONFIG_SCHEMA_VERSION,
        "wxid": None,
        "account_root": None,
        "keys": {},
        "image_key": None,
        "image_xor_key": None,
        "updated_at": None,
    }


def load_config(path: Optional[Path] = None) -> Dict[str, Any]:
    path = Path(path) if path else keys_path()
    if not path.exists():
        return empty_config()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ConfigError(f"密钥配置文件无法读取或不是合法 JSON: {path} ({exc})") from exc
    if not isinstance(raw, dict):
        raise ConfigError(f"密钥配置文件格式无效: {path}")
    cfg = empty_config()
    cfg.update({k: v for k, v in raw.items() if k in cfg})
    if not isinstance(cfg.get("keys"), dict):
        cfg["keys"] = {}
    return cfg


def save_config(config: Dict[str, Any], path: Optional[Path] = None) -> Path:
    path = Path(path) if path else keys_path()
    ensure_private_dir(path.parent)
    clean: Dict[str, Any] = {
        "schema_version": CONFIG_SCHEMA_VERSION,
        "wxid": config.get("wxid"),
        "account_root": config.get("account_root"),
        "keys": {},
        "image_key": config.get("image_key"),
        "image_xor_key": config.get("image_xor_key"),
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    for rel, entry in (config.get("keys") or {}).items():
        if not isinstance(entry, dict):
            continue
        enc_key = entry.get("enc_key")
        if not enc_key:
            continue
        salt_hex = entry.get("salt_hex", "")
        clean["keys"][rel] = {
            "salt_hex": salt_hex.lower() if isinstance(salt_hex, str) else "",
            "enc_key": enc_key.lower() if isinstance(enc_key, str) else enc_key,
        }
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(clean, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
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
    return path


def get_key_for_db(config: Dict[str, Any], db: DbFile) -> bytes:
    """按 salt（优先）或相对路径从配置中取出该 DB 的 enc_key 并校验 salt。"""
    keys = config.get("keys") or {}
    entry = None
    for rel, cand in keys.items():
        if isinstance(cand, dict) and cand.get("salt_hex", "").lower() == db.salt_hex.lower():
            entry = cand
            break
    if entry is None:
        entry = keys.get(db.rel)
    if not isinstance(entry, dict) or not entry.get("enc_key"):
        raise KeyMissingError(
            f"配置中没有 {db.rel} 的密钥。请先运行: wechat-moments capture（或 import-keys）"
        )
    stored_salt = (entry.get("salt_hex") or "").lower()
    if stored_salt and stored_salt != db.salt_hex.lower():
        raise KeyMissingError(
            f"{db.rel} 的 salt 已变化（数据库被微信重建）。请重新运行: wechat-moments capture"
        )
    try:
        key = parse_hex_bytes(str(entry["enc_key"]))
    except ConfigError as exc:
        raise ConfigError(f"配置中 {db.rel} 的密钥格式无效") from exc
    if len(key) != crypto.KEY_SIZE:
        raise ConfigError(f"配置中 {db.rel} 的密钥长度不是 32 字节")
    return key


# ------------------------------------------------------------ import parsers

@dataclass
class ImportedKeys:
    by_rel: Dict[str, bytes] = field(default_factory=dict)
    by_salt: Dict[str, bytes] = field(default_factory=dict)
    image_key: Optional[str] = None
    image_xor_key: Optional[int] = None


def _add_key_hex(target: Dict[str, bytes], key: str, value: Any) -> None:
    if not isinstance(value, str):
        return
    try:
        raw = parse_hex_bytes(value)
    except ConfigError:
        return
    if len(raw) == crypto.KEY_SIZE:
        target[key.strip().lower()] = raw


def _norm_salt(s: str) -> str:
    t = s.strip().lower()
    if t.startswith("0x"):
        t = t[2:]
    return t


def parse_keys_data(data: Any) -> ImportedKeys:
    """兼容多种密钥文件格式：

    - 本工具自己的 keys.json（含 ``accounts`` 或顶层 ``keys``）
    - wxkey 的 ``~/.config/wxcli/config.json``：``keys`` 为 ``{salt_hex: key_hex}``
    - all_keys.json 风格：``{rel_path: {"enc_key": hex}}``
    - wxkey scan 输出：``{"results": [...]}`` 或列表，元素含 path/key/salt
    """
    out = ImportedKeys()
    if isinstance(data, str):
        try:
            data = json.loads(data)
        except ValueError as exc:
            raise ConfigError("密钥文件不是合法 JSON") from exc

    if isinstance(data, list):
        _parse_results_list(data, out)
        return out
    if not isinstance(data, dict):
        raise ConfigError("密钥文件格式无法识别")

    ik = data.get("image_key")
    if isinstance(ik, str):
        out.image_key = normalize_image_key(ik)
    ix = normalize_xor_key(data.get("image_xor_key"))
    if ix is not None:
        out.image_xor_key = ix

    # 本工具配置：accounts -> wxid -> {keys}
    if isinstance(data.get("accounts"), dict):
        for acct in data["accounts"].values():
            if isinstance(acct, dict):
                _parse_keys_map(acct.get("keys"), out)
    if isinstance(data.get("keys"), dict):
        _parse_keys_map(data["keys"], out)
        for acct in data.values():
            if isinstance(acct, dict) and isinstance(acct.get("keys"), dict):
                _parse_keys_map(acct["keys"], out)

    # all_keys.json 风格：顶层就是 {rel: {"enc_key": hex}}
    if not out.by_rel and not out.by_salt:
        _parse_keys_map(data, out)

    # wxkey scan 输出
    for list_key in ("results", "databases", "dbs", "keys"):
        val = data.get(list_key)
        if isinstance(val, list):
            _parse_results_list(val, out)
    return out


def _parse_keys_map(mapping: Any, out: ImportedKeys) -> None:
    if not isinstance(mapping, dict):
        return
    for k, v in mapping.items():
        if not isinstance(k, str):
            continue
        if isinstance(v, str):
            # {salt_hex 或 rel: key_hex}
            nk = _norm_salt(k)
            if re.fullmatch(r"[0-9a-f]{32}", nk):
                _add_key_hex(out.by_salt, nk, v)
            else:
                _add_key_hex(out.by_rel, _norm_rel(k), v)
        elif isinstance(v, dict):
            key_hex = None
            for field_name in ("enc_key", "key", "hex_key", "db_key", "raw_key"):
                if isinstance(v.get(field_name), str):
                    key_hex = v[field_name]
                    break
            if key_hex is None:
                # {"salt_hex": ..., "key": ...} 或 {"salt": ..., "enc_key": ...}
                pass
            salt = None
            for field_name in ("salt_hex", "salt"):
                if isinstance(v.get(field_name), str):
                    salt = _norm_salt(v[field_name])
                    break
            if key_hex is None:
                continue
            if salt and re.fullmatch(r"[0-9a-f]{32}", salt):
                _add_key_hex(out.by_salt, salt, key_hex)
            _add_key_hex(out.by_rel, _norm_rel(k), key_hex)
    # 纠正：形如 {"salt_hex": "..", "enc_key": ".."} 的顶层单条记录
    if not out.by_salt and isinstance(mapping.get("salt_hex") or mapping.get("salt"), str):
        salt = _norm_salt(mapping.get("salt_hex") or mapping.get("salt"))
        key_hex = mapping.get("enc_key") or mapping.get("key")
        if re.fullmatch(r"[0-9a-f]{32}", salt):
            _add_key_hex(out.by_salt, salt, key_hex)


def _norm_rel(rel: str) -> str:
    r = rel.strip().replace("\\", "/")
    r = re.sub(r"/+", "/", r)
    return r.lstrip("./")


def _parse_results_list(items: List[Any], out: ImportedKeys) -> None:
    for item in items:
        if not isinstance(item, dict):
            continue
        if item.get("verified") is False:
            continue
        key_hex = item.get("enc_key") or item.get("key") or item.get("hex_key") or item.get("db_key")
        if not isinstance(key_hex, str):
            continue
        rel = None
        for field_name in ("rel", "rel_path", "relative_path", "path", "file", "db_path", "name", "db"):
            val = item.get(field_name)
            if isinstance(val, str) and val:
                rel = val
                break
        salt = item.get("salt_hex") or item.get("salt")
        if isinstance(salt, str):
            ns = _norm_salt(salt)
            if re.fullmatch(r"[0-9a-f]{32}", ns):
                _add_key_hex(out.by_salt, ns, key_hex)
        if rel:
            # 绝对路径取 db_storage 之后的部分；否则取 basename 以便匹配
            nr = rel.replace("\\", "/")
            if "/db_storage/" in nr:
                nr = nr.split("/db_storage/", 1)[1]
            elif nr.startswith("/"):
                nr = os.path.basename(nr)
            _add_key_hex(out.by_rel, _norm_rel(nr), key_hex)
            _add_key_hex(out.by_rel, os.path.basename(nr), key_hex)


def load_keys_file(path: Path) -> ImportedKeys:
    path = Path(path).expanduser()
    if not path.exists():
        raise ConfigError(f"密钥文件不存在: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ConfigError(f"密钥文件无法读取或不是合法 JSON: {path}") from exc
    return parse_keys_data(data)


# ---------------------------------------------------------------- import flow

@dataclass
class ImportStats:
    total: int = 0
    verified: int = 0
    missing: int = 0
    failed: int = 0
    failed_names: List[str] = field(default_factory=list)
    missing_names: List[str] = field(default_factory=list)
    image_key: bool = False


def _lookup_candidate_key(
    db: DbFile, imported: Optional[ImportedKeys], master: Optional[bytes]
) -> Optional[bytes]:
    if imported is not None:
        base = os.path.basename(db.rel)
        for cand in (db.rel, base):
            if cand in imported.by_rel:
                return imported.by_rel[cand]
        if db.salt_hex.lower() in imported.by_salt:
            return imported.by_salt[db.salt_hex.lower()]
    if master is not None:
        return crypto.derive_enc_key(master, bytes.fromhex(db.salt_hex))
    return None


def verify_db_key(db: DbFile, enc_key: bytes) -> bool:
    try:
        with open(db.path, "rb") as fh:
            page1 = fh.read(crypto.PAGE_SIZE)
    except OSError:
        return False
    return crypto.verify_page1(enc_key, page1)


def update_config_with_keys(
    config: Dict[str, Any],
    account: Account,
    keys: Dict[str, Tuple[str, bytes]],
    image_key: Optional[str] = None,
    image_xor_key: Optional[int] = None,
) -> Dict[str, Any]:
    """把已验证的 {rel: (salt_hex, enc_key)} 合并进配置。"""
    if config.get("wxid") != account.wxid:
        # 不同账号：清空旧账号的 keys，避免 salt 碰撞/混淆
        config["keys"] = {}
    config["schema_version"] = CONFIG_SCHEMA_VERSION
    config["wxid"] = account.wxid
    config["account_root"] = str(account.root)
    existing = config.get("keys") if isinstance(config.get("keys"), dict) else {}
    # 去掉同一 salt 或同 rel 的旧记录
    new_salts = {salt.lower() for salt, _k in keys.values()}
    merged: Dict[str, Any] = {}
    for rel, entry in existing.items():
        if not isinstance(entry, dict):
            continue
        if rel in keys:
            continue
        if (entry.get("salt_hex") or "").lower() in new_salts:
            continue
        merged[rel] = entry
    for rel, (salt_hex, key) in keys.items():
        merged[rel] = {"salt_hex": salt_hex.lower(), "enc_key": key.hex()}
    config["keys"] = merged
    if image_key:
        config["image_key"] = image_key
    if image_xor_key is not None:
        config["image_xor_key"] = image_xor_key
    return config


def import_keys(
    account: Account,
    keys_file: Optional[Path] = None,
    passphrase: Optional[str] = None,
    single_db: Optional[str] = None,
    single_key: Optional[str] = None,
    image_key: Optional[str] = None,
    xor_key: Optional[int] = None,
    config_path: Optional[Path] = None,
) -> ImportStats:
    """从一个或多个来源导入密钥，校验后写入配置文件。"""
    dbs = list_db_files(account)
    stats = ImportStats(total=len(dbs))
    imported: Optional[ImportedKeys] = None
    master: Optional[bytes] = None

    if keys_file is not None:
        imported = load_keys_file(keys_file)
    if passphrase is not None:
        master = parse_passphrase(passphrase)
    if single_key is not None:
        if single_db is None:
            raise ConfigError("--key 需要配合 --db 使用（例如 --db sns）")
        target = find_db_file(account, single_db)
        if target is None:
            raise ConfigError(f"账号 db_storage 下未找到数据库: {single_db}")
        try:
            raw = parse_hex_bytes(single_key)
        except ConfigError:
            raw = parse_passphrase(single_key)
        if len(raw) != crypto.KEY_SIZE:
            raise ConfigError("单库密钥必须是 64 位 hex（32 字节）")
        if imported is None:
            imported = ImportedKeys()
        imported.by_salt[target.salt_hex.lower()] = raw
        imported.by_rel[target.rel] = raw

    if imported is None and master is None:
        raise ConfigError("需要提供 --keys-file、--passphrase 或 --db/--key 之一")

    cfg = load_config(config_path)
    verified: Dict[str, Tuple[str, bytes]] = {}
    for db in dbs:
        cand = _lookup_candidate_key(db, imported, master)
        if cand is None:
            stats.missing += 1
            stats.missing_names.append(db.rel)
            continue
        if verify_db_key(db, cand):
            verified[db.rel] = (db.salt_hex, cand)
            stats.verified += 1
        else:
            stats.failed += 1
            stats.failed_names.append(db.rel)

    if stats.verified == 0:
        raise KeyVerifyError(
            "没有任何数据库通过校验：密钥不正确，或数据库已重建。"
            f"（失败 {stats.failed} 个，缺少 {stats.missing} 个）"
        )

    new_image_key = normalize_image_key(image_key) if image_key else None
    if new_image_key is None and imported is not None:
        new_image_key = imported.image_key
    new_xor = xor_key
    if new_xor is None and imported is not None:
        new_xor = imported.image_xor_key

    config_path = Path(config_path) if config_path else keys_path()
    update_config_with_keys(cfg, account, verified, new_image_key, new_xor)
    save_config(cfg, config_path)
    stats.image_key = bool(cfg.get("image_key"))
    return stats
