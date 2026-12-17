#!/usr/bin/env python3
"""独立运行的 LLDB 探针：在影子微信调用 CCKeyDerivationPBKDF 时捕获口令并派生各 DB 密钥。

由 ``wechat_moments.capture`` 以如下方式调用（需要系统 Python 3.9 与 lldb 模块）::

    PYTHONPATH=$(lldb -P) /usr/bin/python3 pbkdf_probe.py \
        --exe <shadow.app/Contents/MacOS/WeChat> --root <账号根目录> \
        --out <keys_probe.json> --timeout 300 --child-home <shadowHome>

本文件刻意不导入 ``wechat_moments`` 包，保持可被 ``/usr/bin/python3`` 直接执行。
输出结果 JSON 权限 0600，只写派生出的各 DB enc_key（不写主密码，不打印到终端）。
"""

import argparse
import hashlib
import hmac
import json
import os
import sys
import time

import lldb

PAGE_SIZE = 4096
SALT_SIZE = 16
KEY_SIZE = 32
HMAC_SIZE = 64
KDF_ITER = 256000
CORE_DB_RELS = (
    "contact/contact.db",
    "session/session.db",
    "message/message_0.db",
)


def log(msg):
    sys.stderr.write("[probe] " + msg + "\n")
    sys.stderr.flush()


def build_db_maps(root):
    dbs = []
    salt_to_db = {}
    macsalt_to_db = {}
    db_storage = os.path.join(root, "db_storage")
    for dirpath, dirnames, names in os.walk(db_storage):
        # 跳过 WCDB 修复备份（<name>.db.factory/<ts>/<name>.db）
        dirnames[:] = sorted(d for d in dirnames if not d.endswith(".factory"))
        for name in sorted(names):
            if not name.endswith(".db") or name.endswith("-wal") or name.endswith("-shm"):
                continue
            path = os.path.join(dirpath, name)
            try:
                if os.path.getsize(path) < PAGE_SIZE:
                    continue
                with open(path, "rb") as f:
                    page1 = f.read(PAGE_SIZE)
            except OSError:
                continue
            if len(page1) < PAGE_SIZE or page1[:16] == b"SQLite format 3\x00":
                continue
            salt = page1[:SALT_SIZE]
            rel = os.path.relpath(path, db_storage).replace(os.sep, "/")
            rec = {"rel": rel, "path": path, "page1": page1, "salt": salt}
            dbs.append(rec)
            salt_to_db.setdefault(salt, []).append(rec)
            macsalt = bytes([b ^ 0x3A for b in salt])
            macsalt_to_db.setdefault(macsalt, []).append(rec)
    return dbs, salt_to_db, macsalt_to_db


def verify_enc_key(enc_key, page1):
    if len(enc_key) != KEY_SIZE or len(page1) < PAGE_SIZE:
        return False
    salt = page1[:SALT_SIZE]
    macsalt = bytes([b ^ 0x3A for b in salt])
    mac_key = hashlib.pbkdf2_hmac("sha512", enc_key, macsalt, 2, KEY_SIZE)
    body = page1[SALT_SIZE : PAGE_SIZE - HMAC_SIZE] + (1).to_bytes(4, "little")
    digest = hmac.new(mac_key, body, hashlib.sha512).digest()
    return hmac.compare_digest(digest, page1[PAGE_SIZE - HMAC_SIZE : PAGE_SIZE])


def read_mem(process, addr, size):
    err = lldb.SBError()
    data = process.ReadMemory(addr, size, err)
    if not err.Success() or data is None or len(data) != size:
        return b""
    return bytes(data)


def reg_u(frame, name):
    return frame.FindRegister(name).GetValueAsUnsigned()


def pbkdf_args(process, frame):
    arch = process.GetTarget().GetTriple().split("-", 1)[0]
    if arch in ("arm64", "arm64e", "aarch64"):
        # CCKeyDerivationPBKDF(password, passwordLen, salt, saltLen, prf, rounds, derivedKey, derivedLen)
        # arm64: x0..x7，这里取 x1..x6
        return tuple(reg_u(frame, name) for name in ("x1", "x2", "x3", "x4", "x5", "x6"))
    if arch == "x86_64":
        # SysV: rdi, rsi, rdx, rcx, r8, r9, [stack] rounds
        rounds = read_mem(process, frame.GetCFA(), 4)
        if len(rounds) != 4:
            raise RuntimeError("cannot read PBKDF rounds argument")
        return tuple(reg_u(frame, name) for name in ("rsi", "rdx", "rcx", "r8", "r9")) + (
            int.from_bytes(rounds, "little"),
        )
    raise RuntimeError("unsupported PBKDF target architecture: " + arch)


def write_result(path, dbs, salt_to_db, found, seen, counters):
    results = []
    for rel in sorted(found):
        hit = found[rel]
        results.append(
            {
                "rel": rel,
                "salt_hex": hit["salt_hex"],
                "enc_key": hit["enc_key"],
            }
        )
    result = {
        "schema_version": 1,
        "found": found,
        "found_count": len(found),
        "seen_salt_count": len(seen),
        "db_count": len(dbs),
        "unique_salts": len(salt_to_db),
        "counters": counters,
        "results": results,
    }
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2)
        os.replace(tmp, path)
    finally:
        try:
            if os.path.exists(tmp):
                os.unlink(tmp)
        except OSError:
            pass
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def should_stop_early(found, seen, salt_to_db, counters):
    if counters.get("master_key"):
        return True
    if len(seen) >= len(salt_to_db):
        return True
    return False


def derive_all_from_master(password, prf, salt_to_db, found, seen, counters):
    # WeChat 4.x 用同一个账号级 32 字节口令派生所有 DB：
    #   enc_key = PBKDF2-HMAC-SHA512(password, db_salt, 256000)
    # 一旦某个调用验证通过，离线补齐其余所有库（包括微信本次没打开的库）。
    for salt, records in salt_to_db.items():
        pending = [db for db in records if db["rel"] not in found]
        if not pending:
            continue
        enc_key = hashlib.pbkdf2_hmac("sha512", password, salt, KDF_ITER, KEY_SIZE)
        for db in pending:
            if verify_enc_key(enc_key, db["page1"]):
                found[db["rel"]] = {
                    "enc_key": enc_key.hex(),
                    "salt_hex": db["salt"].hex(),
                    "mode": "password",
                    "rounds": KDF_ITER,
                    "prf": prf,
                }
                seen.add(db["salt"])
    counters["found"] = len(found)
    counters["master_key"] = 1
    return True


def handle_hit(process, frame, salt_to_db, macsalt_to_db, found, seen, counters):
    try:
        password_ptr, password_len, salt_ptr, salt_len, prf, rounds = pbkdf_args(process, frame)
    except Exception:
        return False
    counters["hits"] += 1
    if salt_len != SALT_SIZE or password_len == 0 or password_len > 256:
        return False
    salt_arg = read_mem(process, salt_ptr, SALT_SIZE)
    if len(salt_arg) != SALT_SIZE:
        return False
    changed = False
    if rounds == KDF_ITER and salt_arg in salt_to_db:
        password = read_mem(process, password_ptr, password_len)
        if len(password) != password_len:
            return False
        counters["kdf_256k_salt_hits"] += 1
        enc_key = hashlib.pbkdf2_hmac("sha512", password, salt_arg, KDF_ITER, KEY_SIZE)
        verified = False
        for db in salt_to_db[salt_arg]:
            if not verify_enc_key(enc_key, db["page1"]):
                continue
            verified = True
            if db["rel"] in found:
                continue
            found[db["rel"]] = {
                "enc_key": enc_key.hex(),
                "salt_hex": db["salt"].hex(),
                "mode": "password",
                "rounds": rounds,
                "prf": prf,
            }
            seen.add(db["salt"])
            counters["found"] = len(found)
            changed = True
        if verified and not counters.get("master_key") and password_len == KEY_SIZE:
            changed = derive_all_from_master(
                password, prf, salt_to_db, found, seen, counters
            ) or changed
        return changed
    if rounds == 2 and salt_arg in macsalt_to_db and password_len == KEY_SIZE:
        enc_key = read_mem(process, password_ptr, KEY_SIZE)
        if len(enc_key) != KEY_SIZE:
            return False
        counters["mac_kdf_salt_hits"] += 1
        for db in macsalt_to_db[salt_arg]:
            if db["rel"] in found:
                continue
            if verify_enc_key(enc_key, db["page1"]):
                found[db["rel"]] = {
                    "enc_key": enc_key.hex(),
                    "salt_hex": db["salt"].hex(),
                    "mode": "enc_key",
                    "rounds": rounds,
                    "prf": prf,
                }
                seen.add(db["salt"])
                counters["found"] = len(found)
                changed = True
    return changed


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--exe", required=True)
    ap.add_argument("--root", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--timeout", type=float, default=300)
    ap.add_argument("--child-home", default="")
    args = ap.parse_args()

    dbs, salt_to_db, macsalt_to_db = build_db_maps(args.root)
    log("account root DBs: %d (unique salts: %d)" % (len(dbs), len(salt_to_db)))
    if not dbs:
        log("no encrypted DB found under db_storage; nothing to probe")
        write_result(
            args.out,
            dbs,
            salt_to_db,
            {},
            set(),
            {"hits": 0, "kdf_256k_salt_hits": 0, "mac_kdf_salt_hits": 0, "stops": 0, "found": 0, "master_key": 0, "exited": 0},
        )
        sys.exit(2)

    debugger = lldb.SBDebugger.Create()
    # 异步模式：同步 Continue() 会在影子停在登录界面时一直阻塞到超时被 SIGKILL，
    # 留下 LaunchServices 残留记录，导致真实微信无法启动。
    debugger.SetAsync(True)
    target = debugger.CreateTarget(args.exe)
    if not target.IsValid():
        raise RuntimeError("invalid target: " + args.exe)
    bp = target.BreakpointCreateByName("CCKeyDerivationPBKDF")
    if not bp.IsValid() or bp.GetNumLocations() == 0:
        raise RuntimeError("CCKeyDerivationPBKDF breakpoint did not resolve")
    launch_info = lldb.SBLaunchInfo([])
    if args.child_home:
        # 让影子微信读写克隆出来的 home，不触碰真实容器。
        launch_info.SetEnvironmentEntries(
            ["HOME=" + args.child_home, "CFFIXED_USER_HOME=" + args.child_home], True
        )
    listener = debugger.GetListener()
    err = lldb.SBError()
    process = target.Launch(launch_info, err)
    if not process.IsValid():
        raise RuntimeError("launch failed: %s" % err.GetCString())
    log("shadow launched pid=%d" % process.GetProcessID())

    found = {}
    seen = set()
    counters = {
        "hits": 0,
        "kdf_256k_salt_hits": 0,
        "mac_kdf_salt_hits": 0,
        "stops": 0,
        "found": 0,
        "master_key": 0,
        "exited": 0,
    }
    deadline = time.time() + args.timeout
    event = lldb.SBEvent()
    try:
        while time.time() < deadline:
            if not listener.WaitForEvent(1, event):
                continue
            if not lldb.SBProcess.EventIsProcessEvent(event):
                continue
            state = lldb.SBProcess.GetStateFromEvent(event)
            if state in (lldb.eStateExited, lldb.eStateCrashed, lldb.eStateDetached):
                counters["exited"] = 1
                log("shadow process exited")
                break
            if state != lldb.eStateStopped or lldb.SBProcess.GetRestartedFromEvent(event):
                continue
            counters["stops"] += 1
            changed = False
            for i in range(process.GetNumThreads()):
                thread = process.GetThreadAtIndex(i)
                if thread.GetStopReason() != lldb.eStopReasonBreakpoint:
                    continue
                changed = (
                    handle_hit(
                        process,
                        thread.GetFrameAtIndex(0),
                        salt_to_db,
                        macsalt_to_db,
                        found,
                        seen,
                        counters,
                    )
                    or changed
                )
            if changed:
                log("keys found: %d / %d DBs" % (len(found), len(dbs)))
                write_result(args.out, dbs, salt_to_db, found, seen, counters)
            if should_stop_early(found, seen, salt_to_db, counters):
                counters["early_stop"] = 1
                log("all keys derivable; stopping probe")
                break
            process.Continue()
        else:
            log("timeout waiting for PBKDF calls")
    finally:
        write_result(args.out, dbs, salt_to_db, found, seen, counters)
        try:
            if process.GetState() not in (lldb.eStateExited, lldb.eStateDetached):
                process.Kill()
                end = time.time() + 5
                while time.time() < end and process.GetState() != lldb.eStateExited:
                    listener.WaitForEvent(1, event)
        except Exception:
            pass
    log("done: found %d keys (hits=%d stops=%d)" % (len(found), counters["hits"], counters["stops"]))


if __name__ == "__main__":
    main()
