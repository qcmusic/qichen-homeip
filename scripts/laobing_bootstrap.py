#!/usr/bin/env python3
"""云上老兵 · 家宽版首次启动引导（安装器调用，独立实现）。

职责：
- 生成随机面板路径/账号/密码、随机 SOCKS5 密码（无公开默认值）
- 检测服务器所在国家，默认优先地区=本国（同国节点延迟最低；
  本国无合格节点时阵容自动邻国容差并打「国家不同」标签，
  本国恢复后自动换回——见 laobing_seed.select_standby）
- 导入种子快照，装完池子非空
- 打印 JSON 摘要给安装器展示（仅首次生成时含明文口令）
幂等：已有 ui_auth.json 时不重置口令。
"""
import argparse
import hashlib
import json
import secrets
import shutil
import sys
import urllib.request
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(APP_DIR))


def detect_country():
    for url in ("https://ipapi.co/country/", "https://ipinfo.io/country"):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "laobing-homeip"})
            with urllib.request.urlopen(req, timeout=4) as r:
                code = r.read().decode().strip().upper()
            if len(code) == 2 and code.isalpha():
                return code
        except Exception:
            continue
    return ""


def hash_password(password):
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000)
    return f"pbkdf2-sha256$600000${salt.hex()}${digest.hex()}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", required=True)
    ap.add_argument("--host", default="")
    ap.add_argument("--panel-port", type=int, default=8787)
    ap.add_argument("--proxy-port", type=int, default=8500)
    ap.add_argument("--country", default="auto", help="auto 或两字母国家代码，空=不设")
    ap.add_argument("--seed", default="")
    args = ap.parse_args()
    data = Path(args.data_dir)
    data.mkdir(parents=True, exist_ok=True)
    summary = {"data_dir": str(data), "first_run": False}

    country = detect_country() if args.country == "auto" else args.country.upper()
    summary["server_country"] = country

    auth_file = data / "ui_auth.json"
    if auth_file.exists():
        cfg = json.loads(auth_file.read_text())
        summary.update(username=cfg.get("username", ""),
                       secret_path=cfg.get("secret_path", ""))
    else:
        username = "laobing" + secrets.token_hex(2)
        password = secrets.token_urlsafe(15)
        cfg = {
            "username": username,
            "secret_path": secrets.token_hex(12),
            "password_hash": hash_password(password),
            "host": "127.0.0.1",
            "port": args.panel_port,
            "proxy_port": args.proxy_port,
            # auto + 本国优先：不硬锁国家，本国无合格节点自动邻国容差
            "routing_mode": "auto",
            "force_country": "",
            "routing_ip_type": "residential",
            "connection_enabled": True,
            "fixed_node_id": "",
            "favorite_node_ids": [],
            "fav_fail_fallback": True,
            "discovery_countries": [],
            "server_country": country,
        }
        auth_file.write_text(json.dumps(cfg, ensure_ascii=False, indent=2))
        auth_file.chmod(0o600)
        summary.update(first_run=True, username=username, password=password,
                       secret_path=cfg["secret_path"])

    # 五协议 + 代理设置（借用自研功能层生成，口令随机）
    import laobing_features as feat
    settings_file = data / feat.SETTINGS_NAME
    if not settings_file.exists():
        import os
        if args.host:
            os.environ["LAOBING_HOST"] = args.host
        s = feat.load_settings(data)
        s["proxy"]["proxy_port"] = args.proxy_port
        s["proxy"]["preferred_region"] = country
        s["proxy"]["routing_mode"] = "auto"
        s["home_socks"] = {"server": "127.0.0.1", "port": args.proxy_port,
                           "username": s["proxy"]["socks_username"],
                           "password": s["proxy"]["socks_password"]}
        feat.save_settings(data, s)
        summary["socks_username"] = s["proxy"]["socks_username"]
        summary["socks_password"] = s["proxy"]["socks_password"]
    else:
        s = json.loads(settings_file.read_text())
        # 旧装优选为空时补默认=服务器所在国（不覆盖用户已选）
        if country and not s.get("proxy", {}).get("preferred_region"):
            s.setdefault("proxy", {})["preferred_region"] = country
            settings_file.write_text(json.dumps(s, ensure_ascii=False, indent=2))
        summary["socks_username"] = s.get("proxy", {}).get("socks_username", "")

    # 种子快照导入
    if args.seed and Path(args.seed).exists():
        import laobing_seed as seed
        pool = seed.load_pool(args.seed)
        dest = data / "seed_pool.json.gz"
        if not dest.exists():
            import gzip as _gz
            raw = Path(args.seed).read_bytes()
            if raw[:2] == b"\x1f\x8b":
                dest.write_bytes(raw)
            else:
                dest.write_bytes(_gz.compress(raw))
        summary["seed"] = seed.pool_stats(pool)
    print(json.dumps(summary, ensure_ascii=False))


if __name__ == "__main__":
    main()
