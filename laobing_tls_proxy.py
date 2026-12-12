#!/usr/bin/env python3
"""面板 HTTPS 入口：stdlib TLS 反向代理（独立实现，小内存）。

面板本体只听 127.0.0.1 明文，本进程在 8443 做 TLS 终止转发，
证书自签或 ACME 均可。无第三方依赖，常驻约 10MB。
用法：laobing_tls_proxy.py --listen 8443 --target 127.0.0.1:8787
      --cert cert.pem --key key.pem
"""
import argparse
import socket
import ssl
import threading


def pump(src, dst, inject_https=False):
    first = True
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            if first and inject_https and b"\r\n" in data:
                # 告诉面板本体这是 HTTPS 入口，否则来源校验会拒浏览器登录
                head, _, rest = data.partition(b"\r\n")
                if b"x-forwarded-proto" not in data.lower():
                    data = head + b"\r\nX-Forwarded-Proto: https\r\n" + rest
            first = False
            dst.sendall(data)
    except OSError:
        pass
    finally:
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def handle(client, target):
    try:
        upstream = socket.create_connection(target, timeout=10)
    except OSError:
        client.close()
        return
    threading.Thread(target=pump, args=(client, upstream, True), daemon=True).start()
    pump(upstream, client)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", type=int, default=8443)
    ap.add_argument("--target", default="127.0.0.1:8787")
    ap.add_argument("--cert", required=True)
    ap.add_argument("--key", required=True)
    args = ap.parse_args()
    host, port = args.target.rsplit(":", 1)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(args.cert, args.key)
    srv = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    except OSError:
        pass
    srv.bind(("::", args.listen))
    srv.listen(64)
    print(f"[tls] https://0.0.0.0:{args.listen} -> {args.target}", flush=True)
    while True:
        conn, _ = srv.accept()
        try:
            tls_conn = ctx.wrap_socket(conn, server_side=True)
        except (ssl.SSLError, OSError):
            conn.close()
            continue
        threading.Thread(target=handle, args=(tls_conn, (host, int(port))),
                         daemon=True).start()


if __name__ == "__main__":
    main()
