#!/usr/bin/env python3
"""面板 HTTPS 入口：stdlib TLS 反向代理（独立实现，小内存）。

面板本体只听 127.0.0.1 明文，本进程在 8443 做 TLS 终止转发，
证书自签或 ACME 均可。无第三方依赖，常驻约 10MB。
用法：laobing_tls_proxy.py --listen 8443 --target 127.0.0.1:8787
      --cert cert.pem --key key.pem

关键：X-Forwarded-Proto 必须注入到 keep-alive 连接的每一个请求。
旧版只注入第一个请求，浏览器复用连接发 POST /api/login 时面板
按 http 比对 https Origin 直接 403，表现为登录空转（无痕/新连接正常）。
"""
import argparse
import socket
import ssl
import threading


def pump(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def _read_exactly(src, buf, n):
    while len(buf) < n:
        chunk = src.recv(65536)
        if not chunk:
            break
        buf += chunk
    return buf


def pump_requests(src, dst):
    """逐请求转发并注入 X-Forwarded-Proto: https。"""
    buf = b""
    try:
        while True:
            while b"\r\n\r\n" not in buf:
                chunk = src.recv(65536)
                if not chunk:
                    return
                buf += chunk
                if len(buf) > 262144:
                    return
            head, buf = buf.split(b"\r\n\r\n", 1)
            length = 0
            chunked = False
            for line in head.split(b"\r\n")[1:]:
                low = line.lower()
                if low.startswith(b"content-length:"):
                    try:
                        length = int(low.split(b":", 1)[1].strip())
                    except ValueError:
                        length = 0
                elif low.startswith(b"transfer-encoding:") and b"chunked" in low:
                    chunked = True
            if b"x-forwarded-proto" not in head.lower():
                first, _, rest = head.partition(b"\r\n")
                head = first + b"\r\nX-Forwarded-Proto: https"
                if rest:
                    head += b"\r\n" + rest
            if chunked:
                # 面板 API 不用 chunked 请求；原样透传剩余流
                dst.sendall(head + b"\r\n\r\n" + buf)
                pump(src, dst)
                return
            buf = _read_exactly(src, buf, length)
            body, buf = buf[:length], buf[length:]
            dst.sendall(head + b"\r\n\r\n" + body)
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
        upstream.settimeout(300)
    except OSError:
        client.close()
        return
    threading.Thread(target=pump_requests, args=(client, upstream),
                     daemon=True).start()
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
    srv.listen(128)
    print(f"[tls] https://0.0.0.0:{args.listen} -> {args.target}", flush=True)
    # 并发上限：扫描器空连接（只建 TCP 不发 ClientHello）靠握手超时回收，
    # 但无上限时海量空连接可耗尽线程/文件描述符。全局 200 + 单 IP 20，
    # 超限直接关连接，正常用户（浏览器数个连接）不受影响。
    sem = threading.Semaphore(200)
    per_ip = {}
    per_ip_lock = threading.Lock()

    def serve(conn, ip):
        # 握手在子线程+10s 超时内完成：旧版 accept 主循环同步握手，
        # 一个空连接就能堵死入口（2026-12-13/14 两次实测）。
        try:
            conn.settimeout(10)
            tls_conn = ctx.wrap_socket(conn, server_side=True)
            tls_conn.settimeout(300)
        except (ssl.SSLError, OSError):
            conn.close()
        else:
            try:
                handle(tls_conn, (host, int(port)))
            except Exception:
                pass
        finally:
            sem.release()
            with per_ip_lock:
                per_ip[ip] = per_ip.get(ip, 1) - 1
                if per_ip[ip] <= 0:
                    per_ip.pop(ip, None)

    while True:
        conn, addr = srv.accept()
        ip = addr[0] if addr else "?"
        if not sem.acquire(blocking=False):
            conn.close()
            continue
        with per_ip_lock:
            if per_ip.get(ip, 0) >= 20:
                sem.release()
                conn.close()
                continue
            per_ip[ip] = per_ip.get(ip, 0) + 1
        threading.Thread(target=serve, args=(conn, ip), daemon=True).start()


if __name__ == "__main__":
    main()
