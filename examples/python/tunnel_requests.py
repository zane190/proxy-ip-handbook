"""单次 HTTPS 健康检查。默认只连接本机模拟服务，不读取系统代理和账号。"""
import argparse
import json
import os
import re
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import requests

DEMO_URL = "https://health.example.invalid/health"
LIMIT = 16 * 1024


@dataclass(frozen=True)
class Result:
    tag: str
    hint: str


def live_config():
    """仅支持 HTTP 代理白名单入口 + 无参数 HTTPS 测试页。"""
    entry = os.getenv("TUNNEL_ENTRY", "").strip()
    target = os.getenv("HEALTH_URL", "").strip()
    if not re.fullmatch(r"[A-Za-z0-9.-]+:[0-9]{1,5}", entry):
        raise ValueError("TUNNEL_ENTRY 只填域名或 IPv4:端口，勿填密码或提取链接。")
    host, port = entry.split(":")
    if not 1 <= int(port) <= 65535 or not host.strip("."):
        raise ValueError("请核对代理入口和端口。")
    if not re.fullmatch(r"https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?(?:/[A-Za-z0-9._/-]*)?", target):
        raise ValueError("HEALTH_URL 只接受不含凭据、查询参数和片段的 HTTPS 地址。")
    try:
        parts = urlsplit(target)
        if not parts.hostname or not parts.hostname.strip(".") or parts.port == 0:
            raise ValueError
    except ValueError:
        raise ValueError("请核对测试页主机和端口。") from None
    return "http://" + entry, target


def diagnose(status, retry_after=None):
    if status == 407:
        return Result("AUTH", "407：核对代理授权方式和实际出站地址。")
    if status == 429:
        hint = "429：暂停请求，核对限流方和恢复规则。"
        if retry_after and re.fullmatch(r"[0-9]{1,9}", retry_after):
            hint += f" Retry-After 指示至少等待 {retry_after} 秒。"
        elif retry_after:
            hint += " 核对 Retry-After 日期或格式。"
        return Result("RATE", hint)
    if status == 403:
        return Result("DENIED", "403：暂停并核对拒绝方、目标与权限。")
    return Result("HTTP", f"HTTP {status}：不符合此测试页的 200 约定。")


def check(proxy, url, timeout=(5, 10)):
    """仅一次 GET。禁止直接回退，不打印 URL、异常原文或响应正文。"""
    try:
        with requests.Session() as session:
            session.trust_env = False
            with session.get(url, proxies={"http": proxy, "https": proxy},
                             timeout=timeout, verify=True, allow_redirects=False,
                             stream=True) as r:
                if r.status_code != 200:
                    return diagnose(r.status_code, r.headers.get("Retry-After"))
                mime = r.headers.get("Content-Type", "").split(";")[0].strip().lower()
                if mime != "application/json":
                    return Result("CONTENT", "HTTP 200，但不是约定的 JSON。检查登录页或重定向。")
                data = bytearray()
                for chunk in r.iter_content(2048):
                    if len(data) + len(chunk) > LIMIT:
                        return Result("CONTENT", "健康检查响应超过 16 KiB，停止读取。")
                    data.extend(chunk)
                try:
                    payload = json.loads(data)
                except (ValueError, RecursionError):
                    return Result("CONTENT", "HTTP 200，但无法解析 JSON。")
                if not isinstance(payload, dict) or payload.get("ok") is not True:
                    return Result("CONTENT", "HTTP 200，但 ok 字段不是布尔值 true。")
                return Result("OK", "HTTP 200，内容符合约定。")
    except requests.exceptions.SSLError:
        return Result("TLS", "证书或 TLS 握手失败；请勿关闭证书校验。")
    except requests.exceptions.Timeout:
        return Result("TIMEOUT", "等待超时。按连接、建隧道和读取阶段核对日志。")
    except requests.exceptions.RequestException as exc:
        # HTTPS CONNECT 失败时，Requests 可能只在包装后的异常中保留状态码。
        match = re.search(r"Tunnel connection failed:\s*(\d{3})\b", str(exc))
        if match:
            result = diagnose(int(match[1]))
            return Result(result.tag, "CONNECT 阶段：" + result.hint)
        if "timed out" in str(exc).lower():
            return Result("TIMEOUT", "等待超时，检查各阶段时限。")
        return Result("NETWORK", "连接失败，检查入口协议、端口和脱敏日志。")


@contextmanager
def local_stub(case):
    """回环地址上的应答器，不转发、不解析真实目标，也不记录请求。"""
    release = threading.Event()
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_CONNECT(self):
            seen.append("CONNECT")
            if case == "timeout":
                release.wait(3)
                return
            self.send_response(407)
            self.send_header("Proxy-Authenticate", 'Basic realm="local-demo"')
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self):
            seen.append("GET")
            status, mime, body = {
                "429": (429, "text/plain", b""),
                "login": (200, "text/html", b"<html>Sign in</html>"),
                "ok": (200, "application/json", b'{"ok":true}'),
            }[case]
            self.send_response(status)
            if status == 429:
                self.send_header("Retry-After", "30")
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        t = threading.Thread(target=server.serve_forever, args=(0.03,), daemon=True)
        t.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}", seen
        finally:
            release.set()
            server.shutdown()
            t.join()


CASES = {"407": "AUTH", "429": "RATE", "timeout": "TIMEOUT", "login": "CONTENT", "ok": "OK"}


def simulate(case):
    # 407/超时走实际 CONNECT；其余在本机用普通 HTTP 模拟响应，不伪造证书。
    connect = case in ("407", "timeout")
    url = DEMO_URL if connect else DEMO_URL.replace("https:", "http:")
    with local_stub(case) as (proxy, seen):
        result = check(proxy, url, (0.5, 0.5) if case == "timeout" else (2, 2))
    return result, seen


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    choice = parser.add_mutually_exclusive_group()
    choice.add_argument("--live", action="store_true", help="仅对已获准的健康检查页执行一次 GET")
    choice.add_argument("--demo", choices=list(CASES) + ["all"], help="离线模拟，默认 all")
    args = parser.parse_args()
    if args.live:
        try:
            proxy, target = live_config()
        except ValueError as exc:
            parser.error(str(exc))
        result = check(proxy, target)
        print(f"[单次检查] {result.tag} | {result.hint}")
        return 0 if result.tag == "OK" else 1

    passed = True
    for case in CASES if args.demo in (None, "all") else [args.demo]:
        result, seen = simulate(case)
        print(f"[本地模拟 {case}] {result.tag} | {result.hint}")
        passed &= result.tag == CASES[case] and len(seen) == 1
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
