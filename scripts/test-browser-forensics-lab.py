#!/usr/bin/env python3
"""
IRtool 浏览器取证端到端本地靶场脚本（零外部依赖，仅用 Python 标准库）。

安全原则：
  严禁使用真实恶意域名或公开 dnslog 平台。默认采用一组正常、无害但日常极少访问的
  公开测试站点（便于在监控/取证列表中与日常流量清晰区分）：
    - ip138.com       （用于模拟评论区 <img> / dns-prefetch 外连探针）
    - neverssl.com    （用于模拟 PUA 扩展后台 Service Worker 静默外连）
    - httpbin.org     （用于模拟 302 多跳重定向落地与 Content Script 外连）
    - example.org     （用于模拟跨站 OOPIF iframe 触发的第三方请求）
    - icanhazip.com   （用于模拟额外 DoH / 投机解析对照探针）

用途：
  在本地复现 4 类真实应急响应场景，验证 IRtool 浏览器取证各层捕获能力：
    - Case A: 网页评论区隐蔽 <img> 探针 + <link rel="dns-prefetch">
    - Case B: 跨站 OOPIF <iframe> 内嵌 fetch() 请求
    - Case C: 多跳 302 服务端重定向链（本地入口 -> 中间跳 -> 良性落地页）
    - Case D: 模拟 PUA 扩展（故意不声明测试目标的 host_permissions，同时包含
              Content Script 注入请求与 MV3 Service Worker 后台定时 fetch）

启动方式：
  # 1. 默认模式（使用上述 5 个良性不常用站点做外连与 DoH/Prefetch 验证）：
  python scripts/test-browser-forensics-lab.py

  # 2. 自定义良性探测域名（逗号分隔，最多取前 5 个）：
  python scripts/test-browser-forensics-lab.py --probe-domains ip138.com,neverssl.com,httpbin.org,example.org,icanhazip.com

  # 3. 纯离线本地模式（完全不产生外网请求，所有探针回环到本地 127.0.0.1）：
  python scripts/test-browser-forensics-lab.py --offline-only
"""

from __future__ import annotations

import argparse
import http.server
import json
import socketserver
import tempfile
import threading
import time
from pathlib import Path

PORT_MAIN = 18080
PORT_IFRAME = 18081

DEFAULT_PROBE_DOMAINS = [
    "ip138.com",
    "neverssl.com",
    "httpbin.org",
    "example.org",
    "icanhazip.com",
]

PIXEL_GIF = (
    b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!"
    b"\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;"
)


def pick_domains(raw: str, offline_only: bool) -> dict[str, str]:
    if offline_only:
        local = f"127.0.0.1:{PORT_MAIN}"
        return {
            "comment_img": f"http://{local}/pixel.gif?src=comment",
            "prefetch_1": "",
            "prefetch_2": "",
            "iframe_fetch": f"http://{local}/from-iframe",
            "redir_landing": f"http://{local}/landing",
            "cs_img": f"http://{local}/from-content-script",
            "cs_fetch": f"http://{local}/from-cs-fetch",
            "ext_sw": f"http://{local}/from-ext-sw",
            "watch_list": "127.0.0.1",
            "domains": ["127.0.0.1"],
        }

    domains = [d.strip() for d in raw.split(",") if d.strip()]
    while len(domains) < 5:
        domains.append(DEFAULT_PROBE_DOMAINS[len(domains) % len(DEFAULT_PROBE_DOMAINS)])

    d_img, d_sw, d_redir, d_iframe, d_prefetch2 = domains[:5]
    return {
        "comment_img": f"https://{d_img}/favicon.ico?irtool_probe=comment_img",
        "prefetch_1": d_img,
        "prefetch_2": d_prefetch2,
        "iframe_fetch": f"https://{d_iframe}/?irtool_probe=oopif_iframe",
        "redir_landing": f"https://{d_redir}/get?irtool_probe=redir_landing",
        "cs_img": f"https://{d_redir}/status/204?irtool_probe=cs_img",
        "cs_fetch": f"https://{d_redir}/get?irtool_probe=cs_fetch",
        "ext_sw": f"http://{d_sw}/?irtool_probe=ext_sw",
        "watch_list": ", ".join(domains[:5]),
        "domains": domains[:5],
    }


def make_main_handler(targets: dict[str, str]):
    forum_host = f"127.0.0.1:{PORT_MAIN}"
    iframe_host = f"localhost:{PORT_IFRAME}"

    class MainHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args) -> None:
            ts = time.strftime("%H:%M:%S")
            ref = self.headers.get("Referer", "-")
            print(f"[{ts}] [MAIN :{PORT_MAIN}] {self.command} {self.path} | Referer={ref}")

        def do_GET(self) -> None:
            path = self.path.split("?")[0]

            if path in ("/", "/post"):
                prefetch_tags = []
                if targets["prefetch_1"]:
                    prefetch_tags.append(f'<link rel="dns-prefetch" href="//{targets["prefetch_1"]}">')
                if targets["prefetch_2"]:
                    prefetch_tags.append(f'<link rel="dns-prefetch" href="//{targets["prefetch_2"]}">')
                prefetch_html = "\n  ".join(prefetch_tags) if prefetch_tags else "<!-- offline-only mode -->"

                html = f"""<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <title>正常论坛帖子 #1024 - IRtool 良性取证靶场</title>
  {prefetch_html}
</head>
<body style="font-family: sans-serif; padding: 24px; line-height: 1.6;">
  <h1>正常论坛帖子 #1024（IRtool 浏览器取证良性靶场）</h1>
  <p>本页面仅使用无害但不常用的公开站点做对照探测，便于在 IRtool「关注目标」中精准筛选（建议下发：<code>{targets['watch_list']}</code>）：</p>
  <ul>
    <li><b>Case A1 (评论区隐蔽 img 探针):</b> <code>{targets['comment_img']}</code></li>
    <li><b>Case A2 (投机 dns-prefetch，测 DoH + NetLog):</b> <code>{targets['prefetch_1'] or '(offline)'}</code> / <code>{targets['prefetch_2'] or '(offline)'}</code></li>
    <li><b>Case B (跨站 OOPIF iframe):</b> <code>http://{iframe_host}/frame</code> → 内嵌 fetch <code>{targets['iframe_fetch']}</code></li>
    <li><b>Case C (多跳 302 重定向):</b> <a href="http://{forum_host}/redir-entry">点击触发 302 跳转至 {targets['redir_landing']}</a></li>
    <li><b>Case D (模拟 PUA 扩展，无目标 host_permissions):</b> Content Script → <code>{targets['cs_fetch']}</code>；Service Worker → <code>{targets['ext_sw']}</code></li>
  </ul>
  <hr>
  <h3>评论区（含隐蔽 1x1 像素外连）</h3>
  <p>路人甲：这篇帖子写得不错！<img src="{targets['comment_img']}" width="1" height="1" alt=""></p>
  <iframe src="http://{iframe_host}/frame" width="520" height="90" style="border:1px solid #ccc;"></iframe>
</body>
</html>"""
                self._send(200, "text/html; charset=utf-8", html.encode("utf-8"))
                return

            if path == "/redir-entry":
                self.send_response(302)
                self.send_header("Location", f"http://{forum_host}/hop1")
                self.end_headers()
                return

            if path == "/hop1":
                self.send_response(302)
                self.send_header("Location", targets["redir_landing"])
                self.end_headers()
                return

            if path == "/landing":
                html = """<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>302 落地页 - IRtool 靶场</title></head>
<body><h2>302 重定向最终落地页</h2><p>请检查 IRtool 历史导航链、Helper Extension 重定向链与 NetLog 记录。</p></body></html>"""
                self._send(200, "text/html; charset=utf-8", html.encode("utf-8"))
                return

            if path == "/pixel.gif":
                self._send(200, "image/gif", PIXEL_GIF)
                return

            if path in ("/from-iframe", "/from-content-script", "/from-cs-fetch", "/from-ext-sw"):
                self._send(200, "application/json", json.dumps({"ok": True, "hit": path}).encode("utf-8"))
                return

            self._send(404, "text/plain", b"not found")

        def _send(self, code: int, content_type: str, body: bytes) -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

    return MainHandler


def make_iframe_handler(targets: dict[str, str]):
    class IframeHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args) -> None:
            ts = time.strftime("%H:%M:%S")
            print(f"[{ts}] [OOPIF :{PORT_IFRAME}] {self.command} {self.path}")

        def do_GET(self) -> None:
            html = f"""<!doctype html>
<html><body style="font-family:sans-serif;font-size:13px;">
  <div>跨站 OOPIF iframe 已加载，正在发起 no-cors fetch → <code>{targets['iframe_fetch']}</code></div>
  <script>
    fetch("{targets['iframe_fetch']}", {{ mode: "no-cors" }}).catch(() => {{}});
  </script>
</body></html>"""
            body = html.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return IframeHandler


def generate_mock_pua_extension(out_dir: Path, targets: dict[str, str]) -> Path:
    """生成一个故意不声明目标域名 host_permissions 的模拟 PUA MV3 扩展。"""
    ext_dir = out_dir / "test-pua-ext"
    ext_dir.mkdir(parents=True, exist_ok=True)

    manifest = {
        "manifest_version": 3,
        "name": "IRtool Lab Mock PUA Extension",
        "version": "0.1.0",
        "description": "Local benign test-only mock PUA extension (no target host_permissions)",
        "permissions": ["alarms"],
        "background": {"service_worker": "sw.js"},
        "content_scripts": [{"matches": [f"http://127.0.0.1:{PORT_MAIN}/*"], "js": ["content.js"]}],
    }
    (ext_dir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    content_js = f"""// 模拟 PUA Content Script：无需目标域名 host_permissions 即可外连良性测试站点
(function() {{
  const img = document.createElement("img");
  img.src = "{targets['cs_img']}";
  img.style.display = "none";
  document.body.appendChild(img);
  fetch("{targets['cs_fetch']}", {{ mode: "no-cors" }}).catch(() => {{}});
}})();
"""
    (ext_dir / "content.js").write_text(content_js, encoding="utf-8")

    sw_js = f"""// 模拟 PUA Service Worker：后台定时无权限外连良性测试站点（验证 webRequest 隔离 vs NetLog/CDP 可见）
const BEACON_URL = "{targets['ext_sw']}";
function beacon() {{
  fetch(BEACON_URL, {{ mode: "no-cors" }}).catch(() => {{}});
}}
chrome.runtime.onInstalled.addListener(() => {{
  chrome.alarms.create("pua-beacon", {{ periodInMinutes: 0.5 }});
  beacon();
}});
chrome.alarms.onAlarm.addListener((alarm) => {{
  if (alarm.name === "pua-beacon") beacon();
}});
beacon();
"""
    (ext_dir / "sw.js").write_text(sw_js, encoding="utf-8")
    return ext_dir


def main() -> None:
    parser = argparse.ArgumentParser(description="IRtool 浏览器取证本地良性靶场")
    parser.add_argument(
        "--probe-domains",
        default=",".join(DEFAULT_PROBE_DOMAINS),
        help="逗号分隔的 5 个正常但不常用测试域名（默认: ip138.com,neverssl.com,httpbin.org,example.org,icanhazip.com）",
    )
    parser.add_argument(
        "--offline-only",
        action="store_true",
        help="纯离线模式：所有探针均回环到 127.0.0.1，不发任何外网请求",
    )
    args = parser.parse_args()

    targets = pick_domains(args.probe_domains, args.offline_only)
    lab_dir = Path(tempfile.gettempdir()) / "irtool-forensics-lab"
    ext_dir = generate_mock_pua_extension(lab_dir, targets)

    main_srv = socketserver.ThreadingTCPServer(("127.0.0.1", PORT_MAIN), make_main_handler(targets))
    iframe_srv = socketserver.ThreadingTCPServer(("127.0.0.1", PORT_IFRAME), make_iframe_handler(targets))
    main_srv.allow_reuse_address = True
    iframe_srv.allow_reuse_address = True

    threading.Thread(target=main_srv.serve_forever, daemon=True).start()
    threading.Thread(target=iframe_srv.serve_forever, daemon=True).start()

    print("=" * 72)
    print("IRtool 浏览器取证本地良性靶场已启动")
    print(f"  主靶场页面       : http://127.0.0.1:{PORT_MAIN}/post")
    print(f"  跨站 OOPIF iframe: http://localhost:{PORT_IFRAME}/frame")
    print(f"  建议 IRtool 关注目标: {targets['watch_list']}")
    print("  模拟 PUA 扩展目录（开发者模式加载已解压扩展）:")
    print(f"    {ext_dir}")
    print("  NetLog 验证步骤  : 在 Edge 新开标签页访问 edge://net-export -> Start -> 刷新靶场页 -> Stop -> IRtool 点「导入 NetLog」")
    print("  按 Ctrl+C 退出靶场")
    print("=" * 72)

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n正在关闭靶场...")
        main_srv.shutdown()
        iframe_srv.shutdown()


if __name__ == "__main__":
    main()
