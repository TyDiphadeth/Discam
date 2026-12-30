"""Real Web Crypto file test; optional Node mode is explicitly not a browser test."""

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import shutil
import subprocess
import threading

from demo_support import b64, require, unb64


class EmptyPage(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/":
            self.send_error(404)
            return
        page = b"<!doctype html><meta charset=utf-8><title>Local Web Crypto test</title>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Security-Policy", "default-src 'none'; connect-src 'none'")
        self.send_header("Content-Length", str(len(page)))
        self.end_headers()
        self.wfile.write(page)

    def log_message(self, *args):
        pass


def in_browser(source: str, data: str, browser_name: str):
    try:
        from playwright.sync_api import Error, sync_playwright
    except ImportError:
        print("NOT RUN: Playwright is missing; no browser encryption test has passed.")
        print("Install: python -m pip install playwright")
        print("Then: python -m playwright install chromium")
        return None
    with sync_playwright() as playwright:
        try:
            browser = getattr(playwright, browser_name).launch()
        except Error as error:
            if "Executable doesn't exist" not in str(error):
                raise
            print(f"NOT RUN: {browser_name} browser executable is missing.")
            print(f"Install: python -m playwright install {browser_name}")
            return None
        try:
            with ThreadingHTTPServer(("127.0.0.1", 0), EmptyPage) as server:
                worker = threading.Thread(target=server.serve_forever, daemon=True)
                worker.start()
                try:
                    origin = f"http://127.0.0.1:{server.server_port}/"
                    page = browser.new_page()
                    unexpected = []

                    def restrict_network(route):
                        request = route.request
                        if request.url == origin and request.method == "GET":
                            route.continue_()
                        else:
                            unexpected.append(f"{request.method} {request.url.split('?')[0]}")
                            route.abort()

                    page.route("**/*", restrict_network)
                    page.goto(origin)
                    require(page.evaluate("globalThis.isSecureContext"), "Web Crypto requires a secure context")
                    result = page.evaluate(source, data)
                    require(not unexpected, "Browser attempted unexpected network access")
                    print(f"Runtime: real {browser_name} browser")
                    print("PASS: page only fetched static HTML; no file data or secret keys were uploaded")
                    return result
                finally:
                    server.shutdown()
                    worker.join(timeout=10)
        finally:
            browser.close()


def in_node(source: str, data: str):
    node = shutil.which("node")
    if node is None:
        print("NOT RUN: Node.js is missing.")
        return None
    program = (
        "const task = JSON.parse(require('node:fs').readFileSync(0, 'utf8'));"
        "const run = eval('(' + task.source + ')');"
        "run(task.data).then(result => process.stdout.write(JSON.stringify(result)))"
        ".catch(error => { console.error(error); process.exitCode = 1; });"
    )
    process = subprocess.run([node, "-e", program], input=json.dumps({"source": source, "data": data}),
                             text=True, encoding="utf-8", capture_output=True, timeout=30, check=True)
    print("Runtime: Node.js Web Crypto (does not establish browser compatibility)")
    return json.loads(process.stdout)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, help="Optional local file instead of the sample")
    parser.add_argument("--runtime", choices=["browser", "node"], default="browser")
    parser.add_argument("--browser", choices=["chromium", "firefox", "webkit"], default="chromium")
    args = parser.parse_args()
    data = args.input.read_bytes() if args.input else b"Private attachment encrypted with Web Crypto.\n"
    source = Path(__file__).with_name("browser_webcrypto.js").read_text(encoding="utf-8")
    result = in_node(source, b64(data)) if args.runtime == "node" else in_browser(source, b64(data), args.browser)
    if result is None:
        return 2
    require(unb64(result["decrypted_b64"]) == data, "Unexpected decrypted result")
    print(json.dumps(result, indent=2))
    print("Secret AES key is non-extractable and never leaves the encryption runtime.")
    print("Decrypted bytes are returned only to this local test runner, not an application backend.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
