"""A real localhost HTTPS exchange with certificate checks and TLS 1.3."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import tempfile
import threading
import urllib.request

from demo_support import require
from tls_support import contexts


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        payload = json.dumps({
            "message": "Hello over HTTPS",
            "tls_version": self.connection.version(),
            "cipher": self.connection.cipher()[0],
        }).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        pass


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="https-demo-") as directory:
        server_context, client_context = contexts(Path(directory))
        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            server.socket = server_context.wrap_socket(server.socket, server_side=True)
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                url = f"https://localhost:{server.server_port}/"
                opener = urllib.request.build_opener(
                    urllib.request.ProxyHandler({}),
                    urllib.request.HTTPSHandler(context=client_context),
                )
                with opener.open(url, timeout=10) as response:
                    payload = json.loads(response.read())
                require(payload["tls_version"] == "TLSv1.3", "TLS 1.3 was not negotiated")
                require(client_context.check_hostname, "Hostname checking was disabled")
                print("Connected to:", url)
                print("Decrypted HTTP response:", json.dumps(payload, indent=2))
                print("PASS: certificate-verified HTTPS with TLS 1.3")
                print("TLS encrypts network records internally; JSON above is shown after decryption.")
                print("HTTPS terminates at the server; private message content also needs E2EE.")
            finally:
                server.shutdown()
                worker.join(timeout=10)


if __name__ == "__main__":
    main()
