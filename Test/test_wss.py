"""Encrypted message relay through a real, certificate-verified TLS 1.3 WebSocket."""

import argparse
import json
import multiprocessing
from pathlib import Path
import ssl
import sys
import tempfile
import threading

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from websockets.sync.client import connect
from websockets.sync.server import serve

from demo_support import decrypt, encrypt, require
from tls_support import contexts


def relay(connection):
    # This handler has no message key and only forwards the encrypted envelope.
    packet = connection.recv(timeout=10)
    print("Relay receives after TLS termination (still content-encrypted):", packet, flush=True)
    connection.send(packet)


def serve_relay(directory: str, ready, stop) -> None:
    # Spawned separately: only certificate directory, readiness pipe, and shutdown
    # event are passed in. The client's E2EE key never enters this process.
    server_context, _ = contexts(Path(directory))
    with serve(relay, "127.0.0.1", 0, ssl=server_context) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            ready.send(server.socket.getsockname()[1])
            ready.close()
            stop.wait(timeout=30)
        finally:
            server.shutdown()
            worker.join(timeout=10)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--message", default="Only the local client decrypts this private message.")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="wss-demo-") as directory:
        process_context = multiprocessing.get_context("spawn")
        receive, send = process_context.Pipe(duplex=False)
        stop = process_context.Event()
        process = process_context.Process(target=serve_relay, args=(directory, send, stop))
        # multiprocessing normally copies sys.argv into the spawned child. Exclude
        # the client's --message value from the relay's preparation data as well.
        original_arguments = sys.argv
        try:
            sys.argv = [str(Path(__file__).resolve())]
            process.start()
        finally:
            sys.argv = original_arguments
        send.close()
        try:
            require(receive.poll(15), "Relay failed to start within 15 seconds")
            port = receive.recv()
            client_context = ssl.create_default_context(cafile=str(Path(directory) / "localhost.pem"))
            client_context.minimum_version = ssl.TLSVersion.TLSv1_3
            key = AESGCM.generate_key(bit_length=128)
            context = "local-demo:wss:alice-bob"
            packet = encrypt(args.message.encode("utf-8"), key, context)
            uri = f"wss://localhost:{port}/"
            with connect(uri, ssl=client_context, proxy=None, open_timeout=10) as client:
                require(client.socket.version() == "TLSv1.3", "TLS 1.3 was not negotiated")
                client.send(json.dumps(packet))
                echoed = json.loads(client.recv(timeout=10))
            recovered = decrypt(echoed, key, context).decode("utf-8")
            require(recovered == args.message, "Relayed message changed")
            print("Client decrypts:", repr(recovered))
            print("PASS: TLS 1.3 WSS relay with a separate AES-128-GCM content layer")
            print("The content key stays in the client process. The relay is a separate process.")
            print("The content layer uses a local demo key, not an MLS group.")
        finally:
            receive.close()
            stop.set()
            process.join(timeout=10)
            if process.is_alive():
                process.terminate()
                process.join(timeout=5)


if __name__ == "__main__":
    main()
