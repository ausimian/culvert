#!/usr/bin/env python3
"""Run the Lean executable against local Python/OpenSSL peers."""

import concurrent.futures
import os
import shlex
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def openssl(directory, *args):
    subprocess.run(
        [os.environ.get("OPENSSL", "openssl"), *args],
        cwd=directory, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )


def create_certs(directory):
    openssl(directory, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
            "-subj", "/CN=tls-stream test CA", "-keyout", "ca.key", "-out", "ca.pem")
    openssl(directory, "req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj",
            "/CN=localhost", "-keyout", "server.key", "-out", "server.csr")
    (directory / "server.ext").write_text(
        "basicConstraints=CA:FALSE\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectAltName=DNS:localhost,IP:127.0.0.1\n"
    )
    openssl(directory, "x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey",
            "ca.key", "-CAcreateserial", "-extfile", "server.ext", "-days", "1",
            "-out", "server.pem")
    (directory / "index").touch()
    (directory / "serial").write_text("01\n")
    (directory / "ca.cnf").write_text(
        "[ ca ]\ndefault_ca = test\n[test]\ndatabase = index\nserial = serial\n"
        "new_certs_dir = .\ncertificate = ca.pem\nprivate_key = ca.key\n"
        "default_md = sha256\npolicy = names\n[names]\ncommonName = supplied\n"
    )
    openssl(directory, "ca", "-batch", "-config", "ca.cnf", "-in", "server.csr",
            "-extfile", "server.ext", "-startdate", "20190101000000Z",
            "-enddate", "20200101000000Z", "-out", "expired.pem")


def run_engine(directory):
    repo = Path(__file__).resolve().parents[1]
    prefix = Path(subprocess.check_output(["lean", "--print-prefix"], text=True).strip())
    lean_lib = prefix / "lib" / "lean"
    native = directory / "engine-test"
    def flags_for(kind, *options):
        override = os.environ.get(f"TLS_STREAM_OPENSSL_{kind}")
        if override is not None:
            return override.splitlines()
        return shlex.split(subprocess.check_output(
            ["pkg-config", f"--{kind.lower()}", *options, "openssl >= 3.5"], text=True
        ))

    cflags = flags_for("CFLAGS")
    if sys.platform.startswith("linux"):
        libraries = flags_for("LIBS", "--static")
        if "TLS_STREAM_OPENSSL_LIBS" not in os.environ:
            libdir = Path(subprocess.check_output(
                ["pkg-config", "--variable=libdir", "openssl >= 3.5"], text=True
            ).strip())
            archives = {"-lssl": libdir / "libssl.a", "-lcrypto": libdir / "libcrypto.a"}
            libraries = [archives.get(lib, lib) for lib in libraries]
        libraries.append("-Wl,--exclude-libs,ALL")
    else:
        libraries = flags_for("LIBS")
    sanitizer = ["-g", "-fsanitize=address,undefined"] if os.environ.get("TLS_TEST_SANITIZE") else []
    cc = [os.environ.get("CC", "cc"), "-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread",
          *sanitizer, f"-I{prefix / 'include'}", *cflags]
    shim = directory / "engine-shim.o"
    subprocess.run(
        [*cc, "-DSSL_CTX_load_verify_locations=count_pem_load",
         "-DSSL_CTX_set_default_verify_paths=count_system_load",
         "-c", repo / "native/tls_shim.c", "-o", shim],
        check=True,
    )
    subprocess.run(
        [*cc, repo / "Tests/engine.c", shim, *libraries,
         f"-L{lean_lib}", f"-Wl,-rpath,{lean_lib}", "-lleanshared", "-o", native],
        check=True,
    )
    rotating_ca = directory / "rotating-ca.pem"
    rotating_ca.write_bytes((directory / "ca.pem").read_bytes())
    openssl(directory, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
            "-subj", "/CN=another test CA", "-keyout", "other-ca.key", "-out", "other-ca.pem")
    subprocess.run([native, rotating_ca, directory / "server.pem",
                    directory / "server.key", directory / "other-ca.pem"],
                   check=True, timeout=10,
                   env={**os.environ, "SSL_CERT_FILE": str(rotating_ca), "SSL_CERT_DIR": ""})
    print("passed in-memory engine", flush=True)


def read_exactly(sock, count):
    data = bytearray()
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise ValueError("client disconnected before sending the expected bytes")
        data.extend(chunk)
    return data


def fragment_peer(raw, ctx):
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    peer = ctx.wrap_bio(incoming, outgoing, server_side=True)

    def flush():
        while outgoing.pending:
            raw.sendall(outgoing.read(37))
            time.sleep(0.0005)

    def run(action):
        while True:
            try:
                answer = action()
            except ssl.SSLWantReadError:
                flush()
                data = raw.recv(257)
                if not data:
                    raise ValueError("client disconnected during TLS")
                incoming.write(data)
            else:
                flush()
                return answer

    run(peer.do_handshake)
    message = bytearray()
    while len(message) < 8:
        message.extend(run(lambda: peer.read(8 - len(message))))
    run(lambda: peer.write(message))
    run(peer.unwrap)


def serve(listener, ctx, mode, names):
    raw, _ = listener.accept()
    with raw:
        raw.settimeout(8)
        if mode in {"timeout", "cancel"}:
            while raw.recv(16384):
                pass
            return
        if mode in {"starttls", "managed", "upgrade-fail", "prefix", "denied"}:
            assert read_exactly(raw, 10) == b"STARTTLS\r\n"
            if mode == "denied":
                raw.sendall(b"550 Denied\n")
                return
            if mode == "prefix":
                raw.sendall(b"220 Ready\r\n" + bytes.fromhex("15030300020228"))
                try:
                    while raw.recv(16384):
                        pass
                except ConnectionResetError:
                    pass
                return
            raw.sendall(b"220 Ready\r\n")
        if mode == "fragment":
            fragment_peer(raw, ctx)
            return
        try:
            peer = ctx.wrap_socket(raw, server_side=True)
        except (ssl.SSLError, ConnectionResetError):
            if mode in {"untrusted", "wrong-host", "expired", "upgrade-fail"}:
                return
            raise
        with peer:
            if mode == "ip":
                assert names == [None], names
            else:
                assert names == ["localhost"], names
            if mode == "truncated":
                os.close(peer.detach())
                return
            if mode in {"abort", "abort-write", "shutdown-timeout"}:
                if mode == "shutdown-timeout":
                    time.sleep(0.25)
                try:
                    assert peer.recv(16384) == b""
                except (BrokenPipeError, ConnectionResetError):
                    pass
                return
            if mode == "final-data":
                peer.sendall(b"final")
            elif mode == "duplex":
                size = 2 * 1024 * 1024
                # Use the server thread for TLS reads; the peer can safely do a
                # large write before reading while the Lean side drives both.
                peer.sendall(b"B" * size)
                assert read_exactly(peer, size) == b"A" * size
            else:
                expected = b"message!" if mode == "selector" else b"lean tls"
                assert read_exactly(peer, len(expected)) == expected
                peer.sendall(expected)
            peer.unwrap().close()


def run_case(executable, directory, mode):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    cert = "expired.pem" if mode == "expired" else "server.pem"
    context.load_cert_chain(directory / cert, directory / "server.key")
    if mode == "tls12":
        context.maximum_version = ssl.TLSVersion.TLSv1_2
    names = []
    context.set_servername_callback(lambda _socket, name, _ctx: names.append(name))
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(8)
        port = listener.getsockname()[1]
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            peer = pool.submit(serve, listener, context, mode, names)
            client = subprocess.run(
                [executable, mode, str(port), directory / "ca.pem"],
                timeout=12, capture_output=True, text=True,
            )
            if client.returncode:
                raise RuntimeError(f"{mode}: Lean client failed ({client.returncode})\n"
                                   f"{client.stdout}{client.stderr}")
            peer.result(timeout=9)
    print(f"passed {mode}", flush=True)


def main():
    executable, *modes = sys.argv[1:]
    with tempfile.TemporaryDirectory(prefix="tls-stream-") as directory:
        directory = Path(directory)
        create_certs(directory)
        if not modes or "engine" in modes:
            run_engine(directory)
        cases = modes or [
            "echo", "ip", "dns", "tls12", "fragment", "duplex", "selector",
            "starttls", "managed", "denied", "upgrade-fail", "prefix", "wrong-host",
            "untrusted", "expired", "truncated", "timeout", "cancel", "abort",
            "abort-write", "final-data", "shutdown-timeout",
        ]
        for mode in cases:
            if mode != "engine":
                run_case(executable, directory, mode)


if __name__ == "__main__":
    main()
