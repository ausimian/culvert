#!/usr/bin/env python3
"""Run the Lean executable against local Python/OpenSSL peers, and the engine test."""

import argparse
import concurrent.futures
import os
import socket
import ssl
import struct
import subprocess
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
            "-subj", "/CN=culvert test CA", "-keyout", "ca.key", "-out", "ca.pem")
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
    # A self-signed certificate with no usable name, like a device's lockdown certificate,
    # for pinning. It is also saved as DER, and again self-signed with an expired period.
    openssl(directory, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-days", "2", "-subj", "/CN=culvert test device",
            "-keyout", "device.key", "-out", "device.pem")
    openssl(directory, "x509", "-in", "device.pem", "-outform", "DER", "-out", "device.der")
    openssl(directory, "req", "-new", "-key", "device.key", "-subj", "/CN=culvert test device",
            "-out", "device.csr")
    openssl(directory, "ca", "-batch", "-config", "ca.cnf", "-selfsign", "-keyfile",
            "device.key", "-notext", "-in", "device.csr", "-startdate", "20190101000000Z",
            "-enddate", "20200101000000Z", "-out", "device-expired.pem")
    # Client certificates: one issued by the test CA, one through an intermediate, and the
    # first one's key encrypted, which the client must refuse rather than prompt for.
    (directory / "client.ext").write_text("basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\n")
    (directory / "intermediate.ext").write_text(
        "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n")
    for name, subject, issuer, ext in [
            ("client", "culvert test client", "ca", "client.ext"),
            ("intermediate", "culvert test intermediate", "ca", "intermediate.ext"),
            ("chained", "culvert test chained client", "intermediate", "client.ext")]:
        openssl(directory, "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                "-nodes", "-subj", f"/CN={subject}", "-keyout", f"{name}.key",
                "-out", f"{name}.csr")
        openssl(directory, "x509", "-req", "-in", f"{name}.csr", "-CA", f"{issuer}.pem",
                "-CAkey", f"{issuer}.key", "-CAcreateserial", "-extfile", ext, "-days", "1",
                "-out", f"{name}.pem")
    (directory / "chained-bundle.pem").write_bytes(
        (directory / "chained.pem").read_bytes() + (directory / "intermediate.pem").read_bytes())
    openssl(directory, "pkey", "-in", "client.key", "-aes256", "-passout", "pass:culvert",
            "-out", "client-encrypted.key")


def run_engine(engine, directory):
    rotating_ca = directory / "rotating-ca.pem"
    rotating_ca.write_bytes((directory / "ca.pem").read_bytes())
    openssl(directory, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
            "-subj", "/CN=another test CA", "-keyout", "other-ca.key", "-out", "other-ca.pem")
    # A bundle of several CAs, ending with the server's.
    bundle = bytearray()
    for i in range(6):
        openssl(directory, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                "-nodes", "-days", "2", "-subj", f"/CN=bundle test CA {i}",
                "-keyout", f"bundle-{i}.key", "-out", f"bundle-{i}.pem")
        bundle += (directory / f"bundle-{i}.pem").read_bytes()
    (directory / "bundle.pem").write_bytes(bundle + (directory / "ca.pem").read_bytes())
    subprocess.run([engine, rotating_ca, directory / "server.pem",
                    directory / "server.key", directory / "other-ca.pem", directory / "bundle.pem"],
                   check=True, timeout=120,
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


def plaintext_exchange(sock, hello_sent=False):
    """After a handshake-only client releases its transport, talk plaintext with it."""
    sock.settimeout(8)
    if not hello_sent:
        sock.sendall(b"plain hello")
    assert read_exactly(sock, 11) == b"plain reply"
    sock.sendall(b"bye")
    assert sock.recv(16) == b""


def leftover_peer(raw, ctx, greeting=b"plain hello"):
    """Complete the handshake in memory, then send the last handshake flight and `greeting`
    in one write, so the client receives them in one read."""
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    peer = ctx.wrap_bio(incoming, outgoing, server_side=True)
    while True:
        try:
            peer.do_handshake()
            break
        except ssl.SSLWantReadError:
            raw.sendall(outgoing.read())
            data = raw.recv(16384)
            if not data:
                raise ValueError("client disconnected during TLS")
            incoming.write(data)
    assert peer.version() == "TLSv1.2", peer.version()
    raw.sendall(outgoing.read() + greeting)
    plaintext_exchange(raw, hello_sent=True)


def serve(listener, ctx, mode, names):
    raw, _ = listener.accept()
    with raw:
        raw.settimeout(8)
        if mode in {"timeout", "cancel", "close-upgrade", "upgrade-close-first",
                    "upgrade-expire-first", "handshake-only-expire-before"}:
            while raw.recv(16384):
                pass
            return
        if mode == "upgrade-reset":
            # Read the whole ClientHello, then reset the connection rather than close it.
            header = read_exactly(raw, 5)
            read_exactly(raw, int.from_bytes(header[3:5], "big"))
            raw.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            return
        if mode == "handshake-eof":
            # Read the whole ClientHello record so the close sends FIN, not RST.
            header = read_exactly(raw, 5)
            read_exactly(raw, int.from_bytes(header[3:5], "big"))
            raw.shutdown(socket.SHUT_WR)
            try:
                while raw.recv(16384):
                    pass
            except ConnectionResetError:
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
        if mode == "handshake-only-leftover":
            leftover_peer(raw, ctx)
            return
        if mode == "handshake-only-oversized":
            leftover_peer(raw, ctx, OVERSIZED)
            return
        try:
            peer = ctx.wrap_socket(raw, server_side=True)
        except (ssl.SSLError, ConnectionResetError):
            if mode in {"untrusted", "wrong-host", "expired", "upgrade-fail", "pinned-mismatch",
                        "pinned-issued", "pinned-expired", "client-cert-missing",
                        "handshake-only-rejected"}:
                return
            raise
        with peer:
            if mode == "ip" or mode in NO_SNI:
                assert names == [None], names
            else:
                assert names == ["localhost"], names
            if mode in CLIENT_AUTH:
                subject = dict(field[0] for field in peer.getpeercert()["subject"])
                expected = ("culvert test chained client" if mode == "client-chain"
                            else "culvert test client")
                assert subject["commonName"] == expected, subject
            if mode in HANDSHAKE_ONLY:
                # The client must not let a TLS 1.3 server send records after the handshake.
                assert peer.version() == "TLSv1.2", peer.version()
                plaintext_exchange(socket.socket(fileno=peer.detach()))
                return
            if mode in {"truncated", "pinned-truncated"}:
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
            if mode in {"shutdown-shared", "shutdown-shared-timeout"}:
                # Hold the connection until the client half-closes or aborts it.
                try:
                    raw = peer.unwrap()
                    while raw.recv(16384):
                        pass
                except (ssl.SSLError, OSError):
                    if mode == "shutdown-shared":
                        raise
                return
            if mode == "final-data":
                peer.sendall(b"final")
            elif mode == "duplex":
                size = 2 * 1024 * 1024
                # Use the server thread for TLS reads; the peer can safely do a
                # large write before reading while the Lean side drives both.
                peer.sendall(b"B" * size)
                assert read_exactly(peer, size) == b"A" * size
            elif mode == "selector-stale":
                for chunk in (b"mes", b"sage!"):
                    assert read_exactly(peer, len(chunk)) == chunk
                    peer.sendall(chunk)
            elif mode == "small-reads":
                peer.sendall(bytes(i % 251 for i in range(16384)))
                assert read_exactly(peer, 1) == b"!"
                peer.sendall(b"second record")
            else:
                expected = (b"message!" if mode in {"selector", "selector-busy"}
                            else b"lean tls")
                assert read_exactly(peer, len(expected)) == expected
                peer.sendall(expected)
            peer.unwrap().close()


def run_case(executable, directory, mode):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    cert, key = {
        "expired": ("expired.pem", "server.key"),
        "pinned-issued": ("server.pem", "server.key"),
        "pinned-expired": ("device-expired.pem", "device.key"),
    }.get(mode, ("device.pem", "device.key") if mode in NO_SNI else ("server.pem", "server.key"))
    context.load_cert_chain(directory / cert, directory / key)
    if mode in CLIENT_AUTH or mode in {"client-cert-missing", "handshake-only-rejected"}:
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_verify_locations(directory / "ca.pem")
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


CASES = [
    "echo", "ip", "dns", "connect-validation", "tls12", "fragment", "duplex", "selector",
    "selector-busy", "selector-stale", "small-reads", "starttls", "managed", "denied", "upgrade-fail", "prefix",
    "wrong-host", "untrusted", "expired", "handshake-eof", "truncated", "timeout",
    "cancel", "close-upgrade", "upgrade-close-first", "upgrade-expire-first", "upgrade-reset",
    "abort", "abort-write", "final-data", "shutdown-timeout",
    "shutdown-shared", "shutdown-shared-timeout",
    "pinned", "pinned-der", "pinned-mismatch", "pinned-issued", "pinned-expired",
    "pinned-truncated", "client-cert", "client-chain", "client-cert-missing",
    "client-cert-pinned", "handshake-only", "handshake-only-pinned", "handshake-only-leftover",
    "handshake-only-rejected", "handshake-only-expire-after", "handshake-only-expire-before",
    "handshake-only-oversized",
]

# Cases whose server requires and checks a client certificate.
CLIENT_AUTH = {"client-cert", "client-chain", "client-cert-pinned", "handshake-only-pinned"}
# Cases whose client pins the server's certificate, so it sends no SNI. Unless the case says
# otherwise, the server presents the self-signed device certificate.
NO_SNI = ({mode for mode in CASES if mode.startswith("pinned")} |
          {"client-cert-pinned", "handshake-only-pinned"})
# Cases whose client releases the transport for plaintext after the handshake.
HANDSHAKE_ONLY = {"handshake-only", "handshake-only-pinned", "handshake-only-expire-after"}
# Plaintext that the oversized case sends with the last handshake flight: more than the
# client's BIO pair holds, in an order the client checks.
OVERSIZED = bytes(i % 251 for i in range(200_000))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    # Absolute paths keep subprocess from searching PATH for names like ./culvert-tests.
    parser.add_argument("--engine", type=os.path.abspath,
                        help="the in-memory engine test built by `lake build engineTest`")
    parser.add_argument("client", type=os.path.abspath, help="the culvert-tests executable")
    parser.add_argument("modes", nargs="*", metavar="mode",
                        help="cases to run (default: all, including engine)")
    args = parser.parse_args()
    unknown = [mode for mode in args.modes if mode not in {"engine", *CASES}]
    if unknown:
        parser.error(f"unknown mode: {', '.join(unknown)}")
    run_all = not args.modes
    if (run_all or "engine" in args.modes) and args.engine is None:
        parser.error("the engine case needs --engine")
    with tempfile.TemporaryDirectory(prefix="culvert-") as directory:
        directory = Path(directory)
        create_certs(directory)
        if run_all or "engine" in args.modes:
            run_engine(args.engine, directory)
        for mode in CASES if run_all else args.modes:
            if mode != "engine":
                run_case(args.client, directory, mode)


if __name__ == "__main__":
    main()
