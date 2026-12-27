# A real UDP name server and real TLS listeners on 127.0.0.1; try_ddr() is called as a program calls it.
import asyncio
import datetime
import ipaddress
import os
import socket
import ssl
import sys
import tempfile
import threading
import time

sys.path.insert(0, ".")

import trio
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

import dns._ddr
import dns.asyncbackend
import dns.asyncresolver
import dns.flags
import dns.message
import dns.resolver
import dns.rrset

LIFETIME = 1.0


def make_cert(folder):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "r.example")])
    now = datetime.datetime.now(datetime.timezone.utc)
    san = [x509.DNSName("r.example"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1000)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName(san), False)
        .add_extension(x509.BasicConstraints(True, None), True)
        .sign(key, hashes.SHA256())
    )
    pem = os.path.join(folder, "r.pem")
    with open(pem, "wb") as f:
        f.write(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    return pem


def listener(delay):
    """A TLS server which starts its handshake after *delay* seconds, or never if None."""
    s = socket.create_server(("127.0.0.1", 0), backlog=50)

    def serve(c):
        try:
            time.sleep(delay)
            c.settimeout(5)
            with SERVER.wrap_socket(c, server_side=True) as t:
                t.recv(1)
        except OSError:
            pass

    def accept():
        held = []
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            if delay is None:
                held.append(c)
            else:
                threading.Thread(target=serve, args=(c,), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    return s.getsockname()[1]


def name_server(ports, delay):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))

    def serve():
        while True:
            try:
                wire, peer = s.recvfrom(4096)
            except OSError:
                return
            r = dns.message.make_response(dns.message.from_wire(wire))
            r.flags |= dns.flags.RA
            if ports:
                texts = [f'{i + 1} r.example. alpn="dot" port={p}' for i, p in enumerate(ports)]
                r.answer.append(dns.rrset.from_text(r.question[0].name, 60, "IN", "SVCB", *texts))
            time.sleep(delay)
            s.sendto(r.to_wire(), peer)

    threading.Thread(target=serve, daemon=True).start()
    return s


folder = tempfile.TemporaryDirectory()
pem = make_cert(folder.name)
SERVER = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
SERVER.load_cert_chain(pem)
plain_context = dns._ddr._SVCBInfo.make_tls_context


def trusting_context(self):
    ctx = plain_context(self)
    ctx.load_verify_locations(pem)
    return ctx


dns._ddr._SVCBInfo.make_tls_context = trusting_context

closed = socket.socket()
closed.bind(("127.0.0.1", 0))  # bound and not listening: a connection is refused
PORT = {
    "good": listener(0),
    "silent": listener(None),
    "0.3 s": listener(0.3),
    "0.7 s": listener(0.7),
    "refused": closed.getsockname()[1],
}


def run(kind, names, lifetime, dns_delay):
    ns = name_server([PORT[n] for n in names], dns_delay)
    try:
        module = dns.resolver if kind == "sync" else dns.asyncresolver
        res = module.Resolver(configure=False)
        res.nameservers = ["127.0.0.1"]
        res.port = ns.getsockname()[1]
        start = time.monotonic()
        try:
            if kind == "sync":
                res.try_ddr(lifetime)
            elif kind == "asyncio":
                asyncio.run(res.try_ddr(lifetime))
            else:
                trio.run(res.try_ddr, lifetime)
            error = ""
        except Exception as e:
            error = f", {type(e).__name__}"
        took = time.monotonic() - start
        back = {v: k for k, v in PORT.items()}
        found = [back[n.port] for n in res.nameservers if not isinstance(n, str)]
        limit = lifetime if isinstance(lifetime, (int, float)) and lifetime > 0 else 0
        over = took > limit + 0.25
        length = f"over: {took:.0f} s" if over else "within the lifetime"
        return f"{'uses ' + ' + '.join(found) if found else 'no change'}; {length}{error}"
    finally:
        ns.close()


CASES = [
    (["good"], LIFETIME, 0),
    (["good", "good"], LIFETIME, 0),
    (["0.3 s"], LIFETIME, 0),
    (["0.7 s"], LIFETIME, 0),
    (["silent"], LIFETIME, 0),
    (["refused"], LIFETIME, 0),
    (["silent", "good"], LIFETIME, 0),
    (["good", "silent"], LIFETIME, 0),
    (["refused", "0.7 s"], LIFETIME, 0),
    (["good", "0.7 s"], LIFETIME, 0),
    (["0.3 s", "0.3 s"], LIFETIME, 0),
    (["0.7 s", "good"], LIFETIME, 0),
    (["0.7 s", "0.7 s"], LIFETIME, 0),
    (["silent", "0.7 s"], LIFETIME, 0),
    (["silent", "silent"], LIFETIME, 0),
    (["silent"] * 4, LIFETIME, 0),
    (["silent", "silent"], LIFETIME, 0.5),
    ([], LIFETIME, 0),
    (["good"], LIFETIME, 1.5),
    (["good"], 0, 0),
    (["good"], -1, 0),
    (["good"], None, 0),
]


def slow_connect():
    """The TCP connection takes 0.6 s and then the handshake gets no answer."""
    real = socket.create_connection

    def slow(address, timeout=None, *args, **kwargs):
        time.sleep(0.6)
        return real(address, timeout, *args, **kwargs)

    socket.create_connection = slow
    try:
        return run("sync", ["silent"], LIFETIME, 0)
    finally:
        socket.create_connection = real


for kind in ("sync", "asyncio", "trio"):
    dns.asyncbackend._default_backend = None
    for names, lifetime, dns_delay in CASES:
        label = ", ".join(names) or "no records"
        if lifetime != LIFETIME:
            label += f"; lifetime={lifetime}"
        if dns_delay:
            label += f"; the SVCB answer takes {dns_delay} s"
        print(f"{kind}: {label}\t{run(kind, names, lifetime, dns_delay)}", flush=True)
print(f"sync: silent; the TCP connection takes 0.6 s\t{slow_connect()}", flush=True)
os._exit(0)
