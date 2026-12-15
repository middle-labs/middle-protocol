"""Attested TLS 1.3 transport for one bounded HTTP request to an enclave service."""

import argparse
import base64
import contextlib
import hashlib
import http.client
import json
import os
import re
import resource
import secrets
import signal
import socket
import socketserver
import ssl
import sys
from datetime import datetime, timezone
from urllib.parse import urlsplit

import cbor2
from OpenSSL import crypto
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization

from provider import NitroSecureModule, new_session_key
from tee import (Rejected, decode_address, decode_base64, decode_json, decode_pcr,
                 make_tls_context, official_root, read_frame, send_frame, verify_bound_evidence)

CONTEXT_KEYS = ("network", "program", "provider", "manifestHash")
MAX_BODY = 8 * 1024 * 1024 + 64 * 1024
MAX_RESPONSE = 16 * 1024 * 1024
MAX_HEADERS = 16 * 1024
HTTP_TIMEOUT = 120
HEADER_NAME = re.compile(r"[!#$%&'*+.^_\x60|~0-9A-Za-z-]+")
CONTENT_LENGTH = re.compile(r"(0|[1-9][0-9]{0,8})")
VISIBLE_ASCII = re.compile(r"[ !-~]*")
ROUTE = re.compile(r"/v1(?:/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*)?(?:\?[!-~]*)?")
METHODS = {"GET", "HEAD", "POST", "DELETE", "OPTIONS"}
HOP_HEADERS = {"connection", "keep-alive", "proxy-connection", "te", "trailer",
               "transfer-encoding", "upgrade", "proxy-authenticate", "proxy-authorization"}


def binding(context):
    if not isinstance(context, dict) or context.keys() != set(CONTEXT_KEYS):
        raise Rejected("invalid deployment context")
    manifest_hash = context["manifestHash"]
    if not isinstance(manifest_hash, str) or re.fullmatch(r"[a-f0-9]{64}", manifest_hash) is None:
        raise Rejected("invalid manifest hash")
    addresses = b"".join(decode_address(context[key]) for key in CONTEXT_KEYS[:3])
    return hashlib.sha256(b"untethered-router/nitro/http-v2\0" + addresses + bytes.fromhex(manifest_hash)).digest()


def endpoint_address(endpoint):
    url = urlsplit(endpoint)
    if (url.scheme != "https" or not url.hostname or url.username is not None
            or url.password is not None or url.path not in ("", "/") or url.query or url.fragment):
        raise Rejected("expected HTTPS origin")
    return url.hostname, url.port or 443


@contextlib.contextmanager
def verified_connection(endpoint, context, pcrs):
    host, port = endpoint_address(endpoint)
    expected_context = binding(context)
    root = official_root()
    client = make_tls_context(ssl.PROTOCOL_TLS_CLIENT)
    # Authentication uses Nitro's signed quote and the key of this exact TLS connection.
    client.check_hostname = False
    client.verify_mode = ssl.CERT_NONE
    nonce = secrets.token_bytes(32)
    with socket.create_connection((host, port), timeout=15) as stream:
        with client.wrap_socket(stream) as connection:
            peer = x509.load_der_x509_certificate(connection.getpeercert(binary_form=True))
            tls_key = peer.public_key().public_bytes(serialization.Encoding.DER,
                                                      serialization.PublicFormat.SubjectPublicKeyInfo)
            send_frame(connection, {**context, "nonce": base64.b64encode(nonce).decode()})
            quote = read_frame(connection)
            if not isinstance(quote, dict) or quote.keys() != {"document"}:
                raise Rejected("invalid quote frame")
            document = decode_base64(quote["document"], 9216)
            evidence = verify_bound_evidence(document, nonce, expected_context, pcrs, tls_key, root,
                                             datetime.now(timezone.utc))
            connection.settimeout(HTTP_TIMEOUT)
            yield connection, evidence


def check_request_target(method, target):
    if (method not in METHODS or not isinstance(target, str) or len(target) > 4096
            or ROUTE.fullmatch(target) is None or "#" in target):
        raise Rejected("invalid HTTP request")
    if any(part in (".", "..") or not part for part in target.split("?", 1)[0].split("/")[1:]):
        raise Rejected("invalid HTTP request path")


def normalized_headers(headers):
    result = {}
    for name, value in headers:
        if (not isinstance(name, str) or HEADER_NAME.fullmatch(name) is None
                or not isinstance(value, str) or VISIBLE_ASCII.fullmatch(value) is None):
            raise Rejected("invalid HTTP header")
        normalized = name.lower()
        if normalized in result:
            raise Rejected("duplicate HTTP header")
        result[normalized] = value
    return result


def http_request(connection, endpoint, request):
    if not isinstance(request, dict) or request.keys() != {"method", "path", "headers", "body"}:
        raise Rejected("invalid HTTP request")
    method, target = request["method"], request["path"]
    check_request_target(method, target)
    headers = normalized_headers(request["headers"])
    if headers.keys() & (HOP_HEADERS | {"host", "content-length", "expect"}):
        raise Rejected("unexpected HTTP header")
    body = decode_base64(request["body"], MAX_BODY)
    if method in {"GET", "HEAD", "OPTIONS"} and body:
        raise Rejected("unexpected HTTP body")
    if sum(len(key) + len(value) + 4 for key, value in headers.items()) > MAX_HEADERS:
        raise Rejected("HTTP headers are too large")

    conn = http.client.HTTPConnection(*endpoint_address(endpoint), timeout=HTTP_TIMEOUT)
    conn.auto_open = False
    conn.sock = connection
    conn.request(method, target, body or None, {**headers, "connection": "close"})
    return conn.getresponse()


def _http_line(source):
    line = source.readline(MAX_HEADERS + 1)
    if len(line) > MAX_HEADERS or not line.endswith(b"\r\n"):
        raise Rejected("invalid HTTP line")
    return line


@contextlib.contextmanager
def connect_backend(socket_path):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as backend:
        backend.settimeout(HTTP_TIMEOUT)
        backend.connect(socket_path)
        yield backend


def relay_request(connection, socket_path):
    with connection.makefile("rb") as source:
        start_line = _http_line(source)
        try:
            method, target, version = start_line[:-2].decode("ascii").split(" ")
        except ValueError:
            raise Rejected("invalid HTTP request line") from None
        check_request_target(method, target)
        if version != "HTTP/1.1":
            raise Rejected("unsupported HTTP version")

        header_bytes = len(start_line)
        fields = []
        while (line := _http_line(source)) != b"\r\n":
            header_bytes += len(line)
            if header_bytes > MAX_HEADERS or b":" not in line:
                raise Rejected("invalid HTTP headers")
            name, value = line[:-2].decode("ascii").split(":", 1)
            fields.append((name, value.strip(" ")))
        headers = normalized_headers(fields)
        if "host" not in headers or headers.get("connection", "").lower() != "close":
            raise Rejected("invalid HTTP connection headers")
        if headers.keys() & (HOP_HEADERS - {"connection"} | {"expect"}):
            raise Rejected("unsupported HTTP connection headers")
        raw_size = headers.get("content-length", "0")
        if not CONTENT_LENGTH.fullmatch(raw_size):
            raise Rejected("invalid HTTP body length")
        remaining = int(raw_size)
        if remaining > MAX_BODY or (method in {"GET", "HEAD", "OPTIONS"} and remaining):
            raise Rejected("invalid HTTP body length")

        with connect_backend(socket_path) as backend:
            # The canonical request sends exactly one body to a fixed, enclave-owned socket.
            canonical_headers = "".join(f"{name}: {value}\r\n" for name, value in headers.items())
            backend.sendall(f"{method} {target} HTTP/1.1\r\n{canonical_headers}\r\n".encode("ascii"))
            while remaining:
                data = source.read(min(64 * 1024, remaining))
                if not data:
                    raise Rejected("incomplete HTTP body")
                backend.sendall(data)
                remaining -= len(data)

            response_bytes = 0
            while data := backend.recv(64 * 1024):
                response_bytes += len(data)
                if response_bytes > MAX_RESPONSE:
                    raise Rejected("HTTP response is too large")
                connection.sendall(data)


def serve_verified_http(connection, tls_key, attest, relay, deployment_binding):
    challenge = read_frame(connection)
    if not isinstance(challenge, dict) or challenge.keys() != set(CONTEXT_KEYS) | {"nonce"}:
        raise Rejected("invalid challenge")
    nonce = decode_base64(challenge["nonce"], 32)
    if len(nonce) != 32:
        raise Rejected("invalid challenge nonce")
    requested_binding = binding({key: challenge[key] for key in CONTEXT_KEYS})
    if requested_binding != deployment_binding:
        raise Rejected("challenge differs from the enclave deployment")
    document = attest(deployment_binding, nonce, tls_key)
    send_frame(connection, {"document": base64.b64encode(document).decode()})
    connection.settimeout(HTTP_TIMEOUT)
    relay(connection)


class EnclaveHandler(socketserver.BaseRequestHandler):
    def handle(self):
        signal.alarm(HTTP_TIMEOUT)
        self.request.settimeout(15)
        tls, public_key = new_session_key()
        with tls.wrap_socket(self.request, server_side=True) as connection:
            nsm = NitroSecureModule()
            try:
                serve_verified_http(connection, public_key, nsm.attest,
                                    lambda peer: relay_request(peer, self.server.socket_path),
                                    self.server.deployment_binding)
            finally:
                nsm.close()


class EnclaveHttpServer(socketserver.ForkingMixIn, socketserver.TCPServer):
    address_family = getattr(socket, "AF_VSOCK", None)
    max_children = 32
    request_queue_size = 32

    def handle_error(self, _request, _client_address):
        pass


def serve(socket_path, port, context):
    if not os.path.isabs(socket_path):
        raise Rejected("expected absolute enclave socket path")
    deployment_binding = binding(context)
    NitroSecureModule().close()
    with EnclaveHttpServer((socket.VMADDR_CID_ANY, port), EnclaveHandler) as server:
        server.socket_path = socket_path
        server.deployment_binding = deployment_binding
        server.serve_forever()


def write_response(response):
    headers = [(name, value) for name, value in response.getheaders()
               if name.lower() not in HOP_HEADERS | {"content-length", "set-cookie"}]
    output = sys.stdout.buffer
    output.write((json_output({"status": response.status, "headers": headers}) + "\n").encode())
    output.flush()
    response_bytes = 0
    while chunk := response.read1(64 * 1024):
        response_bytes += len(chunk)
        if response_bytes > MAX_RESPONSE:
            raise Rejected("HTTP response is too large")
        output.write(chunk)
        output.flush()
    if response.length not in (None, 0):
        raise Rejected("incomplete HTTP response body")


def json_output(value):
    # Compact headers on the first line leave the response bytes unambiguous.
    return json.dumps(value, separators=(",", ":"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serve", metavar="ENCLAVE_UNIX_SOCKET")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--endpoint")
    for key in ("network", "program", "provider", "manifest-hash", "pcr0", "pcr3"):
        parser.add_argument(f"--{key}")
    parser.add_argument("--probe", action="store_true")
    args = parser.parse_args()
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    try:
        if not all((args.network, args.program, args.provider, args.manifest_hash)):
            parser.error("network, program, provider, and manifest hash are required")
        context = {"network": args.network, "program": args.program, "provider": args.provider,
                   "manifestHash": args.manifest_hash}
        if args.serve:
            serve(args.serve, args.port, context)
            return 0
        if not all((args.endpoint, args.pcr0, args.pcr3)):
            parser.error("client mode requires endpoint and PCRs")
        pcrs = {0: decode_pcr(args.pcr0), 3: decode_pcr(args.pcr3)}
        with verified_connection(args.endpoint, context, pcrs) as (connection, evidence):
            if args.probe:
                print(json_output(evidence))
            else:
                stdin_limit = 4 * ((MAX_BODY + 2) // 3) + 6 * MAX_HEADERS
                data = sys.stdin.buffer.read(stdin_limit + 1)
                if len(data) > stdin_limit:
                    raise Rejected("HTTP request is too large")
                with http_request(connection, args.endpoint, decode_json(data)) as response:
                    write_response(response)
    except (ValueError, TypeError, EOFError, OSError, OverflowError, RecursionError,
            InvalidSignature, x509.ExtensionNotFound, crypto.X509StoreContextError,
            cbor2.CBORDecodeError, http.client.HTTPException):
        print("Attested HTTP transport failed.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
