"""Exercise v2 HTTP over local TLS with the same signed evidence verifier used on Nitro."""

import base64
import contextlib
import socket
import ssl
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import cbor2
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

import attested_http
import tee
from tee_test import PCRS, _certificate

ADDRESS = "11111111111111111111111111111111"
CONTEXT = {"network": ADDRESS, "program": ADDRESS, "provider": ADDRESS, "manifestHash": "ab" * 32}
BODY = b'{"prompt":"private transport canary"}'
AUTH = "Bearer transport-auth-canary"
REQUEST = {
    "method": "POST",
    "path": "/v1/responses",
    "headers": [["Authorization", AUTH], ["content-type", "application/json"]],
    "body": base64.b64encode(BODY).decode(),
}


class AttestedHttpTest(unittest.TestCase):
    def test_signed_quote_gates_private_headers_and_http_body(self):
        good, challenge, backend, errors = self.round_trip(tampered=False)
        self.assertEqual(errors, [])
        self.assertEqual(good, (200, b"data: x\n\n"))
        self.assertIn(AUTH.encode(), backend)
        self.assertIn(BODY, backend)
        self.assertIn(b"manifestHash", challenge)
        self.assertNotIn(AUTH.encode(), challenge)
        self.assertNotIn(BODY, challenge)
        self.assertNotIn(b"channel", challenge)

        failure, challenge, backend, errors = self.round_trip(tampered=True)
        self.assertIsInstance(failure, tee.Rejected)
        self.assertEqual(backend, b"")
        self.assertEqual(len(errors), 1)
        self.assertNotIn(AUTH.encode(), challenge)
        self.assertNotIn(BODY, challenge)

    def test_unconfigured_manifest_cannot_get_a_quote_or_body(self):
        failure, challenge, backend, errors = self.round_trip(tampered=False, wrong_deployment=True)
        self.assertIsInstance(failure, (EOFError, OSError, tee.Rejected))
        self.assertEqual(backend, b"")
        self.assertEqual(len(errors), 1)
        self.assertNotIn(BODY, challenge)

    def test_unauthenticated_http_redirect_is_never_followed(self):
        with self.assertRaises(tee.Rejected):
            attested_http.endpoint_address("http://provider.example")
        with self.assertRaises(tee.Rejected):
            attested_http.endpoint_address("https://provider.example@other.example")
        with self.assertRaises(tee.Rejected):
            attested_http.check_request_target("POST", "//other.example/v1/messages")
        with self.assertRaises(tee.Rejected):
            attested_http.normalized_headers([("Content-Length", "9"), ("content-length", "7")])

    def test_max_body_allows_5mib_and_rejects_above_limit(self):
        self.assertEqual(attested_http.MAX_BODY, 8 * 1024 * 1024 + 64 * 1024)
        five_mib = b"a" * (5 * 1024 * 1024)
        self.assertEqual(len(tee.decode_base64(base64.b64encode(five_mib).decode(), attested_http.MAX_BODY)), len(five_mib))
        oversized = base64.b64encode(b"a" * (attested_http.MAX_BODY + 1)).decode()
        with self.assertRaises(tee.Rejected):
            attested_http.http_request(None, "https://provider.example", {
                "method": "POST",
                "path": "/v1/router/start",
                "headers": [],
                "body": oversized,
            })

    def round_trip(self, tampered, wrong_deployment=False):
        root_key = ec.generate_private_key(ec.SECP384R1())
        root = _certificate("Synthetic Nitro Root", root_key, None, None, ca=True)
        leaf_key = ec.generate_private_key(ec.SECP384R1())
        leaf = _certificate("Synthetic Nitro Attester", leaf_key, root.subject, root_key)
        cert_key = ec.generate_private_key(ec.SECP256R1())
        tls_cert = _certificate("TLS Session", cert_key, None, None)
        transport_key = cert_key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        errors, challenge_chunks = [], []
        requests = []

        def attest(binding, nonce, public_key):
            fields = {
                "timestamp": int(datetime.now(timezone.utc).timestamp() * 1000),
                "digest": "SHA384",
                "pcrs": PCRS,
                "user_data": binding,
                "nonce": nonce,
                "public_key": b"tampered" if tampered else public_key,
                "certificate": leaf.public_bytes(serialization.Encoding.DER),
                "cabundle": [root.public_bytes(serialization.Encoding.DER)],
            }
            protected, payload = cbor2.dumps({1: -35}), cbor2.dumps(fields)
            message = cbor2.dumps(["Signature1", protected, b"", payload])
            r, s = utils.decode_dss_signature(leaf_key.sign(message, ec.ECDSA(hashes.SHA384())))
            return cbor2.dumps(cbor2.CBORTag(18, [protected, {}, payload,
                                                 r.to_bytes(48, "big") + s.to_bytes(48, "big")]))

        def worker(peer, tls, path):
            try:
                with peer, tls.wrap_socket(peer, server_side=True) as connection:
                    receive = connection.recv

                    def record(size):
                        data = receive(size)
                        challenge_chunks.append(data)
                        return data

                    connection.recv = record
                    attested_http.serve_verified_http(
                        connection, transport_key, attest,
                        lambda conn: attested_http.relay_request(conn, path),
                        attested_http.binding({**CONTEXT, "manifestHash": "12" * 32} if wrong_deployment else CONTEXT),
                    )
            except Exception as error:
                errors.append(error)

        def backend(connection):
            try:
                connection.settimeout(1)
                request = b""
                while not request.endswith(BODY):
                    part = connection.recv(4096)
                    if not part:
                        return
                    request += part
                requests.append(request)
                connection.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                    b"Connection: close\r\nTransfer-Encoding: chunked\r\n\r\n"
                    b"9\r\ndata: x\n\n\r\n0\r\n\r\n"
                )
            except TimeoutError:
                return
            finally:
                connection.close()

        client, peer = socket.socketpair()
        node, relay = socket.socketpair()

        @contextlib.contextmanager
        def open_backend(_path):
            with relay:
                yield relay

        with tempfile.TemporaryDirectory() as temp, client, peer, node, relay:
            pem = Path(temp) / "tls.pem"
            pem.write_bytes(tls_cert.public_bytes(serialization.Encoding.PEM) +
                            cert_key.private_bytes(serialization.Encoding.PEM,
                                                   serialization.PrivateFormat.PKCS8,
                                                   serialization.NoEncryption()))
            tls = tee.make_tls_context(ssl.PROTOCOL_TLS_SERVER)
            tls.num_tickets = 0
            tls.load_cert_chain(pem)
            client.settimeout(2)
            peer.settimeout(2)
            socket_path = str(Path(temp) / "inference.sock")
            inside = threading.Thread(target=backend, args=(node,))
            edge = threading.Thread(target=worker, args=(peer, tls, socket_path))
            inside.start()
            with patch.object(attested_http, "connect_backend", open_backend), \
                 patch.object(attested_http, "official_root", return_value=root), \
                 patch.object(attested_http.socket, "create_connection", return_value=client):
                edge.start()
                try:
                    endpoint = "https://provider.example"
                    with attested_http.verified_connection(endpoint, CONTEXT, PCRS) as (conn, _evidence):
                        with attested_http.http_request(conn, endpoint, REQUEST) as response:
                            result = (response.status, response.read())
                except (tee.Rejected, EOFError, OSError) as error:
                    result = error
                finally:
                    edge.join(timeout=3)
                    relay.close()
                    inside.join(timeout=3)
        self.assertFalse(edge.is_alive())
        self.assertFalse(inside.is_alive())
        return result, b"".join(challenge_chunks), b"".join(requests), errors


if __name__ == "__main__":
    unittest.main()
