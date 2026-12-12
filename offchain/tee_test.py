import socket
import ssl
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import cbor2
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.x509.oid import NameOID

import provider
import tee

CONTEXT = dict.fromkeys(tee.CONTEXT_KEYS, "11111111111111111111111111111111")
PCRS = {0: b"I" * 48, 3: b"P" * 48}
VOUCHER = {"cumulativeUnits": "12345", "signature": "A" * 86 + "=="}
REQUEST = {"prompt": "A great and helpful service", "voucher": VOUCHER}


def _certificate(name, key, issuer_name, issuer_key, ca=False):
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(timezone.utc)
    return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer_name or subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(hours=1))
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, ca, ca, False, False),
                           critical=True)
            .sign(issuer_key or key, hashes.SHA384()))


class TransportTest(unittest.TestCase):
    def round_trip(self, tamper=None, request=REQUEST, authorized=True):
        root_key = ec.generate_private_key(ec.SECP384R1())
        root = _certificate("Synthetic Nitro Root", root_key, None, None, ca=True)
        leaf_key = ec.generate_private_key(ec.SECP384R1())
        leaf = _certificate("Synthetic Nitro Attester", leaf_key, root.subject, root_key)
        tls_key = ec.generate_private_key(ec.SECP256R1())
        tls_cert = _certificate("TLS Session", tls_key, None, None)
        transport_key = tls_key.public_key().public_bytes(serialization.Encoding.DER,
                                                           serialization.PublicFormat.SubjectPublicKeyInfo)
        authorization_calls = []
        worker_errors = []
        seen = []

        def attest(context_hash, nonce, public_key):
            fields = {"timestamp": int(datetime.now(timezone.utc).timestamp() * 1000),
                      "digest": "SHA384", "pcrs": PCRS, "user_data": context_hash,
                      "nonce": nonce, "public_key": public_key,
                      "certificate": leaf.public_bytes(serialization.Encoding.DER),
                      "cabundle": [root.public_bytes(serialization.Encoding.DER)]}
            if tamper is not None:
                fields.update(tamper)
            protected, payload = cbor2.dumps({1: -35}), cbor2.dumps(fields)
            signed = cbor2.dumps(["Signature1", protected, b"", payload])
            r, s = utils.decode_dss_signature(leaf_key.sign(signed, ec.ECDSA(hashes.SHA384())))
            return cbor2.dumps(cbor2.CBORTag(18, [protected, {}, payload,
                                                 r.to_bytes(48, "big") + s.to_bytes(48, "big")]))

        def authorize(context, voucher):
            authorization_calls.append((context, voucher))
            return authorized

        def worker(peer, tls):
            try:
                with peer, tls.wrap_socket(peer, server_side=True) as connection:
                    connection.settimeout(2)
                    original = connection.recv

                    def record(size):
                        data = original(size)
                        seen.append(data)
                        return data

                    connection.recv = record
                    provider.serve_session(connection, transport_key, attest, authorize)
            except Exception as exc:
                worker_errors.append(exc)

        client, peer = socket.socketpair()
        with tempfile.TemporaryDirectory() as temp, client, peer:
            pem = Path(temp) / "test-tls.pem"
            pem.write_bytes(tls_cert.public_bytes(serialization.Encoding.PEM) +
                            tls_key.private_bytes(serialization.Encoding.PEM,
                                                  serialization.PrivateFormat.PKCS8,
                                                  serialization.NoEncryption()))
            tls = tee.make_tls_context(ssl.PROTOCOL_TLS_SERVER)
            tls.num_tickets = 0
            tls.load_cert_chain(pem)
            client.settimeout(2)
            peer.settimeout(2)
            worker_thread = threading.Thread(target=worker, args=(peer, tls))
            worker_thread.start()
            try:
                with patch.object(tee, "official_root", return_value=root), \
                     patch.object(tee.socket, "create_connection", return_value=client):
                    result = tee.inference("unused", 0, CONTEXT, PCRS, request)
            except (tee.Rejected, EOFError, OSError) as exc:
                result = exc
            finally:
                worker_thread.join(timeout=3)
        self.assertFalse(worker_thread.is_alive())
        return result, authorization_calls, worker_errors, b"".join(seen)

    def test_pq_voucher_reaches_authorizer_intact(self):
        voucher = {**VOUCHER, "pqPublicKey": "A" * 3456, "pqSalt": "ab" * 32,
                   "pqSignature": "A" * 6170 + "=="}
        request = {"prompt": "positive " * 900, "voucher": voucher}
        result, calls, errors, _ = self.round_trip(request=request)
        self.assertEqual(errors, [])
        self.assertEqual(calls, [(CONTEXT, voucher)])
        self.assertIsInstance(result, dict)
        del voucher["pqSignature"]
        with self.assertRaises(tee.Rejected):
            tee.check_request(request)

    def test_paid_session_and_probe(self):
        result, calls, errors, seen = self.round_trip()
        self.assertEqual(result["label"], "positive")
        self.assertEqual(calls, [(CONTEXT, VOUCHER)])
        self.assertEqual(errors, [])
        self.assertIn(REQUEST["prompt"].encode(), seen)

        probe, calls, errors, seen = self.round_trip(request=None)
        self.assertRegex(probe["evidenceHash"], r"^[a-f0-9]{64}$")
        self.assertIsInstance(probe["timestampMs"], int)
        self.assertEqual(calls, [])
        self.assertIsInstance(errors[0], (EOFError, BrokenPipeError))
        self.assertNotIn(REQUEST["prompt"].encode(), seen)

    def test_verification_rejects_before_sending_prompt(self):
        for tamper in ({"public_key": b"wrong"}, {"user_data": b"wrong"}, {"nonce": bytes(32)},
                       {"pcrs": {0: bytes(48), 3: PCRS[3]}}, {"pcrs": {0: PCRS[0], 3: b"W" * 48}},
                       {"timestamp": 42}):
            with self.subTest(field=next(iter(tamper))):
                result, calls, errors, seen = self.round_trip(tamper)
                self.assertIsInstance(result, tee.Rejected)
                self.assertEqual(calls, [])
                self.assertIsInstance(errors[0], (EOFError, BrokenPipeError))
                self.assertNotIn(REQUEST["prompt"].encode(), seen)
                self.assertNotIn(VOUCHER["signature"].encode(), seen)

    def test_gateway_denial_blocks_inference(self):
        with patch.object(provider, "classify") as classifier:
            result, calls, errors, _ = self.round_trip(authorized=False)
        self.assertIsInstance(result, (EOFError, BrokenPipeError))
        self.assertEqual(calls, [(CONTEXT, VOUCHER)])
        self.assertIsInstance(errors[0], tee.Rejected)
        classifier.assert_not_called()


if __name__ == "__main__":
    unittest.main()
