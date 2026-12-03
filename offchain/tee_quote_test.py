# SPDX-License-Identifier: Apache-2.0
"""Real cryptographic quote-verification tests for AWS Nitro COSE_Sign1, CBOR, and X.509 chains."""

import hashlib
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import cbor2
from OpenSSL import crypto
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.x509.oid import NameOID

import attested_http
import tee


def _make_cert(
    name,
    key,
    issuer_cert,
    issuer_key,
    *,
    ca=False,
    path_length=None,
    digital_signature=True,
    not_before_offset=timedelta(minutes=-5),
    not_after_offset=timedelta(hours=1),
):
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    issuer_name = issuer_cert.subject if issuer_cert is not None else subject
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now + not_before_offset)
        .not_valid_after(now + not_after_offset)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=path_length), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=digital_signature,
                content_commitment=False,
                key_encipherment=(not ca and not digital_signature),
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=ca,
                crl_sign=ca,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    )
    return builder.sign(issuer_key or key, hashes.SHA384())


def _sign_cose_es384(leaf_key, payload_bytes, *, protected_map=None, unprotected_map=None, tag=18):
    if protected_map is None:
        protected_map = {1: -35}
    if unprotected_map is None:
        unprotected_map = {}
    protected = cbor2.dumps(protected_map)
    signed = cbor2.dumps(["Signature1", protected, b"", payload_bytes])
    r, s = utils.decode_dss_signature(leaf_key.sign(signed, ec.ECDSA(hashes.SHA384())))
    sig = r.to_bytes(48, "big") + s.to_bytes(48, "big")
    envelope = [protected, unprotected_map, payload_bytes, sig]
    return cbor2.dumps(cbor2.CBORTag(tag, envelope) if tag is not None else envelope)


class NitroQuoteVerificationTest(unittest.TestCase):
    def setUp(self):
        self.now = datetime.now(timezone.utc)
        self.pcrs = {0: b"\x11" * 48, 3: b"\x22" * 48}
        self.nonce = b"\x33" * 32
        self.context = {
            "network": "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG",
            "program": "6LzEzeDg9e3ZXAYQSYUSnfNrKwQ2B1hWwjo822jrfcDP",
            "provider": "DzcFwNKj8XUosomEXaz6dn5yiQdh6oCKy37yZvGwCUgM",
            "manifestHash": "ab" * 32,
        }
        self.expected_binding = attested_http.binding(self.context)
        tls_key = ec.generate_private_key(ec.SECP256R1())
        self.tls_spki = tls_key.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )

        # Build 3-tier chain: Root -> Intermediate(pathLen=0) -> Leaf
        self.root_key = ec.generate_private_key(ec.SECP384R1())
        self.root = _make_cert("Synthetic Nitro Root", self.root_key, None, None, ca=True, path_length=None)
        self.inter_key = ec.generate_private_key(ec.SECP384R1())
        self.inter = _make_cert("Synthetic Nitro Inter", self.inter_key, self.root, self.root_key, ca=True, path_length=0)
        self.leaf_key = ec.generate_private_key(ec.SECP384R1())
        self.leaf = _make_cert("Synthetic Nitro Leaf", self.leaf_key, self.inter, self.inter_key, ca=False)

    def _fields(self, **overrides):
        base = {
            "module_id": "i-0123456789abcdef0-enc0123456789",
            "timestamp": int(self.now.timestamp() * 1000),
            "digest": "SHA384",
            "pcrs": dict(self.pcrs),
            "user_data": self.expected_binding,
            "nonce": self.nonce,
            "public_key": self.tls_spki,
            "certificate": self.leaf.public_bytes(serialization.Encoding.DER),
            "cabundle": [
                self.root.public_bytes(serialization.Encoding.DER),
                self.inter.public_bytes(serialization.Encoding.DER),
            ],
        }
        base.update(overrides)
        return base

    def test_official_aws_nitro_root_pem_loads_and_matches_pinned_fingerprint(self):
        root = tee.official_root()
        self.assertEqual(root.fingerprint(hashes.SHA256()).hex(), tee.ROOT_SHA256)
        cn = root.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
        self.assertEqual(cn, "aws.nitro-enclaves")
        self.assertTrue(root.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)

    def test_multihop_chain_and_bound_evidence_succeeds_and_rejects_against_official_root(self):
        doc = _sign_cose_es384(self.leaf_key, cbor2.dumps(self._fields()))
        result = tee.verify_bound_evidence(
            doc, self.nonce, self.expected_binding, self.pcrs, self.tls_spki, self.root, self.now
        )
        self.assertEqual(result["evidenceHash"], hashlib.sha256(doc).hexdigest())
        self.assertIsInstance(result["timestampMs"], int)

        # Synthetic chain MUST be rejected when verified against the real AWS Nitro root
        with self.assertRaises(crypto.X509StoreContextError):
            tee.verify_bound_evidence(
                doc, self.nonce, self.expected_binding, self.pcrs, self.tls_spki, tee.official_root(), self.now
            )

    def test_x509_chain_negative_cases(self):
        # 1. Leaf marked CA=true
        ca_leaf = _make_cert("Bad CA Leaf", self.leaf_key, self.inter, self.inter_key, ca=True)
        doc_ca_leaf = _sign_cose_es384(
            self.leaf_key,
            cbor2.dumps(self._fields(certificate=ca_leaf.public_bytes(serialization.Encoding.DER))),
        )
        with self.assertRaises(tee.Rejected):
            tee.verify_bound_evidence(
                doc_ca_leaf, self.nonce, self.expected_binding, self.pcrs, self.tls_spki, self.root, self.now
            )

        # 2. Leaf missing digitalSignature key usage
        no_sig_leaf = _make_cert(
            "No Sig Leaf", self.leaf_key, self.inter, self.inter_key, ca=False, digital_signature=False
        )
        doc_no_sig = _sign_cose_es384(
            self.leaf_key,
            cbor2.dumps(self._fields(certificate=no_sig_leaf.public_bytes(serialization.Encoding.DER))),
        )
        with self.assertRaises(tee.Rejected):
            tee.verify_bound_evidence(
                doc_no_sig, self.nonce, self.expected_binding, self.pcrs, self.tls_spki, self.root, self.now
            )

        # 3. PathLenConstraint=0 violated by second intermediate CA
        inter2_key = ec.generate_private_key(ec.SECP384R1())
        inter2 = _make_cert("Inter2", inter2_key, self.inter, self.inter_key, ca=True, path_length=0)
        deep_leaf = _make_cert("Deep Leaf", self.leaf_key, inter2, inter2_key, ca=False)
        doc_deep = _sign_cose_es384(
            self.leaf_key,
            cbor2.dumps(
                self._fields(
                    certificate=deep_leaf.public_bytes(serialization.Encoding.DER),
                    cabundle=[
                        self.root.public_bytes(serialization.Encoding.DER),
                        self.inter.public_bytes(serialization.Encoding.DER),
                        inter2.public_bytes(serialization.Encoding.DER),
                    ],
                )
            ),
        )
        with self.assertRaises(crypto.X509StoreContextError):
            tee.verify_bound_evidence(
                doc_deep, self.nonce, self.expected_binding, self.pcrs, self.tls_spki, self.root, self.now
            )

        # 4. Expired leaf certificate
        exp_leaf = _make_cert(
            "Expired Leaf",
            self.leaf_key,
            self.inter,
            self.inter_key,
            ca=False,
            not_before_offset=timedelta(hours=-3),
            not_after_offset=timedelta(hours=-1),
        )
        doc_exp = _sign_cose_es384(
            self.leaf_key,
            cbor2.dumps(self._fields(certificate=exp_leaf.public_bytes(serialization.Encoding.DER))),
        )
        with self.assertRaises(crypto.X509StoreContextError):
            tee.verify_bound_evidence(
                doc_exp, self.nonce, self.expected_binding, self.pcrs, self.tls_spki, self.root, self.now
            )

        # 5. Non-P384 leaf key (SECP256R1) rejected
        p256_key = ec.generate_private_key(ec.SECP256R1())
        p256_leaf = _make_cert("P256 Leaf", p256_key, self.inter, self.inter_key, ca=False)
        protected = cbor2.dumps({1: -35})
        payload = cbor2.dumps(self._fields(certificate=p256_leaf.public_bytes(serialization.Encoding.DER)))
        doc_p256 = cbor2.dumps(cbor2.CBORTag(18, [protected, {}, payload, b"\x01" * 96]))
        with self.assertRaises(tee.Rejected):
            tee.verify_bound_evidence(
                doc_p256, self.nonce, self.expected_binding, self.pcrs, self.tls_spki, self.root, self.now
            )

    def test_cose_and_cbor_strict_rejections(self):
        payload = cbor2.dumps(self._fields())

        # Wrong COSE alg (-7 instead of -35)
        doc_bad_alg = _sign_cose_es384(self.leaf_key, payload, protected_map={1: -7})
        with self.assertRaises(tee.Rejected):
            tee.verify_bound_evidence(
                doc_bad_alg, self.nonce, self.expected_binding, self.pcrs, self.tls_spki, self.root, self.now
            )

        # Non-empty unprotected map
        doc_unprot = _sign_cose_es384(self.leaf_key, payload, unprotected_map={4: b"kid"})
        with self.assertRaises(tee.Rejected):
            tee.verify_bound_evidence(
                doc_unprot, self.nonce, self.expected_binding, self.pcrs, self.tls_spki, self.root, self.now
            )

        # Trailing CBOR bytes
        doc_valid = _sign_cose_es384(self.leaf_key, payload)
        with self.assertRaises(tee.Rejected):
            tee.verify_bound_evidence(
                doc_valid + b"\x00", self.nonce, self.expected_binding, self.pcrs, self.tls_spki, self.root, self.now
            )

        # Duplicate CBOR map key in payload
        # CBOR map with 2 entries, both key "a" -> 0xa2 61 61 01 61 61 02
        dup_payload = bytes.fromhex("a2616101616102")
        doc_dup = _sign_cose_es384(self.leaf_key, dup_payload)
        with self.assertRaises(cbor2.CBORDecodeError):
            tee.verify_bound_evidence(
                doc_dup, self.nonce, self.expected_binding, self.pcrs, self.tls_spki, self.root, self.now
            )

        # Tampered signature
        tampered_doc = doc_valid[:-1] + bytes([doc_valid[-1] ^ 0xFF])
        with self.assertRaises(InvalidSignature):
            tee.verify_bound_evidence(
                tampered_doc, self.nonce, self.expected_binding, self.pcrs, self.tls_spki, self.root, self.now
            )

        # Zero PCR, stale timestamp (>120s), mismatched nonce/binding/public_key
        for bad_fields in (
            {"pcrs": {0: bytes(48), 3: self.pcrs[3]}},
            {"timestamp": int((self.now - timedelta(seconds=125)).timestamp() * 1000)},
            {"nonce": b"\x99" * 32},
            {"user_data": b"\x99" * 32},
            {"public_key": b"\x99" * 32},
        ):
            doc = _sign_cose_es384(self.leaf_key, cbor2.dumps(self._fields(**bad_fields)))
            with self.assertRaises(tee.Rejected):
                tee.verify_bound_evidence(
                    doc, self.nonce, self.expected_binding, self.pcrs, self.tls_spki, self.root, self.now
                )

    def test_attested_http_binding_canonical_hash(self):
        expected = hashlib.sha256(
            b"untethered-router/nitro/http-v2\0"
            + tee.decode_address(self.context["network"])
            + tee.decode_address(self.context["program"])
            + tee.decode_address(self.context["provider"])
            + bytes.fromhex(self.context["manifestHash"])
        ).digest()
        self.assertEqual(attested_http.binding(self.context), expected)
        with self.assertRaises(tee.Rejected):
            attested_http.binding({**self.context, "manifestHash": "zz" * 32})
        with self.assertRaises(tee.Rejected):
            attested_http.binding({**self.context, "extra": "nope"})


if __name__ == "__main__":
    unittest.main()
