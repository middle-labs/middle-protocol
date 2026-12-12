"""Client for a TLS connection authenticated by AWS Nitro Enclaves evidence."""

import argparse
import base64
import hashlib
import io
import json
import os
import re
import resource
import secrets
import socket
import ssl
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import cbor2
from OpenSSL import crypto
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

FRAME_LIMIT = 32 * 1024
PROMPT_LIMIT = 8 * 1024
TIMEOUT = 15
CONTEXT_KEYS = ("network", "program", "provider", "channel")
ROOT_SHA256 = "641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b"
BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


class Rejected(ValueError):
    pass


def decode_base64(value, limit):
    if not isinstance(value, str) or len(value) > 4 * ((limit + 2) // 3):
        raise Rejected("invalid base64 length")
    result = base64.b64decode(value, validate=True)
    if len(result) > limit or base64.b64encode(result).decode() != value:
        raise Rejected("invalid base64 encoding")
    return result


def decode_address(value):
    if not isinstance(value, str) or not 32 <= len(value) <= 44:
        raise Rejected("invalid Solana address length")
    n = 0
    for character in value:
        n = n * 58 + BASE58.index(character)
    zeros = len(value) - len(value.lstrip("1"))
    size = (n.bit_length() + 7) // 8
    if zeros + size != 32:
        raise Rejected("invalid Solana address size")
    return bytes(zeros) + n.to_bytes(size, "big")


def context_digest(context):
    addresses = b"".join(decode_address(context[key]) for key in CONTEXT_KEYS)
    return hashlib.sha256(b"untethered-router/nitro/sentiment-v1\0" + addresses).digest()


def decode_pcr(value):
    if not isinstance(value, str) or re.fullmatch(r"[a-fA-F0-9]{96}", value) is None:
        raise Rejected("invalid PCR")
    result = bytes.fromhex(value)
    if result == bytes(48):
        raise Rejected("debug PCR forbidden")
    return result


def _unique_pairs(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise Rejected("duplicate JSON key")
    return obj


def decode_json(data):
    return json.loads(data.decode("utf-8"), object_pairs_hook=_unique_pairs)


def send_frame(sock, payload):
    data = json.dumps(payload, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()
    if not 0 < len(data) <= FRAME_LIMIT:
        raise Rejected("invalid frame length")
    sock.sendall(len(data).to_bytes(4, "big") + data)


def _read_exact(sock, size, deadline):
    data = bytearray()
    while len(data) < size:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        sock.settimeout(remaining)
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise EOFError
        data.extend(chunk)
    return data


def read_frame(sock):
    deadline = time.monotonic() + TIMEOUT
    size = int.from_bytes(_read_exact(sock, 4, deadline), "big")
    if not 0 < size <= FRAME_LIMIT:
        raise Rejected("invalid frame length")
    return decode_json(_read_exact(sock, size, deadline))


def check_request(value):
    if not isinstance(value, dict) or value.keys() != {"prompt", "voucher"}:
        raise Rejected("invalid inference request")
    prompt, voucher = value["prompt"], value["voucher"]
    if not isinstance(prompt, str) or not 0 < len(prompt.encode()) <= PROMPT_LIMIT:
        raise Rejected("invalid prompt length")
    base = {"cumulativeUnits", "signature"}
    if not isinstance(voucher, dict) or voucher.keys() not in (base, base | {"pqPublicKey", "pqSalt", "pqSignature"}):
        raise Rejected("invalid voucher")
    if "pqPublicKey" in voucher:
        if (not isinstance(voucher["pqSalt"], str) or not re.fullmatch(r"[0-9a-f]{64}", voucher["pqSalt"])
                or len(decode_base64(voucher["pqPublicKey"], 2592)) != 2592
                or len(decode_base64(voucher["pqSignature"], 4627)) != 4627):
            raise Rejected("invalid PQ voucher")
    amount = voucher["cumulativeUnits"]
    if not isinstance(amount, str) or re.fullmatch(r"[1-9][0-9]{0,19}", amount) is None:
        raise Rejected("invalid voucher amount")
    if int(amount) > 2**64 - 1 or len(decode_base64(voucher["signature"], 64)) != 64:
        raise Rejected("invalid voucher")


def _decode_cbor(data):
    stream = io.BytesIO(data)
    result = cbor2.CBORDecoder(stream, max_depth=10, allow_indefinite=False,
                               allow_duplicate_keys=False).decode()
    if stream.read(1):
        raise Rejected("trailing CBOR data")
    return result


def official_root():
    path = Path(__file__).with_name("tee-nitro-root.pem")
    cert = x509.load_pem_x509_certificate(path.read_bytes())
    if cert.fingerprint(hashes.SHA256()).hex() != ROOT_SHA256:
        raise Rejected("AWS Nitro root mismatch")
    return cert


def _certificate(der):
    if not isinstance(der, bytes) or not 1 <= len(der) <= 1024:
        raise Rejected("invalid Nitro certificate length")
    return x509.load_der_x509_certificate(der)


def _verify_signature(document, root, now):
    envelope = _decode_cbor(document)
    if isinstance(envelope, cbor2.CBORTag) and envelope.tag == 18:
        envelope = envelope.value
    if not isinstance(envelope, (list, tuple)) or len(envelope) != 4:
        raise Rejected("invalid COSE envelope")
    protected, unprotected, payload, signature = envelope
    if (not isinstance(protected, bytes) or unprotected != {} or not isinstance(payload, bytes)
            or not isinstance(signature, bytes) or len(signature) != 96):
        raise Rejected("invalid Nitro COSE signature headers")
    algorithm = _decode_cbor(protected)
    if algorithm != {1: -35} or type(next(iter(algorithm))) is not int or type(algorithm[1]) is not int:
        raise Rejected("invalid Nitro COSE signing algorithm")

    fields = _decode_cbor(payload)
    if not isinstance(fields, dict):
        raise Rejected("invalid Nitro attestation document")
    leaf = _certificate(fields.get("certificate"))
    bundle = fields.get("cabundle")
    if not isinstance(bundle, (list, tuple)) or not 1 <= len(bundle) <= 10:
        raise Rejected("invalid Nitro CA bundle")
    chain = [_certificate(der) for der in bundle]
    store = crypto.X509Store()
    store.add_cert(crypto.X509.from_cryptography(root))
    store.set_time(now)
    issuer_chain = [crypto.X509.from_cryptography(cert) for cert in chain if cert != root]
    crypto.X509StoreContext(store, crypto.X509.from_cryptography(leaf), issuer_chain).verify_certificate()
    if leaf == root or leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
        raise Rejected("Nitro signer must be an end-entity certificate")
    if not leaf.extensions.get_extension_for_class(x509.KeyUsage).value.digital_signature:
        raise Rejected("Nitro signer cannot sign data")

    public_key = leaf.public_key()
    if not isinstance(public_key, ec.EllipticCurvePublicKey) or not isinstance(public_key.curve, ec.SECP384R1):
        raise Rejected("invalid Nitro signing key type")
    r, s = int.from_bytes(signature[:48], "big"), int.from_bytes(signature[48:], "big")
    signed_bytes = cbor2.dumps(["Signature1", protected, b"", payload])
    public_key.verify(utils.encode_dss_signature(r, s), signed_bytes, ec.ECDSA(hashes.SHA384()))
    return fields


def _verify_evidence(document, nonce, context, pcrs, tls_key, root, now):
    return verify_bound_evidence(document, nonce, context_digest(context), pcrs, tls_key, root, now)


def verify_bound_evidence(document, nonce, expected_context, pcrs, tls_key, root, now):
    fields = _verify_signature(document, root, now)
    timestamp = fields.get("timestamp")
    registers = fields.get("pcrs")
    if type(timestamp) is not int or abs(timestamp - int(now.timestamp() * 1000)) > 120_000:
        raise Rejected("stale Nitro attestation")
    if (fields.get("digest") != "SHA384" or not isinstance(registers, dict)
            or any(type(index) is not int or not 0 <= index <= 31 for index in registers)):
        raise Rejected("invalid Nitro PCRs")
    for index in (0, 3):
        if registers.get(index) != pcrs[index] or pcrs[index] == bytes(48):
            raise Rejected("Nitro PCR mismatch")
    if fields.get("nonce") != nonce or fields.get("user_data") != expected_context:
        raise Rejected("Nitro challenge mismatch")
    if fields.get("public_key") != tls_key:
        raise Rejected("Nitro TLS key mismatch")
    return {"evidenceHash": hashlib.sha256(document).hexdigest(), "timestampMs": timestamp}


def make_tls_context(purpose):
    # Construct directly so client environments cannot enable SSLKEYLOGFILE logging.
    context = ssl.SSLContext(purpose)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    policy = os.environ.get("ROUTER_TLS_REQUIRE_PQ", "").strip().lower()
    if policy not in ("", "0", "false", "no"):
        if policy not in ("1", "true", "yes") or not hasattr(context, "set_groups"):
            raise Rejected("strict ML-KEM requires SSLContext.set_groups and a valid TLS policy")
        context.set_groups("X25519MLKEM768:MLKEM1024")
    return context


def inference(host, port, context, pcrs, request=None):
    if request is not None:
        check_request(request)
    context_digest(context)
    root = official_root()
    tls = make_tls_context(ssl.PROTOCOL_TLS_CLIENT)
    # The fresh Nitro quote authenticates this connection before any sensitive data is sent.
    tls.check_hostname = False
    tls.verify_mode = ssl.CERT_NONE
    nonce = secrets.token_bytes(32)
    with socket.create_connection((host, port), timeout=TIMEOUT) as stream:
        with tls.wrap_socket(stream) as conn:
            peer = x509.load_der_x509_certificate(conn.getpeercert(binary_form=True))
            tls_key = peer.public_key().public_bytes(serialization.Encoding.DER,
                                                     serialization.PublicFormat.SubjectPublicKeyInfo)
            send_frame(conn, {**context, "nonce": base64.b64encode(nonce).decode()})
            quote = read_frame(conn)
            if not isinstance(quote, dict) or quote.keys() != {"document"}:
                raise Rejected("invalid quote frame")
            document = decode_base64(quote["document"], 9_216)
            evidence = _verify_evidence(document, nonce, context, pcrs, tls_key, root,
                                        datetime.now(timezone.utc))
            if request is None:
                return evidence
            send_frame(conn, request)
            result = read_frame(conn)
            if (not isinstance(result, dict) or result.keys() != {"label", "confidence"}
                    or result["label"] not in ("positive", "negative")
                    or type(result["confidence"]) not in (float, int)
                    or not 0.5 <= result["confidence"] <= 1):
                raise Rejected("invalid inference result")
            return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, default=8443)
    for key in CONTEXT_KEYS + ("pcr0", "pcr3"):
        parser.add_argument(f"--{key}", required=True)
    parser.add_argument("--probe", action="store_true")
    args = parser.parse_args()
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    try:
        context = {key: getattr(args, key) for key in CONTEXT_KEYS}
        pcrs = {0: decode_pcr(args.pcr0), 3: decode_pcr(args.pcr3)}
        request = None
        if not args.probe:
            body = sys.stdin.buffer.read(FRAME_LIMIT + 1)
            if len(body) > FRAME_LIMIT:
                raise Rejected("invalid stdin length")
            request = decode_json(body)
            check_request(request)
        print(json.dumps(inference(args.host, args.port, context, pcrs, request)))
    except (ValueError, EOFError, OSError, OverflowError, RecursionError, InvalidSignature,
            x509.ExtensionNotFound, crypto.X509StoreContextError, cbor2.CBORDecodeError):
        # Exceptions from untrusted inputs can contain data. Never print their messages.
        print("Attestation or inference failed.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
