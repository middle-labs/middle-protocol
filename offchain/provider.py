"""AWS Nitro Enclave inference worker. Only payment metadata leaves the enclave."""

import base64
import ctypes
import math
import os
import re
import resource
import signal
import socket
import socketserver
import ssl
from collections import Counter
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from tee import (CONTEXT_KEYS, TIMEOUT, Rejected, check_request, context_digest, decode_base64,
                 make_tls_context, read_frame, send_frame)

INFERENCE_PORT = 5000
AUTHORIZATION_PORT = 5001
PARENT_CID = 3

TRAINING_DATA = {
    "positive": (
        "excellent great fantastic wonderful perfect amazing outstanding",
        "love liked enjoyable helpful useful reliable pleasant recommend",
        "happy pleased satisfied delightful glad impressive beautiful",
        "quick clear easy worked best worth success comfortable",
    ),
    "negative": (
        "terrible awful horrible poor bad disappointing disappointing",
        "hate hated useless frustrating unreliable waste broken",
        "unhappy upset disappointed unpleasant confusing expensive avoid",
        "slow unclear difficult failed worst regret unacceptable uncomfortable",
    ),
}

WORD_COUNTS = {
    label: Counter(" ".join(examples).split()) for label, examples in TRAINING_DATA.items()
}
VOCABULARY = set().union(*WORD_COUNTS.values())
TOKEN_TOTALS = {label: counts.total() + len(VOCABULARY) for label, counts in WORD_COUNTS.items()}


def classify(prompt):
    """Run a fixed two-class multinomial naive Bayes sentiment model in memory."""
    words = re.findall(r"[a-z]+", prompt.lower())
    scores = {
        label: sum(math.log((counts[word] + 1) / TOKEN_TOTALS[label])
                   for word in words if word in VOCABULARY)
        for label, counts in WORD_COUNTS.items()
    }
    label = max(scores, key=scores.get)
    delta = abs(scores["positive"] - scores["negative"])
    return {"label": label, "confidence": 1 / (1 + math.exp(-delta))}


class NitroSecureModule:
    def __init__(self):
        self.lib = ctypes.CDLL("/usr/local/lib/libnsm.so")
        self.lib.nsm_lib_init.argtypes = []
        self.lib.nsm_lib_init.restype = ctypes.c_int32
        self.lib.nsm_lib_exit.argtypes = [ctypes.c_int32]
        self.lib.nsm_lib_exit.restype = None
        self.lib.nsm_get_attestation_doc.argtypes = [
            ctypes.c_int32,
            ctypes.c_char_p, ctypes.c_uint32,
            ctypes.c_char_p, ctypes.c_uint32,
            ctypes.c_char_p, ctypes.c_uint32,
            ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32),
        ]
        self.lib.nsm_get_attestation_doc.restype = ctypes.c_int
        self.fd = self.lib.nsm_lib_init()
        if self.fd < 0:
            raise OSError("Nitro Secure Module unavailable")

    def close(self):
        self.lib.nsm_lib_exit(self.fd)

    def attest(self, user_data, nonce, public_key):
        result = ctypes.create_string_buffer(9216)
        size = ctypes.c_uint32(len(result))
        code = self.lib.nsm_get_attestation_doc(self.fd, user_data, len(user_data), nonce, len(nonce),
                                                public_key, len(public_key), result, ctypes.byref(size))
        if code != 0 or not 0 < size.value <= len(result):
            raise Rejected("Nitro attestation unavailable")
        return result.raw[:size.value]


def new_session_key():
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "untethered-nitro-worker")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(hours=1))
            .sign(key, hashes.SHA256()))
    context = make_tls_context(ssl.PROTOCOL_TLS_SERVER)
    context.num_tickets = 0
    # SSLContext expects filename inputs. A Linux memfd never writes the key to a filesystem.
    with os.fdopen(os.memfd_create("inference-tls", os.MFD_CLOEXEC), "wb") as pem:
        pem.write(cert.public_bytes(serialization.Encoding.PEM))
        pem.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()))
        pem.flush()
        context.load_cert_chain(f"/proc/self/fd/{pem.fileno()}")
    public_key = key.public_key().public_bytes(serialization.Encoding.DER,
                                               serialization.PublicFormat.SubjectPublicKeyInfo)
    return context, public_key


def authorize_payment(context, voucher):
    with socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM) as connection:
        connection.settimeout(TIMEOUT)
        connection.connect((PARENT_CID, AUTHORIZATION_PORT))
        send_frame(connection, {**context, "voucher": voucher})
        reply = read_frame(connection)
        return isinstance(reply, dict) and reply.keys() == {"authorized"} and reply["authorized"] is True


def serve_session(conn, public_key, attest, authorize):
    challenge = read_frame(conn)
    if not isinstance(challenge, dict) or challenge.keys() != set(CONTEXT_KEYS) | {"nonce"}:
        raise Rejected("invalid challenge")
    nonce = decode_base64(challenge["nonce"], 32)
    if len(nonce) != 32:
        raise Rejected("invalid challenge nonce")
    context = {key: challenge[key] for key in CONTEXT_KEYS}
    document = attest(context_digest(context), nonce, public_key)
    send_frame(conn, {"document": base64.b64encode(document).decode()})

    request = read_frame(conn)
    check_request(request)
    if not authorize(context, request["voucher"]):
        raise Rejected("payment authorization denied")
    send_frame(conn, classify(request["prompt"]))


class SessionHandler(socketserver.BaseRequestHandler):
    def handle(self):
        signal.alarm(TIMEOUT)
        self.request.settimeout(TIMEOUT)
        tls, public_key = new_session_key()
        with tls.wrap_socket(self.request, server_side=True) as conn:
            nsm = NitroSecureModule()
            try:
                serve_session(conn, public_key, nsm.attest, authorize_payment)
            finally:
                nsm.close()


class EnclaveServer(socketserver.ForkingMixIn, socketserver.TCPServer):
    address_family = getattr(socket, "AF_VSOCK", None)
    max_children = 16
    request_queue_size = 16

    def handle_error(self, request, client_address):
        # No request bodies, response bodies, or parser exceptions leave the enclave.
        pass


def main():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    nsm = NitroSecureModule()
    nsm.close()
    with EnclaveServer((socket.VMADDR_CID_ANY, INFERENCE_PORT), SessionHandler) as server:
        server.serve_forever()


if __name__ == "__main__":
    main()
