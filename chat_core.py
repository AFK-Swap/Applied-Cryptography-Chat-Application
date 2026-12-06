"""
CSE722 Project 1 - Secure chat core (crypto + protocol + networking).
No GUI code here, so it can be tested headlessly (see test_protocol.py).

Protocol summary
----------------
Framing   : 4-byte big-endian length + UTF-8 JSON object, over TCP.
Identity  : RSA-2048 key pair per profile, generated on first launch.
Finger-   : SHA-256 over the DER SubjectPublicKeyInfo of the public key.
print
Messages  : chat      {"t":"chat","text":...}                      (clear text)
            pubkey    {"t":"pubkey","pem":...}                     (public key)
            keyx      {"t":"keyx","ct":b64,"sig":b64}              (key agreement)
            keyx_ack  {"t":"keyx_ack","n":b64,"ct":b64}            (key confirmation)
            keyx_err  {"t":"keyx_err","reason":...}
            enc       {"t":"enc","seq":int,"n":b64,"ct":b64}       (AES-256-GCM)

Key agreement (initiator A -> responder B), both public keys already verified:
  payload = K(32) | sid(16) | timestamp(8) | fp_A(32) | fp_B(32)      (120 bytes)
  sig     = RSA-PSS-SHA256_sign(A_priv, payload)       -> authenticity, integrity
  ct      = RSA-OAEP-SHA256_encrypt(B_pub, payload)    -> confidentiality
  B: decrypt, check fp_B == own fp, fp_A == trusted peer, verify sig,
     check timestamp freshness and sid not seen, then reply with
     keyx_ack = AES-GCM_K("KEYX-ACK" | sid)  (key confirmation).
  Messages: AES-256-GCM, random 96-bit nonce, AAD = "msg" | seq (replay check).
"""
import base64
import json
import os
import socket
import struct
import threading
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAX_FRAME = 1 << 20          # 1 MiB safety limit
FRESHNESS_WINDOW = 120       # seconds a key-agreement message stays valid
OAEP_LABEL = b"CSE722-KEYX-v1"

b64e = lambda b: base64.b64encode(b).decode("ascii")
b64d = lambda s: base64.b64decode(s.encode("ascii"))


# ----------------------------------------------------------------- identity
def _pss():
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                       salt_length=padding.PSS.MAX_LENGTH)


def _oaep():
    return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                        algorithm=hashes.SHA256(), label=OAEP_LABEL)


def pub_to_pem(pub) -> str:
    return pub.public_bytes(serialization.Encoding.PEM,
                            serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def fingerprint(pub) -> bytes:
    der = pub.public_bytes(serialization.Encoding.DER,
                           serialization.PublicFormat.SubjectPublicKeyInfo)
    h = hashes.Hash(hashes.SHA256())
    h.update(der)
    return h.finalize()


def fmt_fp(raw: bytes) -> str:
    """Human-readable fingerprint: 8 groups of 8 hex chars, upper case."""
    hx = raw.hex().upper()
    return " ".join(hx[i:i + 8] for i in range(0, len(hx), 8))


def load_or_create_identity(profile: str, base_dir: str = None):
    base = base_dir or os.path.join(os.path.expanduser("~"), ".cse722_chat")
    d = os.path.join(base, profile)
    os.makedirs(d, exist_ok=True)
    path = os.path.join(d, "identity_key.pem")
    if os.path.exists(path):
        with open(path, "rb") as f:
            priv = serialization.load_pem_private_key(f.read(), password=None)
        created = False
    else:
        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = priv.private_bytes(serialization.Encoding.PEM,
                                 serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption())
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(pem)
        created = True
    return priv, created, path


# ------------------------------------------------------------------ session
class ChatSession:
    """
    One chat endpoint. Network I/O runs in background threads; results are
    reported through on_event(kind, data) which the GUI must make thread-safe.

    Event kinds: status, connected, disconnected, chat, enc_chat, step,
                 peer_key_pending, peer_key_result, own_key_sent,
                 secure_ready, error
    """

    def __init__(self, priv, on_event):
        self.priv = priv
        self.pub = priv.public_key()
        self.my_fp = fingerprint(self.pub)
        self.on_event = on_event

        self.sock = None
        self._send_lock = threading.Lock()
        self._listen_sock = None

        self.pending_peer_pub = None   # received, not yet confirmed by the user
        self.peer_pub = None           # confirmed (trusted) peer public key
        self.peer_fp = None
        self.sent_my_key = False

        self._pending_keyx = None      # (K, sid) while waiting for ack
        self._seen_sids = set()
        self.aes = None
        self.tx_seq = 0
        self.rx_seq = 0

    # ----------------------------------------------------------- helpers
    def emit(self, kind, data=None):
        self.on_event(kind, data)

    def step(self, ok, text):
        self.emit("step", (ok, text))

    @property
    def secure(self):
        return self.aes is not None

    def _send(self, obj):
        raw = json.dumps(obj).encode("utf-8")
        with self._send_lock:
            self.sock.sendall(struct.pack(">I", len(raw)) + raw)

    def _recv_exact(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("peer closed connection")
            buf += chunk
        return buf

    # -------------------------------------------------------- connection
    def listen(self, port):
        def run():
            try:
                self._listen_sock = socket.socket()
                self._listen_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                self._listen_sock.bind(("0.0.0.0", port))
                self._listen_sock.listen(1)
                self.emit("status", f"Listening on port {port} ...")
                conn, addr = self._listen_sock.accept()
                self._listen_sock.close()
                self._attach(conn, f"{addr[0]}:{addr[1]}")
            except OSError as e:
                self.emit("error", f"Listen failed: {e}")
        threading.Thread(target=run, daemon=True).start()

    def connect(self, ip, port):
        def run():
            try:
                self.emit("status", f"Connecting to {ip}:{port} ...")
                conn = socket.create_connection((ip, port), timeout=10)
                conn.settimeout(None)
                self._attach(conn, f"{ip}:{port}")
            except OSError as e:
                self.emit("error", f"Connect failed: {e}")
        threading.Thread(target=run, daemon=True).start()

    def _attach(self, conn, label):
        self.sock = conn
        self.emit("connected", label)
        threading.Thread(target=self._reader, daemon=True).start()

    def close(self):
        for s in (self.sock, self._listen_sock):
            try:
                if s:
                    s.close()
            except OSError:
                pass

    def _reader(self):
        try:
            while True:
                (n,) = struct.unpack(">I", self._recv_exact(4))
                if n > MAX_FRAME:
                    raise ValueError("frame too large")
                msg = json.loads(self._recv_exact(n).decode("utf-8"))
                self._handle(msg)
        except (ConnectionError, OSError):
            self.emit("disconnected", None)
        except Exception as e:  # malformed input should not kill the app silently
            self.emit("error", f"Protocol error: {e}")
            self.emit("disconnected", None)

    # ---------------------------------------------------------- dispatch
    def _handle(self, m):
        t = m.get("t")
        if t == "chat":
            self.emit("chat", m["text"])
        elif t == "pubkey":
            self._on_pubkey(m)
        elif t == "keyx":
            self._on_keyx(m)
        elif t == "keyx_ack":
            self._on_keyx_ack(m)
        elif t == "keyx_err":
            self._pending_keyx = None
            self.step(False, f"Peer rejected key agreement: {m.get('reason')}")
        elif t == "enc":
            self._on_enc(m)

    # ---------------------------------------------------- clear-text chat
    def send_chat(self, text):
        self._send({"t": "chat", "text": text})

    # ------------------------------------------------ public key exchange
    def send_public_key(self):
        self._send({"t": "pubkey", "pem": pub_to_pem(self.pub)})
        self.sent_my_key = True
        self.emit("own_key_sent", fmt_fp(self.my_fp))

    def _on_pubkey(self, m):
        try:
            pub = serialization.load_pem_public_key(m["pem"].encode())
            if not isinstance(pub, rsa.RSAPublicKey) or pub.key_size < 2048:
                raise ValueError("expected RSA key of at least 2048 bits")
        except Exception as e:
            self.step(False, f"Received invalid public key: {e}")
            return
        self.pending_peer_pub = pub
        self.emit("peer_key_pending", fmt_fp(fingerprint(pub)))

    def confirm_peer_key(self, accepted: bool):
        """Called by the GUI after the user compared fingerprints out of band."""
        if not self.pending_peer_pub:
            return
        if accepted:
            self.peer_pub = self.pending_peer_pub
            self.peer_fp = fingerprint(self.peer_pub)
            self.step(True, "Peer public key accepted. Fingerprint verified out of band: "
                            + fmt_fp(self.peer_fp))
        else:
            self.step(False, "Peer public key REJECTED (fingerprint mismatch).")
        self.pending_peer_pub = None
        self.emit("peer_key_result", accepted)

    # ------------------------------------------------- key agreement (A)
    def start_key_agreement(self):
        if not self.peer_pub:
            self.step(False, "Cannot start: peer public key not verified yet.")
            return
        K = os.urandom(32)
        sid = os.urandom(16)
        ts = int(time.time())
        payload = K + sid + struct.pack(">Q", ts) + self.my_fp + self.peer_fp
        sig = self.priv.sign(payload, _pss(), hashes.SHA256())
        ct = self.peer_pub.encrypt(payload, _oaep())
        self._pending_keyx = (K, sid)
        self._send({"t": "keyx", "ct": b64e(ct), "sig": b64e(sig)})
        self.step(True, "Generated AES-256 key, signed it (RSA-PSS) and encrypted it "
                        "for the peer (RSA-OAEP). Waiting for confirmation ...")

    # ------------------------------------------------- key agreement (B)
    def _on_keyx(self, m):
        def fail(reason):
            self.step(False, reason)
            self._send({"t": "keyx_err", "reason": reason})

        if not self.peer_pub:
            return fail("Responder has not verified the initiator's public key.")
        try:
            payload = self.priv.decrypt(b64d(m["ct"]), _oaep())
        except Exception:
            return fail("Decryption failed (not encrypted for this key).")
        self.step(True, "Confidentiality: key material decrypted with my private key (RSA-OAEP).")
        if len(payload) != 120:
            return fail("Malformed key-agreement payload.")
        K, sid = payload[:32], payload[32:48]
        (ts,) = struct.unpack(">Q", payload[48:56])
        fp_a, fp_b = payload[56:88], payload[88:120]

        try:
            self.peer_pub.verify(b64d(m["sig"]), payload, _pss(), hashes.SHA256())
        except InvalidSignature:
            return fail("Authenticity/integrity: signature INVALID.")
        self.step(True, "Authenticity + integrity: RSA-PSS signature verified with the "
                        "initiator's verified public key.")

        if fp_a != self.peer_fp or fp_b != self.my_fp:
            return fail("Identity binding failed: fingerprints in the message do not match.")
        self.step(True, "Identity binding: sender and recipient fingerprints match.")

        if abs(time.time() - ts) > FRESHNESS_WINDOW or sid in self._seen_sids:
            return fail("Freshness check failed (stale timestamp or replayed session id).")
        self._seen_sids.add(sid)
        self.step(True, "Freshness: timestamp within window and session id never seen before.")

        self._activate(K)
        nonce = os.urandom(12)
        ack = AESGCM(K).encrypt(nonce, b"KEYX-ACK" + sid, b"ack")
        self._send({"t": "keyx_ack", "n": b64e(nonce), "ct": b64e(ack)})
        self.step(True, "Session key installed; key confirmation sent to initiator.")
        self.emit("secure_ready", None)

    def _on_keyx_ack(self, m):
        if not self._pending_keyx:
            return
        K, sid = self._pending_keyx
        try:
            pt = AESGCM(K).decrypt(b64d(m["n"]), b64d(m["ct"]), b"ack")
        except Exception:
            self._pending_keyx = None
            self.step(False, "Key confirmation FAILED (peer does not hold the same key).")
            return
        if pt != b"KEYX-ACK" + sid:
            self._pending_keyx = None
            self.step(False, "Key confirmation mismatch.")
            return
        self._pending_keyx = None
        self._activate(K)
        self.step(True, "Key confirmation received: peer proved possession of the AES-256 key.")
        self.emit("secure_ready", None)

    def _activate(self, K):
        self.aes = AESGCM(K)
        self.tx_seq = 0
        self.rx_seq = 0

    # ------------------------------------------------- encrypted messages
    def send_encrypted(self, text):
        if not self.aes:
            raise RuntimeError("no session key")
        seq = self.tx_seq
        self.tx_seq += 1
        nonce = os.urandom(12)
        aad = b"msg" + struct.pack(">Q", seq)
        ct = self.aes.encrypt(nonce, text.encode("utf-8"), aad)
        self._send({"t": "enc", "seq": seq, "n": b64e(nonce), "ct": b64e(ct)})

    def _on_enc(self, m):
        if not self.aes:
            self.step(False, "Encrypted message received but no session key.")
            return
        seq = m["seq"]
        if seq != self.rx_seq:
            self.step(False, f"Rejected message: bad sequence number {seq} (expected {self.rx_seq}).")
            return
        try:
            pt = self.aes.decrypt(b64d(m["n"]), b64d(m["ct"]),
                                  b"msg" + struct.pack(">Q", seq))
        except Exception:
            self.step(False, "Rejected message: AES-GCM authentication tag INVALID.")
            return
        self.rx_seq += 1
        self.emit("enc_chat", pt.decode("utf-8"))
