"""Headless end-to-end test of the protocol over localhost. Run: python test_protocol.py"""
import queue
import tempfile
import time

from chat_core import ChatSession, load_or_create_identity


def make(name, base):
    q = queue.Queue()
    priv, _, _ = load_or_create_identity(name, base)
    return ChatSession(priv, lambda k, d: q.put((k, d))), q


def wait_for(q, kind, timeout=5):
    end = time.time() + timeout
    while time.time() < end:
        try:
            k, d = q.get(timeout=0.2)
        except queue.Empty:
            continue
        if k == kind:
            return d
    raise AssertionError(f"timeout waiting for {kind}")


def drain(q):
    out = []
    while not q.empty():
        out.append(q.get())
    return out


base = tempfile.mkdtemp()
alice, qa = make("alice", base)
bob, qb = make("bob", base)

bob.listen(5599)
time.sleep(0.5)
alice.connect("127.0.0.1", 5599)
wait_for(qa, "connected")
wait_for(qb, "connected")

# step iv: clear text
alice.send_chat("hello bob")
assert wait_for(qb, "chat") == "hello bob"
bob.send_chat("hi alice")
assert wait_for(qa, "chat") == "hi alice"
print("OK clear-text chat")

# key agreement must be refused before keys are verified
alice.start_key_agreement()
assert not alice.secure
print("OK key agreement blocked before key verification")

# step v: public key exchange + fingerprint confirmation (both directions)
alice.send_public_key()
fp = wait_for(qb, "peer_key_pending")
bob.confirm_peer_key(True)
bob.send_public_key()
wait_for(qa, "peer_key_pending")
alice.confirm_peer_key(True)
assert alice.peer_fp == bob.my_fp and bob.peer_fp == alice.my_fp
print("OK public keys exchanged and verified")

# step vi: key agreement
alice.start_key_agreement()
wait_for(qa, "secure_ready")
wait_for(qb, "secure_ready")
assert alice.secure and bob.secure
print("OK key agreement + key confirmation")

# step vii: encrypted chat
alice.send_encrypted("secret 1")
assert wait_for(qb, "enc_chat") == "secret 1"
bob.send_encrypted("secret 2")
assert wait_for(qa, "enc_chat") == "secret 2"
print("OK encrypted chat")

# replay: re-send an old sequence number -> rejected
drain(qb)
alice._send({"t": "enc", "seq": 0, "n": "AAAAAAAAAAAAAAAA", "ct": "AAAA"})
time.sleep(0.5)
steps = [d for k, d in drain(qb) if k == "step"]
assert steps and not steps[0][0]
print("OK replayed/forged message rejected")

# wrong-fingerprint rejection
c, qc = make("carol", base)
d, qd = make("dave", base)
d.listen(5598)
time.sleep(0.5)
c.connect("127.0.0.1", 5598)
wait_for(qc, "connected")
wait_for(qd, "connected")
c.send_public_key()
wait_for(qd, "peer_key_pending")
d.confirm_peer_key(False)
assert d.peer_pub is None
c.send_public_key()  # d has no trusted key for c -> agreement must be refused
d.send_public_key()
wait_for(qc, "peer_key_pending")
c.confirm_peer_key(True)
c.start_key_agreement()
time.sleep(0.7)
assert not d.secure and not c.secure
print("OK responder refuses key agreement from unverified initiator")
print("ALL TESTS PASSED")
