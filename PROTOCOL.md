# Protocol and report notes

## Notation
A = initiator, B = responder. fpX = SHA-256(DER SubjectPublicKeyInfo of X's RSA-2048 public key).

## Phases
1. **Clear text (step iv):** `{"t":"chat","text":...}` over TCP (length-prefixed JSON).
2. **Public key exchange (step v):** each side sends its PEM public key. The receiver shows
   the fingerprint and the user confirms it out of band (aloud / on screen). Only then is the key trusted.
   Done in both directions.
3. **Key agreement (step vi):** A picks K (32 random bytes), session id sid (16), timestamp ts.
   - P = K || sid || ts || fpA || fpB (120 bytes)
   - sig = RSA-PSS-SHA256(A_priv, P)           -> authenticity + integrity
   - ct  = RSA-OAEP-SHA256(B_pub, P)           -> confidentiality
   - A -> B: ct, sig
   - B: decrypts; verifies sig with A's verified key; checks fpB == own fp and fpA == trusted fp
     (identity binding, prevents re-targeting); checks |now - ts| <= 120 s and sid unseen (freshness / replay).
   - B -> A: AES-GCM_K("KEYX-ACK" || sid)      -> key confirmation (A learns B holds K)
4. **Encrypted chat (step vii):** AES-256-GCM, random 96-bit nonce, AAD = "msg" || seq;
   receiver requires seq to be exactly the next expected value (replay / reorder protection).

## Security properties
| Property | Mechanism |
|---|---|
| Confidentiality of K | RSA-OAEP to B's verified key |
| Authenticity of K's origin | RSA-PSS signature by A, A's key verified out of band |
| Integrity | PSS signature (key exchange), GCM tag (messages) |
| Freshness / anti-replay | timestamp + session id; message sequence numbers |
| Key confirmation | AES-GCM acknowledgement from B |

## Limitations to discuss honestly
- No forward secrecy: if B's RSA private key leaks later, a recorded key-agreement message reveals K.
- Trust rests entirely on the manual fingerprint check; skipping it allows a man-in-the-middle.
- Private key is stored unencrypted on disk (file mode 600); a passphrase would be better.
- Re-keying while messages are in flight is not handled.

## Alternative key exchange methods (for the required discussion)
- **Signed ephemeral Diffie-Hellman (X25519/ECDH + signatures):** gives forward secrecy; the shared key is never transmitted. Basis of TLS 1.3 and the Signal/Noise handshakes.
- **PKI / certificates:** a CA signs identity keys, removing manual fingerprint checks (cost: trusting CAs).
- **Pre-shared key or password-authenticated key exchange (SRP, OPAQUE):** no public key verification needed, but requires a shared secret or password.
- **Key transport via a trusted server / KDC (Kerberos-style):** scalable, but the server is a trust and availability point.
- **Out-of-band exchange of the key itself (QR code, in person):** very strong, not practical remotely.
