# CSE722 Project 1 - Secure Chat (Python, Tkinter, TCP)

Two-client chat app: clear-text chat, RSA-2048 identity keys with fingerprints,
out-of-band fingerprint verification, and an RSA-signed + RSA-OAEP-encrypted
AES-256 key agreement, followed by AES-256-GCM encrypted chat.

Files: `chat_core.py` (crypto/protocol/networking), `chat_gui.py` (Tkinter GUI),
`test_protocol.py` (headless test), `PROTOCOL.md` (protocol + report notes).

## Install (Windows / Linux / macOS)
Python 3.9+ is required.

- Windows: install Python from python.org (tick "Add to PATH"; Tkinter is included), then
  `pip install -r requirements.txt`
- macOS: python.org installer (includes Tkinter), then `pip3 install -r requirements.txt`
- Linux (Debian/Ubuntu): `sudo apt install python3-tk python3-pip`, then
  `pip3 install -r requirements.txt`

## Run
On each machine: `python chat_gui.py` (use `python3` on Linux/macOS).
On first launch an RSA-2048 key is generated in `~/.cse722_chat/default/identity_key.pem`.
To run two instances on ONE machine for testing: `python chat_gui.py --profile alice`
and `python chat_gui.py --profile bob`, and connect to `127.0.0.1`.

## Demo sequence (matches the assignment steps)
1. Machine B: click **Listen** (default port 5000). Allow the port in the firewall.
2. Machine A: type B's IP address, click **Connect**.
3. Type messages both ways - they are sent in **clear text** (capture this in Wireshark, filter `tcp.port == 5000`).
4. Click **Show my fingerprint** on both sides.
5. A clicks **Send my public key**; B compares the fingerprint shown in the dialog with A's screen and answers Yes/No. Then B clicks **Send my public key** and A verifies. (Both directions are required.)
6. A clicks **Start key agreement (AES-256)**. The **Security log** shows each check (decryption, signature, identity binding, freshness, key confirmation).
7. Status bar shows `AES session: ACTIVE`; messages are now **encrypted** (capture again in Wireshark - payload is ciphertext).

## Test without GUI
`python test_protocol.py`

## Libraries / references
- `cryptography` (https://cryptography.io) for RSA, OAEP, PSS, SHA-256, AES-GCM
- Tkinter (Python standard library)
- Code written with assistance from Claude (Anthropic) - cite this in your report as the assignment asks.
