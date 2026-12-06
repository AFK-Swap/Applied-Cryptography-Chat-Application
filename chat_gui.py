"""
CSE722 Project 1 - Secure chat GUI (Tkinter).

Run:  python chat_gui.py                 (default profile)
      python chat_gui.py --profile bob   (separate identity, useful for testing
                                          two instances on one machine)
"""
import argparse
import queue
import time
import tkinter as tk
from tkinter import messagebox, scrolledtext, ttk

from chat_core import ChatSession, fmt_fp, load_or_create_identity


class App:
    def __init__(self, root, profile):
        self.root = root
        self.profile = profile
        root.title(f"CSE722 Secure Chat - profile: {profile}")
        root.geometry("980x680")

        self.q = queue.Queue()
        priv, created, path = load_or_create_identity(profile)
        self.session = ChatSession(priv, lambda k, d: self.q.put((k, d)))

        self.connected = False
        self.peer_key_ok = False
        self._build_ui()
        self.log_sec("Identity key " + ("GENERATED" if created else "loaded") + f": {path}")
        self.log_sec("My fingerprint (SHA-256): " + fmt_fp(self.session.my_fp))
        self._refresh_status()
        root.after(100, self._poll)
        root.protocol("WM_DELETE_WINDOW", self._on_close)

    # ------------------------------------------------------------------ UI
    def _build_ui(self):
        top = ttk.LabelFrame(self.root, text="1. Connection (TCP)")
        top.pack(fill="x", padx=8, pady=4)
        ttk.Label(top, text="Listen port:").grid(row=0, column=0, padx=4, pady=4)
        self.listen_port = ttk.Entry(top, width=7)
        self.listen_port.insert(0, "5000")
        self.listen_port.grid(row=0, column=1)
        ttk.Button(top, text="Listen", command=self.do_listen).grid(row=0, column=2, padx=6)
        ttk.Label(top, text="Other client's IP:").grid(row=0, column=3, padx=(20, 4))
        self.peer_ip = ttk.Entry(top, width=18)
        self.peer_ip.grid(row=0, column=4)
        ttk.Label(top, text="Port:").grid(row=0, column=5, padx=4)
        self.peer_port = ttk.Entry(top, width=7)
        self.peer_port.insert(0, "5000")
        self.peer_port.grid(row=0, column=6)
        ttk.Button(top, text="Connect", command=self.do_connect).grid(row=0, column=7, padx=6)

        mid = ttk.LabelFrame(self.root, text="2-3. Keys")
        mid.pack(fill="x", padx=8, pady=4)
        ttk.Button(mid, text="Show my fingerprint", command=self.do_show_fp).pack(side="left", padx=6, pady=4)
        ttk.Button(mid, text="Send my public key", command=self.do_send_key).pack(side="left", padx=6)
        ttk.Button(mid, text="Start key agreement (AES-256)", command=self.do_keyx).pack(side="left", padx=6)
        self.status = ttk.Label(mid, text="")
        self.status.pack(side="right", padx=8)

        panes = ttk.PanedWindow(self.root, orient="horizontal")
        panes.pack(fill="both", expand=True, padx=8, pady=4)

        left = ttk.LabelFrame(panes, text="Chat")
        self.chat = scrolledtext.ScrolledText(left, state="disabled", wrap="word")
        self.chat.pack(fill="both", expand=True, padx=4, pady=4)
        self.chat.tag_config("me", foreground="#0b5394")
        self.chat.tag_config("peer", foreground="#38761d")
        self.chat.tag_config("sys", foreground="#7f7f7f")
        panes.add(left, weight=3)

        right = ttk.LabelFrame(panes, text="Security log (verification steps)")
        self.seclog = scrolledtext.ScrolledText(right, state="disabled", wrap="word", width=48)
        self.seclog.pack(fill="both", expand=True, padx=4, pady=4)
        self.seclog.tag_config("ok", foreground="#38761d")
        self.seclog.tag_config("bad", foreground="#cc0000")
        self.seclog.tag_config("info", foreground="#444444")
        panes.add(right, weight=2)

        bot = ttk.Frame(self.root)
        bot.pack(fill="x", padx=8, pady=6)
        self.entry = ttk.Entry(bot)
        self.entry.pack(side="left", fill="x", expand=True)
        self.entry.bind("<Return>", lambda e: self.do_send())
        self.mode_lbl = ttk.Label(bot, text="")
        self.mode_lbl.pack(side="left", padx=8)
        ttk.Button(bot, text="Send", command=self.do_send).pack(side="left")

    # ------------------------------------------------------------- logging
    def _append(self, widget, text, tag):
        widget.config(state="normal")
        widget.insert("end", f"[{time.strftime('%H:%M:%S')}] {text}\n", tag)
        widget.see("end")
        widget.config(state="disabled")

    def log_chat(self, text, tag="sys"):
        self._append(self.chat, text, tag)

    def log_sec(self, text, kind="info"):
        prefix = {"ok": "\u2714 ", "bad": "\u2718 ", "info": "\u2022 "}[kind]
        self._append(self.seclog, prefix + text, kind)

    def _refresh_status(self):
        s = self.session
        self.status.config(text=f"Connected: {'yes' if self.connected else 'no'}   |   "
                                f"Peer key verified: {'yes' if s.peer_pub else 'no'}   |   "
                                f"AES session: {'ACTIVE' if s.secure else 'no'}")
        self.mode_lbl.config(text="mode: ENCRYPTED" if s.secure else "mode: CLEAR TEXT")

    # -------------------------------------------------------------- actions
    def do_listen(self):
        try:
            self.session.listen(int(self.listen_port.get()))
        except ValueError:
            messagebox.showerror("Error", "Invalid port.")

    def do_connect(self):
        ip = self.peer_ip.get().strip()
        if not ip:
            messagebox.showerror("Error", "Enter the other client's IP address.")
            return
        try:
            self.session.connect(ip, int(self.peer_port.get()))
        except ValueError:
            messagebox.showerror("Error", "Invalid port.")

    def do_show_fp(self):
        fp = fmt_fp(self.session.my_fp)
        messagebox.showinfo("My public key fingerprint (SHA-256)", fp)
        self.log_sec("My fingerprint: " + fp)

    def _need_conn(self):
        if not self.connected:
            messagebox.showwarning("Not connected", "Connect to the other client first.")
            return False
        return True

    def do_send_key(self):
        if self._need_conn():
            self.session.send_public_key()

    def do_keyx(self):
        if self._need_conn():
            self.session.start_key_agreement()

    def do_send(self):
        text = self.entry.get().strip()
        if not text or not self._need_conn():
            return
        try:
            if self.session.secure:
                self.session.send_encrypted(text)
                self.log_chat(f"me (encrypted): {text}", "me")
            else:
                self.session.send_chat(text)
                self.log_chat(f"me (clear text): {text}", "me")
            self.entry.delete(0, "end")
        except OSError as e:
            self.log_chat(f"Send failed: {e}")

    # ---------------------------------------------------------- event loop
    def _poll(self):
        try:
            while True:
                kind, data = self.q.get_nowait()
                self._handle(kind, data)
        except queue.Empty:
            pass
        self.root.after(100, self._poll)

    def _handle(self, kind, data):
        if kind == "status":
            self.log_chat(data)
        elif kind == "connected":
            self.connected = True
            self.log_chat(f"Connected to {data}")
        elif kind == "disconnected":
            self.connected = False
            self.log_chat("Connection closed.")
        elif kind == "chat":
            self.log_chat(f"peer (clear text): {data}", "peer")
        elif kind == "enc_chat":
            self.log_chat(f"peer (encrypted): {data}", "peer")
        elif kind == "step":
            self.log_sec(data[1], "ok" if data[0] else "bad")
        elif kind == "own_key_sent":
            self.log_sec("My public key sent. Peer should verify fingerprint: " + data)
        elif kind == "peer_key_pending":
            self.log_sec("Peer public key received. Fingerprint: " + data)
            ok = messagebox.askyesno(
                "Verify peer's fingerprint (out of band)",
                "The other user's public key fingerprint is:\n\n" + data +
                "\n\nCompare it with the fingerprint shown on the OTHER machine "
                "(read it aloud / compare on screen).\n\nDo they match?")
            self.session.confirm_peer_key(ok)
        elif kind == "peer_key_result":
            pass
        elif kind == "secure_ready":
            self.log_chat("*** Secure channel established: messages are now AES-256-GCM encrypted ***")
        elif kind == "error":
            self.log_chat("ERROR: " + str(data))
        self._refresh_status()

    def _on_close(self):
        self.session.close()
        self.root.destroy()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile", default="default", help="identity profile name")
    args = ap.parse_args()
    root = tk.Tk()
    App(root, args.profile)
    root.mainloop()
