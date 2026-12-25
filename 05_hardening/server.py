import argparse
import os
import socketserver
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(BASE_DIR)
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

import flag_engine

CONF_DIR = os.path.join(BASE_DIR, "server_configs")
CFG_FILES = ["sshd_config", "sudoers", "crontab", "ufw_status.txt", "passwd_info.txt"]


class HardeningTCPHandler(socketserver.StreamRequestHandler):
    def send_str(self, text: str):
        self.wfile.write(text.encode("utf-8"))
        self.wfile.flush()

    def handle(self):
        self.send_str("=== LAB 5: LINUX HARDENING AUDIT — SCL ARENA (REMOTE TCP) ===\n")
        self.send_str("Perintah: 'list', 'cat <nama_file>', 'audit', 'exit'\n")
        while True:
            self.send_str("\nhardening> ")
            line = self.rfile.readline()
            if not line:
                break
            cmd = line.decode("utf-8", errors="ignore").strip()
            if cmd.lower() in ("exit", "quit", "q"):
                self.send_str("Bye!\n")
                break
            elif cmd.lower() == "list":
                self.send_str("Daftar file konfigurasi:\n" + "\n".join(f"- {f}" for f in CFG_FILES) + "\n")
            elif cmd.lower().startswith("cat "):
                fname = cmd[4:].strip()
                if fname in CFG_FILES:
                    with open(os.path.join(CONF_DIR, fname), "r", encoding="utf-8") as f:
                        self.send_str(f"--- {fname} ---\n" + f.read() + "\n")
                else:
                    self.send_str("File tidak ditemukan. Ketik 'list' untuk melihat daftar.\n")
            elif cmd.lower() == "audit":
                questions = [
                    ("1. [sshd_config] Setting yang harus diubah ke 'no' agar root tidak bisa login SSH langsung? ", ["permitrootlogin"]),
                    ("2. [sudoers] Nama user yang memiliki akses berbahaya 'NOPASSWD: ALL'? ", ["magang"]),
                    ("3. [crontab] Nama file script mencurigakan di /tmp yang jalan tiap menit? ", ["hidden_backup.sh"]),
                    ("4. [ufw_status.txt] Service plaintext berbahaya yang terbuka di port 23? ", ["telnet"]),
                    ("5. [passwd_info.txt] Nama user mencurigakan dengan UID 0 (setara root)? ", ["backdoor_svc"]),
                ]
                score = 0
                for q, valid in questions:
                    self.send_str(q)
                    ans_raw = self.rfile.readline()
                    if not ans_raw:
                        return
                    ans = ans_raw.decode("utf-8", errors="ignore").strip().lower()
                    if any(v in ans for v in valid):
                        score += 1
                        self.send_str("[OK]\n")
                    else:
                        self.send_str("[SALAH]\n")
                if score == 5:
                    self.send_str(f"\nSEMPURNA (5/5)! Flag HRD-01: {flag_engine.get_flag('HRD-01')}\n")
                else:
                    self.send_str(f"\nSkor: {score}/5. Ketik 'audit' lagi untuk mencoba ulang.\n")
            else:
                self.send_str("Perintah tidak dikenal. Gunakan: list | cat <file> | audit | exit\n")


class ReusableTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Lab 5: Linux Hardening Remote TCP Audit")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8085)
    args = parser.parse_args()

    with ReusableTCPServer((args.host, args.port), HardeningTCPHandler) as srv:
        print(f"Lab Hardening TCP berjalan di {args.host}:{args.port} (akses via: nc <IP> {args.port})")
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            print("\nServer dihentikan.")
