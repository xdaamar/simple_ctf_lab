import argparse
import os
import socketserver

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


class CryptoTCPHandler(socketserver.StreamRequestHandler):
    def handle(self):
        chals_path = os.path.join(BASE_DIR, "challenges.txt")
        wordlist_path = os.path.join(BASE_DIR, "wordlist.txt")
        chals = open(chals_path, "r", encoding="utf-8").read() if os.path.isfile(chals_path) else "challenges.txt belum ada."
        wordlist = open(wordlist_path, "r", encoding="utf-8").read() if os.path.isfile(wordlist_path) else ""

        self.wfile.write(b"=== LAB 3: CRYPTOGRAPHY LKS KABUPATEN (TCP SERVICE) ===\n")
        self.wfile.write(b"Ketik 'soal' untuk melihat soal, 'wordlist' untuk wordlist MD5, atau 'exit' untuk keluar.\n")
        while True:
            self.wfile.write(b"\ncrypto> ")
            self.wfile.flush()
            line = self.rfile.readline()
            if not line:
                break
            cmd = line.decode("utf-8", errors="ignore").strip().lower()
            if cmd in ("exit", "quit", "q"):
                self.wfile.write(b"Bye!\n")
                break
            elif cmd == "soal":
                self.wfile.write(chals.encode("utf-8") + b"\n")
            elif cmd == "wordlist":
                self.wfile.write(b"--- wordlist.txt ---\n" + wordlist.encode("utf-8") + b"\n")
            else:
                self.wfile.write(b"Perintah tidak dikenal. Gunakan: soal | wordlist | exit\n")


class ReusableTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Lab 3: Cryptography TCP Server")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8083)
    args = parser.parse_args()

    with ReusableTCPServer((args.host, args.port), CryptoTCPHandler) as srv:
        print(f"Lab Cryptography TCP berjalan di {args.host}:{args.port} (akses via: nc <IP> {args.port})")
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            print("\nServer dihentikan.")
