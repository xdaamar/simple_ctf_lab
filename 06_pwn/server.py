import argparse
import ctypes
import os
import re
import socketserver
import sys

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

import flag_engine

FLAG_PWN01 = flag_engine.get_flag("PWN-01")
FLAG_PWN02 = flag_engine.get_flag("PWN-02")
FLAG_PWN03 = flag_engine.get_flag("PWN-03")


class PwnTCPHandler(socketserver.StreamRequestHandler):
    def send_line(self, text: str = ""):
        self.wfile.write((text + "\n").encode("utf-8"))
        self.wfile.flush()

    def read_line(self, prompt: str) -> str:
        self.wfile.write(prompt.encode("utf-8"))
        self.wfile.flush()
        raw = self.rfile.readline()
        if not raw:
            raise EOFError
        return raw.decode("latin-1", errors="replace").rstrip("\r\n")

    def handle_pwn01(self):
        self.send_line("\n--- PWN-01: Buffer Overflow (buf[16] + int is_admin) ---")
        inp = self.read_line("Masukkan nama user: ")
        raw = inp.encode("latin-1")
        if len(raw) > 16:
            overwritten = raw[16:20]
            hex_val = "0x" + overwritten[::-1].hex()
            self.send_line(f"[DEBUG] Stack overflow! is_admin tertimpa -> {hex_val}")
            self.send_line(f"AKSES ADMIN DITERIMA! Flag: {FLAG_PWN01}")
        else:
            self.send_line(f"Halo {inp}, is_admin masih 0 (panjang input {len(raw)}/16 byte).")

    def handle_pwn02(self):
        self.send_line("\n--- PWN-02: Integer Overflow (Signed 32-bit) ---")
        saldo = 1000
        harga_flag = 1000000
        self.send_line(f"Saldo kamu: {saldo} | Harga 1 Flag: {harga_flag}")
        raw = self.read_line("Mau beli berapa flag? ").strip()
        try:
            qty = int(raw)
        except ValueError:
            self.send_line("Input harus berupa angka!")
            return
        if qty == 0:
            self.send_line("Minimal beli 1 flag (atau cari celahnya!).")
            return
        total = ctypes.c_int32(qty * harga_flag).value
        if total <= saldo:
            sisa = ctypes.c_int32(saldo - total).value
            self.send_line(f"Pembelian berhasil! Total={total}, Sisa saldo={sisa}")
            self.send_line(f"Flag: {FLAG_PWN02}")
        else:
            self.send_line(f"Saldo tidak cukup! Total harga: {total}")

    def handle_pwn03(self):
        self.send_line("\n--- PWN-03: Format String Leak ---")
        inp = self.read_line("Masukkan pesan log: ")
        if "%s" in inp or re.search(r"%\d+\$s", inp):
            self.send_line(f"[STACK LEAK] 0x7ffd1a20 -> {FLAG_PWN03}")
        elif "%p" in inp or "%x" in inp:
            chunks = [FLAG_PWN03[i:i + 4].encode().hex() for i in range(0, len(FLAG_PWN03), 4)]
            leaked = ".".join(f"0x{c}" for c in chunks)
            self.send_line(f"[STACK HEX] 0x00007fff.{leaked}")
        else:
            self.send_line(f"Log tercatat: {inp} (coba format specifier seperti %p, %x, atau %s)")

    def handle(self):
        self.send_line("=== LAB 6: BINARY EXPLOITATION / PWN (TCP SERVICE) ===")
        self.send_line("Pilih tantangan: [1] PWN-01 (BOF) | [2] PWN-02 (Int Overflow) | [3] PWN-03 (Format String) | [0] Keluar")
        while True:
            try:
                choice = self.read_line("\npwn> ").strip()
            except EOFError:
                break
            if choice in ("0", "exit", "quit", "q"):
                self.send_line("Bye!")
                break
            elif choice == "1":
                self.handle_pwn01()
            elif choice == "2":
                self.handle_pwn02()
            elif choice == "3":
                self.handle_pwn03()
            else:
                self.send_line("Pilihan tidak dikenal. Ketik 1, 2, 3, atau 0.")


class ReusableTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Lab 6: PWN TCP Server")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8086)
    args = parser.parse_args()

    with ReusableTCPServer((args.host, args.port), PwnTCPHandler) as srv:
        print(f"Lab PWN TCP berjalan di {args.host}:{args.port} (akses via: nc <IP> {args.port})")
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            print("\nServer dihentikan.")
