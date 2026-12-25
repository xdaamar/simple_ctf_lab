import os
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(BASE_DIR)
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

import flag_engine

CONF_DIR = os.path.join(BASE_DIR, "server_configs")


def ask(prompt: str, valid_answers: list[str]) -> bool:
    ans = input(f"\n{prompt}\nJawaban > ").strip().lower()
    if any(v in ans for v in valid_answers):
        print("[OK] Temuan tepat!")
        return True
    print("[SALAH] Coba periksa ulang file konfigurasi di 05_hardening/server_configs/.")
    return False


def main():
    print("=" * 60)
    print(" SIMULATOR AUDIT HARDENING LINUX — SCL ARENA")
    print("=" * 60)
    print(f"Periksa 5 file konfigurasi di: {CONF_DIR}")
    print("Jawab 5 pertanyaan audit berikut untuk mendapatkan flag HRD-01.\n")

    score = 0
    if ask(
        "1. [sshd_config] Setting apa yang seharusnya diubah menjadi 'no' agar root tidak bisa login langsung lewat SSH?",
        ["permitrootlogin"],
    ):
        score += 1

    if ask(
        "2. [sudoers] Nama user mana yang memiliki hak akses berbahaya 'NOPASSWD: ALL'?",
        ["magang"],
    ):
        score += 1

    if ask(
        "3. [crontab] Nama file script mencurigakan di /tmp yang dijalankan setiap menit oleh root?",
        [".hidden_backup.sh", "hidden_backup.sh"],
    ):
        score += 1

    if ask(
        "4. [ufw_status.txt] Selain FTP (port 21), service plaintext berbahaya apa yang terbuka di port 23?",
        ["telnet", "telnetd"],
    ):
        score += 1

    if ask(
        "5. [passwd_info.txt] Nama user mencurigakan yang memiliki UID 0 (setara root)?",
        ["backdoor_svc"],
    ):
        score += 1

    print("\n" + "-" * 60)
    if score == 5:
        print("SEMPURNA! Semua 5 temuan hardening berhasil diidentifikasi!")
        print(f"Flag HRD-01: {flag_engine.get_flag('HRD-01')}")
    else:
        print(f"Skor kamu: {score}/5. Perbaiki jawaban yang masih salah untuk membuka flag.")


if __name__ == "__main__":
    main()
