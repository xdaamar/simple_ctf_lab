#!/usr/bin/env python3
"""
SCL Arena — Dynamic Per-Instance Flag Engine
Generates 31 unique cryptographically random SCL{...} flags per installation
so no plaintext flags exist in the public GitHub repository and players cannot
share static flags across instances.
"""

import argparse
import base64
import hashlib
import json
import os
import secrets
import subprocess
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SESSION_FILE = os.path.join(BASE_DIR, ".scl_session.dat")
HASHES_FILE = os.path.join(BASE_DIR, ".scl_hashes.json")

# Prefix per challenge (diikuti token acak 6-8 hex saat sesi dibuat)
FLAG_SPECS = {
    "WEB-01": ("sqli_login", 4),
    "WEB-02": ("idor_rapor", 4),
    "WEB-03": ("lfi_secret", 4),
    "WEB-04": ("cookie_b64", 4),
    "WEB-05": ("robots_bak", 4),
    "WEB-06": ("sqli_union", 4),
    "WEB-07": ("cmd_inject", 4),
    "WEB-08": ("jwt_bypass", 4),
    "WEB-09": ("xss_exec", 4),
    "WEB-10": ("ssti_eval", 4),
    "WEB-11": ("ssrf_local", 4),
    "WEB-12": ("acl_bypass", 4),
    "FOR-01": ("png_meta", 4),
    "FOR-02": ("binwalk_zip", 4),
    "FOR-03": ("http_log", 4),
    "FOR-04": ("magic_png", 4),
    "FOR-05": ("pcap_http", 4),
    "FOR-06": ("usb_carve", 4),
    "CRY-01": ("b64_rot13", 4),
    "CRY-02": ("xor_1byte", 4),
    "CRY-03": ("md5_pw", 3),       # Khusus MD5 wordlist (password = md5_pw_<hex>)
    "CRY-04": ("mini_rsa", 3),
    "CRY-05": ("rsa_e3", 3),       # Pendek agar m^3 < n (512-bit)
    "CRY-06": ("fermat", 3),       # Pendek agar m < n (144-bit)
    "CRY-07": ("rho", 3),          # Pendek agar m < n (126-bit)
    "REV-01": ("serial_key", 0),   # Khusus serial key terstruktur
    "REV-02": ("rev_logic", 4),
    "HRD-01": ("linux_hrd", 4),
    "PWN-01": ("bof_admin", 4),
    "PWN-02": ("int_ovf", 4),
    "PWN-03": ("fmt_leak", 4),
}


def _sha256(text: str) -> str:
    return hashlib.sha256(text.strip().encode("utf-8")).hexdigest()


def _obfuscate(payload_bytes: bytes) -> str:
    key = secrets.token_bytes(32)
    masked = bytes(b ^ key[i % len(key)] for i, b in enumerate(payload_bytes))
    return base64.b64encode(key + masked).decode("ascii")


def _deobfuscate(encoded_str: str) -> bytes:
    raw = base64.b64decode(encoded_str.strip().encode("ascii"))
    key, masked = raw[:32], raw[32:]
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(masked))


def _generate_random_flags() -> dict[str, str]:
    flags: dict[str, str] = {}
    for cid, (prefix, nbytes) in FLAG_SPECS.items():
        if cid == "REV-01":
            # Format: SCL{serial_key_<word>_<even_year>}
            num = 1000 + secrets.randbelow(900)
            flags[cid] = f"SCL{{serial_key_scl_hebat_{num * 2}}}"
        elif cid == "CRY-03":
            pw = f"cyber_{secrets.token_hex(nbytes)}"
            flags[cid] = f"SCL{{{pw}}}"
        else:
            tok = secrets.token_hex(nbytes)
            flags[cid] = f"SCL{{{prefix}_{tok}}}"
    return flags


def _write_web_secret_flag(flag_val: str) -> None:
    target = os.path.join(BASE_DIR, "01_web_exploitation", "secret_flag.txt")
    with open(target, "w", encoding="utf-8") as f:
        f.write(f"[CONFIDENTIAL - HANYA UNTUK ADMIN]\nFlag WEB-03: {flag_val}\n")


def regenerate_assets() -> None:
    flags = load_flags()
    _write_web_secret_flag(flags["WEB-03"])
    generators = [
        os.path.join(BASE_DIR, "02_forensics", "generate_forensics.py"),
        os.path.join(BASE_DIR, "03_crypto", "generate_crypto.py"),
        os.path.join(BASE_DIR, "04_re_misc", "generate_re.py"),
    ]
    for gen in generators:
        if os.path.isfile(gen):
            subprocess.run([sys.executable, gen], cwd=BASE_DIR, check=True, stdout=subprocess.DEVNULL)


def ensure_session(force_regen: bool = False) -> dict[str, str]:
    if not force_regen and os.path.isfile(SESSION_FILE) and os.path.isfile(HASHES_FILE):
        flags = load_flags()
        # Pastikan file aset dinamis juga sudah ada
        required_assets = [
            os.path.join(BASE_DIR, "01_web_exploitation", "secret_flag.txt"),
            os.path.join(BASE_DIR, "02_forensics", "challenges", "banner_scl.png"),
            os.path.join(BASE_DIR, "03_crypto", "challenges.txt"),
            os.path.join(BASE_DIR, "04_re_misc", "challenges", "vault_check.py"),
        ]
        if all(os.path.isfile(p) for p in required_assets):
            return flags
        regenerate_assets()
        return flags

    flags = _generate_random_flags()
    raw_json = json.dumps(flags).encode("utf-8")
    with open(SESSION_FILE, "w", encoding="utf-8") as f:
        f.write(_obfuscate(raw_json))

    hashes = {cid: _sha256(val) for cid, val in flags.items()}
    with open(HASHES_FILE, "w", encoding="utf-8") as f:
        json.dump(hashes, f, indent=2)

    regenerate_assets()
    return flags


def load_flags() -> dict[str, str]:
    if not os.path.isfile(SESSION_FILE):
        return ensure_session()
    with open(SESSION_FILE, "r", encoding="utf-8") as f:
        data = _deobfuscate(f.read())
    return json.loads(data.decode("utf-8"))


def get_flag(cid: str) -> str:
    return load_flags()[cid]


def get_hashes() -> dict[str, str]:
    if not os.path.isfile(HASHES_FILE):
        ensure_session()
    with open(HASHES_FILE, "r", encoding="utf-8") as f:
        return json.load(f)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SCL Arena Dynamic Flag Engine")
    parser.add_argument("--regen", action="store_true", help="Acak ulang seluruh 31 flag dan regenerasi aset lab")
    args = parser.parse_args()
    ensure_session(force_regen=args.regen)
    mode = "diacak ulang" if args.regen else "siap"
    print(f"[OK] Dynamic Flag Engine {mode} (31 flag unik lokal berhasil dibuat).")
