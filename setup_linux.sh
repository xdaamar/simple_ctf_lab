#!/usr/bin/env bash
set -e

CYAN='\033[1;36m'
GREEN='\033[1;32m'
YELLOW='\033[1;33m'
RED='\033[1;31m'
RESET='\033[0m'

echo -e "${CYAN}"
echo " ======================================================================"
echo "  SCL ARENA — 1-CLICK SETUP & LAUNCHER (LINUX / KALI)"
echo "  Author: @xdaamar | https://github.com/xdaamar/simple_ctf_lab"
echo " ======================================================================"
echo -e "${RESET}"

if ! command -v python3 >/dev/null 2>&1; then
  echo -e "${RED}[!] python3 tidak ditemukan. Install dulu: sudo apt update && sudo apt install -y python3${RESET}"
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo -e "${YELLOW}[1/3]${RESET} Memeriksa Python 3: $(python3 --version)"
chmod +x lab_dashboard.py check_flag.py setup_linux.sh 2>/dev/null || true

echo -e "${YELLOW}[2/3]${RESET} Menyiapkan file challenge Forensics & Cryptography..."
python3 02_forensics/generate_forensics.py >/dev/null
python3 03_crypto/generate_crypto.py >/dev/null
echo -e "${GREEN}[OK]${RESET} Semua aset challenge siap!"

echo -e "${YELLOW}[3/3]${RESET} Menjalankan SCL Arena Dashboard (http://127.0.0.1:8000)..."
python3 lab_dashboard.py
