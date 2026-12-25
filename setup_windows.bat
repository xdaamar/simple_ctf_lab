@echo off
chcp 65001 >nul
title SCL Arena — Simple CTF Lab by @xdaamar
color 0B

echo.
echo  ======================================================================
echo   SCL ARENA — 1-CLICK SETUP ^& LAUNCHER (WINDOWS)
echo   Author: @xdaamar ^| https://github.com/xdaamar/simple_ctf_lab
echo  ======================================================================
echo.

where python >nul 2>nul
if %errorlevel% neq 0 (
    echo  [!] Python 3 tidak ditemukan di PATH!
    echo      Install Python 3 dari https://www.python.org/downloads/
    echo      (Pastikan centang "Add Python to PATH" saat install)
    echo.
    pause
    exit /b 1
)

echo  [1/3] Memeriksa Python 3...
python --version

echo  [2/3] Menyiapkan file challenge Forensics ^& Cryptography...
python 02_forensics\generate_forensics.py >nul
python 03_crypto\generate_crypto.py >nul
echo        [OK] Semua aset challenge siap!

echo  [3/3] Menjalankan SCL Arena Dashboard (http://127.0.0.1:8000)...
echo.
python lab_dashboard.py

echo.
pause
