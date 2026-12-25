# Modul 2: Digital Forensics (SCL Arena — Format Flag: SCL{...})

Semua file soal sudah tersedia di folder `02_forensics/challenges/`.

## Daftar Tantangan
1. **FOR-01 (100 pts) — Metadata Gambar (`banner_scl.png`)**:  
   Ada pesan tersembunyi di dalam metadata/chunk file PNG ini.  
   *Tools yang bisa dipakai:* `strings`, `exiftool`, atau script Python untuk membaca teks di dalam file biner.
2. **FOR-02 (150 pts) — File Tersembunyi (`bukti_foto.png`)**:  
   File gambar ini ukurannya mencurigakan karena ada arsip ZIP yang ditempelkan di belakangnya (*file carving*).  
   *Tools yang bisa dipakai:* `binwalk -e`, `foremost`, atau cari signature ZIP (`PK\x03\x04`) pakai Python lalu ekstrak!
3. **FOR-03 (150 pts) — Analisis Log HTTP (`auth_traffic.log`)**:  
   Seorang penyerang terekam mengirim payload atau kredensial melalui trafik HTTP plaintext. Temukan flag yang bocor di dalam log tersebut!
4. **FOR-04 (150 pts) — Magic Bytes PNG Rusak (`broken_logo.png`)**:  
   Header file PNG (`89 50 4E 47`) rusak/diubah menjadi `XXXX`. Perbaiki magic bytes-nya atau periksa isi chunk/strings-nya!
5. **FOR-05 (150 pts) — Analisis PCAP (`capture_scl.pcap`)**:  
   Buka file `.pcap` menggunakan `wireshark`, `tshark`, atau `strings` untuk menemukan request HTTP plaintext yang membocorkan flag.
6. **FOR-06 (200 pts) — Disk Image Carving (`usb_image.raw`)**:  
   Ekstrak gambar PNG yang tersembunyi di dalam raw disk image menggunakan `binwalk -e` atau `foremost`.
