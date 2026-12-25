import base64
import io
import os
import struct
import sys
import zipfile
import zlib

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(BASE_DIR)
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

import flag_engine

OUT_DIR = os.path.join(BASE_DIR, "challenges")
os.makedirs(OUT_DIR, exist_ok=True)


def make_chunk(chunk_type: bytes, data: bytes) -> bytes:
    chunk = chunk_type + data
    return struct.pack(">I", len(data)) + chunk + struct.pack(">I", zlib.crc32(chunk) & 0xFFFFFFFF)


def create_minimal_png(width=64, height=64, rgb=(30, 144, 255), text_comment=None) -> bytes:
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    raw_row = b"\x00" + bytes(rgb) * width
    idat = zlib.compress(raw_row * height)
    parts = [
        b"\x89PNG\r\n\x1a\n",
        make_chunk(b"IHDR", ihdr),
    ]
    if text_comment:
        parts.append(make_chunk(b"tEXt", text_comment))
    parts.append(make_chunk(b"IDAT", idat))
    parts.append(make_chunk(b"IEND", b""))
    return b"".join(parts)


def main():
    f1 = flag_engine.get_flag("FOR-01")
    f2 = flag_engine.get_flag("FOR-02")
    f3 = flag_engine.get_flag("FOR-03")
    f4 = flag_engine.get_flag("FOR-04")
    f5 = flag_engine.get_flag("FOR-05")
    f6 = flag_engine.get_flag("FOR-06")

    # FOR-01: PNG dengan tEXt metadata chunk
    png1 = create_minimal_png(
        text_comment=f"Author\x00SCL Arena Lab | Flag: {f1}".encode("utf-8")
    )
    with open(os.path.join(OUT_DIR, "banner_scl.png"), "wb") as f:
        f.write(png1)

    # FOR-02: PNG + appended ZIP (file carving)
    png2 = create_minimal_png(rgb=(220, 50, 50))
    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("rahasia.txt", f"Kerja bagus! Flag FOR-02: {f2}\n")
    with open(os.path.join(OUT_DIR, "bukti_foto.png"), "wb") as f:
        f.write(png2 + zip_buf.getvalue())

    # FOR-03: HTTP plaintext traffic log
    encoded_flag = base64.b64encode(f"user=admin_ops&token={f3}".encode("utf-8")).decode()
    log_lines = [
        '192.168.1.10 - - [20/Dec/2026:09:01:12 +0700] "GET /index.html HTTP/1.1" 200 1024 "-" "Mozilla/5.0"',
        '192.168.1.15 - - [20/Dec/2026:09:01:45 +0700] "GET /assets/logo.png HTTP/1.1" 200 4096 "-" "Mozilla/5.0"',
        '192.168.1.22 - - [20/Dec/2026:09:02:03 +0700] "POST /api/login HTTP/1.1" 401 312 "-" "curl/8.4.0"',
        f'192.168.1.22 - - [20/Dec/2026:09:02:19 +0700] "GET /api/backup?payload={encoded_flag} HTTP/1.1" 200 512 "-" "python-requests/2.31"',
        '192.168.1.10 - - [20/Dec/2026:09:03:00 +0700] "GET /logout HTTP/1.1" 302 0 "-" "Mozilla/5.0"',
    ]
    with open(os.path.join(OUT_DIR, "auth_traffic.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(log_lines) + "\n")

    # FOR-04: Corrupted PNG Magic Bytes (header rusak)
    png4 = create_minimal_png(
        rgb=(46, 204, 113),
        text_comment=f"Flag\x00{f4}".encode("utf-8"),
    )
    broken_png4 = b"XXXX" + png4[4:]
    with open(os.path.join(OUT_DIR, "broken_logo.png"), "wb") as f:
        f.write(broken_png4)

    # FOR-05: Valid PCAP file berisi HTTP plaintext packet
    http_payload = (
        f"GET /secret_panel?flag={f5} HTTP/1.1\r\n"
        "Host: portal-scl.local\r\nUser-Agent: curl/8.4.0\r\n\r\n"
    ).encode("utf-8")
    tcp_hdr = struct.pack(">HHIIHHHH", 54321, 80, 1, 0, 0x5018, 65535, 0, 0)
    ip_total_len = 20 + len(tcp_hdr) + len(http_payload)
    ip_hdr = struct.pack(
        ">BBHHHBBH4s4s",
        0x45, 0, ip_total_len, 1, 0, 64, 6, 0,
        bytes([192, 168, 56, 101]), bytes([192, 168, 56, 1]),
    )
    eth_hdr = struct.pack(">6s6sH", b"\xaa\xbb\xcc\xdd\xee\x01", b"\xaa\xbb\xcc\xdd\xee\x02", 0x0800)
    frame = eth_hdr + ip_hdr + tcp_hdr + http_payload
    pcap_global = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    pcap_pkt = struct.pack("<IIII", 1700000000, 0, len(frame), len(frame))
    with open(os.path.join(OUT_DIR, "capture_scl.pcap"), "wb") as f:
        f.write(pcap_global + pcap_pkt + frame)

    # FOR-06: Raw USB/Disk image dengan PNG tersembunyi di tengah-tengah (carving)
    png6 = create_minimal_png(
        rgb=(241, 196, 15),
        text_comment=f"Secret\x00{f6}".encode("utf-8"),
    )
    raw_disk = (b"\x00" * 512) + b"SCL_DISK_HEADER_FAT32" + (b"\xff" * 256) + png6 + (b"\x00" * 512)
    with open(os.path.join(OUT_DIR, "usb_image.raw"), "wb") as f:
        f.write(raw_disk)

    print("Berhasil membuat 6 file tantangan forensik di:", OUT_DIR)


if __name__ == "__main__":
    main()
