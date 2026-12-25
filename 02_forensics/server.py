import argparse
import html
import os
import socketserver
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CHAL_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "challenges")
FILES = [
    "banner_scl.png",
    "bukti_foto.png",
    "auth_traffic.log",
    "broken_logo.png",
    "capture_scl.pcap",
    "usb_image.raw",
]


class ForensicsHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path.split("?")[0].lstrip("/")
        if path == "":
            links = "".join(
                f'<li><a href="/{f}">{html.escape(f)}</a> '
                f'<code>wget http://&lt;IP&gt;:{self.server.server_port}/{f}</code></li>'
                for f in FILES
            )
            body = f"""<!doctype html>
<html><head><meta charset="utf-8"><title>Lab 2: Digital Forensics</title></head>
<body style="font-family:system-ui;background:#0f172a;color:#e2e8f0;padding:30px;">
  <h1 style="color:#38bdf8;">Lab 2: Digital Forensics Artifact Server</h1>
  <p>Download file bukti di bawah ini (atau pakai <code>wget</code> / <code>curl</code> dari Kali Linux):</p>
  <ul>{links}</ul>
</body></html>""".encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(body)
        elif path in FILES:
            fpath = os.path.join(CHAL_DIR, path)
            if not os.path.isfile(fpath):
                self.send_error(404, "File belum dibuat. Jalankan generate_forensics.py.")
                return
            with open(fpath, "rb") as f:
                data = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Disposition", f'attachment; filename="{path}"')
            self.end_headers()
            self.wfile.write(data)
        else:
            self.send_error(404, "Not Found")

    def log_message(self, format, *args):
        pass


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Lab 2: Digital Forensics Server")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8082)
    args = parser.parse_args()

    class FastHTTPServer(ThreadingHTTPServer):
        def server_bind(self):
            socketserver.TCPServer.server_bind(self)
            host, port = self.server_address[:2]
            self.server_name = str(host)
            self.server_port = port

    srv = FastHTTPServer((args.host, args.port), ForensicsHandler)
    print(f"Lab Forensics berjalan di http://{args.host}:{args.port}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nServer dihentikan.")
