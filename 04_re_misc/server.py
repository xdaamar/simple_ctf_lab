import argparse
import html
import os
import socketserver
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CHAL_DIR = os.path.join(BASE_DIR, "challenges")
FILES = ["vault_check.py", "decoder_mystery.py"]


class REHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path.split("?")[0].lstrip("/")
        if path == "":
            links = "".join(
                f'<li><a href="/{f}">{html.escape(f)}</a> '
                f'<code>wget http://&lt;IP&gt;:{self.server.server_port}/{f}</code></li>'
                for f in FILES
            )
            body = f"""<!doctype html>
<html><head><meta charset="utf-8"><title>Lab 4: Reverse Engineering</title></head>
<body style="font-family:system-ui;background:#0f172a;color:#e2e8f0;padding:30px;">
  <h1 style="color:#38bdf8;">Lab 4: Reverse Engineering & Misc Server</h1>
  <p>Download script tantangan di bawah ini untuk dianalisis di Kali Linux:</p>
  <ul>{links}</ul>
</body></html>""".encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(body)
        elif path in FILES:
            fpath = os.path.join(CHAL_DIR, path)
            if not os.path.isfile(fpath):
                self.send_error(404, "File belum dibuat. Jalankan flag_engine.py.")
                return
            with open(fpath, "rb") as f:
                data = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Disposition", f'attachment; filename="{path}"')
            self.end_headers()
            self.wfile.write(data)
        else:
            self.send_error(404, "Not Found")

    def log_message(self, format, *args):
        pass


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Lab 4: Reverse Engineering Server")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8084)
    args = parser.parse_args()

    class FastHTTPServer(ThreadingHTTPServer):
        def server_bind(self):
            socketserver.TCPServer.server_bind(self)
            host, port = self.server_address[:2]
            self.server_name = str(host)
            self.server_port = port

    srv = FastHTTPServer((args.host, args.port), REHandler)
    print(f"Lab Reverse Engineering berjalan di http://{args.host}:{args.port}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nServer dihentikan.")
