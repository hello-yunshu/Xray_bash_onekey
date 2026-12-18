import json
import socketserver
from http.server import BaseHTTPRequestHandler


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps(
            {
                "peer": self.client_address[0],
                "path": self.path,
                "ua": self.headers.get("User-Agent", ""),
                "host": self.headers.get("Host", ""),
            },
            sort_keys=True,
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        open("/tmp/r159/origin-access.log", "a").write((fmt % args) + "\n")


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True


Server(("0.0.0.0", 19000), Handler).serve_forever()
