"""A webhook receiver. Writes one line for each request it got.

Usage: receiver.py ADDRESS PORT FOLDER. The file FOLDER/answer holds the status to answer with.
"""
import json
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(sys.argv[3])


class Receiver(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")
        status = int((HERE / "answer").read_text())
        with open(HERE / "got.jsonl", "a", encoding="utf-8") as out:
            out.write(json.dumps({"path": self.path, "delivery": self.headers.get("X-1SEC-Delivery-ID"),
                                  "attempt": self.headers.get("X-1SEC-Attempt"), "status": status,
                                  "at": time.time(), "body": body}) + "\n")
        self.send_response(status)
        if status in (301, 302, 307):
            self.send_header("Location", "/moved")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


ThreadingHTTPServer((sys.argv[1], int(sys.argv[2])), Receiver).serve_forever()
