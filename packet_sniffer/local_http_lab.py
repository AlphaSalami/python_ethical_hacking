#!/usr/bin/env python3
"""Deliberately insecure, loopback-only HTTP lab. Requires Python 3.7+."""

import argparse
import html
import re
import secrets
from http.cookies import CookieError, SimpleCookie
from email import policy
from email.parser import BytesParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import AddressValueError, IPv4Address
from pathlib import Path
from threading import Lock
from urllib.parse import parse_qs, quote, urlsplit


HOST = "127.0.0.1"
UPLOAD_DIR = Path(__file__).resolve().parent / "lab_uploads"
MAX_BODY = 5 * 1024 * 1024


def safe_filename(name):
    name = name.replace("\\", "/").rsplit("/", 1)[-1]
    name = re.sub(r"[^A-Za-z0-9._-]", "_", name).lstrip(".")[:80]
    return name or "upload.bin"


class LabHTTPServer(ThreadingHTTPServer):
    def __init__(self, server_address, handler_class):
        super().__init__(server_address, handler_class)
        self.sessions = set()
        self.sessions_lock = Lock()


class LabHandler(BaseHTTPRequestHandler):
    def send_bytes(self, status, content, content_type, extra_headers=()):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        for name, value in extra_headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(content)

    def session_token(self):
        cookies = SimpleCookie()
        try:
            cookies.load(self.headers.get("Cookie", ""))
        except CookieError:
            return None
        session = cookies.get("lab_session")
        return session.value if session else None

    def logged_in(self):
        token = self.session_token()
        with self.server.sessions_lock:
            return token is not None and token in self.server.sessions

    def redirect(self, cookie):
        self.send_response(303)
        self.send_header("Location", "/")
        self.send_header("Set-Cookie", cookie)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def page(self, message="", status=200):
        files = []
        for path in sorted(UPLOAD_DIR.iterdir()):
            if path.is_file():
                name = path.name
                href = "/download?name=" + quote(name, safe="")
                files.append(f'<li><a href="{href}">{html.escape(name)}</a></li>')

        file_list = "\n".join(files) or "<li>No files yet</li>"
        notice = f'<p class="notice">{html.escape(message)}</p>' if message else ""
        if self.logged_in():
            login_section = """<section>
  <h2>Signed in as demo</h2>
  <form method="post" action="/logout"><button type="submit">Log out</button></form>
</section>"""
        else:
            login_section = """<section>
  <h2>Login</h2>
  <form method="post" action="/login">
    <label>Username <input name="username" autocomplete="username" required></label><br>
    <label>Password <input name="password" type="password" autocomplete="current-password" required></label><br>
    <button type="submit">Sign in</button>
  </form>
</section>"""
        content = f"""<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Local HTTP lab</title>
<style>
body {{ font: 16px system-ui, sans-serif; max-width: 680px; margin: 3rem auto;
       padding: 0 1rem; line-height: 1.5; background: #f6f7fb; color: #18202a; }}
section {{ background: white; padding: 1rem 1.25rem; margin: 1rem 0;
           border: 1px solid #dce1e8; border-radius: 10px; }}
input, button {{ font: inherit; padding: .45rem; margin: .25rem 0; }}
input {{ max-width: 100%; }} button {{ cursor: pointer; }}
.notice {{ padding: .7rem; background: #e6f4e9; border-radius: 6px; }}
</style>
<h1>Local HTTP lab</h1>
<p>Plain HTTP on {html.escape(self.server.server_address[0])}. Demo login: <strong>demo / demo123</strong>.
Uploads and downloads are available without signing in.</p>
{notice}
{login_section}
<section>
  <h2>Upload</h2>
  <form method="post" action="/upload" enctype="multipart/form-data">
    <input type="file" name="file" required>
    <button type="submit">Upload file</button>
  </form>
  <p>Maximum request size: 5 MiB.</p>
</section>
<section><h2>Download</h2><ul>{file_list}</ul></section>
</html>""".encode("utf-8")
        self.send_bytes(status, content, "text/html; charset=utf-8")

    def read_body(self):
        try:
            size = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return None
        if size < 0 or size > MAX_BODY:
            return None
        return self.rfile.read(size)

    def do_GET(self):
        request = urlsplit(self.path)
        if request.path == "/":
            self.page()
            return
        if request.path == "/download":
            name = parse_qs(request.query).get("name", [""])[0]
            if not name or name != safe_filename(name):
                self.page("Invalid file name", 400)
                return
            path = UPLOAD_DIR / name
            if not path.is_file():
                self.page("File not found", 404)
                return
            self.send_bytes(
                200,
                path.read_bytes(),
                "application/octet-stream",
                (("Content-Disposition", f'attachment; filename="{name}"'),),
            )
            return
        self.page("Page not found", 404)

    def do_POST(self):
        request = urlsplit(self.path)
        if request.path == "/login":
            body = self.read_body()
            if body is None:
                self.page("Invalid request size", 400)
                return
            fields = parse_qs(body.decode("utf-8", errors="replace"))
            username = fields.get("username", [""])[0]
            password = fields.get("password", [""])[0]
            if username == "demo" and password == "demo123":
                token = secrets.token_urlsafe(24)
                with self.server.sessions_lock:
                    self.server.sessions.add(token)
                self.redirect(f"lab_session={token}; HttpOnly; SameSite=Lax; Path=/")
            else:
                self.page("Login failed", 401)
            return

        if request.path == "/logout":
            token = self.session_token()
            with self.server.sessions_lock:
                self.server.sessions.discard(token)
            self.redirect("lab_session=; Max-Age=0; HttpOnly; SameSite=Lax; Path=/")
            return

        if request.path == "/upload":
            body = self.read_body()
            content_type = self.headers.get("Content-Type", "")
            if body is None or not content_type.lower().startswith("multipart/form-data;"):
                self.page("Expected a multipart upload of at most 5 MiB", 400)
                return

            header = (f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n").encode("utf-8")
            message = BytesParser(policy=policy.default).parsebytes(header + body)
            if message.is_multipart():
                for part in message.iter_parts():
                    if part.get_param("name", header="content-disposition") == "file":
                        filename = part.get_filename()
                        if filename:
                            name = safe_filename(filename)
                            data = part.get_payload(decode=True) or b""
                            (UPLOAD_DIR / name).write_bytes(data)
                            self.page(f"Uploaded {name} ({len(data)} bytes)")
                            return
            self.page("No file was selected", 400)
            return
        self.page("Page not found", 404)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default=HOST, help="IPv4 address to listen on (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    try:
        address = IPv4Address(args.host)
    except AddressValueError:
        parser.error("--host must be an IPv4 address")
    if address.is_unspecified:
        parser.error("--host must name one interface; 0.0.0.0 is not allowed")

    UPLOAD_DIR.mkdir(exist_ok=True)
    sample = UPLOAD_DIR / "sample.txt"
    if not sample.exists():
        sample.write_text("Hello from the local HTTP lab.\n", encoding="utf-8")

    with LabHTTPServer((args.host, args.port), LabHandler) as server:
        print(f"Local HTTP lab: http://{args.host}:{server.server_port}/", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
