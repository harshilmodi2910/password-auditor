"""Local web UI, started with:  python -m auditor --serve

Standard library only, and only meant for the computer it runs on. Nothing in
here prints or logs, because the requests carry passwords.
"""

import json
import re
import socket
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import __version__, strength
from .hash_check import ALGORITHMS, check_hash
from .report import CLASS_NAMES, ESTIMATE_NOTE
from .strength import check_password, load_wordlist

LOCAL_ADDRESS = "127.0.0.1"
MAX_BODY = 1024 * 1024
# How much of a refused body to read and throw away, see _discard_body.
MAX_DISCARD = 16 * MAX_BODY

STATIC_DIR = Path(__file__).parent / "static"

# The only files that can be served. Paths from the request never reach the disk.
STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/static/style.css": ("style.css", "text/css; charset=utf-8"),
    "/static/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/static/favicon.svg": ("favicon.svg", "image/svg+xml"),
}

SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
}

_LOCAL_HOST = re.compile(r"(localhost|127\.0\.0\.1|\[::1\])(:[0-9]{1,5})?", re.IGNORECASE)

# strength.py has no constant for this: lowercase, uppercase, digits, and one
# slot shared by symbols and non-ASCII.
VARIETY_SLOTS = 4


class BadRequest(Exception):
    """The message is sent to the client, so it must never contain the input."""

    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.message = message


def build_meta():
    """Everything the page needs to know, so it has no numbers of its own."""
    variety_points = strength.VARIETY_POINTS_PER_CLASS * VARIETY_SLOTS
    max_score = (strength.LENGTH_MAX_POINTS + variety_points
                 + strength.PATTERN_MAX_POINTS + strength.DISTINCT_MAX_POINTS)
    return {
        "version": __version__,
        "max_score": max_score,
        "labels": [{"floor": floor, "label": label} for floor, label in strength.LABELS],
        "points": {
            "length": {"max": strength.LENGTH_MAX_POINTS, "full_at": strength.LENGTH_FULL_AT},
            "variety": {"max": variety_points, "per_class": strength.VARIETY_POINTS_PER_CLASS},
            "patterns": {"max": strength.PATTERN_MAX_POINTS, "penalty": strength.PATTERN_PENALTY},
            "distinct": {"max": strength.DISTINCT_MAX_POINTS, "full_at": strength.DISTINCT_FULL_AT},
        },
        "caps": [
            {"applies_to": "In the common password list", "max": strength.COMMON_PASSWORD_CAP},
            {"applies_to": "Under 6 characters", "max": strength.UNDER_6_CAP},
            {"applies_to": "Under 8 characters", "max": strength.UNDER_8_CAP},
        ],
        "scenarios": [
            {"key": key, "name": name, "rate": rate_text}
            for key, name, _, rate_text in strength.GUESS_SCENARIOS
        ],
        "algorithms": [
            {"key": a.key, "name": a.name, "tier": a.tier} for a in ALGORITHMS.values()
        ],
        "class_names": CLASS_NAMES,
        "estimate_note": ESTIMATE_NOTE,
    }


class Handler(BaseHTTPRequestHandler):
    # Browsers open spare connections and leave them idle. Without a timeout
    # each one would hold a thread for as long as the browser runs.
    timeout = 10

    def log_message(self, format, *args):
        pass

    def end_headers(self):
        # here rather than in _send so that no response can miss them
        for name, value in SECURITY_HEADERS.items():
            self.send_header(name, value)
        super().end_headers()

    def send_error(self, code, message=None, explain=None):
        # the inherited version quotes the request back in an HTML page
        self._send_json(code, {"error": HTTPStatus(code).phrase})

    def parse_request(self):
        # Checked here so it covers every method. A page on another domain that
        # points its DNS at 127.0.0.1 still sends its own name as the Host.
        if not super().parse_request():
            return False
        hosts = self.headers.get_all("Host", [])
        if len(hosts) == 1 and _LOCAL_HOST.fullmatch(hosts[0].strip()):
            return True
        self._discard_body()
        self._send_json(403, {"error": "this server only answers to localhost"})
        return False

    def do_GET(self):
        path = self.path.split("?")[0]
        if path in STATIC_FILES:
            filename, content_type = STATIC_FILES[path]
            self._send(200, content_type, self.server.static[filename])
        elif path == "/api/meta":
            self._send_json(200, build_meta())
        else:
            self._send_json(404, {"error": "not found"})

    def do_POST(self):
        routes = {"/api/password": self._password, "/api/hash": self._hash}
        try:
            route = routes.get(self.path)
            if route is None:
                self._discard_body()
                raise BadRequest(404, "not found")
            status, reply = 200, route(self._read_json())
        except BadRequest as err:
            status, reply = err.status, {"error": err.message}
        except OSError:
            # the browser went away or stopped sending, so there is no one to answer
            raise
        except Exception:
            status, reply = 500, {"error": "something went wrong in the server"}
        self._send_json(status, reply)

    def _password(self, data):
        password = data.get("password")
        if not isinstance(password, str):
            raise BadRequest(400, "password must be a string")
        return check_password(password, self.server.words).to_dict()

    def _hash(self, data):
        text = data.get("hash")
        algorithm = data.get("algorithm")
        if not isinstance(text, str):
            raise BadRequest(400, "hash must be a string")
        if algorithm is not None and not isinstance(algorithm, str):
            raise BadRequest(400, "algorithm must be a string or null")
        try:
            return check_hash(text, algorithm).to_dict()
        except ValueError as err:
            raise BadRequest(400, str(err)) from None

    def _content_length(self):
        """The declared body size, or None if it is missing or not a number."""
        raw = self.headers.get("Content-Length", "")
        # int() alone would also take things like "+5" and "1_0"
        if re.fullmatch(r"[0-9]{1,18}", raw):
            return int(raw)
        return None

    def _discard_body(self):
        # Closing a socket with unread data makes Windows reset the connection,
        # and then the client sees that instead of the error.
        left = min(self._content_length() or 0, MAX_DISCARD)
        while left > 0:
            chunk = self.rfile.read(min(left, 65536))
            if not chunk:
                break
            left -= len(chunk)

    def _read_json(self):
        if self.headers.get_content_type() != "application/json":
            self._discard_body()
            raise BadRequest(415, "Content-Type must be application/json")
        length = self._content_length()
        if length is None:
            raise BadRequest(400, "a valid Content-Length is required")
        if length > MAX_BODY:
            self._discard_body()
            raise BadRequest(413, "the request is over the 1 MiB limit")
        try:
            data = json.loads(self.rfile.read(length))
        except (ValueError, RecursionError):
            raise BadRequest(400, "the body is not valid JSON") from None
        if not isinstance(data, dict):
            raise BadRequest(400, "the body must be a JSON object")
        return data

    def _send_json(self, status, data):
        self._send(status, "application/json", json.dumps(data).encode("ascii"))

    def _send(self, status, content_type, body):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)


class Server(ThreadingHTTPServer):
    # On Windows SO_REUSEADDR lets two programs share a port, so a busy port
    # would go unnoticed. Exclusive use also stops another program from taking
    # over the port later. Elsewhere reuse only skips the wait after a restart.
    allow_reuse_address = not hasattr(socket, "SO_EXCLUSIVEADDRUSE")

    def __init__(self, address, words, static):
        self.words = words
        self.static = static
        super().__init__(address, Handler)

    def server_bind(self):
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def handle_error(self, request, client_address):
        # The inherited version prints a traceback. The page cancels requests
        # while you type, so dropped connections are normal here.
        pass


def make_server(host, port, wordlist_path=None):
    """Return a server that is listening but not yet answering.

    Port 0 picks a free one. Raises OSError if the wordlist can't be read or
    the port can't be used.
    """
    if host != LOCAL_ADDRESS:
        raise ValueError(f"the web UI only runs on {LOCAL_ADDRESS}")
    words = load_wordlist(wordlist_path)
    static = {name: (STATIC_DIR / name).read_text(encoding="utf-8").encode("utf-8")
              for name, _ in STATIC_FILES.values()}
    return Server((host, port), words, static)
