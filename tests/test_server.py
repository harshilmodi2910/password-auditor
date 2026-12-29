import json
import threading
import urllib.error
import urllib.request

import pytest

from auditor.cli import main
from auditor.server import make_server

# urllib would otherwise pick up a proxy from the environment
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


@pytest.fixture
def server():
    srv = make_server("127.0.0.1", 0)
    # the default half second poll makes every shutdown slow
    thread = threading.Thread(target=srv.serve_forever, args=(0.02,), daemon=True)
    thread.start()
    yield srv
    srv.shutdown()
    srv.server_close()
    thread.join()


def fetch(server, path, body=None, headers=None):
    """Return (status, headers, text) without raising on 4xx."""
    url = f"http://127.0.0.1:{server.server_address[1]}{path}"
    request = urllib.request.Request(url, data=body, headers=headers or {})
    try:
        response = OPENER.open(request, timeout=10)
    except urllib.error.HTTPError as err:
        response = err
    with response:
        return response.status, response.headers, response.read().decode("utf-8")


def post(server, path, data, content_type="application/json"):
    body = data if isinstance(data, bytes) else json.dumps(data).encode("utf-8")
    status, _, text = fetch(server, path, body, {"Content-Type": content_type})
    return status, text


def test_only_listens_on_this_computer(server):
    assert server.server_address[0] == "127.0.0.1"
    with pytest.raises(ValueError):
        make_server("0.0.0.0", 0)


def test_index_page_and_static_whitelist(server):
    status, headers, text = fetch(server, "/")
    assert status == 200
    assert headers["Content-Type"].startswith("text/html")
    assert headers["Cache-Control"] == "no-store"
    assert "password-auditor" in text

    assert fetch(server, "/static/app.js")[0] == 200
    assert fetch(server, "/static/style.css")[0] == 200
    for path in ["/static/../server.py", "/static/%2e%2e/server.py", "/static/index.html"]:
        assert fetch(server, path)[0] == 404


def test_favicon(server):
    status, headers, _ = fetch(server, "/static/favicon.svg")
    assert status == 200
    assert headers["Content-Type"] == "image/svg+xml"


def test_password_is_scored_but_never_repeated(server, capfd):
    password = "Kq9#Zm2$Xv7!"
    status, text = post(server, "/api/password", {"password": password})
    assert status == 200
    assert json.loads(text)["label"] == "Strong"
    assert password not in text
    assert capfd.readouterr() == ("", "")


def test_very_long_password(server):
    status, text = post(server, "/api/password", {"password": "aB3$" * 25_000})
    assert status == 200
    assert json.loads(text)["length"] == 100_000


def test_body_over_the_limit(server):
    status, _ = post(server, "/api/password", {"password": "a" * (1024 * 1024)})
    assert status == 413


def test_host_header_must_be_local(server):
    for host in ["evil.example", "127.0.0.1.evil.example", "localhost@evil.example"]:
        status, headers, _ = fetch(server, "/api/meta", headers={"Host": host})
        assert status == 403
        assert headers["Cache-Control"] == "no-store"
    for host in ["localhost", "localhost:8765", "[::1]:8765"]:
        assert fetch(server, "/api/meta", headers={"Host": host})[0] == 200


def test_post_needs_a_json_content_type(server):
    for content_type in ["text/plain", "application/x-www-form-urlencoded"]:
        status, _ = post(server, "/api/password", {"password": "x"}, content_type)
        assert status == 415


def test_malformed_input_gives_a_short_400(server):
    bad = [b"{", b"\xff", b"[]", b"{}", b'{"password": 5}', b"[" * 200_000]
    for body in bad:
        status, text = post(server, "/api/password", body)
        assert status == 400
        assert set(json.loads(text)) == {"error"}
    assert post(server, "/api/hash", {"hash": "abcd", "algorithm": 5})[0] == 400


def test_hash_ratings_and_errors(server):
    status, text = post(server, "/api/hash", {"hash": "5f4dcc3b5aa765d61d8327deb882cf99",
                                              "algorithm": None})
    assert status == 200
    assert json.loads(text)["tier"] == "broken"

    status, text = post(server, "/api/hash", {"hash": "", "algorithm": None})
    assert status == 400
    assert json.loads(text) == {"error": "the hash is empty"}


def test_meta_matches_the_package(server):
    meta = json.loads(fetch(server, "/api/meta")[2])
    assert set(meta) == {"version", "max_score", "labels", "points", "caps", "scenarios",
                         "algorithms", "class_names", "estimate_note"}
    assert len(meta["scenarios"]) == 4
    assert len(meta["labels"]) == 5
    assert meta["max_score"] == 100

    # the page sends these keys back, so the server has to accept all of them
    for algorithm in meta["algorithms"]:
        body = {"hash": "abcd", "algorithm": algorithm["key"]}
        assert post(server, "/api/hash", body)[0] == 200


def test_busy_port_is_reported(server, capsys):
    port = server.server_address[1]
    assert main(["--serve", "--no-browser", "--port", str(port)]) == 2
    out, err = capsys.readouterr()
    assert out == ""
    assert err == f"error: port {port} is already in use, try --port with a different number\n"
