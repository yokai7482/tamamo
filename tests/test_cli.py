"""The curl-like command line (tamamo/__main__.py): main([...]) against loopback servers."""
from __future__ import annotations

import io
import json
import socket
import subprocess
import sys
import threading
from pathlib import Path

import pytest

import tamamo
from tamamo.__main__ import main

from httpbin_local import HTTPBin
from test_okhttp import H1Server


@pytest.fixture(scope="module")
def httpbin():
    try:
        tamamo.Session(timeout=5).close()
    except tamamo.TLSClientError as exc:
        pytest.skip(f"native library unavailable: {exc}")
    server = HTTPBin()
    yield server
    server.close()


def run(capsysbinary, *argv: str) -> tuple[int, bytes, str]:
    code = main(["-m", "10", *argv])  # a hung test fails instead of waiting for curl's no-limit default
    out, err = capsysbinary.readouterr()
    return code, out, err.decode("utf-8", "replace")


def echo(capsysbinary, *argv: str) -> dict:
    code, out, err = run(capsysbinary, *argv)
    assert code == 0, err
    return json.loads(out)


def test_get_body_to_stdout(httpbin, capsysbinary):
    body = echo(capsysbinary, httpbin.url + "/get?x=1")
    assert body["args"] == {"x": "1"}
    assert "Chrome/" in body["headers"]["User-Agent"]  # the default profile, not curl's
    code, out, _ = run(capsysbinary, httpbin.url + "/bytes/200000")  # streamed, every byte
    assert code == 0 and len(out) == 200000
    assert echo(capsysbinary, "-p", "firefox_162", httpbin.url + "/get")["headers"]["User-Agent"].count("Firefox/")


def test_include_and_head(httpbin, capsysbinary):
    code, out, _ = run(capsysbinary, "-i", httpbin.url + "/get")
    head, _, body = out.partition(b"\r\n\r\n")
    assert code == 0 and head.startswith(b"HTTP/1.1 200 OK\r\n") and b"Content-Type: application/json" in head
    assert json.loads(body)["method"] == "GET"
    code, out, _ = run(capsysbinary, "-I", httpbin.url + "/get")
    assert code == 0 and out.startswith(b"HTTP/1.1 200 OK\r\n") and out.endswith(b"\r\n\r\n") and b"{" not in out


def test_post_data(httpbin, capsysbinary, tmp_path, monkeypatch):
    body = echo(capsysbinary, "-X", "POST", "-d", "a=1", "-d", "b=2", httpbin.url + "/anything")
    assert body["method"] == "POST" and body["form"] == {"a": "1", "b": "2"}
    assert body["headers"]["Content-Type"] == "application/x-www-form-urlencoded"
    lines = tmp_path / "lines.txt"
    lines.write_bytes(b"x=1\r\n&y=2\n")
    plain = ("-H", "Content-Type: text/plain")  # the echo server shows the raw body then
    assert echo(capsysbinary, *plain, "-d", f"@{lines}", httpbin.url + "/anything")["data"] == "x=1&y=2"  # no CR/LF
    assert echo(capsysbinary, *plain, "--data-binary", f"@{lines}", httpbin.url + "/anything")["data"] == "x=1\r\n&y=2\n"
    assert echo(capsysbinary, *plain, "--data-raw", "@a", httpbin.url + "/anything")["data"] == "@a"
    assert echo(capsysbinary, *plain, "--data-urlencode", "q=a b&c", httpbin.url + "/anything")["data"] == "q=a%20b%26c"
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"from=stdin")))
    assert echo(capsysbinary, "-d", "@-", httpbin.url + "/anything")["form"] == {"from": "stdin"}
    body = echo(capsysbinary, "-G", "-d", "q=1", "-d", "r=2", httpbin.url + "/anything?p=0")
    assert body["method"] == "GET" and body["args"] == {"p": "0", "q": "1", "r": "2"}
    code, _, err = run(capsysbinary, "-d", "@" + str(tmp_path / "missing"), httpbin.url + "/anything")
    assert code == 26 and "tamamo: (26)" in err


def test_json(httpbin, capsysbinary):
    body = echo(capsysbinary, "--json", '{"k": 1}', httpbin.url + "/anything")
    assert body["method"] == "POST" and body["json"] == {"k": 1}
    assert body["headers"]["Content-Type"] == "application/json" and body["headers"]["Accept"] == "application/json"
    # -H wins over the --json defaults, as in curl
    body = echo(capsysbinary, "--json", "[1]", "-H", "Accept: text/plain", httpbin.url + "/anything")
    assert body["headers"]["Accept"] == "text/plain" and body["json"] == [1]


def test_form_with_file(httpbin, capsysbinary, tmp_path):
    upload = tmp_path / "note.txt"
    upload.write_text("hello file")
    body = echo(capsysbinary, "-F", "field=value", "-F", f"up=@{upload};type=text/plain", "-F", f"inline=<{upload}",
                "--form-string", "raw=@not-a-file", httpbin.url + "/anything")
    assert body["method"] == "POST" and body["headers"]["Content-Type"].startswith("multipart/form-data; boundary=")
    assert body["files"] == {"up": "hello file"}
    assert body["form"] == {"field": "value", "inline": "hello file", "raw": "@not-a-file"}


def test_header_override(httpbin, capsysbinary):
    code, out, err = run(capsysbinary, "-v", "-H", "User-Agent: cli-test", "-H", "Accept-Language:", "-H", "X-Empty;",
                         "-A", "loses-to-H", "-e", "http://ref.test/", httpbin.url + "/headers")
    headers = json.loads(out)["headers"]
    assert code == 0 and headers["User-Agent"] == "cli-test" and headers["X-Empty"] == ""
    assert "Accept-Language" not in headers and headers["Referer"] == "http://ref.test/"
    sent = [line[2:].split(":", 1)[0] for line in err.splitlines() if line.startswith("> ") and ":" in line]
    # the override keeps the profile's slot: before Accept, as Chrome sends User-Agent
    assert sent.index("User-Agent") < sent.index("Accept") and "Accept-Language" not in sent and "X-Empty" in sent
    assert "> User-Agent: cli-test" in err
    auth = echo(capsysbinary, "-u", "user:pa:ss", httpbin.url + "/headers")["headers"]["Authorization"]
    assert auth == "Basic dXNlcjpwYTpzcw=="


def test_redirects(httpbin, capsysbinary):
    code, out, _ = run(capsysbinary, "-i", "-w", "%{http_code} %{redirect_url}", httpbin.url + "/redirect/2")
    assert code == 0 and out.startswith(b"HTTP/1.1 302 Found\r\n")  # not followed without -L, as curl
    assert out.endswith(f"302 {httpbin.url}/redirect/1".encode())
    code, out, _ = run(capsysbinary, "-L", "-w", "\\n%{http_code} %{num_redirects} %{url_effective}",
                       httpbin.url + "/redirect/2")
    body, _, tail = out.rpartition(b"\n")
    assert code == 0 and json.loads(body)["url"].endswith("/get") and tail == f"200 2 {httpbin.url}/get".encode()
    code, out, _ = run(capsysbinary, "-L", "-i", httpbin.url + "/redirect/1")
    assert out.count(b"HTTP/1.1 ") == 2  # every hop's headers, as curl -i -L
    code, _, err = run(capsysbinary, "-L", "--max-redirs", "1", httpbin.url + "/redirect/2")
    assert code == 47 and "tamamo: (47) Maximum (1) redirects followed" in err


def test_output_files(httpbin, capsysbinary, tmp_path, monkeypatch):
    target = tmp_path / "out.json"
    code, out, _ = run(capsysbinary, "-o", str(target), "-D", str(tmp_path / "head.txt"), httpbin.url + "/json")
    assert code == 0 and out == b"" and json.loads(target.read_bytes())
    assert (tmp_path / "head.txt").read_bytes().startswith(b"HTTP/1.1 200 OK\r\n")
    monkeypatch.chdir(tmp_path)
    code, out, _ = run(capsysbinary, "-O", httpbin.url + "/bytes/64")
    assert code == 0 and out == b"" and len((tmp_path / "64").read_bytes()) == 64
    code, _, err = run(capsysbinary, "-O", httpbin.url + "/")
    assert code == 23 and "tamamo: (23)" in err


def test_fail(httpbin, capsysbinary, tmp_path):
    code, out, err = run(capsysbinary, "-f", "-o", str(tmp_path / "never"), httpbin.url + "/status/404")
    assert code == 22 and out == b"" and "tamamo: (22) The requested URL returned error: 404" in err
    assert not (tmp_path / "never").exists()
    code, _, err = run(capsysbinary, "-sf", httpbin.url + "/status/500")
    assert code == 22 and "tamamo:" not in err
    code, _, err = run(capsysbinary, "-sSf", "-w", "%{http_code}", httpbin.url + "/status/500")
    assert code == 22 and "tamamo: (22)" in err
    assert run(capsysbinary, httpbin.url + "/status/404")[0] == 0  # no -f: a 404 is a transfer that worked
    code, out, _ = run(capsysbinary, "--fail-with-body", "-w", "%{http_code}", httpbin.url + "/status/418")
    assert code == 22 and out == b"418"


def test_connect_refused_and_timeout(httpbin, capsysbinary):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    code, out, err = run(capsysbinary, "-w", "%{http_code}", f"http://127.0.0.1:{port}/")
    assert code == 7 and out == b"000" and "tamamo: (7) " in err
    code, _, err = run(capsysbinary, "-m", "0.5", httpbin.url + "/delay/3")
    assert code == 28 and "tamamo: (28) " in err
    code, _, err = run(capsysbinary, "-s", f"http://127.0.0.1:{port}/")
    assert code == 7 and "tamamo:" not in err


def test_verbose_and_write_out(httpbin, capsysbinary):
    code, out, err = run(capsysbinary, "-v", "-o", "-", "-w",
                         "\\n%{http_code}|%{http_version}|%{remote_ip}|%{size_download}|%{content_type}|%{profile}",
                         httpbin.url + "/get?v=1")
    body, _, tail = out.rpartition(b"\n")
    fields = tail.decode().split("|")
    assert code == 0 and fields[:3] == ["200", "1.1", "127.0.0.1"] and int(fields[3]) == len(body)
    assert fields[4:] == ["application/json", tamamo.Profiles.LATEST_CHROME]
    assert "> GET /get?v=1 HTTP/1.1" in err and f"> Host: 127.0.0.1:{httpbin.port}" in err
    assert "> User-Agent: Mozilla/5.0" in err and "< HTTP/1.1 200 OK" in err


def test_verbose_tls(capsysbinary):
    server = H1Server()
    try:
        code, out, err = run(capsysbinary, "-vk", f"https://127.0.0.1:{server.port}/x")
        assert code == 0 and "* TLS 1.3, cipher " in err and "ALPN http/1.1" in err and "* JA4 t13" in err
        code, _, err = run(capsysbinary, f"https://127.0.0.1:{server.port}/x")
        assert code == 60 and "certificate" in err  # verification failed: curl's 60, not 35
    finally:
        server.close()


def test_cookies(httpbin, capsysbinary, tmp_path):
    assert echo(capsysbinary, "-b", "a=1; b=2", httpbin.url + "/cookies")["cookies"] == {"a": "1", "b": "2"}
    jar = tmp_path / "jar.txt"
    code, _, _ = run(capsysbinary, "-L", "-b", str(jar), "-c", str(jar), httpbin.url + "/cookies/set?k=v")
    assert code == 0 and "\tk\tv" in jar.read_text()  # Netscape format; -b of a missing file is no error
    assert echo(capsysbinary, "-b", str(jar), httpbin.url + "/cookies")["cookies"] == {"k": "v"}


def test_resolve(httpbin, capsysbinary):
    body = echo(capsysbinary, "--resolve", f"cli.test:{httpbin.port}:127.0.0.1", f"http://cli.test:{httpbin.port}/headers")
    assert body["headers"]["Host"] == f"cli.test:{httpbin.port}"
    code, _, err = run(capsysbinary, "--resolve", "cli.test:127.0.0.1", "http://cli.test/")
    assert code == 2 and "HOST:PORT:ADDRESS" in err


def test_list_profiles_and_describe(capsys):
    assert main(["--list-profiles"]) == 0
    names = capsys.readouterr().out.split()
    assert names == list(tamamo.ALL_IDENTIFIERS) and tamamo.Profiles.LATEST_CHROME in names
    assert main(["--describe", "-p", "firefox_162", "-A", "cli-agent"]) == 0
    described = json.loads(capsys.readouterr().out)
    assert described["client_identifier"] == "firefox_162" and described["user_agent"] == "cli-agent"
    assert described["ja4"].startswith("t13") and ["user-agent", "cli-agent"] in described["request_headers"]  # HTTP/2


def test_tcp_fingerprint(httpbin, capsys, monkeypatch):
    from tamamo import _tcpfp
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
    import syn_echo
    from test_tcp_fingerprint import LINUX

    monkeypatch.setattr(_tcpfp, "_hostFamily", lambda: "windows")
    monkeypatch.setattr(_tcpfp, "_windowsSettings", lambda: {"timestamps": False, "autotuning": "normal",
                                                                "default_ttl": 128, "source": []})
    assert main(["--tcp-fingerprint", "-p", "edge_159", "--noproxy", "*"]) == 0
    out = capsys.readouterr().out
    assert "TCP/IP fingerprint check for edge_159" in out and "Verdict: match (expected, not observed)" in out
    assert main(["--tcp-fingerprint-json", "-p", "safari_ios_27_2", "-x", "socks5://u:secret@127.0.0.1:1"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["claimed_os"] == "ios" and report["basis"] == "unknown" and "secret" not in json.dumps(report)

    server = syn_echo.make_server("127.0.0.1", 0, syn_provider=lambda conn: LINUX)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"127.0.0.1:{server.server_address[1]}/"  # no scheme: http://
        assert main(["--tcp-fingerprint-json", "-p", "chrome_160", "--noproxy", "*", url]) == 0
        report = json.loads(capsys.readouterr().out)
        assert report["basis"] == "observed" and report["observed"]["ja4t"] == "64240_2-4-8-1-3_1460_7"
        assert report["verdict"] == "differs"
    finally:
        server.shutdown()
        server.server_close()
    assert main(["--tcp-fingerprint", "--noproxy", "*", httpbin.url + "/get"]) == 8  # not an echo reply
    assert "no known format" in capsys.readouterr().err


@pytest.mark.parametrize("body, message", [
    (b'{"format": "tamamo.syn-echo", "syn_hex": 123}', "not a string"),
    (b'{"fp": {"tcp_options": "M1460,", "tcp_window_size": 64240}}', "ip_ttl"),
    (b'{"fp": {"tcp_options": "M1460,", "tcp_window_size": 64240, "ip_ttl": 300}}', "ip_ttl"),
    (b'{"fp": {"tcp_options": "M1460,", "tcp_window_size": 64240, "ip_ttl": 60, "ip_tos": "8x"}}', "ip_tos"),
])
def test_tcp_fingerprint_malformed_echo_reply(capsys, monkeypatch, body, message):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        assert main(["--tcp-fingerprint", "--noproxy", "*", f"127.0.0.1:{server.server_address[1]}/"]) == 8
        err = capsys.readouterr().err
        assert message in err and "Traceback" not in err
    finally:
        server.shutdown()
        server.server_close()


def test_tcp_fingerprint_environment_proxy(capsys, monkeypatch):
    from tamamo import _tcpfp
    monkeypatch.setattr(_tcpfp, "_hostFamily", lambda: "windows")
    monkeypatch.setattr(_tcpfp, "_windowsSettings", lambda: {"timestamps": False, "autotuning": "normal",
                                                                "default_ttl": 128, "source": []})
    for name in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy",
                 "NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HTTPS_PROXY", "alice:s3cret@proxy.example:3128")
    assert main(["--tcp-fingerprint", "-p", "chrome_160"]) == 0
    out = capsys.readouterr().out
    assert "http://proxy.example:3128" in out and "s3cret" not in out and "alice" not in out
    monkeypatch.setenv("HTTPS_PROXY", "socks5h://alice:s3cret@127.0.0.1:1080")
    assert main(["--tcp-fingerprint-json", "-p", "chrome_160"]) == 0
    out = capsys.readouterr().out
    assert json.loads(out)["route"]["proxy"] == "socks5h://127.0.0.1:1080" and "s3cret" not in out
    monkeypatch.setenv("HTTPS_PROXY", "http://alice:s3cret@proxy.example:99999")
    assert main(["--tcp-fingerprint", "-p", "chrome_160"]) == 2  # a configuration error, not an echo reply
    err = capsys.readouterr().err
    assert "invalid port" in err and "s3cret" not in err
    assert main(["--tcp-fingerprint", "--describe"]) == 2
    assert main(["--tcp-fingerprint", "--tcp-fingerprint-json"]) == 2
    assert main(["--tcp-fingerprint", "-p", "nope"]) == 2
    assert "unknown client_identifier" in capsys.readouterr().err


def test_usage_errors(httpbin, capsys):
    for argv in ([], ["--no-such-option", "x"], ["-F", "a=1", "-d", "b", httpbin.url], ["-I", "-d", "x", httpbin.url],
                 ["--describe", httpbin.url], ["-X"]):
        assert main(argv) == 2, argv
        assert capsys.readouterr().err.startswith("tamamo: ")
    assert main(["-p", "no_such_profile", httpbin.url]) == 2
    assert "did you mean" in capsys.readouterr().err
    assert main(["--help"]) == 0 and "--profile" in capsys.readouterr().out


def test_python_m_version():
    root = Path(__file__).resolve().parents[1]
    result = subprocess.run([sys.executable, "-m", "tamamo", "--version"], cwd=root, capture_output=True, text=True,
                            timeout=60)
    assert result.returncode == 0, result.stderr
    assert result.stdout.startswith(f"tamamo {tamamo.__version__} ") and "native library:" in result.stdout


def test_form_field_settings():
    from tamamo.__main__ import _formPart
    assert _formPart("form", "a=hello;type=text/x-note") == ("a", (None, b"hello", "text/x-note"))
    assert _formPart("form", 'a="x;y\\"z";type=t') == ("a", (None, b'x;y"z', "t"))
    assert _formPart("form", "a=semi;colon") == ("a", (None, b"semi;colon"))
    assert _formPart("form", "a=v;filename=n.txt") == ("a", ("n.txt", b"v"))
    assert _formPart("string", "a=v;type=t") == ("a", (None, "v;type=t"))
