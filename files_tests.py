"""Проверка скачивания /v1/files без интернета и больших аллокаций.

open_allowed сохраняет реальную проверку URL, а opener подменяется локальным
транспортом. Redirect проверяется напрямую у настоящего handler'а.
"""
import email.message
import http.client
import http.server
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request

PROJECT = sys.argv[1]
sys.path.insert(0, PROJECT)
import serve

PAYLOAD = b"REAL_FILE_BYTES" * 10  # 150 байт: меньше тестового лимита
OLD_MAX_FILE = serve.MAX_FILE
serve.MAX_FILE = 1024  # маленький лимит вместо аллокации 512 МБ в тесте


class Src(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        if self.path == "/chunked":
            self.send_response(200)
            self.send_header("Content-Type", "image/jpeg")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for part in (PAYLOAD[:50], PAYLOAD[50:]):
                self.wfile.write(("%x\r\n" % len(part)).encode() + part + b"\r\n")
            self.wfile.write(b"0\r\n\r\n")
            return
        if self.path == "/stream-big":
            body = b"X" * (serve.MAX_FILE + 100)
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            self.wfile.write(("%x\r\n" % len(body)).encode() + body + b"\r\n0\r\n\r\n")
            return
        if self.path == "/empty":
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path == "/big":
            body = b"X" * (serve.MAX_FILE + 100)
        elif self.path == "/nolength":
            body = PAYLOAD
            self.send_response(200)
            self.send_header("Content-Type", "image/jpeg")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            self.close_connection = True
            return
        else:
            body = PAYLOAD
        self.send_response(200)
        self.send_header("Content-Type", "image/jpeg")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


src = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Src)
threading.Thread(target=src.serve_forever, daemon=True).start()
sp = src.server_address[1]

srv = serve.ThreadingHTTPServer(("127.0.0.1", 0), serve.Handler)
srv.daemon_threads = True
threading.Thread(target=srv.serve_forever, daemon=True).start()
pp = srv.server_address[1]

real_transport = urllib.request.build_opener()


class LocalOpener:
    """Сохраняет Request от open_allowed, но направляет его на локальный Src."""

    def open(self, req, timeout):
        name = req.full_url.rsplit("/", 1)[-1]
        local = urllib.request.Request("http://127.0.0.1:%d/%s" % (sp, name))
        return real_transport.open(local, timeout=timeout)


results = []


def check(name, ok, detail=""):
    results.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ((" | " + detail) if detail else ""))


def get(u):
    conn = http.client.HTTPConnection("127.0.0.1", pp, timeout=30)
    conn.request("GET", "/v1/files?u=" + urllib.parse.quote(u, safe=""))
    response = conn.getresponse()
    data = response.read()
    result = response.status, dict(response.getheaders()), data
    conn.close()
    return result


real_opener = serve._URL_OPENER
serve._URL_OPENER = LocalOpener()
try:
    status, headers, data = get("https://giga.chat/img.jpg")
    check("файл скачан", status == 200 and data == PAYLOAD,
          "status=%d, %d байт, body=%r" % (status, len(data), data[:160]))
    check("Content-Type сохранён", headers.get("Content-Type") == "image/jpeg",
          "header=%r, body=%r" % (headers.get("Content-Type"), data[:160]))
    check("есть nosniff", headers.get("X-Content-Type-Options") == "nosniff")

    status, headers, data = get("https://giga.chat/nolength")
    check("close-delimited -> известный Content-Length",
          status == 200 and data == PAYLOAD
          and headers.get("Content-Length") == str(len(PAYLOAD))
          and "Transfer-Encoding" not in headers,
          "status=%d, %d байт, headers=%r" % (status, len(data), headers))

    status, headers, data = get("https://giga.chat/chunked")
    check("chunked upstream -> известный Content-Length",
          status == 200 and data == PAYLOAD
          and headers.get("Content-Length") == str(len(PAYLOAD))
          and "Transfer-Encoding" not in headers,
          "status=%d, %d байт, headers=%r" % (status, len(data), headers))

    # Поток больше лимита без Content-Length отклоняется до начала ответа,
    # а не выдаётся как успешный усечённый файл.
    status, _, data = get("https://giga.chat/stream-big")
    check("поток больше лимита -> 502", status == 502,
          "status=%d, body=%r" % (status, data[:100]))

    status, headers, data = get("https://giga.chat/empty")
    check("пустой файл с Content-Length: 0",
          status == 200 and data == b"" and headers.get("Content-Length") == "0",
          "status=%d, headers=%r" % (status, headers))

    status, _, _ = get("https://giga.chat/big")
    check("слишком большой по Content-Length отвергнут", status == 502,
          "status=%d" % status)

    status, _, _ = get("https://evil.example/img.jpg")
    check("open_allowed блокирует чужой начальный URL", status == 400,
          "status=%d" % status)

    # Настоящий redirect handler, без подмены его логики.
    handler = serve.AllowedRedirectHandler()
    req = urllib.request.Request("https://gc2.cdn.giga.chat/original")
    headers = email.message.Message()
    try:
        handler.redirect_request(req, None, 302, "Found", headers,
                                 "https://evil.example/stolen")
        check("redirect на чужой хост отвергнут", False, "исключения не было")
    except urllib.error.HTTPError as e:
        check("redirect на чужой хост отвергнут", e.code == 302, "HTTPError %d" % e.code)
finally:
    serve._URL_OPENER = real_opener
    serve.MAX_FILE = OLD_MAX_FILE
    srv.shutdown()
    srv.server_close()
    src.shutdown()
    src.server_close()

print("\nИТОГО: %d/%d" % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)
