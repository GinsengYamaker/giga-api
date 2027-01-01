"""Проверка потокового скачивания и лимита размера в /v1/files.

Источник подменяется локальным HTTP-сервером: к интернету обращений нет.
"""
import http.client
import http.server
import sys
import threading
import urllib.parse

PROJECT = sys.argv[1]
sys.path.insert(0, PROJECT)
import serve

PAYLOAD = b"REAL_FILE_BYTES" * 1000


class Src(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/big":
            body = b"X" * (serve.MAX_FILE + 1000)
        elif self.path == "/nolength":
            body = PAYLOAD
            self.send_response(200)
            self.send_header("Content-Type", "image/jpeg")
            self.end_headers()  # без Content-Length -> chunked
            self.wfile.write(body)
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

# host_allowed уже проверен отдельно; здесь подменяем только загрузку,
# чтобы пройти реальный код _proxy_file.
real_open = serve.urllib.request.urlopen


def fake_open(url, **kw):
    # _proxy_file передаёт Request, а не строку: достаём полный URL из него.
    full = url.full_url if hasattr(url, "full_url") else str(url)
    name = full.rsplit("/", 1)[-1]
    return real_open("http://127.0.0.1:%d/%s" % (sp, name), **kw)


results = []


def check(name, ok, detail=""):
    results.append(ok)
    print(("PASS " if ok else "FAIL ") + name + ((" | " + detail) if detail else ""))


def get(u):
    conn = http.client.HTTPConnection("127.0.0.1", pp, timeout=60)
    conn.request("GET", "/v1/files?u=" + urllib.parse.quote(u, safe=""))
    r = conn.getresponse()
    data = r.read()
    out = (r.status, dict(r.getheaders()), data)
    conn.close()
    return out


serve.urllib.request.urlopen = fake_open
try:
    st, hd, data = get("https://giga.chat/img.jpg")
    check("файл скачан", st == 200 and data == PAYLOAD,
          "status=%d, %d байт" % (st, len(data)))
    check("Content-Type сохранён", hd.get("Content-Type") == "image/jpeg",
          str(hd.get("Content-Type")))
    check("есть nosniff", hd.get("X-Content-Type-Options") == "nosniff")

    st, hd, data = get("https://giga.chat/nolength")
    check("без Content-Length -> chunked", st == 200 and data == PAYLOAD,
          "status=%d, %d байт" % (st, len(data)))

    st, hd, data = get("https://giga.chat/big")
    check("слишком большой отвергнут", st == 502, "status=%d" % st)
finally:
    serve.urllib.request.urlopen = real_open
    srv.shutdown()
    srv.server_close()
    src.shutdown()
    src.server_close()

print("\nИТОГО: %d/%d" % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)
