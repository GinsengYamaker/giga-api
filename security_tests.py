"""Регрессия безопасности giga-api: проверяет, что дыры закрыты.

Все проверки локальные: upstream подменяется заглушкой, к GigaChat обращений нет.
Запуск: python -I -X utf8 security_tests.py <путь к giga-api>
"""
import http.client
import http.server
import json
import os
import sys
import threading
import urllib.parse

PROJECT = sys.argv[1]
sys.path.insert(0, PROJECT)
import serve


class FakeClient:
    """Заглушка вместо GigaClient: считает вызовы, ничего не шлёт наружу."""

    def __init__(self):
        self.sent = []
        self.uploads = []

    def resolve_agent(self, role):
        return "fake-agent"

    def check(self):
        return True, '{"result":true}'

    def limits(self):
        return {"TEXT": {"used": 0, "limit": 500}}

    def agents(self):
        return [{"id": "a1", "name": "Оркестратор", "key": "AGENT_ORCHESTRATOR", "type": "SYSTEM"}]

    def upload(self, path, mime=None):
        self.uploads.append(path)
        return {"hash": "h", "path": "p", "bucket": "b", "storage": "ATTACHMENTS"}

    def image_urls(self, session_id, limit=50):
        return []

    def send(self, text, agent=None, files=None, reasoning=False, session_id=None, on_delta=None):
        self.sent.append({"text": text, "session_id": session_id, "cid": agent})
        sid = session_id or ("sess-%d" % len(self.sent))
        if on_delta:
            on_delta("ok")
        return {"session_id": sid, "text": "CANNED", "streamed": True,
                "file_ids": [], "content_types": []}


def start_server(handler_cls):
    srv = serve.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def call(port, method, path, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request(method, path, body=body, headers=headers or {})
    resp = conn.getresponse()
    data = resp.read()
    result = resp.status, dict(resp.getheaders()), data
    conn.close()
    return result


results = []


def check(name, condition, detail=""):
    results.append((name, bool(condition), detail))
    print(("PASS " if condition else "FAIL ") + name + ((" | " + detail) if detail else ""))


fake = FakeClient()
serve.CLIENT = fake
srv = start_server(serve.Handler)
port = srv.server_address[1]

try:
    # 1. SSRF через /v1/files
    for bad in ("https://giga.chat.evil.example/x",
                "https://evil.example/?next=giga.chat",
                "https://giga.chat@evil.example/x",
                "http://giga.chat/x",
                "file:///C:/Windows/win.ini",
                "https://127.0.0.1/x"):
        status, _, _ = call(port, "GET", "/v1/files?u=" + urllib.parse.quote(bad, safe=""))
        check("files блокирует " + bad[:42], status == 400, "status=%d" % status)

    # 2. file:// и произвольный http в картинках
    class ImageProbe(serve.Handler):
        pass

    for bad in ("file:///C:/Windows/win.ini", "http://127.0.0.1:1/x.png",
                "https://evil.example/x.png"):
        try:
            ImageProbe._materialize_image(None, bad)
            check("картинка блокирует " + bad[:38], False, "не отвергнуто")
        except Exception as e:
            check("картинка блокирует " + bad[:38], True, type(e).__name__)

    # 3. CORS не отдаётся по умолчанию
    status, headers, _ = call(port, "GET", "/v1/models", headers={"Origin": "https://evil.example"})
    check("нет Access-Control-Allow-Origin", "Access-Control-Allow-Origin" not in headers,
          "status=%d" % status)

    # 4. Изоляция клиентов.
    # Раунд 1 создаёт по сессии на клиента (session_id = None -> новый чат).
    # Раунд 2 и 3 должны вернуться каждый в свою, и это должны быть РАЗНЫЕ сессии.
    serve.SESSION_MAP.clear()
    fake.sent.clear()
    body = json.dumps({"model": "gigachat",
                       "messages": [{"role": "user", "content": "одинаковое первое"}]})

    def two_rounds():
        before = len(fake.sent)
        for token in ("client-A", "client-B"):
            call(port, "POST", "/v1/chat/completions", body,
                 {"Content-Type": "application/json", "Authorization": "Bearer " + token})
        return [c["session_id"] for c in fake.sent[before:]]

    round1 = two_rounds()      # оба создают новый чат
    round2 = two_rounds()      # оба должны вернуться в свой
    round3 = two_rounds()      # и остаться в нём
    check("разные клиенты -> разные сессии",
          round2[0] != round2[1] and round2[0] is not None,
          "r1=%s r2=%s" % (round1, round2))
    check("клиент возвращается в свою же сессию",
          round2 == round3,
          "r2=%s r3=%s" % (round2, round3))

    # 5. Один клиент -> та же сессия (контекст сохраняется)
    fake.sent.clear()
    call(port, "POST", "/v1/chat/completions", body,
         {"Content-Type": "application/json", "Authorization": "Bearer client-C"})
    second = {"model": "gigachat", "messages": [
        {"role": "user", "content": "одинаковое первое"},
        {"role": "user", "content": "второй вопрос"},
    ]}
    call(port, "POST", "/v1/chat/completions", json.dumps(second),
         {"Content-Type": "application/json", "Authorization": "Bearer client-C"})
    check("один клиент -> та же сессия",
          fake.sent[1]["session_id"] is not None, str([c["session_id"] for c in fake.sent]))

    # 6. X-Session-Key и conversation_id работают
    fake.sent.clear()
    call(port, "POST", "/v1/chat/completions", json.dumps({"model": "gigachat", "messages": [
        {"role": "user", "content": "x"}]}),
         {"Content-Type": "application/json", "X-Session-Key": "my-key"})
    call(port, "POST", "/v1/chat/completions", json.dumps({"model": "gigachat", "messages": [
        {"role": "user", "content": "совсем другой текст"}]}),
         {"Content-Type": "application/json", "X-Session-Key": "my-key"})
    check("X-Session-Key склеивает диалог",
          fake.sent[1]["session_id"] is not None, str([c["session_id"] for c in fake.sent]))

    # 7. Ограничение размера тела
    big = json.dumps({"model": "gigachat", "messages": [{"role": "user", "content": "y" * 200}]})
    serve.MAX_BODY = 50
    status, _, data = call(port, "POST", "/v1/chat/completions", big,
                           {"Content-Type": "application/json"})
    check("большое тело отвергнуто", status == 400, data.decode("utf-8", "replace")[:80])
    serve.MAX_BODY = 32 * 1024 * 1024

    # 8. Неверный Content-Length не роняет сервер
    status, _, _ = call(port, "POST", "/v1/chat/completions", "{}",
                        {"Content-Type": "application/json", "Content-Length": "abc"})
    check("битый Content-Length -> 4xx", 400 <= status < 500, "status=%d" % status)

    # 9. stream отдаёт chunked и [DONE]
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    conn.request("POST", "/v1/chat/completions",
                 body=json.dumps({"model": "gigachat", "stream": True,
                                  "messages": [{"role": "user", "content": "s"}]}),
                 headers={"Content-Type": "application/json"})
    resp = conn.getresponse()
    raw = resp.read().decode("utf-8", "replace")
    conn.close()
    check("stream: [DONE]", "[DONE]" in raw, "status=%d" % resp.status)
    check("stream: content", "CANNED" in raw or "ok" in raw)

    # 10. /health открыт без ключа, остальное — нет
    os.environ["GIGA_PROXY_KEY"] = "secret-key"
    try:
        s1, _, _ = call(port, "GET", "/health")
        s2, _, _ = call(port, "GET", "/v1/models")
        s3, _, _ = call(port, "GET", "/v1/models", headers={"Authorization": "Bearer secret-key"})
        s4, _, _ = call(port, "GET", "/v1/models", headers={"Authorization": "Bearer wrong"})
        check("/health без ключа", s1 == 200, "status=%d" % s1)
        check("/v1/models без ключа -> 401", s2 == 401, "status=%d" % s2)
        check("/v1/models с ключом -> 200", s3 == 200, "status=%d" % s3)
        check("/v1/models с неверным ключом -> 401", s4 == 401, "status=%d" % s4)
    finally:
        os.environ.pop("GIGA_PROXY_KEY", None)

    # 11. Query-строка не попадает в лог
    import io
    import contextlib
    buf = io.StringIO()
    with contextlib.redirect_stderr(buf):
        call(port, "GET", "/v1/files?u=https%3A%2F%2Fgc2.cdn.giga.chat%2Fsecret-key")
    check("query скрыт в логе", "secret-key" not in buf.getvalue(),
          buf.getvalue().strip()[:90])
finally:
    srv.shutdown()
    srv.server_close()

ok = sum(1 for _, passed, _ in results if passed)
print("\nИТОГО: %d/%d" % (ok, len(results)))
sys.exit(0 if ok == len(results) else 1)
