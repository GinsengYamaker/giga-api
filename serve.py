"""OpenAI-совместимый прокси над внутренней API giga.chat.

Модели:
  gigachat            — обычный чат (текст + генерация картинок), agent Оркестратор
  gigachat-assistant  — режим «Ассистент» (помнит все прошлые чаты аккаунта)
  gigachat-reasoning  — обычный чат с включённым «Продуманным ответом»
  gigachat-video      — генерация видео (не чат: /v1/video/generations)

Эндпоинты:
  GET  /v1/models
  POST /v1/chat/completions       (stream и не-stream)
  POST /v1/video/generations      (создать, вернуть id)
  GET  /v1/video/generations/{id} (опрос статуса, ссылка на mp4)
  GET  /v1/files#path=...         (скачать картинку/видео с CDN)
  GET  /v1/limits
  GET  /v1/agents                 (список агентов аккаунта + выбранные роли)
  GET  /health

Запуск:
  python login.py                      # один раз: получить state.json
  python serve.py                     # порт 8790
  python serve.py --port 9000 --state путь/к/state.json

ВАЖНЫЕ ОГРАНИЧЕНИЯ (сняты живым перехватом 30.12.2026):
  * system/developer-сообщения GigaChat НЕ принимает (400). Они склеиваются
    в первый user-текст — модель относится к ним как к просьбе пользователя.
  * messages[] (прошлые ходы) НЕ передаются: контекст живёт только в серверной
    сессии. Прокси держит мапу: ключ диалога -> sessionId.
    Ключ = SHA1 от system + первого user-сообщения, либо заголовок X-Session-Key.
  * temperature, max_tokens, top_p, stop, tools НЕ поддерживаются сервером.
    Значения принимаются и игнорируются (кроме tools — они не реализованы).
"""
import argparse
import hashlib
import json
import os
import sys
import threading
import time
import mimetypes
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import giga_client as gc

# ---- модели ----

MODELS = {
    "gigachat": {
        "role": gc.ROLE_CHAT, "reasoning": False,
        "desc": "GigaChat 4 через веб-чат: текст и генерация картинок",
    },
    "gigachat-assistant": {
        "role": gc.ROLE_ASSIST, "reasoning": False,
        "desc": "Режим Ассистент: помнит контекст всех прошлых чатов аккаунта",
    },
    "gigachat-reasoning": {
        "role": gc.ROLE_CHAT, "reasoning": True,
        "desc": "Обычный чат с включённым Продуманным ответом",
    },
    "gigachat-video": {
        "role": None, "reasoning": False, "video": True,
        "desc": "Генерация видео (до 10/сутки, ~8 минут)",
    },
}

CLIENT = None
STATE_PATH = None
SESSION_MAP = {}          # key -> {"session_id", "ts"}
SESSION_LOCK = threading.Lock()
SESSION_TTL = 6 * 3600


def get_session(key):
    with SESSION_LOCK:
        it = SESSION_MAP.get(key)
        if it and time.time() - it["ts"] < SESSION_TTL:
            return it["session_id"]
        return None


def put_session(key, sid):
    with SESSION_LOCK:
        SESSION_MAP[key] = {"session_id": sid, "ts": time.time()}


def dialog_key(messages, model, header_key=None):
    """Стабильный ключ диалога: заголовок, иначе модель + ПЕРВОЕ user-сообщение.

    Системный промпт в ключ НЕ входит: ZCode меняет его каждый ход (там состояние
    агента), и ключ бы «плыл», создавая новый чат на каждом сообщении.
    Модель в ключе обязательна: иначе разные модели попадут в одну сессию
    и режим (агент/reasoning) не применится.
    """
    if header_key:
        return "h:%s|%s" % (model, header_key)
    first_user = ""
    for m in messages:
        if m.get("role") == "user":
            c = m.get("content")
            if isinstance(c, list):
                c = " ".join(str(x.get("text", "")) for x in c if isinstance(x, dict))
            first_user = c or ""
            break
    raw = model + "\n" + first_user
    return "d:" + hashlib.sha1(raw.encode("utf-8")).hexdigest()[:24]


def last_user_text(messages):
    """Текст ПОСЛЕДНЕГО user-сообщения.

    GigaChat помнит историю на своей стороне (сессия), поэтому передавать все
    прошлые ходы не нужно: склеивать их в один текст = дублировать историю
    и раздувать запрос. Шлём только текущую реплику.
    """
    for m in reversed(messages):
        if m.get("role") != "user":
            continue
        c = m.get("content")
        if isinstance(c, list):
            bits = []
            for p in c:
                if isinstance(p, dict) and p.get("type") == "text":
                    bits.append(p.get("text") or "")
            return "\n".join(x for x in bits if x)
        if isinstance(c, str):
            return c
    return ""


def collect_images(messages):
    """Все картинки из последнего user-сообщения (data: URL и http)."""
    out = []
    for m in reversed(messages):
        if m.get("role") != "user":
            continue
        c = m.get("content")
        if isinstance(c, list):
            for p in c:
                if isinstance(p, dict) and p.get("type") == "image_url":
                    u = (p.get("image_url") or {}).get("url")
                    if u:
                        out.append(u)
        break
    return out


# ---- HTTP ----

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "giga-openai-proxy/1.0"

    def log_message(self, fmt, *a):
        sys.stderr.write("%s %s\n" % (time.strftime("%H:%M:%S"), fmt % a))
        sys.stderr.flush()

    # ---- helpers ----

    def _send_json(self, code, obj):
        b = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(b)

    def _err(self, code, msg, typ="invalid_request_error"):
        self._send_json(code, {"error": {"message": msg, "type": typ, "code": code}})

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if not n:
            return {}
        raw = self.rfile.read(n)
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception as e:
            raise ValueError("bad json: %s" % e)

    def _auth_ok(self):
        need = os.environ.get("GIGA_PROXY_KEY")
        if not need:
            return True
        got = (self.headers.get("Authorization") or "").replace("Bearer ", "").strip()
        return got == need

    # ---- GET ----

    def do_GET(self):
        p = self.path.split("?")[0].rstrip("/")

        if p in ("/health", ""):
            try:
                ok, body = CLIENT.check()
            except Exception as e:
                return self._send_json(503, {"ok": False, "error": str(e)})
            return self._send_json(200, {"ok": ok, "auth": body[:200],
                                         "sessions_cached": len(SESSION_MAP)})

        if not self._auth_ok():
            return self._err(401, "требуется ключ", "authentication_error")

        if p == "/v1/models":
            data = []
            for name, m in MODELS.items():
                data.append({"id": name, "object": "model", "created": 0,
                             "owned_by": "gigachat-web", "description": m["desc"]})
            return self._send_json(200, {"object": "list", "data": data})

        if p == "/v1/limits":
            try:
                return self._send_json(200, CLIENT.limits())
            except Exception as e:
                return self._err(502, str(e), "upstream_error")

        if p == "/v1/agents":
            # Сырой список агентов аккаунта + какие UUID выбраны под роли.
            # Нужен, если GigaChat переименует агентов и автопоиск промахнётся.
            try:
                items = CLIENT.agents()
            except Exception as e:
                return self._err(502, "gigachat: %s" % e, "upstream_error")
            out = []
            for a in items:
                out.append({"id": a.get("id"), "name": a.get("name"),
                            "key": a.get("key"), "type": a.get("type")})
            roles = {}
            for role in (gc.ROLE_CHAT, gc.ROLE_ASSIST):
                try:
                    roles[role] = CLIENT.resolve_agent(role)
                except Exception as e:
                    roles[role] = "не найден: %s" % e
            return self._send_json(200, {"roles": roles, "agents": out})

        if p.startswith("/v1/video/generations/"):
            vid = p.rsplit("/", 1)[-1]
            try:
                d = CLIENT.video_status(vid)
            except Exception as e:
                return self._err(502, str(e), "upstream_error")
            out = {"id": d.get("id"), "status": d.get("status"),
                   "name": d.get("name"), "prompt": (d.get("textData") or {}).get("userInput"),
                   "seconds": d.get("videoDuration")}
            for f in d.get("files") or []:
                if f.get("type") == "VIDEO" and f.get("status") == "READY":
                    out["url"] = f.get("absolutePath") or f.get("url")
                if f.get("type") == "IMAGE":
                    out["preview"] = f.get("absolutePath") or f.get("url")
            if out["status"] == "READY" and out.get("url"):
                out["download"] = "/v1/files?u=" + out["url"]
            return self._send_json(200, out)

        if p == "/v1/files":
            from urllib.parse import urlparse, parse_qs
            q = parse_qs(urlparse(self.path).query)
            u = (q.get("u") or [""])[0]
            if not u.startswith("https://") or "giga.chat" not in u:
                return self._err(400, "нужен параметр u=<https://...giga.chat/...>")
            return self._proxy_file(u)

        return self._err(404, "неизвестный путь: " + p, "not_found")

    def _proxy_file(self, url):
        import urllib.request
        try:
            req = urllib.request.Request(url, headers={"User-Agent": gc.UA})
            with urllib.request.urlopen(req, timeout=300) as r:
                data = r.read()
                ct = r.headers.get("Content-Type") or "application/octet-stream"
        except Exception as e:
            return self._err(502, "cdn: %s" % e, "upstream_error")
        self.send_response(200)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(data)

    # ---- POST ----

    def do_POST(self):
        p = self.path.split("?")[0].rstrip("/")

        if p == "/v1/chat/completions":
            return self._chat()
        if p == "/v1/video/generations":
            return self._video()

        return self._err(404, "неизвестный путь: " + p, "not_found")

    def _chat(self):
        if not self._auth_ok():
            return self._err(401, "требуется ключ", "authentication_error")
        try:
            body = self._body()
        except ValueError as e:
            return self._err(400, str(e))

        model = body.get("model") or "gigachat"
        if model not in MODELS:
            return self._err(400, "неизвестная модель %r; доступны: %s"
                             % (model, ", ".join(MODELS)))
        if MODELS[model].get("video"):
            return self._err(400, "модель %s не для чата, используй POST /v1/video/generations" % model)

        messages = body.get("messages") or []
        if not messages:
            return self._err(400, "messages пуст")
        stream = bool(body.get("stream"))

        # Шлём ТОЛЬКО текущую реплику. История живёт в серверной сессии GigaChat,
        # пересылать прошлые ходы не нужно — иначе они дублируются.
        text = last_user_text(messages)
        if not text:
            return self._err(400, "в messages нет текста user")
        images = collect_images(messages)
        files = []
        for u in images:
            try:
                path = self._materialize_image(u)
                files.append(CLIENT.upload(path))
            except Exception as e:
                sys.stderr.write("не удалось приложить картинку: %s\n" % e)

        key = dialog_key(messages, model, self.headers.get("X-Session-Key"))
        sid = None if body.get("reset") else get_session(key)

        cfg = MODELS[model]
        created = int(time.time())
        cid = "chatcmpl-" + hashlib.sha1(("%s%s" % (time.time(), key)).encode()).hexdigest()[:24]

        if stream:
            self._stream_chat(cid, created, model, cfg, text, files, sid, key)
            return

        try:
            r = CLIENT.send(text, agent=CLIENT.resolve_agent(cfg["role"]),
                            files=files or None,
                            reasoning=cfg["reasoning"], session_id=sid)
        except Exception as e:
            return self._err(502, "gigachat: %s" % e, "upstream_error")
        put_session(key, r["session_id"])

        self._send_json(200, self._openai_response(cid, created, model, r))

    def _materialize_image(self, url):
        """data: URL или http(s) -> локальный файл, вернуть путь."""
        import base64
        import tempfile
        import urllib.request
        d = tempfile.mkdtemp(prefix="giga_img_")
        if url.startswith("data:"):
            head, _, b64 = url.partition(",")
            mime = head.split(":")[1].split(";")[0] if ":" in head else "image/png"
            ext = mimetypes.guess_extension(mime) or ".png"
            path = os.path.join(d, "in" + ext)
            with open(path, "wb") as f:
                f.write(base64.b64decode(b64))
            return path
        ext = ".png"
        m = mimetypes.guess_extension(mimetypes.guess_type(url)[0] or "")
        if m:
            ext = m
        path = os.path.join(d, "in" + ext)
        req = urllib.request.Request(url, headers={"User-Agent": gc.UA})
        with urllib.request.urlopen(req, timeout=60) as r, open(path, "wb") as f:
            f.write(r.read())
        return path

    def _safe_image_urls(self, session_id):
        """URL картинок из истории. Сбой истории НЕ должен ломать ответ:
        пользователь должен получить хотя бы текст."""
        try:
            return CLIENT.image_urls(session_id)
        except Exception as e:
            sys.stderr.write("не удалось получить URL картинок: %s\n" % e)
            return []

    def _openai_response(self, cid, created, model, r):
        content = r["text"]
        # картинки: если модель сгенерировала файлы, отдаём markdown-ссылки
        if r.get("file_ids"):
            for u in self._safe_image_urls(r["session_id"]):
                content += "\n\n![image](%s)" % u
        msg = {"role": "assistant", "content": content}
        return {
            "id": cid, "object": "chat.completion", "created": created, "model": model,
            "choices": [{"index": 0, "message": msg, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
            "x_gigachat_session": r["session_id"],
        }

    def _stream_chat(self, cid, created, model, cfg, text, files, sid, key):
        # Transfer-Encoding: chunked обязателен. Без него и без Content-Length
        # при HTTP/1.1 клиент (ZCode) читает тело до закрытия соединения и висит.
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        self.close_connection = True

        state = {"closed": False}

        def raw_write(payload: bytes):
            if state["closed"]:
                raise BrokenPipeError()
            self.wfile.write(("%x\r\n" % len(payload)).encode() + payload + b"\r\n")
            self.wfile.flush()

        def chunk(delta, finish=None):
            obj = {"id": cid, "object": "chat.completion.chunk", "created": created,
                   "model": model,
                   "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}
            payload = ("data: " + json.dumps(obj, ensure_ascii=False) + "\n\n").encode("utf-8")
            raw_write(payload)

        try:
            chunk({"role": "assistant"})

            def on_delta(d):
                chunk({"content": d})

            r = CLIENT.send(text, agent=CLIENT.resolve_agent(cfg["role"]),
                            files=files or None,
                            reasoning=cfg["reasoning"], session_id=sid, on_delta=on_delta)
            put_session(key, r["session_id"])

            # страховка: если сервер отдал ответ одним куском, on_delta не звался
            if not r.get("streamed") and r.get("text"):
                chunk({"content": r["text"]})

            if r.get("file_ids"):
                for u in self._safe_image_urls(r["session_id"]):
                    chunk({"content": "\n\n![image](%s)" % u})

            chunk({}, finish="stop")
            raw_write(b"data: [DONE]\n\n")
            # завершающий чанк chunked-кодирования
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            state["closed"] = True
        except Exception as e:
            state["closed"] = False
            try:
                chunk({"content": "\n[ошибка: %s]" % e})
                chunk({}, finish="stop")
                raw_write(b"data: [DONE]\n\n")
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
            except Exception:
                state["closed"] = True
        finally:
            state["closed"] = True

    def _video(self):
        if not self._auth_ok():
            return self._err(401, "требуется ключ", "authentication_error")
        try:
            body = self._body()
        except ValueError as e:
            return self._err(400, str(e))
        prompt = (body.get("prompt") or body.get("query") or "").strip()
        if not prompt:
            return self._err(400, "prompt обязателен")
        fmt = body.get("format") or ("VERTICAL" if body.get("vertical") else "HORIZONTAL")
        res = body.get("resolution") or "HD"
        dur = int(body.get("duration") or body.get("videoDuration") or 5)
        sound = bool(body.get("sound", True))
        try:
            d = CLIENT.video_create(prompt, fmt=fmt, resolution=res,
                                    duration=dur, sound=sound)
        except Exception as e:
            return self._err(502, "gigachat video: %s" % e, "upstream_error")
        self._send_json(202, {"id": d.get("id"), "status": d.get("status"),
                              "name": d.get("name"),
                              "poll": "/v1/video/generations/" + str(d.get("id")),
                              "estimate": d.get("readyEstimationTime")})


def find_state(here):
    """Ищет state.json: сначала рядом со скриптом, потом в ../giga (старая раскладка)."""
    for p in (os.path.join(here, "state.json"),
              os.path.join(os.path.dirname(here), "giga", "state.json")):
        if os.path.exists(p):
            return p
    return os.path.join(here, "state.json")


def main():
    global CLIENT, STATE_PATH
    here = os.path.dirname(os.path.abspath(__file__))
    default_state = find_state(here)

    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8790)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--state", default=default_state,
                    help="путь к state.json (по умолчанию рядом со serve.py)")
    a = ap.parse_args()

    if not os.path.exists(a.state):
        sys.exit("нет state.json: %s\nЗапусти python login.py" % a.state)

    STATE_PATH = a.state
    CLIENT = gc.GigaClient(STATE_PATH)
    try:
        ok, body = CLIENT.check()
        if not ok:
            sys.exit("сессия не активна: %s\nНужен python login.py" % body)
        ids = CLIENT.identifiers()
    except Exception as e:
        sys.exit("не удалось авторизоваться: %s" % e)

    print("giga-api на http://%s:%d" % (a.host, a.port), flush=True)
    print("  user=%s project=%s" % ids, flush=True)
    print("  модели: %s" % ", ".join(MODELS), flush=True)
    srv = ThreadingHTTPServer((a.host, a.port), Handler)
    srv.daemon_threads = True
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("stop", flush=True)


if __name__ == "__main__":
    main()
