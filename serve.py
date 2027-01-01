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
  GET  /v1/files?u=...            (скачать картинку/видео с CDN)
  GET  /v1/limits
  GET  /v1/agents                 (список агентов аккаунта + выбранные роли)
  GET  /health

Запуск:
  python login.py                     # один раз: получить state.json
  python serve.py                     # порт 8790, только 127.0.0.1
  python serve.py --port 9000 --state путь/к/state.json

ВАЖНЫЕ ОГРАНИЧЕНИЯ (сняты живым перехватом 30.12.2026):
  * system/developer-сообщения GigaChat НЕ принимает (400). Они выбрасываются.
  * messages[] (прошлые ходы) НЕ передаются: контекст живёт только в серверной
    сессии. Прокси держит мапу: ключ диалога -> sessionId.
    Ключ = X-Session-Key, либо SHA1 от (клиент, модель, первое user-сообщение).
  * temperature, max_tokens, top_p, stop, tools НЕ поддерживаются сервером.
    Значения принимаются и игнорируются (кроме tools — они не реализованы).

БЕЗОПАСНОСТЬ (исправлено 01.01.2027):
  * /v1/files и загрузка картинок пускают только https на домены giga.chat /
    giga.cat. file://, localhost и произвольные хосты отклоняются (был SSRF).
  * CORS по умолчанию ВЫКЛЮЧЕН: без заголовка Access-Control-Allow-Origin
    браузерная страница с другого сайта прочитать ответ не может.
    Включить точечно: GIGA_CORS_ORIGIN=https://example.com
  * Слушаем только loopback. Слушать наружу без GIGA_PROXY_KEY запрещено,
    обойти можно явным --insecure.
  * Размер тела запроса и скачиваемого файла ограничен (был неограниченный
    r.read() в память).
  * Ключ диалога включает идентификатор клиента (отпечаток токена), поэтому два
    разных клиента с одинаковым первым сообщением больше не попадают в одну
    серверную сессию.
  * В лог не пишутся query-строки запросов (там пути CDN с rootId аккаунта) и
    идентификаторы аккаунта при старте.
"""
import argparse
import hashlib
import hmac
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import mimetypes
import urllib.error
import urllib.parse
import urllib.request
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

# ---- лимиты и разрешения ----

MAX_BODY = 32 * 1024 * 1024        # тело запроса
MAX_IMAGE = 24 * 1024 * 1024       # одна входящая картинка
MAX_FILE = 512 * 1024 * 1024       # скачивание с CDN

# Домены, с которых разрешено тянуть файлы. Проверка по суффиксу хоста,
# а не по подстроке: giga.chat.evil.example и giga.chat@evil.example не проходят.
FILE_HOSTS = tuple(
    h.strip().lower()
    for h in (os.environ.get("GIGA_FILE_HOSTS") or "giga.chat,giga.cat").split(",")
    if h.strip()
)

CORS_ORIGIN = (os.environ.get("GIGA_CORS_ORIGIN") or "").strip()


def host_allowed(url):
    """True, если URL — https и его хост входит в FILE_HOSTS."""
    try:
        parts = urllib.parse.urlsplit(url)
    except Exception:
        return False
    if parts.scheme != "https":
        return False
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        return False
    return any(host == s or host.endswith("." + s) for s in FILE_HOSTS)


def human_size(n):
    """'32 МБ' вместо '0 МБ' при мелких лимитах в тестах."""
    if n >= 1024 * 1024:
        return "%d МБ" % (n // (1024 * 1024))
    if n >= 1024:
        return "%d КБ" % (n // 1024)
    return "%d Б" % n


def get_session(key):
    with SESSION_LOCK:
        it = SESSION_MAP.get(key)
        if it and time.time() - it["ts"] < SESSION_TTL:
            return it["session_id"]
        return None


def put_session(key, sid):
    with SESSION_LOCK:
        SESSION_MAP[key] = {"session_id": sid, "ts": time.time()}


def client_id_from(headers):
    """Отпечаток токена клиента: разные ключи -> разные диалоги."""
    tok = (headers.get("Authorization") or "").replace("Bearer ", "").strip()
    if not tok:
        return "anon"
    return hashlib.sha1(("tok:" + tok).encode("utf-8")).hexdigest()[:12]


def dialog_key(messages, model, header_key=None, client_id="anon", body_key=None):
    """Стабильный ключ диалога.

    Порядок: X-Session-Key / conversation_id из тела, иначе
    SHA1(клиент + модель + ПЕРВОЕ user-сообщение).

    Системный промпт в ключ НЕ входит: клиент меняет его каждый ход, и ключ бы
    «плыл», создавая новый чат на каждом сообщении.

    client_id обязателен: без него два разных клиента с одинаковым первым
    сообщением попадали в одну серверную сессию и видели чужой контекст.
    """
    if header_key:
        return "h:%s|%s" % (client_id, header_key)
    if body_key:
        return "c:%s|%s" % (client_id, body_key)

    first_user = ""
    for m in messages:
        if m.get("role") == "user":
            c = m.get("content")
            if isinstance(c, list):
                c = " ".join(str(x.get("text", "")) for x in c if isinstance(x, dict))
            first_user = c or ""
            break
    raw = "%s\n%s\n%s" % (client_id, model, first_user)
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
    """Все картинки из последнего user-сообщения."""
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
    server_version = "giga-openai-proxy"
    sys_version = ""          # не раскрываем версию Python

    def log_message(self, fmt, *a):
        # query-строку не пишем: в ней бывают пути CDN с rootId аккаунта
        line = fmt % a
        if "?" in line:
            head, _, tail = line.partition("?")
            rest = tail.partition(" ")[2]
            line = head + "?<скрыто>" + (" " + rest if rest else "")
        sys.stderr.write("%s %s\n" % (time.strftime("%H:%M:%S"), line))
        sys.stderr.flush()

    # ---- helpers ----

    def _cors(self):
        if CORS_ORIGIN:
            self.send_header("Access-Control-Allow-Origin", CORS_ORIGIN)
            self.send_header("Vary", "Origin")

    def _send_json(self, code, obj):
        b = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        self.send_header("X-Content-Type-Options", "nosniff")
        if self.close_connection:
            self.send_header("Connection", "close")
        self._cors()
        self.end_headers()
        self.wfile.write(b)

    def _err(self, code, msg, typ="invalid_request_error"):
        self._send_json(code, {"error": {"message": msg, "type": typ, "code": code}})

    def _body(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            self.close_connection = True
            raise ValueError("некорректный Content-Length")
        if n < 0:
            self.close_connection = True
            raise ValueError("некорректный Content-Length")
        if n > MAX_BODY:
            # Тело не читаем, но соединение закрываем: иначе остаток уйдёт
            # в парсер как следующий запрос и он выдаст мусорную ошибку.
            self.close_connection = True
            raise ValueError("тело больше %s" % human_size(MAX_BODY))
        if not n:
            return {}
        raw = self.rfile.read(n)
        try:
            obj = json.loads(raw.decode("utf-8"))
        except Exception as e:
            raise ValueError("bad json: %s" % e)
        if not isinstance(obj, dict):
            raise ValueError("ожидался JSON-объект")
        return obj

    def _auth_ok(self):
        need = os.environ.get("GIGA_PROXY_KEY")
        if not need:
            return True
        got = (self.headers.get("Authorization") or "").replace("Bearer ", "").strip()
        return hmac.compare_digest(got, need)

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
            if not vid or not all(c.isalnum() or c in "-_" for c in vid):
                return self._err(400, "некорректный id видео")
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
                out["download"] = "/v1/files?u=" + urllib.parse.quote(out["url"], safe="")
            return self._send_json(200, out)

        if p == "/v1/files":
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            u = (q.get("u") or [""])[0]
            if not u:
                return self._err(400, "нужен параметр u=<https://...giga.chat/...>")
            if not host_allowed(u):
                return self._err(400, "разрешены только https-адреса доменов: "
                                      + ", ".join(FILE_HOSTS))
            return self._proxy_file(u)

        return self._err(404, "неизвестный путь: " + p, "not_found")

    def _proxy_file(self, url):
        """Скачивание с CDN. Потоково, с ограничением размера."""
        try:
            req = urllib.request.Request(url, headers={"User-Agent": gc.UA})
            upstream = urllib.request.urlopen(req, timeout=300)
        except Exception as e:
            return self._err(502, "cdn: %s" % e, "upstream_error")

        with upstream:
            ct = upstream.headers.get("Content-Type") or "application/octet-stream"
            try:
                length = int(upstream.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            if length > MAX_FILE:
                return self._err(502, "файл больше %s" % human_size(MAX_FILE),
                                 "upstream_error")

            self.send_response(200)
            self.send_header("Content-Type", ct)
            self.send_header("X-Content-Type-Options", "nosniff")
            if length:
                self.send_header("Content-Length", str(length))
            else:
                self.send_header("Transfer-Encoding", "chunked")
            self._cors()
            self.end_headers()

            sent = 0
            while True:
                chunk = upstream.read(64 * 1024)
                if not chunk:
                    break
                sent += len(chunk)
                if sent > MAX_FILE:
                    break
                if length:
                    self.wfile.write(chunk)
                else:
                    self.wfile.write(("%x\r\n" % len(chunk)).encode() + chunk + b"\r\n")
            if not length:
                self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()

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
        if not isinstance(messages, list) or not messages:
            return self._err(400, "messages пуст")

        text = last_user_text(messages)
        if not text:
            return self._err(400, "в messages нет текста user")

        # картинки: качаем во временные файлы и чистим за собой
        files = []
        tmp_dirs = []
        try:
            for u in collect_images(messages):
                try:
                    path = self._materialize_image(u)
                    tmp_dirs.append(os.path.dirname(path))
                    files.append(CLIENT.upload(path))
                except Exception as e:
                    sys.stderr.write("не удалось приложить картинку: %s\n" % e)

            cid_client = client_id_from(self.headers)
            key = dialog_key(
                messages, model,
                header_key=self.headers.get("X-Session-Key"),
                client_id=cid_client,
                body_key=body.get("conversation_id") or body.get("user"),
            )
            sid = None if body.get("reset") else get_session(key)

            cfg = MODELS[model]
            created = int(time.time())
            cid = "chatcmpl-" + hashlib.sha1(
                ("%s%s" % (time.time(), key)).encode()).hexdigest()[:24]

            if body.get("stream"):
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
        finally:
            for d in tmp_dirs:
                shutil.rmtree(d, ignore_errors=True)

    def _materialize_image(self, url):
        """data: URL или https на разрешённый домен -> локальный файл.

        Раньше принималось всё: file:// читал локальные файлы, а любой http(s)
        превращал прокси в SSRF. Теперь только data: и домены из FILE_HOSTS.
        """
        d = tempfile.mkdtemp(prefix="giga_img_")
        try:
            if url.startswith("data:"):
                head, _, b64 = url.partition(",")
                mime = head.split(":")[1].split(";")[0] if ":" in head else "image/png"
                if not mime.startswith("image/"):
                    raise ValueError("data URL не картинка: %s" % mime)
                ext = mimetypes.guess_extension(mime) or ".png"
                raw = b64.encode("ascii", "ignore")
                if len(raw) * 3 // 4 > MAX_IMAGE:
                    raise ValueError("картинка больше %s" % human_size(MAX_IMAGE))
                import base64
                data = base64.b64decode(raw, validate=False)
                if len(data) > MAX_IMAGE:
                    raise ValueError("картинка больше %s" % human_size(MAX_IMAGE))
                path = os.path.join(d, "in" + ext)
                with open(path, "wb") as f:
                    f.write(data)
                return path

            if not host_allowed(url):
                raise ValueError("загрузка по URL разрешена только для доменов: %s"
                                 % ", ".join(FILE_HOSTS))

            ext = ".png"
            m = mimetypes.guess_extension(mimetypes.guess_type(url)[0] or "")
            if m:
                ext = m
            path = os.path.join(d, "in" + ext)
            req = urllib.request.Request(url, headers={"User-Agent": gc.UA})
            with urllib.request.urlopen(req, timeout=60) as r, open(path, "wb") as f:
                got = 0
                while True:
                    chunk = r.read(64 * 1024)
                    if not chunk:
                        break
                    got += len(chunk)
                    if got > MAX_IMAGE:
                        raise ValueError("картинка больше %s" % human_size(MAX_IMAGE))
                    f.write(chunk)
            return path
        except Exception:
            shutil.rmtree(d, ignore_errors=True)
            raise

    def _safe_image_urls(self, session_id):
        """URL картинок из истории. Сбой истории НЕ должен ломать ответ."""
        try:
            return CLIENT.image_urls(session_id)
        except Exception as e:
            sys.stderr.write("не удалось получить URL картинок: %s\n" % e)
            return []

    def _openai_response(self, cid, created, model, r):
        content = r["text"]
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
        # Transfer-Encoding: chunked обязателен: без него и без Content-Length
        # при HTTP/1.1 клиент читает тело до закрытия соединения и висит.
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("X-Accel-Buffering", "no")
        self.send_header("X-Content-Type-Options", "nosniff")
        self._cors()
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
        try:
            dur = int(body.get("duration") or body.get("videoDuration") or 5)
        except (TypeError, ValueError):
            return self._err(400, "duration должен быть числом")
        if not 1 <= dur <= 10:
            return self._err(400, "duration от 1 до 10 секунд")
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


def is_loopback(host):
    return host in ("127.0.0.1", "::1", "localhost")


def main():
    global CLIENT, STATE_PATH
    here = os.path.dirname(os.path.abspath(__file__))
    default_state = find_state(here)

    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8790)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--state", default=default_state,
                    help="путь к state.json (по умолчанию рядом со serve.py)")
    ap.add_argument("--insecure", action="store_true",
                    help="разрешить слушать не только loopback без GIGA_PROXY_KEY")
    a = ap.parse_args()

    if not os.path.exists(a.state):
        sys.exit("нет state.json: %s\nЗапусти python login.py" % a.state)

    if not is_loopback(a.host) and not os.environ.get("GIGA_PROXY_KEY") and not a.insecure:
        sys.exit("отказ: слушать %s без GIGA_PROXY_KEY = открытый доступ к аккаунту.\n"
                 "Задай GIGA_PROXY_KEY или запусти с --insecure, если понимаешь риск."
                 % a.host)

    STATE_PATH = a.state
    CLIENT = gc.GigaClient(STATE_PATH)
    try:
        ok, body = CLIENT.check()
        if not ok:
            sys.exit("сессия не активна: %s\nНужен python login.py" % body)
        ids = CLIENT.identifiers()
    except Exception as e:
        sys.exit("не удалось авторизоваться: %s" % e)

    # Идентификаторы в лог не пишем: это личные данные аккаунта.
    print("giga-api на http://%s:%d" % (a.host, a.port), flush=True)
    print("  аккаунт: %s…" % hashlib.sha1(
        ("%s%s" % ids).encode("utf-8")).hexdigest()[:8], flush=True)
    print("  модели: %s" % ", ".join(MODELS), flush=True)
    print("  auth: %s, cors: %s, файлы: %s" % (
        "включена" if os.environ.get("GIGA_PROXY_KEY") else "ВЫКЛЮЧЕНА",
        CORS_ORIGIN or "выключен",
        ",".join(FILE_HOSTS)), flush=True)
    srv = ThreadingHTTPServer((a.host, a.port), Handler)
    srv.daemon_threads = True
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("stop", flush=True)


if __name__ == "__main__":
    main()
