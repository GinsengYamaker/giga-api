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
    Ключ = X-Session-Id / X-Session-Key / conversation_id, либо SHA1 от
    (клиент, модель, первое user-сообщение).
  * temperature, max_tokens, top_p, stop, tools НЕ поддерживаются сервером.
    Значения принимаются и игнорируются (кроме tools — они не реализованы).

БЕЗОПАСНОСТЬ (исправлено 01.01.2027):
  * /v1/files и загрузка картинок пускают только https на домены giga.chat /
    giga.cat. file://, localhost и произвольные хосты отклоняются (был SSRF).
  * CORS по умолчанию ВЫКЛЮЧЕН: без заголовка Access-Control-Allow-Origin
    браузерная страница с другого сайта прочитать ответ не может.
    Включить точечно: GIGA_CORS_ORIGIN=https://example.com
  * Слушаем только loopback. Внешний запуск требует GIGA_PROXY_KEY и явный
    GIGA_ALLOWED_HOSTS. Host принимается только для loopback либо из allowlist,
    чужой Origin отклоняется до вызова GigaChat.
  * Размер тела запроса и скачиваемого файла ограничен (был неограниченный
    r.read() в память).
  * Ключ диалога включает идентификатор клиента (отпечаток токена) и учитывает
    X-Session-Id от ZCode, поэтому разные клиенты и разные чаты не попадают в
    одну серверную сессию.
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

# Для явно внешнего запуска хосты тоже задаются явно. Для loopback-сервера
# этот список не используется: там всегда разрешены только локальные имена.
EXTERNAL_HOSTS = tuple(
    h.strip().lower().rstrip(".")
    for h in (os.environ.get("GIGA_ALLOWED_HOSTS") or "").split(",")
    if h.strip()
)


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


class AllowedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Не даёт разрешённому CDN перенаправить запрос на посторонний хост."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        newurl = urllib.parse.urljoin(req.full_url, newurl)
        if not host_allowed(newurl):
            raise urllib.error.HTTPError(
                req.full_url, code, "redirect to a disallowed host", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_URL_OPENER = urllib.request.build_opener(AllowedRedirectHandler)


def open_allowed(url, timeout):
    """Открывает URL с проверкой хоста до запроса и на каждом redirect."""
    if not host_allowed(url):
        raise ValueError("URL host is not allowed")
    req = urllib.request.Request(url, headers={"User-Agent": gc.UA})
    return _URL_OPENER.open(req, timeout=timeout)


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

    Порядок: X-Session-Key, X-Session-Id (его шлёт ZCode), conversation_id
    из тела, иначе SHA1(клиент + модель + ПЕРВОЕ user-сообщение).

    Системный промпт в ключ НЕ входит: клиент меняет его каждый ход, и ключ бы
    «плыл», создавая новый чат на каждом сообщении.

    client_id обязателен: без него два разных клиента с одинаковым первым
    сообщением попадали в одну серверную сессию и видели чужой контекст.
    """
    for value in (header_key, body_key):
        if value is not None and (not isinstance(value, str) or len(value) > 256):
            raise ValueError("identifier диалога должен быть строкой до 256 символов")
    if header_key:
        raw = "h:%s|%s|%s" % (client_id, model, header_key)
        return "h:" + hashlib.sha1(raw.encode("utf-8")).hexdigest()[:24]
    if body_key:
        raw = "c:%s|%s|%s" % (client_id, model, body_key)
        return "c:" + hashlib.sha1(raw.encode("utf-8")).hexdigest()[:24]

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
        # Пишем только метод, путь без query и статус. BaseHTTPRequestHandler
        # может передать в fmt сырой request line или тело при ошибке парсинга.
        if fmt == '"%s" %s %s' and len(a) >= 3:
            requestline = str(a[0])
            parts = requestline.split()
            method = parts[0] if parts else "?"
            target = parts[1] if len(parts) > 1 else "?"
            path = target.split("?", 1)[0]
            # Только безопасные токены: метод и путь не должны содержать
            # управляющие символы или произвольные данные парсера.
            if not method.isalpha() or len(method) > 16 or len(path) > 2048:
                line = "HTTP request"
            elif any(ord(c) < 32 or ord(c) == 127 for c in method + path):
                line = "HTTP request"
            else:
                line = '"%s %s" %s %s' % (method, path, a[1], a[2])
        elif fmt.startswith('code %d, message %s'):
            line = "HTTP parse error %s" % (a[0] if a else "?")
        else:
            line = "HTTP request error"
        sys.stderr.write("%s %s\n" % (time.strftime("%H:%M:%S"), line))
        sys.stderr.flush()

    # ---- helpers ----

    def _request_allowed(self):
        """Защита loopback-сервера от DNS-rebinding и чужих Origin.

        CORS сам по себе не мешает браузеру ОТПРАВИТЬ simple request: он лишь
        запрещает прочитать ответ. Поэтому при чужом Origin запрос отклоняем
        до вызова GigaChat, если он не совпадает с явно разрешённым CORS_ORIGIN.
        """
        host = (self.headers.get("Host") or "").strip()
        try:
            parts = urllib.parse.urlsplit("http://" + host)
            hostname = (parts.hostname or "").lower().rstrip(".")
            port = parts.port
        except ValueError:
            return False
        server_host = self.server.server_address[0]
        loopback_server = server_host in ("127.0.0.1", "::1", "localhost")
        if loopback_server:
            if hostname not in ("127.0.0.1", "localhost", "::1"):
                return False
        elif hostname not in EXTERNAL_HOSTS:
            return False
        if port not in (None, self.server.server_address[1]):
            return False

        origin = (self.headers.get("Origin") or "").strip()
        if origin and origin.lower() == "null":
            return False
        if origin and (not CORS_ORIGIN or origin != CORS_ORIGIN):
            return False
        return True

    def _reject_request(self):
        self.close_connection = True
        self._err(403, "запрос с неразрешённого Origin/Host", "access_denied")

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
        if (self.headers.get("Transfer-Encoding") or "").lower() != "":
            self.close_connection = True
            raise ValueError("поддерживается только Content-Length, chunked-запросы запрещены")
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

    def do_OPTIONS(self):
        if not self._request_allowed():
            return self._reject_request()
        if not CORS_ORIGIN:
            return self._err(403, "CORS выключен", "access_denied")
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers",
                         "Authorization, Content-Type, X-Session-Key, X-Session-Id")
        self.send_header("Access-Control-Max-Age", "600")
        self._cors()
        self.end_headers()

    # ---- GET ----

    def do_GET(self):
        if not self._request_allowed():
            return self._reject_request()
        p = self.path.split("?")[0].rstrip("/")

        if p in ("/health", ""):
            try:
                ok, body = CLIENT.check()
            except Exception as e:
                return self._send_json(503, {"ok": False, "error": str(e)})
            return self._send_json(200, {"ok": ok, "auth": ok,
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
        """Скачивание с CDN с известным клиенту размером и лимитом."""
        try:
            upstream = open_allowed(url, timeout=300)
        except Exception as e:
            return self._err(502, "cdn: %s" % e, "upstream_error")

        with upstream:
            ct = upstream.headers.get("Content-Type") or "application/octet-stream"
            chunked_upstream = (
                (upstream.headers.get("Transfer-Encoding") or "").lower() == "chunked"
            )
            length_header = upstream.headers.get("Content-Length")
            length = None
            if length_header is not None and not chunked_upstream:
                try:
                    length = int(length_header)
                except (TypeError, ValueError):
                    return self._err(502, "некорректный Content-Length от CDN",
                                     "upstream_error")
                if length < 0:
                    return self._err(502, "некорректный Content-Length от CDN",
                                     "upstream_error")
                if length > MAX_FILE:
                    return self._err(502, "файл больше %s" % human_size(MAX_FILE),
                                     "upstream_error")

            if length is not None:
                # Известный размер (включая ноль): стримим без буферизации.
                self._begin_file_response(ct, length)
                self._copy_file_stream(upstream, length)
                return

            # Chunked или close-delimited upstream: сначала узнаём размер.
            # Иначе при превышении лимита клиент мог бы принять обрыв соединения
            # за корректный конец усечённого файла.
            fd, temp_path = tempfile.mkstemp(prefix="giga_download_")
            total = 0
            try:
                with os.fdopen(fd, "wb") as out:
                    while True:
                        chunk = upstream.read(64 * 1024)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > MAX_FILE:
                            return self._err(502, "файл больше %s" % human_size(MAX_FILE),
                                             "upstream_error")
                        out.write(chunk)
                with open(temp_path, "rb") as src:
                    self._begin_file_response(ct, total)
                    self._copy_file_stream(src, total)
            finally:
                try:
                    os.unlink(temp_path)
                except OSError:
                    pass

    def _begin_file_response(self, content_type, length):
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("X-Content-Type-Options", "nosniff")
        self._cors()
        self.end_headers()

    def _copy_file_stream(self, src, length):
        remaining = length
        while remaining:
            chunk = src.read(min(64 * 1024, remaining))
            if not chunk:
                # Клиент увидит IncompleteRead: Content-Length обещал больше.
                break
            self.wfile.write(chunk)
            remaining -= len(chunk)
        self.wfile.flush()

    # ---- POST ----

    def do_POST(self):
        if not self._request_allowed():
            return self._reject_request()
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
            try:
                key = dialog_key(
                    messages, model,
                    header_key=(self.headers.get("X-Session-Key")
                                or self.headers.get("X-Session-Id")),
                    client_id=cid_client,
                    body_key=body.get("conversation_id"),
                )
            except ValueError as e:
                return self._err(400, str(e))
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
            with open_allowed(url, timeout=60) as r, open(path, "wb") as f:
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
    a = ap.parse_args()

    if not os.path.exists(a.state):
        sys.exit("нет state.json: %s\nЗапусти python login.py" % a.state)

    if not is_loopback(a.host):
        if not os.environ.get("GIGA_PROXY_KEY"):
            sys.exit("отказ: слушать %s без GIGA_PROXY_KEY = открытый доступ к аккаунту."
                     % a.host)
        if not EXTERNAL_HOSTS:
            sys.exit("отказ: для внешнего запуска задай GIGA_ALLOWED_HOSTS "
                     "(через запятую), иначе Host-фильтр отклонит все запросы.")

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
