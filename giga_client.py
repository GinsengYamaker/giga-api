"""Клиент внутренней API giga.chat.

Авторизация: cookie из state.json (формат Playwright storage_state) или из
файла cookies.txt. Идентификаторы (x-sm-user-id, x-project-id) берутся из
GET /api/giga-back-web/api/v0/users и кешируются.

state.json — единственный файл с секретами, он в .gitignore.
Все детали API — в API_NOTES.md рядом.
"""
import json
import os
import re
import threading
import time
import uuid
import urllib.request
import urllib.error
import urllib.parse

BASE = "https://giga.chat"
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

# Роли агентов. UUID НЕ хардкодятся: они резолвятся через GET /agents при первом
# запросе и кешируются в памяти (см. resolve_agent). Признаки выбраны стабильные:
#   chat      — key == "AGENT_ORCHESTRATOR" (fallback: key == "DEFAULT_WEB")
#   assistant — shortDescription содержит "brain" и "task" (fallback: имя "Brain 3")
# Если GigaChat переименует агентов, UUID можно задать вручную:
#   GIGA_AGENT_CHAT=<uuid>, GIGA_AGENT_ASSIST=<uuid>
# Список всех агентов: GET /v1/agents (прокси отдаёт его как есть).
ROLE_CHAT = "chat"
ROLE_ASSIST = "assistant"

# Минимальный набор, подтверждённый живой проверкой auth + identifiers + agents.
# Остальные cookie giga.chat (analytics, top100, tmr и т.п.) не отправляем.
SESSION_COOKIE_NAMES = frozenset(("_sm_sess", "_sm_user_id", "_sd_user_id"))


class SameHostRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Не отправляет Cookie на другой хост и не понижает HTTPS до HTTP."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        old = urllib.parse.urlsplit(req.full_url)
        new = urllib.parse.urlsplit(urllib.parse.urljoin(req.full_url, newurl))
        if (new.scheme != "https" or new.hostname != old.hostname
                or (new.port or 443) != (old.port or 443)):
            raise urllib.error.HTTPError(
                req.full_url, code, "cross-host redirect refused", headers, fp)
        absolute = urllib.parse.urljoin(req.full_url, newurl)
        redirected = super().redirect_request(req, fp, code, msg, headers, absolute)
        if redirected is not None and redirected.host != req.host:
            raise urllib.error.HTTPError(
                req.full_url, code, "cross-host redirect refused", headers, fp)
        return redirected


_OPENER = urllib.request.build_opener(SameHostRedirectHandler)


def open_same_host(req, timeout):
    return _OPENER.open(req, timeout=timeout)


class GigaError(Exception):
    def __init__(self, msg, code=0, body=""):
        super().__init__(msg)
        self.code = code
        self.body = body


class GigaClient:
    def __init__(self, state_path, timeout=180):
        self.state_path = state_path
        self.timeout = timeout
        self._lock = threading.Lock()
        self._ids = None          # (user_id, project_id)
        self._cookie = None
        self._agents = None       # список агентов из /agents
        self._role_ids = {}       # {роль: uuid}
        self.reload_auth()

    # ---------- авторизация ----------

    def reload_auth(self):
        with open(self.state_path, encoding="utf-8") as f:
            st = json.load(f)
        jar = []
        for c in st.get("cookies", []):
            raw_domain = (c.get("domain") or "").lower()
            dom = raw_domain.lstrip(".")
            # Только host-only cookie самого giga.chat из минимального
            # сессионного набора. Domain/поддомены и analytics не отправляем.
            if (not raw_domain.startswith(".") and dom == "giga.chat"
                    and c.get("name") in SESSION_COOKIE_NAMES):
                jar.append("%s=%s" % (c["name"], c["value"]))
        if not jar:
            raise GigaError("в state.json нет минимальных cookie giga.chat: %s"
                            % ", ".join(sorted(SESSION_COOKIE_NAMES)))
        self._cookie = "; ".join(jar)
        self._ids = None
        self._agents = None
        self._role_ids = {}
        return len(jar)

    def _headers(self, app="neo", version="0.18.3", stream=False, referer=None):
        uid, pid = self.identifiers()
        h = {
            "Cookie": self._cookie,
            "x-application-name": "gigachat-b2c-web-neo" if app == "neo" else "gigachat-b2c-web",
            "x-application-version": version,
            "x-user-timezone": "Europe/Moscow",
            "x-request-id": str(uuid.uuid4()),
            "x-project-id": pid,
            "x-sm-user-id": uid,
            "Accept": "text/event-stream, application/json" if stream else "application/json",
            "User-Agent": UA,
            "Origin": BASE,
            "Referer": referer or (BASE + "/"),
        }
        if stream:
            h["Content-Type"] = "application/json; charset=utf-8"
        return h

    def identifiers(self):
        """(x-sm-user-id, x-project-id) — кешируется.

        Ловушка: /api/giga-back-web/api/v0/users сам требует x-project-id (403),
        а узнать его можно только там. Решение — /api/profile/api/v0/users:
        отдаёт и `id`, и `gigachatId`, и НЕ требует ни project-id, ни sm-user-id.
        """
        if self._ids:
            return self._ids
        h = {
            "Cookie": self._cookie,
            "x-application-name": "gigachat-b2c-web-neo",
            "x-application-version": "0.18.3",
            "x-user-timezone": "Europe/Moscow",
            "x-request-id": str(uuid.uuid4()),
            "Accept": "application/json",
            "User-Agent": UA,
            "Referer": BASE + "/",
        }
        code, body = self._raw("GET", "/api/profile/api/v0/users", None, h)
        if code != 200:
            raise GigaError("не удалось получить /profile/users: HTTP %s" % code, code, body[:500])
        d = json.loads(body)
        uid = d.get("id")
        pid = d.get("gigachatId")
        if not uid or not pid:
            raise GigaError("в ответе /profile/users нет id/gigachatId: %s" % body[:300])
        self._ids = (uid, pid)
        return self._ids

    def _cookie_user_id(self):
        m = re.search(r"(?:^|;\s*)_sm_user_id=([^;]+)", self._cookie or "")
        if not m:
            raise GigaError("в cookie нет _sm_user_id — нужна живая сессия giga.chat")
        return m.group(1)

    # ---------- агенты ----------

    def agents(self, size=50):
        """Список агентов аккаунта из GET /agents (кешируется)."""
        if self._agents:
            return self._agents
        h = self._headers()
        code, body = self._raw("GET",
                               "/api/giga-back-web/api/v0/agents?page=0&size=%d" % size,
                               None, h)
        if code != 200:
            raise GigaError("не удалось получить /agents: HTTP %s" % code, code, body[:400])
        try:
            items = json.loads(body).get("content") or []
        except Exception as e:
            raise GigaError("плохой ответ /agents: %s" % e)
        self._agents = items
        return items

    def resolve_agent(self, role):
        """UUID агента по роли ("chat" / "assistant"). Кешируется.

        Переменные окружения GIGA_AGENT_CHAT / GIGA_AGENT_ASSIST перекрывают
        автопоиск — на случай, если GigaChat переименует агентов.
        """
        env = {"chat": os.environ.get("GIGA_AGENT_CHAT"),
               "assistant": os.environ.get("GIGA_AGENT_ASSIST")}
        if env.get(role):
            return env[role]

        cache = getattr(self, "_role_ids", None) or {}
        if role in cache:
            return cache[role]

        items = self.agents()
        found = None

        if role == "chat":
            # Оркестратор: сначала стабильный key, затем дефолтный агент веб-чата
            for keys in (("AGENT_ORCHESTRATOR",), ("DEFAULT_WEB",)):
                for a in items:
                    if a.get("key") in keys:
                        found = a.get("id")
                        break
                if found:
                    break
            if not found:
                # движок: агент с обработкой картинок
                for a in items:
                    if (a.get("type") == "SYSTEM"
                            and "MODEL_IMAGE_PROCESSING" in (a.get("featureFlags") or [])):
                        found = a.get("id")
                        break
        elif role == "assistant":
            # Режим task/ассистент. В аккаунте три brain-агента: "brain2",
            # "brain_deep_research" и нужный "Brain 3" (shortDescription =
            # "Brain 3 для режима task"). Различаем по описанию режима task,
            # затем по точному имени, затем по key.
            for a in items:
                desc = (a.get("shortDescription") or "").lower()
                if a.get("type") == "SYSTEM" and "task" in desc and "brain" in desc:
                    found = a.get("id")
                    break
            if not found:
                for a in items:
                    if (a.get("name") or "").strip().lower() == "brain 3":
                        found = a.get("id")
                        break
            if not found:
                for a in items:
                    if a.get("key") == "BRAIN_3":
                        found = a.get("id")
                        break

        if not found:
            raise GigaError("не нашёл агента для роли %r в списке (%d шт). "
                            "Задай UUID через GIGA_AGENT_%s"
                            % (role, len(items), role.upper()))

        cache[role] = found
        self._role_ids = cache
        return found

    def check(self):
        h = self._headers()
        code, body = self._raw("GET", "/api/check", None, h)
        ok = code == 200 and '"result":true' in body.replace(" ", "")
        return ok, body[:300]

    def limits(self):
        h = self._headers()
        code, body = self._raw("GET", "/api/giga-billing-web/api/v0/limits", None, h)
        if code != 200:
            raise GigaError("limits HTTP %s" % code, code, body[:300])
        d = json.loads(body)
        out = {}
        for it in d.get("limitData", []):
            out[it.get("featureKey")] = {
                "used": it.get("counter"),
                "limit": it.get("limit"),
                "period": it.get("periodType"),
            }
        return out

    # ---------- низкий уровень ----------

    def _raw(self, method, path, body, headers, retries=2):
        """Запрос с повтором на временных сетевых сбоях (DNS, обрыв).

        getaddrinfo failed / WinError 10053 случаются спорадически у российских
        хостеров — один-два повтора с паузой обычно лечат.
        """
        url = BASE + path
        data = None
        if body is not None:
            data = body.encode("utf-8") if isinstance(body, str) else body
        last = None
        for attempt in range(retries + 1):
            req = urllib.request.Request(url, data=data, headers=headers, method=method)
            try:
                with open_same_host(req, timeout=self.timeout) as r:
                    return r.status, r.read().decode("utf-8", errors="replace")
            except urllib.error.HTTPError as e:
                return e.code, e.read().decode("utf-8", errors="replace")
            except Exception as e:
                last = e
                if attempt < retries:
                    time.sleep(1.5 * (attempt + 1))
                    continue
                raise GigaError("сеть: %s" % last)

    # ---------- отправка сообщения ----------

    def send(self, text, agent=None, files=None, reasoning=False,
             session_id=None, on_delta=None):
        """Отправить сообщение. Возвращает dict.

        session_id=None -> создаёт новый чат (POST /sessions/request).
        on_delta(text) -> колбэк для стриминга.
        agent=None -> роль "chat" (резолвится через resolve_agent).
        Возвращает {"session_id", "text", "content_types", "file_ids", "raw_messages"}.
        """
        if not agent:
            agent = self.resolve_agent(ROLE_CHAT)
        payload = {"text": text, "agent": agent}
        if files:
            payload["files"] = files
        if reasoning:
            payload["featureFlags"] = ["REASONING"]

        path = ("/api/giga-back-web/api/v0/sessions/request" if not session_id
                else "/api/giga-back-web/api/v0/sessions/%s/request" % session_id)
        h = self._headers(stream=True)
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")

        req = urllib.request.Request(BASE + path, data=data, headers=h, method="POST")
        sess = session_id
        deltas = []
        final = None
        try:
            with open_same_host(req, timeout=self.timeout) as r:
                for raw in r:
                    line = raw.decode("utf-8", errors="replace").strip()
                    if not line.startswith("data:"):
                        continue
                    try:
                        ev = json.loads(line[5:])
                    except Exception:
                        continue
                    if ev.get("sessionId"):
                        sess = ev["sessionId"]
                    d = ev.get("delta")
                    if d:
                        deltas.append(d)
                        if on_delta:
                            on_delta(d)
                    if ev.get("status") == "READY" and ev.get("message"):
                        final = ev["message"]
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", errors="replace")
            raise GigaError("sessions/request HTTP %s: %s" % (e.code, body[:400]), e.code, body)

        msg = final or {}
        text_out = msg.get("value") or "".join(deltas)
        file_ids = []
        for c in (msg.get("content") or []):
            for fid in (c.get("fileIds") or []):
                file_ids.append(fid)
        return {
            "session_id": sess,
            "text": text_out,
            "streamed": bool(deltas),
            "content_types": msg.get("contentTypes") or [],
            "file_ids": file_ids,
            "message": msg,
        }

    # ---------- история ----------

    def messages(self, session_id, size=50):
        h = self._headers()
        code, body = self._raw(
            "GET",
            "/api/giga-back-web/api/v0/sessions/%s/messages?page=0&size=%d&sort=createdAt,DESC"
            % (session_id, size), None, h)
        if code != 200:
            raise GigaError("messages HTTP %s" % code, code, body[:300])
        d = json.loads(body)
        return d.get("content") if isinstance(d, dict) else d

    def sessions(self, size=20):
        h = self._headers()
        code, body = self._raw(
            "GET", "/api/giga-back-web/api/v0/sessions?page=0&size=%d" % size, None, h)
        if code != 200:
            raise GigaError("sessions HTTP %s" % code, code, body[:300])
        d = json.loads(body)
        return d.get("content") if isinstance(d, dict) else d

    # ---------- вложения ----------

    def _multipart(self, filename, mime, content):
        boundary = "----GigaBoundary" + uuid.uuid4().hex[:16]
        parts = []
        parts.append(("--" + boundary).encode())
        parts.append(('Content-Disposition: form-data; name="file"; filename="%s"' % filename).encode())
        parts.append(("Content-Type: " + mime).encode())
        parts.append(b"")
        parts.append(content)
        parts.append(("--" + boundary + "--").encode())
        parts.append(b"")
        return b"\r\n".join(parts), boundary

    def upload(self, file_path, mime=None):
        """Двухшаговая загрузка. Возвращает dict для поля files[]."""
        import mimetypes
        name = os.path.basename(file_path)
        if not mime:
            mime = mimetypes.guess_type(name)[0] or "application/octet-stream"
        ftype = "IMAGE" if mime.startswith("image/") else "FILE"

        # шаг 1
        h = self._headers()
        h["Content-Type"] = "application/json"
        code, body = self._raw("POST", "/api/attachments/api/v0/gc/otr",
                               json.dumps({"fileType": ftype}), h)
        if code not in (200, 201):
            raise GigaError("otr HTTP %s: %s" % (code, body[:300]), code, body)
        otr = json.loads(body)["otrId"]

        # шаг 2
        with open(file_path, "rb") as f:
            content = f.read()
        mp, boundary = self._multipart(name, mime, content)
        uid, pid = self.identifiers()
        h2 = {
            "Cookie": self._cookie,
            "x-application-name": "gigachat-b2c-web-neo",
            "x-application-version": "0.18.3",
            "x-user-timezone": "Europe/Moscow",
            "x-request-id": str(uuid.uuid4()),
            "x-project-id": pid,
            "x-sm-user-id": uid,
            "x-file-size": str(len(content)),
            "x-file-type": mime,
            "x-file-name": urllib.parse.quote(name),
            "Accept": "application/json",
            "User-Agent": UA,
            "Referer": BASE + "/",
            "Content-Type": "multipart/form-data; boundary=" + boundary,
        }
        code, body = self._raw(
            "POST", "/api/attachments-upload/api/v0/gc/otr/" + otr, mp, h2)
        if code not in (200, 201):
            raise GigaError("upload HTTP %s: %s" % (code, body[:300]), code, body)
        d = json.loads(body)
        return {
            "hash": d["hash"],
            "path": d["key"],
            "bucket": d["bucket"],
            "storage": "ATTACHMENTS",
        }

    # ---------- картинка: где лежит файл ----------

    def image_urls(self, session_id, limit=50):
        """URL картинок из истории сообщений.

        В сообщении есть files[]:
          {"id": "...", "mimeType": "image/jpeg", "storage": "ADVANCED",
           "name": "<uuid>.jpg",
           "key": "<rootId>/<fileId>.jpg", "access": "PUBLIC"}

        ВАЖНО: `key` УЖЕ содержит rootId — приклеивать его второй раз нельзя,
        иначе 404. URL = https://gc2.cdn.giga.chat/<key>.

        storage=GPT_STORAGE — старые файлы, могут быть удалены (404).
        storage=ADVANCED — живые.
        """
        out = []
        for m in self.messages(session_id, limit) or []:
            for f in (m.get("files") or []):
                key = f.get("key")
                if not key:
                    continue
                if not key.startswith("http"):
                    if "/" not in key:
                        uid, _ = self.identifiers()
                        key = uid + "/" + key
                    key = "https://gc2.cdn.giga.chat/" + key
                if key not in out:
                    out.append(key)
        return out

    # совместимость со старым именем
    image_url_from_messages = image_urls

    def video_create(self, query, fmt="HORIZONTAL", resolution="HD",
                     duration=5, sound=True):
        h = self._headers(app="video", version="0.5.3",
                          referer=BASE + "/tools/video/create")
        h["Content-Type"] = "application/json"
        payload = {"query": query, "format": fmt, "resolution": resolution,
                   "videoDuration": duration, "soundSetting": sound}
        code, body = self._raw("POST", "/api/gigaadmin/api/v0/async/video",
                               json.dumps(payload, ensure_ascii=False), h)
        if code != 200:
            raise GigaError("video create HTTP %s: %s" % (code, body[:300]), code, body)
        return json.loads(body)

    def video_status(self, video_id):
        h = self._headers(app="video", version="0.5.3",
                          referer=BASE + "/tools/video/create")
        code, body = self._raw("GET", "/api/gigaadmin/api/v0/content/" + video_id, None, h)
        if code != 200:
            raise GigaError("video status HTTP %s" % code, code, body[:300])
        return json.loads(body)

    def video_wait(self, video_id, timeout=900, poll=10, on_tick=None):
        t0 = time.time()
        while time.time() - t0 < timeout:
            d = self.video_status(video_id)
            st = d.get("status")
            if on_tick:
                on_tick(st, int(time.time() - t0))
            if st == "READY":
                return d
            if st in ("FAILED", "ERROR", "CANCELLED"):
                raise GigaError("видео в статусе %s" % st)
            time.sleep(poll)
        raise GigaError("видео не готово за %ds" % timeout)


import urllib.parse  # noqa: E402  (нужен в upload)
