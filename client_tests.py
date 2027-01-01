"""Локальные проверки GigaClient: cookie и redirect. Сеть не используется."""
import json
import os
import sys
import tempfile
import urllib.error
import urllib.request

PROJECT = sys.argv[1]
sys.path.insert(0, PROJECT)
import giga_client as gc

results = []


def check(name, condition, detail=""):
    results.append(bool(condition))
    print(("PASS " if condition else "FAIL ") + name + ((" | " + detail) if detail else ""))


# Домены cookie: подстрока не должна захватывать sber.ru или evil-хосты.
state = {
    "cookies": [
        {"domain": ".giga.chat", "name": "_sm_sess", "value": "fake-domain"},
        {"domain": "giga.chat", "name": "_sm_sess", "value": "fake-session"},
        {"domain": "giga.chat", "name": "_sm_user_id", "value": "fake-user"},
        {"domain": "giga.chat", "name": "_sd_user_id", "value": "fake-sd"},
        {"domain": "giga.chat", "name": "analytics", "value": "fake-analytics"},
        {"domain": "api.giga.chat", "name": "_sm_sess", "value": "fake-sub"},
        {"domain": "id.sber.ru", "name": "sber", "value": "fake-sber"},
        {"domain": "giga.chat.evil.example", "name": "evil", "value": "fake-evil"},
        {"domain": "notgiga.chat", "name": "suffix", "value": "fake-suffix"},
    ]
}
fd, path = tempfile.mkstemp(suffix=".json")
try:
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(state, f)
    client = gc.GigaClient(path)
    names = {part.split("=", 1)[0] for part in client._cookie.split("; ")}
    check("cookie только минимальный набор giga.chat",
          names == {"_sm_sess", "_sm_user_id", "_sd_user_id"}, str(sorted(names)))
finally:
    os.unlink(path)


handler = gc.SameHostRedirectHandler()
headers = {}


def redirect(url, target):
    req = urllib.request.Request(url, headers={"Cookie": "fake-session"})
    return handler.redirect_request(req, None, 302, "Found", headers, target)


try:
    redirected = redirect("https://giga.chat/api/start", "/api/next")
    check("redirect на тот же хост разрешён",
          redirected is not None and redirected.full_url == "https://giga.chat/api/next",
          redirected.full_url if redirected else "None")
except Exception as e:
    check("redirect на тот же хост разрешён", False, repr(e))

for name, target in (
    ("чужой хост", "https://evil.example/steal"),
    ("HTTPS -> HTTP", "http://giga.chat/api/next"),
    ("другой порт", "https://giga.chat:8443/api/next"),
):
    try:
        redirect("https://giga.chat/api/start", target)
        check("redirect запрещён: " + name, False, "исключения не было")
    except urllib.error.HTTPError:
        check("redirect запрещён: " + name, True)
    except Exception as e:
        check("redirect запрещён: " + name, False, repr(e))

print("\nИТОГО: %d/%d" % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)
