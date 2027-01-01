"""Авторизация в giga.chat: открывает Edge, ждёт ручного входа, сохраняет state.json.

Запуск:
    pip install playwright
    playwright install msedge
    python login.py

Что происходит:
  1. Открывается окно Edge с отдельным профилем (папка `profile/` рядом со скриптом).
  2. Логинишься в giga.chat руками (пароль, код из СМС — что попросит).
  3. Закрываешь окно.
  4. Скрипт выгружает cookie в `state.json` — его читает serve.py.

`profile/` и `state.json` содержат живую сессию аккаунта. Оба в .gitignore,
наружу не отдавать и в репозиторий не коммитить.

Если cookie протухли (сервер отвечает 401/403, /health показывает auth=false) —
просто запусти этот скрипт снова.
"""
import os
import sys
import time

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sys.exit("нет playwright: pip install playwright && playwright install msedge")

HERE = os.path.dirname(os.path.abspath(__file__))
PROFILE = os.path.join(HERE, "profile")
STATE = os.path.join(HERE, "state.json")


def restrict_to_current_user(path, directory=False):
    """На Windows оставляет доступ к секрету только текущему пользователю."""
    if os.name != "nt":
        try:
            os.chmod(path, 0o700 if directory else 0o600)
        except OSError:
            pass
        return
    try:
        import subprocess
        # USERNAME может не совпадать с доменной учётной записью; получаем
        # полное имя из Python, как при ручной настройке ACL.
        user = __import__("getpass").getuser()
        if os.name == "nt" and "\\" not in user:
            user = os.environ.get("USERDOMAIN", "") + "\\" + user
        grant = user + (":(OI)(CI)F" if directory else ":F")
        command = ["icacls", path, "/inheritance:r", "/grant:r", grant]
        if directory:
            command += ["/T", "/C"]
        subprocess.run(
            command, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    except (OSError, subprocess.CalledProcessError) as e:
        print("не удалось ограничить права на %s: %s" % (path, e), flush=True)


def main():
    os.makedirs(PROFILE, exist_ok=True)
    restrict_to_current_user(PROFILE, directory=True)

    with sync_playwright() as p:
        ctx = p.chromium.launch_persistent_context(
            PROFILE,
            channel="msedge",
            headless=False,
            args=["--disable-blink-features=AutomationControlled"],
            viewport={"width": 1400, "height": 950},
            locale="ru-RU",
        )
        page = ctx.pages[0] if ctx.pages else ctx.new_page()
        try:
            page.goto("https://giga.chat/", wait_until="domcontentloaded", timeout=90000)
        except Exception as e:
            print("goto: %s" % e, flush=True)

        print("ОКНО ОТКРЫТО. Логинься в giga.chat. Закрой окно сам, когда закончишь.",
              flush=True)
        try:
            while True:
                time.sleep(2)
                if page.is_closed():
                    print("Окно закрыто пользователем.", flush=True)
                    break
        except KeyboardInterrupt:
            print("Прервано с клавиатуры.", flush=True)

        try:
            ctx.storage_state(path=STATE)
            restrict_to_current_user(STATE)
            print("state.json сохранён: %s" % STATE, flush=True)
        except Exception as e:
            print("не удалось сохранить state.json: %s" % e, flush=True)
        finally:
            try:
                ctx.close()
            except Exception:
                pass

    if not os.path.exists(STATE):
        sys.exit("state.json не создан — логин не завершён")

    import json
    with open(STATE, encoding="utf-8") as f:
        st = json.load(f)
    required = {"_sm_sess", "_sm_user_id", "_sd_user_id"}
    found = set()
    for c in st.get("cookies", []):
        raw_domain = (c.get("domain") or "").lower()
        if (not raw_domain.startswith(".") and raw_domain == "giga.chat"
                and c.get("name") in required):
            found.add(c.get("name"))
    n = len(found)
    if n != len(required):
        sys.exit("в state.json нет минимальных cookie giga.chat: %s"
                 % ", ".join(sorted(required - found)))
    print("cookie для giga.chat: %d. Можно запускать serve.py" % n, flush=True)


if __name__ == "__main__":
    main()
