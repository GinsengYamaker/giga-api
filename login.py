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


def main():
    os.makedirs(PROFILE, exist_ok=True)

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
    n = sum(1 for c in st.get("cookies", [])
            if "giga.chat" in c.get("domain", "") or "sber.ru" in c.get("domain", ""))
    if not n:
        sys.exit("в state.json нет cookie giga.chat — логин не удался")
    print("cookie для giga.chat: %d. Можно запускать serve.py" % n, flush=True)


if __name__ == "__main__":
    main()
