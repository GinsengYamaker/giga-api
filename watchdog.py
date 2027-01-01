"""Сторож для giga-api: проверяет /health и поднимает сервер, если упал.

Запускается из Планировщика раз в 2 минуты (задача GigaApiWatchdog) или вручную:

    python watchdog.py            # одна проверка
    python watchdog.py --loop     # крутиться постоянно

Логика: GET http://127.0.0.1:8790/health. Если ответ 200 и ok=true — ничего не делает.
Если порт молчит — запускает run_service.vbs через wscript (скрыто, родитель wscript,
не ZCode) и ждёт до 40 с подъёма.

Почему не перезапускает бесконечно: если сервер падает из-за протухшей cookie,
перезапуск не поможет — в лог пишется предупреждение с просьбой обновить login.
"""
import argparse
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

BASE = os.path.dirname(os.path.abspath(__file__))
PORT = 8790
HEALTH = "http://127.0.0.1:%d/health" % PORT
LOG = os.path.join(BASE, "watchdog.log")
VBS = os.path.join(BASE, "run_service.vbs")
LOCK = os.path.join(BASE, ".watchdog.lock")
MAX_LOG = 2 * 1024 * 1024


def log(msg):
    line = "%s %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg)
    try:
        if os.path.exists(LOG) and os.path.getsize(LOG) > MAX_LOG:
            os.replace(LOG, LOG + ".1")
    except Exception:
        pass
    try:
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(line)
        print(line.rstrip(), flush=True)
    except Exception:
        pass


def auth_failed(d):
    """Распознаёт новый и старый форматы /health без вывода upstream."""
    auth_value = d.get("auth")
    if auth_value is False:
        return True
    if isinstance(auth_value, str):
        if '"result":false' in auth_value.replace(" ", ""):
            return True
    return '"result":false' in json.dumps(d).replace(" ", "")


def health(timeout=6):
    """True — сервер отвечает и авторизация жива."""
    try:
        with urllib.request.urlopen(HEALTH, timeout=timeout) as r:
            d = json.loads(r.read().decode("utf-8"))
        return bool(d.get("ok")) and not auth_failed(d), d
    except Exception as e:
        return False, {"error": str(e)}


def port_busy(timeout=2):
    import socket
    s = socket.socket()
    s.settimeout(timeout)
    try:
        s.connect(("127.0.0.1", PORT))
        return True
    except Exception:
        return False
    finally:
        s.close()


def launch():
    if not os.path.exists(VBS):
        log("НЕТ run_service.vbs: %s" % VBS)
        return False
    try:
        subprocess.run(["wscript.exe", VBS], cwd=BASE, timeout=20,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        log("запущен run_service.vbs")
        return True
    except Exception as e:
        log("не смог запустить VBS: %s" % e)
        return False


def acquire_lock():
    """Не даём двум сторожам поднимать сервер одновременно."""
    os.makedirs(os.path.dirname(LOCK), exist_ok=True)
    try:
        if os.path.exists(LOCK):
            age = time.time() - os.path.getmtime(LOCK)
            if age < 120:
                return False
        open(LOCK, "w").write(str(os.getpid()))
        return True
    except Exception:
        return True


def release_lock():
    try:
        os.remove(LOCK)
    except Exception:
        pass


def once():
    ok, d = health()
    if ok:
        return 0

    # Сервер отвечает, но авторизация не активна: перезапуск не поможет.
    # Новый формат: ok=false, auth=false. Старый формат: ок может быть true,
    # а auth — сырой JSON upstream с result=false. Не пишем его содержимое в лог.
    auth_value = d.get("auth")
    failed = auth_failed(d)
    if (d.get("ok") is not True or failed) and (
            "sessions_cached" in d or "auth" in d or "result" in json.dumps(d)):
        log("сервер жив, но авторизация не активна")
        log("ПОЧИНИ РУКАМИ: запусти python login.py и обнови state.json")
        return 2

    if port_busy():
        log("порт %d занят, но /health не отвечает — жду" % PORT)
        return 1

    if not acquire_lock():
        log("уже идёт другой запуск, пропускаю")
        return 1
    try:
        log("сервер не отвечает — поднимаю")
        if not launch():
            return 1
        for i in range(20):
            time.sleep(2)
            ok, d = health()
            if ok:
                log("поднялся за %d с" % ((i + 1) * 2))
                return 0
        log("не поднялся за 40 с, смотри serve_out.log")
        return 1
    finally:
        release_lock()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--loop", action="store_true", help="крутиться постоянно")
    ap.add_argument("--interval", type=int, default=120)
    a = ap.parse_args()

    if not a.loop:
        sys.exit(once())

    log("watchdog loop start, interval=%ds" % a.interval)
    while True:
        try:
            once()
        except Exception as e:
            log("ошибка цикла: %s" % e)
        time.sleep(a.interval)


if __name__ == "__main__":
    main()
