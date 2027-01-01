"""Локальные проверки сторожа; запуск процессов подменяется заглушкой."""
import json
import os
import sys

PROJECT = sys.argv[1]
sys.path.insert(0, PROJECT)
import watchdog

results = []


def check(name, condition, detail=""):
    results.append(bool(condition))
    print(("PASS " if condition else "FAIL ") + name + ((" | " + detail) if detail else ""))


real_health = watchdog.health
real_busy = watchdog.port_busy
real_launch = watchdog.launch
messages = []
real_log = watchdog.log
watchdog.log = messages.append

try:
    watchdog.health = lambda: (False, {"ok": False, "auth": False, "sessions_cached": 0})
    watchdog.port_busy = lambda: True
    watchdog.launch = lambda: (_ for _ in ()).throw(AssertionError("нельзя перезапускать"))
    rc = watchdog.once()
    check("auth=false не вызывает перезапуск", rc == 2, "rc=%d" % rc)
    check(" upstream не пишется в лог сторожа",
          all("result" not in message and "internalNetwork" not in message
              for message in messages), str(messages))

    messages.clear()
    watchdog.health = lambda: (True, {"ok": True, "auth": True, "sessions_cached": 0})
    rc = watchdog.once()
    check("здоровая сессия не требует действий", rc == 0, "rc=%d" % rc)

    messages.clear()
    old_auth = '{"internalNetwork":false,"result":false}'
    watchdog.health = lambda: (False, {"ok": False, "auth": old_auth, "sessions_cached": 0})
    watchdog.port_busy = lambda: True
    watchdog.launch = lambda: (_ for _ in ()).throw(AssertionError("нельзя перезапускать"))
    rc = watchdog.once()
    check("старый auth=false тоже распознаётся", rc == 2, "rc=%d" % rc)
    check("старый сырой auth не попадает в лог",
          all("internalNetwork" not in message and old_auth not in message
              for message in messages), str(messages))
    messages.clear()
    legacy_auth = '{"internalNetwork":false,"result":false}'
    watchdog.health = lambda: (False, {"ok": True, "auth": legacy_auth, "sessions_cached": 0})
    watchdog.port_busy = lambda: True
    watchdog.launch = lambda: (_ for _ in ()).throw(AssertionError("нельзя перезапускать"))
    rc = watchdog.once()
    check("старый ok=true + result=false распознаётся", rc == 2, "rc=%d" % rc)
    check("старый upstream не попадает в лог",
          all("internalNetwork" not in message and legacy_auth not in message
              for message in messages), str(messages))
    check("health отбрасывает старый result=false",
          watchdog.health.__code__ is not None and watchdog.auth_failed(
              {"ok": True, "auth": legacy_auth, "sessions_cached": 0}),
          "auth_failed не распознал result=false")
finally:
    watchdog.health = real_health
    watchdog.port_busy = real_busy
    watchdog.launch = real_launch
    watchdog.log = real_log

print("\nИТОГО: %d/%d" % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)
