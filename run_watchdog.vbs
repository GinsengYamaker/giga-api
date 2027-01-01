' giga-api: сторож — проверяет сервер каждые 120 с и поднимает, если упал.
' Пути берутся относительно самого скрипта, поэтому каталог можно клонировать куда угодно.
'
' python.exe ищется по списку кандидатов (первый существующий):
'   1. ..\.venv\Scripts\python.exe      — venv рядом с каталогом проекта
'   2. .\.venv\Scripts\python.exe       — venv внутри каталога
'   3. ..\giga\.venv\Scripts\python.exe — исходная раскладка автора
'   4. python из PATH
'
' Логи в корне проекта: служебный watchdog_out.log и watchdog.log (сам сторож).
' Кавычки собираются через Chr(34): экранирование """" в VBS нечитаемо и легко
' превращается в битую команду.
Option Explicit

Dim fso, sh, here, parent, py, q, cmdline, cand, i
Set fso = CreateObject("Scripting.FileSystemObject")
Set sh = CreateObject("WScript.Shell")

here = fso.GetParentFolderName(WScript.ScriptFullName)
parent = fso.GetParentFolderName(here)
q = Chr(34)

py = ""
cand = Array(parent & "\.venv\Scripts\python.exe", _
            here & "\.venv\Scripts\python.exe", _
            parent & "\giga\.venv\Scripts\python.exe")
For i = 0 To UBound(cand)
    If py = "" And fso.FileExists(cand(i)) Then py = cand(i)
Next
If py = "" Then py = "python"

sh.CurrentDirectory = here

' cmd /c ""C:\путь с пробелами\python.exe" -X utf8 watchdog.py --loop --interval 120 >> watchdog_out.log 2>&1"
cmdline = "cmd /c " & q & q & py & q & " -X utf8 watchdog.py --loop --interval 120 >> watchdog_out.log 2>&1" & q

sh.Run cmdline, 0, False
