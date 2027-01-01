# giga-api — снятая внутренняя API giga.chat (справочник)

Снято 30.12.2026 перехватом живого трафика (свой аккаунт, профиль Edge).
Версия фронта на момент съёма: **0.18.3** (в отчёте от 17.12 было 0.17.5 — версия в заголовке важна).

---

## 1. Авторизация

Два способа получить cookie:

- **Готовый файл:** `state.json` (формат Playwright `storage_state`) — массив `cookies[]`, склеить `name=value` для домена `giga.chat`.
- **Playwright:** постоянный профиль браузера, `launch_persistent_context(channel="msedge")`, затем `context.storage_state(path="state.json")`.

Проверка живости:

```
GET https://giga.chat/api/check
→ {"internalNetwork":false,"invalidNetwork":false,"location":"RU","result":true}
```

## 2. Идентификаторы

Оба **не хардкодить** — вытаскивать из `GET /api/giga-back-web/api/v0/users`:

| Заголовок | Откуда |
|---|---|
| `x-sm-user-id` | поле `id` из `/users` (или cookie `_sm_user_id`) |
| `x-project-id` | поле `gigachatId` из `/users` |

`gigachatId` = `id` проекта, это и есть `x-project-id`.

## 3. Обязательные заголовки

```
x-application-name: gigachat-b2c-web-neo
x-application-version: 0.18.3
x-user-timezone: Europe/Moscow
x-request-id: <новый UUID на каждый запрос>
x-project-id: <gigachatId>
x-sm-user-id: <id>
Content-Type: application/json; charset=utf-8
accept: text/event-stream, application/json
Origin: https://giga.chat
Referer: https://giga.chat/
```

Без `x-request-id` → `SM-CGW-E100`. Без `x-project-id` → `SM-CGW-E34` (403).

## 4. Отправка сообщения — ГЛАВНОЕ

**Два разных пути:**

| Путь | Что делает |
|---|---|
| `POST /api/giga-back-web/api/v0/sessions/request` | **создаёт новый чат И отправляет** — без ID. Это то, что делает фронт по «Новый чат» |
| `POST /api/giga-back-web/api/v0/sessions/{sessionId}/request` | продолжает существующий чат |

> `POST /api/giga-back-web/api/v0/sessions` (создание пустой сессии) закрыто фичей
> `ASSISTANT_REQUEST` → 423. Не использовать. Новый чат = `sessions/request` без ID.

Тело:

```json
{"text":"привет","agent":"<uuid агента из GET /agents>"}
```

`agent` — модель. Поле `model` **игнорируется** (проверено: с `"model":"GigaChat-3-Ultra"` всё равно
возвращается тот же агент). Модель выбирается только агентом.

### Переключатель «Быстрый / Продуманный ответ» — снят 30.12.2026

Разница только в теле, одно поле:

| Режим | Тело |
|---|---|
| Быстрый ответ | `{"text":"123","agent":"<uuid>"}` |
| Продуманный ответ | `{"text":"123","agent":"<uuid>","featureFlags":["REASONING"]}` |

Сервер подтверждает: `featureFlags:["REASONING"]` возвращается в `session` и в `message`.
Отдельного JSON-поля с «мыслями» в коротком ответе не наблюдалось — проверить на длинном промпте
(возможно, приходит в `contentDelta` с другим `role`, либо reasoning склеен в `value`).

### Как найти UUID агента

UUID у каждого аккаунта свои и могут смениться — **хардкодить нельзя**. Список берётся из
`GET /api/giga-back-web/api/v0/agents?page=0&size=50` (28 агентов, есть пагинация).
Полезные признаки для выбора:

| Что нужно | Признак в ответе `/agents` |
|---|---|
| Обычный чат (текст + картинки) | `key == "AGENT_ORCHESTRATOR"` (fallback `key == "DEFAULT_WEB"`) |
| Режим «Ассистент» / task | `shortDescription` содержит `brain` и `task` (fallback `name == "Brain 3"`) |

Осторожно: в аккаунте есть ещё `brain2` («Новый ИИ-Помощник») и `brain_deep_research` —
это другие агенты, по подстроке `brain` их легко спутать.

Прокси делает этот резолвинг сам (`GigaClient.resolve_agent`) и кеширует результат;
посмотреть выбор можно через `GET /v1/agents`. Перекрыть вручную —
переменные `GIGA_AGENT_CHAT` / `GIGA_AGENT_ASSIST`.

### Режим «Ассистент» — снят 30.12.2026

Переключатель **Чат / Ассистент** вверху страницы. Это НЕ отдельный API — тот же
`sessions/request`, отличается только `agent`:

```json
{"text":"что ты можешь?","agent":"<uuid агента Brain 3>"}
```

Признаки ассистентской сессии (из `GET /sessions/{id}`):

```json
{"type":"DEFAULT","agent":"<uuid>",
 "model":"GigaChat-4-708B-A41B","systemPromptUsed":true,
 "agentData":{"version":1},"settings":{},
 "usedTools":["memory_search","self_knowledge_brain"]}
```

- `systemPromptUsed: true` — сервер подставляет большой системный промпт.
- `usedTools` — инструменты, которые реально сработали. `memory_search` +
  `self_knowledge_brain` = поиск по памяти и по базе знаний о самом ГигаЧате;
  отсюда «Проверил справку о Гигачате» в ответе.
- Контекст всех предыдущих чатов подтягивается этими инструментами, а не общей историей.

**Для прокси:** режим выбирается одним `agent`. Никаких доп. полей не нужно.

### Видео — отдельный API, снят 30.12.2026

Вкладка `/tools/video/create`, микрофронт `gigachat-video-tool/0.5.3`.
**Другие заголовки**, чем у чата:

```
x-application-name: gigachat-b2c-web      ← без -neo
x-application-version: 0.5.3              ← версия видео-сервиса
```

Создание:

```
POST /api/gigaadmin/api/v0/async/video     (accept: application/json, НЕ SSE)
{"query":"сгенерируй новогодник ролик с котом","format":"HORIZONTAL",
 "resolution":"HD","videoDuration":5,"soundSetting":true}
```

Ответ 200:

```json
{"id":"<videoId>","status":"IN_PROGRESS","type":"VIDEO",
 "name":"Новогодний кот в шапке Санты","format":"HORIZONTAL","resolution":"HD",
 "videoDuration":5,"soundSetting":true,"readyEstimationSeconds":30,
 "readyEstimationTime":"<ISO-время>",
 "textData":{"userInput":"сгенерируй новогодник ролик с котом"},
 "files":[{"id":"<fileId>","type":"VIDEO","status":"IN_PROGRESS",
           "sourceType":"MODEL_GENERATED","storage":"ADVANCED"}]}
```

Опрос статуса (фронт долбит его постоянно):

```
GET /api/gigaadmin/api/v0/content/{id}
GET /api/gigaadmin/api/v0/content?type=VIDEO&status=INIT&status=IN_PROGRESS&id={id}&surface=WEB&size=1
GET /api/gigaadmin/api/v0/content?type=VIDEO&subType=DEFAULT&surface=WEB&surface=WEB_MOBILE&page=0&size=16&sort=createdAt%2CDESC
```

Параметры: `format` = `HORIZONTAL` (16:9) | (вертикальный — уточнить), `resolution` = `HD`,
`videoDuration` = 5, `soundSetting` = bool. Генерация реально ~8 минут (сервер обещает 30 с —
врёт). Лимит 10/день.

Готовый файл (проверено 30.12.2026, `status: READY`):

```
GC.cdn.giga.chat/{x-sm-user-id}/{fileId}.mp4
```
→ `HTTP 200`, `Content-Type: video/mp4`, `Content-Length: 812853`,
`Content-Disposition: attachment`. Скачивается **без cookie** — обычный CDN.
В `files[]` два элемента: `type: VIDEO` (mp4) и `type: IMAGE` (превью jpg).

## 5. Ответ — SSE

Поток `text/event-stream`, строки `data:{json}`. Три типа событий:

1. **ACCEPTED** — есть `sessionId` (новый чат), `requestMessageId`:
   ```json
   {"sessionId":"...","session":{"id":"...","agent":"..."},"requestMessageId":"...",
    "requestMessage":{"id":"...","xRequestId":"..."},
    "message":{"id":"...","role":"MODEL","status":"IN_PROGRESS"},"status":"ACCEPTED"}
   ```
2. **IN_PROGRESS** с `delta` — кусок текста для стриминга:
   ```json
   {"delta":"Привет. Готов к задаче.","status":"IN_PROGRESS",
    "contentDelta":[{"role":"ASSISTANT","delta":"..."}]}
   ```
3. **READY/ACTIVE** — финальное сообщение целиком:
   ```json
   {"sessionId":"...","message":{"id":"...","role":"MODEL","status":"ACTIVE",
    "value":"Привет. Готов к задаче.","content":[{"role":"ASSISTANT","value":"..."}]},
    "status":"READY"}
   ```

Между событиями бывает `:keep-alive`.

**Кодировка:** при чтении сырым curl кириллица выглядит как `ÐŸÑ€Ð¸Ð²ÐµÑ‚` — это UTF-8,
прочитанный как latin-1. Парсить как UTF-8, всё нормально.

## 5а. История и системный промпт — ГЛАВНОЕ ОГРАНИЧЕНИЕ

Проверено 30.12.2026 четырьмя способами. **Историю через API передать НЕЛЬЗЯ.**

| Способ | Результат |
|---|---|
| `messages` в теле `sessions/request` | HTTP 200, но **молча игнорируется** (спросил число из «истории» → «Не помню») |
| `history` в теле | HTTP 200, игнорируется |
| `systemPrompt` в теле | **HTTP 400** `"Системный промпт в запросе пользователя запрещен"` |
| `POST /sessions` с `messages` | 423, нужна фича `ASSISTANT_REQUEST` |

Следствия для OpenAI-совместимого прокси:

1. **`system`/`developer` сообщения выбросить.** GigaChat их физически не принимает — 400.
   Единственный способ — склеить их в первый `user`-текст (с оговоркой, что модель
   не будет относиться к ним как к системным).
2. **История `messages[]` не работает.** Контекст держится ТОЛЬКО на серверной сессии:
   создал чат через `sessions/request` → получил `sessionId` → продолжаешь через
   `sessions/{id}/request`. Каждый «новый диалог» клиента = новая сессия.
   Хранить `sessionId` в памяти прокси (мапа `client_conversation → sessionId`).
3. **`temperature`, `max_tokens`, `top_p`, `stop` — неизвестно.** Не проверялись;
   вероятно игнорируются. Проверить перед тем, как обещать в API.
4. Модель `model` в теле игнорируется — только `agent`.

## 5б. Режим «Ассистент»

Тот же `sessions/request`, другой `agent` — агент «Brain 3» (см. «Как найти UUID агента»).

Ассистент подтягивает контекст **всех** прошлых чатов аккаунта (и обычных тоже) —
через серверные инструменты `memory_search` и `self_knowledge_brain`, а не через
передачу истории в запросе. В ответе видно `usedTools`.

Для прокси: режим = выбор `agent`. Больше ничего.

## 6. Проверено живым прогоном 30.12.2026

| Что | Результат |
|---|---|
| `/api/check` | 200, `result:true` |
| `/limits` | 200; текст `MODEL_TEXT_REQUEST` 500/день, картинки 30/день, правка фото 100/день, видео 10/день |
| `/sessions?page=0&size=N` | 200, список чатов |
| `/agents` | 200, 28 агентов |
| `POST /sessions/request` (без ID) | 200, новый чат + ответ за ~2 с |
| `POST /sessions/{id}/request` | 200, продолжение чата |
| `POST /sessions` (пустая сессия) | 423, нужна фича `ASSISTANT_REQUEST` |
| параметр `model` в теле | игнорируется |

## 7. Что ещё не снято

- Передача параметров генерации: `temperature`, `max_tokens`, `top_p`, `stop` — не проверялись.
- Вертикальное видео (`format` для 9:16) — не снято, известен только `HORIZONTAL`.
- Загрузка картинки в видео-инструмент — другой загрузчик, не снят.
- Правка фото («измени причёску») — механика та же (files + сгенерированный IMAGE),
  отдельный `featureKey` `IMAGE_EDITED`, лимит 100/день.
- Голосовой режим / подкасты / презентации — не трогали.

## 7. Вложения (картинки) — снято 30.12.2026

Endpoint загрузки, который не находился с 17.12: **`/api/attachments/api/v0/gc/otr`**.
Загрузка **двухшаговая**.

### Шаг 1 — получить слот (`otrId`)

```
POST /api/attachments/api/v0/gc/otr
{"fileType":"IMAGE"}
→ 201 {"rootId":"<x-sm-user-id>","otrId":"<uuid>","creationDate":"...","validPeriod":180}
```

### Шаг 2 — залить файл

```
POST /api/attachments-upload/api/v0/gc/otr/{otrId}
Content-Type: multipart/form-data
x-file-size: 348470
x-file-type: image/png
x-file-name: <имя, URL-encoded>
```

→ 201:

```json
{"attachmentId":"<otrId>","rootId":"<x-sm-user-id>",
 "relativePath":"p-gigabtc-gc-quarantine/<rootId>/<otrId>.png",
 "bucket":"p-gigabtc-gc-quarantine","storage":"ADVANCED",
 "key":"<rootId>/<otrId>.png","hash":"<md5 файла>"}
```

### Шаг 3 — приложить к сообщению

В теле `sessions/request` добавляется `files`:

```json
{"text":"создай картинку с этим котом сфинксом",
 "files":[{"hash":"<md5 файла>",
           "path":"<rootId>/<otrId>.png",
           "bucket":"p-gigabtc-gc-quarantine","storage":"ATTACHMENTS"}],
 "agent":"<uuid агента>"}
```

`path` = `key` из шага 2, `hash` — оттуда же. `storage` меняется на `ATTACHMENTS`.

### Результат генерации картинки — РАЗГАДАНО 30.12.2026

Главная ловушка: `fileIds` в сообщении — это `content_id`, а не имя файла.
Настоящий путь лежит в **`files[]`** сообщения:

```json
"files":[{"id":"<fileId>",
          "type":"MODEL_GENERATED","mimeType":"image/jpeg",
          "storage":"ADVANCED","access":"PUBLIC",
          "name":"<uuid>.jpg",
          "key":"<rootId>/<fileId>.jpg"}]
```

**`key` УЖЕ содержит rootId.** Правильно:

```
https://gc2.cdn.giga.chat/<key>          ← 200, image/jpeg
```

НЕПРАВИЛЬНО (моя ошибка, отсюда сотни 404): `https://gc2.cdn.giga.chat/<rootId>/<key>`
— rootId приклеивался второй раз.

`storage`:
- `ADVANCED` — живые файлы, отдаются.
- `GPT_STORAGE` — старые (июнь 2026 и раньше), **удалены с CDN**, дают 404.
  Это не ошибка URL, а истёкшие файлы.

Скачивается **без cookie**, обычный CDN.
Проверка 30.12: 675 287 байт, `image/jpeg`; дельфин — 582 501 байт, 2496×1664.

Лимиты (из `/api/attachments/api/v0/gc/config`): файл до 80 МБ, всего 5 ГБ,
картинки `jpg/jpeg/png/webp/gif`, документы `pdf/doc/docx/xls/xlsx/ppt/pptx/txt/html`, аудио `ogg/opus`.

## 8. Юридическая рамка
Личное использование своим аккаунтом. Раздача третьим лицам и коммерция — против
пользовательского соглашения GigaChat (п. 3.1).
