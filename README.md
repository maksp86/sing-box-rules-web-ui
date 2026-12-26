# SingBox config editor

Локальный веб-редактор rule-set файлов для sing-box с доступом к Clash API.

## Возможности

- **Потокобезопасная работа с файлами.** Все изменения сериализуются
  (`threading.RLock` + межпроцессный `filelock`), файл перечитывается под
  блокировкой и записывается атомарно (временный файл + `os.replace`).
  Изменения сохраняются сразу при добавлении/удалении, кнопка Save просто
  перезаписывает файл и показывает статус. Несколько вкладок/потоков/процессов
  не теряют правки друг друга.
- **Два конфига:** основной `ruleset.json` и отдельный `exclude.json`
  («Exclude → direct»). Оба в формате source rule-set sing-box (`version: 2`).
- **Интеграция exclude с sing-box.** Кнопка «Wire into sing-box config»
  добавляет в `config.json` sing-box локальный `rule_set` с тегом
  `exclude-direct` и правило **первым** в `route.rules`:
  `{"rule_set": ["exclude-direct"], "outbound": "direct"}`. Перед изменением
  создаётся резервная копия `<config>.bak`. Конфиг читается библиотекой
  `hjson`, поэтому понимает комментарии sing-box (`#`, `//`, `/* */`) и
  запятые в конце. Если в конфиге есть комментарии/JSONC, автоматическая
  перезапись (валидным JSON без комментариев) требует подтверждения в UI;
  иначе можно скопировать готовый сниппет и вставить вручную.
- **Clash API.** Страница «Connections» (`/connections`) получает `/connections` из
  `experimental.clash_api` sing-box (с поддержкой `secret`). Путь `/dashboard`
  приложением не занимается — его можно отдать nginx под yacd.
- **Поиск «зависших» direct-соединений.** Соединение считается зависшим, если
  оно идёт через direct-outbound, открыто дольше `STALLED_MIN_AGE` секунд и
  передало не больше `STALLED_MAX_BYTES` байт (↑ + ↓). Такие соединения
  группируются по хосту/IP и предлагаются к добавлению в Exclude (или Ruleset).
  Уже покрытые правилами соединения не предлагаются. Для каждого домена всегда
  предлагается и вариант суффиксом (`.example.com`, определяется через
  `tldextract` / Public Suffix List), даже если зависший домен один; все хосты
  с общим суффиксом группируются в одну строку. Можно добавить выбранные записи
  одной кнопкой, сразу закрыть соответствующие соединения или закрыть все
  зависшие разом. Таблица предложений сортируется (возраст, число соединений,
  трафик, имя).
- **Подсветка пересечений.** Записи, которые дублируются в другом конфиге или
  покрываются его правилом (например, `a.example.com` из Ruleset покрыт
  `.example.com` в Exclude, или CIDR вложен в другой CIDR), подсвечиваются
  бейджем и жёлтой полосой; есть фильтр «Overlaps only». Список можно
  сортировать (порядок добавления / A→Z / Z→A).
- **Кнопка Dashboard в навбаре** — ссылка на внешний дашборд; `href` берётся
  из `DASHBOARD_URL` в `.env` (если переменная пуста, кнопка скрыта).
- **Автокомплит** для всех полей: значения из обоих конфигов, живые домены/IP
  из Clash API, типовые приватные CIDR. Подсказки для `domain_suffix` и
  `domain_keyword` выводятся из наблюдаемых хостов.
- **Кнопка «Reload sing-box»** выполняет команду из настроек
  (`SINGBOX_RELOAD_COMMAND`); на Linux при пустой команде пробует
  `systemctl reload/restart sing-box` или `pkill -HUP -x sing-box`.
- Валидация и нормализация значений (IDN → punycode, `example.com` →
  `.example.com` для suffix, `10.0.0.1` → `10.0.0.1/32` для CIDR, проверка
  RE2-совместимости regex).

## Запуск

Требуется Python 3.13.

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # при необходимости отредактируйте
python app.py
```

Откройте http://127.0.0.1:5000

Настройки можно задать через `.env`/переменные окружения или через страницу
**Settings** (сохраняются в `settings.json` и имеют приоритет над env).
Пути к файлам (`RULESET_FILE`, `EXCLUDE_FILE`, `HOST`, `PORT`) задаются только
через окружение.

## Настройка sing-box

В конфиге sing-box должен быть включён Clash API:

```json
{
  "experimental": {
    "clash_api": {
      "external_controller": "127.0.0.1:9090",
      "secret": "your-secret"
    }
  }
}
```

Подключение exclude-конфига (это же делает кнопка «Wire into sing-box config»):

```json
{
  "route": {
    "rules": [
      { "rule_set": ["exclude-direct"], "outbound": "direct" }
    ],
    "rule_set": [
      {
        "tag": "exclude-direct",
        "type": "local",
        "format": "source",
        "path": "/absolute/path/to/exclude.json"
      }
    ]
  }
}
```

Правило должно быть первым в `route.rules`, чтобы исключения гарантированно
шли через `direct`. Основной `ruleset.json` подключается обычным образом
(например, `rule_set` + правило с вашим proxy-outbound).

## Переменные окружения

| Переменная | По умолчанию | Описание |
|---|---|---|
| `HOST` / `PORT` | `127.0.0.1` / `5000` | Адрес веб-сервера |
| `FLASK_DEBUG` | `0` | Режим отладки Flask |
| `SINGBOX_CLASH_API_URL` | `http://127.0.0.1:9090` | URL Clash API |
| `SINGBOX_CLASH_API_SECRET` | пусто | Secret (Bearer) |
| `SINGBOX_RELOAD_COMMAND` | пусто | Команда перезагрузки sing-box |
| `SINGBOX_CONFIG_PATH` | пусто | Путь к `config.json` sing-box для авто-подключения exclude |
| `EXCLUDE_RULE_SET_TAG` | `exclude-direct` | Тег exclude rule-set |
| `SINGBOX_DIRECT_TAG` | `direct` | Тег direct-outbound |
| `RULESET_FILE` / `EXCLUDE_FILE` | `ruleset.json` / `exclude.json` | Пути к rule-set файлам |
| `STALLED_MIN_AGE` | `60` | Мин. возраст соединения (сек) |
| `STALLED_MAX_BYTES` | `1024` | Макс. трафик (↑ + ↓, байт) |
| `DASHBOARD_URL` | пусто | `href` кнопки Dashboard в навбаре (http(s) URL или относительный путь; пусто — кнопка скрыта) |

## HTTP API

- `GET /api/state` — состояние обоих конфигов, настройки, пересечения, статус exclude.
- `POST /api/rules/<ruleset|exclude>/add|remove|save` — `{scope, value}`.
- `POST /api/suggestions/add` — `{target, items: [{scope, value}], close_ids: []}`.
- `GET /api/connections` — соединения, зависшие соединения, предложения (включая suffix-варианты).
- `POST /api/connections/close-stalled` — закрыть все зависшие direct-соединения.
- `POST /api/connections/<id>/close` — закрыть соединение.
- `GET /api/autocomplete?scope=&q=&config=` — подсказки.
- `GET /api/exclude/status`, `POST /api/exclude/apply` — статус/подключение exclude.
- `GET /api/settings`, `POST /api/settings` — настройки.
- `POST /api/reload` — перезагрузить sing-box.

## Тесты

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```
