# Развёртывание Dynamic IP Manager

Целевой контракт этой версии проверен на self-hosted Appwrite 2.8 и
OpenRuntimes Python 3.12. Эта инструкция не переключает действующий сервис.
Если Appwrite уже работает, не создавайте второй DNS writer и не запускайте
повторно bootstrap в заполненной базе.

## Вариант 1: артефакт GitHub Actions или локальная сборка

Это рекомендуемый первый путь для self-hosted без настроенного GitHub App:

1. В GitHub откройте **Actions → Verify and package Appwrite worker → запуск
   доверенного проверенного коммита в `main` → Artifacts**. Не выкатывайте
   артефакты из непроверенного pull request. Скачайте ZIP и извлеките внутренний
   `dynip4appwrite.tar.gz` и `release.json`. GitHub ничего не загружает в Appwrite.
   Локально архив создаётся той же командой из README.
2. Сравните SHA-256 архива с `release.json` (`shasum -a 256` или
   `sha256sum`). В исходниках виден `functions/RELEASE.json` с идентичным
   fingerprint. Fingerprint удостоверяет состав исходников, но сам по себе
   не заменяет доверие к проверенному коммиту/автору.
3. Откройте **Functions → нужная приватная Function → Deployments → Create
   deployment → Manual**. Выберите `dynip4appwrite.tar.gz` и не включайте
   **Activate deployment** для рабочего сервиса. Entrypoint `ip_cycle.py`,
   срок исполнения 90 секунд. Для этого готового архива **Build Commands
   пустые**: Git-only `build_check.py` намеренно не входит в архив.
   Проверьте статус `ready`, скачанный source и точный SHA перед выбором
   новой сборки. Не меняйте рабочую функцию без отдельного окна.
4. Как альтернатива CI после правки исходников: сначала ревью, затем
   `python3 tools/build_bundle.py --refresh-manifest`, повторные тесты и новый
   архив. При смене fingerprint обновите разрешающий pin **только у
   согласованного релиза**, не в GitHub и не до окна переключения.

## Вариант 2: Appwrite сам собирает из GitHub

На self-hosted этого нет из коробки. Администратор отдельно настраивает
[GitHub App по официальному руководству Appwrite](https://appwrite.io/docs/advanced/self-hosting/configuration/version-control).
Нужны публично достижимый HTTPS UI/API Appwrite, callback и webhook точно по
руководству, разрешения GitHub App и его установка только на нужный репозиторий.
Не нужно открывать саму функцию или публиковать дополнительные порты.
Значения задаются **в конфигурации сервера Appwrite**, не в проекте и не в Git:

- `_APP_VCS_GITHUB_APP_NAME`
- `_APP_VCS_GITHUB_APP_ID`
- `_APP_VCS_GITHUB_CLIENT_ID`
- `_APP_VCS_GITHUB_PRIVATE_KEY`
- `_APP_VCS_GITHUB_CLIENT_SECRET`
- `_APP_VCS_GITHUB_WEBHOOK_SECRET`

Применение конфигурации может пересоздать сервисы Appwrite, поэтому делайте это
в отдельное окно. Не выводите весь environment для проверки. Затем сначала
подключите репозиторий к **отдельной выключенной test Function**:
**Functions → Settings → Version control (Git)**. Параметры:

| Параметр | Значение |
|---|---|
| Runtime | Python 3.12 |
| Repository root | `functions` |
| Entrypoint | `ip_cycle.py` |
| Build command | `python3 build_check.py` |
| Timeout | 90 секунд |
| Scope | `rows.read`, `rows.write` |
| Access / events / schedule | Пусто, Function выключена |
| Git automation | Deploy on push выключен |

Для native GitHub-автодеплоя root `functions` и build command `python3 build_check.py`
обязательны: пустой root оставляет entrypoint вложенным, может дать 503.
Сначала поставьте ту же проверенную сборку безопасным неактивным/ручным
путём, сверив новый exact release pin и runtime, и только потом пушьте в
production-ветку совпадающие bytes. После webhook перепроверьте точные commit,
готовый source root, private health/runtime и следующий нативный цикл. Для пробной сборки выберите ветку/коммит вручную, проверьте
успешный build и ожидаемый fingerprint; затем протестируйте изолированный
dry-run. По умолчанию push в production-ветку в режиме Git automation может
сразу выбрать новую сборку. Поэтому не подключайте существующий активный
writer к Git с включённым deploy on push. Источник Git и ручной архив
могут отличаться упаковкой; проверяйте общий fingerprint исходников, а
не сравнивайте служебный Git-архив с SHA ручной сборки.

[Деплой из Git](https://appwrite.io/docs/products/functions/deploy-from-git) ·
[Настройки Appwrite Functions](https://appwrite.io/docs/products/functions/functions)

## TablesDB

Для новой установки выделите отдельный проект и создайте версионированную
приватную схему из 7 основных таблиц данных, отдельного каталога `subdomains`
и 4 технических таблиц. Рабочий DB ID —
`ddm-production` **в вашем выделенном проекте**. Для репетиции используйте
отдельный проект и DB ID вида `ddm-0123456789ab-staging`. Ничего не
применяется, пока оператор явно не выбрал цель и команду.

```sh
python3 tools/tables.py plan
# DDM_SCHEMA_KEY_FILE — только путь к заранее созданному файлу 0600:
export DDM_SCHEMA_KEY_FILE="$HOME/.config/dynip/schema-key"
python3 tools/tables.py apply-empty \
  --endpoint 'https://appwrite.example.invalid/v1' \
  --project 'replace-with-test-project' --database 'ddm-0123456789ab-staging' \
  --confirm-empty-target 'replace-with-test-project/ddm-0123456789ab-staging'
```

Замените примеры на точные настройки выделенного тестового проекта. Временный
ключ для apply использует `databases.read/write`, `tables.read/write`,
`columns.read/write`, `indexes.read/write`, `rows.read`. Инструмент проверяет
схему перед записью, создаёт только недостающее, не меняет готовые таблицы и
откажет при неизвестных объектах, данных или публичных правах. После проверки
отзовите ключ. Для существующей базы используйте `verify` вместо `apply-empty`,
без `--confirm-empty-target` и без *write* scopes. Это проверка схемы, не
перенос или очистка данных.

При переходе с 11 на 12 таблиц сначала, с отдельным согласием, добавьте только
`subdomains`: `python3 tools/tables.py upgrade-subdomains --endpoint <URL> --project <ID> --database <DB> --confirm-additive-target <ID>/<DB>`.
Инструмент проверяет существующие таблицы и меняет только схему нового
каталога; данные и флаги managed записей останутся прежними. До проверенной
миграции не ставьте `DDM_ENABLE_SUBDOMAIN_CATALOG=1`. При откате выключите
флаг, не удаляйте таблицу и её данные.

## Переменные

В **Project → Settings → Variables**:

| Ключ | Значение |
|---|---|
| `DDM_IP_PROVIDERS` | Опционально. Упорядоченное подмножество `tracker.ru,api.ipify.org,checkip.amazonaws.com,icanhazip.com` без URL, пробелов и повторов. По умолчанию весь список в этом порядке. |
| `DDM_INVENTORY_INTERVAL` | Опционально. Для почасовой сверки `3600`; если значение не задано, `86400` секунд. Допустимы значения от 0 до 604800. `0` отключает обнаружение доменов, но не проверки IP/A-записей. |
| `DDM_ENABLE_SUBDOMAIN_CATALOG` | `1` включает отдельный read-only каталог зарегистрированных поддоменов после добавочной миграции; по умолчанию выключен (`0`). |
| `DDM_TELEGRAM_BOT_TOKEN` | Только Telegram-режим. Secret, токен отдельного бота. |
| `DDM_TELEGRAM_CHAT_ID` | Только Telegram-режим. Точный ID личного чата с ботом, не канал/группа и не @username. |
| `DDM_TELEGRAM_TUNNEL_HOST`, `DDM_TELEGRAM_TUNNEL_PORT` | Опционально и только парой. Приватный RFC1918 IPv4 и порт выделенного TCP-ретранслятора только к Telegram. |

Project Secrets наследуются всеми ресурсами этого проекта. Не подключайте к
нему посторонний код. При включённом ретрансляторе TLS по-прежнему проверяет
`api.telegram.org`, а прямой fallback выключен. Без обеих переменных
используется прямое соединение. Не указывайте общий HTTP/SOCKS proxy.

В **Function → Settings → Environment variables**:

| Ключ | Значение |
|---|---|
| `DDM_MODE` | Сначала `dry-run`; `armed` только после допуска рабочего DNS. |
| `DDM_PROJECT_ID`, `DDM_FUNCTION_ID`, `DDM_DATABASE_ID` | Точные идентификаторы этой функции, проекта и выбранной схемы. |
| `DDM_APPWRITE_ENDPOINT` | Проверяемый HTTPS URL API с `/v1`. |
| `DDM_APPWRITE_DIRECT_HOST` | Достижимый из рантайма доверенный адрес того же Appwrite. Переопределяет только TCP-адрес. TLS Host/SNI остаются от HTTPS URL. Прямой fallback отсутствует. |
| `DDM_TABLES_AUTH` | `ephemeral`. Использует Appwrite scoped key, не задавайте `DDM_TABLES_KEY`. |
| `DDM_CONTROL_SECRET` | Secret для приватных ручных проверок, случайная строка 32–256 символов. |
| `DDM_TRUST_APPWRITE_SCHEDULER` | `1` только при согласованном переходе на native schedule. |
| `DDM_ARM_CONFIRM` | В рабочем режиме `ddm-production`; оставить пустым до допуска. |
| `DDM_TIMEWEB_TOKEN` | Secret учётной записи/скоупа Timeweb, не нужен для ручного dry-run. |
| `DDM_NOTIFY_CHANNEL` | `telegram` или `none`. Для новой установки рекомендуются только эти режимы. |
| `DDM_ENABLE_TELEGRAM` | `1` только при выбранном `telegram`. |
| `DDM_TELEGRAM_CHAT_CONFIRM` | Secret, точное подтверждение настроенного личного chat ID. |
| `DDM_TELEGRAM_RELEASE_CONFIRM` | Fingerprint проверенного релиза в Telegram-режиме. |
| `DDM_ENABLE_DNS_ONLY` / `DDM_DNS_RELEASE_CONFIRM` | При `none`: `1` и fingerprint проверенного релиза соответственно. |

Не смешивайте режимы. Не добавляйте `DDM_MAX_*`, `DDM_EMAIL_*`, SMTP и
`DDM_ENABLE_EMAIL` к Telegram/DNS-only. Модули совместимости из исходной
сборки сохраняют её fingerprint, но для них нет отдельных функций, вебхуков,
зависимостей или автоматической настройки. Документированный рабочий путь
только `ip_cycle.py`. Пустые значения для двух параметров мониторинга
недопустимы: удалите необязательную переменную, чтобы вернуть default.

[Изменения переменных требуют нового деплоймента](https://appwrite.io/docs/products/functions/environment-variables).
Не дублируйте project-параметры в Function: локальные переменные имеют
приоритет. Опциональный [закрытый ручной webhook](OPERATIONS.md#почасовая-и-ручная-сверка) использует отдельный Function Secret и выключен по умолчанию. После проверки на холодном экземпляре включайте `*/5 * * * *`
только для **единственного** writer. Не меняйте пятиминутный интервал без
пересмотра ключа дедупликации. [Порядок проверок и отката](OPERATIONS.md).

## Переключение уведомлений на Apprise

Сохраните в **Project Settings → Variables**:

| Имя | Значение |
|---|---|
| `DDM_ENABLE_APPRISE` | `1` после проверки; `0` выключает новый режим |
| `DDM_APPRISE_URL` | HTTPS URL сохранённого маршрута `/notify/<config-id>`, без параметров и логина в URL |
| `DDM_APPRISE_USER` | Пользователь с доступом только к отправке в одной конфигурации (`locked`), не администратор |
| `DDM_APPRISE_PASSWORD` | Пароль этого пользователя, **Secret** |
| `DDM_APPRISE_TAG` | Один согласованный тег, например `max`. Не используйте `all` |
| `DDM_APPRISE_RELEASE_CONFIRM` | Точный fingerprint из `functions/RELEASE.json` |
| `DDM_APPRISE_CONNECT_HOST` | Опциональный внутренний DNS-адрес для TCP/443, только если прямой HTTPS не работает. Host/SNI и проверка сертификата сохраняются для `DDM_APPRISE_URL` |

Новый код выбирает Apprise при явном флаге, если текущий `DDM_NOTIFY_CHANNEL` равен `telegram` (миграция) или `apprise`. Старый проверенный релиз не знает этих переменных. На время перехода не меняйте старый селектор `telegram`, его release confirm и параметры: иначе пропадёт простой откат. Не добавляйте Function-переопределения этих project-переменных; одноимённая переменная Function имеет приоритет. Отметьте логин как Secret, если не нужен в открытом просмотре проекта.

1. Зафиксируйте активный deployment, его fingerprint и время последнего успешного планового запуска. Не переносите и не сбрасывайте старые строки `ddm_effects`.
2. В изолированной функции-кандидате проверьте HTTPS из Appwrite к API, не отправляя сообщений: запросите `GET /status/<config-id>` с учёткой для отправки. Нужен HTTP 200 и закрытая конфигурация; запрос анонимно должен быть отклонён. Если прямой путь недоступен, проверьте тот же HTTPS с внутренним TCP-маршрутом, не отключая проверку TLS.
3. Подготовьте передачу переменных и точный release pin до автоматической активации новой сборки. Проверьте прежнюю версию после добавления новых project-ключей. Стандартная инструкция Appwrite требует деплоя после изменения переменных; в self-hosted 2.8 планировщик может читать текущие значения, поэтому порядок изменения ключей важен.
4. После Git-деплоя сверьте хеш, активный deployment и результаты планового запуска и часового каталога. Не меняйте DNS ради теста уведомлений. Для проверки реальной доставки используйте отдельное согласованное тестовое сообщение, не перезапускайте неопределённые эффекты.
5. Если новый релиз нестабилен, верните предыдущий активный deployment с прежними Telegram-настройками. Не удаляйте новые или старые строки журнала и не меняйте их статусы. Не откатывайте одним флагом на новом релизе без проверки Telegram release pin: старый fingerprint не подходит новому коду.
