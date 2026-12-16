# dynip4appwrite

Dynamic IP Manager для Appwrite 2.8+: одна приватная Python 3.12 Function
проверяет внешний IPv4, ведёт историю в TablesDB, сверяет разрешённые
A-записи Timeweb Cloud и может отправлять уведомления в один личный Telegram-чат.

Рабочему приложению не нужны отдельные FastAPI, PostgreSQL, контейнер, webhook
для Telegram или зависимости из PyPI. Это не относится к внутренней БД самого
Appwrite. Timeweb API по-прежнему нужен для DNS.

## Быстрый старт

```sh
python3 functions/build_check.py
PYTHONPATH=tools:functions python3 -m unittest discover -s tests -q
mkdir -p dist
python3 tools/build_bundle.py dist/dynip4appwrite.tar.gz
```

- [Развёртывание из GitHub или из архива, настройки и схема БД](docs/DEPLOY.md)
- [Эксплуатация, проверка и откат](docs/OPERATIONS.md)

GitHub Actions только проверяет и публикует скачиваемый артефакт в рамках
запуска workflow. Он не подключается к Appwrite, не отправляет сообщения,
не трогает DNS и не переключает рабочую сборку. Native Git integration
подключается отдельно. Не включайте развёртывание по push на рабочей функции.

В `appwrite.config.json` указан заведомо нерабочий пример адреса и закрытая,
отключённая Function без расписания. Не запускайте CLI push в уже работающий проект.
