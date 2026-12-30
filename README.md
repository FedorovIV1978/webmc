# mc-web — многоконсольный веб-терминал с mTLS

Веб-сервис для управления несколькими серверами в одном окне браузера.
Вход **только по клиентскому сертификату** (mTLS), без логинов и паролей.

## Возможности

- **Несколько независимых окон/консолей** (по 2 на экране по умолчанию), каждая — отдельное SSH-подключение к своему серверу.
- **Бесконечная лента экранов** (как галерея): `Alt+←` / `Alt+→`, кнопки `+ экран`, `+ окно`, `Alt+N`.
- **Общая база команд и скриптов** для всех серверов: командная палитра `Ctrl+K`, поиск по подстроке, только уникальные команды (дедупликация по нормализованному тексту), запуск в активном окне.
- **Копирование файлов между серверами** (`F5`) через SFTP с цветной маркировкой окон:
  - `Alt+V` — источник (зелёный, «откуда»)
  - `Alt+C` — назначение (красный, «куда»)
- **Меню активного окна** в верхней панели:
  - `Сервисы` — список systemd-юнитов, статус, start/stop/restart
  - `Мониторинг` — load, память, диски, топ CPU/MEM, сеть
  - `Логи` — `journalctl` с фильтром по юниту и подстроке
- **Поддержка Windows через встроенного агента**: исходящее WSS + mTLS, автопереподключение при пропадании интернета, PowerShell-консоль, копирование файлов, сервисы/мониторинг/логи.
- **Журнал аудита** выполненных команд и действий (SQLite), с привязкой к сертификату (`cert_key`).
- **Аудит уязвимостей по официальным фидам (не поиск)**:
  - NVD API 2.0 → CVE/CVSS и описания;
  - Debian security tracker / Ubuntu USN → исправленные версии пакетов по дистрибутиву иSuite;
  - OSV + GitHub Advisories → уязвимости нерепозиторных зависимостей (`requirements.txt`, `package-lock.json`, `go.mod`, `Cargo.lock`, `composer.lock`, `Pipfile.lock`, `pyproject.toml`);
  - FIRST EPSS → вероятность эксплуатации и перцентиль; CISA KEV → известная эксплуатация в дикой природе;
  - сопоставление установленных версий по алгоритму `dpkg --compare-versions`; **KEV всегда вверху списка находок независимо от CVSS**;
  - фиды кешируются в SQLite/файлы и обновляются по TTL; большие базы (Debian ~105 МБ, Ubuntu ~462 МБ распаковано) разбираются потоково через `ijson` без OOM.
- **Постоянная сессия оператора, привязанная к сертификату**: раскладка экранов/окон, выбранные серверы, открытые файловые панели и отметки `Alt+V`/`Alt+C` сохраняются на сервере и восстанавливаются с любого устройства с тем же сертификатом (`?profile=...` для отдельных профилей).
- **Живые терминалы в tmux**: каждое окно подключается к своей `tmux`-сессии (`webmc_<cert_key[:12]>_<slot>`), поэтому запущенные процессы и наблюдение переживают закрытие вкладки, перезагрузку браузера и переход между устройствами. Кнопка `Сессии` показывает живые сессии и позволяет переподключиться или завершить их.
- **Автозакрытие вкладки при бездействии** (5/10/30/60 мин, настраивается в верхней панели): вкладка закрывает WebSocket и очищает экран, а процессы в tmux продолжают работать; повторное подключение восстанавливает раскладку и живые сессии. Для работы tmux должен быть установлен на SSH-хостах.

## Стек

- Backend: Python 3.13 + `aiohttp` + `paramiko` (SSH/SFTP), SQLite, `tmux` на SSH-хостах
- Frontend: ванильный JS + `xterm.js` + `FitAddon`
- Доступ: nginx (Let's Encrypt + `ssl_verify_client on` с собственным CA), backend слушает только `127.0.0.1`

## Быстрое развёртывание (Debian 12/13)

```bash
apt-get update
apt-get install -y python3-aiohttp python3-paramiko python3-ijson nginx certbot openssl tmux

mkdir -p /opt/mc-web/{app,static,data,certs,deploy}
# скопируйте app/, static/, deploy/ из репозитория в /opt/mc-web/

# 1) Создать CA и клиентский сертификат
bash deploy/gen-certs.sh

# 2) Поднять backend
cp deploy/mc-web.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now mc-web

# 3) Выпустить серверный сертификат и настроить nginx
#	Domen: cons.example.ru, A-запись на этот сервер
certbot certonly --webroot -w /var/www/html -d cons.example.ru -m admin@example.ru --agree-tos
cp deploy/nginx-cons.conf /etc/nginx/sites-available/cons.example.ru
sed -i 's/cons\.docentnecod\.ru/cons.example.ru/g' /etc/nginx/sites-available/cons.example.ru
ln -sf /etc/nginx/sites-available/cons.example.ru /etc/nginx/sites-enabled/
nginx -t && systemctl reload nginx
```

Клиентский сертификат для браузера: `certs/client-win.p12` (пароль задаётся при генерации).
Импорт в ОС/браузер → открыть `https://cons.example.ru` → выбрать сертификат.

## Windows-агент (при нестабильном интернете)

Агент **сам подключается наружу** к `wss://<домен>:9443/agent/ws` по mTLS, не требует открытых портов и не использует сторонние бинарники — компилируется встроенным `csc.exe` и ставится как Windows-служба с автоперезапуском. При потере сети переподключается с backoff 3→30 с.

На сервере:

```bash
# выпустить сертификат агента из того же CA
bash deploy/gen-agent-cert.sh pc
# включить nginx-сайт для агентов (TCP 9443) и перезапустить backend
ln -sf /opt/mc-web/deploy/nginx-agent.conf /etc/nginx/sites-enabled/mc-web-agent.conf
nginx -t && systemctl reload nginx && systemctl restart mc-web
```

На Windows (от имени администратора, в папке с `agent/`):

```powershell
powershell -ExecutionPolicy Bypass -File .\install-agent.ps1 `
  -ServerUrl wss://cons.example.ru:9443/agent/ws `
  -AgentId pc -CertPfx C:\Temp\agent-pc.win.p12 -CertPass 'пароль'
```

После подключения сервер `win:<hostname>` появляется в списке автоматически (`● онлайн`), доступен в выпадающем списке окон, для копирования `F5` и меню `Сервисы`/`Мониторинг`/`Логи`.

Удаление агента: `sc.exe stop mc-web-agent && sc.exe delete mc-web-agent`.

## Прямое копирование P2P (host → host)

Для копирования между SSH-хостами `F5` автоматически выбирает самый быстрый доступный транспорт:

1. **`p2p-rsync`** — `rsync -a --partial --info=progress2` запускается *на исходном хосте* и шлёт данные напрямую получателю, не загружая память/канал mc-web; прерванную передачу можно продолжить (`--partial`). Требует `rsync` и отдельный ключ `/root/.ssh/mcweb-p2p_ed25519` на обеих сторонах.
2. **`ssh-pipe`** — поток `tar/cat` через два SSH-соединения (по 1 MiB чанкам, без буферизации файла в Python), если P2P недоступен (например, хост за обратным туннелем без прямого маршрута).
3. **`sftp-chunked`** — запасной вариант для смешанных SSH/агентных каналов; для Windows-агента лимит одного файла 24 MiB.

Одноразовая настройка на хосте mc-web (ставит `rsync` и distrib-ключ на перечисленные хосты):

```bash
bash deploy/setup-p2p.sh
```

Для хоста mc-web с `127.0.0.1` в БД задаётся внешний адрес через `MCWEB_P2P_SELF_HOST` (по умолчанию `45.143.139.200`); ключ — через `MCWEB_P2P_KEY`. Доступность P2P кешируется на 5 минут и проверяется перед копированием; при ошибке rsync возвращается явная ошибка (без молчаливого дублирования передачи).

## Telegram-информер и подтверждения (каркас)

Бот живёт отдельно от mc-web (например, на `132.243.195.2`, где есть доступ к `api.telegram.org`); **токен бота не хранится в mc-web**, и mc-web не обращается к Telegram. Связь — mTLS:

```
operator (mc-web UI) ──► POST /api/remediation/request-approval ──► one-time nonce + chat_id
bot (mTLS cert) ──► GET /api/telegram/pending ──► сообщение + кнопки ✅/❌
operator (Telegram) ──► callback ──► bot ──► POST /api/telegram/callback ──► точный apt-план
```

Безопасность: один `cert_key` бота привязан к одному `chat_id` (`/api/telegram/bind`); nonce одноразовый (атомарный `UPDATE` в SQLite), живёт 15 минут, привязан к `chat_id`; применяется только та команда, чей SHA-256 показан в сообщении; все события пишутся в `telegram_events` и `audit`. Текст на русском с перефразом риска формируется детерминированно (`app/telegram.py`), позже можно подключить модель.

Подключение бота (когда будет токен):

```bash
# на mc-web: выпустить отдельный сертификат для bridge
bash deploy/ca-ops.sh issue mcweb-tg-bridge 365
# привязать cert_key сертификата к вашему chat_id (см. /api/session)
curl -sk --cert certs/client.crt --key certs/client.key \
  -H 'Content-Type: application/json' \
  -d '{"cert_key":"<16 hex из /api/session bridge-сертификата>","chat_id":"<ваш chat_id>"}' \
  https://cons.docentnecod.ru/api/telegram/bind
# на хосте бота: /opt/mcweb-telegram-bot/bot.conf (chmod 600) с TG_BOT_TOKEN,
# MCWEB_API, MCWEB_CERT, MCWEB_KEY, TG_CHAT_ID, затем deploy/mcweb-telegram-bot.service
```

## Горячие клавиши

| Клавиша | Действие |
|---|---|
| `Ctrl+K` | Командная палитра (поиск + запуск) |
| `Alt+V` | Пометить окно как источник (зелёный) |
| `Alt+C` | Пометить окно как назначение (красный) |
| `F5` | Копирование между отмеченными окнами |
| `Alt+←` / `Alt+→` | Переключение экранов |
| `Alt+N` | Новое окно на текущем экране |

## Безопасность

- Секреты, сертификаты, приватные ключи и БД **не коммитятся** (см. `.gitignore`).
- Backend не доступен извне (только `127.0.0.1:8088`), наружу — только nginx с принудительной проверкой клиентского сертификата.
- Для клиентского сертификата можно использовать отдельный CA, а доступ выдавать только доверенным операторам.
- **Отзыв сертификатов (CRL):** `deploy/ca-ops.sh` держит `ca.key` отдельно от выдаваемых сертификатов (`/opt/mc-web/ca/ca.key`), ведёт индекс выданных сертификатов и обновляет `/opt/mc-web/certs/ca.crl` (подключён в nginx через `ssl_crl`). Отозванный сертификат отвергается на уровне TLS-handshake:
  ```bash
  bash deploy/ca-ops.sh init                         # защитить ca.key, создать CRL
  bash deploy/ca-ops.sh issue operator-90d 90        # короткоживущий сертификат (90 дн.)
  bash deploy/ca-ops.sh revoke /opt/mc-web/certs/<name>.crt keyCompromise
  bash deploy/ca-ops.sh status
  ```
  Все операции `ca:*` пишутся в журнал аудита. Рекомендуется хранить офлайн-копию `/opt/mc-web/ca/` (на отдельном носителе) и выпускать клиентские сертификаты на 90 дней. При компрометации `ca.key` — `bash deploy/ca-ops.sh reissue-ca` (архивирует старый CA и создаёт новый; все старые клиентские сертификаты перестают работать, требуется перевыпуск).

## Дорожная карта

- [ ] Двухпанельный файловый режим в стиле Midnight Commander (выбор файлов без ручного ввода путей)
- [x] Агент для Windows (исходящий WSS + mTLS + PowerShell)
- [x] Сессии, привязанные к сертификату + tmux + автоблокировка при бездействии
- [x] Аудит уязвимостей по фидам (NVD, Debian/Ubuntu, OSV/GHSA, EPSS, CISA KEV)
- [x] Режим «Авто по белому списку» с preflight/rollback для обновления пакетов (ручное подтверждение вне белого списка)
- [ ] Избранные скрипты, теги, проектное редактирование
- [ ] Подтверждение опасных действий и расширенный аудит
