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
- **Журнал аудита** выполненных команд и действий (SQLite).

## Стек

- Backend: Python 3.13 + `aiohttp` + `paramiko` (SSH/SFTP), SQLite
- Frontend: ванильный JS + `xterm.js` + `FitAddon`
- Доступ: nginx (Let's Encrypt + `ssl_verify_client on` с собственным CA), backend слушает только `127.0.0.1`

## Быстрое развёртывание (Debian 12/13)

```bash
apt-get update
apt-get install -y python3-aiohttp python3-paramiko nginx certbot openssl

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

## Дорожная карта

- [ ] Двухпанельный файловый режим в стиле Midnight Commander (выбор файлов без ручного ввода путей)
- [ ] Агент для Windows (reverse tunnel / WSS + PowerShell)
- [ ] Избранные скрипты, теги, проектное редактирование
- [ ] Подтверждение опасных действий и расширенный аудит
