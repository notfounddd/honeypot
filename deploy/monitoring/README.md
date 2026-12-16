# Комплект мониторинга Honeypot

Этот архив предназначен для Ubuntu B, где работают Grafana и Loki. Для установки достаточно файлов из архива и доступа к APT-репозиториям. Скачай `honeypot-monitoring-v0.4.1.tar.gz` со страницы релиза, войдя в GitHub, и перенеси его на сервер.

## Установка на чистую Ubuntu

```bash
tar -xzf honeypot-monitoring-v0.4.1.tar.gz
cd honeypot-monitoring
sudo sh install.sh
```

Скрипт установит Grafana, Loki и OpenSSH Server, включит автозапуск служб и добавит дашборд **Honeypot** и правило оповещения. Loki хранит журналы в `/var/lib/loki` в течение 7 дней. Grafana и Loki слушают на `127.0.0.1:3000` и `127.0.0.1:3100` соответственно.

## Подключение датчика с мастером

На Ubuntu A распакуй исходный код v0.4.1, запусти `sudo sh deploy/setup.sh` и выбери удалённый мониторинг. Укажи адрес Ubuntu B, существующего SSH-пользователя на B и порт SSH. Мастер напечатает полную команду `python3 ./authorize-sensor.py --host HOST --port PORT --user USER 'ssh-ed25519 …'` с публичным ключом датчика.

На Ubuntu B войди под указанным пользователем и из каталога `honeypot-monitoring` выполни **точную команду из мастера**. Помощник добавит ключ с ограничением проброса на Loki. Получи выведенную строку `known_hosts` через доверенную консоль B и вставь её без изменений в мастер на A. Мастер проверит ключ сервера, сохранит и запустит туннель и дождётся ответа Loki `/ready`. Передавать приватный ключ или пароль не нужно.

Если на B уже есть Grafana и Loki на `127.0.0.1:3100`, установку пакетов можно пропустить. Возьми комплект v0.4.1 для помощника и при необходимости добавь дашборд в существующую Grafana командой `--provision-only` ниже. Если мастер прервался, на A повтори `sudo honeypot setup-remote` после исправления причины. Подробная ручная настройка описана в [основной инструкции](https://github.com/notfounddd/honeypot/blob/v0.4.1/README.md#3-настрой-ssh-туннель-от-ubuntu-a-до-ubuntu-b).

Для диагностики на Ubuntu A:

```bash
sudo systemctl status honeypot-tunnel
sudo journalctl -u honeypot-tunnel -u alloy -n 50 --no-pager
curl -fsS --max-time 5 http://127.0.0.1:13100/ready
```

На рабочем компьютере открой доступ к Grafana через SSH. Вставь команду одной строкой в Bash или PowerShell.

```text
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:13000:127.0.0.1:3000 MONITOR_USER@MONITOR_IP
```

Открой [дашборд Honeypot](http://127.0.0.1:13000/d/honeypot). Логин — `admin`. На сервере Ubuntu B командой ниже можно посмотреть пароль, сгенерированный при установке:

```bash
sudo cut -d= -f2- /etc/grafana/honeypot-monitoring-admin.env
```

Для ручной настройки вместо мастера открой в TUI датчика на Ubuntu A SSH-туннель через Ubuntu B с удалённой целью `127.0.0.1:3100`. Используй выделенный ключ датчика и проверенный ключ SSH-сервера. [Настройка SSH-туннеля и проверочные команды](https://github.com/notfounddd/honeypot/blob/v0.4.1/README.md#3-настрой-ssh-туннель-от-ubuntu-a-до-ubuntu-b)

## Grafana уже установлена

Для установки только дашборда и правила на Ubuntu с Grafana из APT укажи UID существующего Loki-источника. Если локальный Loki готов на `127.0.0.1:3100`, UID можно опустить и скрипт создаст источник автоматически:

```bash
sudo sh install.sh --provision-only YOUR_LOKI_DATASOURCE_UID
```

В этом режиме скрипт перезапускает Grafana, чтобы загрузить дашборд и правило.
