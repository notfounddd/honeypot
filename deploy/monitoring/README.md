# Комплект мониторинга Honeypot

Этот архив предназначен для Ubuntu B, где работают Grafana и Loki. Для установки достаточно файлов из архива и доступа к APT-репозиториям. Скачай `honeypot-monitoring-v0.3.2.tar.gz` со страницы релиза, войдя в GitHub, и перенеси его на сервер.

## Установка на чистую Ubuntu

```bash
tar -xzf honeypot-monitoring-v0.3.2.tar.gz
cd honeypot-monitoring
sudo sh install.sh
```

Скрипт установит Grafana, Loki и OpenSSH Server, включит автозапуск служб и добавит дашборд **Honeypot Lab** и правило оповещения. Loki хранит журналы в `/var/lib/loki` в течение 7 дней. Grafana и Loki слушают на `127.0.0.1:3000` и `127.0.0.1:3100` соответственно.

На рабочем компьютере открой доступ к Grafana через SSH. Вставь команду одной строкой в Bash или PowerShell.

```text
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:13000:127.0.0.1:3000 MONITOR_USER@MONITOR_IP
```

Открой [дашборд Honeypot Lab](http://127.0.0.1:13000/d/honeypot-lab). Логин — `admin`. На сервере Ubuntu B командой ниже можно посмотреть пароль, сгенерированный при установке:

```bash
sudo cut -d= -f2- /etc/grafana/honeypot-monitoring-admin.env
```

В TUI датчика на Ubuntu A настрой SSH-туннель через Ubuntu B с удалённой целью `127.0.0.1:3100`. Используй для датчика выделенный ключ и проверенный ключ SSH-сервера. [Настройка SSH-туннеля и проверочные команды](https://github.com/notfounddd/honeypot/blob/main/README.md#3-настрой-ssh-туннель-от-ubuntu-a-до-ubuntu-b)

## Grafana уже установлена

Для установки только дашборда и правила на Ubuntu с Grafana из APT укажи UID существующего Loki-источника. Если локальный Loki готов на `127.0.0.1:3100`, UID можно опустить и скрипт создаст источник автоматически:

```bash
sudo sh install.sh --provision-only YOUR_LOKI_DATASOURCE_UID
```

В этом режиме скрипт перезапускает Grafana, чтобы загрузить дашборд и правило.
