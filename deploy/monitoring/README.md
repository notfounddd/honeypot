# Комплект мониторинга Honeypot

[English](#honeypot-monitoring-kit) | Русский

## Краткое описание

Комплект из `main` для APT и DNF устанавливает Grafana, Loki и OpenSSH Server на Linux. Grafana слушает `127.0.0.1:3000`, Loki — `127.0.0.1:3100`. Дашборд Honeypot показывает события, ловушки и журнал. Для внешних уведомлений настрой точку контакта и политику в Grafana Alerting.

## Установка на одну машину

Распакуй [исходный код из ветки `main`](https://github.com/notfounddd/honeypot/archive/refs/heads/main.tar.gz) и из каталога проекта запусти

```bash
sudo sh deploy/setup.sh --local
```

## Установка на разные машины

На Linux B скопируй папку `deploy/monitoring` целиком. Требуется systemd. Установщик проверяет адреса Grafana с проверкой подписей. APT также пробует зеркала TUNA и NJU. Если источники недоступны, для доверенного системного зеркала используй `sudo env HONEYPOT_SYSTEM_REPOS=1 sh install.sh`.

```bash
cd monitoring
sudo sh install.sh
```

На Linux A распакуй исходный код и выполни `sudo sh deploy/setup.sh --remote`. Введи адрес B, существующего SSH-пользователя и порт. На доверенной консоли B под этим пользователем из каталога `monitoring` выполни точную команду `python3 ./authorize-sensor.py ...`, напечатанную мастером. Вставь выведенную строку `known_hosts` в мастер на A. Systemd поддерживает туннель после перезагрузки и обрыва связи.

Для уже работающих Grafana и Loki выполни `sudo sh install.sh --provision-only` из каталога комплекта. При другом UID источника Loki передай его после `--provision-only`.

## Запуск

На A запусти `sudo honeypot tui` и выбери сеть. В локальной сети по умолчанию используется IPVLAN L2. MACVLAN доступен через **Дополнительные настройки**. Для маршрутизируемых ловушек повторно выведи команды через `sudo honeypot routes`. Порядок выбора сети и адресов ловушек описан в [основной инструкции](https://github.com/notfounddd/honeypot/blob/main/README.md). На рабочем компьютере открой SSH-туннель к машине с Grafana

```text
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:13000:127.0.0.1:3000 MONITOR_USER@MONITOR_IP
```

Открой [дашборд](http://127.0.0.1:13000/d/honeypot). Начальный пароль admin можно прочитать на машине с Grafana командой `sudo cut -d= -f2- /etc/grafana/honeypot-monitoring-admin.env`.

## Подробное описание реализации

Alloy отправляет события датчика в Loki напрямую или через SSH-туннель. Loki хранит журналы в `/var/lib/loki` семь дней. Проверка на A выполняется командой `sudo honeypot doctor`. При удалённом мониторинге проверь `curl -fsS http://127.0.0.1:13100/ready` и `systemctl status honeypot-tunnel`. Для проверки доставки создай обращение к ловушке и найди событие в Grafana.

# Honeypot monitoring kit

## Brief description

The APT and DNF kit from `main` installs Grafana, Loki and OpenSSH Server on Linux. Grafana listens on `127.0.0.1:3000` and Loki on `127.0.0.1:3100`. The Honeypot dashboard shows events, decoys and logs. Configure a contact point and notification policy in Grafana Alerting for external notifications.

## Installation on one machine

Extract the [source archive from `main`](https://github.com/notfounddd/honeypot/archive/refs/heads/main.tar.gz) and run from the project directory

```bash
sudo sh deploy/setup.sh --local
```

## Installation on separate machines

Copy the entire `deploy/monitoring` directory to Linux B with systemd. The installer checks Grafana sources with signature verification. APT also tries the TUNA and NJU mirrors. If all sources are unavailable, use `sudo env HONEYPOT_SYSTEM_REPOS=1 sh install.sh` with a trusted system mirror.

```bash
cd monitoring
sudo sh install.sh
```

On Linux A, extract the source and run `sudo sh deploy/setup.sh --remote`. Enter B's address, an existing SSH username and port. On a trusted console on B, as that user, run the exact `python3 ./authorize-sensor.py ...` command printed by the installer from the `monitoring` directory. Paste the printed `known_hosts` line into the installer on A. Systemd keeps the tunnel running after reboot and reconnects after a break.

For an existing Grafana and Loki installation, run `sudo sh install.sh --provision-only` from the kit directory. Pass a different Loki data source UID after `--provision-only` if needed.

## Launch

On A, run `sudo honeypot tui` and select a network. Local networks default to IPVLAN L2. Select MACVLAN under **Advanced settings** if needed. For routed decoys, use `sudo honeypot routes` to print the commands again. See the [main guide](https://github.com/notfounddd/honeypot/blob/main/README.en.md) for network and decoy configuration. From your workstation, open an SSH tunnel to the Grafana machine

```text
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:13000:127.0.0.1:3000 MONITOR_USER@MONITOR_IP
```

Open the [dashboard](http://127.0.0.1:13000/d/honeypot). Read the initial admin password on the Grafana machine with `sudo cut -d= -f2- /etc/grafana/honeypot-monitoring-admin.env`.

## Implementation details

Alloy sends sensor events to Loki directly or through SSH. Loki retains logs in `/var/lib/loki` for seven days. Run `sudo honeypot doctor` on A. For remote monitoring, check `curl -fsS http://127.0.0.1:13100/ready` and `systemctl status honeypot-tunnel`. Generate a decoy request and look for the event in Grafana to verify delivery.
