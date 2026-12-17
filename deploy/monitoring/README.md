# Комплект мониторинга Honeypot

[English](#honeypot-monitoring-kit) | Русский

## Описание

Комплект устанавливает на Ubuntu Grafana, Loki и OpenSSH Server, добавляет дашборд **Honeypot** и правило **Honeypot inbound activity**. Grafana слушает `127.0.0.1:3000`, Loki — `127.0.0.1:3100`. Loki хранит журналы в `/var/lib/loki` семь дней.

На дашборде график событий находится слева вверху, общее число — справа. Ниже показан список ловушек, включая те, к которым ещё не обращались, а внизу — журнал событий. После остановки датчика его ловушки исчезают из списка примерно через две минуты. Для внешних уведомлений настрой точку контакта и политику в **Grafana Alerting**.

Датчик v0.6.0 поддерживает SMTP и Redis. SMTP отклоняет RCPT и DATA и не пересылает почту. Redis поддерживает RESP2/RESP3, PING и синтетический INFO, а при заданных тестовых учётных данных требует AUTH. Пароли и содержимое запросов не записываются. Подробности и примеры запросов есть в основной инструкции.

## Одна машина Linux / Ubuntu

На Ubuntu распакуй исходный код v0.6.0 и из его каталога выполни

```bash
sudo sh deploy/setup.sh --local
sudo honeypot tui
```

Мастер установит весь стек и настроит прямую отправку в Loki. В TUI выбери **LAN: отдельный виртуальный интерфейс для каждой ловушки**, интерфейс LAN и свободные адреса вне диапазона DHCP. Замени IP примеров на адреса из подсети интерфейса или удали примеры. Выбери **Сохранить и перезапустить ловушки**. Для обновления повтори команду мастера из нового архива. Подробности и проверка сети описаны в [основной инструкции](https://github.com/notfounddd/honeypot/blob/v0.6.0/README.md).

## Две машины Linux / Ubuntu

На Ubuntu B распакуй архив мониторинга и установи службы:

```bash
tar -xzf honeypot-monitoring-v0.6.0.tar.gz
cd honeypot-monitoring
sudo sh install.sh
```

На Ubuntu A из исходного кода запусти `sudo sh deploy/setup.sh --remote`. Введи адрес B, существующего SSH-пользователя и порт. На доверенной консоли B под этим пользователем выполни полную команду `python3 ./authorize-sensor.py --host HOST --port PORT --user USER 'ssh-ed25519 …'`, которую напечатал мастер, из каталога `honeypot-monitoring`. Вставь выведенную помощником строку `known_hosts` в мастер на A без изменений. Мастер проверит ключ сервера, запустит туннель и дождётся `/ready` от Loki. Передавать приватные ключи или пароли не нужно.

Если Grafana и Loki уже работают на B, можно пропустить установку пакетов. Для обновления дашборда из нового комплекта выполни `sudo sh install.sh --provision-only`. Если у источника Loki другой UID, укажи его после `--provision-only`. Если настройка A прервалась, после исправления причины повтори `sudo honeypot setup-remote`. Для ручной настройки туннеля и проверки событий смотри [основную инструкцию](https://github.com/notfounddd/honeypot/blob/v0.6.0/README.md).

## Доступ и диагностика

На рабочем компьютере открой доступ к Grafana через SSH, подставив пользователя и адрес машины с Grafana:

```text
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:13000:127.0.0.1:3000 MONITOR_USER@MONITOR_IP
```

Открой [дашборд Honeypot](http://127.0.0.1:13000/d/honeypot). Логин — `admin`. Начальный пароль на машине с Grafana можно посмотреть командой

```bash
sudo cut -d= -f2- /etc/grafana/honeypot-monitoring-admin.env
```

На A запусти `sudo honeypot doctor` или `sudo honeypot --json doctor`. Проверка не создаёт тестового события и возвращает код 1 при сбое обязательной проверки. Локальная Grafana проверяется в информационных целях. При удалённом мониторинге проверь туннель и Alloy:

```bash
sudo systemctl status honeypot-tunnel
sudo journalctl -u honeypot-tunnel -u alloy -n 50 --no-pager
curl -fsS --max-time 5 http://127.0.0.1:13100/ready
```

На машине с Loki проверь `curl -fsS http://127.0.0.1:3100/ready`.

## Honeypot monitoring kit

### Description

The kit installs Grafana, Loki and OpenSSH Server on Ubuntu, and provisions the **Honeypot** dashboard and **Honeypot inbound activity** rule. Grafana listens on `127.0.0.1:3000` and Loki on `127.0.0.1:3100`. Loki retains logs in `/var/lib/loki` for seven days.

The dashboard shows the event graph at the top left and the total on the right. The inventory below includes quiet decoys, and the event log appears at the bottom. Decoys disappear from the inventory about two minutes after their sensor stops. Configure a contact point and policy in **Grafana Alerting** for external notifications.

The v0.6.0 sensor supports SMTP and Redis. SMTP rejects RCPT and DATA and never relays mail. Redis supports RESP2/RESP3, PING and synthetic INFO, with AUTH when test credentials are configured. Passwords and request contents are not logged. The main instructions include example requests.

### One Linux / Ubuntu machine

Extract the v0.6.0 source on Ubuntu and run

```bash
sudo sh deploy/setup.sh --local
sudo honeypot tui
```

The installer sets up the stack and direct delivery to Loki. In the TUI, select **LAN: virtual interface for each honeypot**, the LAN interface and free addresses outside the DHCP allocation range. Replace the example IPs with addresses in the interface subnet or remove the examples. Select **Save and restart decoys**. To upgrade, rerun the installer from the new archive. See the [main instructions](https://github.com/notfounddd/honeypot/blob/v0.6.0/README.en.md) for network configuration and verification.

### Two Linux / Ubuntu machines

On Ubuntu B, extract the monitoring archive and install the services.

```bash
tar -xzf honeypot-monitoring-v0.6.0.tar.gz
cd honeypot-monitoring
sudo sh install.sh
```

On Ubuntu A, run `sudo sh deploy/setup.sh --remote` from the source directory. Enter B's address, an existing SSH user and the port. On a trusted console on B, run the complete `python3 ./authorize-sensor.py --host HOST --port PORT --user USER 'ssh-ed25519 …'` command printed by the installer from the `honeypot-monitoring` directory as that user. Paste the helper's `known_hosts` line unchanged into the installer on A. The installer verifies the server key, starts the tunnel and waits for Loki's `/ready` response. No private keys or passwords need to be transferred.

If Grafana and Loki already run on B, skip package installation. To update the dashboard from the new kit, run `sudo sh install.sh --provision-only`. If the Loki data source has a different UID, pass it after `--provision-only`. If setup on A is interrupted, fix the cause and rerun `sudo honeypot setup-remote`. See the [main instructions](https://github.com/notfounddd/honeypot/blob/v0.6.0/README.en.md) for manual tunnel setup and event verification.

### Access and diagnostics

From your workstation, open Grafana through SSH, replacing the user and address with those of the Grafana machine.

```text
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:13000:127.0.0.1:3000 MONITOR_USER@MONITOR_IP
```

Open the [Honeypot dashboard](http://127.0.0.1:13000/d/honeypot). The login is `admin`. On the Grafana machine, read the initial password with

```bash
sudo cut -d= -f2- /etc/grafana/honeypot-monitoring-admin.env
```

On A, run `sudo honeypot doctor` or `sudo honeypot --json doctor`. The check emits no test event and exits with code 1 if a required check fails. Local Grafana health is informational. For remote monitoring, check the tunnel and Alloy.

```bash
sudo systemctl status honeypot-tunnel
sudo journalctl -u honeypot-tunnel -u alloy -n 50 --no-pager
curl -fsS --max-time 5 http://127.0.0.1:13100/ready
```

On the Loki machine, check `curl -fsS http://127.0.0.1:3100/ready`.
