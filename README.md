# Honeypot

[English](README.en.md) | Русский

## Описание

Honeypot запускает несколько сетевых ловушек на одном Linux-хосте. В TUI можно выбрать IP, hostname, профиль Linux или Windows, сервисы SSH, FTP, HTTP и Telnet, порты, отображаемые версии и тестовые учётные данные. Для HTTP можно оставить анонимный доступ или задать Basic Auth. Для остальных сервисов нужны логин и пароль. Язык интерфейса переключается между **Русский** и **English**.

Alloy отправляет события в Loki, а Grafana показывает дашборд **Honeypot**. Слева вверху видны события по времени, справа — общее число событий. Ниже расположен список ловушек, включая те, к которым ещё не обращались, а внизу — журнал событий. В журнале доступны адреса и порты, протокол, результат, логин при наличии и имя источника из PTR, если его удалось определить. PTR может не совпадать с именем устройства. После остановки датчика его ловушки исчезают из списка примерно через две минуты. Пароли в Loki не отправляются.

Для уведомлений за пределами Grafana настрой в **Grafana Alerting** точку контакта и политику уведомлений. В комплекте есть правило **Honeypot inbound activity**.

## Одна машина Linux / Ubuntu

Инструкции рассчитаны на Ubuntu с systemd и доступом к APT. Скачай **Source code** из [релиза v0.5.0](https://github.com/notfounddd/honeypot/releases/tag/v0.5.0), распакуй архив и открой каталог с `deploy/setup.sh`.

```bash
sudo sh deploy/setup.sh --local
```

Мастер установит Honeypot, Alloy, Grafana и Loki и настроит прямую отправку в Loki. При чистой установке он загружает пример конфигурации и включает службы ловушек и Alloy. При повторном запуске настройки ловушек сохраняются.

### Настройка адресов и сервисов

1. Посмотри адреса интерфейсов командой `ip -br -4 addr`.
2. Запусти `sudo honeypot tui` и открой **Настройки сети**. Первый вариант — **LAN: отдельный виртуальный интерфейс для каждой ловушки**. Введи имя интерфейса, подключённого к нужной LAN. Если одна подсеть есть на нескольких адаптерах, выбери тот, через который доступны нужные клиенты.
3. Открой каждую примерную ловушку и замени её IP на свободный IPv4 из подсети выбранного интерфейса. Выбери адреса вне диапазона DHCP или зарезервируй их для ловушек. Можно удалить примеры и добавить свои. Укажи hostname, профиль ОС, сервисы, порты, версии и тестовые логин и пароль.
4. Выбери **Сохранить и перезапустить ловушки**. Проверь состояние командой `systemctl status honeypot`.

В режиме `network_mode: lan` каждая ловушка получает интерфейс Linux `hp-<hex IP>` с адресом /32 и локальным маршрутом. Для клиентов в той же LAN ручные маршруты не нужны. Для других подсетей нужна обычная маршрутизация в обе стороны. Сеть ВМ должна разрешать связь между узлами и выбранные адреса. Режим проверяет стандартную настройку Linux `arp_ignore=0`. Для примеров, оставленных в режиме **Isolated**, используются отдельная сеть и адреса `10.77.31.0/29`.

Служба загружает правила nftables для адресов ловушек и блокирует входящий трафик к ним вне ICMP и настроенных TCP-сервисов. Проверь, что действующий межсетевой экран разрешает ICMP и выбранные порты. Если системный SSH занимает порт 22, укажи для ловушки свободный порт, например 2222. Останавливать системный SSH не нужно.

### Проверка

```bash
systemctl is-active honeypot alloy loki grafana-server
curl -fsS --max-time 5 http://127.0.0.1:3100/ready
sudo journalctl -u honeypot -u alloy -n 50 --no-pager
```

С другой машины в LAN замени `DECOY_IP` и порт на адрес и порт HTTP-ловушки. Для изолированного примера можно выполнить запрос на самом датчике к `http://10.77.31.2/`.

```bash
ping -c 1 DECOY_IP
curl -fsSI --max-time 5 http://DECOY_IP:80/
```

На самой Ubuntu открой [Grafana](http://127.0.0.1:3000/d/honeypot). Для доступа с рабочего компьютера подними SSH-туннель, подставив пользователя и адрес датчика.

```text
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:13000:127.0.0.1:3000 SENSOR_USER@SENSOR_IP
```

Открой [дашборд Honeypot](http://127.0.0.1:13000/d/honeypot), выбери **Last 5 minutes**. Начальный пароль пользователя `admin` можно посмотреть на машине с Grafana.

```bash
sudo cut -d= -f2- /etc/grafana/honeypot-monitoring-admin.env
```

### Обновление

Распакуй исходный код новой версии и из его каталога повтори `sudo sh deploy/setup.sh --local`. Существующая конфигурация ловушек сохраняется. Если Grafana и Loki были установлены отдельно и Loki уже слушает `127.0.0.1:3100`, обнови работающий стек этими командами.

```bash
sudo apt install -y nftables
sudo sh deploy/install.sh
sudo sh deploy/monitoring/install.sh --provision-only
sudo honeypot setup-local
sudo systemctl restart honeypot
```

## Две машины Linux / Ubuntu

Ubuntu A запускает ловушки и Alloy. Ubuntu B принимает события в Loki и показывает их в Grafana. С A должен быть доступен SSH-порт B.

### Ubuntu B — мониторинг

Скачай `honeypot-monitoring-v0.5.0.tar.gz` из [релиза](https://github.com/notfounddd/honeypot/releases/tag/v0.5.0), перенеси на B и выполни:

```bash
tar -xzf honeypot-monitoring-v0.5.0.tar.gz
cd honeypot-monitoring
sudo sh install.sh
```

Комплект устанавливает Grafana, Loki и OpenSSH Server, включает автозапуск и добавляет дашборд и правило оповещения. Grafana слушает `127.0.0.1:3000`, Loki — `127.0.0.1:3100`. Если на B уже есть Grafana и Loki, пропусти установку пакетов и из каталога комплекта добавь дашборд командой `sudo sh install.sh --provision-only`. Для другого UID источника Loki передай его после `--provision-only`.

### Ubuntu A — датчик и SSH-туннель

Распакуй исходный код v0.5.0 на A, открой каталог с `deploy/setup.sh` и выполни:

```bash
sudo sh deploy/setup.sh --remote
```

Введи адрес B, существующего SSH-пользователя B и SSH-порт (по умолчанию 22). Мастер создаст или повторно использует выделенный ключ и выведет полную команду вида `python3 ./authorize-sensor.py --host HOST --port PORT --user USER 'ssh-ed25519 …'`.

На доверенной консоли B войди под указанным пользователем. Из распакованного каталога `honeypot-monitoring` выполни **точно ту команду, которую напечатал мастер**. Помощник добавит публичный ключ в `authorized_keys` с ограничением проброса на Loki. Получи выведенную строку `known_hosts` через доверенную консоль B и вставь её без изменений в мастер на A. Мастер закрепит ключ сервера, запустит туннель и дождётся ответа Loki `/ready`. Systemd запускает туннель после перезагрузки и переподключает его при обрыве. Передавать приватный ключ или пароль не нужно.

Настрой адреса ловушек через `sudo honeypot tui` по инструкции LAN из первого раздела. Если мастер прервался, после исправления причины повтори `sudo honeypot setup-remote`. Для обновления датчика распакуй новую версию и снова выполни `sudo sh deploy/setup.sh --remote`. На B обнови комплект командой `sudo sh install.sh --provision-only` из каталога новой версии.

### Проверка и диагностика

На A проверь туннель и службы.

```bash
systemctl is-enabled honeypot-tunnel
systemctl is-active honeypot-tunnel alloy honeypot
curl -fsS --max-time 5 http://127.0.0.1:13100/ready
sudo journalctl -u honeypot-tunnel -u alloy -u honeypot -n 50 --no-pager
```

Ожидай `enabled`, три `active` и `ready`. Создай HTTP-событие запросом к адресу своей ловушки. На B проверь поток, затем открой дашборд через SSH тем же способом, что в первом разделе, заменив адрес и пользователя на данные B.

```bash
curl -fsSG http://127.0.0.1:3100/loki/api/v1/query_range \
  --data-urlencode 'query={job="honeypot",protocol="http"} | json | method="HEAD"' \
  --data-urlencode 'since=5m' \
  --data-urlencode 'limit=10'
```

В результате ищи свежее событие и метку `sensor_host` с именем A. При `Permission denied (publickey)` проверь пользователя и его `authorized_keys` на B. При `Host key verification failed` сверь ключ сервера, адрес и порт. При `administratively prohibited` проверь разрешение SSH-проброса к `127.0.0.1:3100`. Журнал SSH на B доступен через `sudo journalctl -u ssh -n 50 --no-pager`.

### Ручная настройка туннеля

На A создай выделенный ключ и посмотри публичный ключ и его отпечаток.

```bash
sudo honeypot tunnel-keygen
sudo cat /etc/honeypot/ssh/id_ed25519.pub
sudo ssh-keygen -lf /etc/honeypot/ssh/id_ed25519.pub
```

На B войди под нужным SSH-пользователем. Открой файл ключей и добавь публичный ключ A с ограничением назначения, сохранив остальные записи.

```bash
mkdir -p ~/.ssh
chmod 700 ~/.ssh
touch ~/.ssh/authorized_keys
chmod 600 ~/.ssh/authorized_keys
nano ~/.ssh/authorized_keys
```

```text
restrict,port-forwarding,permitopen="127.0.0.1:3100",command="/bin/false" ssh-ed25519 AAAA... honeypot-tunnel
```

Сверь отпечаток командой `ssh-keygen -lf ~/.ssh/authorized_keys`. Через доверенную консоль B прочитай `sudo cat /etc/ssh/ssh_host_ed25519_key.pub`. На A открой `sudoedit /etc/honeypot/ssh/known_hosts` и добавь проверенный ключ в формате `HOST ssh-ed25519 AAAA...`. Для нестандартного порта имя — `[HOST]:PORT`. В TUI включи **SSH-туннель**, укажи адрес, пользователя и порт B, локальный порт 13100 и цель `127.0.0.1:3100`. Выбери **Сохранить и настроить отправку в Loki**. Прямая отправка без туннеля также доступна через URL Loki в TUI.

[Инструкция комплекта мониторинга](deploy/monitoring/README.md)
