# Honeypot

[English](README.en.md) | Русский

Honeypot запускает несколько сетевых приманок на одном Linux-хосте. TUI задаёт IP, hostname, профиль Linux или Windows, сервисы, порты, отображаемые версии и тестовые учётные данные. Один адрес может обслуживать несколько протоколов.

## Установка с мастером на Ubuntu

Скачай **Source code** из [релиза v0.4.1](https://github.com/notfounddd/honeypot/releases/tag/v0.4.1), распакуй на Ubuntu A и открой каталог с `deploy/setup.sh`:

```bash
sudo sh deploy/setup.sh
```

Мастер предложит выбрать локальный или удалённый мониторинг. На чистой установке он загружает пример конфигурации и включает службы ловушек и Alloy. При повторном запуске он сохраняет настройки ловушек.

- **Локальный мониторинг:** мастер устанавливает Honeypot, Alloy, Grafana и Loki на Ubuntu A и настраивает прямую отправку в Loki.
- **Удалённый мониторинг:** мастер устанавливает датчик на Ubuntu A и настраивает SSH-туннель к Ubuntu B. Сначала установи комплект мониторинга на B (см. ниже) или подготовь существующий Grafana с Loki на `127.0.0.1:3100`.

Для удалённого варианта введи фактический адрес Ubuntu B, имя существующего SSH-пользователя на B и SSH-порт (по умолчанию `22`). Мастер создаст или повторно использует выделенный ключ и выведет полную команду `python3 ./authorize-sensor.py --host HOST --port PORT --user USER 'ssh-ed25519 …'`. Выполни **именно выведенную команду** на B под указанным пользователем из распакованного каталога `honeypot-monitoring`. Команда добавит публичный ключ датчика и ограничит назначение локального проброса адресом Loki.

Через доверенную консоль B получи строку `known_hosts`, которую выведет помощник, и вставь её в мастер на A без изменений. Мастер закрепит ключ сервера и запустит туннель как службу с автозапуском и переподключением. Затем он дождётся ответа Loki `/ready`. Если установка прервалась, повтори `sudo honeypot setup-remote` на A. Для локальной настройки используй `sudo honeypot setup-local`.

После настройки проверь службы на Ubuntu A. Для удалённого мониторинга выполни:

```bash
systemctl is-enabled honeypot-tunnel
systemctl is-active honeypot-tunnel alloy honeypot
curl -fsS --max-time 5 http://127.0.0.1:13100/ready
```

Для локального мониторинга выполни:

```bash
systemctl is-active alloy honeypot
curl -fsS --max-time 5 http://127.0.0.1:3100/ready
```

В обоих режимах создай тестовое событие на Ubuntu A.

```bash
curl -fsSI --max-time 5 http://10.77.31.2/
```

Для конфигурации из примера запрос вернёт `HTTP/1.1 200 OK`. Найди новое событие HTTP в дашборде **Honeypot** или [проверь его напрямую в Loki](#3-настрой-ssh-туннель-от-ubuntu-a-до-ubuntu-b). Если конфигурация своя, подставь адрес и порт своей HTTP-ловушки. Для удалённого режима мастер печатает фактический URL проверки туннеля.

## Ручная установка на две Ubuntu

- **Ubuntu A, датчик.** Honeypot запускает ловушки, Alloy отправляет события.
- **Ubuntu B, мониторинг.** Loki хранит события, Grafana показывает дашборд и оповещения.

Замени `MONITOR_IP` на IP Ubuntu B, а `MONITOR_USER` — на имя существующего SSH-пользователя на Ubuntu B. С Ubuntu A нужен доступ к SSH-порту Ubuntu B.

### 1. Ubuntu B — установи Grafana и Loki

Скачай отдельный архив мониторинга через авторизованный аккаунт GitHub и перенеси его на Ubuntu B. Для установки достаточно этого архива. [Скачать honeypot-monitoring-v0.4.1.tar.gz](https://github.com/notfounddd/honeypot/releases/download/v0.4.1/honeypot-monitoring-v0.4.1.tar.gz)

```bash
tar -xzf honeypot-monitoring-v0.4.1.tar.gz
cd honeypot-monitoring
sudo sh install.sh
```

Установщик поставит Grafana, Loki и OpenSSH Server, включит автозапуск и добавит дашборд **Honeypot** с правилом оповещения. Loki и Grafana будут слушать на `127.0.0.1:3100` и `127.0.0.1:3000` соответственно. [Инструкция комплекта мониторинга](deploy/monitoring/README.md)

### 2. Ubuntu A — установи Honeypot и Alloy

```bash
sudo apt update
sudo apt install -y ca-certificates curl git python3 python3-venv \
  iproute2 util-linux openssh-client

sudo install -d -m 0755 /etc/apt/keyrings
sudo curl -fsSL https://apt.grafana.com/gpg-full.key \
  -o /etc/apt/keyrings/grafana.asc
echo 'deb [signed-by=/etc/apt/keyrings/grafana.asc] https://apt.grafana.com stable main' \
  | sudo tee /etc/apt/sources.list.d/grafana.list >/dev/null
sudo apt update
sudo apt install -y alloy

git clone --branch v0.4.1 https://github.com/notfounddd/honeypot.git
cd honeypot
sudo sh deploy/install.sh
```

Для клонирования нужен доступ к приватному репозиторию. Если Git на Ubuntu A не авторизован, скачай **Source code** из релиза, перенеси архив на Ubuntu A, распакуй и запусти `sudo sh deploy/install.sh` из распакованного каталога. [Релиз v0.4.1](https://github.com/notfounddd/honeypot/releases/tag/v0.4.1)

На чистой Ubuntu A загрузи пример с двумя ловушками и создай выделенный ключ для туннеля:

```bash
sudo install -o root -g honeypot -m 0640 \
  deploy/example.json /etc/honeypot/config.json
sudo honeypot tunnel-keygen
```

### 3. Настрой SSH-туннель от Ubuntu A до Ubuntu B

**На Ubuntu B** войди под пользователем, которого укажешь в TUI, и проверь параметры подключения.

```bash
whoami
ip -br -4 addr show scope global
systemctl is-active ssh
curl -fsS --max-time 5 http://127.0.0.1:3100/ready
```

Если `whoami` выводит `user`, используй `user` в поле SSH-пользователя. Loki на Ubuntu B должен ответить `ready`.

**На Ubuntu A** скопируй публичный ключ датчика и запомни его отпечаток.

```bash
sudo cat /etc/honeypot/ssh/id_ed25519.pub
sudo ssh-keygen -lf /etc/honeypot/ssh/id_ed25519.pub
```

**На Ubuntu B** открой файл ключей того же пользователя, которого показала команда `whoami`.

```bash
mkdir -p ~/.ssh
chmod 700 ~/.ssh
touch ~/.ssh/authorized_keys
chmod 600 ~/.ssh/authorized_keys
nano ~/.ssh/authorized_keys
```

Добавь строку с ключом датчика, сохранив остальные записи. Подставь полный публичный ключ с Ubuntu A вместо части от `ssh-ed25519` до конца строки. Если этот ключ уже есть в файле, добавь префикс к его существующей строке. Префикс разрешает локальный проброс только до Loki на `127.0.0.1:3100`.

```text
restrict,port-forwarding,permitopen="127.0.0.1:3100",command="/bin/false" ssh-ed25519 AAAA... honeypot-tunnel
```

Сверь отпечаток ключа с выводом на Ubuntu A.

```bash
ssh-keygen -lf ~/.ssh/authorized_keys
```

**На Ubuntu B** через доверенную консоль прочитай публичный ключ самого SSH-сервера.

```bash
sudo cat /etc/ssh/ssh_host_ed25519_key.pub
```

**На Ubuntu A** открой `sudoedit /etc/honeypot/ssh/known_hosts` и добавь строку `MONITOR_IP ssh-ed25519 AAAA...` с реальным IP Ubuntu B и ключом из её консоли. В команде проверки ниже подставь тот же IP. Для нестандартного SSH-порта используй `[MONITOR_IP]:порт` и в записи, и в аргументе `-F`.

```bash
sudo ssh-keygen -F 'MONITOR_IP' -f /etc/honeypot/ssh/known_hosts
```

**На Ubuntu A** открой `sudo honeypot tui`, выбери **SSH-туннель** и включи его.

| Поле | Значение |
|---|---|
| SSH-сервер | `MONITOR_IP` |
| Пользователь SSH | `MONITOR_USER`, результат `whoami` на Ubuntu B |
| Порт SSH-сервера | `22` или фактический SSH-порт Ubuntu B |
| Локальный порт туннеля | `13100` |
| Адрес Loki со стороны SSH-сервера | `127.0.0.1` |
| Порт Loki на SSH-сервере | `3100` |

Выбери **Сохранить изменения**, затем **Сохранить и настроить отправку в Loki**. На Ubuntu A проверь состояние туннеля и создай событие методом `HEAD` на HTTP-приманке из примера.

```bash
sudo systemctl enable --now honeypot alloy
systemctl is-enabled honeypot-tunnel
systemctl is-active honeypot-tunnel alloy honeypot
curl -fsS --max-time 5 http://127.0.0.1:13100/ready
curl -fsSI --max-time 5 http://10.77.31.2/
```

Ожидай `enabled`, три `active`, `ready` от Loki через туннель и `HTTP 200` от приманки. Через несколько секунд **на Ubuntu B** найди полученное событие в Loki.

```bash
curl -fsSG http://127.0.0.1:3100/loki/api/v1/query_range \
  --data-urlencode 'query={job="honeypot",honeypot="linux-web",protocol="http"} | json | method="HEAD"' \
  --data-urlencode 'since=5m' \
  --data-urlencode 'limit=5' \
  | python3 -c 'import json, sys; print(json.dumps(json.load(sys.stdin)["data"]["result"], indent=2))'
```

В результате ищи `HEAD` с текущим временем и метку `sensor_host` с именем Ubuntu A. Это же событие будет видно в панели **События взаимодействия** в Grafana.

Если туннель не отвечает, проверь журналы на обеих машинах.

```bash
# Ubuntu A
sudo journalctl -u honeypot-tunnel -u alloy -n 50 --no-pager

# Ubuntu B
sudo journalctl -u ssh -n 30 --no-pager
```

| Сообщение | Что проверить |
|---|---|
| `Invalid user monitor` на B | В TUI укажи существующего пользователя с ключом в `authorized_keys`. |
| `Permission denied (publickey,password)` на A | Сверь имя пользователя и отпечаток ключа в его `authorized_keys` на B. |
| `Host key verification failed` на A | Сверь ключ сервера, IP и SSH-порт в `known_hosts` на A. |
| `administratively prohibited` на A | Цель в TUI должна совпадать с `permitopen="127.0.0.1:3100"`; также проверь, что SSH-сервер разрешает локальный проброс. |

### 4. Открой Grafana с рабочего компьютера

Открой отдельный туннель к Grafana через обычный SSH-доступ к Ubuntu B. Вставь команду одной строкой. Она подходит и для Bash, и для PowerShell.

```text
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:13000:127.0.0.1:3000 MONITOR_USER@MONITOR_IP
```

Войди как `admin`, выбери **Last 5 minutes** и найди тестовое событие. [Дашборд Honeypot](http://127.0.0.1:13000/d/honeypot)

Начальный пароль для `admin` можно посмотреть **на Ubuntu B**:

```bash
sudo cut -d= -f2- /etc/grafana/honeypot-monitoring-admin.env
```

Если Loki не отвечает или событие не появилось, проверь службы **на Ubuntu A**:

```bash
sudo journalctl -u honeypot-tunnel -u alloy -u honeypot -n 50 --no-pager
```

## Установка на Linux

Нужны Python 3.11+, `venv`, `iproute2`, `util-linux` и systemd. На Ubuntu:

```bash
sudo apt-get install python3 python3-venv iproute2 util-linux openssh-client
sudo sh deploy/install.sh
sudo honeypot tui
sudo systemctl enable --now honeypot
```

В TUI можно выбрать язык интерфейса **Русский** или **English**. Открой **Network settings**, затем **Add honeypot**. Укажи IP вручную или прими следующий свободный адрес из выделенного пула. Для одной ловушки можно добавить несколько сервисов. **Save and restart decoys** сохраняет конфигурацию и применяет её. Для SSH, FTP и Telnet нужны тестовые логин и пароль. HTTP поддерживает анонимный доступ или Basic Auth.

`deploy/example.json` содержит два примера для изолированного пула. На чистой установке его можно скопировать через `sudo install -o root -g honeypot -m 0640 deploy/example.json /etc/honeypot/config.json`. Проверь конфигурацию командой `sudo honeypot check`. Для журнала используй `journalctl -f -u honeypot -o cat`.

## Сеть

| Режим | Подключение |
|---|---|
| **Isolated** | Создаёт сетевое пространство Linux и пару veth. Укажи отдельный RFC1918 IPv4-пул, например `10.77.31.0/29`. Первый адрес хоста резервируется для стороны Ubuntu, следующие адреса доступны приманкам. Веб- и SSH-сервисы в namespace могут занимать стандартные порты. |
| **Existing** | Использует ровно те IPv4-адреса, которые уже назначены выбранному Linux-интерфейсу. |
| **Managed** | Назначает указанные IPv4-адреса выбранному Linux-интерфейсу и удаляет свои адреса при остановке. Для этого нужны адреса, выделенные под ловушки в твоём сегменте. |

Для внешнего доступа к **Isolated** настрой на тестовом клиенте или шлюзе маршрут к пулу через Ubuntu. На Ubuntu разреши пересылку только между тестовой сетью и пулом, а внутри `honeypot` добавь обратный маршрут к тестовой сети через адрес стороны Ubuntu. На свежей установке пул доступен с хоста Ubuntu. В режиме **Existing** или **Managed** проверь wildcard-слушатели на хосте. Например, настоящий SSH на `0.0.0.0:22` уже занимает порт 22 на всех адресах основного сетевого пространства.

В режиме **Managed** на одном интерфейсе можно назначить несколько адресов и использовать на них одинаковый порт, если он свободен. После применения проверь адреса командой `ip -br -4 addr show dev ИНТЕРФЕЙС`, слушатели — `sudo ss -ltnp`, конфликтующие порты — `sudo journalctl -u honeypot -n 50 --no-pager`. Если часть портов занята, остальные слушатели и добавленные IP продолжают работать. Для SSH-приманки на хосте с системным SSH на порту 22 выбери свободный порт, например 2222.

При обновлении с v0.3.x установщик переносит конфигурацию и ключи в `/etc/honeypot` и переводит службы на новые имена. На сервере Grafana повторно запусти установку мониторинга в режиме `--provision-only`, чтобы обновить дашборд.

Профили Linux и Windows влияют на представление сервисов, например на SSH-баннер, HTTP Server и ответ FTP SYST. Сетевой стек остаётся Linux. SSH и Telnet могут подтвердить тестовый вход и показать приветствие. FTP поддерживает диалог авторизации без файловых операций.

## Loki, Grafana и Alerting

Для отдельного сервера мониторинга скачай архив `honeypot-monitoring-v0.4.1.tar.gz` из Assets релиза. Архив содержит установщик Grafana, Loki и дашборда. [Релиз](https://github.com/notfounddd/honeypot/releases/tag/v0.4.1) · [Инструкция для сервера мониторинга](deploy/monitoring/README.md)

### Ловушки и удалённый Loki

На машине с ловушками установи Grafana Alloy из официального репозитория пакетов Grafana. В TUI открой **SSH-туннель** (**SSH tunnel**), включи его и укажи адрес, пользователя и порт SSH-сервера, локальный порт и адрес Loki со стороны SSH-сервера. Если Loki слушает на самом SSH-сервере, оставь `127.0.0.1:3100` в качестве удалённой цели. Локальный порт по умолчанию — `13100`. Имя пользователя и пароль Loki в URL не указывай.

```bash
sudo honeypot tunnel-keygen
```

Добавь публичный ключ, который выводит команда, в `authorized_keys` выбранного SSH-пользователя на сервере мониторинга. Закрепи проверенный ключ самого сервера в `/etc/honeypot/ssh/known_hosts` на датчике. Для нестандартного SSH-порта используй имя `[monitor-host]:порт` в записи `known_hosts`. Служба проверяет ключ сервера при каждом подключении.

Для отдельного SSH-пользователя можно ограничить ключ для туннеля до Loki:

```text
restrict,port-forwarding,permitopen="127.0.0.1:3100" ssh-ed25519 AAAA... honeypot-tunnel
```

В TUI нажми **Сохранить и настроить отправку в Loki** (**Save and apply Loki delivery**). Программа настроит Alloy на локальный конец туннеля и включит `honeypot-tunnel.service`. Systemd запускает туннель после перезагрузки и повторяет попытку через 5 секунд после завершения SSH. Для SSH используется выделенный ключ.

Прямой URL до Loki по-прежнему поддерживается, когда машине доступен HTTPS или локальный endpoint.

```bash
sudo systemctl status honeypot-tunnel
journalctl -u honeypot-tunnel -u alloy -f
```

На сервере Grafana подключи тот же Loki как источник данных. Чтобы установить дашборд и правило в существующую Grafana, используй UID её Loki-источника:

```bash
sudo sh deploy/install-monitoring.sh --grafana-only YOUR_LOKI_DATASOURCE_UID
```

Из **Explore** поток можно проверить запросом `{job="honeypot"}`. Метка `sensor_host` содержит имя машины Alloy для различения источников. Машине с ловушками требуется доступ к Loki, а серверу Grafana — доступ к тому же Loki для чтения.

### Всё на одном хосте

На хосте с уже работающими Grafana, Loki и Alloy из APT:

```bash
sudo sh deploy/install-monitoring.sh
```

Инсталлятор добавляет отдельный поток Alloy, дашборд **Honeypot** и правило **Honeypot inbound activity**. Дашборд показывает события по времени, топ IP, результаты входов и журнал. Правило проверяется каждые 10 секунд, объединяет одинаковые события в минутном окне и обрабатывает до 100 групп за одну оценку. Для доставки за пределы Grafana создай Contact point и маршрут уведомлений в Grafana Alerting.

В журналах есть время, имя и профиль ловушки, IP и порты обеих сторон, протокол, тип события, результат и имя пользователя при наличии. PTR-имя источника появляется, когда его может получить системный резолвер приманки. PTR — подсказка, а не идентификатор устройства. При отдельном namespace DNS должен быть доступен из этого namespace или имя должно присутствовать в локальном файле hosts. Для диагностики полезны ICMP type/code, TCP-флаги, размер IP-пакета, MAC из ARP и HTTP-метод. Пароли, содержимое запросов и сетевые пакеты целиком в Loki не отправляются.

Сенсор видит входящий трафик на настроенном интерфейсе, включая ICMP, ARP, UDP и TCP на закрытые порты. SYN может принадлежать как обычному подключению, так и сканеру. Повторные пакеты объединяются в пределах одной секунды для одного потока.

## Проверка примера

С хоста Ubuntu, где установлен пример:

```bash
ping -c 1 10.77.31.2
curl -i http://10.77.31.2/
ssh demo@10.77.31.2
curl -v --user demo ftp://10.77.31.3/
telnet 10.77.31.3
```

Тестовый пароль примера — `example-decoy`. В дашборде выбери интервал **Last 5 minutes**. В Grafana Alerting проверь правило **Honeypot inbound activity**.
