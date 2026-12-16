# Honeypot Lab

[English](README.en.md) | Русский

Honeypot запускает несколько сетевых приманок на одном Linux-хосте. TUI задаёт IP, hostname, профиль Linux или Windows, сервисы, порты, отображаемые версии и тестовые учётные данные. Один адрес может обслуживать несколько протоколов.

## Установка на две Ubuntu

- **Ubuntu A, датчик.** Honeypot запускает ловушки, Alloy отправляет события.
- **Ubuntu B, мониторинг.** Loki хранит события, Grafana показывает дашборд и оповещения.

Далее `MONITOR_IP` — IP Ubuntu B, а `monitor` — существующий SSH-пользователь на Ubuntu B. Подставь свои значения. С Ubuntu A нужен доступ к SSH-порту Ubuntu B.

### 1. Ubuntu B — установи Grafana и Loki

Скачай отдельный архив мониторинга через авторизованный аккаунт GitHub и перенеси его на Ubuntu B. Для установки достаточно этого архива. [Скачать honeypot-monitoring-v0.3.1.tar.gz](https://github.com/notfounddd/honeypot/releases/download/v0.3.1/honeypot-monitoring-v0.3.1.tar.gz)

```bash
tar -xzf honeypot-monitoring-v0.3.1.tar.gz
cd honeypot-monitoring
sudo sh install.sh
```

Установщик поставит Grafana, Loki и OpenSSH Server, включит автозапуск и добавит дашборд **Honeypot Lab** с правилом оповещения. Loki и Grafana будут слушать на `127.0.0.1:3100` и `127.0.0.1:3000` соответственно. [Инструкция комплекта мониторинга](deploy/monitoring/README.md)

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

git clone --branch v0.3.1 https://github.com/notfounddd/honeypot.git
cd honeypot
sudo sh deploy/install.sh
```

Для клонирования нужен доступ к приватному репозиторию. Если Git на Ubuntu A не авторизован, скачай **Source code** из релиза, перенеси архив на Ubuntu A, распакуй и запусти `sudo sh deploy/install.sh` из распакованного каталога. [Релиз v0.3.1](https://github.com/notfounddd/honeypot/releases/tag/v0.3.1)

На чистой Ubuntu A загрузи пример с двумя ловушками и создай выделенный ключ для туннеля:

```bash
sudo install -o root -g honeypot-lab -m 0640 \
  deploy/example.json /etc/honeypot-lab/config.json
sudo honeypot-lab tunnel-keygen
```

### 3. Настрой SSH-туннель от Ubuntu A до Ubuntu B

1. **На Ubuntu B** добавь публичный ключ, выведенный командой `tunnel-keygen`, в `~monitor/.ssh/authorized_keys`. Чтобы разрешить этому ключу только туннель до Loki, добавь префикс перед полным ключом. Префикс и ключ должны быть на одной строке:

   ```text
   restrict,port-forwarding,permitopen="127.0.0.1:3100",command="/bin/false" ssh-ed25519 AAAA... honeypot-lab-tunnel
   ```

2. **На Ubuntu B** через доверенную консоль прочитай публичный ключ самого SSH-сервера:

   ```bash
   sudo cat /etc/ssh/ssh_host_ed25519_key.pub
   ```

   **На Ubuntu A** открой `sudoedit /etc/honeypot-lab/ssh/known_hosts` и добавь строку `MONITOR_IP ssh-ed25519 AAAA...` с реальным IP Ubuntu B и ключом из её консоли. Для нестандартного SSH-порта укажи `[MONITOR_IP]:порт` в начале строки.

3. **На Ubuntu A** открой `sudo honeypot-lab tui`, выбери **SSH-туннель**, включи его и заполни поля.

   | Поле | Значение |
   |---|---|
   | SSH-сервер | IP Ubuntu B |
   | Пользователь SSH | `monitor` |
   | Порт SSH-сервера | `22` |
   | Локальный порт туннеля | `13100` |
   | Адрес Loki со стороны SSH-сервера | `127.0.0.1` |
   | Порт Loki на SSH-сервере | `3100` |

   Выбери **Сохранить изменения**, затем **Сохранить и настроить отправку в Loki**. Включи автозапуск ловушек и Alloy, затем проверь туннель и создай тестовое HTTP-событие:

   ```bash
   sudo systemctl enable --now honeypot-lab alloy
   curl -fsS http://127.0.0.1:13100/ready
   curl -i http://10.77.31.2/
   ```

   Первый `curl` должен вернуть `ready`. Второй обращается к HTTP-приманке из примера, доступной с Ubuntu A.

### 4. Открой Grafana с рабочего компьютера

Открой отдельный туннель к Grafana через обычный SSH-доступ к Ubuntu B:

```bash
ssh -N -o ExitOnForwardFailure=yes \
  -L 127.0.0.1:13000:127.0.0.1:3000 monitor@MONITOR_IP
```

Войди как `admin`, выбери **Last 5 minutes** и найди тестовое событие. [Дашборд Honeypot Lab](http://127.0.0.1:13000/d/honeypot-lab)

Начальный пароль для `admin` можно посмотреть **на Ubuntu B**:

```bash
sudo cut -d= -f2- /etc/grafana/honeypot-monitoring-admin.env
```

Если Loki не отвечает или событие не появилось, проверь службы **на Ubuntu A**:

```bash
sudo journalctl -u honeypot-lab-tunnel -u alloy -u honeypot-lab -n 50 --no-pager
```

## Установка на Linux

Нужны Python 3.11+, `venv`, `iproute2`, `util-linux` и systemd. На Ubuntu:

```bash
sudo apt-get install python3 python3-venv iproute2 util-linux openssh-client
sudo sh deploy/install.sh
sudo honeypot-lab tui
sudo systemctl enable --now honeypot-lab
```

В TUI можно выбрать язык интерфейса **Русский** или **English**. Открой **Network settings**, затем **Add honeypot**. Укажи IP вручную или прими следующий свободный адрес из выделенного пула. Для одной ловушки можно добавить несколько сервисов. **Save and restart decoys** сохраняет конфигурацию и применяет её. Для SSH, FTP и Telnet нужны тестовые логин и пароль. HTTP поддерживает анонимный доступ или Basic Auth.

`deploy/example.json` содержит два примера для изолированного пула. На чистой установке его можно скопировать через `sudo install -o root -g honeypot-lab -m 0640 deploy/example.json /etc/honeypot-lab/config.json`. Проверь конфигурацию командой `sudo honeypot-lab check`. Для журнала используй `journalctl -f -u honeypot-lab -o cat`.

## Сеть

| Режим | Подключение |
|---|---|
| **Isolated** | Создаёт сетевое пространство Linux и пару veth. Укажи отдельный RFC1918 IPv4-пул, например `10.77.31.0/29`. Первый адрес хоста резервируется для стороны Ubuntu, следующие адреса доступны приманкам. Веб- и SSH-сервисы в namespace могут занимать стандартные порты. |
| **Existing** | Использует ровно те IPv4-адреса, которые уже назначены выбранному Linux-интерфейсу. |
| **Managed** | Назначает указанные IPv4-адреса выбранному Linux-интерфейсу и удаляет свои адреса при остановке. Для этого нужны адреса, выделенные под ловушки в твоём сегменте. |

Для внешнего доступа к **Isolated** настрой на тестовом клиенте или шлюзе маршрут к пулу через Ubuntu. На Ubuntu разреши пересылку только между тестовой сетью и пулом, а внутри `honeypot-lab` добавь обратный маршрут к тестовой сети через адрес стороны Ubuntu. На свежей установке пул доступен с хоста Ubuntu. В режиме **Existing** или **Managed** проверь wildcard-слушатели на хосте. Например, настоящий SSH на `0.0.0.0:22` уже занимает порт 22 на всех адресах основного сетевого пространства.

Профили Linux и Windows влияют на представление сервисов, например на SSH-баннер, HTTP Server и ответ FTP SYST. Сетевой стек остаётся Linux. SSH и Telnet могут подтвердить тестовый вход и показать приветствие. FTP поддерживает диалог авторизации без файловых операций.

## Loki, Grafana и Alerting

Для отдельного сервера мониторинга скачай архив `honeypot-monitoring-v0.3.1.tar.gz` из Assets релиза. Архив содержит установщик Grafana, Loki и дашборда. [Релиз](https://github.com/notfounddd/honeypot/releases/tag/v0.3.1) · [Инструкция для сервера мониторинга](deploy/monitoring/README.md)

### Ловушки и удалённый Loki

На машине с ловушками установи Grafana Alloy из официального репозитория пакетов Grafana. В TUI открой **SSH-туннель** (**SSH tunnel**), включи его и укажи адрес, пользователя и порт SSH-сервера, локальный порт и адрес Loki со стороны SSH-сервера. Если Loki слушает на самом SSH-сервере, оставь `127.0.0.1:3100` в качестве удалённой цели. Локальный порт по умолчанию — `13100`. Имя пользователя и пароль Loki в URL не указывай.

```bash
sudo honeypot-lab tunnel-keygen
```

Добавь публичный ключ, который выводит команда, в `authorized_keys` выбранного SSH-пользователя на сервере мониторинга. Закрепи проверенный ключ самого сервера в `/etc/honeypot-lab/ssh/known_hosts` на датчике. Для нестандартного SSH-порта используй имя `[monitor-host]:порт` в записи `known_hosts`. Служба проверяет ключ сервера при каждом подключении.

Для отдельного SSH-пользователя можно ограничить ключ для туннеля до Loki:

```text
restrict,port-forwarding,permitopen="127.0.0.1:3100" ssh-ed25519 AAAA... honeypot-lab-tunnel
```

В TUI нажми **Сохранить и настроить отправку в Loki** (**Save and apply Loki delivery**). Программа настроит Alloy на локальный конец туннеля и включит `honeypot-lab-tunnel.service`. Systemd запускает туннель после перезагрузки и повторяет попытку через 5 секунд после завершения SSH. Для SSH используется выделенный ключ.

Прямой URL до Loki по-прежнему поддерживается, когда машине доступен HTTPS или локальный endpoint.

```bash
sudo systemctl status honeypot-lab-tunnel
journalctl -u honeypot-lab-tunnel -u alloy -f
```

На сервере Grafana подключи тот же Loki как источник данных. Чтобы установить дашборд и правило в существующую Grafana, используй UID её Loki-источника:

```bash
sudo sh deploy/install-monitoring.sh --grafana-only YOUR_LOKI_DATASOURCE_UID
```

Из **Explore** поток можно проверить запросом `{job="honeypot-lab"}`. Метка `sensor_host` содержит имя машины Alloy для различения источников. Машине с ловушками требуется доступ к Loki, а серверу Grafana — доступ к тому же Loki для чтения.

### Всё на одном хосте

На хосте с уже работающими Grafana, Loki и Alloy из APT:

```bash
sudo sh deploy/install-monitoring.sh
```

Инсталлятор добавляет отдельный поток Alloy, дашборд **Honeypot Lab** и правило **Honeypot inbound activity**. Дашборд показывает события по времени, топ IP, результаты входов и журнал. Правило проверяется каждые 10 секунд, объединяет одинаковые события в минутном окне и обрабатывает до 100 групп за одну оценку. Для доставки за пределы Grafana создай Contact point и маршрут уведомлений в Grafana Alerting.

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
