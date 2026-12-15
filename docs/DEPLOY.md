# Развёртывание на VPS

Серверная часть — один контейнер `vkturn-server` (Docker, сеть хоста). Он принимает DTLS-SRTP на
UDP 56010 и пересылает расшифрованные пакеты в локальный WireGuard (`wg-vkturn`, `127.0.0.1:51820`).

**Рабочий сервис на UDP 56000 (`vkturn-srtp.service`) не затрагивается**: наш сервер живёт на
отдельном порту и ничего в нём не меняет. Порт 56010 выбран по умолчанию именно поэтому.

Что есть и чего нет: систему управления процессом даёт Docker (`restart: unless-stopped`), systemd-юнита
нет. Клиента (iOS, TURN, получение учётных данных VK) пока нет — см. `docs/ROADMAP.md`. Сервер сейчас можно
проверить только нашей же утилитой `loopcheck`, а не настоящим клиентом.

## Что получится

| | |
|---|---|
| Контейнер | `vkturn-server`, образ `my-vk-turn-tunnel/vkturn-server`, ≈ 12 МБ (`FROM scratch`) |
| Порты | UDP 56010 (наружу), TCP 56011 (админ-интерфейс, **только 127.0.0.1**) |
| Каталог | `/opt/my-vk-turn-tunnel` (git-клон; ops-mcp находит проекты под `/opt` и `/root`) |
| Права | пользователь 10001, корневая ФС только для чтения, `cap_drop: ALL`, `no-new-privileges`, 256 МБ, 256 процессов |
| Секреты | нет: `.env` содержит только пределы и адреса |

Сеть хоста нужна, чтобы достать локальный WireGuard на `127.0.0.1`. Следствие: Docker **не** открывает порт
мимо файрвола, как делает при `ports:` — правило ufw нужно добавить самому (шаг 4).

## Предусловия

`scripts/bootstrap_vps.sh` проверяет их сам и ничего не меняет, пока вы не передали `--apply`:

- Docker и плагин `docker compose`, `git`;
- интерфейс `wg-vkturn` существует и на UDP 51820 кто-то слушает (иначе это не тот сервер);
- UDP 56010 и TCP 56011 свободны;
- для адреса `git@github.com:…` — ключ развёртывания (шаг 1).

## Установка

Один раз, от root на сервере. Дальше обновления идут через ops-mcp.

### 1. Ключ развёртывания (только чтение)

Репозиторий приватный. У ops-mcp нет действия «первый clone», зато есть `ssh_keygen`:
вызовите его с `user=root`, `name=vkturn-tunnel` — появится `/root/.ssh/id_ed25519_vkturn-tunnel`, а в ответе
публичная часть. Добавьте её в GitHub: репозиторий → *Settings → Deploy keys → Add deploy key*,
**без** галочки «Allow write access». Сервер читает код, но не может его менять.

### 2. Первый клон

```bash
GIT_SSH_COMMAND='ssh -i /root/.ssh/id_ed25519_vkturn-tunnel -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new' \
  git clone git@github.com:Testudinate/my-vk-turn-tunnel.git /opt/my-vk-turn-tunnel
```

`accept-new` — доверие к ключу github.com при первом подключении. Строже: перед клоном сверьте отпечаток
с опубликованным на странице GitHub Docs «GitHub's SSH key fingerprints»:

```bash
ssh-keyscan -t ed25519 github.com 2>/dev/null | ssh-keygen -lf -
```

Если github.com уже есть в `/root/.ssh/known_hosts` (его оставляет любой прежний ssh-клон), `accept-new` ничего не меняет.

### 3. Сухой прогон

```bash
bash /opt/my-vk-turn-tunnel/scripts/bootstrap_vps.sh
```

Скрипт печатает проверки и план. Красные строки (`✗`) надо исправить: с ними `--apply` откажется работать,
ничего не изменив. Он также проверит, что в клоне нет локальных правок и origin совпадает.

### 4. Выполнение

```bash
bash /opt/my-vk-turn-tunnel/scripts/bootstrap_vps.sh --apply
```

Скрипт обновит клон (только fast-forward), создаст `.env` из `.env.example` (если его нет), пропишет клону
`core.sshCommand` с ключом развёртывания — тот же ключ нужен ops-mcp при `git fetch` — и выполнит
`docker compose up -d --build`, затем дождётся состояния `healthy`. Первая сборка скачивает образ компилятора
и модули Go и занимает минуты; повторные — секунды.

Если ufw активен, а правила для порта нет, скрипт только скажет, что выполнить. Либо повторите с
`--open-firewall`, либо вручную:

```bash
ufw allow 56010/udp comment vkturn-tunnel
```

Параметры скрипта: `--dir`, `--repo`, `--branch`, `--key`, `--wg-iface`, `--no-start`, `--open-firewall`
(`bash scripts/bootstrap_vps.sh --help`). `--no-start` готовит клон и `.env`, но контейнер не запускает —
удобно, если хотите сначала поправить пределы в `.env`.

### 5. Проверка

```bash
curl -fsS http://127.0.0.1:56011/healthz
curl -fsS http://127.0.0.1:56011/stats
docker ps --filter name=vkturn-server
```

Через ops-mcp: `discover` (проект `my-vk-turn-tunnel` должен появиться), `instances`, `ports` (UDP 56010 —
наш, UDP 56000 и 51820 — как были), `logs`.

Достижимость порта снаружи и работу DTLS-SRTP по интернету проверьте с любой машины, где есть Go ≥ 1.24
(это единственная проверка «с той стороны» без настоящего клиента):

```bash
go run ./tools/loopcheck probe --server <IP_СЕРВЕРА>:56010 --handshake-only
```

Ожидается `OK: 3 соединений установлено …`, а в `/stats` на сервере растёт `handshake_ok`. Эхо через
WireGuard эта команда не проверяет: настоящий WireGuard на мусорные пакеты не ответит. Полный сквозной прогон с
эхо-заглушкой делает `make smoke` (локально, без VPS).

## Профиль клиента

Нужны: публичный ключ сервера WireGuard, адрес сервера и (для эталонного приложения) ссылка на звонок.

На сервере, от root:

```bash
wg show wg-vkturn public-key
```

На любой машине с Go (приватный ключ клиента рождается там, где вы запускаете `mkconfig`):

```bash
export VKTURN_VK_LINK='<ссылка на звонок WorkSpace>'
go run ./tools/mkconfig gen --server-pub <ПУБЛИЧНЫЙ_КЛЮЧ_СЕРВЕРА> --peer <IP_СЕРВЕРА>:56010 --server-name my-vkturn
```

Ссылку лучше передавать через `VKTURN_VK_LINK`, а не флагом: так она не попадает в историю команд.
`--connections` по умолчанию 4 (для первых проверок; эталонное приложение берёт 30, максимум 60),
`--address` по умолчанию `10.80.0.2/32`, `--dns` — `1.1.1.1,9.9.9.9`.

Вывод — два блока:

1. `[Peer]` для сервера: публичный ключ клиента, preshared key и `AllowedIPs = <адрес клиента>/32`. Добавьте
   его в интерфейс `wg-vkturn` так же, как вы добавляли пиров раньше (как именно сохраняется конфигурация этого
   интерфейса на сервере, проект не выяснял — действий над WireGuard он не делает).
2. Ссылка `vkturnproxy://import?data=…` для приложения.

> **Ссылка и весь вывод `mkconfig gen` содержат приватный ключ клиента и preshared key.** Это пароль.
> Передавайте только лично (QR на своём экране), не пересылайте в общих чатах, после импорта удаляйте.
> `--out ФАЙЛ` пишет файлы с правами 0600 и отказывается перезаписывать существующие без `--force`.
> Посмотреть содержимое ссылки без секретов: `mkconfig decode ССЫЛКА`; с секретами — `--reveal`.

Если у вас есть ссылка из эталонного приложения, передайте её как `--template ССЫЛКА`: типы полей (число,
строка, булево) возьмутся из неё — точный формат полей проект не знает (`docs/protocol.md`, §9).

Заведите адрес каждому клиенту свой (`--address 10.80.0.3/32` и т. д.) и не повторяйте уже занятые на `wg-vkturn`.

## Обновление

После слияния PR в `main`: ops-mcp → `deploy` для проекта `my-vk-turn-tunnel`. Он делает
`git fetch` → fast-forward → `docker compose up -d --build vkturn-server` → проверка здоровья. Вручную то же:

```bash
cd /opt/my-vk-turn-tunnel && git pull --ff-only && docker compose up -d --build
```

Не `docker compose restart`: он не подхватывает ни новый образ, ни изменённый `.env`.

Откат — ops-mcp `rollback` либо `git checkout <коммит>` и тот же `up -d --build`.
Остановка: `cd /opt/my-vk-turn-tunnel && docker compose down` (порты освобождаются, рабочий сервис не затрагивается).

Если deploy отказал из-за незакоммиченных файлов — клон не должен правиться руками. `.env` в `.gitignore`,
поэтому он не мешает.

## Настройка

Все параметры — в `.env` (шаблон `.env.example`, у каждой переменной есть пояснение) и столько же флагов у
`vkturn-server` (`-help`): флаг сильнее переменной. Значения по умолчанию безопасны. Что важно знать:

- `VKTURN_MAX_PER_IP` не опускайте ниже 120. Предел считается по IP источника, то есть по IP релея VK, за
  которым стоят все соединения клиента (до 60). После смены сети старые соединения висят до
  `VKTURN_IDLE_TIMEOUT`, а новые уже приходят — предел должен вмещать оба поколения.
- `VKTURN_DOWNLINK_PACE` по умолчанию 0 (без ограничения). У эталона около 247 КиБ/с на соединение, потому что
  релей VK режет скорость на аллокацию; подбирайте замерами.
- `VKTURN_LOG_UNKNOWN_CONTROL=true` — писать теги неизвестных служебных сообщений: так находят недостающие
  форматы эталона (`docs/protocol.md`, §5). Содержимое пакетов сервер не пишет никогда.
- Админ-интерфейс принимает только loopback-адрес; с другим адресом сервер не запустится.

## Сборка за прокси и при лимите Docker Hub

По умолчанию сборка тянет `golang:1.26-alpine` с Docker Hub. Если он отдаёт `429` (исчерпан анонимный лимит):

```bash
VKTURN_GO_IMAGE=mcr.microsoft.com/oss/go/microsoft/golang:1.26-bookworm VKTURN_GOEXPERIMENT=nosystemcrypto \
  docker compose up -d --build
```

Сборка Go от Microsoft включает `GOEXPERIMENT=systemcrypto`, которому нужен cgo, — для статического бинарника
его выключает `VKTURN_GOEXPERIMENT=nosystemcrypto`. С официальным образом `VKTURN_GOEXPERIMENT` не нужен.

За прокси с перехватом TLS (корпоративный, песочница) передайте его сертификат и сеть сборки; `HTTPS_PROXY`
подхватывается из окружения:

```bash
export HTTPS_PROXY=http://host:port VKTURN_BUILD_NETWORK=host
export VKTURN_CA_BUNDLE_PEM="$(cat ca.pem)"
docker compose up -d --build
```

Проверка отключать нельзя — только добавлять сертификат. Эти переменные берутся из окружения, а не из `.env`
(сертификат многострочный).

### Смоук-тест без сборки через compose

`scripts/docker_smoke.sh` по умолчанию собирает образы сам. Чтобы прогнать его на готовых образах:

```bash
docker build --target server    -t vkturn-smoke/vkturn-server:local .
docker build --target loopcheck -t vkturn-smoke/loopcheck:local .
SMOKE_BUILD=0 bash scripts/docker_smoke.sh
```

(к `docker build` добавьте `--build-arg GO_IMAGE=… --build-arg GOEXPERIMENT=…` из раздела выше, если они нужны).
Скрипт поднимает отдельный compose-проект `vkturn-smoke` на портах 56090/56091/51899 и отказывается
стартовать на боевых портах 56000/56010/56011/51820/51830.

## Если что-то не так

| Симптом | Куда смотреть |
|---|---|
| Скрипт: «нет интерфейса wg-vkturn» | вы не на том сервере или WireGuard не поднят |
| Скрипт: «порт 56010 занят» | `ports` в ops-mcp / `ss -lunp`; сменить `VKTURN_LISTEN` в `.env` (не на 56000) |
| `healthy` не наступает | `docker logs vkturn-server`; админ-порт занят — `VKTURN_ADMIN` |
| Клиент не достучался до порта | ufw (шаг 4), затем файрвол у провайдера VPS |
| `handshake_fail` растёт | расхождение с клиентом по DTLS-SRTP: `VKTURN_LOG_LEVEL=debug`, профиль и EMS (`docs/protocol.md`, §3) |
| `ctl_unknown` растёт | клиент шлёт служебные сообщения, формата которых мы не знаем: `VKTURN_LOG_UNKNOWN_CONTROL=true` |
| `drop_per_ip` / `drop_capacity` растут | упёрлись в пределы (`/stats`, `.env`) |
| `wg_write_err` / `wg_read_err` растут | локальный WireGuard не слушает на `VKTURN_CONNECT` |
| `429` при сборке | раздел «Сборка за прокси и при лимите Docker Hub» |
