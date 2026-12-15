#!/usr/bin/env bash
# Разовая установка vkturn-server на VPS. Запускать от root НА СЕРВЕРЕ.
#
#   bash scripts/bootstrap_vps.sh            # сухой прогон: проверки и план, ничего не меняет
#   bash scripts/bootstrap_vps.sh --apply    # выполнить
#
# Зачем отдельный скрипт: ops-mcp умеет deploy (git fetch → ff-only →
# docker compose up -d --build), но первый git clone и создание .env он не
# делает. Этот скрипт — единственный разовый шаг от root; дальше обновления идут
# через ops-mcp (discover → deploy).
#
# Что скрипт НЕ делает никогда: не трогает рабочий сервис на UDP 56000
# (vkturn-srtp.service), не меняет конфигурацию WireGuard, sshd и пользователей,
# не включает и не выключает ufw (правило для порта добавляется только с
# --open-firewall).
#
# Параметры:
#   --apply           выполнить (по умолчанию — только проверки и план)
#   --dir DIR         каталог клона (по умолчанию /opt/my-vk-turn-tunnel)
#   --repo URL        откуда клонировать (по умолчанию git@github.com:Testudinate/my-vk-turn-tunnel.git)
#   --branch NAME     ветка (по умолчанию main)
#   --key PATH        ключ развёртывания, только для ssh-адресов
#                     (по умолчанию /root/.ssh/id_ed25519_vkturn-tunnel)
#   --wg-iface NAME   интерфейс WireGuard, на который смотрит сервер (по умолчанию wg-vkturn);
#                     none — не проверять WireGuard (машина без него)
#   --open-firewall   добавить правило ufw allow <порт>/udp (иначе только подсказка)
#   --no-start        склонировать и подготовить .env, контейнер не запускать
# Код выхода: 0 — всё в порядке, 1 — проверки не прошли или шаг упал, 2 — неверные аргументы.

set -uo pipefail

DIR=/opt/my-vk-turn-tunnel
REPO=git@github.com:Testudinate/my-vk-turn-tunnel.git
BRANCH=main
KEY=/root/.ssh/id_ed25519_vkturn-tunnel
WG_IFACE=wg-vkturn
APPLY=0
OPEN_FW=0
NO_START=0
CONTAINER=vkturn-server

usage() { sed -n '2,/^set -uo/p' "${BASH_SOURCE[0]}" | sed '$d; s/^# \{0,1\}//'; }

while [ $# -gt 0 ]; do
  case "$1" in
    --apply) APPLY=1 ;;
    --open-firewall) OPEN_FW=1 ;;
    --no-start) NO_START=1 ;;
    --dir) DIR=${2:?--dir требует значение}; shift ;;
    --repo) REPO=${2:?--repo требует значение}; shift ;;
    --branch) BRANCH=${2:?--branch требует значение}; shift ;;
    --key) KEY=${2:?--key требует значение}; shift ;;
    --wg-iface) WG_IFACE=${2:?--wg-iface требует значение}; shift ;;
    -h | --help) usage; exit 0 ;;
    *) printf 'неизвестный аргумент: %s\n\n' "$1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

problems=0
say()     { printf '  %s\n' "$*"; }
warn()    { printf '  ! %s\n' "$*"; }
problem() { printf '  ✗ %s\n' "$*"; problems=$((problems + 1)); }
good()    { printf '  ✓ %s\n' "$*"; }
step()    { printf '\n== %s\n' "$*"; }

# run <команда…> — в сухом прогоне печатает, при --apply выполняет и прерывает скрипт при ошибке.
run() {
  if [ "$APPLY" = 1 ]; then
    printf '  + %s\n' "$*"
    "$@" || { printf '  ✗ шаг не удался (код %s): %s\n' "$?" "$*" >&2; exit 1; }
  else
    printf '  (план) %s\n' "$*"
  fi
}
# run_in <каталог> <команда…> — то же, но из каталога.
run_in() {
  local d=$1; shift
  if [ "$APPLY" = 1 ]; then
    printf '  + (cd %s && %s)\n' "$d" "$*"
    (cd "$d" && "$@") || { printf '  ✗ шаг не удался: %s\n' "$*" >&2; exit 1; }
  else
    printf '  (план) (cd %s && %s)\n' "$d" "$*"
  fi
}

# port_busy <udp|tcp> <порт> — занят ли порт на этом хосте. Читает /proc/net, без ss.
port_busy() {
  local proto=$1 hex f
  hex=$(printf '%04X' "$2")
  for f in "/proc/net/$proto" "/proc/net/${proto}6"; do
    [ -r "$f" ] || continue
    if awk -v p="$hex" -v proto="$proto" \
      'NR > 1 { n = split($2, a, ":"); if (a[n] == p && (proto == "udp" || $4 == "0A")) found = 1 } END { exit !found }' "$f"; then
      return 0
    fi
  done
  return 1
}

# env_value <ключ> <по умолчанию> — значение из $DIR/.env (если он уже есть), иначе по умолчанию.
env_value() {
  local v=""
  [ -r "$DIR/.env" ] && v=$(sed -n "s/^$1=//p" "$DIR/.env" | tail -n 1 | tr -d "\"'")
  printf '%s' "${v:-$2}"
}

is_ssh_url() { case "$REPO" in git@* | ssh://*) return 0 ;; *) return 1 ;; esac; }

printf 'vkturn-server: установка на VPS (%s)\n' "$([ "$APPLY" = 1 ] && echo 'ВЫПОЛНЕНИЕ' || echo 'сухой прогон — ничего не меняется')"

# ---------------------------------------------------------------------------
step "Проверки (только чтение)"

if [ "$(id -u)" != 0 ]; then problem "нужен root (запустите через sudo)"; else good "root"; fi
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  good "docker доступен"
  if docker compose version >/dev/null 2>&1; then good "плагин docker compose"; else problem "нет плагина docker compose"; fi
else
  problem "docker не установлен или демон недоступен"
fi
if command -v git >/dev/null 2>&1; then good "git"; else problem "нет git"; fi

LISTEN=$(env_value VKTURN_LISTEN 0.0.0.0:56010)
ADMIN=$(env_value VKTURN_ADMIN 127.0.0.1:56011)
CONNECT=$(env_value VKTURN_CONNECT 127.0.0.1:51820)
PORT=${LISTEN##*:}
ADMIN_PORT=${ADMIN##*:}
WG_PORT=${CONNECT##*:}
for v in "$PORT" "$ADMIN_PORT" "$WG_PORT"; do
  case "$v" in '' | *[!0-9]*) problem "в .env не числовой порт (VKTURN_LISTEN/ADMIN/CONNECT)"; PORT=56010; ADMIN_PORT=56011; WG_PORT=51820; break ;; esac
done
if [ "$PORT" = 56000 ] || [ "$ADMIN_PORT" = 56000 ]; then
  problem "порт 56000 занят рабочим vkturn-srtp.service — выберите другой"
fi

# Повторный запуск: свой же контейнер порт уже держит, это нормально.
own_running=false
if command -v docker >/dev/null 2>&1; then
  own_running=$(docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null || echo false)
fi
if [ "$own_running" = true ]; then
  good "контейнер $CONTAINER уже запущен — это повторная установка (обновление)"
else
  if port_busy udp "$PORT"; then problem "UDP-порт $PORT уже занят"; else good "UDP-порт $PORT свободен"; fi
  if port_busy tcp "$ADMIN_PORT"; then problem "TCP-порт $ADMIN_PORT (админ-интерфейс) уже занят"; else good "TCP-порт $ADMIN_PORT свободен"; fi
fi

if [ "$WG_IFACE" = none ]; then
  warn "проверка WireGuard отключена (--wg-iface none)"
else
  if [ -d "/sys/class/net/$WG_IFACE" ]; then good "интерфейс $WG_IFACE есть"; else problem "нет интерфейса $WG_IFACE — это не тот сервер или WireGuard не поднят"; fi
  if port_busy udp "$WG_PORT"; then good "WireGuard слушает UDP $WG_PORT"; else problem "на UDP $WG_PORT никто не слушает — серверу некуда пересылать пакеты"; fi
fi

if is_ssh_url; then
  if [ -r "$KEY" ]; then
    good "ключ развёртывания $KEY"
    mode=$(stat -c '%a' "$KEY" 2>/dev/null || echo '?')
    case "$mode" in 600 | 400) ;; *) problem "права на $KEY — $mode, нужно 600" ;; esac
  else
    problem "нет ключа развёртывания $KEY (создаётся ops-mcp: ssh_keygen name=vkturn-tunnel; публичную часть добавить в Deploy keys репозитория, только чтение)"
  fi
  command -v ssh >/dev/null 2>&1 || problem "нет ssh"
fi

if [ -d "$DIR/.git" ]; then
  origin=$(git -C "$DIR" remote get-url origin 2>/dev/null || echo '?')
  if [ "$origin" = "$REPO" ]; then good "клон $DIR есть, origin совпадает"; else problem "в $DIR другой origin: $origin"; fi
  if [ -n "$(git -C "$DIR" status --porcelain --untracked-files=no 2>/dev/null)" ]; then
    problem "в $DIR есть незакоммиченные правки — обновление только fast-forward, сначала разберитесь с ними"
  fi
elif [ -e "$DIR" ] && [ -n "$(ls -A "$DIR" 2>/dev/null)" ]; then
  problem "$DIR существует, не пуст и не является git-клоном"
else
  say "клона $DIR ещё нет — будет создан"
fi

if [ "$problems" -gt 0 ]; then
  printf '\nПроверки не пройдены: %d. ' "$problems"
  [ "$APPLY" = 1 ] && printf 'Ничего не изменено.\n' || printf 'Исправьте и повторите; --apply в таком состоянии откажется работать.\n'
  exit 1
fi

# ---------------------------------------------------------------------------
step "Известные хосты GitHub"
if ! is_ssh_url; then
  say "адрес не ssh — не требуется"
elif ssh-keygen -F github.com >/dev/null 2>&1; then
  good "github.com уже в known_hosts"
else
  say "github.com нет в known_hosts: ключи будут получены с api.github.com по TLS (не «доверие при первом подключении»)"
  if [ "$APPLY" = 1 ]; then
    if ! command -v curl >/dev/null 2>&1 || ! command -v python3 >/dev/null 2>&1; then
      echo "  ✗ нужны curl и python3" >&2
      exit 1
    fi
    install -d -m 0700 /root/.ssh
    keys=$(curl -fsS --max-time 20 https://api.github.com/meta | python3 -c '
import json, sys
for k in json.load(sys.stdin)["ssh_keys"]:
    print("github.com " + k)') || { echo "  ✗ не удалось получить ключи GitHub" >&2; exit 1; }
    [ -n "$keys" ] || { echo "  ✗ api.github.com/meta не вернул ssh_keys" >&2; exit 1; }
    printf '%s\n' "$keys" >> /root/.ssh/known_hosts
    chmod 0600 /root/.ssh/known_hosts
    good "добавлено ключей: $(printf '%s\n' "$keys" | wc -l)"
  else
    say "(план) дописать ключи в /root/.ssh/known_hosts"
  fi
fi

# ---------------------------------------------------------------------------
step "Клон репозитория"
if is_ssh_url; then
  export GIT_SSH_COMMAND="ssh -i $KEY -o IdentitiesOnly=yes -o BatchMode=yes"
fi
if [ -d "$DIR/.git" ]; then
  run git -C "$DIR" fetch origin "$BRANCH"
  run git -C "$DIR" merge --ff-only "origin/$BRANCH"
else
  run install -d -m 0755 "$(dirname "$DIR")"
  run git clone --branch "$BRANCH" "$REPO" "$DIR"
fi
if is_ssh_url; then
  # ops-mcp делает fetch из этого клона сам — ему нужен тот же ключ без интерактива.
  run git -C "$DIR" config core.sshCommand "ssh -i $KEY -o IdentitiesOnly=yes -o BatchMode=yes"
fi

# ---------------------------------------------------------------------------
step "Настройки (.env)"
if [ -f "$DIR/.env" ]; then
  good ".env уже есть — не трогаю"
else
  say "создам .env из .env.example (значения по умолчанию; секретов в нём нет)"
  run install -m 0640 "$DIR/.env.example" "$DIR/.env"
fi

# ---------------------------------------------------------------------------
step "Файрвол"
if ! command -v ufw >/dev/null 2>&1; then
  say "ufw не найден — правило не требуется или файрвол настроен иначе"
elif ufw status 2>/dev/null | head -n 1 | grep -qi inactive; then
  say "ufw выключен"
elif ufw status 2>/dev/null | grep -qE "(^|[[:space:]])${PORT}/udp"; then
  good "правило ufw для ${PORT}/udp есть"
elif [ "$OPEN_FW" = 1 ]; then
  run ufw allow "${PORT}/udp" comment vkturn-tunnel
else
  warn "ufw активен, правила для ${PORT}/udp нет — клиенты не достучатся."
  warn "Выполните: ufw allow ${PORT}/udp comment vkturn-tunnel   (или повторите с --open-firewall)"
fi

# ---------------------------------------------------------------------------
step "Запуск"
if [ "$NO_START" = 1 ]; then
  say "--no-start: контейнер не запускаю. Позже: cd $DIR && docker compose up -d --build"
else
  # Именно up -d --build, а не restart: restart не подхватывает новый образ и .env.
  run_in "$DIR" docker compose up -d --build
  if [ "$APPLY" = 1 ]; then
    state=missing
    for _ in $(seq 1 120); do
      state=$(docker inspect -f '{{if .State.Running}}{{.State.Health.Status}}{{else}}exited{{end}}' "$CONTAINER" 2>/dev/null || echo missing)
      case "$state" in healthy | exited | missing | unhealthy) break ;; esac
      sleep 1
    done
    if [ "$state" = healthy ]; then
      good "контейнер $CONTAINER: healthy"
    else
      echo "  ✗ контейнер $CONTAINER в состоянии «$state». Журнал:" >&2
      docker logs --tail 40 "$CONTAINER" >&2 2>&1 || true
      exit 1
    fi
    if port_busy udp "$PORT"; then good "UDP $PORT слушается"; else warn "UDP $PORT не видно в /proc/net/udp"; fi
  fi
fi

# ---------------------------------------------------------------------------
step "Итог"
if [ "$APPLY" = 1 ]; then
  printf '  Коммит: %s\n' "$(git -C "$DIR" rev-parse --short HEAD 2>/dev/null || echo '?')"
  cat <<EOF
  Сервер слушает UDP $LISTEN и пересылает в WireGuard $CONNECT.
  Рабочий сервис на UDP 56000 скрипт не затрагивал.

  Дальше:
    1. Профиль и ссылку импорта делает mkconfig (см. docs/DEPLOY.md, «Профиль клиента»).
    2. Обновления: ops-mcp → discover → deploy (проект my-vk-turn-tunnel).
    3. Проверка: curl -fsS http://$ADMIN/stats
    4. Остановить: cd $DIR && docker compose down
EOF
else
  printf '  Это был сухой прогон. Выполнить: bash %s --apply\n' "${BASH_SOURCE[0]}"
fi
