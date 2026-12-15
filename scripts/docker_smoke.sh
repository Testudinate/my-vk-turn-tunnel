#!/usr/bin/env bash
# Смоук-тест Docker-образа vkturn-server. Нужен только docker с плагином compose.
#
#   bash scripts/docker_smoke.sh
#
# Поднимает сервер и эхо вместо WireGuard в ОТДЕЛЬНОМ compose-проекте
# `vkturn-smoke` (контейнеры vkturn-smoke-*, порты 56090/56091/51899 на
# loopback). Боевой vkturn-server, порты 56010/56011 и чужие сервисы на хосте
# (в том числе UDP 56000) не затрагиваются; скрипт отказывается стартовать,
# если ему подсунули боевой порт.
#
# Проверяет: образ собирается; контейнер становится healthy; по живому процессу
# — не root, нет capabilities, no-new-privileges; три соединения одной группы
# возвращают все 60 пакетов через «WireGuard»; клиент без hello (старый режим)
# тоже работает; счётчики /stats сходятся; SIGTERM даёт штатную остановку.
#
# Переменные окружения:
#   SMOKE_BUILD=0   не собирать, взять готовые образы vkturn-smoke/vkturn-server:local
#                   и vkturn-smoke/loopcheck:local (за прокси с перехватом TLS
#                   или при лимите Docker Hub — соберите их сами: docs/DEPLOY.md);
#   SMOKE_KEEP=1    не убирать стенд после теста (для отладки);
#   SMOKE_RMI=1     после теста удалить и образы стенда;
#   SMOKE_PORT, SMOKE_ADMIN_PORT, SMOKE_WG_PORT — порты стенда.
# Код выхода: 0 — всё прошло, 1 — есть провалы, 2 — не удалось даже начать.

set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 2

PROJECT=vkturn-smoke
SERVER=vkturn-smoke-server
export SMOKE_PORT="${SMOKE_PORT:-56090}"
export SMOKE_ADMIN_PORT="${SMOKE_ADMIN_PORT:-56091}"
export SMOKE_WG_PORT="${SMOKE_WG_PORT:-51899}"
SMOKE_BUILD="${SMOKE_BUILD:-1}"
ADMIN="http://127.0.0.1:${SMOKE_ADMIN_PORT}"

COMPOSE=(docker compose -p "$PROJECT" -f docker-compose.yml -f deploy/docker-compose.smoke.yml)

passed=0
failed=0
ok()   { printf '  ok    %s\n' "$*"; passed=$((passed + 1)); }
bad()  { printf '  FAIL  %s\n' "$*"; failed=$((failed + 1)); }
warn() { printf '  warn  %s\n' "$*"; }
step() { printf '\n== %s\n' "$*"; }
die()  { printf 'ОШИБКА: %s\n' "$*" >&2; exit 2; }

# eq <что проверяем> <ожидалось> <получено>
eq() {
  if [ "$2" = "$3" ]; then ok "$1: $3"; else bad "$1: ожидалось «$2», получено «$3»"; fi
}

cleanup() {
  local rc=$?
  # Журнал — только если контейнер уже был создан (отказ на подготовке его не создаёт).
  if { [ "$rc" -ne 0 ] || [ "$failed" -ne 0 ]; } && docker inspect "$SERVER" >/dev/null 2>&1; then
    echo
    echo "--- последние строки журнала сервера (для разбора) ---"
    docker logs --tail 60 "$SERVER" 2>&1 | sed 's/^/    /' || true
  fi
  if [ "${SMOKE_KEEP:-0}" = 1 ]; then
    echo
    echo "SMOKE_KEEP=1: стенд оставлен. Убрать: docker compose -p $PROJECT -f docker-compose.yml -f deploy/docker-compose.smoke.yml --profile probe down -v"
    return
  fi
  "${COMPOSE[@]}" --profile probe down -v --remove-orphans >/dev/null 2>&1 || true
  if [ "${SMOKE_RMI:-0}" = 1 ]; then
    docker image rm vkturn-smoke/vkturn-server:local vkturn-smoke/loopcheck:local >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

# ---------------------------------------------------------------------------
step "Подготовка"
command -v docker >/dev/null 2>&1 || die "нет команды docker"
docker info >/dev/null 2>&1 || die "демон docker недоступен"
docker compose version >/dev/null 2>&1 || die "нет плагина docker compose"

# Боевые порты стенду не отдаём ни при каких значениях переменных.
for p in "$SMOKE_PORT" "$SMOKE_ADMIN_PORT" "$SMOKE_WG_PORT"; do
  case "$p" in
    56000|56010|56011|51820|51830) die "порт $p занят боевыми сервисами — выберите другой для стенда" ;;
  esac
done

if command -v ss >/dev/null 2>&1; then
  for p in "$SMOKE_PORT" "$SMOKE_WG_PORT"; do
    if ss -H -lnu "sport = :$p" 2>/dev/null | grep -q .; then die "UDP-порт $p уже занят"; fi
  done
  if ss -H -lnt "sport = :$SMOKE_ADMIN_PORT" 2>/dev/null | grep -q .; then die "TCP-порт $SMOKE_ADMIN_PORT уже занят"; fi
else
  warn "нет команды ss — занятость портов стенда не проверена"
fi

"${COMPOSE[@]}" config -q || die "compose-конфигурация не разбирается"
ok "compose-конфигурация корректна"

# ---------------------------------------------------------------------------
step "Запуск стенда"
build_flag=--build
[ "$SMOKE_BUILD" = 0 ] && build_flag=--no-build
if ! "${COMPOSE[@]}" up -d "$build_flag" vkturn-server wg-echo; then
  die "стенд не поднялся: ошибка сборки или запуска (при SMOKE_BUILD=0 образы стенда должны быть собраны заранее — docs/DEPLOY.md)"
fi

state=""
for _ in $(seq 1 60); do
  state=$(docker inspect -f '{{if .State.Running}}{{.State.Health.Status}}{{else}}exited{{end}}' "$SERVER" 2>/dev/null || echo missing)
  case "$state" in healthy | exited | missing | unhealthy) break ;; esac
  sleep 1
done
eq "состояние healthcheck" healthy "$state"
[ "$state" = healthy ] || exit 1

# ---------------------------------------------------------------------------
step "Ограничения контейнера"
insp() { docker inspect -f "$1" "$SERVER" 2>/dev/null; }
eq "образ: пользователь"        "10001:10001"          "$(insp '{{.Config.User}}')"
eq "корневая ФС только для чтения" true                "$(insp '{{.HostConfig.ReadonlyRootfs}}')"
eq "cap_drop"                    "[ALL]"               "$(insp '{{.HostConfig.CapDrop}}')"
eq "security_opt"                "[no-new-privileges:true]" "$(insp '{{.HostConfig.SecurityOpt}}')"
eq "privileged"                  false                 "$(insp '{{.HostConfig.Privileged}}')"
eq "сеть"                        host                  "$(insp '{{.HostConfig.NetworkMode}}')"
eq "лимит памяти, байт"          268435456             "$(insp '{{.HostConfig.Memory}}')"
eq "лимит процессов"             256                   "$(insp '{{.HostConfig.PidsLimit}}')"

# То же по живому процессу: конфигурация могла не доехать до ядра.
pid=$(insp '{{.State.Pid}}')
if [ -n "$pid" ] && [ "$pid" != 0 ] && [ -r "/proc/$pid/status" ]; then
  status=$(cat "/proc/$pid/status")
  # Значения полей в /proc разделены табами — склеиваем одиночными пробелами.
  field() { printf '%s\n' "$status" | awk -v k="$1:" '$1 == k { o = $2; for (i = 3; i <= NF; i++) o = o " " $i; print o; exit }'; }
  eq "процесс: Uid (real effective saved fs)" "10001 10001 10001 10001" "$(field Uid)"
  eq "процесс: CapEff"      0000000000000000 "$(field CapEff)"
  eq "процесс: CapPrm"      0000000000000000 "$(field CapPrm)"
  eq "процесс: NoNewPrivs"  1                "$(field NoNewPrivs)"
else
  warn "/proc/$pid/status недоступен (удалённый демон или другое пространство pid) — проверка процесса пропущена"
fi

# ---------------------------------------------------------------------------
step "Сквозной прогон: клиент → vkturn-server → «WireGuard»-эхо → клиент"
out=$("${COMPOSE[@]}" --profile probe run --rm -T probe 2>&1)
rc=$?
printf '%s\n' "$out" | sed 's/^/    /'
eq "probe (3 соединения одной группы): код выхода" 0 "$rc"
case "$out" in
  *"OK: отправлено 60, вернулось 60"*) ok "все 60 пакетов вернулись" ;;
  *) bad "в выводе нет «OK: отправлено 60, вернулось 60»" ;;
esac

out=$("${COMPOSE[@]}" --profile probe run --rm -T probe \
  probe --server "127.0.0.1:${SMOKE_PORT}" --conns 1 --packets 5 --no-hello --timeout 20s 2>&1)
rc=$?
printf '%s\n' "$out" | sed 's/^/    /'
eq "probe (клиент без hello): код выхода" 0 "$rc"

# ---------------------------------------------------------------------------
step "Админ-интерфейс и счётчики"
if command -v curl >/dev/null 2>&1; then
  eq "/healthz" ok "$(curl -fsS --max-time 5 "$ADMIN/healthz" 2>/dev/null | tr -d '\n')"
  stats=$(curl -fsS --max-time 5 "$ADMIN/stats" 2>/dev/null)
  if [ -z "$stats" ]; then
    bad "/stats не ответил"
  elif command -v python3 >/dev/null 2>&1; then
    # num <поле счётчика> — число из counters.<поле>
    num() { printf '%s' "$stats" | python3 -c 'import json,sys; print(json.load(sys.stdin)["counters"][sys.argv[1]])' "$1" 2>/dev/null; }
    ge() { # ge <поле> <минимум>
      local v; v=$(num "$1")
      if [ -n "$v" ] && [ "$v" -ge "$2" ] 2>/dev/null; then ok "counters.$1 = $v (≥ $2)"; else bad "counters.$1 = «${v:-нет}», ожидалось ≥ $2"; fi
    }
    ge sessions_total 4
    ge handshake_ok 4
    ge ctl_hello 3
    ge up_packets 65
    ge down_packets 65
    eq "counters.handshake_fail" 0 "$(num handshake_fail)"
    eq "counters.wg_write_err"   0 "$(num wg_write_err)"
    eq "counters.wg_read_err"    0 "$(num wg_read_err)"
  else
    warn "нет python3 — счётчики /stats не сверены"
  fi
else
  warn "нет curl — /healthz и /stats не проверены (healthcheck контейнера прошёл)"
fi

# ---------------------------------------------------------------------------
step "Штатная остановка по SIGTERM"
docker stop -t 15 "$SERVER" >/dev/null 2>&1
eq "код выхода контейнера" 0 "$(insp '{{.State.ExitCode}}')"
if docker logs "$SERVER" 2>&1 | grep -q "сервер остановлен"; then
  ok "в журнале есть «сервер остановлен»"
else
  bad "в журнале нет «сервер остановлен»"
fi
if docker logs "$SERVER" 2>&1 | grep -qiE '^panic:|goroutine [0-9]+ \['; then
  bad "в журнале найден panic"
else
  ok "panic в журнале нет"
fi

# ---------------------------------------------------------------------------
echo
printf 'Итого: прошло %d, провалено %d\n' "$passed" "$failed"
[ "$failed" -eq 0 ]
