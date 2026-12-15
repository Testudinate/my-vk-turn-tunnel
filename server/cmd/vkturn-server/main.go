// Команда vkturn-server — серверная часть туннеля: принимает DTLS-SRTP-сессии
// клиентов (приходящие через TURN-релеи) и передаёт пакеты локальному WireGuard.
//
// Настройки — флагами; у каждого есть переменная окружения VKTURN_* с тем же
// смыслом (флаг сильнее). Так compose-файл остаётся коротким, а секретов в
// конфигурации нет вовсе: сервер не знает ключей WireGuard и ничего не расшифровывает.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Testudinate/my-vk-turn-tunnel/server/internal/relay"
)

const (
	exitOK     = 0
	exitFailed = 1
	exitUsage  = 2
)

func main() { os.Exit(run(os.Args[1:], os.Stderr)) }

func run(args []string, stderr io.Writer) int {
	def := relay.Defaults()
	fs := flag.NewFlagSet("vkturn-server", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var bad []string
	str := func(name, env, def, usage string) *string {
		return fs.String(name, envStr(env, def), usage)
	}
	num := func(name, env string, def int, usage string) *int {
		v, err := envInt(env, def)
		if err != nil {
			bad = append(bad, err.Error())
		}
		return fs.Int(name, v, usage)
	}
	dur := func(name, env string, def time.Duration, usage string) *time.Duration {
		v, err := envDur(env, def)
		if err != nil {
			bad = append(bad, err.Error())
		}
		return fs.Duration(name, v, usage)
	}
	boolean := func(name, env string, def bool, usage string) *bool {
		v, err := envBool(env, def)
		if err != nil {
			bad = append(bad, err.Error())
		}
		return fs.Bool(name, v, usage)
	}

	listen := str("listen", "VKTURN_LISTEN", def.Listen, "UDP-адрес для клиентов (DTLS/SRTP)")
	connect := str("connect", "VKTURN_CONNECT", def.WGAddr, "UDP-адрес локального WireGuard")
	admin := str("admin", "VKTURN_ADMIN", def.AdminAddr, "адрес админ-HTTP (/healthz, /stats), только loopback; пусто — выключено")
	maxSessions := num("max-sessions", "VKTURN_MAX_SESSIONS", def.MaxSessions, "предел одновременных соединений")
	maxPerIP := num("max-per-ip", "VKTURN_MAX_PER_IP", def.MaxPerIP, "предел соединений с одного IP источника, порт не учитывается (держите ≥ 2 × число соединений клиента)")
	maxHS := num("max-handshakes", "VKTURN_MAX_HANDSHAKES", def.MaxHandshakes, "предел одновременных DTLS-рукопожатий")
	hsTimeout := dur("handshake-timeout", "VKTURN_HANDSHAKE_TIMEOUT", def.HandshakeTimeout, "предел на DTLS-рукопожатие")
	idle := dur("idle-timeout", "VKTURN_IDLE_TIMEOUT", def.IdleTimeout, "закрывать соединение без пакетов от клиента")
	grace := dur("group-grace", "VKTURN_GROUP_GRACE", def.GroupGrace, "сколько живёт опустевшая группа")
	pace := num("downlink-pace", "VKTURN_DOWNLINK_PACE", 0, "потолок скорости ответов на соединение, байт/с (0 — без ограничения)")
	maxPayload := num("max-payload", "VKTURN_MAX_PAYLOAD", def.MaxPayload, "наибольшая полезная нагрузка ответа, байт")
	logLevel := str("log-level", "VKTURN_LOG_LEVEL", "info", "debug | info | warn | error")
	logUnknown := boolean("log-unknown-control", "VKTURN_LOG_UNKNOWN_CONTROL", false, "писать теги неизвестных служебных сообщений (не чаще раза в секунду)")
	logFile := str("logfile", "VKTURN_LOGFILE", "", "писать журнал в файл вместо stderr (совместимость с эталонным сервером)")
	srtpMode := boolean("srtp", "VKTURN_SRTP", true, "режим SRTP; единственный поддерживаемый, флаг оставлен для совместимости")
	health := fs.Bool("healthcheck", false, "проверить /healthz запущенного сервера и выйти (для HEALTHCHECK в Docker)")
	version := fs.Bool("version", false, "показать версию и выйти")

	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return exitOK
		}
		return exitUsage
	}
	if len(bad) > 0 {
		fmt.Fprintln(stderr, "ошибка в переменных окружения:", strings.Join(bad, "; "))
		return exitUsage
	}
	if *version {
		fmt.Println(relay.Version)
		return exitOK
	}
	if *health {
		return healthcheck(*admin, stderr)
	}
	if !*srtpMode {
		fmt.Fprintln(stderr, "режим без SRTP не поддерживается: -srtp=false")
		return exitUsage
	}

	lvl, err := parseLevel(*logLevel)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitUsage
	}
	var out io.Writer = stderr
	if *logFile != "" {
		f, err := os.OpenFile(*logFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			fmt.Fprintln(stderr, "logfile:", err)
			return exitUsage
		}
		defer f.Close()
		out = f
	}
	log := slog.New(slog.NewTextHandler(out, &slog.HandlerOptions{Level: lvl}))

	srv, err := relay.New(relay.Config{
		Listen: *listen, WGAddr: *connect, AdminAddr: *admin,
		MaxSessions: *maxSessions, MaxPerIP: *maxPerIP, MaxHandshakes: *maxHS,
		HandshakeTimeout: *hsTimeout, IdleTimeout: *idle, GroupGrace: *grace,
		DownlinkPace: *pace, MaxPayload: *maxPayload, LogUnknownControl: *logUnknown,
		Logger: log,
	})
	if err != nil {
		log.Error("запуск не удался", "err", err)
		return exitUsage
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := srv.Serve(ctx); err != nil {
		log.Error("сервер остановился с ошибкой", "err", err)
		return exitFailed
	}
	log.Info("сервер остановлен")
	return exitOK
}

// healthcheck обращается к админ-HTTP и возвращает 0 только при ответе 200.
func healthcheck(admin string, stderr io.Writer) int {
	if admin == "" {
		fmt.Fprintln(stderr, "healthcheck: админ-HTTP выключен (-admin пуст)")
		return exitFailed
	}
	c := &http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get("http://" + admin + "/healthz")
	if err != nil {
		fmt.Fprintln(stderr, "healthcheck:", err)
		return exitFailed
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<10))
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintln(stderr, "healthcheck: статус", resp.StatusCode)
		return exitFailed
	}
	return exitOK
}

func parseLevel(s string) (slog.Level, error) {
	var l slog.Level
	if err := l.UnmarshalText([]byte(strings.ToLower(strings.TrimSpace(s)))); err != nil {
		return 0, fmt.Errorf("log-level %q: ожидается debug, info, warn или error", s)
	}
	return l, nil
}

func envStr(name, def string) string {
	if v, ok := os.LookupEnv(name); ok {
		return v
	}
	return def
}

func envInt(name string, def int) (int, error) {
	v, ok := os.LookupEnv(name)
	if !ok || v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return def, fmt.Errorf("%s=%q: не целое число", name, v)
	}
	return n, nil
}

func envDur(name string, def time.Duration) (time.Duration, error) {
	v, ok := os.LookupEnv(name)
	if !ok || v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(strings.TrimSpace(v))
	if err != nil {
		return def, fmt.Errorf("%s=%q: не длительность (пример: 15s, 5m)", name, v)
	}
	return d, nil
}

func envBool(name string, def bool) (bool, error) {
	v, ok := os.LookupEnv(name)
	if !ok || v == "" {
		return def, nil
	}
	b, err := strconv.ParseBool(strings.TrimSpace(v))
	if err != nil {
		return def, fmt.Errorf("%s=%q: не логическое значение", name, v)
	}
	return b, nil
}
