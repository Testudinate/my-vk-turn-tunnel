package main

import (
	"bytes"
	"net"
	"net/http"
	"strings"
	"testing"
)

func runMain(t *testing.T, env map[string]string, args ...string) (int, string) {
	t.Helper()
	for k, v := range env {
		t.Setenv(k, v)
	}
	var errb bytes.Buffer
	code := run(args, &errb)
	return code, errb.String()
}

func TestBadEnvIsUsageError(t *testing.T) {
	for name, env := range map[string]map[string]string{
		"целое":        {"VKTURN_MAX_SESSIONS": "abc"},
		"длительность": {"VKTURN_IDLE_TIMEOUT": "five minutes"},
		"логическое":   {"VKTURN_LOG_UNKNOWN_CONTROL": "maybe"},
	} {
		code, msg := runMain(t, env, "-listen", "127.0.0.1:0")
		if code != exitUsage || !strings.Contains(msg, "переменных окружения") {
			t.Errorf("%s: код %d, сообщение %q", name, code, msg)
		}
	}
}

func TestRefusals(t *testing.T) {
	for name, args := range map[string][]string{
		"srtp=false":          {"-srtp=false"},
		"админка не loopback": {"-listen", "127.0.0.1:0", "-admin", "0.0.0.0:56012"},
		"плохой уровень":      {"-log-level", "loud"},
		"неизвестный флаг":    {"-nope"},
	} {
		if code, _ := runMain(t, nil, args...); code != exitUsage {
			t.Errorf("%s: код %d, ожидался %d", name, code, exitUsage)
		}
	}
}

func TestVersionAndHelp(t *testing.T) {
	if code, _ := runMain(t, nil, "-version"); code != exitOK {
		t.Errorf("-version: %d", code)
	}
	if code, _ := runMain(t, nil, "-help"); code != exitOK {
		t.Errorf("-help: %d", code)
	}
}

func TestHealthcheckModes(t *testing.T) {
	var errb bytes.Buffer
	if code := healthcheck("", &errb); code != exitFailed || !strings.Contains(errb.String(), "выключен") {
		t.Errorf("пустой admin: %d %q", code, errb.String())
	}
	// Ничего не слушает на этом порту — проверка должна провалиться, а не повиснуть.
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	l.Close()
	if code := healthcheck(addr, &errb); code != exitFailed {
		t.Errorf("закрытый порт: %d", code)
	}
	// Ответ 200 — успех, 503 — провал.
	for status, want := range map[int]int{http.StatusOK: exitOK, http.StatusServiceUnavailable: exitFailed} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		status := status
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) })}
		go srv.Serve(ln)
		code := healthcheck(ln.Addr().String(), &errb)
		_ = srv.Close()
		if code != want {
			t.Errorf("HTTP %d: код %d, ожидался %d", status, code, want)
		}
	}
}
