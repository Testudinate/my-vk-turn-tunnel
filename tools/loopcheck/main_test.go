package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Testudinate/my-vk-turn-tunnel/core/demux"
	"github.com/Testudinate/my-vk-turn-tunnel/core/srtpwrap"
)

// Минимальный сервер на тех же core/*: эхо каждого пакета. Здесь проверяется
// сам probe; настоящий сервер с группами проверяется в server/internal/relay.
func startEchoServer(t *testing.T) string {
	t.Helper()
	srv, err := demux.Listen("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := srtpwrap.NewCertificate()
	go func() {
		_ = srv.Serve(func(p *demux.Peer) {
			s, err := srtpwrap.Establish(context.Background(), p, srtpwrap.Server, srtpwrap.Options{Cert: cert})
			if err != nil {
				_ = p.Close()
				return
			}
			defer s.Close()
			_ = s.Run(func(b []byte) {
				if len(b) > 0 && b[0] == 0xff {
					return // служебное не эхом
				}
				_ = s.Send(append([]byte(nil), b...))
			})
		}, nil)
	}()
	t.Cleanup(func() { _ = srv.Close() })
	return srv.LocalAddr().String()
}

func TestProbeAgainstEcho(t *testing.T) {
	addr := startEchoServer(t)
	var out, errb bytes.Buffer
	code := run([]string{"probe", "--server", addr, "--conns", "3", "--packets", "10", "--timeout", "10s"}, &out, &errb)
	if code != 0 {
		t.Fatalf("код %d\nstdout: %s\nstderr: %s", code, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "отправлено 30, вернулось 30") {
		t.Fatalf("неожиданный вывод: %s", out.String())
	}
}

func TestProbeHandshakeOnlyAndNoHello(t *testing.T) {
	addr := startEchoServer(t)
	var out, errb bytes.Buffer
	if code := run([]string{"probe", "--server", addr, "--conns", "2", "--handshake-only"}, &out, &errb); code != 0 {
		t.Fatalf("handshake-only: код %d: %s %s", code, out.String(), errb.String())
	}
	out.Reset()
	if code := run([]string{"probe", "--server", addr, "--conns", "1", "--packets", "5", "--no-hello"}, &out, &errb); code != 0 {
		t.Fatalf("no-hello: код %d: %s %s", code, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "не объявлена") {
		t.Fatalf("в выводе нет пометки про отсутствие группы: %s", out.String())
	}
}

func TestProbeFailsWhenServerSilent(t *testing.T) {
	// Сокет, который молчит: рукопожатие не состоится.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	var out, errb bytes.Buffer
	start := time.Now()
	code := run([]string{"probe", "--server", pc.LocalAddr().String(), "--conns", "1", "--timeout", "1s"}, &out, &errb)
	if code != 1 || !strings.Contains(out.String(), "FAIL") {
		t.Fatalf("код %d, вывод %q", code, out.String())
	}
	if time.Since(start) > 10*time.Second {
		t.Fatal("probe завис на молчащем сервере")
	}
}

func TestServeEchoEchoesAndStops(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	type res struct{ n, b uint64 }
	done := make(chan res, 1)
	go func() { n, b := serveEcho(pc); done <- res{n, b} }()

	c, err := net.Dial("udp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 16)
	n, err := c.Read(buf)
	if err != nil || string(buf[:n]) != "hello" {
		t.Fatalf("эхо: %q, %v", buf[:n], err)
	}
	_ = pc.Close()
	select {
	case r := <-done:
		if r.n != 1 || r.b != 5 {
			t.Fatalf("счётчики: %+v", r)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("serveEcho не вернулся после закрытия сокета")
	}
}

func TestEchoWGRejectsBadAddress(t *testing.T) {
	if code := run([]string{"echo-wg", "--listen", "256.0.0.1:1"}, io.Discard, io.Discard); code != 1 {
		t.Fatalf("плохой адрес: код %d", code)
	}
}

func TestUsageAndBadParams(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run(nil, &out, &errb); code != 2 {
		t.Errorf("без аргументов: %d", code)
	}
	if code := run([]string{"probe"}, io.Discard, io.Discard); code != 2 {
		t.Errorf("probe без --server: %d", code)
	}
	if code := run([]string{"probe", "--server", "127.0.0.1:1", "--size", "4"}, io.Discard, io.Discard); code != 2 {
		t.Errorf("слишком малый размер: %d", code)
	}
	if code := run([]string{"bogus"}, io.Discard, io.Discard); code != 2 {
		t.Errorf("неизвестная команда: %d", code)
	}
}
