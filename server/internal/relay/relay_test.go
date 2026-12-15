package relay_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Testudinate/my-vk-turn-tunnel/core/ctl"
	"github.com/Testudinate/my-vk-turn-tunnel/core/demux"
	"github.com/Testudinate/my-vk-turn-tunnel/core/srtpwrap"
	"github.com/Testudinate/my-vk-turn-tunnel/server/internal/relay"
)

// ---------- фейковый WireGuard ----------

// fakeWG — UDP-эхо, запоминающее порты источника: по ним видно, сколько
// «пиров» увидел бы настоящий WireGuard.
type fakeWG struct {
	conn  *net.UDPConn
	mu    sync.Mutex
	ports map[int]int
	count atomic.Int64
	echo  atomic.Bool
}

func newFakeWG(t *testing.T) *fakeWG {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeWG{conn: c, ports: map[int]int{}}
	f.echo.Store(true)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			f.mu.Lock()
			f.ports[from.Port]++
			f.mu.Unlock()
			f.count.Add(1)
			if f.echo.Load() {
				_, _ = c.WriteToUDP(buf[:n], from)
			}
		}
	}()
	t.Cleanup(func() { _ = c.Close() })
	return f
}

func (f *fakeWG) addr() string { return f.conn.LocalAddr().String() }

func (f *fakeWG) sourcePorts() []int {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]int, 0, len(f.ports))
	for p := range f.ports {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

// inject шлёт датаграмму от имени WireGuard в сокет группы с данным портом.
func (f *fakeWG) inject(t *testing.T, port int, p []byte) {
	t.Helper()
	if _, err := f.conn.WriteToUDP(p, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}); err != nil {
		t.Fatal(err)
	}
}

// ---------- запуск сервера и клиентов ----------

func startServer(t *testing.T, mut func(*relay.Config)) (*relay.Server, *fakeWG) {
	t.Helper()
	wg := newFakeWG(t)
	cfg := relay.Defaults()
	cfg.Listen = "127.0.0.1:0"
	cfg.WGAddr = wg.addr()
	cfg.AdminAddr = "127.0.0.1:0"
	cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	if mut != nil {
		mut(&cfg)
	}
	srv, err := relay.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Serve вернул ошибку: %v", err)
			}
		case <-time.After(15 * time.Second):
			t.Error("сервер не остановился за 15 с")
		}
	})
	return srv, wg
}

type tclient struct {
	ss  *srtpwrap.Session
	got chan []byte
}

func tryDial(srv *relay.Server, hsTimeout time.Duration) (*tclient, error) {
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	peer := demux.NewClient(pc, srv.Addr())
	ctx, cancel := context.WithTimeout(context.Background(), hsTimeout+time.Second)
	defer cancel()
	ss, err := srtpwrap.Establish(ctx, peer, srtpwrap.Client, srtpwrap.Options{HandshakeTimeout: hsTimeout})
	if err != nil {
		_ = peer.Close()
		return nil, err
	}
	c := &tclient{ss: ss, got: make(chan []byte, 1024)}
	go func() { _ = ss.Run(func(b []byte) { c.got <- append([]byte(nil), b...) }) }()
	return c, nil
}

func dial(t *testing.T, srv *relay.Server) *tclient {
	t.Helper()
	c, err := tryDial(srv, 10*time.Second)
	if err != nil {
		t.Fatalf("подключение клиента: %v", err)
	}
	t.Cleanup(func() { _ = c.ss.Close() })
	return c
}

func (c *tclient) send(t *testing.T, p []byte) {
	t.Helper()
	if err := c.ss.Send(p); err != nil {
		t.Fatalf("send: %v", err)
	}
}

func (c *tclient) hello(t *testing.T, id ctl.GroupID) { c.send(t, ctl.AppendHello(nil, id)) }
func (c *tclient) leave(t *testing.T, id ctl.GroupID) { c.send(t, ctl.AppendLeave(nil, id)) }

func (c *tclient) recv(t *testing.T) []byte {
	t.Helper()
	select {
	case b := <-c.got:
		return b
	case <-time.After(5 * time.Second):
		t.Fatal("ответ не пришёл за 5 с")
		return nil
	}
}

func (c *tclient) expectNothing(t *testing.T, wait time.Duration) {
	t.Helper()
	select {
	case b := <-c.got:
		t.Fatalf("неожиданный ответ: %d байт", len(b))
	case <-time.After(wait):
	}
}

// wgPacket — условный «пакет WireGuard»: тип 4 (transport data) и тело.
func wgPacket(tag byte, size int) []byte {
	p := make([]byte, size)
	p[0] = 4
	for i := 4; i < size; i++ {
		p[i] = tag + byte(i)
	}
	return p
}

func waitFor(t *testing.T, within time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("не дождались: %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func newID(t *testing.T) ctl.GroupID {
	t.Helper()
	id, err := ctl.NewGroupID()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// ---------- тесты ----------

// Клиент без hello — группа из одного соединения: проверяет совместимость с
// клиентами, не знающими про группы.
func TestLegacyClientWithoutHello(t *testing.T) {
	srv, wg := startServer(t, nil)
	c := dial(t, srv)
	want := wgPacket(1, 148)
	c.send(t, want)
	if got := c.recv(t); !bytes.Equal(got, want) {
		t.Fatalf("эхо не совпало: %d байт", len(got))
	}
	if n := len(wg.sourcePorts()); n != 1 {
		t.Fatalf("WG увидел %d источников, ожидался 1", n)
	}
	s := srv.Snapshot()
	if s.Counters.UpPackets != 1 || s.Counters.DownPackets != 1 {
		t.Fatalf("счётчики: %+v", s.Counters)
	}
}

// Главное свойство группы: N соединений — один адрес источника для WG, а
// ответы делятся между соединениями по кругу.
func TestGroupSharesOneWGSocket(t *testing.T) {
	srv, wg := startServer(t, nil)
	id := newID(t)
	const conns, each = 3, 5
	clients := make([]*tclient, conns)
	for i := range clients {
		clients[i] = dial(t, srv)
		clients[i].hello(t, id)
	}
	waitFor(t, 5*time.Second, "три соединения в одной группе", func() bool {
		g := srv.Snapshot().Groups
		return len(g) == 1 && g[0].Sessions == conns
	})
	for i, c := range clients {
		for j := 0; j < each; j++ {
			c.send(t, wgPacket(byte(i*16+j), 64+j))
		}
	}
	counts := make([]int, conns)
	deadline := time.After(10 * time.Second)
	for total := 0; total < conns*each; {
		got := false
		for i, c := range clients {
			select {
			case <-c.got:
				counts[i]++
				total++
				got = true
			default:
			}
		}
		if !got {
			select {
			case <-deadline:
				t.Fatalf("получено %v из %d", counts, conns*each)
			case <-time.After(5 * time.Millisecond):
			}
		}
	}
	if ports := wg.sourcePorts(); len(ports) != 1 {
		t.Fatalf("WG увидел источники %v, ожидался один", ports)
	}
	for i, n := range counts {
		if n != each {
			t.Errorf("соединение %d получило %d ответов, ожидалось %d (круговая раздача): %v", i, n, each, counts)
		}
	}
}

func TestTwoGroupsTwoSockets(t *testing.T) {
	srv, wg := startServer(t, nil)
	a, b := dial(t, srv), dial(t, srv)
	a.hello(t, newID(t))
	b.hello(t, newID(t))
	waitFor(t, 5*time.Second, "две группы", func() bool { return len(srv.Snapshot().Groups) == 2 })
	a.send(t, wgPacket(1, 80))
	b.send(t, wgPacket(2, 80))
	a.recv(t)
	b.recv(t)
	if ports := wg.sourcePorts(); len(ports) != 2 {
		t.Fatalf("WG увидел источники %v, ожидалось два", ports)
	}
}

// SUP + новый hello переводит соединение в другую группу; опустевшая старая
// закрывается после GroupGrace.
func TestLeaveAndSwitchGroup(t *testing.T) {
	srv, wg := startServer(t, func(c *relay.Config) { c.GroupGrace = 300 * time.Millisecond })
	a, b := newID(t), newID(t)
	c := dial(t, srv)
	c.hello(t, a)
	c.send(t, wgPacket(1, 80))
	c.recv(t)

	c.leave(t, a)
	c.hello(t, b)
	c.send(t, wgPacket(2, 80))
	c.recv(t)
	if ports := wg.sourcePorts(); len(ports) != 2 {
		t.Fatalf("после смены группы ожидалось два источника, есть %v", ports)
	}
	waitFor(t, 5*time.Second, "закрытие опустевшей группы", func() bool {
		s := srv.Snapshot()
		return len(s.Groups) == 1 && s.Counters.GroupsClosed >= 1
	})
	s := srv.Snapshot()
	if s.Counters.CtlLeave != 1 || s.Counters.CtlHello != 2 {
		t.Fatalf("счётчики служебных сообщений: %+v", s.Counters)
	}

	// Прямой перевод без SUP считается переключением.
	c.hello(t, newID(t))
	waitFor(t, 5*time.Second, "переключение без SUP", func() bool {
		return srv.Snapshot().Counters.GroupSwitches == 1
	})
}

// SUP с чужим id не должен выкидывать соединение из его группы.
func TestLeaveWithWrongIDIgnored(t *testing.T) {
	srv, _ := startServer(t, nil)
	c := dial(t, srv)
	id := newID(t)
	c.hello(t, id)
	waitFor(t, 5*time.Second, "группа", func() bool { return len(srv.Snapshot().Groups) == 1 })
	c.leave(t, newID(t))
	waitFor(t, 5*time.Second, "учёт игнорированного SUP", func() bool {
		return srv.Snapshot().Counters.CtlIgnored == 1
	})
	if g := srv.Snapshot().Groups; len(g) != 1 || g[0].Sessions != 1 {
		t.Fatalf("соединение вышло из группы: %+v", g)
	}
}

func TestUnknownAndShortControlNotForwarded(t *testing.T) {
	srv, wg := startServer(t, func(c *relay.Config) { c.LogUnknownControl = true })
	c := dial(t, srv)
	c.send(t, []byte{0xff, 'X', 'Y', 'Z', 1, 2, 3})
	c.send(t, []byte{0xff, 'G', 'R', 'P'}) // обрезанный hello
	waitFor(t, 5*time.Second, "учёт служебных сообщений", func() bool {
		s := srv.Snapshot().Counters
		return s.CtlUnknown == 1 && s.CtlShort == 1
	})
	time.Sleep(100 * time.Millisecond)
	if n := wg.count.Load(); n != 0 {
		t.Fatalf("служебные сообщения дошли до WG: %d", n)
	}
	c.expectNothing(t, 100*time.Millisecond)
}

func TestMaxSessions(t *testing.T) {
	srv, _ := startServer(t, func(c *relay.Config) { c.MaxSessions = 2 })
	dial(t, srv)
	dial(t, srv)
	if c, err := tryDial(srv, time.Second); err == nil {
		_ = c.ss.Close()
		t.Fatal("третье соединение принято сверх MaxSessions")
	}
	if srv.Snapshot().Counters.DropCapacity == 0 {
		t.Fatal("drop_capacity не вырос")
	}
}

func TestMaxPerIP(t *testing.T) {
	srv, _ := startServer(t, func(c *relay.Config) { c.MaxPerIP = 1 })
	dial(t, srv)
	if c, err := tryDial(srv, time.Second); err == nil {
		_ = c.ss.Close()
		t.Fatal("второе соединение с того же IP принято сверх MaxPerIP")
	}
	if srv.Snapshot().Counters.DropPerIP == 0 {
		t.Fatal("drop_per_ip не вырос")
	}
}

func TestOversizeReplyDropped(t *testing.T) {
	srv, wg := startServer(t, nil)
	c := dial(t, srv)
	c.send(t, wgPacket(1, 80))
	c.recv(t)
	port := srv.Snapshot().Groups[0].WGPort
	wg.inject(t, port, wgPacket(2, 1500))
	waitFor(t, 5*time.Second, "учёт слишком длинного ответа", func() bool {
		return srv.Snapshot().Counters.DropOversize == 1
	})
	c.expectNothing(t, 100*time.Millisecond)
	wg.inject(t, port, wgPacket(3, 100)) // обычный ответ проходит
	if got := c.recv(t); len(got) != 100 {
		t.Fatalf("получено %d байт, ожидалось 100", len(got))
	}
}

func TestDownlinkPace(t *testing.T) {
	srv, wg := startServer(t, func(c *relay.Config) { c.DownlinkPace = 1000 })
	c := dial(t, srv)
	wg.echo.Store(false)
	c.send(t, wgPacket(1, 80)) // создаёт группу
	waitFor(t, 5*time.Second, "группа", func() bool { return len(srv.Snapshot().Groups) == 1 })
	port := srv.Snapshot().Groups[0].WGPort
	for i := 0; i < 10; i++ {
		wg.inject(t, port, wgPacket(byte(i), 1000))
	}
	waitFor(t, 5*time.Second, "учёт пакетов сверх лимита", func() bool {
		s := srv.Snapshot().Counters
		return s.DownPackets+s.DropPace == 10
	})
	s := srv.Snapshot().Counters
	if s.DownPackets < 2 || s.DownPackets > 3 || s.DropPace < 7 {
		t.Fatalf("pace: прошло %d, отброшено %d (ожидалось 2–3 и ≥7)", s.DownPackets, s.DropPace)
	}
}

func TestIdleTimeoutClosesSession(t *testing.T) {
	srv, _ := startServer(t, func(c *relay.Config) {
		c.IdleTimeout = 300 * time.Millisecond
		c.GroupGrace = 300 * time.Millisecond
	})
	c := dial(t, srv)
	waitFor(t, 5*time.Second, "сессия на сервере", func() bool { return srv.Snapshot().Sessions == 1 })
	waitFor(t, 5*time.Second, "закрытие простаивающей сессии", func() bool {
		s := srv.Snapshot()
		return s.Sessions == 0 && s.Counters.IdleClosed >= 1
	})
	select {
	case <-c.ss.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("клиент не узнал о закрытии")
	}
}

func TestAdminEndpoints(t *testing.T) {
	srv, _ := startServer(t, nil)
	base := "http://" + srv.AdminAddr().String()
	cl := &http.Client{Timeout: 3 * time.Second}

	resp, err := cl.Get(base + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "ok\n" {
		t.Fatalf("/healthz: %d %q", resp.StatusCode, body)
	}

	resp, err = cl.Get(base + "/stats")
	if err != nil {
		t.Fatal(err)
	}
	var snap relay.Snapshot
	if err := json.NewDecoder(resp.Body).Decode(&snap); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if snap.Version == "" {
		t.Fatal("в /stats нет версии")
	}

	resp, err = cl.Post(base+"/stats", "text/plain", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST /stats: %d", resp.StatusCode)
	}
}

func TestConfigRefusals(t *testing.T) {
	base := relay.Defaults()
	base.Listen = "127.0.0.1:0"
	base.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	for name, mut := range map[string]func(*relay.Config){
		"админка не на loopback":     func(c *relay.Config) { c.AdminAddr = "0.0.0.0:56011" },
		"админка с мусорным адресом": func(c *relay.Config) { c.AdminAddr = "not-an-address" },
		"WG без порта":               func(c *relay.Config) { c.WGAddr = "127.0.0.1:0" },
		"отрицательный pace":         func(c *relay.Config) { c.DownlinkPace = -1 },
	} {
		cfg := base
		mut(&cfg)
		if s, err := relay.New(cfg); err == nil {
			_ = s.Addr()
			t.Errorf("%s: New не отказал", name)
		}
	}
}

func TestGracefulShutdownClosesClients(t *testing.T) {
	wg := newFakeWG(t)
	cfg := relay.Defaults()
	cfg.Listen, cfg.WGAddr, cfg.AdminAddr = "127.0.0.1:0", wg.addr(), "127.0.0.1:0"
	cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	srv, err := relay.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()

	c, err := tryDial(srv, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.ss.Close()
	c.hello(t, newID(t))
	waitFor(t, 5*time.Second, "группа", func() bool { return len(srv.Snapshot().Groups) == 1 })

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Serve не вернулся после отмены")
	}
	select {
	case <-c.ss.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("клиент не узнал об остановке сервера")
	}
}

// Нагрузочный прогон под -race: восемь соединений в двух группах.
func TestConcurrentTraffic(t *testing.T) {
	srv, wg := startServer(t, nil)
	ids := []ctl.GroupID{newID(t), newID(t)}
	const conns, each = 8, 50
	clients := make([]*tclient, conns)
	for i := range clients {
		clients[i] = dial(t, srv)
		clients[i].hello(t, ids[i%2])
	}
	waitFor(t, 5*time.Second, "восемь соединений в двух группах", func() bool {
		g := srv.Snapshot().Groups
		return len(g) == 2 && g[0].Sessions+g[1].Sessions == conns
	})
	var wgp sync.WaitGroup
	for i, c := range clients {
		wgp.Add(1)
		go func() {
			defer wgp.Done()
			for j := 0; j < each; j++ {
				if err := c.ss.Send(wgPacket(byte(i), 100+j)); err != nil {
					t.Errorf("send: %v", err)
					return
				}
				time.Sleep(time.Millisecond)
			}
		}()
	}
	wgp.Wait()
	var total atomic.Int64
	var drain sync.WaitGroup
	stop := make(chan struct{})
	for _, c := range clients {
		drain.Add(1)
		go func() {
			defer drain.Done()
			for {
				select {
				case <-c.got:
					total.Add(1)
				case <-stop:
					return
				}
			}
		}()
	}
	waitFor(t, 10*time.Second, fmt.Sprintf("все %d ответов", conns*each), func() bool { return total.Load() == conns*each })
	close(stop)
	drain.Wait()
	if ports := wg.sourcePorts(); len(ports) != 2 {
		t.Fatalf("WG увидел источники %v, ожидалось два (по группе)", ports)
	}
}

// После смены сети старые соединения клиента не закрываются штатно (пути уже
// нет) и живут до IdleTimeout, а новые приходят, возможно, с того же IP релея.
// Предел на IP обязан вмещать два поколения клиента максимального размера,
// иначе туннель не восстановится минуты после смены сети.
func TestDefaultMaxPerIPFitsTwoGenerations(t *testing.T) {
	const maxClientConns = 60 // потолок числа соединений одного клиента
	d := relay.Defaults()
	if d.MaxPerIP < 2*maxClientConns {
		t.Fatalf("MaxPerIP по умолчанию %d < %d: два поколения соединений клиента не помещаются",
			d.MaxPerIP, 2*maxClientConns)
	}
	if d.MaxSessions < d.MaxPerIP {
		t.Fatalf("MaxSessions %d меньше MaxPerIP %d: предел на IP недостижим", d.MaxSessions, d.MaxPerIP)
	}
}
