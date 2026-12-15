package srtpwrap_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/pion/dtls/v3"

	"github.com/Testudinate/my-vk-turn-tunnel/core/demux"
	"github.com/Testudinate/my-vk-turn-tunnel/core/srtpwrap"
)

// echoServer поднимает demux-сервер, который эхом возвращает каждый пакет.
func echoServer(t *testing.T, allow func(netip.AddrPort) bool) (*demux.Server, *sync.WaitGroup) {
	t.Helper()
	srv, err := demux.Listen("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cert, err := srtpwrap.NewCertificate()
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = srv.Serve(func(p *demux.Peer) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			s, err := srtpwrap.Establish(ctx, p, srtpwrap.Server, srtpwrap.Options{Cert: cert})
			if err != nil {
				_ = p.Close()
				return
			}
			defer s.Close()
			_ = s.Run(func(b []byte) {
				cp := append([]byte(nil), b...)
				_ = s.Send(cp)
			})
		}, allow)
	}()
	t.Cleanup(func() { _ = srv.Close(); wg.Wait() })
	return srv, &wg
}

func dialClient(t *testing.T, srv *demux.Server) (*srtpwrap.Session, chan []byte) {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	peer := demux.NewClient(pc, srv.LocalAddr())
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cs, err := srtpwrap.Establish(ctx, peer, srtpwrap.Client, srtpwrap.Options{})
	if err != nil {
		_ = peer.Close()
		t.Fatalf("client handshake: %v", err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	got := make(chan []byte, 256)
	go func() {
		_ = cs.Run(func(b []byte) { got <- append([]byte(nil), b...) })
	}()
	return cs, got
}

func TestEchoRoundTrip(t *testing.T) {
	srv, _ := echoServer(t, nil)
	cs, got := dialClient(t, srv)

	for _, size := range []int{1, 20, 148, 512, 1280, srtpwrap.MaxPayloadHard} {
		want := make([]byte, size)
		_, _ = rand.Read(want)
		if err := cs.Send(want); err != nil {
			t.Fatalf("send %d: %v", size, err)
		}
		select {
		case b := <-got:
			if !bytes.Equal(b, want) {
				t.Fatalf("size %d: echo mismatch (%d bytes back)", size, len(b))
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("size %d: no echo", size)
		}
	}
	if srv.Peers() != 1 {
		t.Fatalf("server peers = %d, want 1", srv.Peers())
	}
}

func TestPayloadTooLarge(t *testing.T) {
	srv, _ := echoServer(t, nil)
	cs, _ := dialClient(t, srv)
	err := cs.Send(make([]byte, srtpwrap.MaxPayloadHard+1))
	if err != srtpwrap.ErrPayloadTooLarge {
		t.Fatalf("err = %v, want ErrPayloadTooLarge", err)
	}
	if cs.TxDropped.Load() != 1 {
		t.Fatalf("TxDropped = %d", cs.TxDropped.Load())
	}
}

func TestManyPacketsInOrder(t *testing.T) {
	srv, _ := echoServer(t, nil)
	cs, got := dialClient(t, srv)
	const n = 200
	for i := 0; i < n; i++ {
		b := []byte{byte(i), byte(i >> 8), 0xaa}
		if err := cs.Send(b); err != nil {
			t.Fatal(err)
		}
	}
	seen := map[int]bool{}
	deadline := time.After(5 * time.Second)
	for len(seen) < n {
		select {
		case b := <-got:
			seen[int(b[0])|int(b[1])<<8] = true
		case <-deadline:
			t.Fatalf("received %d of %d", len(seen), n)
		}
	}
}

// Клиент, не предлагающий use_srtp, не должен получить сессию, а сервер —
// оставить за ним состояние.
func TestPlainDTLSClientRejected(t *testing.T) {
	srv, _ := echoServer(t, nil)
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	cert, _ := srtpwrap.NewCertificate()
	conn, err := dtls.ClientWithOptions(pc, srv.LocalAddr(),
		dtls.WithCertificates(*cert), dtls.WithInsecureSkipVerify(true),
		dtls.WithExtendedMasterSecret(dtls.RequireExtendedMasterSecret))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	// Рукопожатие без use_srtp для сервера — допустимый DTLS, но сессии SRTP не будет:
	// сервер закроет собеседника. Нам важно лишь, что процесс жив и состояние освобождается.
	_ = conn.HandshakeContext(ctx)
	_ = conn.Close()
	deadline := time.Now().Add(5 * time.Second)
	for srv.Peers() != 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if srv.Peers() != 0 {
		t.Fatalf("server kept %d peers after a non-SRTP client", srv.Peers())
	}
	// Без этой проверки тест прошёл бы и тогда, когда ClientHello до сервера не дошёл.
	if srv.Counters().PeersCreated < 1 {
		t.Fatal("сервер не создал собеседника под ClientHello без use_srtp")
	}
}

// Мусор в сокете не должен ни ронять сервер, ни занимать слоты.
func TestGarbageDoesNotCreatePeers(t *testing.T) {
	srv, _ := echoServer(t, nil)
	pc, err := net.DialUDP("udp", nil, srv.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	for first := 0; first < 256; first++ {
		b := make([]byte, 40)
		_, _ = rand.Read(b)
		b[0] = byte(first)
		_, _ = pc.Write(b)
	}
	_, _ = pc.Write([]byte{20}) // однобайтовая «DTLS»-датаграмма
	time.Sleep(300 * time.Millisecond)
	if srv.Peers() != 0 {
		t.Fatalf("garbage created %d peers", srv.Peers())
	}
	c := srv.Counters()
	if c.DropNotHello == 0 || c.RxOther == 0 {
		t.Fatalf("counters did not move: %+v", c)
	}
	// Сервер по-прежнему обслуживает нормального клиента.
	cs, got := dialClient(t, srv)
	if err := cs.Send([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	select {
	case b := <-got:
		if string(b) != "ping" {
			t.Fatalf("got %q", b)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no echo after garbage")
	}
}

func TestAllowRejects(t *testing.T) {
	srv, _ := echoServer(t, func(netip.AddrPort) bool { return false })
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	peer := demux.NewClient(pc, srv.LocalAddr())
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := srtpwrap.Establish(ctx, peer, srtpwrap.Client, srtpwrap.Options{HandshakeTimeout: 2 * time.Second}); err == nil {
		t.Fatal("handshake succeeded although allow() said no")
	}
	_ = peer.Close()
	if srv.Counters().DropRejected == 0 {
		t.Fatal("DropRejected did not move")
	}
	if srv.Peers() != 0 {
		t.Fatalf("peers = %d", srv.Peers())
	}
}

func TestCloseNotifiesPeer(t *testing.T) {
	srv, _ := echoServer(t, nil)
	cs, _ := dialClient(t, srv)
	_ = cs.Close()
	deadline := time.Now().Add(5 * time.Second)
	for srv.Peers() != 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if srv.Peers() != 0 {
		t.Fatalf("server still holds %d peers after the client closed", srv.Peers())
	}
	select {
	case <-cs.Done():
	default:
		t.Fatal("client Done() not closed")
	}
	if err := cs.Send([]byte{1}); err != srtpwrap.ErrClosed {
		t.Fatalf("send after close = %v", err)
	}
}
