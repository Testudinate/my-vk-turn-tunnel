package demux

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

// RFC 7983, §7: диапазоны первого байта.
func TestClassifyRanges(t *testing.T) {
	for b := 0; b < 256; b++ {
		var want Class
		switch {
		case b <= 3:
			want = ClassSTUN
		case b >= 16 && b <= 19:
			want = ClassZRTP
		case b >= 20 && b <= 63:
			want = ClassDTLS
		case b >= 64 && b <= 79:
			want = ClassTURNChannel
		case b >= 128 && b <= 191:
			want = ClassRTP
		default:
			want = ClassOther
		}
		if got := Classify(byte(b)); got != want {
			t.Fatalf("байт %d: %v, ожидалось %v", b, got, want)
		}
	}
}

func TestLooksLikeClientHello(t *testing.T) {
	hello := func() []byte {
		p := make([]byte, 40)
		p[0], p[1], p[2] = 22, 0xfe, 0xfd // handshake, DTLS 1.2
		p[13] = 1                         // ClientHello
		return p
	}
	if !LooksLikeClientHello(hello()) {
		t.Fatal("настоящий ClientHello не распознан")
	}
	v10 := hello()
	v10[2] = 0xff // DTLS 1.0 в записи ClientHello — допустим
	if !LooksLikeClientHello(v10) {
		t.Fatal("запись с версией 0xfeff отвергнута")
	}
	for name, mut := range map[string]func([]byte) []byte{
		"короткий":         func(p []byte) []byte { return p[:13] },
		"не handshake":     func(p []byte) []byte { p[0] = 23; return p },
		"чужая версия":     func(p []byte) []byte { p[2] = 0x01; return p },
		"не DTLS-старший":  func(p []byte) []byte { p[1] = 0x03; return p },
		"эпоха не нулевая": func(p []byte) []byte { p[4] = 1; return p },
		"не ClientHello":   func(p []byte) []byte { p[13] = 2; return p },
		"пустой":           func(p []byte) []byte { return nil },
	} {
		if LooksLikeClientHello(mut(hello())) {
			t.Errorf("%s: принят", name)
		}
	}
}

func clientHelloLike() []byte {
	p := make([]byte, 40)
	p[0], p[1], p[2], p[13] = 22, 0xfe, 0xfd, 1
	return p
}

type rig struct {
	srv   *Server
	peers chan *Peer
	cli   *net.UDPConn
}

func newRig(t *testing.T, allow func(netip.AddrPort) bool) *rig {
	t.Helper()
	srv, err := Listen("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{srv: srv, peers: make(chan *Peer, 8)}
	go func() { _ = srv.Serve(func(p *Peer) { r.peers <- p }, allow) }()
	cli, err := net.DialUDP("udp", nil, srv.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	r.cli = cli
	t.Cleanup(func() { _ = cli.Close(); _ = srv.Close() })
	return r
}

func (r *rig) peer(t *testing.T) *Peer {
	t.Helper()
	select {
	case p := <-r.peers:
		return p
	case <-time.After(3 * time.Second):
		t.Fatal("собеседник не появился")
		return nil
	}
}

func TestServerRoutesByClass(t *testing.T) {
	r := newRig(t, nil)
	if _, err := r.cli.Write(clientHelloLike()); err != nil {
		t.Fatal(err)
	}
	p := r.peer(t)

	buf := make([]byte, 128)
	_ = p.DTLS.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, from, err := p.DTLS.ReadFrom(buf)
	if err != nil || n != 40 || buf[0] != 22 {
		t.Fatalf("DTLS: n=%d err=%v", n, err)
	}
	// pion/dtls сравнивает адреса как интерфейсы: адрес обязан быть одним и тем же экземпляром.
	if from != p.DTLS.RemoteAddr() {
		t.Fatal("ReadFrom вернул не тот экземпляр адреса, что RemoteAddr")
	}

	rtp := make([]byte, 30)
	rtp[0] = 0x80
	_, _ = r.cli.Write(rtp)
	_ = p.RTP.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := p.RTP.Read(buf); err != nil || n != 30 {
		t.Fatalf("RTP: n=%d err=%v", n, err)
	}

	_, _ = r.cli.Write([]byte{0, 1, 0, 0}) // STUN: мимо обоих
	deadline := time.Now().Add(2 * time.Second)
	for r.srv.Counters().RxOther == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if r.srv.Counters().RxOther != 1 {
		t.Fatalf("RxOther = %d", r.srv.Counters().RxOther)
	}

	// Ответ собеседника уходит клиенту.
	if _, err := p.RTP.Write([]byte("pong")); err != nil {
		t.Fatal(err)
	}
	_ = r.cli.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := r.cli.Read(buf); err != nil || string(buf[:n]) != "pong" {
		t.Fatalf("ответ клиенту: %q, %v", buf[:n], err)
	}
}

func TestRTPWithoutPeerDropped(t *testing.T) {
	r := newRig(t, nil)
	rtp := make([]byte, 30)
	rtp[0] = 0x80
	_, _ = r.cli.Write(rtp)
	deadline := time.Now().Add(2 * time.Second)
	for r.srv.Counters().DropNoPeer == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if r.srv.Counters().DropNoPeer != 1 || r.srv.Peers() != 0 {
		t.Fatalf("%+v, peers=%d", r.srv.Counters(), r.srv.Peers())
	}
}

func TestSlowReaderDropsInsteadOfGrowing(t *testing.T) {
	r := newRig(t, nil)
	_, _ = r.cli.Write(clientHelloLike())
	r.peer(t) // читать не будем
	big := clientHelloLike()
	big = append(big, make([]byte, 1000)...)
	for i := 0; i < 80; i++ { // > 32 KiB очереди DTLS
		_, _ = r.cli.Write(big)
	}
	deadline := time.Now().Add(3 * time.Second)
	for r.srv.Counters().DropFull == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if r.srv.Counters().DropFull == 0 {
		t.Fatal("очередь не ограничена: DropFull не вырос")
	}
}

func TestPeerCloseForgetsAddress(t *testing.T) {
	r := newRig(t, nil)
	_, _ = r.cli.Write(clientHelloLike())
	p := r.peer(t)
	if r.srv.Peers() != 1 {
		t.Fatalf("peers = %d", r.srv.Peers())
	}
	_ = p.Close()
	_ = p.Close() // повторный Close безопасен
	if r.srv.Peers() != 0 {
		t.Fatalf("после Close peers = %d", r.srv.Peers())
	}
	// Тот же адрес снова может начать рукопожатие.
	_, _ = r.cli.Write(clientHelloLike())
	r.peer(t)
	if got := r.srv.Counters().PeersCreated; got != 2 {
		t.Fatalf("PeersCreated = %d", got)
	}
}

func TestClientIgnoresOtherSources(t *testing.T) {
	srvSock, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srvSock.Close()
	other, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()

	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	p := NewClient(pc, srvSock.LocalAddr())
	defer p.Close()
	dst := pc.LocalAddr().(*net.UDPAddr)

	rtp := []byte{0x80, 1, 2, 3}
	_, _ = other.WriteToUDP(rtp, dst) // чужой источник — игнорируется
	_, _ = srvSock.WriteToUDP([]byte{0x80, 9, 9, 9}, dst)

	buf := make([]byte, 16)
	_ = p.RTP.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := p.RTP.Read(buf)
	if err != nil || n != 4 || buf[1] != 9 {
		t.Fatalf("клиент принял не тот пакет: %v err=%v", buf[:n], err)
	}
}
