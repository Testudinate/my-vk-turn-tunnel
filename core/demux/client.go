package demux

import (
	"errors"
	"net"
	"net/netip"
)

// NewClient строит Peer поверх PacketConn, который общается ровно с одним
// собеседником remote (UDP-сокет, relayed-соединение TURN и т. п.).
//
// Peer становится единственным читателем pc и владельцем: Close закроет и pc.
// Датаграммы от любых других адресов игнорируются.
func NewClient(pc net.PacketConn, remote net.Addr) *Peer {
	var ap netip.AddrPort
	if u, ok := remote.(*net.UDPAddr); ok {
		ap = netip.AddrPortFrom(u.AddrPort().Addr().Unmap(), u.AddrPort().Port())
	}
	remoteStr := remote.String()
	send := func(b []byte) (int, error) { return pc.WriteTo(b, remote) }
	p := &Peer{
		Remote: ap,
		DTLS:   newVConn(pc.LocalAddr(), remote, dtlsLimit, send),
		RTP:    newVConn(pc.LocalAddr(), remote, rtpLimit, send),
		pc:     pc,
		stop:   make(chan struct{}),
	}
	go p.clientLoop(ap, remoteStr)
	return p
}

func sameAddr(a net.Addr, want netip.AddrPort, wantStr string) bool {
	if u, ok := a.(*net.UDPAddr); ok && want.IsValid() {
		ap := u.AddrPort()
		return ap.Addr().Unmap() == want.Addr() && ap.Port() == want.Port()
	}
	return a.String() == wantStr
}

func (p *Peer) clientLoop(want netip.AddrPort, wantStr string) {
	buf := make([]byte, maxDatagram)
	for {
		n, from, err := p.pc.ReadFrom(buf)
		if err != nil {
			select {
			case <-p.stop:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				_ = p.Close()
				return
			}
			continue
		}
		if n == 0 || !sameAddr(from, want, wantStr) {
			continue
		}
		switch pkt := buf[:n]; Classify(pkt[0]) {
		case ClassDTLS:
			_ = p.DTLS.deliver(pkt)
		case ClassRTP:
			_ = p.RTP.deliver(pkt)
		}
	}
}
