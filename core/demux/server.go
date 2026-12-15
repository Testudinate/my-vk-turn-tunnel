package demux

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxDatagram = 2048
	dtlsLimit   = 32 << 10  // байт во входной очереди DTLS на собеседника
	rtpLimit    = 256 << 10 // байт во входной очереди SRTP на собеседника
	sockBuf     = 4 << 20
)

// Counters — атомарные счётчики; читать можно из любой горутины.
type Counters struct {
	RxDTLS, RxRTP, RxOther   atomic.Uint64
	DropNoPeer, DropRejected atomic.Uint64
	DropFull, DropNotHello   atomic.Uint64
	PeersCreated             atomic.Uint64
}

// CountersSnapshot — снимок Counters для JSON и тестов.
type CountersSnapshot struct {
	RxDTLS       uint64 `json:"rx_dtls"`
	RxRTP        uint64 `json:"rx_rtp"`
	RxOther      uint64 `json:"rx_other"`
	DropNoPeer   uint64 `json:"drop_no_peer"`
	DropRejected uint64 `json:"drop_rejected"`
	DropFull     uint64 `json:"drop_queue_full"`
	DropNotHello uint64 `json:"drop_not_client_hello"`
	PeersCreated uint64 `json:"peers_created"`
}

// Peer — один собеседник: пара виртуальных соединений.
type Peer struct {
	// Remote — адрес источника. У клиента, чей PacketConn не UDP, пуст.
	Remote netip.AddrPort
	// DTLS получает только датаграммы класса DTLS.
	DTLS *VConn
	// RTP получает только датаграммы класса RTP/RTCP.
	RTP *VConn

	srv  *Server
	pc   net.PacketConn // клиентская сторона
	stop chan struct{}
	once sync.Once
}

// Close закрывает оба виртуальных соединения и забывает собеседника.
// У клиента закрывается и сам PacketConn (Peer владеет им единолично).
func (p *Peer) Close() error {
	p.once.Do(func() {
		_ = p.DTLS.Close()
		_ = p.RTP.Close()
		if p.srv != nil {
			p.srv.remove(p)
		}
		if p.pc != nil {
			close(p.stop)
			_ = p.pc.Close()
		}
	})
	return nil
}

// Server — демультиплексор на общем UDP-сокете.
type Server struct {
	conn   *net.UDPConn
	mu     sync.RWMutex
	peers  map[netip.AddrPort]*Peer
	closed atomic.Bool
	ctr    Counters
}

// Listen открывает UDP-сокет. network — "udp", "udp4" или "udp6".
func Listen(network, addr string) (*Server, error) {
	ua, err := net.ResolveUDPAddr(network, addr)
	if err != nil {
		return nil, err
	}
	c, err := net.ListenUDP(network, ua)
	if err != nil {
		return nil, err
	}
	_ = c.SetReadBuffer(sockBuf)
	_ = c.SetWriteBuffer(sockBuf)
	return &Server{conn: c, peers: make(map[netip.AddrPort]*Peer)}, nil
}

// LocalAddr — адрес, на котором слушает сервер.
func (s *Server) LocalAddr() net.Addr { return s.conn.LocalAddr() }

// Peers — число известных собеседников.
func (s *Server) Peers() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.peers)
}

// Counters возвращает снимок счётчиков.
func (s *Server) Counters() CountersSnapshot {
	return CountersSnapshot{
		RxDTLS: s.ctr.RxDTLS.Load(), RxRTP: s.ctr.RxRTP.Load(), RxOther: s.ctr.RxOther.Load(),
		DropNoPeer: s.ctr.DropNoPeer.Load(), DropRejected: s.ctr.DropRejected.Load(),
		DropFull: s.ctr.DropFull.Load(), DropNotHello: s.ctr.DropNotHello.Load(),
		PeersCreated: s.ctr.PeersCreated.Load(),
	}
}

// Close останавливает Serve и закрывает сокет.
func (s *Server) Close() error {
	if s.closed.Swap(true) {
		return nil
	}
	err := s.conn.Close()
	s.mu.Lock()
	peers := make([]*Peer, 0, len(s.peers))
	for _, p := range s.peers {
		peers = append(peers, p)
	}
	s.mu.Unlock()
	for _, p := range peers {
		_ = p.Close()
	}
	return err
}

func (s *Server) lookup(a netip.AddrPort) *Peer {
	s.mu.RLock()
	p := s.peers[a]
	s.mu.RUnlock()
	return p
}

func (s *Server) remove(p *Peer) {
	s.mu.Lock()
	if s.peers[p.Remote] == p {
		delete(s.peers, p.Remote)
	}
	s.mu.Unlock()
}

func (s *Server) newPeer(from netip.AddrPort) *Peer {
	remote := net.UDPAddrFromAddrPort(from)
	local := s.conn.LocalAddr()
	send := func(b []byte) (int, error) { return s.conn.WriteToUDPAddrPort(b, from) }
	return &Peer{
		Remote: from,
		DTLS:   newVConn(local, remote, dtlsLimit, send),
		RTP:    newVConn(local, remote, rtpLimit, send),
		srv:    s,
	}
}

// Serve читает сокет, пока он не закрыт. Новый собеседник появляется на
// первой датаграмме, похожей на ClientHello; если allow != nil и вернул false,
// датаграмма отбрасывается. onPeer вызывается в отдельной горутине.
func (s *Server) Serve(onPeer func(*Peer), allow func(netip.AddrPort) bool) error {
	buf := make([]byte, maxDatagram)
	failures := 0
	for {
		n, from, err := s.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if s.closed.Load() || errors.Is(err, net.ErrClosed) {
				return nil
			}
			// ICMP «порт недоступен» и прочие разовые ошибки — не повод падать,
			// но бесконечный быстрый цикл на постоянной ошибке недопустим.
			if failures++; failures > 100 {
				return err
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		failures = 0
		if n == 0 {
			continue
		}
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		pkt := buf[:n]

		switch Classify(pkt[0]) {
		case ClassDTLS:
			s.ctr.RxDTLS.Add(1)
			p := s.lookup(from)
			if p == nil {
				if !LooksLikeClientHello(pkt) {
					s.ctr.DropNotHello.Add(1)
					continue
				}
				if allow != nil && !allow(from) {
					s.ctr.DropRejected.Add(1)
					continue
				}
				s.mu.Lock()
				if p = s.peers[from]; p == nil {
					p = s.newPeer(from)
					s.peers[from] = p
					s.ctr.PeersCreated.Add(1)
					go onPeer(p)
				}
				s.mu.Unlock()
			}
			if p.DTLS.deliver(pkt) != nil {
				s.ctr.DropFull.Add(1)
			}
		case ClassRTP:
			s.ctr.RxRTP.Add(1)
			p := s.lookup(from)
			if p == nil {
				s.ctr.DropNoPeer.Add(1)
				continue
			}
			if p.RTP.deliver(pkt) != nil {
				s.ctr.DropFull.Add(1)
			}
		default:
			s.ctr.RxOther.Add(1)
		}
	}
}
