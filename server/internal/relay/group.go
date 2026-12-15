package relay

import (
	"errors"
	"net"
	"sync"
	"time"

	"github.com/Testudinate/my-vk-turn-tunnel/core/ctl"
)

// group — «хаб» одной группы соединений клиента: один UDP-сокет к WireGuard
// на всех, ответы WG раздаются по соединениям группы по кругу.
type group struct {
	id   ctl.GroupID
	srv  *Server
	sock *net.UDPConn // connected на WireGuard: у WG один адрес источника на группу

	mu         sync.Mutex
	list       []*session
	rr         int
	emptySince time.Time // нулевое, пока в группе есть соединения
	closed     bool
}

// join добавляет соединение в группу. Вызывается под Server.mu (см. groupFor),
// поэтому janitor не успевает закрыть группу между поиском и добавлением.
func (g *group) join(s *session) {
	g.mu.Lock()
	g.list = append(g.list, s)
	g.emptySince = time.Time{}
	g.mu.Unlock()
}

// leave убирает соединение; опустевшая группа живёт ещё GroupGrace.
func (g *group) leave(s *session) {
	g.mu.Lock()
	for i, x := range g.list {
		if x == s {
			g.list = append(g.list[:i], g.list[i+1:]...)
			break
		}
	}
	if g.rr >= len(g.list) {
		g.rr = 0
	}
	if len(g.list) == 0 && g.emptySince.IsZero() {
		g.emptySince = time.Now()
	}
	g.mu.Unlock()
}

// expired помечает группу закрытой, если она пуста дольше grace.
func (g *group) expired(now time.Time, grace time.Duration) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed || len(g.list) != 0 || g.emptySince.IsZero() || now.Sub(g.emptySince) < grace {
		return false
	}
	g.closed = true
	return true
}

// close закрывает сокет к WG; readLoop завершится сам.
func (g *group) close() {
	g.mu.Lock()
	g.closed = true
	g.mu.Unlock()
	_ = g.sock.Close()
}

func (g *group) info() GroupInfo {
	g.mu.Lock()
	n := len(g.list)
	g.mu.Unlock()
	port := 0
	if a, ok := g.sock.LocalAddr().(*net.UDPAddr); ok {
		port = a.Port
	}
	return GroupInfo{ID: g.id.Short(), Sessions: n, WGPort: port, Empty: n == 0}
}

// forward отправляет пакет клиента в WireGuard.
func (g *group) forward(p []byte) {
	if _, err := g.sock.Write(p); err != nil {
		g.srv.c.wgWriteErr.Add(1)
		return
	}
	g.srv.c.upPackets.Add(1)
	g.srv.c.upBytes.Add(uint64(len(p)))
}

type pickReason int

const (
	pickOK pickReason = iota
	pickNoSession
	pickPace
)

// pick выбирает соединение для ответа по кругу, пропуская закрытые и
// исчерпавшие свой лимит скорости.
func (g *group) pick(size int, now time.Time) (*session, pickReason) {
	g.mu.Lock()
	defer g.mu.Unlock()
	n := len(g.list)
	if n == 0 {
		return nil, pickNoSession
	}
	paced := false
	for i := 0; i < n; i++ {
		idx := (g.rr + i) % n
		s := g.list[idx]
		select {
		case <-s.ss.Done():
			continue
		default:
		}
		if s.pace != nil && !s.pace.allow(size, now) {
			paced = true
			continue
		}
		g.rr = (idx + 1) % n
		return s, pickOK
	}
	if paced {
		return nil, pickPace
	}
	return nil, pickNoSession
}

// readLoop читает ответы WireGuard и раздаёт их клиентским соединениям.
func (g *group) readLoop() {
	defer g.srv.tasks.Done()
	buf := make([]byte, 4096)
	for {
		n, err := g.sock.Read(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			// ECONNREFUSED (WG не слушает) приходит ICMP-ответом на наши записи:
			// считаем и не крутим цикл вхолостую.
			g.srv.c.wgReadErr.Add(1)
			time.Sleep(50 * time.Millisecond)
			continue
		}
		g.deliver(buf[:n])
	}
}

func (g *group) deliver(p []byte) {
	c := &g.srv.c
	if len(p) > g.srv.cfg.MaxPayload {
		c.dropOversize.Add(1)
		return
	}
	s, why := g.pick(len(p), time.Now())
	if s == nil {
		if why == pickPace {
			c.dropPace.Add(1)
		} else {
			c.dropNoSession.Add(1)
		}
		return
	}
	if err := s.ss.Send(p); err != nil {
		return
	}
	c.downPackets.Add(1)
	c.downBytes.Add(uint64(len(p)))
}
