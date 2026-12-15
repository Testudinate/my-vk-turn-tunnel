package demux

import (
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/transport/v5/packetio"
)

// VConn — виртуальное «соединение» поверх общего сокета. Входящие датаграммы
// кладёт демультиплексор (deliver), исходящие уходят прямо в сокет.
//
// Один тип удовлетворяет и net.PacketConn (его просит pion/dtls), и net.Conn
// (его просит pion/srtp). Границы датаграмм сохраняются. Адрес собеседника,
// который возвращает ReadFrom, — всегда один и тот же экземпляр (pion/dtls
// сравнивает адреса как интерфейсы).
type VConn struct {
	in     *packetio.Buffer
	send   func([]byte) (int, error)
	local  net.Addr
	remote net.Addr
	closed atomic.Bool
	once   sync.Once
}

var (
	_ net.PacketConn = (*VConn)(nil)
	_ net.Conn       = (*VConn)(nil)
)

func newVConn(local, remote net.Addr, limit int, send func([]byte) (int, error)) *VConn {
	b := packetio.NewBuffer()
	b.SetLimitSize(limit)
	return &VConn{in: b, send: send, local: local, remote: remote}
}

// deliver копирует датаграмму во входную очередь. ErrFull означает, что
// читатель не успевает: датаграмма теряется (это UDP).
func (c *VConn) deliver(p []byte) error {
	_, err := c.in.Write(p, nil)
	return err
}

// Read возвращает следующую датаграмму целиком.
func (c *VConn) Read(p []byte) (int, error) {
	n, _, err := c.in.Read(p, nil)
	return n, err
}

// ReadFrom — то же, что Read, плюс адрес собеседника.
func (c *VConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, _, err := c.in.Read(p, nil)
	return n, c.remote, err
}

// Write отправляет датаграмму собеседнику.
func (c *VConn) Write(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	return c.send(p)
}

// WriteTo игнорирует addr: у виртуального соединения один собеседник.
func (c *VConn) WriteTo(p []byte, _ net.Addr) (int, error) { return c.Write(p) }

// Close закрывает входную очередь; сам сокет не трогает.
func (c *VConn) Close() error {
	c.once.Do(func() {
		c.closed.Store(true)
		_ = c.in.Close()
	})
	return nil
}

func (c *VConn) LocalAddr() net.Addr  { return c.local }
func (c *VConn) RemoteAddr() net.Addr { return c.remote }

// SetDeadline действует только на чтение: запись в UDP не блокируется.
func (c *VConn) SetDeadline(t time.Time) error     { return c.in.SetReadDeadline(t) }
func (c *VConn) SetReadDeadline(t time.Time) error { return c.in.SetReadDeadline(t) }
func (c *VConn) SetWriteDeadline(time.Time) error  { return nil }
