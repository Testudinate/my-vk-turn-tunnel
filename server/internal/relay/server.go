package relay

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Testudinate/my-vk-turn-tunnel/core/ctl"
	"github.com/Testudinate/my-vk-turn-tunnel/core/demux"
	"github.com/Testudinate/my-vk-turn-tunnel/core/srtpwrap"
)

// Version подставляется при сборке: -ldflags "-X .../relay.Version=...".
var Version = "dev"

var (
	errGroupLimit = errors.New("relay: достигнут предел числа групп")
	errClosing    = errors.New("relay: сервер останавливается")
)

// session — одно клиентское соединение (одна DTLS-SRTP-сессия).
type session struct {
	id    uint64
	ss    *srtpwrap.Session
	ip    netip.Addr
	since time.Time
	last  atomic.Int64 // unix nano последнего пакета от клиента
	pace  *bucket      // nil — без ограничения скорости

	mu  sync.Mutex
	grp *group // текущая группа; под mu
}

// Server — сервер vkturn.
type Server struct {
	cfg    Config
	log    *slog.Logger
	wgAddr *net.UDPAddr
	dm     *demux.Server
	cert   *tls.Certificate

	adminLn net.Listener

	c     counters
	start time.Time
	tick  time.Duration
	beat  atomic.Int64 // unix nano последнего такта janitor

	runCtx  context.Context
	closing atomic.Bool
	tasks   sync.WaitGroup
	hsSem   chan struct{}
	lastUnk atomic.Int64

	mu       sync.Mutex
	groups   map[ctl.GroupID]*group
	sessions map[uint64]*session
	reserved int // занятые слоты: рукопожатия + живые соединения
	perIP    map[netip.Addr]int
	nextID   uint64
}

// New проверяет конфигурацию и занимает сокеты (UDP для клиентов, TCP для
// админки). Любая ошибка — отказ запуска.
func New(cfg Config) (*Server, error) {
	cfg = cfg.withDefaults()
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	wgAddr, err := net.ResolveUDPAddr("udp", cfg.WGAddr)
	if err != nil {
		return nil, err
	}
	cert, err := srtpwrap.NewCertificate()
	if err != nil {
		return nil, fmt.Errorf("сертификат: %w", err)
	}
	dm, err := demux.Listen("udp", cfg.Listen)
	if err != nil {
		return nil, fmt.Errorf("listen: %w", err)
	}
	s := &Server{
		cfg: cfg, log: cfg.Logger, wgAddr: wgAddr, dm: dm, cert: cert,
		groups:   make(map[ctl.GroupID]*group),
		sessions: make(map[uint64]*session),
		perIP:    make(map[netip.Addr]int),
		hsSem:    make(chan struct{}, cfg.MaxHandshakes),
	}
	s.tick = janitorTick(cfg)
	if cfg.AdminAddr != "" {
		ln, err := net.Listen("tcp", cfg.AdminAddr)
		if err != nil {
			_ = dm.Close()
			return nil, fmt.Errorf("admin: %w", err)
		}
		s.adminLn = ln
	}
	return s, nil
}

// janitorTick — такт уборки: четверть меньшего из таймаутов, в пределах 50 мс … 5 с.
func janitorTick(c Config) time.Duration {
	t := c.IdleTimeout
	if c.GroupGrace < t {
		t = c.GroupGrace
	}
	t /= 4
	if t < 50*time.Millisecond {
		t = 50 * time.Millisecond
	}
	if t > 5*time.Second {
		t = 5 * time.Second
	}
	return t
}

// Addr — адрес UDP-сокета клиентов.
func (s *Server) Addr() net.Addr { return s.dm.LocalAddr() }

// AdminAddr — адрес админ-HTTP (nil, если выключен).
func (s *Server) AdminAddr() net.Addr {
	if s.adminLn == nil {
		return nil
	}
	return s.adminLn.Addr()
}

// Serve работает, пока ctx не отменён. Возвращает nil при штатной остановке.
func (s *Server) Serve(ctx context.Context) error {
	// Собственный контекст: janitor и админка должны остановиться и тогда, когда
	// цикл приёма упал сам, а не только по отмене снаружи.
	rctx, cancel := context.WithCancel(ctx)
	defer cancel()
	s.runCtx = rctx
	s.start = time.Now()
	s.beat.Store(s.start.UnixNano())

	s.tasks.Add(1)
	go s.janitor()
	if s.adminLn != nil {
		s.tasks.Add(1)
		go s.serveAdmin()
	}

	s.log.Info("vkturn-server запущен",
		"version", Version, "listen", s.Addr().String(), "wireguard", s.wgAddr.String(),
		"max_sessions", s.cfg.MaxSessions, "downlink_pace", s.cfg.DownlinkPace)

	serveDone := make(chan error, 1)
	go func() { serveDone <- s.dm.Serve(s.onPeer, s.allow) }()

	var err error
	served := false
	select {
	case <-rctx.Done():
	case err = <-serveDone:
		served = true
	}
	cancel()

	// Порядок остановки:
	//  1. closing — allow() перестаёт принимать новых;
	//  2. закрыть соединения, ПОКА сокет открыт: close_notify должен дойти до
	//     клиента, иначе тот узнает об остановке только по таймауту;
	//  3. закрыть сокет и дождаться выхода цикла приёма (после этого allow()
	//     больше не вызывается и tasks.Add безопасен);
	//  4. закрыть группы и дождаться горутин.
	s.closing.Store(true)
	s.closeSessions()
	_ = s.dm.Close()
	if !served {
		<-serveDone
	}
	s.shutdown()
	return err
}

// closeSessions закрывает все живые соединения (штатно, с close_notify).
func (s *Server) closeSessions() {
	s.mu.Lock()
	sess := make([]*session, 0, len(s.sessions))
	for _, x := range s.sessions {
		sess = append(sess, x)
	}
	s.mu.Unlock()
	for _, x := range sess {
		_ = x.ss.Close()
	}
}

func (s *Server) shutdown() {
	// Критическая секция под mu — барьер для groupFor: после неё он видит closing.
	s.mu.Lock()
	groups := make([]*group, 0, len(s.groups))
	for _, g := range s.groups {
		groups = append(groups, g)
	}
	s.mu.Unlock()
	s.closeSessions() // те, кто успел зарегистрироваться во время остановки
	for _, g := range groups {
		g.close()
	}

	done := make(chan struct{})
	go func() { s.tasks.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		s.log.Warn("остановка: не все горутины завершились за 10 с")
	}
}

// allow вызывается демультиплексором непосредственно перед созданием
// собеседника; true означает, что за ним последует onPeer (он снимет резерв).
func (s *Server) allow(from netip.AddrPort) bool {
	ip := from.Addr()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing.Load() {
		return false
	}
	if s.reserved >= s.cfg.MaxSessions {
		s.c.dropCapacity.Add(1)
		return false
	}
	if s.perIP[ip] >= s.cfg.MaxPerIP {
		s.c.dropPerIP.Add(1)
		return false
	}
	s.reserved++
	s.perIP[ip]++
	s.tasks.Add(1)
	return true
}

func (s *Server) release(ip netip.Addr) {
	s.mu.Lock()
	s.reserved--
	if s.perIP[ip]--; s.perIP[ip] <= 0 {
		delete(s.perIP, ip)
	}
	s.mu.Unlock()
}

// onPeer ведёт одно соединение от первого ClientHello до закрытия.
func (s *Server) onPeer(p *demux.Peer) {
	ip := p.Remote.Addr()
	defer s.tasks.Done()
	defer s.release(ip)
	defer p.Close()

	select {
	case s.hsSem <- struct{}{}:
	default:
		s.c.dropHandshakeBusy.Add(1)
		return
	}
	ss, err := srtpwrap.Establish(s.runCtx, p, srtpwrap.Server, srtpwrap.Options{
		Cert:             s.cert,
		HandshakeTimeout: s.cfg.HandshakeTimeout,
		MaxPayload:       s.cfg.MaxPayload,
	})
	<-s.hsSem
	if err != nil {
		s.c.handshakeFail.Add(1)
		s.log.Debug("рукопожатие не удалось", "relay", p.Remote.String(), "err", err)
		return
	}
	s.c.handshakeOK.Add(1)
	s.c.sessionsTotal.Add(1)

	sess := &session{ss: ss, ip: ip, since: time.Now()}
	sess.last.Store(sess.since.UnixNano())
	if s.cfg.DownlinkPace > 0 {
		burst := s.cfg.DownlinkPace / 2
		if min := 2 * s.cfg.MaxPayload; burst < min {
			burst = min
		}
		sess.pace = newBucket(s.cfg.DownlinkPace, burst, sess.since)
	}

	s.mu.Lock()
	s.nextID++
	sess.id = s.nextID
	s.sessions[sess.id] = sess
	s.mu.Unlock()
	s.log.Info("соединение установлено", "id", sess.id, "relay", p.Remote.String())

	_ = ss.Run(func(payload []byte) { s.onPacket(sess, payload) })

	sess.detach()
	_ = ss.Close()
	s.mu.Lock()
	delete(s.sessions, sess.id)
	s.mu.Unlock()
	s.log.Info("соединение закрыто", "id", sess.id,
		"rx_bytes", ss.RxBytes.Load(), "tx_bytes", ss.TxBytes.Load(),
		"alive_s", int(time.Since(sess.since).Seconds()))
}

// onPacket разбирает пакет клиента: служебное сообщение или пакет WireGuard.
func (s *Server) onPacket(sess *session, payload []byte) {
	sess.last.Store(time.Now().UnixNano())
	kind, id, err := ctl.Parse(payload)
	if err != nil {
		s.c.ctlShort.Add(1)
		return
	}
	switch kind {
	case ctl.KindData:
		g := sess.group()
		if g == nil {
			// Клиент без hello (старый или иной): соединение — группа из одного.
			rid, err := ctl.NewGroupID()
			if err != nil {
				return
			}
			if g = s.attach(sess, rid); g == nil {
				return
			}
		}
		g.forward(payload)
	case ctl.KindGroupHello:
		s.c.ctlHello.Add(1)
		s.attach(sess, id)
	case ctl.KindGroupLeave:
		s.c.ctlLeave.Add(1)
		sess.leave(s, id)
	default:
		s.c.ctlUnknown.Add(1)
		s.noteUnknown(sess, payload)
	}
}

// noteUnknown пишет тег неизвестного служебного сообщения — не чаще раза в
// секунду и без содержимого, кроме четырёх байт тега.
func (s *Server) noteUnknown(sess *session, p []byte) {
	if !s.cfg.LogUnknownControl {
		return
	}
	now := time.Now().UnixNano()
	prev := s.lastUnk.Load()
	if now-prev < int64(time.Second) || !s.lastUnk.CompareAndSwap(prev, now) {
		return
	}
	tag := p
	if len(tag) > 4 {
		tag = tag[:4]
	}
	s.log.Info("неизвестное служебное сообщение", "id", sess.id, "tag", fmt.Sprintf("%x", tag), "len", len(p))
}

// groupFor находит или создаёт группу и сразу добавляет в неё соединение —
// всё под Server.mu, чтобы janitor не закрыл группу между этими шагами.
func (s *Server) groupFor(id ctl.GroupID, sess *session) (*group, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing.Load() {
		return nil, errClosing
	}
	if g, ok := s.groups[id]; ok {
		g.join(sess)
		return g, nil
	}
	if len(s.groups) >= 2*s.cfg.MaxSessions {
		s.c.groupsRefused.Add(1)
		return nil, errGroupLimit
	}
	sock, err := net.DialUDP("udp", nil, s.wgAddr)
	if err != nil {
		return nil, err
	}
	g := &group{id: id, srv: s, sock: sock}
	g.join(sess)
	s.groups[id] = g
	s.c.groupsCreated.Add(1)
	s.tasks.Add(1)
	go g.readLoop()
	return g, nil
}

// attach переводит соединение в группу id (и выводит из прежней).
func (s *Server) attach(sess *session, id ctl.GroupID) *group {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.grp != nil && sess.grp.id == id {
		return sess.grp
	}
	g, err := s.groupFor(id, sess)
	if err != nil {
		s.log.Warn("группа не создана", "id", sess.id, "err", err)
		return nil
	}
	if old := sess.grp; old != nil {
		old.leave(sess)
		s.c.groupSwitches.Add(1)
	}
	sess.grp = g
	return g
}

func (sess *session) group() *group {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return sess.grp
}

// leave обрабатывает «вышел из старой группы»: игнорируется, если id не совпал.
func (sess *session) leave(s *Server, old ctl.GroupID) {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.grp != nil && sess.grp.id == old {
		sess.grp.leave(sess)
		sess.grp = nil
		return
	}
	s.c.ctlIgnored.Add(1)
}

func (sess *session) detach() {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.grp != nil {
		sess.grp.leave(sess)
		sess.grp = nil
	}
}

// janitor закрывает простаивающие соединения и опустевшие группы.
func (s *Server) janitor() {
	defer s.tasks.Done()
	t := time.NewTicker(s.tick)
	defer t.Stop()
	for {
		select {
		case <-s.runCtx.Done():
			return
		case now := <-t.C:
			s.beat.Store(now.UnixNano())
			var idle []*session
			var dead []*group
			s.mu.Lock()
			for _, x := range s.sessions {
				if now.Sub(time.Unix(0, x.last.Load())) > s.cfg.IdleTimeout {
					idle = append(idle, x)
				}
			}
			for id, g := range s.groups {
				if g.expired(now, s.cfg.GroupGrace) {
					delete(s.groups, id)
					dead = append(dead, g)
				}
			}
			s.mu.Unlock()
			for _, x := range idle {
				s.c.idleClosed.Add(1)
				_ = x.ss.Close()
			}
			for _, g := range dead {
				g.close()
				s.c.groupsClosed.Add(1)
			}
		}
	}
}

// Snapshot возвращает снимок состояния для /stats и тестов.
func (s *Server) Snapshot() Snapshot {
	s.mu.Lock()
	n := len(s.sessions)
	gi := make([]GroupInfo, 0, len(s.groups))
	for _, g := range s.groups {
		gi = append(gi, g.info())
	}
	s.mu.Unlock()
	sort.Slice(gi, func(i, j int) bool { return gi[i].ID < gi[j].ID })
	var up int64
	if !s.start.IsZero() {
		up = int64(time.Since(s.start).Seconds())
	}
	return Snapshot{
		Version:  Version,
		UptimeS:  up,
		Sessions: n,
		Groups:   gi,
		Counters: s.c.snapshot(),
		Demux:    s.dm.Counters(),
	}
}
