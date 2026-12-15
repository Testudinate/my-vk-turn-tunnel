// Package srtpwrap заворачивает полезную нагрузку (пакеты WireGuard) в
// RTP, зашифрованный SRTP, поверх DTLS 1.2 с расширением use_srtp (RFC 5764).
//
// Слои, снизу вверх:
//
//	UDP-датаграмма  →  demux.Peer (DTLS | RTP)  →  DTLS-рукопожатие даёт ключи
//	→  SRTP (AES128_CM_HMAC_SHA1_80)  →  RTP (payload type 100)  →  пакет WG
//
// Сертификаты самоподписанные и НЕ проверяются: у туннеля нет сигнального
// канала, по которому можно было бы сверить отпечаток (в WebRTC это делает SDP).
// Подлинность собеседника обеспечивает WireGuard внутри, а не этот слой —
// он нужен, чтобы трафик выглядел как медиапоток, и больше ни для чего.
package srtpwrap

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/dtls/v3"
	"github.com/pion/dtls/v3/pkg/crypto/selfsign"
	"github.com/pion/logging"
	"github.com/pion/rtp"
	"github.com/pion/srtp/v3"
	"github.com/pion/transport/v5/packetio"

	"github.com/Testudinate/my-vk-turn-tunnel/core/demux"
)

// Role — сторона DTLS-рукопожатия.
type Role int

const (
	// Client инициирует рукопожатие (приложение на телефоне).
	Client Role = iota
	// Server отвечает на него (vkturn-server).
	Server
)

func (r Role) String() string {
	if r == Server {
		return "server"
	}
	return "client"
}

// Значения по умолчанию.
const (
	DefaultMTU              = 1200
	DefaultHandshakeTimeout = 15 * time.Second
	DefaultPayloadType      = 100
	DefaultMaxStreams       = 4
	DefaultReplayWindow     = 512
	DefaultStreamBuffer     = 128 << 10

	// MaxPayloadHard — потолок полезной нагрузки одного RTP-пакета: 12 байт
	// заголовка RTP и 10 байт тега SRTP должны уложиться в 1472 байта UDP.
	MaxPayloadHard = 1472 - 12 - 10

	// rtpClock — частота RTP-часов (90 кГц, как у видео).
	rtpClock = 90000
)

// Ошибки.
var (
	ErrNoSRTPProfile   = errors.New("srtpwrap: peer did not negotiate use_srtp AES128_CM_HMAC_SHA1_80")
	ErrPayloadTooLarge = errors.New("srtpwrap: payload exceeds the maximum RTP payload")
	ErrClosed          = errors.New("srtpwrap: session closed")
)

// Options — параметры сессии; нулевые значения заменяются дефолтами.
type Options struct {
	// MTU — размер записи DTLS; 1200 влезает в любой путь.
	MTU int
	// HandshakeTimeout — предел на рукопожатие целиком.
	HandshakeTimeout time.Duration
	// PayloadType — payload type исходящих RTP-пакетов.
	PayloadType uint8
	// MaxStreams — сколько разных SSRC принимается в одной сессии (остальные
	// закрываются). Легитимный собеседник использует один.
	MaxStreams int
	// ReplayWindow — окно защиты от повторов SRTP (в пакетах).
	ReplayWindow uint
	// StreamBuffer — предел очереди принятых пакетов на один SSRC, байт.
	StreamBuffer int
	// MaxPayload — предел исходящей нагрузки; 0 — MaxPayloadHard.
	MaxPayload int
	// Cert — готовый сертификат (сервер создаёт один на процесс). nil —
	// будет сгенерирован самоподписанный.
	Cert *tls.Certificate
}

func (o Options) withDefaults() Options {
	if o.MTU <= 0 {
		o.MTU = DefaultMTU
	}
	if o.HandshakeTimeout <= 0 {
		o.HandshakeTimeout = DefaultHandshakeTimeout
	}
	if o.PayloadType == 0 {
		o.PayloadType = DefaultPayloadType
	}
	if o.MaxStreams <= 0 {
		o.MaxStreams = DefaultMaxStreams
	}
	if o.ReplayWindow == 0 {
		o.ReplayWindow = DefaultReplayWindow
	}
	if o.StreamBuffer <= 0 {
		o.StreamBuffer = DefaultStreamBuffer
	}
	if o.MaxPayload <= 0 || o.MaxPayload > MaxPayloadHard {
		o.MaxPayload = MaxPayloadHard
	}
	return o
}

// NewCertificate создаёт самоподписанный сертификат ECDSA P-256.
func NewCertificate() (*tls.Certificate, error) {
	c, err := selfsign.GenerateSelfSigned()
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// silentLogger — pion по умолчанию пишет в stderr и читает PION_LOG_* из
// окружения; нам нужен единый журнал приложения, а не вторая лента.
func silentLogger() logging.LoggerFactory {
	return &logging.DefaultLoggerFactory{Writer: io.Discard, DefaultLogLevel: logging.LogLevelDisabled}
}

// Session — установленная сессия: после рукопожатия обе стороны обмениваются
// RTP-пакетами, каждый из которых несёт один пакет WireGuard.
type Session struct {
	role Role
	opts Options
	peer *demux.Peer

	dtls *dtls.Conn
	srtp *srtp.SessionSRTP
	wr   *srtp.WriteStreamSRTP

	ssrc uint32
	wmu  sync.Mutex // сериализует отправку: seq и timestamp монотонны
	seq  uint16
	t0   time.Time

	streams atomic.Int32
	done    chan struct{}
	once    sync.Once
	errMu   sync.Mutex
	err     error

	// Счётчики для статистики и тестов.
	RxPackets, TxPackets   atomic.Uint64
	RxBytes, TxBytes       atomic.Uint64
	DroppedStreams         atomic.Uint64
	RxMalformed, TxDropped atomic.Uint64
}

// Establish выполняет DTLS-рукопожатие поверх p.DTLS и поднимает SRTP поверх p.RTP.
//
// Успех: сессия владеет p, её Close закрывает и его. Ошибка: p остаётся за
// вызывающим, он обязан сам вызвать p.Close().
func Establish(ctx context.Context, p *demux.Peer, role Role, opts Options) (*Session, error) {
	o := opts.withDefaults()

	cert := o.Cert
	if cert == nil {
		c, err := NewCertificate()
		if err != nil {
			return nil, fmt.Errorf("srtpwrap: certificate: %w", err)
		}
		cert = c
	}

	common := []dtls.Option{
		dtls.WithCertificates(*cert),
		dtls.WithSRTPProtectionProfiles(dtls.SRTP_AES128_CM_HMAC_SHA1_80),
		// Без EMS экспортёр ключей SRTP уязвим к тройному рукопожатию; WebRTC
		// требует EMS, мы тоже.
		dtls.WithExtendedMasterSecret(dtls.RequireExtendedMasterSecret),
		dtls.WithMTU(o.MTU),
		dtls.WithLoggerFactory(silentLogger()),
	}

	var conn *dtls.Conn
	var err error
	switch role {
	case Client:
		opt := make([]dtls.ClientOption, 0, len(common)+1)
		for _, c := range common {
			opt = append(opt, c)
		}
		// Сертификат сервера не проверяется — см. описание пакета.
		opt = append(opt, dtls.WithInsecureSkipVerify(true))
		conn, err = dtls.ClientWithOptions(p.DTLS, p.DTLS.RemoteAddr(), opt...)
	case Server:
		opt := make([]dtls.ServerOption, 0, len(common)+1)
		for _, c := range common {
			opt = append(opt, c)
		}
		// Сертификат клиента запрашивается (как в WebRTC), но не требуется и
		// не проверяется: клиент без сертификата тоже допустим.
		opt = append(opt, dtls.WithClientAuth(dtls.RequestClientCert))
		conn, err = dtls.ServerWithOptions(p.DTLS, p.DTLS.RemoteAddr(), opt...)
	default:
		return nil, fmt.Errorf("srtpwrap: unknown role %d", role)
	}
	if err != nil {
		return nil, fmt.Errorf("srtpwrap: dtls %s: %w", role, err)
	}

	hctx, cancel := context.WithTimeout(ctx, o.HandshakeTimeout)
	defer cancel()
	if err := conn.HandshakeContext(hctx); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("srtpwrap: handshake: %w", err)
	}

	profile, ok := conn.SelectedSRTPProtectionProfile()
	if !ok || profile != dtls.SRTP_AES128_CM_HMAC_SHA1_80 {
		_ = conn.Close()
		return nil, ErrNoSRTPProfile
	}
	state, ok := conn.ConnectionState()
	if !ok {
		_ = conn.Close()
		return nil, errors.New("srtpwrap: no connection state after handshake")
	}

	cfg := &srtp.Config{
		Profile:       srtp.ProtectionProfileAes128CmHmacSha1_80,
		LoggerFactory: silentLogger(),
		BufferFactory: func(packetio.BufferPacketType, uint32) io.ReadWriteCloser {
			b := packetio.NewBuffer()
			b.SetLimitSize(o.StreamBuffer)
			return &streamBuffer{b}
		},
		RemoteOptions: []srtp.ContextOption{srtp.SRTPReplayProtection(o.ReplayWindow)},
	}
	if err := cfg.ExtractSessionKeysFromDTLS(&state, role == Client); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("srtpwrap: export keys: %w", err)
	}

	ss, err := srtp.NewSessionSRTP(p.RTP, cfg)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("srtpwrap: srtp session: %w", err)
	}
	wr, err := ss.OpenWriteStream()
	if err != nil {
		_ = ss.Close()
		_ = conn.Close()
		return nil, fmt.Errorf("srtpwrap: write stream: %w", err)
	}

	var rnd [6]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		_ = ss.Close()
		_ = conn.Close()
		return nil, fmt.Errorf("srtpwrap: random: %w", err)
	}
	s := &Session{
		role: role, opts: o, peer: p,
		dtls: conn, srtp: ss, wr: wr,
		ssrc: binary.BigEndian.Uint32(rnd[:4]),
		seq:  binary.BigEndian.Uint16(rnd[4:]),
		t0:   time.Now(),
		done: make(chan struct{}),
	}
	go s.watchDTLS()
	return s, nil
}

// watchDTLS читает DTLS-соединение, пока оно живо: через него приходят
// close_notify и alert'ы собеседника. Данных приложения по DTLS у нас нет.
func (s *Session) watchDTLS() {
	buf := make([]byte, 2048)
	for {
		if _, err := s.dtls.Read(buf); err != nil {
			s.fail(err)
			return
		}
	}
}

// Role возвращает сторону сессии.
func (s *Session) Role() Role { return s.role }

// Peer возвращает нижележащего собеседника (адрес источника и т. п.).
func (s *Session) Peer() *demux.Peer { return s.peer }

// SSRC — идентификатор нашего исходящего потока.
func (s *Session) SSRC() uint32 { return s.ssrc }

// Done закрывается, когда сессия закончилась по любой причине.
func (s *Session) Done() <-chan struct{} { return s.done }

// Err возвращает причину завершения (nil, пока сессия жива или закрыта штатно).
func (s *Session) Err() error {
	s.errMu.Lock()
	defer s.errMu.Unlock()
	return s.err
}

func (s *Session) fail(err error) {
	s.once.Do(func() {
		s.errMu.Lock()
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, ErrClosed) {
			s.err = err
		}
		s.errMu.Unlock()
		close(s.done)
		// Порядок важен: SRTP читает p.RTP, DTLS — p.DTLS; закрываем по очереди
		// и только потом отпускаем собеседника.
		_ = s.srtp.Close()
		_ = s.dtls.Close()
		_ = s.peer.Close()
	})
}

// Close завершает сессию штатно.
func (s *Session) Close() error {
	s.fail(ErrClosed)
	return nil
}

// Send шифрует payload и отправляет его одним RTP-пакетом.
func (s *Session) Send(payload []byte) error {
	if len(payload) > s.opts.MaxPayload {
		s.TxDropped.Add(1)
		return ErrPayloadTooLarge
	}
	select {
	case <-s.done:
		return ErrClosed
	default:
	}

	s.wmu.Lock()
	h := rtp.Header{
		Version:        2,
		PayloadType:    s.opts.PayloadType,
		SequenceNumber: s.seq,
		Timestamp:      uint32(uint64(time.Since(s.t0)) * rtpClock / uint64(time.Second)),
		SSRC:           s.ssrc,
	}
	s.seq++
	n, err := s.wr.WriteRTP(&h, payload)
	s.wmu.Unlock()
	if err != nil {
		s.TxDropped.Add(1)
		return err
	}
	s.TxPackets.Add(1)
	s.TxBytes.Add(uint64(len(payload)))
	_ = n
	return nil
}

// Run принимает RTP-потоки и вызывает handle для каждого пакета. Возвращается,
// когда сессия закончилась. handle вызывается из нескольких горутин (по одной
// на SSRC) и не должен удерживать payload после возврата — буфер переиспользуется.
//
// Run обязан работать всё время жизни сессии: pion/srtp блокирует чтение сокета,
// пока кто-то не примет новый поток через AcceptStream.
func (s *Session) Run(handle func(payload []byte)) error {
	for {
		rs, _, err := s.srtp.AcceptStream()
		if err != nil {
			// Канал новых потоков закрыт — сессия закончилась.
			s.fail(err)
			<-s.done
			return s.Err()
		}
		if int(s.streams.Load()) >= s.opts.MaxStreams {
			s.DroppedStreams.Add(1)
			_ = rs.Close()
			continue
		}
		s.streams.Add(1)
		go s.readStream(rs, handle)
	}
}

func (s *Session) readStream(rs *srtp.ReadStreamSRTP, handle func([]byte)) {
	defer s.streams.Add(-1)
	defer func() { _ = rs.Close() }()
	// Паника в обработчике не должна ронять весь процесс из-за одного пакета.
	defer func() {
		if r := recover(); r != nil {
			s.RxMalformed.Add(1)
			s.fail(fmt.Errorf("srtpwrap: handler panic: %v", r))
		}
	}()

	buf := make([]byte, 2048)
	var pkt rtp.Packet
	for {
		n, err := rs.Read(buf)
		if err != nil {
			return
		}
		if err := pkt.Unmarshal(buf[:n]); err != nil {
			s.RxMalformed.Add(1)
			continue
		}
		s.RxPackets.Add(1)
		s.RxBytes.Add(uint64(len(pkt.Payload)))
		handle(pkt.Payload)
	}
}

// streamBuffer — очередь принятых пакетов потока с ограничением по размеру.
// Реализует io.ReadWriteCloser и «атрибутные» интерфейсы pion/srtp.
type streamBuffer struct{ *packetio.Buffer }

func (b *streamBuffer) Read(p []byte) (int, error) {
	n, _, err := b.Buffer.Read(p, nil)
	return n, err
}

func (b *streamBuffer) Write(p []byte) (int, error) { return b.Buffer.Write(p, nil) }

func (b *streamBuffer) ReadWithAttributes(p []byte, a packetio.Attributes) (int, packetio.Attributes, error) {
	return b.Buffer.Read(p, a)
}

func (b *streamBuffer) WriteWithAttributes(p []byte, a packetio.Attributes) (int, error) {
	return b.Buffer.Write(p, a)
}
