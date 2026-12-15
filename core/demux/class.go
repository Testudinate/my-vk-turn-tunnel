// Package demux разбирает поток датаграмм на DTLS и (S)RTP по первому байту
// (RFC 7983, §7) и отдаёт каждому протоколу своё виртуальное соединение.
//
// Сервер держит ОДИН UDP-сокет на всех клиентов и различает сессии по адресу
// источника (для клиентов за TURN-релеем — это relayed-адрес релея).
// Клиент читает собственный PacketConn (например, relayed-соединение TURN)
// и делает то же самое для единственного собеседника.
package demux

// Class — тип датаграммы по первому байту (RFC 7983, §7).
type Class uint8

const (
	// ClassOther — всё, что не относится к DTLS и RTP/RTCP; отбрасывается.
	ClassOther Class = iota
	// ClassSTUN — 0..3.
	ClassSTUN
	// ClassZRTP — 16..19.
	ClassZRTP
	// ClassDTLS — 20..63.
	ClassDTLS
	// ClassTURNChannel — 64..79 (ChannelData; сюда в норме не попадает).
	ClassTURNChannel
	// ClassRTP — 128..191 (RTP и RTCP).
	ClassRTP
)

func (c Class) String() string {
	switch c {
	case ClassSTUN:
		return "stun"
	case ClassZRTP:
		return "zrtp"
	case ClassDTLS:
		return "dtls"
	case ClassTURNChannel:
		return "turn-channel"
	case ClassRTP:
		return "rtp"
	default:
		return "other"
	}
}

// Classify определяет класс датаграммы по её первому байту.
func Classify(first byte) Class {
	switch {
	case first <= 3:
		return ClassSTUN
	case first >= 16 && first <= 19:
		return ClassZRTP
	case first >= 20 && first <= 63:
		return ClassDTLS
	case first >= 64 && first <= 79:
		return ClassTURNChannel
	case first >= 128 && first <= 191:
		return ClassRTP
	}
	return ClassOther
}

// LooksLikeClientHello — дешёвая структурная проверка: запись DTLS типа
// handshake (22), версия 1.0/1.2 (0xfeff/0xfefd), эпоха 0, внутри — ClientHello (1).
//
// Сервер создаёт состояние под нового собеседника только после такой проверки:
// случайный мусор с первым байтом 20..63 не должен занимать слоты сессий.
// Это не защита от целенаправленной подделки, а отсев шума.
func LooksLikeClientHello(p []byte) bool {
	if len(p) < 14 {
		return false
	}
	return p[0] == 22 && p[1] == 0xfe && (p[2] == 0xff || p[2] == 0xfd) &&
		p[3] == 0 && p[4] == 0 && p[13] == 1
}
