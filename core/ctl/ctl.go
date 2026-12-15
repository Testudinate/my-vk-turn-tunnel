// Package ctl кодирует служебные сообщения внутри SRTP-нагрузки.
//
// Служебное сообщение отличается от пакета WireGuard первым байтом 0xff:
// типы сообщений WireGuard — 1..4, поэтому старый сервер просто передаст
// такой пакет в WireGuard, а тот его отбросит.
//
// Форматы взяты из брифа проекта (docs/protocol.md, §5) и НЕ сверялись
// с эталонной реализацией: известны только «приветствие группы» и
// «выход из группы». Объявление темпа и ping/pong здесь не описаны —
// формат неизвестен, такие сообщения классифицируются как KindUnknown.
package ctl

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
)

// Marker — первый байт любого служебного сообщения.
const Marker byte = 0xff

// GroupIDLen — длина идентификатора группы (UUID сессии туннеля).
const GroupIDLen = 16

// HelloLen — длина приветствия/выхода: маркер + 3 байта тега + UUID.
const HelloLen = 4 + GroupIDLen

var (
	tagHello = [3]byte{'G', 'R', 'P'}
	tagLeave = [3]byte{'S', 'U', 'P'}
)

// ErrShort — сообщение с известным тегом короче положенного.
var ErrShort = errors.New("ctl: служебное сообщение короче 20 байт")

// GroupID — идентификатор группы соединений одного клиента.
type GroupID [GroupIDLen]byte

// NewGroupID возвращает случайный идентификатор в форме UUID v4.
func NewGroupID() (GroupID, error) {
	var g GroupID
	if _, err := rand.Read(g[:]); err != nil {
		return g, err
	}
	g[6] = g[6]&0x0f | 0x40
	g[8] = g[8]&0x3f | 0x80
	return g, nil
}

// String печатает идентификатор в текстовой форме UUID.
func (g GroupID) String() string {
	var b [36]byte
	hex.Encode(b[0:8], g[0:4])
	b[8] = '-'
	hex.Encode(b[9:13], g[4:6])
	b[13] = '-'
	hex.Encode(b[14:18], g[6:8])
	b[18] = '-'
	hex.Encode(b[19:23], g[8:10])
	b[23] = '-'
	hex.Encode(b[24:36], g[10:16])
	return string(b[:])
}

// Short возвращает первые 8 hex-символов — для логов, где полный UUID не нужен.
func (g GroupID) Short() string { return hex.EncodeToString(g[:4]) }

// Kind — класс нагрузки.
type Kind uint8

const (
	// KindData — не служебное сообщение: пакет WireGuard.
	KindData Kind = iota
	// KindGroupHello — «это соединение входит в группу UUID».
	KindGroupHello
	// KindGroupLeave — «это соединение покинуло старую группу UUID».
	KindGroupLeave
	// KindUnknown — первый байт 0xff, но тег нам неизвестен.
	KindUnknown
)

func (k Kind) String() string {
	switch k {
	case KindData:
		return "data"
	case KindGroupHello:
		return "group-hello"
	case KindGroupLeave:
		return "group-leave"
	default:
		return "unknown-control"
	}
}

// IsControl сообщает, служебная ли нагрузка (по первому байту).
func IsControl(p []byte) bool { return len(p) > 0 && p[0] == Marker }

// Parse классифицирует нагрузку. id заполняется только для Hello/Leave.
// Хвост после 20-го байта игнорируется — формат может быть расширен.
func Parse(p []byte) (Kind, GroupID, error) {
	var id GroupID
	if !IsControl(p) {
		return KindData, id, nil
	}
	if len(p) < 4 {
		return KindUnknown, id, nil
	}
	tag := [3]byte{p[1], p[2], p[3]}
	switch tag {
	case tagHello:
		if len(p) < HelloLen {
			return KindUnknown, id, ErrShort
		}
		copy(id[:], p[4:HelloLen])
		return KindGroupHello, id, nil
	case tagLeave:
		if len(p) < HelloLen {
			return KindUnknown, id, ErrShort
		}
		copy(id[:], p[4:HelloLen])
		return KindGroupLeave, id, nil
	}
	return KindUnknown, id, nil
}

// AppendHello дописывает в dst приветствие группы.
func AppendHello(dst []byte, id GroupID) []byte {
	dst = append(dst, Marker, tagHello[0], tagHello[1], tagHello[2])
	return append(dst, id[:]...)
}

// AppendLeave дописывает в dst сообщение «покинул старую группу».
func AppendLeave(dst []byte, old GroupID) []byte {
	dst = append(dst, Marker, tagLeave[0], tagLeave[1], tagLeave[2])
	return append(dst, old[:]...)
}
