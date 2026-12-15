// Package importlink кодирует и разбирает ссылку импорта подключения:
//
//	vkturnproxy://import?data=<base64url без паддинга>
//
// Внутри — JSON {"type":"connection","version":1,"settings":{...}}.
//
// Ссылка содержит приватный ключ WireGuard, поэтому обращаться с ней надо как
// с паролем: в журналы и отчёты она попадает только через Redacted.
//
// Типы полей эталонного формата нам неизвестны (в брифе перечислены лишь
// имена), поэтому настройки хранятся «как есть» (json.RawMessage), а сеттеры
// сохраняют тип значения, найденный в шаблоне — настоящей ссылке из эталонного
// приложения. Без шаблона используются типы, которые выбрали мы (см. Set*).
package importlink

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// Формат ссылки.
const (
	DefaultScheme  = "vkturnproxy"
	importHost     = "import"
	TypeConnection = "connection"
	CurrentVersion = 1

	// maxEncoded — потолок длины данных; настоящая ссылка — сотни байт.
	maxEncoded = 64 << 10
)

// Имена полей settings (из брифа).
const (
	KeyPrivateKey     = "privateKey"
	KeyPeerPublicKey  = "peerPublicKey"
	KeyPresharedKey   = "presharedKey"
	KeyTunnelAddress  = "tunnelAddress"
	KeyDNSServers     = "dnsServers"
	KeyPeerAddress    = "peerAddress"
	KeyVKLink         = "vkLink"
	KeyNumConnections = "numConnections"
	KeyServerName     = "serverName"
	KeyUseDTLS        = "useDTLS"
	KeyUseSRTP        = "useSrtp"
	KeyUseUDP         = "useUDP"
	KeyUseWrap        = "useWrap"
	KeyUseWrapA       = "useWrapA"
	KeyUseWrapS       = "useWrapS"
	KeyWrapKeyHex     = "wrapKeyHex"
)

// SecretKeys — поля, которые нельзя показывать: ключи и ссылка на звонок
// (по ней любой войдёт в комнату).
var SecretKeys = []string{KeyPrivateKey, KeyPresharedKey, KeyWrapKeyHex, KeyVKLink}

// Ошибки разбора.
var (
	ErrBadScheme = errors.New("importlink: ожидалась ссылка вида vkturnproxy://import?data=…")
	ErrNoData    = errors.New("importlink: в ссылке нет параметра data")
	ErrTooLong   = errors.New("importlink: данные слишком длинные")
	ErrBadType   = errors.New("importlink: type должен быть \"connection\"")
)

// Link — разобранная ссылка.
type Link struct {
	Type     string                     `json:"type"`
	Version  int                        `json:"version"`
	Settings map[string]json.RawMessage `json:"settings"`
}

// New возвращает пустую ссылку текущей версии.
func New() *Link {
	return &Link{Type: TypeConnection, Version: CurrentVersion, Settings: map[string]json.RawMessage{}}
}

// Parse принимает полную ссылку (схема vkturnproxy или myvkturn) либо только
// значение data. Допускает паддинг и стандартный алфавит base64.
func Parse(s string) (*Link, error) {
	s = strings.TrimSpace(s)
	data := s
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrBadScheme, err)
		}
		switch strings.ToLower(u.Scheme) {
		case DefaultScheme, "myvkturn":
		default:
			return nil, ErrBadScheme
		}
		if !strings.EqualFold(u.Host, importHost) {
			return nil, ErrBadScheme
		}
		data = u.Query().Get("data")
		if data == "" {
			return nil, ErrNoData
		}
	}
	if len(data) > maxEncoded {
		return nil, ErrTooLong
	}
	raw, err := decodeB64(data)
	if err != nil {
		return nil, fmt.Errorf("importlink: base64: %w", err)
	}
	var l Link
	if err := json.Unmarshal(raw, &l); err != nil {
		return nil, fmt.Errorf("importlink: json: %w", err)
	}
	if l.Type != TypeConnection {
		return nil, ErrBadType
	}
	if l.Settings == nil {
		l.Settings = map[string]json.RawMessage{}
	}
	return &l, nil
}

func decodeB64(s string) ([]byte, error) {
	s = strings.TrimRight(s, "=")
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawStdEncoding.DecodeString(s)
}

// Encode собирает ссылку со схемой scheme (пусто — vkturnproxy).
func (l *Link) Encode(scheme string) (string, error) {
	if scheme == "" {
		scheme = DefaultScheme
	}
	if strings.ContainsAny(scheme, ":/?# ") {
		return "", fmt.Errorf("importlink: недопустимая схема %q", scheme)
	}
	raw, err := json.Marshal(l)
	if err != nil {
		return "", err
	}
	data := base64.RawURLEncoding.EncodeToString(raw)
	if len(data) > maxEncoded {
		return "", ErrTooLong
	}
	return scheme + "://" + importHost + "?data=" + data, nil
}

// JSON возвращает читаемый JSON ссылки.
func (l *Link) JSON() ([]byte, error) { return json.MarshalIndent(l, "", "  ") }

// ---------- чтение (терпимо к типам) ----------

// String возвращает значение как строку: строка — как есть, число и bool — их
// текст, массив строк — через запятую.
func (l *Link) String(key string) (string, bool) {
	raw, ok := l.Settings[key]
	if !ok {
		return "", false
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		return "", false
	}
	switch raw[0] {
	case '"':
		var s string
		if json.Unmarshal(raw, &s) != nil {
			return "", false
		}
		return s, true
	case '[':
		var list []string
		if json.Unmarshal(raw, &list) != nil {
			return "", false
		}
		return strings.Join(list, ","), true
	default:
		return string(raw), true // число или true/false
	}
}

// List возвращает значение как список: массив — как есть, строка — по запятым.
func (l *Link) List(key string) []string {
	raw := bytes.TrimSpace(l.Settings[key])
	if len(raw) > 0 && raw[0] == '[' {
		var list []string
		if json.Unmarshal(raw, &list) == nil {
			return list
		}
	}
	s, ok := l.String(key)
	if !ok || strings.TrimSpace(s) == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// Int возвращает значение как целое: число или строка с числом.
func (l *Link) Int(key string) (int, bool) {
	s, ok := l.String(key)
	if !ok {
		return 0, false
	}
	n, err := strconv.Atoi(strings.TrimSpace(s))
	return n, err == nil
}

// Bool возвращает значение как логическое: bool, 0/1 или строка true/false.
func (l *Link) Bool(key string) (bool, bool) {
	s, ok := l.String(key)
	if !ok {
		return false, false
	}
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "true", "1", "yes":
		return true, true
	case "false", "0", "no":
		return false, true
	}
	return false, false
}

// ---------- запись (тип берётся из шаблона) ----------

func (l *Link) kind(key string) byte {
	raw := bytes.TrimSpace(l.Settings[key])
	if len(raw) == 0 {
		return 0
	}
	switch raw[0] {
	case '"', '[', 't', 'f':
		return raw[0]
	case 'n': // null
		return 0
	default:
		return '0' // число
	}
}

func (l *Link) put(key string, v any) {
	b, err := json.Marshal(v)
	if err != nil { // строки, числа и bool не ошибаются
		panic(err)
	}
	if l.Settings == nil {
		l.Settings = map[string]json.RawMessage{}
	}
	l.Settings[key] = b
}

// SetString записывает строку.
func (l *Link) SetString(key, v string) { l.put(key, v) }

// SetInt записывает целое: числом, а если в шаблоне там строка — строкой.
func (l *Link) SetInt(key string, v int) {
	if l.kind(key) == '"' {
		l.put(key, strconv.Itoa(v))
		return
	}
	l.put(key, v)
}

// SetBool записывает bool; в шаблоне число даёт 0/1, строка — "true"/"false".
func (l *Link) SetBool(key string, v bool) {
	switch l.kind(key) {
	case '0':
		n := 0
		if v {
			n = 1
		}
		l.put(key, n)
	case '"':
		l.put(key, strconv.FormatBool(v))
	default:
		l.put(key, v)
	}
}

// SetStringList записывает список: массивом (по умолчанию) или, если в шаблоне
// там строка, строкой через запятую.
func (l *Link) SetStringList(key string, v []string) {
	if v == nil {
		v = []string{}
	}
	if l.kind(key) == '"' {
		l.put(key, strings.Join(v, ","))
		return
	}
	l.put(key, v)
}

// ---------- маскировка ----------

// Redacted возвращает копию, где секретные поля заменены меткой с длиной
// значения. Только ею можно пользоваться при выводе в журналы и отчёты.
func (l *Link) Redacted() *Link {
	c := &Link{Type: l.Type, Version: l.Version, Settings: make(map[string]json.RawMessage, len(l.Settings))}
	for k, v := range l.Settings {
		c.Settings[k] = v
	}
	for _, k := range SecretKeys {
		if raw, ok := l.Settings[k]; ok {
			n := 0
			if s, ok := l.String(k); ok {
				n = len(s)
			} else if len(bytes.TrimSpace(raw)) > 0 {
				n = len(raw)
			}
			c.put(k, fmt.Sprintf("[скрыто:%d]", n))
		}
	}
	return c
}

// ---------- проверка (для нашего формата) ----------

// ValidWGKey сообщает, что s — ключ WireGuard: base64 от 32 байт.
func ValidWGKey(s string) bool {
	b, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(b) == 32
}

// Validate проверяет структуру для нашего приложения; все найденные проблемы
// возвращаются вместе.
func (l *Link) Validate() error {
	var errs []error
	if l.Type != TypeConnection {
		errs = append(errs, ErrBadType)
	}
	if l.Version < 1 || l.Version > CurrentVersion {
		errs = append(errs, fmt.Errorf("version %d не поддерживается (ожидалась 1..%d)", l.Version, CurrentVersion))
	}
	for _, k := range []string{KeyPrivateKey, KeyPeerPublicKey} {
		if s, _ := l.String(k); !ValidWGKey(s) {
			errs = append(errs, fmt.Errorf("%s: нужен ключ WireGuard (base64, 32 байта)", k))
		}
	}
	if s, ok := l.String(KeyPresharedKey); ok && s != "" && !ValidWGKey(s) {
		errs = append(errs, fmt.Errorf("%s: нужен ключ WireGuard (base64, 32 байта) или пусто", KeyPresharedKey))
	}
	if s, _ := l.String(KeyPeerAddress); !validHostPort(s) {
		errs = append(errs, fmt.Errorf("%s: нужен адрес вида host:port", KeyPeerAddress))
	}
	if s, _ := l.String(KeyTunnelAddress); s == "" {
		errs = append(errs, fmt.Errorf("%s: не задан", KeyTunnelAddress))
	}
	if n, ok := l.Int(KeyNumConnections); ok && (n < 1 || n > 64) {
		errs = append(errs, fmt.Errorf("%s: %d вне диапазона 1..64", KeyNumConnections, n))
	}
	return errors.Join(errs...)
}

func validHostPort(s string) bool {
	h, p, err := net.SplitHostPort(s)
	if err != nil || h == "" {
		return false
	}
	n, err := strconv.Atoi(p)
	return err == nil && n >= 1 && n <= 65535
}
