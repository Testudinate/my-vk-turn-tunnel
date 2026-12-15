package importlink

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func key32() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

func sample() *Link {
	l := New()
	l.SetString(KeyPrivateKey, key32())
	l.SetString(KeyPeerPublicKey, key32())
	l.SetString(KeyPresharedKey, key32())
	l.SetString(KeyTunnelAddress, "10.80.0.2/32")
	l.SetStringList(KeyDNSServers, []string{"1.1.1.1", "9.9.9.9"})
	l.SetString(KeyPeerAddress, "203.0.113.7:56010")
	l.SetString(KeyVKLink, "https://vk.com/call/join/SECRETCODE123")
	l.SetInt(KeyNumConnections, 8)
	l.SetString(KeyServerName, "my-vps")
	l.SetBool(KeyUseDTLS, true)
	l.SetBool(KeyUseSRTP, true)
	l.SetBool(KeyUseUDP, true)
	l.SetBool(KeyUseWrap, false)
	return l
}

func TestRoundTrip(t *testing.T) {
	l := sample()
	s, err := l.Encode("")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(s, "vkturnproxy://import?data=") {
		t.Fatalf("префикс ссылки: %.40s", s)
	}
	if strings.ContainsAny(s[len("vkturnproxy://import?data="):], "=+/ ") {
		t.Fatal("в data есть паддинг или символы стандартного алфавита")
	}
	got, err := Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	for _, k := range []string{KeyPrivateKey, KeyPeerAddress, KeyVKLink, KeyServerName} {
		a, _ := l.String(k)
		b, _ := got.String(k)
		if a != b {
			t.Errorf("%s: %q != %q", k, a, b)
		}
	}
	if n, _ := got.Int(KeyNumConnections); n != 8 {
		t.Errorf("numConnections = %d", n)
	}
	if v, ok := got.Bool(KeyUseSRTP); !ok || !v {
		t.Errorf("useSrtp = %v %v", v, ok)
	}
	if got.List(KeyDNSServers)[1] != "9.9.9.9" {
		t.Errorf("dns = %v", got.List(KeyDNSServers))
	}
}

func TestParseTolerance(t *testing.T) {
	l := sample()
	raw, _ := json.Marshal(l)
	for name, in := range map[string]string{
		"голое data":        base64.RawURLEncoding.EncodeToString(raw),
		"с паддингом":       base64.URLEncoding.EncodeToString(raw),
		"стандартный":       base64.StdEncoding.EncodeToString(raw),
		"схема myvkturn":    "myvkturn://import?data=" + base64.RawURLEncoding.EncodeToString(raw),
		"регистр и пробелы": "  VKTurnProxy://IMPORT?data=" + base64.RawURLEncoding.EncodeToString(raw) + "\n",
	} {
		got, err := Parse(in)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if s, _ := got.String(KeyPeerAddress); s != "203.0.113.7:56010" {
			t.Errorf("%s: peerAddress = %q", name, s)
		}
	}
}

func TestParseRejects(t *testing.T) {
	ok, _ := json.Marshal(sample())
	b64 := base64.RawURLEncoding.EncodeToString(ok)
	for name, in := range map[string]string{
		"чужая схема":    "https://import?data=" + b64,
		"чужой хост":     "vkturnproxy://other?data=" + b64,
		"нет data":       "vkturnproxy://import",
		"не base64":      "vkturnproxy://import?data=!!!",
		"не json":        "vkturnproxy://import?data=" + base64.RawURLEncoding.EncodeToString([]byte("hello")),
		"другой type":    "vkturnproxy://import?data=" + base64.RawURLEncoding.EncodeToString([]byte(`{"type":"other","version":1,"settings":{}}`)),
		"слишком длинно": strings.Repeat("A", maxEncoded+1),
		"пусто":          "",
	} {
		if _, err := Parse(in); err == nil {
			t.Errorf("%s: Parse принял", name)
		}
	}
}

// Сеттеры сохраняют типы шаблона — это единственный способ не сломать импорт
// в приложении, формат которого мы знаем только по именам полей.
func TestSettersPreserveTemplateTypes(t *testing.T) {
	tpl := `{"type":"connection","version":1,"settings":{
		"numConnections":"4","useDTLS":1,"useSrtp":"false","useUDP":false,"dnsServers":"1.1.1.1,8.8.8.8","serverName":"x"}}`
	l, err := Parse(base64.RawURLEncoding.EncodeToString([]byte(tpl)))
	if err != nil {
		t.Fatal(err)
	}
	l.SetInt(KeyNumConnections, 12)
	l.SetBool(KeyUseDTLS, true)
	l.SetBool(KeyUseSRTP, true)
	l.SetBool(KeyUseUDP, true)
	l.SetStringList(KeyDNSServers, []string{"9.9.9.9", "1.0.0.1"})

	want := map[string]string{
		KeyNumConnections: `"12"`,
		KeyUseDTLS:        `1`,
		KeyUseSRTP:        `"true"`,
		KeyUseUDP:         `true`,
		KeyDNSServers:     `"9.9.9.9,1.0.0.1"`,
	}
	for k, w := range want {
		if got := string(l.Settings[k]); got != w {
			t.Errorf("%s: %s, ожидалось %s", k, got, w)
		}
	}
	// Поля вне шаблона получают наши типы.
	l.SetInt(KeyUseWrapA, 0)
	if string(l.Settings[KeyUseWrapA]) != "0" {
		t.Errorf("новое числовое поле: %s", l.Settings[KeyUseWrapA])
	}
}

func TestRedactedHidesSecrets(t *testing.T) {
	l := sample()
	l.SetString(KeyWrapKeyHex, "deadbeefcafebabe")
	secrets := []string{}
	for _, k := range SecretKeys {
		s, _ := l.String(k)
		secrets = append(secrets, s)
	}
	j, err := l.Redacted().JSON()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range secrets {
		if s != "" && strings.Contains(string(j), s) {
			t.Errorf("секрет %.8s… просочился в Redacted", s)
		}
	}
	if !strings.Contains(string(j), "[скрыто:") {
		t.Error("нет метки маскировки")
	}
	// Оригинал не изменился.
	if s, _ := l.String(KeyPrivateKey); !ValidWGKey(s) {
		t.Error("Redacted испортил исходную ссылку")
	}
	// Несекретное остаётся видимым.
	if !strings.Contains(string(j), "203.0.113.7:56010") {
		t.Error("peerAddress пропал из вывода")
	}
}

func TestValidate(t *testing.T) {
	if err := sample().Validate(); err != nil {
		t.Fatalf("корректная ссылка не прошла: %v", err)
	}
	cases := map[string]func(*Link){
		"короткий ключ":      func(l *Link) { l.SetString(KeyPrivateKey, "AAAA") },
		"нет peer-ключа":     func(l *Link) { delete(l.Settings, KeyPeerPublicKey) },
		"плохой PSK":         func(l *Link) { l.SetString(KeyPresharedKey, "not-a-key") },
		"адрес без порта":    func(l *Link) { l.SetString(KeyPeerAddress, "example.com") },
		"порт вне диапазона": func(l *Link) { l.SetString(KeyPeerAddress, "example.com:70000") },
		"нет адреса туннеля": func(l *Link) { l.SetString(KeyTunnelAddress, "") },
		"слишком много соед": func(l *Link) { l.SetInt(KeyNumConnections, 65) },
		"версия из будущего": func(l *Link) { l.Version = 99 },
	}
	for name, mut := range cases {
		l := sample()
		mut(l)
		if err := l.Validate(); err == nil {
			t.Errorf("%s: Validate принял", name)
		}
	}
	// Пустой PSK допустим.
	l := sample()
	l.SetString(KeyPresharedKey, "")
	if err := l.Validate(); err != nil {
		t.Errorf("пустой PSK: %v", err)
	}
}

func TestEncodeRejectsBadScheme(t *testing.T) {
	for _, s := range []string{"a:b", "a/b", "a b", "a?b"} {
		if _, err := sample().Encode(s); err == nil {
			t.Errorf("схема %q принята", s)
		}
	}
}
