package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Testudinate/my-vk-turn-tunnel/core/importlink"
)

func b64(t *testing.T, h string) string {
	t.Helper()
	b, err := hex.DecodeString(h)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// RFC 7748, §6.1: вектор X25519 (Alice).
func TestPubFromPrivRFC7748(t *testing.T) {
	priv := b64(t, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	want := b64(t, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
	got, err := pubFromPriv(priv)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("публичный ключ %s, ожидался %s", got, want)
	}
}

func TestNewKeyPairIsClampedAndConsistent(t *testing.T) {
	for i := 0; i < 50; i++ {
		priv, pub, err := newKeyPair(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := base64.StdEncoding.DecodeString(priv)
		if raw[0]&7 != 0 || raw[31]&128 != 0 || raw[31]&64 == 0 {
			t.Fatalf("приватный ключ не зажат: % x", raw[:1])
		}
		if back, _ := pubFromPriv(priv); back != pub {
			t.Fatalf("публичный ключ не сходится")
		}
	}
}

type result struct {
	code        int
	stdout, err string
}

func runMk(t *testing.T, env map[string]string, stdin string, args ...string) result {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, strings.NewReader(stdin), &out, &errb,
		func(k string) string { return env[k] }, rand.Reader)
	return result{code, out.String(), errb.String()}
}

func serverPub(t *testing.T) string {
	t.Helper()
	_, pub, err := newKeyPair(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func extractLink(t *testing.T, stdout string) string {
	t.Helper()
	for _, ln := range strings.Split(stdout, "\n") {
		if strings.HasPrefix(ln, "vkturnproxy://") || strings.HasPrefix(ln, "myvkturn://") {
			return ln
		}
	}
	t.Fatalf("в выводе нет ссылки:\n%s", stdout)
	return ""
}

func TestGenProducesConsistentPeerAndLink(t *testing.T) {
	sp := serverPub(t)
	r := runMk(t, map[string]string{"VKTURN_VK_LINK": "https://vk.com/call/join/CODE"}, "",
		"gen", "--server-pub", sp, "--peer", "203.0.113.7:56010", "--connections", "6")
	if r.code != 0 {
		t.Fatalf("код %d: %s", r.code, r.err)
	}
	link, err := importlink.Parse(extractLink(t, r.stdout))
	if err != nil {
		t.Fatal(err)
	}
	if err := link.Validate(); err != nil {
		t.Fatal(err)
	}
	priv, _ := link.String(importlink.KeyPrivateKey)
	pub, _ := pubFromPriv(priv)
	psk, _ := link.String(importlink.KeyPresharedKey)
	// Блок для сервера должен содержать именно публичный ключ этого клиента и тот же PSK.
	for _, want := range []string{"PublicKey = " + pub, "PresharedKey = " + psk, "AllowedIPs = 10.80.0.2/32"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("в блоке [Peer] нет %q", want)
		}
	}
	if s, _ := link.String(importlink.KeyVKLink); s != "https://vk.com/call/join/CODE" {
		t.Errorf("vkLink из окружения не попал в ссылку: %q", s)
	}
	if n, _ := link.Int(importlink.KeyNumConnections); n != 6 {
		t.Errorf("numConnections = %d", n)
	}
	if !strings.Contains(r.err, "приватный ключ") {
		t.Error("нет предупреждения о секретах в stderr")
	}
}

func TestGenRefusesBadInput(t *testing.T) {
	sp := serverPub(t)
	for name, args := range map[string][]string{
		"нет server-pub":     {"gen", "--peer", "h:1"},
		"плохой server-pub":  {"gen", "--server-pub", "xx", "--peer", "h:1"},
		"peer без порта":     {"gen", "--server-pub", sp, "--peer", "host"},
		"порт вне диапазона": {"gen", "--server-pub", sp, "--peer", "h:99999"},
		"плохой address":     {"gen", "--server-pub", sp, "--peer", "h:1", "--address", "10.0.0.2"},
		"плохой dns":         {"gen", "--server-pub", sp, "--peer", "h:1", "--dns", "not-ip"},
		"соединений 0":       {"gen", "--server-pub", sp, "--peer", "h:1", "--connections", "0"},
	} {
		if r := runMk(t, nil, "", args...); r.code == 0 {
			t.Errorf("%s: принято", name)
		}
	}
}

// Шаблон «из эталонного приложения» с числом в строке и dns строкой: типы сохраняются.
func TestGenWithTemplatePreservesTypes(t *testing.T) {
	tpl := `{"type":"connection","version":1,"settings":{"numConnections":"4","dnsServers":"1.1.1.1","useSrtp":"false"}}`
	tplLink := "vkturnproxy://import?data=" + base64.RawURLEncoding.EncodeToString([]byte(tpl))
	r := runMk(t, nil, "", "gen", "--server-pub", serverPub(t), "--peer", "h.example:56010",
		"--connections", "9", "--dns", "9.9.9.9,8.8.8.8", "--template", tplLink)
	if r.code != 0 {
		t.Fatalf("код %d: %s", r.code, r.err)
	}
	link, err := importlink.Parse(extractLink(t, r.stdout))
	if err != nil {
		t.Fatal(err)
	}
	if got := string(link.Settings[importlink.KeyNumConnections]); got != `"9"` {
		t.Errorf("numConnections: %s", got)
	}
	if got := string(link.Settings[importlink.KeyDNSServers]); got != `"9.9.9.9,8.8.8.8"` {
		t.Errorf("dnsServers: %s", got)
	}
	if got := string(link.Settings[importlink.KeyUseSRTP]); got != `"true"` {
		t.Errorf("useSrtp: %s", got)
	}
}

func TestGenOutWritesPrivateFilesAndRefusesOverwrite(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "conn")
	sp := serverPub(t)
	r := runMk(t, nil, "", "gen", "--server-pub", sp, "--peer", "h:1", "--out", dir)
	if r.code != 0 {
		t.Fatalf("код %d: %s", r.code, r.err)
	}
	for _, f := range []string{"peer.conf", "client.link"} {
		st, err := os.Stat(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Errorf("%s: права %v", f, st.Mode().Perm())
		}
	}
	linkFile, _ := os.ReadFile(filepath.Join(dir, "client.link"))
	link, err := importlink.Parse(string(linkFile))
	if err != nil {
		t.Fatal(err)
	}
	priv, _ := link.String(importlink.KeyPrivateKey)
	if strings.Contains(r.stdout, priv) {
		t.Error("приватный ключ напечатан в stdout при --out")
	}
	if r2 := runMk(t, nil, "", "gen", "--server-pub", sp, "--peer", "h:1", "--out", dir); r2.code == 0 {
		t.Error("повторный запуск перезаписал файлы без --force")
	}
	if r3 := runMk(t, nil, "", "gen", "--server-pub", sp, "--peer", "h:1", "--out", dir, "--force"); r3.code != 0 {
		t.Errorf("--force не сработал: %s", r3.err)
	}
}

func TestDecodeRedactsByDefault(t *testing.T) {
	sp := serverPub(t)
	g := runMk(t, map[string]string{"VKTURN_VK_LINK": "https://vk.com/call/join/TOPSECRET"}, "",
		"gen", "--server-pub", sp, "--peer", "h:1")
	link := extractLink(t, g.stdout)
	full, _ := importlink.Parse(link)
	priv, _ := full.String(importlink.KeyPrivateKey)

	r := runMk(t, nil, "", "decode", link)
	if r.code != 0 {
		t.Fatalf("код %d: %s", r.code, r.err)
	}
	if strings.Contains(r.stdout, priv) || strings.Contains(r.stdout, "TOPSECRET") {
		t.Fatal("decode показал секреты без --reveal")
	}
	r = runMk(t, nil, "", "decode", "--reveal", link)
	if !strings.Contains(r.stdout, priv) || !strings.Contains(r.stdout, "TOPSECRET") {
		t.Fatal("decode --reveal не показал секреты")
	}
	r = runMk(t, nil, link+"\n", "decode", "-")
	if r.code != 0 {
		t.Fatalf("decode - : %s", r.err)
	}
	if r := runMk(t, nil, "", "decode", "garbage"); r.code == 0 {
		t.Error("decode принял мусор")
	}
}

func TestPubkeyCommand(t *testing.T) {
	priv := b64(t, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	r := runMk(t, nil, priv+"\n", "pubkey")
	want := b64(t, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
	if r.code != 0 || strings.TrimSpace(r.stdout) != want {
		t.Fatalf("pubkey: код %d, вывод %q", r.code, r.stdout)
	}
	if r := runMk(t, nil, "not-a-key\n", "pubkey"); r.code == 0 {
		t.Error("pubkey принял мусор")
	}
}

func TestUsage(t *testing.T) {
	if r := runMk(t, nil, ""); r.code != 2 {
		t.Errorf("без аргументов код %d", r.code)
	}
	if r := runMk(t, nil, "", "bogus"); r.code != 2 {
		t.Errorf("неизвестная команда: код %d", r.code)
	}
}
