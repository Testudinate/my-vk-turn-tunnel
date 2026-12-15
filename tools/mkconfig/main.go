// Команда mkconfig готовит подключение клиента: генерирует ключи WireGuard,
// печатает блок [Peer] для сервера и ссылку импорта vkturnproxy://import?data=…
//
// Ссылка содержит приватный ключ: по умолчанию всё идёт в stdout (удобно
// перенаправить в файл самому), с --out — в файлы с правами 0600, которые
// не перезаписываются. Ссылку на звонок VK лучше передавать через переменную
// окружения VKTURN_VK_LINK, а не флагом: флаги остаются в истории оболочки.
package main

import (
	"bufio"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Testudinate/my-vk-turn-tunnel/core/importlink"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, os.Getenv, rand.Reader))
}

const usage = `mkconfig — подготовка подключения клиента

  mkconfig gen    --server-pub КЛЮЧ --peer HOST:PORT [опции]   создать ключи, блок [Peer] и ссылку
  mkconfig decode [--reveal] ССЫЛКА|-                          показать содержимое ссылки (секреты скрыты)
  mkconfig pubkey                                              публичный ключ по приватному из stdin

Опции gen: --address --dns --connections --server-name --vk-link --scheme
           --template --allowed-ips --out --force
`

func run(args []string, stdin io.Reader, stdout, stderr io.Writer, getenv func(string) string, rnd io.Reader) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "gen":
		return cmdGen(args[1:], stdin, stdout, stderr, getenv, rnd)
	case "decode":
		return cmdDecode(args[1:], stdin, stdout, stderr)
	case "pubkey":
		return cmdPubkey(stdin, stdout, stderr)
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	}
	fmt.Fprintf(stderr, "неизвестная команда %q\n\n%s", args[0], usage)
	return 2
}

// ---------- ключи WireGuard ----------

// newKeyPair создаёт пару X25519 в формате WireGuard (приватный ключ зажат).
func newKeyPair(r io.Reader) (priv, pub string, err error) {
	var k [32]byte
	if _, err := io.ReadFull(r, k[:]); err != nil {
		return "", "", err
	}
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
	p, err := ecdh.X25519().NewPrivateKey(k[:])
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(k[:]), base64.StdEncoding.EncodeToString(p.PublicKey().Bytes()), nil
}

// pubFromPriv — публичный ключ по приватному (как `wg pubkey`).
func pubFromPriv(priv string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(priv))
	if err != nil || len(b) != 32 {
		return "", errors.New("приватный ключ: нужен base64 от 32 байт")
	}
	p, err := ecdh.X25519().NewPrivateKey(b)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(p.PublicKey().Bytes()), nil
}

func newPSK(r io.Reader) (string, error) {
	var k [32]byte
	if _, err := io.ReadFull(r, k[:]); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(k[:]), nil
}

// ---------- gen ----------

func cmdGen(args []string, stdin io.Reader, stdout, stderr io.Writer, getenv func(string) string, rnd io.Reader) int {
	fs := flag.NewFlagSet("gen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	serverPub := fs.String("server-pub", "", "публичный ключ WireGuard-интерфейса сервера (base64)")
	peer := fs.String("peer", "", "адрес vkturn-server для клиента, host:port")
	address := fs.String("address", "10.80.0.2/32", "адрес клиента в туннеле")
	allowed := fs.String("allowed-ips", "", "AllowedIPs для блока [Peer] (по умолчанию — --address)")
	dns := fs.String("dns", "1.1.1.1,9.9.9.9", "DNS-серверы клиента через запятую")
	conns := fs.Int("connections", 4, "число параллельных соединений (1..64)")
	name := fs.String("server-name", "vkturn", "название подключения в приложении")
	vk := fs.String("vk-link", "", "ссылка на звонок VK (секрет; лучше через VKTURN_VK_LINK)")
	scheme := fs.String("scheme", importlink.DefaultScheme, "схема ссылки: vkturnproxy или myvkturn")
	tpl := fs.String("template", "", "настоящая ссылка, типы полей которой надо сохранить ('-' — из stdin)")
	out := fs.String("out", "", "каталог для файлов client.link и peer.conf (права 0600)")
	force := fs.Bool("force", false, "перезаписывать файлы в --out")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "ошибка: "+format+"\n", a...)
		return 2
	}
	if !importlink.ValidWGKey(*serverPub) {
		return fail("--server-pub: нужен ключ WireGuard (base64, 32 байта)")
	}
	if h, p, err := net.SplitHostPort(*peer); err != nil || h == "" {
		return fail("--peer: нужен адрес вида host:port")
	} else if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
		return fail("--peer: порт вне диапазона 1..65535")
	}
	if _, err := netip.ParsePrefix(*address); err != nil {
		return fail("--address: нужен префикс вида 10.80.0.2/32")
	}
	if *allowed == "" {
		*allowed = *address
	}
	var dnsList []string
	for _, d := range strings.Split(*dns, ",") {
		if d = strings.TrimSpace(d); d == "" {
			continue
		}
		if _, err := netip.ParseAddr(d); err != nil {
			return fail("--dns: %q не IP-адрес", d)
		}
		dnsList = append(dnsList, d)
	}
	if *conns < 1 || *conns > 64 {
		return fail("--connections: нужно 1..64")
	}
	if *vk == "" {
		*vk = getenv("VKTURN_VK_LINK")
	}

	link := importlink.New()
	if *tpl != "" {
		src := *tpl
		if src == "-" {
			b, err := bufio.NewReader(io.LimitReader(stdin, 1<<20)).ReadString('\n')
			if err != nil && err != io.EOF {
				return fail("--template: %v", err)
			}
			src = b
		}
		l, err := importlink.Parse(src)
		if err != nil {
			return fail("--template: %v", err)
		}
		link = l
	}

	priv, pub, err := newKeyPair(rnd)
	if err != nil {
		return fail("ключи: %v", err)
	}
	psk, err := newPSK(rnd)
	if err != nil {
		return fail("ключи: %v", err)
	}

	link.SetString(importlink.KeyPrivateKey, priv)
	link.SetString(importlink.KeyPeerPublicKey, *serverPub)
	link.SetString(importlink.KeyPresharedKey, psk)
	link.SetString(importlink.KeyTunnelAddress, *address)
	link.SetStringList(importlink.KeyDNSServers, dnsList)
	link.SetString(importlink.KeyPeerAddress, *peer)
	link.SetString(importlink.KeyVKLink, *vk)
	link.SetInt(importlink.KeyNumConnections, *conns)
	link.SetString(importlink.KeyServerName, *name)
	link.SetBool(importlink.KeyUseDTLS, true)
	link.SetBool(importlink.KeyUseSRTP, true)
	link.SetBool(importlink.KeyUseUDP, true)
	link.SetBool(importlink.KeyUseWrap, false)
	link.SetBool(importlink.KeyUseWrapA, false)
	link.SetBool(importlink.KeyUseWrapS, false)
	if *tpl == "" {
		// Нашему формату проверка применима целиком; чужой шаблон проверять нечем.
		if err := link.Validate(); err != nil {
			return fail("получилась некорректная ссылка:\n%v", err)
		}
	}
	enc, err := link.Encode(*scheme)
	if err != nil {
		return fail("%v", err)
	}

	peerBlock := fmt.Sprintf("[Peer]\n# %s\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = %s\n", *name, pub, psk, *allowed)

	if *vk == "" {
		fmt.Fprintln(stderr, "предупреждение: ссылка на звонок не задана — добавьте её позже (VKTURN_VK_LINK или --vk-link) и сгенерируйте ссылку заново")
	}

	if *out == "" {
		fmt.Fprintln(stderr, "ВНИМАНИЕ: вывод содержит приватный ключ и PSK — не публикуйте и не сохраняйте в журналы.")
		fmt.Fprintln(stdout, "# 1. Блок для сервера (конфиг интерфейса WireGuard):")
		fmt.Fprint(stdout, peerBlock)
		fmt.Fprintln(stdout, "\n# 2. Ссылка импорта для приложения:")
		fmt.Fprintln(stdout, enc)
		return 0
	}

	if err := os.MkdirAll(*out, 0o700); err != nil {
		return fail("--out: %v", err)
	}
	for _, f := range []struct{ name, body string }{
		{"peer.conf", peerBlock},
		{"client.link", enc + "\n"},
	} {
		if err := writeSecret(filepath.Join(*out, f.name), f.body, *force); err != nil {
			return fail("%v", err)
		}
	}
	red, _ := link.Redacted().JSON()
	fmt.Fprintf(stdout, "Записано: %s, %s (права 0600).\nСодержимое ссылки (секреты скрыты):\n%s\n",
		filepath.Join(*out, "peer.conf"), filepath.Join(*out, "client.link"), red)
	return 0
}

func writeSecret(path, body string, force bool) error {
	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if force {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	f, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s уже существует (--force перезапишет)", path)
		}
		return err
	}
	if _, err := f.WriteString(body); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Chmod(path, 0o600) // на случай --force поверх файла с другими правами
}

// ---------- decode ----------

func cmdDecode(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("decode", flag.ContinueOnError)
	fs.SetOutput(stderr)
	reveal := fs.Bool("reveal", false, "показать секреты (ключи и ссылку на звонок)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "ошибка: нужна ровно одна ссылка (или '-' для stdin)")
		return 2
	}
	src := fs.Arg(0)
	if src == "-" {
		b, err := bufio.NewReader(io.LimitReader(stdin, 1<<20)).ReadString('\n')
		if err != nil && err != io.EOF {
			fmt.Fprintln(stderr, "ошибка:", err)
			return 2
		}
		src = b
	}
	l, err := importlink.Parse(src)
	if err != nil {
		fmt.Fprintln(stderr, "ошибка:", err)
		return 1
	}
	if !*reveal {
		l = l.Redacted()
	}
	j, err := l.JSON()
	if err != nil {
		fmt.Fprintln(stderr, "ошибка:", err)
		return 1
	}
	fmt.Fprintln(stdout, string(j))
	return 0
}

// ---------- pubkey ----------

func cmdPubkey(stdin io.Reader, stdout, stderr io.Writer) int {
	line, err := bufio.NewReader(io.LimitReader(stdin, 4096)).ReadString('\n')
	if err != nil && err != io.EOF {
		fmt.Fprintln(stderr, "ошибка:", err)
		return 2
	}
	pub, err := pubFromPriv(line)
	if err != nil {
		fmt.Fprintln(stderr, "ошибка:", err)
		return 1
	}
	fmt.Fprintln(stdout, pub)
	return 0
}
