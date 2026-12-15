// Команда loopcheck — сквозная проверка сервера без VK, TURN и WireGuard.
//
//	loopcheck echo-wg --listen 127.0.0.1:51899      UDP-эхо вместо WireGuard
//	loopcheck probe   --server 127.0.0.1:56090 ...  группа соединений к серверу, проверка эха
//
// probe ходит к серверу напрямую по UDP (без TURN) тем же стеком core/*, что и
// будущее приложение, поэтому проверяет СЕРВЕР и наш клиентский код, но не
// совместимость с эталонным клиентом и не прохождение через релеи VK.
package main

import (
	"context"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/Testudinate/my-vk-turn-tunnel/core/ctl"
	"github.com/Testudinate/my-vk-turn-tunnel/core/demux"
	"github.com/Testudinate/my-vk-turn-tunnel/core/srtpwrap"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

const usage = `loopcheck — сквозная проверка vkturn-server

  loopcheck echo-wg --listen HOST:PORT
  loopcheck probe   --server HOST:PORT [--conns 3] [--packets 20] [--size 100]
                    [--timeout 15s] [--no-hello] [--handshake-only]
`

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "echo-wg":
		return cmdEcho(args[1:], stdout, stderr)
	case "probe":
		return cmdProbe(args[1:], stdout, stderr)
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	}
	fmt.Fprintf(stderr, "неизвестная команда %q\n\n%s", args[0], usage)
	return 2
}

// ---------- echo-wg ----------

func cmdEcho(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("echo-wg", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", "127.0.0.1:51899", "UDP-адрес эха")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	pc, err := net.ListenPacket("udp", *listen)
	if err != nil {
		fmt.Fprintln(stderr, "ошибка:", err)
		return 1
	}
	defer pc.Close()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() { <-ctx.Done(); _ = pc.Close() }()

	fmt.Fprintf(stdout, "echo-wg слушает %s\n", pc.LocalAddr())
	n, b := serveEcho(pc)
	fmt.Fprintf(stdout, "echo-wg остановлен: принято %d пакетов, %d байт\n", n, b)
	return 0
}

// serveEcho возвращает каждую датаграмму отправителю, пока сокет не закрыт.
func serveEcho(pc net.PacketConn) (packets, bytes uint64) {
	buf := make([]byte, 4096)
	for {
		m, from, err := pc.ReadFrom(buf)
		if err != nil {
			return packets, bytes
		}
		packets++
		bytes += uint64(m)
		_, _ = pc.WriteTo(buf[:m], from)
	}
}

// ---------- probe ----------

type probeConn struct {
	ss  *srtpwrap.Session
	mu  sync.Mutex
	got map[uint32]int // seq -> сколько раз вернулся
}

func cmdProbe(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	fs.SetOutput(stderr)
	server := fs.String("server", "", "адрес vkturn-server, host:port")
	conns := fs.Int("conns", 3, "число соединений в группе")
	packets := fs.Int("packets", 20, "пакетов на соединение")
	size := fs.Int("size", 100, "размер пакета, байт (8..1450)")
	timeout := fs.Duration("timeout", 15*time.Second, "общий предел ожидания ответов")
	noHello := fs.Bool("no-hello", false, "не объявлять группу (режим старого клиента)")
	hsOnly := fs.Bool("handshake-only", false, "только рукопожатие и hello; эха не ждать (для настоящего WireGuard)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *server == "" || *conns < 1 || *conns > 64 || *packets < 1 || *size < 8 || *size > srtpwrap.MaxPayloadHard {
		fmt.Fprint(stderr, "ошибка в параметрах\n\n"+usage)
		return 2
	}
	raddr, err := net.ResolveUDPAddr("udp", *server)
	if err != nil {
		fmt.Fprintln(stderr, "ошибка:", err)
		return 2
	}

	gid, err := ctl.NewGroupID()
	if err != nil {
		fmt.Fprintln(stderr, "ошибка:", err)
		return 1
	}
	pcs := make([]*probeConn, 0, *conns)
	defer func() {
		for _, p := range pcs {
			_ = p.ss.Close()
		}
	}()

	started := time.Now()
	for i := 0; i < *conns; i++ {
		pc, err := net.ListenUDP("udp", nil)
		if err != nil {
			fmt.Fprintln(stderr, "ошибка:", err)
			return 1
		}
		peer := demux.NewClient(pc, raddr)
		ctx, cancel := context.WithTimeout(context.Background(), *timeout)
		ss, err := srtpwrap.Establish(ctx, peer, srtpwrap.Client, srtpwrap.Options{HandshakeTimeout: *timeout})
		cancel()
		if err != nil {
			_ = peer.Close()
			fmt.Fprintf(stdout, "FAIL: соединение %d: рукопожатие не удалось: %v\n", i+1, err)
			return 1
		}
		p := &probeConn{ss: ss, got: map[uint32]int{}}
		pcs = append(pcs, p)
		go func() {
			_ = ss.Run(func(b []byte) {
				if len(b) >= 8 {
					p.mu.Lock()
					p.got[binary.BigEndian.Uint32(b[4:8])]++
					p.mu.Unlock()
				}
			})
		}()
		if !*noHello {
			if err := ss.Send(ctl.AppendHello(nil, gid)); err != nil {
				fmt.Fprintf(stdout, "FAIL: соединение %d: hello: %v\n", i+1, err)
				return 1
			}
		}
	}
	fmt.Fprintf(stdout, "OK: %d соединений установлено за %s (DTLS-SRTP, группа %s)\n",
		len(pcs), time.Since(started).Round(time.Millisecond), groupLabel(gid, *noHello))
	if *hsOnly {
		return 0
	}

	// Дать серверу обработать все hello до первых данных.
	time.Sleep(200 * time.Millisecond)

	var sent uint32
	for i, p := range pcs {
		for j := 0; j < *packets; j++ {
			seq := uint32(i)<<16 | uint32(j)
			pkt := make([]byte, *size)
			pkt[0] = 4 // как «transport data» WireGuard: не 0xff, не служебное
			binary.BigEndian.PutUint32(pkt[4:8], seq)
			if err := p.ss.Send(pkt); err != nil {
				fmt.Fprintf(stdout, "FAIL: соединение %d: отправка: %v\n", i+1, err)
				return 1
			}
			sent++
			time.Sleep(time.Millisecond)
		}
	}

	// Эхо может вернуться по ЛЮБОМУ соединению группы (круговая раздача),
	// поэтому сверяем общий набор seq, а не «своё соединение».
	deadline := time.Now().Add(*timeout)
	for {
		seen, perConn := tally(pcs)
		if uint32(len(seen)) >= sent {
			fmt.Fprintf(stdout, "OK: отправлено %d, вернулось %d; по соединениям: %v\n", sent, len(seen), perConn)
			return 0
		}
		if time.Now().After(deadline) {
			missing := sent - uint32(len(seen))
			fmt.Fprintf(stdout, "FAIL: отправлено %d, вернулось %d (нет %d); по соединениям: %v\n", sent, len(seen), missing, perConn)
			return 1
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func groupLabel(id ctl.GroupID, none bool) string {
	if none {
		return "не объявлена"
	}
	return id.Short()
}

// tally возвращает множество вернувшихся seq и число ответов по соединениям.
func tally(pcs []*probeConn) (map[uint32]bool, []int) {
	seen := map[uint32]bool{}
	per := make([]int, len(pcs))
	for i, p := range pcs {
		p.mu.Lock()
		for seq, n := range p.got {
			seen[seq] = true
			per[i] += n
		}
		p.mu.Unlock()
	}
	return seen, per
}
