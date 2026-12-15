package relay

import (
	"sync"
	"time"
)

// bucket — token bucket для потолка скорости ответов на одно соединение.
// Не блокирует: нет токенов — пакет отбрасывается (UDP; TCP внутри туннеля
// сам снизит скорость), иначе сон в читающей горутине задерживал бы всю группу.
type bucket struct {
	mu     sync.Mutex
	rate   float64 // байт/с
	burst  float64
	tokens float64
	last   time.Time
}

func newBucket(rate, burst int, now time.Time) *bucket {
	return &bucket{rate: float64(rate), burst: float64(burst), tokens: float64(burst), last: now}
}

// allow списывает n байт, если они есть.
func (b *bucket) allow(n int, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if dt := now.Sub(b.last); dt > 0 {
		b.tokens += dt.Seconds() * b.rate
		if b.tokens > b.burst {
			b.tokens = b.burst
		}
		b.last = now
	}
	if b.tokens < float64(n) {
		return false
	}
	b.tokens -= float64(n)
	return true
}
