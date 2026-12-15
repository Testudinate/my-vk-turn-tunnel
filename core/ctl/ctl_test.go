package ctl

import (
	"bytes"
	"testing"
)

func TestHelloRoundTrip(t *testing.T) {
	id, err := NewGroupID()
	if err != nil {
		t.Fatal(err)
	}
	msg := AppendHello(nil, id)
	if len(msg) != 20 {
		t.Fatalf("длина приветствия %d, ожидалось 20", len(msg))
	}
	if !bytes.Equal(msg[:4], []byte{0xff, 'G', 'R', 'P'}) {
		t.Fatalf("неверный заголовок: % x", msg[:4])
	}
	k, got, err := Parse(msg)
	if err != nil || k != KindGroupHello || got != id {
		t.Fatalf("Parse = %v %v %v", k, got, err)
	}
}

func TestLeaveRoundTrip(t *testing.T) {
	id, _ := NewGroupID()
	msg := AppendLeave(nil, id)
	if !bytes.Equal(msg[:4], []byte{0xff, 'S', 'U', 'P'}) || len(msg) != 20 {
		t.Fatalf("неверный формат: % x", msg)
	}
	k, got, err := Parse(msg)
	if err != nil || k != KindGroupLeave || got != id {
		t.Fatalf("Parse = %v %v %v", k, got, err)
	}
}

func TestWireGuardIsData(t *testing.T) {
	// Типы сообщений WireGuard — 1..4 (первый байт), служебных среди них нет.
	for typ := byte(1); typ <= 4; typ++ {
		k, _, err := Parse([]byte{typ, 0, 0, 0, 1, 2, 3})
		if err != nil || k != KindData {
			t.Fatalf("тип %d: %v %v", typ, k, err)
		}
	}
	if k, _, _ := Parse(nil); k != KindData {
		t.Fatalf("пустая нагрузка должна быть KindData, а не %v", k)
	}
}

func TestMalformed(t *testing.T) {
	cases := map[string][]byte{
		"только маркер":      {0xff},
		"маркер и два байта": {0xff, 'G', 'R'},
	}
	for name, p := range cases {
		if k, _, err := Parse(p); k != KindUnknown || err != nil {
			t.Errorf("%s: %v %v", name, k, err)
		}
	}
	// Известный тег, но короткое сообщение — ошибка, не паника.
	if _, _, err := Parse([]byte{0xff, 'G', 'R', 'P', 1, 2, 3}); err != ErrShort {
		t.Errorf("короткое приветствие: err=%v", err)
	}
	if k, _, err := Parse([]byte{0xff, 'P', 'N', 'G', 0, 0, 0, 0}); k != KindUnknown || err != nil {
		t.Errorf("неизвестный тег: %v %v", k, err)
	}
}

func TestTrailingBytesIgnored(t *testing.T) {
	id, _ := NewGroupID()
	msg := append(AppendHello(nil, id), 0xde, 0xad)
	if k, got, err := Parse(msg); err != nil || k != KindGroupHello || got != id {
		t.Fatalf("хвост должен игнорироваться: %v %v %v", k, got, err)
	}
}

func TestGroupIDString(t *testing.T) {
	id := GroupID{0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0x4d, 0xef, 0x80, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde}
	if got, want := id.String(), "12345678-9abc-4def-8012-3456789abcde"; got != want {
		t.Fatalf("String() = %q, ожидалось %q", got, want)
	}
	if id.Short() != "12345678" {
		t.Fatalf("Short() = %q", id.Short())
	}
	n, _ := NewGroupID()
	if n[6]>>4 != 4 || n[8]>>6 != 2 {
		t.Fatalf("NewGroupID не выставил биты UUID v4: % x", n)
	}
}
