// Package relay — сервер vkturn-server: принимает DTLS-SRTP-сессии клиентов и
// передаёт полезную нагрузку (пакеты WireGuard) локальному WireGuard по UDP.
//
// Клиент открывает несколько соединений (через разные TURN-аллокации) и
// объявляет их одной «группой» служебным сообщением hello. Все соединения
// группы делят ОДИН UDP-сокет к WireGuard, поэтому для WG это один пир с
// одним адресом источника, а ответы WG распределяются по соединениям группы.
package relay

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"time"
)

// Config — параметры сервера. Нулевые значения заменяются дефолтами (см. Defaults).
type Config struct {
	// Listen — UDP-адрес для клиентов (DTLS/SRTP).
	Listen string
	// WGAddr — адрес локального WireGuard (UDP).
	WGAddr string
	// AdminAddr — адрес админ-HTTP (/healthz, /stats). Только loopback;
	// пустая строка отключает.
	AdminAddr string

	// MaxSessions — предел одновременных соединений (включая рукопожатия).
	MaxSessions int
	// MaxPerIP — предел соединений с одного IP источника (порт не учитывается).
	// Для клиентов за TURN это IP релея VK: за ним стоят все соединения клиента.
	// После смены сети старые соединения не закрываются штатно (пути уже нет) и
	// живут до IdleTimeout, а новые приходят, возможно, с того же IP релея, —
	// поэтому предел обязан вмещать ДВА поколения клиента максимального размера
	// (2 × 60); см. TestDefaultMaxPerIPFitsTwoGenerations.
	MaxPerIP int
	// MaxHandshakes — предел одновременных DTLS-рукопожатий.
	MaxHandshakes int
	// HandshakeTimeout — предел на рукопожатие.
	HandshakeTimeout time.Duration
	// IdleTimeout — соединение без пакетов от клиента закрывается.
	IdleTimeout time.Duration
	// GroupGrace — сколько живёт опустевшая группа (и её сокет к WG).
	GroupGrace time.Duration
	// DownlinkPace — потолок скорости ответов клиенту на одно соединение,
	// байт/с; 0 — без ограничения.
	DownlinkPace int
	// MaxPayload — наибольшая полезная нагрузка ответа клиенту, байт; более
	// длинные ответы отбрасываются и считаются.
	MaxPayload int
	// LogUnknownControl — писать в журнал (не чаще раза в секунду) тег
	// неизвестного служебного сообщения: так находят форматы, которых нет в спецификации.
	LogUnknownControl bool

	// Logger — журнал; nil — slog.Default().
	Logger *slog.Logger
}

// Defaults — значения по умолчанию.
func Defaults() Config {
	return Config{
		Listen:           "0.0.0.0:56010",
		WGAddr:           "127.0.0.1:51820",
		AdminAddr:        "127.0.0.1:56011",
		MaxSessions:      256,
		MaxPerIP:         128,
		MaxHandshakes:    64,
		HandshakeTimeout: 15 * time.Second,
		IdleTimeout:      5 * time.Minute,
		GroupGrace:       60 * time.Second,
		MaxPayload:       1450,
	}
}

// withDefaults подставляет дефолты вместо нулей (AdminAddr и DownlinkPace
// пустые осознанно, их не трогаем).
func (c Config) withDefaults() Config {
	d := Defaults()
	if c.Listen == "" {
		c.Listen = d.Listen
	}
	if c.WGAddr == "" {
		c.WGAddr = d.WGAddr
	}
	if c.MaxSessions <= 0 {
		c.MaxSessions = d.MaxSessions
	}
	if c.MaxPerIP <= 0 {
		c.MaxPerIP = d.MaxPerIP
	}
	if c.MaxHandshakes <= 0 {
		c.MaxHandshakes = d.MaxHandshakes
	}
	if c.HandshakeTimeout <= 0 {
		c.HandshakeTimeout = d.HandshakeTimeout
	}
	if c.IdleTimeout <= 0 {
		c.IdleTimeout = d.IdleTimeout
	}
	if c.GroupGrace <= 0 {
		c.GroupGrace = d.GroupGrace
	}
	if c.MaxPayload <= 0 {
		c.MaxPayload = d.MaxPayload
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	return c
}

// validate проверяет конфигурацию; ошибка здесь — отказ запуска (fail-closed).
func (c Config) validate() error {
	if _, err := net.ResolveUDPAddr("udp", c.Listen); err != nil {
		return fmt.Errorf("listen %q: %w", c.Listen, err)
	}
	wg, err := net.ResolveUDPAddr("udp", c.WGAddr)
	if err != nil {
		return fmt.Errorf("connect %q: %w", c.WGAddr, err)
	}
	if wg.Port == 0 {
		return errors.New("connect: у WireGuard должен быть указан порт")
	}
	if c.AdminAddr != "" {
		ap, err := netip.ParseAddrPort(c.AdminAddr)
		if err != nil {
			return fmt.Errorf("admin %q: %w", c.AdminAddr, err)
		}
		// Админка отдаёт статистику без аутентификации — только на loopback.
		if !ap.Addr().IsLoopback() {
			return fmt.Errorf("admin %q: разрешён только loopback (127.0.0.1 или ::1)", c.AdminAddr)
		}
	}
	if c.DownlinkPace < 0 {
		return errors.New("downlink-pace не может быть отрицательным")
	}
	return nil
}
