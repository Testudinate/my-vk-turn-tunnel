package relay

import (
	"sync/atomic"

	"github.com/Testudinate/my-vk-turn-tunnel/core/demux"
)

// counters — монотонные счётчики; читаются из любой горутины.
type counters struct {
	sessionsTotal, handshakeOK, handshakeFail            atomic.Uint64
	dropCapacity, dropPerIP, dropHandshakeBusy           atomic.Uint64
	upPackets, upBytes, downPackets, downBytes           atomic.Uint64
	dropOversize, dropNoSession, dropPace                atomic.Uint64
	wgWriteErr, wgReadErr                                atomic.Uint64
	ctlHello, ctlLeave, ctlUnknown, ctlShort, ctlIgnored atomic.Uint64
	groupSwitches, groupsCreated, groupsClosed           atomic.Uint64
	groupsRefused, idleClosed                            atomic.Uint64
}

// CounterSnapshot — снимок счётчиков для /stats и тестов.
type CounterSnapshot struct {
	SessionsTotal    uint64 `json:"sessions_total"`
	HandshakeOK      uint64 `json:"handshake_ok"`
	HandshakeFail    uint64 `json:"handshake_fail"`
	DropCapacity     uint64 `json:"drop_capacity"`
	DropPerIP        uint64 `json:"drop_per_ip"`
	DropHandshakeBus uint64 `json:"drop_handshake_busy"`
	UpPackets        uint64 `json:"up_packets"`
	UpBytes          uint64 `json:"up_bytes"`
	DownPackets      uint64 `json:"down_packets"`
	DownBytes        uint64 `json:"down_bytes"`
	DropOversize     uint64 `json:"drop_oversize"`
	DropNoSession    uint64 `json:"drop_no_session"`
	DropPace         uint64 `json:"drop_pace"`
	WGWriteErr       uint64 `json:"wg_write_err"`
	WGReadErr        uint64 `json:"wg_read_err"`
	CtlHello         uint64 `json:"ctl_hello"`
	CtlLeave         uint64 `json:"ctl_leave"`
	CtlUnknown       uint64 `json:"ctl_unknown"`
	CtlShort         uint64 `json:"ctl_short"`
	CtlIgnored       uint64 `json:"ctl_ignored"`
	GroupSwitches    uint64 `json:"group_switches"`
	GroupsCreated    uint64 `json:"groups_created"`
	GroupsClosed     uint64 `json:"groups_closed"`
	GroupsRefused    uint64 `json:"groups_refused"`
	IdleClosed       uint64 `json:"idle_closed"`
}

func (c *counters) snapshot() CounterSnapshot {
	return CounterSnapshot{
		SessionsTotal: c.sessionsTotal.Load(), HandshakeOK: c.handshakeOK.Load(), HandshakeFail: c.handshakeFail.Load(),
		DropCapacity: c.dropCapacity.Load(), DropPerIP: c.dropPerIP.Load(), DropHandshakeBus: c.dropHandshakeBusy.Load(),
		UpPackets: c.upPackets.Load(), UpBytes: c.upBytes.Load(), DownPackets: c.downPackets.Load(), DownBytes: c.downBytes.Load(),
		DropOversize: c.dropOversize.Load(), DropNoSession: c.dropNoSession.Load(), DropPace: c.dropPace.Load(),
		WGWriteErr: c.wgWriteErr.Load(), WGReadErr: c.wgReadErr.Load(),
		CtlHello: c.ctlHello.Load(), CtlLeave: c.ctlLeave.Load(), CtlUnknown: c.ctlUnknown.Load(),
		CtlShort: c.ctlShort.Load(), CtlIgnored: c.ctlIgnored.Load(),
		GroupSwitches: c.groupSwitches.Load(), GroupsCreated: c.groupsCreated.Load(), GroupsClosed: c.groupsClosed.Load(),
		GroupsRefused: c.groupsRefused.Load(), IdleClosed: c.idleClosed.Load(),
	}
}

// GroupInfo — сведения о группе для /stats (без адресов клиентов).
type GroupInfo struct {
	ID       string `json:"id"`
	Sessions int    `json:"sessions"`
	WGPort   int    `json:"wg_local_port"`
	Empty    bool   `json:"empty"`
}

// Snapshot — полный снимок состояния.
type Snapshot struct {
	Version  string                 `json:"version"`
	UptimeS  int64                  `json:"uptime_s"`
	Sessions int                    `json:"sessions"`
	Groups   []GroupInfo            `json:"groups"`
	Counters CounterSnapshot        `json:"counters"`
	Demux    demux.CountersSnapshot `json:"demux"`
}
