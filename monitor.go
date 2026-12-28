package main

import (
	"context"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p/core/event"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/proto"
	"github.com/libp2p/go-libp2p/p2p/protocol/holepunch"
	"github.com/prometheus/client_golang/prometheus"
)

type peerRecord struct {
	ID         string    `json:"id"`
	Transport  string    `json:"transport"`
	Direction  string    `json:"direction"`
	Connection string    `json:"connection"`
	RTT        float64   `json:"rttMs"`
	Received   int64     `json:"received"`
	Sent       int64     `json:"sent"`
	Imports    int       `json:"imports"`
	Snapshots  int       `json:"snapshots"`
	Served     int       `json:"served"`
	Last       time.Time `json:"last"`
	SnapshotMs int64     `json:"snapshotMs"`
}

func (m *mesh) Trace(e *holepunch.Event) {
	switch v := e.Evt.(type) {
	case *holepunch.StartHolePunchEvt:
		m.punches.Add(1)
	case *holepunch.EndHolePunchEvt:
		m.punchesByPeer.record(e.Remote, v.Success)
		if v.Success {
			m.punchOK.Add(1)
		}
	}
}
func (m *mesh) monitor(ctx context.Context) {
	sub, e := m.h.EventBus().Subscribe([]any{new(event.EvtLocalReachabilityChanged), new(event.EvtNATDeviceTypeChanged), new(event.EvtLocalAddressesUpdated), new(event.EvtPeerConnectednessChanged), new(event.EvtPeerIdentificationCompleted), new(event.EvtPeerProtocolsUpdated)})
	if e != nil {
		return
	}
	defer sub.Close()
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case x, ok := <-sub.Out():
			if !ok {
				return
			}
			switch ev := x.(type) {
			case event.EvtLocalReachabilityChanged:
				if m.reach.Swap(int32(ev.Reachability)) != int32(ev.Reachability) {
					m.punchesByPeer.reset()
					m.networkChange()
				}
			case event.EvtNATDeviceTypeChanged:
				if ev.TransportProtocol == network.NATTransportUDP {
					m.links.udpNAT.Store(int32(ev.NatDeviceType))
				} else if ev.TransportProtocol == network.NATTransportTCP {
					m.links.tcpNAT.Store(int32(ev.NatDeviceType))
				}
			case event.EvtLocalAddressesUpdated:
				if m.config.Mode == "public" && !m.config.lab {
					m.networkChange()
				}
			case event.EvtPeerConnectednessChanged:
				m.connectionChanged(ev.Peer, ev.Connectedness)
			case event.EvtPeerIdentificationCompleted:
				if m.config.Mode == "public" && slices.Contains(ev.Protocols, proto.ProtoIDv2Hop) && !ev.Conn.Stat().Limited {
					m.links.relayPool.add(peer.AddrInfo{ID: ev.Peer, Addrs: ev.ListenAddrs}, false, m.config.lab)
				}
			case event.EvtPeerProtocolsUpdated:
				if m.config.Mode == "public" && slices.Contains(ev.Added, proto.ProtoIDv2Hop) {
					m.links.relayPool.add(peer.AddrInfo{ID: ev.Peer, Addrs: m.h.Peerstore().Addrs(ev.Peer)}, false, m.config.lab)
				}
			}
		case <-ticker.C:
			m.resolver.stats.save(m.resolver.db)
			m.bandwidth.TrimIdle(time.Now().Add(-time.Hour))
		}
	}
}
func (m *mesh) note(id peer.ID, pulled bool, accepted int, elapsed time.Duration) {
	m.lock.Lock()
	defer m.lock.Unlock()
	v, exists := m.records[id]
	if !exists && len(m.records) >= m.config.Resources.Peers {
		var oldest peer.ID
		for key, x := range m.records {
			if oldest == "" || x.Last.Before(m.records[oldest].Last) {
				oldest = key
			}
		}
		delete(m.records, oldest)
	}
	v.ID = id.String()
	v.Last = time.Now()
	if pulled {
		m.lastPull = v.Last
		if m.firstPull.IsZero() {
			m.firstPull = v.Last
		}
		if accepted > 0 && m.firstImport.IsZero() {
			m.firstImport = v.Last
		}
		v.Snapshots++
		v.Imports += accepted
		v.SnapshotMs = elapsed.Milliseconds()
	} else {
		v.Served++
		if !exists {
			m.wake()
		}
	}
	m.records[id] = v
}
func (m *mesh) interval(successes int, changed bool) time.Duration {
	if successes == 0 {
		return 10 * time.Second
	}

	r := m.resolver
	r.mu.RLock()
	defer r.mu.RUnlock()
	delay := time.Minute
	if changed {
		delay = 15 * time.Second
	}
	now := time.Now().Unix()
	for k, v := range r.shared {
		left := v.until - now
		if left <= 0 {
			continue
		}
		if !r.allowed[k] && left <= 30 {
			delay = min(delay, time.Duration(max(2, left/3))*time.Second)
		} else if left < 45 {
			delay = min(delay, 20*time.Second)
		}
	}
	return delay
}
func (m *mesh) peers() ([]peerRecord, int, int) {
	m.lock.Lock()
	records := make(map[peer.ID]peerRecord, len(m.records))
	for id, v := range m.records {
		records[id] = v
	}
	m.lock.Unlock()
	out := []peerRecord{}
	direct, relayed := 0, 0
	for id, v := range records {
		v.Connection = "offline"
		for _, c := range m.h.Network().ConnsToPeer(id) {
			v.Transport = c.ConnState().Transport
			v.Direction = c.Stat().Direction.String()
			if c.Stat().Limited || strings.Contains(c.RemoteMultiaddr().String(), "/p2p-circuit") {
				v.Connection = "relay"
			} else {
				v.Connection = "direct"
				break
			}
		}
		if v.Connection == "direct" {
			direct++
		} else if v.Connection == "relay" {
			relayed++
		}
		bw := m.bandwidth.GetBandwidthForPeer(id)
		v.Received = bw.TotalIn
		v.Sent = bw.TotalOut
		v.RTT = float64(m.h.Peerstore().LatencyEWMA(id).Microseconds()) / 1000
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, direct, relayed
}
func (m *mesh) status() map[string]any {
	r := m.resolver
	m.lock.Lock()
	last, first, imported, known := m.lastPull, m.firstPull, m.firstImport, len(m.known)
	m.lock.Unlock()
	verified := 0
	r.mu.RLock()
	for k, e := range r.shared {
		if r.allowed[k] && e.until > time.Now().Unix() {
			verified++
		}
	}
	r.mu.RUnlock()
	peers, direct, relayed := m.peers()
	bw := m.bandwidth.GetBandwidthTotals()
	up := []endpointInfo{}
	healthy := 0
	for _, u := range r.pool {
		v := u.status()
		up = append(up, v)
		if v.State == "up" {
			healthy++
		}
	}
	meshUp := direct+relayed > 0 && time.Since(last) < 150*time.Second
	state := "isolated"
	if healthy > 0 && meshUp {
		state = "online"
	} else if healthy > 0 {
		state = "degraded"
	} else if meshUp {
		state = "mesh-only"
	}
	delay := func(t time.Time) int64 {
		if t.IsZero() {
			return -1
		}
		return t.Sub(m.started).Milliseconds()
	}
	addrs := m.addresses()
	circuits := 0
	for _, a := range addrs {
		if strings.Contains(a, "/p2p-circuit") {
			circuits++
		}
	}
	netStats := map[string]any{"reachability": network.Reachability(m.reach.Load()).String(), "direct": direct, "relayed": relayed, "relayAddresses": circuits, "relayEnabled": m.config.Relay && m.config.Mode == "public", "holePunches": m.punches.Load(), "holePunchSuccess": m.punchOK.Load(), "sent": bw.TotalOut, "received": bw.TotalIn, "uploadBps": bw.RateOut, "downloadBps": bw.RateIn, "attempts": m.attempts.Load(), "failures": m.failures.Load(), "firstSnapshotMs": delay(first), "firstImportMs": delay(imported)}
	m.connectivityStatus(netStats, addrs, meshUp)
	return map[string]any{"remote": m.remote.status(), "version": version, "state": state, "uptime": int64(time.Since(m.started).Seconds()), "imports": r.importCount.Load(), "mode": m.config.Mode, "id": m.h.ID().String(), "addresses": addrs, "routing": m.router.RoutingTable().Size(), "neighbors": known, "topicPeers": len(m.topic.ListPeers()), "lastSnapshot": last, "verified": verified, "catalog": len(r.allowed), "dns": m.config.DNS, "lan": m.config.LAN, "peers": peers, "network": netStats, "upstreams": up, "cache": r.cacheStatus(), "statistics": r.stats.summary(), "resources": m.config.Resources}
}
func (m *mesh) metrics(reg *prometheus.Registry) {
	for name, counter := range map[string]*atomic.Uint64{
		"remote_requests":       &m.remote.asked,
		"remote_served":         &m.remote.served,
		"remote_rejected":       &m.remote.rejected,
		"remote_secure":         &m.remote.verified,
		"remote_trusted":        &m.remote.trusted,
		"remote_misses":         &m.remote.misses,
		"hole_punch_skipped":    &m.punchesByPeer.skipped,
		"dht_announce_failures": &m.links.announceErrors,
		"diversity_rejections":  &m.links.diversityRejected,
		"reservations_accepted": &m.links.relayPool.tracker.accepted,
		"reservation_errors":    &m.links.relayPool.tracker.rejected,
		"pex_learned":           &m.links.pexLearned,
		"pex_exchanges":         &m.links.pexExchanges,
		"reconnects":            &m.links.reconnects,
		"network_changes":       &m.links.changes,
		"relay_offers":          &m.links.relayPool.offered,
		"announce_errors":       &m.links.announceErrors,
		"route_save_errors":     &m.links.storeErrors,
		"bucket_lookups":        &m.resolver.exchange.lookups,
		"bucket_hits":           &m.resolver.exchange.hits,
		"bucket_searches":       &m.resolver.exchange.searches,
		"bucket_announcements":  &m.resolver.exchange.announcements,
		"dynamic_promotions":    &m.resolver.exchange.promotions,
		"dynamic_refreshes":     &m.resolver.exchange.refreshes,
	} {
		reg.MustRegister(prometheus.NewCounterFunc(prometheus.CounterOpts{Name: "seedns_" + name + "_total", Help: "SeeDNS " + name}, func() float64 { return float64(counter.Load()) }))
	}
	gauges := map[string]func() float64{
		"clock_ok": func() float64 {
			if m.resolver.clockOK() {
				return 1
			}
			return 0
		},
		"emergency_active": func() float64 {
			if m.resolver.emergencyReady() {
				return 1
			}
			return 0
		},
		"relay_reservations":     func() float64 { return float64(relayCount(m.addresses())) },
		"relay_candidates":       func() float64 { return float64(len(m.links.relayPool.candidates())) },
		"dynamic_entries":        func() float64 { return float64(m.resolver.dynamicStats()["active"].(int)) },
		"dht_peers":              func() float64 { return float64(m.router.RoutingTable().Size()) },
		"topic_peers":            func() float64 { return float64(len(m.topic.ListPeers())) },
		"direct_peers":           func() float64 { _, n, _ := m.peers(); return float64(n) },
		"relayed_peers":          func() float64 { _, _, n := m.peers(); return float64(n) },
		"cache_entries":          func() float64 { return float64(m.resolver.cacheStatus()["entries"].(int)) },
		"storage_bytes":          func() float64 { return float64(m.resolver.db.Metrics().DiskSpaceUsage()) },
		"network_received_bytes": func() float64 { return float64(m.bandwidth.GetBandwidthTotals().TotalIn) },
		"network_sent_bytes":     func() float64 { return float64(m.bandwidth.GetBandwidthTotals().TotalOut) },
		"snapshot_failures":      func() float64 { return float64(m.failures.Load()) },
		"nat_reachability":       func() float64 { return float64(m.reach.Load()) },
	}
	for name, f := range gauges {
		reg.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "seedns_" + name, Help: "SeeDNS " + name}, f))
	}
	for i, u := range m.resolver.pool {
		labels := prometheus.Labels{"address": u.status().Address, "index": string(rune('0' + i))}
		reg.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "seedns_upstream_up", Help: "Upstream healthy", ConstLabels: labels}, func() float64 {
			if u.status().State == "up" {
				return 1
			}
			return 0
		}), prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "seedns_upstream_latency_seconds", Help: "Upstream latency EWMA", ConstLabels: labels}, func() float64 { return u.status().Latency / 1000 }))
	}
}
