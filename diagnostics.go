package main

import (
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
)

func relayCount(addrs []string) int {
	seen := map[string]bool{}
	for _, v := range addrs {
		a, e := ma.NewMultiaddr(v)
		if e != nil {
			continue
		}
		for i, c := range a {
			if c.Protocol().Code == ma.P_CIRCUIT && i > 0 && a[i-1].Protocol().Code == ma.P_P2P {
				seen[a[i-1].Value()] = true
			}
		}
	}
	return len(seen)
}

func (m *mesh) connectivityStatus(n map[string]any, addrs []string, recent bool) {
	reach := network.Reachability(m.reach.Load())
	tcp, udp := network.NATDeviceTypeUnknown, network.NATDeviceTypeUnknown
	if reach == network.ReachabilityPrivate {
		tcp = network.NATDeviceType(m.links.tcpNAT.Load())
		udp = network.NATDeviceType(m.links.udpNAT.Load())
	}
	n["natTCP"], n["natUDP"] = tcp.String(), udp.String()
	l := &m.links
	n["relayCandidates"] = len(l.relayPool.candidates())
	n["reservationsAccepted"] = l.relayPool.tracker.accepted.Load()
	n["reservationErrors"] = l.relayPool.tracker.rejected.Load()
	n["relayOffers"] = l.relayPool.offered.Load()
	n["relayReservations"] = relayCount(addrs)
	n["pexLearned"], n["pexExchanges"] = l.pexLearned.Load(), l.pexExchanges.Load()
	n["restored"], n["reconnects"] = l.restored.Load(), l.reconnects.Load()
	n["changes"], n["discoveries"] = l.changes.Load(), l.discoveries.Load()
	n["bootstrapRetries"], n["announcements"], n["announceErrors"] = l.bootstrap.Load(), l.announcements.Load(), l.announceErrors.Load()
	n["diversityRejected"] = l.diversityRejected.Load()
	n["holePunchSkipped"] = m.punchesByPeer.skipped.Load()
	n["rendezvous"] = m.roomAds.report()
	n["bucketAds"] = m.bucketAds.report()
	n["relayAds"] = m.relayAds.report()
	n["routeSaveErrors"] = l.storeErrors.Load()
	m.lock.Lock()
	waiting, proven := 0, 0
	for _, s := range l.routes {
		if time.Now().Before(s.Retry) {
			waiting++
		}
		if time.Since(s.Success) < 24*time.Hour {
			proven++
		}
	}
	n["backoff"], n["proven"] = waiting, proven
	n["lastFailure"] = l.lastFailure
	n["failureAgoSeconds"] = int64(-1)
	if !l.failedAt.IsZero() {
		n["failureAgoSeconds"] = int64(time.Since(l.failedAt).Seconds())
	}
	known := len(m.known) + len(m.static)
	m.lock.Unlock()
	stage := "waiting-snapshot"
	switch {
	case recent:
		stage = "exchanging"
	case m.config.Mode == "private" && len(m.static) == 0:
		stage = "no-private-peers"
	case m.config.Mode == "public" && known == 0 && m.router.RoutingTable().Size() == 0:
		stage = "dht-bootstrap"
	case known == 0:
		stage = "no-peers"
	case waiting > 0 && waiting >= known:
		stage = "retry-backoff"
	case n["direct"] == 0 && n["relayed"] == 0:
		stage = "connecting"
	}
	n["stage"] = stage
	relay := "not-required"
	if m.config.Mode == "public" {
		switch {
		case n["relayReservations"].(int) > 0:
			relay = "reserved"
		case reach == network.ReachabilityPublic:
			relay = "public"
		case n["relayCandidates"] == 0:
			relay = "no-candidates"
		default:
			relay = "awaiting-reservation"
		}
	}
	n["relayState"] = relay
}

// Only fields explicitly selected here may leave the detailed local status.
// Endpoint URLs, addresses, identities, log lines and timestamps are excluded.
func diagnostics(v map[string]any) map[string]any {
	pick := func(src map[string]any, keys ...string) map[string]any {
		out := map[string]any{}
		for _, k := range keys {
			if x, ok := src[k]; ok {
				out[k] = x
			}
		}
		return out
	}
	report := pick(v, "version", "mode", "state", "uptime", "routing", "topicPeers", "neighbors", "imports", "verified", "catalog")
	nw, _ := v["network"].(map[string]any)
	report["network"] = pick(nw, "stage", "reachability", "natTCP", "natUDP", "relayState", "direct", "relayed", "relayEnabled", "relayReservations", "relayCandidates", "relayOffers", "reservationsAccepted", "reservationErrors", "holePunches", "holePunchSuccess", "attempts", "failures", "lastFailure", "failureAgoSeconds", "backoff", "firstSnapshotMs", "firstImportMs", "pexLearned", "pexExchanges", "proven", "restored", "reconnects", "changes", "discoveries", "bootstrapRetries", "announcements", "announceErrors", "holePunchSkipped", "diversityRejected", "routeSaveErrors")
	for _, key := range []string{"rendezvous", "bucketAds", "relayAds"} {
		ad, _ := nw[key].(map[string]any)
		report["network"].(map[string]any)[key] = pick(ad, "lastError", "consecutiveFailures", "retryInSeconds")
	}
	remote, _ := v["remote"].(map[string]any)
	report["remote"] = pick(remote, "providers", "clients", "asked", "served", "trusted", "verified", "misses", "rejected")
	c, _ := v["cache"].(map[string]any)
	emergency, _ := c["emergency"].(map[string]any)
	report["emergency"] = pick(emergency, "enabled", "active", "peerExchange", "retained", "maxAgeHours")
	report["clockOK"] = c["clockOK"]
	report["strategy"] = c["strategy"]
	d, _ := c["dynamic"].(map[string]any)
	report["dynamic"] = pick(d, "mode", "active", "hits", "lookups", "promotions")
	stats, _ := v["statistics"].(map[string]any)
	report["resolver"] = pick(stats, "p2p", "bogus", "rejected")
	sources, _ := stats["sources"].(map[string]uint64)
	report["staleLocal"] = sources["stale"]
	report["stalePeer"] = sources["stale-peer"]
	ups, _ := v["upstreams"].([]endpointInfo)
	healthy := 0
	for _, u := range ups {
		if u.State == "up" {
			healthy++
		}
	}
	report["upstreams"] = map[string]int{"configured": len(ups), "healthy": healthy}
	return report
}

func (m *mesh) connectionChanged(id peer.ID, state network.Connectedness) {
	m.lock.Lock()
	_, seen := m.records[id]
	if s := m.links.routes[id]; s != nil {
		seen = true
		if state == network.Connected || state == network.Limited {
			s.Retry = time.Time{}
		}
	}
	m.lock.Unlock()
	if seen && state == network.NotConnected {
		m.wake()
	}
}
