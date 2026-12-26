package main

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/host/autorelay"
	"github.com/libp2p/go-libp2p/p2p/net/swarm"
	ma "github.com/multiformats/go-multiaddr"
	manet "github.com/multiformats/go-multiaddr/net"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/time/rate"
)

type routeState struct {
	Seen, Success, Retry, Pex time.Time
	Failures                  int
	Source                    string
	Ticket                    []byte
}
type savedRoute struct {
	Peer    peer.AddrInfo
	Success time.Time
}

type connectivity struct {
	diversityRejected atomic.Uint64
	// Guarded by mesh.lock. Public routes and configured peers have separate budgets.
	routes                                map[peer.ID]*routeState
	lastFailure                           string
	failedAt                              time.Time
	pexLimit                              *rate.Limiter
	relayPool                             relayPool
	tcpNAT, udpNAT                        atomic.Int32
	pexLearned, pexExchanges              atomic.Uint64
	restored, reconnects, changes         atomic.Uint64
	discoveries, bootstrap, announcements atomic.Uint64
	announceErrors, storeErrors           atomic.Uint64
}

func (m *mesh) initConnectivity() {
	m.links.routes = make(map[peer.ID]*routeState)
	m.links.pexLimit = rate.NewLimiter(1, 4)
	m.links.relayPool.entries = make(map[peer.ID]relayCandidate)
}

// Restrict advertised routes to literal public IPs, TCP or QUIC v1 and at
// most one explicit Circuit Relay v2 hop. Never forward DNS or LAN addresses.
func validRoute(a ma.Multiaddr, lab bool) bool {
	if len(a) < 2 || len(a) > 5 || len(a.Bytes()) > 256 {
		return false
	}
	if a[0].Protocol().Code != ma.P_IP4 && a[0].Protocol().Code != ma.P_IP6 {
		return false
	}
	if !manet.IsPublicAddr(a) && !(lab && manet.IsIPLoopback(a)) {
		return false
	}
	if a[1].Value() == "0" {
		return false
	}
	n := 2
	switch a[1].Protocol().Code {
	case ma.P_TCP:
	case ma.P_UDP:
		if len(a) < 3 || a[2].Protocol().Code != ma.P_QUIC_V1 {
			return false
		}
		n++
	default:
		return false
	}
	return len(a) == n || len(a) == n+2 && a[n].Protocol().Code == ma.P_P2P && a[n+1].Protocol().Code == ma.P_CIRCUIT
}
func filterRoutes(addrs []ma.Multiaddr, lab bool) []ma.Multiaddr {
	var direct, via []ma.Multiaddr
	for _, a := range addrs {
		if !validRoute(a, lab) {
			continue
		}
		if a[len(a)-1].Protocol().Code == ma.P_CIRCUIT {
			if len(via) < 4 && !ma.Contains(via, a) {
				via = append(via, a)
			}
		} else if len(direct) < 4 && !ma.Contains(direct, a) {
			direct = append(direct, a)
		}
	}
	return append(direct, via...)
}

type relayCandidate struct {
	p         peer.AddrInfo
	expires   time.Time
	volunteer bool
}
type reservations struct {
	autorelay.MetricsTracer
	accepted, rejected atomic.Uint64
}

func (t *reservations) ReservationRequestFinished(refresh bool, err error) {
	if err != nil {
		t.rejected.Add(1)
	} else if !refresh {
		t.accepted.Add(1)
	}
}

type relayPool struct {
	tracker reservations
	mu      sync.Mutex
	entries map[peer.ID]relayCandidate
	offered atomic.Uint64
}

func (r *relayPool) add(p peer.AddrInfo, volunteer, lab bool) {
	var good []ma.Multiaddr
	for _, a := range filterRoutes(p.Addrs, lab) {
		if a[len(a)-1].Protocol().Code != ma.P_CIRCUIT {
			good = append(good, a)
		}
	}
	if len(good) == 0 || p.ID == "" {
		return
	}
	p.Addrs = good
	r.mu.Lock()
	defer r.mu.Unlock()
	if prev, ok := r.entries[p.ID]; ok {
		volunteer = volunteer || prev.volunteer
	} else if len(r.entries) >= 32 {
		var victim peer.ID
		for id, v := range r.entries {
			if !volunteer && v.volunteer && time.Now().Before(v.expires) {
				continue
			}
			if victim == "" || v.expires.Before(r.entries[victim].expires) {
				victim = id
			}
		}
		if victim == "" {
			return
		}
		delete(r.entries, victim)
	}
	r.entries[p.ID] = relayCandidate{p, time.Now().Add(10 * time.Minute), volunteer}
}
func (r *relayPool) candidates() []relayCandidate {
	r.mu.Lock()
	defer r.mu.Unlock()
	var list []relayCandidate
	for id, v := range r.entries {
		if time.Now().After(v.expires) {
			delete(r.entries, id)
			continue
		}
		list = append(list, v)
	}
	sort.SliceStable(list, func(i, j int) bool { return list[i].volunteer && !list[j].volunteer })
	return list
}
func (r *relayPool) source(ctx context.Context, n int) <-chan peer.AddrInfo {
	out := make(chan peer.AddrInfo, n)
	defer close(out)
	for _, v := range r.candidates() {
		if len(out) == n || ctx.Err() != nil {
			break
		}
		out <- v.p
		r.offered.Add(1)
	}
	return out
}
func (r *relayPool) options() []autorelay.Option {
	r.tracker.MetricsTracer = autorelay.NewMetricsTracer(autorelay.WithRegisterer(prometheus.NewRegistry()))
	return []autorelay.Option{autorelay.WithMetricsTracer(&r.tracker), autorelay.WithMinCandidates(1), autorelay.WithMaxCandidates(6), autorelay.WithNumRelays(2), autorelay.WithMinInterval(12 * time.Second), autorelay.WithBackoff(2 * time.Minute), autorelay.WithMaxCandidateAge(10 * time.Minute)}
}

func (m *mesh) stateLocked(id peer.ID) *routeState {
	s := m.links.routes[id]
	if s == nil {
		s = &routeState{}
		m.links.routes[id] = s
	}
	return s
}
func (m *mesh) forgetLocked(id peer.ID) {
	delete(m.known, id)
	delete(m.links.routes, id)
}

// A failed dial is not a departure. Retain proven paths across WAN outages.
func (m *mesh) learn(p peer.AddrInfo, source string) bool {
	if m.config.Mode != "public" || p.ID == "" || p.ID == m.h.ID() {
		return false
	}
	p.Addrs = filterRoutes(p.Addrs, m.config.lab)
	if len(p.Addrs) == 0 {
		return false
	}
	now := time.Now()
	m.lock.Lock()
	defer m.lock.Unlock()
	old, exists := m.known[p.ID]
	if !m.config.lab && !diverse(m.known, p) {
		m.links.diversityRejected.Add(1)
		return false
	}
	if !exists && len(m.known) >= m.config.Resources.Peers {
		var victim peer.ID
		for id := range m.known {
			s := m.stateLocked(id)
			if !s.Success.IsZero() && now.Sub(s.Success) < 24*time.Hour {
				continue
			}
			if source == "pex" && s.Source != "pex" {
				continue
			}
			if victim == "" || s.Seen.Before(m.links.routes[victim].Seen) {
				victim = id
			}
		}
		if victim == "" {
			return false
		}
		m.forgetLocked(victim)
	}
	s := m.stateLocked(p.ID)
	newPath := !exists
	for _, a := range p.Addrs {
		if !ma.Contains(old.Addrs, a) {
			newPath = true
		}
	}
	if source == "pex" && exists && !newPath {
		return false
	}

	if source == "pex" && exists && !s.Success.IsZero() {
		// Keep the last working path ahead of unconfirmed introductions.
		p.Addrs = filterRoutes(append(append([]ma.Multiaddr(nil), old.Addrs...), p.Addrs...), m.config.lab)
	} else {
		p.Addrs = filterRoutes(append(p.Addrs, old.Addrs...), m.config.lab)
	}
	if newPath {
		s.Retry = time.Time{}
	}
	s.Seen = now
	if source != "pex" || !exists {
		s.Source = source
	}
	m.known[p.ID] = p
	return newPath
}
func (m *mesh) restoreRoutes() {
	if m.config.Mode != "public" {
		return
	}
	var rows []savedRoute
	if b, cl, e := m.resolver.db.Get([]byte("routes-v4")); e == nil {
		_ = json.Unmarshal(b, &rows)
		cl.Close()
	} else if b, cl, e := m.resolver.db.Get([]byte("neighbors")); e == nil {
		var prior []peer.AddrInfo
		_ = json.Unmarshal(b, &prior)
		cl.Close()
		for _, p := range prior {
			rows = append(rows, savedRoute{p, time.Now()})
		}
	}
	for _, v := range rows {
		if len(m.known) >= m.config.Resources.Peers {
			break
		}
		if time.Since(v.Success) > 24*time.Hour || v.Success.After(time.Now().Add(time.Minute)) {
			continue
		}
		if m.learn(v.Peer, "disk") {
			m.links.routes[v.Peer.ID].Success = v.Success
			m.links.restored.Add(1)
		}
	}
}
func (m *mesh) saveRoutes() {
	if m.config.Mode != "public" {
		return
	}
	var rows []savedRoute
	m.lock.Lock()
	for id, p := range m.known {
		s := m.links.routes[id]
		if s != nil && time.Since(s.Success) < 24*time.Hour {
			rows = append(rows, savedRoute{p, s.Success})
		}
	}
	m.lock.Unlock()
	sort.Slice(rows, func(i, j int) bool { return rows[i].Success.After(rows[j].Success) })
	b, e := json.Marshal(rows)
	if e != nil || m.resolver.db.Set([]byte("routes-v4"), b, nil) != nil {
		m.links.storeErrors.Add(1)
	}
}
func (m *mesh) targets() []peer.AddrInfo {
	m.lock.Lock()
	defer m.lock.Unlock()
	now := time.Now()
	var list []peer.AddrInfo
	seen := map[peer.ID]bool{}
	add := func(p peer.AddrInfo) {
		if seen[p.ID] {
			return
		}
		seen[p.ID] = true
		if s := m.links.routes[p.ID]; s != nil && now.Before(s.Retry) {
			return
		}
		list = append(list, p)
	}
	for _, p := range m.static {
		add(p)
	}
	for id, p := range m.known {
		s := m.stateLocked(id)
		if s.Seen.IsZero() {
			s.Seen = now
		}
		if now.Sub(s.Seen) > 30*time.Minute && now.Sub(s.Success) > 24*time.Hour {
			m.forgetLocked(id)
			continue
		}
		add(p)
	}
	for id := range m.records {
		if !seen[id] && len(m.h.Network().ConnsToPeer(id)) > 0 {
			add(peer.AddrInfo{ID: id})
		}
	}
	return list
}
func (m *mesh) afterPull(p peer.AddrInfo, err error) bool {
	now := time.Now()
	if err == nil {
		p.Addrs = append(append([]ma.Multiaddr{}, m.h.Peerstore().Addrs(p.ID)...), p.Addrs...)
		m.learn(p, "snapshot")
	}
	m.lock.Lock()
	defer m.lock.Unlock()
	if _, ok := m.known[p.ID]; !ok {
		configured := false
		for _, a := range m.static {
			if a.ID == p.ID {
				configured = true
				break
			}
		}
		if !configured {
			return false
		}
	}
	s := m.stateLocked(p.ID)
	if err != nil {
		s.Failures++
		s.Retry = now.Add(time.Second * 5 << min(s.Failures-1, 5))
		return false
	}
	if s.Failures > 0 {
		m.links.reconnects.Add(1)
	}
	s.Success = now
	s.Failures = 0
	s.Retry = time.Time{}
	if m.config.Mode == "public" && time.Since(s.Pex) > time.Minute {
		s.Pex = now
		return true
	}
	return false
}

func (m *mesh) syncBatch(ctx context.Context, targets []peer.AddrInfo) int {
	// No single unreachable neighbor should serialize all the other dials.
	successes := 0
	for len(targets) > 0 && successes < 3 && ctx.Err() == nil {
		n := min(3-successes, len(targets))
		ch := make(chan bool, n)
		for _, p := range targets[:n] {
			go func() {
				err := m.pull(ctx, p)
				if ctx.Err() == nil && m.afterPull(p, err) {
					m.exchangePeers(ctx, p.ID)
				}
				ch <- err == nil
			}()
		}
		for range n {
			if <-ch {
				successes++
			}
		}
		targets = targets[n:]
	}
	return successes
}
func (m *mesh) syncLoop(ctx context.Context) {
	var round int
	for ctx.Err() == nil {
		targets := m.targets()
		if len(targets) > 3 {
			i := round % len(targets)
			targets = append(targets[i:], targets[:i]...)
			round += 3
		}
		before := m.resolver.importCount.Load()
		n := m.syncBatch(ctx, targets[:min(8, len(targets), m.config.Resources.Peers)])
		if n > 0 {
			m.saveRoutes()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(3 * time.Second):
		}
		select {
		case <-ctx.Done():
			return
		case <-m.trigger:
		case <-time.After(m.nextSync(m.interval(n, m.resolver.importCount.Load() > before))):
		}
	}
}
func (m *mesh) networkChange() {
	m.links.changes.Add(1)
	m.lock.Lock()
	for _, s := range m.links.routes {
		s.Retry = time.Time{}
		s.Pex = time.Time{}
	}
	m.lock.Unlock()
	m.wake()
	select {
	case m.rediscover <- struct{}{}:
	default:
	}
}
func (m *mesh) failStage(stage string, err error) {
	if err == nil {
		return
	}
	switch {
	case strings.Contains(err.Error(), "no addresses"):
		stage = "no-address"
	case strings.Contains(err.Error(), "dial backoff"):
		stage = "dial-backoff"
	case strings.Contains(err.Error(), "connection refused"):
		stage = "refused"
	case strings.Contains(err.Error(), "protocols not supported"):
		stage = "protocol-mismatch"
	case strings.Contains(err.Error(), "deadline exceeded") || strings.Contains(err.Error(), "timeout"):
		stage += "-timeout"
	}
	m.lock.Lock()
	m.links.lastFailure = stage
	m.links.failedAt = time.Now()
	m.lock.Unlock()
}

// Keep libp2p's address ranking, including dual-stack ordering, but start TCP
// and relay fallbacks inside our 200ms foreground DNS budget.
func dialSchedule(addrs []ma.Multiaddr) []network.AddrDelay {
	ranked := swarm.DefaultDialRanker(addrs)
	for i := range ranked {
		ranked[i].Delay /= 5
	}
	return ranked
}

func (m *mesh) nextSync(delay time.Duration) time.Duration {
	m.lock.Lock()
	defer m.lock.Unlock()
	for _, s := range m.links.routes {
		if !s.Retry.IsZero() {
			delay = min(delay, max(time.Second, time.Until(s.Retry)))
		}
	}
	return delay
}
