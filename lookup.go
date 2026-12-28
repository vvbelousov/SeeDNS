package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/discovery"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"golang.org/x/time/rate"
)

const (
	bucketID    protocol.ID = "/seedns/bucket/3.0.0"
	bucketCount             = 32
	allBuckets  byte        = 255
)

// Keep apex, www and all RR types together, including common CNAME links.
func bucket(k string) byte {
	n, _ := splitKey(k)
	return sha256.Sum256([]byte(strings.TrimPrefix(n, "www.")))[0] % bucketCount
}
func namespace(b byte) string { return fmt.Sprintf("seedns.v3.pool.%02d", b) }

type routes struct {
	mu       sync.Mutex
	searches *rate.Limiter
	calls    *rate.Limiter
	busy     [bucketCount]chan struct{}
	after    [bucketCount]time.Time
}

func (m *mesh) startExchange(ctx context.Context) {
	m.routes.calls = rate.NewLimiter(6, 12)
	m.routes.searches = rate.NewLimiter(0.5, 2)
	m.h.SetStreamHandler(bucketID, m.handle)
	m.resolver.lookup = m.lookup

	if m.config.Mode == "public" {
		m.run(func() { m.provide(ctx) })
	}
}

// Announce only groups containing actual public records. Provider hints may
// outlive the records. The receiving peer independently verifies every reply.
func (m *mesh) provide(ctx context.Context) {
	var next [bucketCount]time.Time
	var prior string
	cursor := 0
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			if !m.readyToAnnounce() {
				continue
			}
			if curr := m.advertisement(); curr != prior {
				// Re-advertise active groups gradually when relay paths or WAN addresses change.
				prior = curr
				next = [bucketCount]time.Time{}
			}
			var ready [bucketCount]bool
			r := m.resolver
			r.mu.RLock()
			for k, v := range r.shared {
				if v.until > now.Unix()+5 {
					ready[bucket(k)] = true
				}
			}
			r.mu.RUnlock()
			r.trust.Lock()
			for k, v := range r.trust.local {
				if v.Until > now.Unix()+5 {
					ready[bucket(k)] = true
				}
			}
			r.trust.Unlock()
			for i := range bucketCount {
				b := (cursor + i) % bucketCount
				if !ready[b] || now.Before(next[b]) {
					continue
				}
				delay := m.announce(ctx, namespace(byte(b)), &m.bucketAds)
				next[b] = time.Now().Add(delay)
				cursor = (b + 1) % bucketCount
				break
			}
		}
	}
}

func (r *resolver) fromMesh(n string, t uint16) cacheEntry {
	now := time.Now().Unix()
	r.mu.RLock()
	defer r.mu.RUnlock()
	e := r.shared[key(n, t)]
	if e.until <= now {
		e = r.alias(n, t, now)
	}
	return e
}

// Coalesce by bucket so neither the DHT nor a provider receives a DNS
// question. Reserve most of the client's deadline for the encrypted upstream.
func (m *mesh) lookup(parent context.Context, n string, t uint16) cacheEntry {
	r := m.resolver
	if !r.cfg.dynamicName(n, t) {
		return cacheEntry{}
	}
	k := key(n, t)
	b := bucket(k)
	offline := r.offline()
	if offline {
		if e := r.trust.lookup(k); e.until > time.Now().Unix() {
			return e
		}
	}
	budget := 200 * time.Millisecond
	if offline {
		budget = 2500 * time.Millisecond
		r.mu.RLock()
		retained := r.archive[k] > 0 || r.shared[k].until > 0
		r.mu.RUnlock()
		if retained && r.emergencyReady() || r.remoteLookup != nil && r.cfg.remoteName(n, t) {
			budget = 350 * time.Millisecond
		}
	}
	ctx, cancel := context.WithTimeout(parent, budget)
	defer cancel()
	routes := &m.routes
	routes.mu.Lock()
	wait := routes.busy[b]
	lead := wait == nil && time.Now().After(routes.after[b]) && routes.calls.Allow()
	if lead {
		wait = make(chan struct{})
		routes.busy[b] = wait
	}
	routes.mu.Unlock()
	if lead {
		r.exchange.lookups.Add(1)
		m.findBucket(ctx, b, k, n, t, offline)
		routes.mu.Lock()
		routes.after[b] = time.Now().Add(time.Second)
		routes.busy[b] = nil
		close(wait)
		routes.mu.Unlock()
	} else if wait != nil {
		select {
		case <-ctx.Done():
		case <-wait:
		}
	}
	e := r.fromMesh(n, t)
	if offline && e.until <= time.Now().Unix() {
		e = r.trust.lookup(k)
	}
	if e.until > time.Now().Unix() {
		r.exchange.hits.Add(1)
	}
	return e
}
func (m *mesh) findBucket(parent context.Context, b byte, k, n string, t uint16, offline bool) {
	ctx, cancel := context.WithCancel(parent)
	var wg sync.WaitGroup

	m.lock.Lock()
	if m.closing {
		m.lock.Unlock()
		cancel()
		return
	}
	m.wg.Add(1)
	defer func() { cancel(); wg.Wait(); m.wg.Done() }()
	candidates := append([]peer.AddrInfo(nil), m.static...)
	for id := range m.records {
		if len(m.h.Network().ConnsToPeer(id)) > 0 {
			candidates = append(candidates, peer.AddrInfo{ID: id})
		}
	}
	for _, p := range m.known {
		if s := m.links.routes[p.ID]; s != nil && time.Now().Before(s.Retry) {
			continue
		}
		candidates = append(candidates, p)
	}
	m.lock.Unlock()
	if m.topic != nil {
		for _, id := range m.topic.ListPeers() {
			candidates = append(candidates, peer.AddrInfo{ID: id})
		}
	}
	seen := map[peer.ID]bool{}
	limit := max(5, len(m.resolver.trust.publishers))
	done := make(chan struct{}, limit)
	running := 0
	launch := func(p peer.AddrInfo) {
		if p.ID == m.h.ID() || seen[p.ID] || len(seen) >= limit {
			return
		}
		seen[p.ID] = true
		running++
		wg.Add(1)
		go func() { defer wg.Done(); _ = m.request(ctx, p, b); done <- struct{}{} }()
	}
	// A pinned quorum is useful only when enough authorized providers are contacted.
	if m.config.Trust.Dynamic {
		for _, p := range candidates {
			if m.resolver.trust.publishers[p.ID] {
				launch(p)
			}
		}
	}
	for _, p := range candidates {
		if len(seen) >= 3 {
			break
		}
		launch(p)
	}
	var found <-chan peer.AddrInfo
	// Do not launch an expensive DHT walk for each short-lived cache retry
	// when a connected peer is available and the fallback budget is small.
	short := false
	if until, ok := ctx.Deadline(); ok {
		short = running > 0 && time.Until(until) <= 350*time.Millisecond
	}
	if !short && m.config.Mode == "public" && m.router.RoutingTable().Size() > 0 && m.routes.searches.Allow() {
		m.resolver.exchange.searches.Add(1)
		found, _ = m.disc.FindPeers(ctx, namespace(b), discovery.Limit(8))
	}
	for running > 0 || found != nil {
		select {
		case <-ctx.Done():
			return
		case p, ok := <-found:
			if !ok {
				found = nil
				continue
			}
			p.Addrs = filterRoutes(p.Addrs, m.config.lab)
			if len(p.Addrs) > 0 {
				launch(p)
			}
			if len(seen) >= limit {
				found = nil
			}
		case <-done:
			running--
			now := time.Now().Unix()
			if m.resolver.fromMesh(n, t).until > now || offline && len(m.config.Trust.Regions) == 0 && m.resolver.trust.lookup(k).until > now {
				return
			}
		}
	}
}

func setRequestDeadline(ctx context.Context, s network.Stream) func() {
	deadline, _ := ctx.Deadline()
	_ = s.SetDeadline(minTime(deadline, time.Now().Add(8*time.Second)))
	stop := context.AfterFunc(ctx, func() { _ = s.Reset() })
	return func() { stop() }
}
func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
