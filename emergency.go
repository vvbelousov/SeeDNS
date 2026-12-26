package main

import (
	"context"
	"encoding/json"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/miekg/dns"
)

const staleID protocol.ID = "/seedns/stale/1.0.0"

func (r *resolver) withinWindow(until, now int64) bool {
	return r.cfg.Emergency.enabled() && until > 0 && until <= now && until > now-int64(r.cfg.Emergency.Hours)*3600
}
func (r *resolver) eligibleArchive(n string, t uint16) bool {
	return (t == dns.TypeA || t == dns.TypeAAAA) && (r.allowed[key(n, t)] || r.cfg.dynamicName(n, t))
}

// Keep only the original, previously public proof. Never move a stale
// response back to the fresh cache. Caller holds mu or is in startup.
func (r *resolver) retain(k string, p Proof, now int64) bool {
	if k != key(p.Name, p.Type) || !r.eligibleArchive(p.Name, p.Type) || !r.withinWindow(p.Until, now) {
		return false
	}
	if !r.allowed[k] && len(r.archive) >= r.cfg.dynamicLimit()+len(r.allowed) {
		return false
	}
	r.archive[k] = p.Until
	return true
}

func (r *resolver) stored(k string) (Proof, bool) {
	var p Proof
	b, c, e := r.db.Get(r.storageKey(k))
	if e != nil {
		return p, false
	}
	defer c.Close()
	ok := len(b) <= maxProof && json.Unmarshal(b, &p) == nil && key(p.Name, p.Type) == k
	return p, ok
}

func (r *resolver) expire(now int64) {
	for k, until := range r.archive {
		if !r.withinWindow(until, now) {
			delete(r.archive, k)
			_ = r.db.Delete(r.storageKey(k), nil)
		}
	}
	for k, e := range r.shared {
		if e.until > now {
			continue
		}
		delete(r.shared, k)
		r.bytes -= int64(len(e.packet))
		if p, ok := r.stored(k); !ok || p.Until != e.until || !r.retain(k, p, now) {
			_ = r.db.Delete(r.storageKey(k), nil)
		}
	}
}

// The age bound and the cryptographic validity bound are independent.
// Recheck the entire chain at the current time. p is a value copy.
func (r *resolver) revalidate(p Proof, now time.Time, source string) cacheEntry {
	if !r.clockOK() || !r.eligibleArchive(p.Name, p.Type) || !r.withinWindow(p.Until, now.Unix()) {
		return cacheEntry{}
	}
	p.Until = min(now.Unix()+30, p.Until+int64(r.cfg.Emergency.Hours)*3600)
	msg, until, err := verify(p, r.roots, now)
	if err != nil {
		return cacheEntry{}
	}
	msg.AuthenticatedData = false
	b, err := msg.Pack()
	if err != nil {
		return cacheEntry{}
	}
	return cacheEntry{b, until, false, source}
}

func (r *resolver) expired(ctx context.Context, n string, t uint16) cacheEntry {
	if !r.eligibleArchive(n, t) {
		return cacheEntry{}
	}
	k := key(n, t)
	r.mu.RLock()
	indexed := r.archive[k] > 0 || r.shared[k].until > 0
	r.mu.RUnlock()
	if indexed {
		if p, ok := r.stored(k); ok {
			if v := r.revalidate(p, time.Now(), "stale"); v.until > 0 {
				return v
			}
		}
	}
	if r.staleLookup != nil && r.cfg.dynamicName(n, t) {
		return r.staleLookup(ctx, n, t)
	}
	return cacheEntry{}
}

func (r *resolver) staleSection(group byte) []json.RawMessage {
	out := []json.RawMessage{}
	if !r.clockOK() {
		return out
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	now := time.Now().Unix()
	size := 2
	add := func(k string, until int64) bool {
		if !r.withinWindow(until, now) || bucket(k) != group {
			return true
		}
		n, t := splitKey(k)
		if !r.eligibleArchive(n, t) || !r.cfg.dynamicName(n, t) {
			return true
		}
		raw, c, err := r.db.Get(r.storageKey(k))
		if err != nil {
			return true
		}
		defer c.Close()
		if len(raw) > maxProof || size+len(raw)+1 > maxSnapshot {
			return false
		}
		size += len(raw) + 1
		out = append(out, append([]byte(nil), raw...))
		return len(out) < 32
	}
	for k, e := range r.shared {
		if !add(k, e.until) {
			return out
		}
	}
	for k, until := range r.archive {
		if !add(k, until) {
			break
		}
	}
	return out
}

type staleQuery struct {
	name   string
	typ    uint16
	answer cacheEntry
}

func (m *mesh) remoteStale(parent context.Context, n string, t uint16) cacheEntry {
	if !m.routes.calls.Allow() {
		return cacheEntry{}
	}
	ctx, cancel := context.WithTimeout(parent, 1500*time.Millisecond)
	defer cancel()
	q := &staleQuery{name: n, typ: t}
	for _, s := range m.config.Emergency.Peers {
		id, e := peer.Decode(s)
		if e != nil || id == m.h.ID() {
			continue
		}
		p := peer.AddrInfo{ID: id}
		m.lock.Lock()
		if v, ok := m.known[id]; ok {
			p = v
		}
		m.lock.Unlock()
		for _, v := range m.static {
			if v.ID == id {
				p = v
				break
			}
		}
		task, stop := context.WithTimeout(ctx, 500*time.Millisecond)
		_ = m.transfer(task, p, bucket(key(n, t)), q)
		stop()
		if ctx.Err() != nil || q.answer.until > 0 {
			break
		}
	}
	return q.answer
}

// Expired data must not outlive a superseding direct response, including
// NXDOMAIN, NODATA and private positive responses that cannot be published.
func (r *resolver) discardExpired(n string, t uint16) {
	if !r.eligibleArchive(n, t) {
		return
	}
	k := key(n, t)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.archive[k] != 0 || r.shared[k].until != 0 && r.shared[k].until <= time.Now().Unix() {
		delete(r.archive, k)
		r.bytes -= int64(len(r.shared[k].packet))
		delete(r.shared, k)
		_ = r.db.Delete(r.storageKey(k), nil)
	}
}
