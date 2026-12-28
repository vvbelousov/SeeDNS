package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/cockroachdb/pebble"
	"github.com/miekg/dns"
	"golang.org/x/net/publicsuffix"
)

func (c *Config) sharingDefaults() error {
	if c.Sharing == "" {
		c.Sharing = "community"
	}
	if c.Sharing != "off" && c.Sharing != "community" && c.Sharing != "popular" {
		return fmt.Errorf("sharing must be off, community or popular")
	}
	if c.MinHits == 0 {
		c.MinHits = 3
	}
	if c.MinHits < 1 || c.MinHits > 1000 {
		return fmt.Errorf("min_hits must be 1..1000")
	}
	for i, n := range c.Exclude {
		v, e := domain(n)
		if e != nil {
			return e
		}
		c.Exclude[i] = v
	}
	return nil
}
func (c Config) excluded(name string) bool {
	for _, z := range c.Exclude {
		if dns.IsSubDomain(z, name) {
			return true
		}
	}
	return false
}

// Only ordinary hostnames under a recognized public suffix are eligible.
// Explicit local zones and operator exclusions always win.
func (c Config) publicName(name string) bool {
	n, e := domain(name)
	if e != nil || n != name || special(n) || c.local(n) != "" || c.excluded(n) || strings.Contains(n, "_") || dns.IsSubDomain("arpa.", n) {
		return false
	}
	if c.lab && dns.IsSubDomain("test.", name) {
		return true
	}
	s := strings.TrimSuffix(n, ".")
	suffix, icann := publicsuffix.PublicSuffix(s)
	return icann && s != suffix
}
func (c Config) contributes(n string, t uint16) bool {
	if t != dns.TypeA && t != dns.TypeAAAA || !c.publicName(n) {
		return false
	}
	s := strings.TrimSuffix(n, ".")
	base, e := publicsuffix.EffectiveTLDPlusOne(s)
	return e == nil && (s == base || s == "www."+base)
}
func (c Config) dynamicName(n string, t uint16) bool {
	if c.Sharing == "off" || !portable[t] || !c.publicName(n) {
		return false
	}
	for _, z := range c.Trust.Domains {
		if n == z {
			return false
		}
	}
	return true
}
func (c Config) dynamicLimit() int { return min(8192, max(64, int(c.Resources.ram>>18))) }

type interest struct {
	count   int
	expires int64
	retry   int64
}
type candidate struct {
	proofs []Proof
	vote   *attestation
	until  int64
}
type exchangeStats struct {
	lookups, hits, announcements, searches, promotions, refreshes atomic.Uint64
}

func (r *resolver) storageKey(k string) []byte {
	if r.allowed[k] {
		return []byte(k)
	}
	return []byte("dynamic/" + k)
}
func (r *resolver) restoreDynamic() {
	opts := &pebble.IterOptions{LowerBound: []byte("dynamic/"), UpperBound: []byte("dynamic0")}
	it, err := r.db.NewIter(opts)
	if err != nil {
		return
	}
	defer it.Close()
	for valid := it.First(); valid; valid = it.Next() {
		var p Proof
		if len(it.Value()) > maxProof || json.Unmarshal(it.Value(), &p) != nil || string(it.Key()) != "dynamic/"+key(p.Name, p.Type) || r.allowed[key(p.Name, p.Type)] || !r.retain(key(p.Name, p.Type), p, time.Now().Unix()) && !r.accept(p, false, false) {
			_ = r.db.Delete(it.Key(), nil)
			_ = r.db.Delete(append([]byte("origin/"), it.Key()...), nil)
		}
	}
}

// All demand counters stay in RAM. No client identity, name, or count is in
// the discovery key, the request, or the gossip hint.
func (r *resolver) demand(k string, now int64) {
	x := r.interests[k]
	if x.expires <= now {
		x = interest{expires: now + 600}
	}
	if x.count < r.cfg.MinHits {
		x.count++
	}
	if len(r.interests) < r.cfg.dynamicLimit() || r.interests[k].count != 0 {
		r.interests[k] = x
	}
}
func (r *resolver) stage(k string, v candidate) {
	if r.cfg.Sharing != "popular" || r.allowed[k] {
		return
	}
	n, t := splitKey(k)
	if !r.cfg.contributes(n, t) || !r.cfg.dynamicName(n, t) {
		return
	}
	total := 0
	for _, p := range v.proofs {
		if !r.cfg.contributes(p.Name, dns.TypeA) || !r.cfg.dynamicName(p.Name, p.Type) {
			return
		}
		for _, b := range p.Chain {
			total += len(b)
		}
	}
	if total > maxProof {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.interests[k].expires <= time.Now().Unix() {
		return
	}
	if _, ok := r.pending[k]; ok || len(r.pending) < min(256, r.cfg.dynamicLimit()/4) {
		r.pending[k] = v
	}
}
func (r *resolver) maintain(ctx context.Context) bool {
	if !r.clockOK() {
		return false
	}
	now := time.Now().Unix()
	r.mu.Lock()
	var promote []candidate
	var refresh []string
	r.expire(now)
	for k, x := range r.interests {
		if x.expires <= now {
			delete(r.interests, k)
			delete(r.pending, k)
			continue
		}
		v, ok := r.pending[k]
		if ok && v.until <= now {
			delete(r.pending, k)
			ok = false
		}
		if x.count < r.cfg.MinHits {
			continue
		}
		if ok && len(promote) < 16 {
			promote = append(promote, v)
			delete(r.pending, k)
			x.retry = now + min(10, max(2, (v.until-now)/3))
			r.interests[k] = x
			continue
		}
		// Never let an unsolicited import trigger a recursive outbound lookup.
		// Only refresh names with recent local demand and a verified public copy.
		if len(refresh) < 4 && x.retry <= now && len(r.pool) > 0 {
			e := r.shared[k]
			if r.cfg.Trust.PublishUnsigned && e.until <= now {
				r.trust.Lock()
				e.until = r.trust.local[k].Until
				r.trust.Unlock()
			}
			// An upstream cache can return the same expiry until its own TTL runs out.
			// Keep a short retry window only for recently demanded verified sets.
			expired := r.archive[k] > now-30 && r.archive[k] <= now
			if expired || e.until > now && e.until <= now+30 {
				refresh = append(refresh, k)
				x.retry = now + min(12, max(2, (e.until-now)/3))
				if expired {
					x.retry = now + 5
				}
				r.interests[k] = x
			}
		}
	}
	r.mu.Unlock()
	changed := false
	for _, v := range promote {
		if v.vote != nil {
			r.trust.publish(*v.vote)
			changed = true
			r.exchange.promotions.Add(1)
		}
		for _, p := range v.proofs {
			if r.accept(p, true, false) {
				changed = true
				r.exchange.promotions.Add(1)
			}
		}
	}
	for _, k := range refresh {
		if ctx.Err() != nil {
			break
		}
		n, t := splitKey(k)
		var observation *attestation
		p, err := makeProof(ctx, n, t, func(ctx context.Context, name string, typ uint16) ([]byte, error) {
			if r.cfg.local(name) != "" || r.cfg.excluded(name) {
				return nil, invalid
			}
			if name != n || typ != t {
				return r.material(ctx, name, typ)
			}
			raw, e := r.query(ctx, name, typ, true)
			if e == nil && n == name && typ == t && r.cfg.Trust.PublishUnsigned {
				var m dns.Msg
				if m.Unpack(raw) == nil {
					if a, ok := unsigned(n, t, &m); ok {
						observation = &a
					}
				}
			}
			return raw, e
		})
		if observation != nil {
			r.trust.Lock()
			prior := r.trust.local[k].Until
			r.trust.Unlock()
			// A signed record must never silently become an unsigned publication.
			if prior > 0 && observation.Until > prior {
				r.trust.publish(*observation)
				changed = true
				r.exchange.refreshes.Add(1)
			}
		}
		if err == nil && r.accept(p, true, false) {
			changed = true
			r.exchange.refreshes.Add(1)
		}
	}
	return changed
}
func (m *mesh) maintenance(ctx context.Context) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if m.resolver.maintain(ctx) {
				_ = m.topic.Publish(ctx, []byte("refresh"))
			}
		}
	}
}
func (r *resolver) dynamicStats() map[string]any {
	now := time.Now().Unix()
	r.mu.RLock()
	count := 0
	for k, v := range r.shared {
		if !r.allowed[k] && v.until > now {
			count++
		}
	}
	r.mu.RUnlock()
	s := &r.exchange
	return map[string]any{"mode": r.cfg.Sharing, "minHits": r.cfg.MinHits, "active": count, "limit": r.cfg.dynamicLimit(), "lookups": s.lookups.Load(), "hits": s.hits.Load(), "dhtSearches": s.searches.Load(), "advertisements": s.announcements.Load(), "promotions": s.promotions.Load(), "refreshes": s.refreshes.Load()}
}
