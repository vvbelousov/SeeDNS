package main

import (
	"context"
	"fmt"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/miekg/dns"
)

type Emergency struct {
	Enabled *bool    `yaml:"enabled"`
	Hours   int      `yaml:"max_age_hours"`
	Peers   []string `yaml:"peers"`
}

func (e Emergency) enabled() bool { return e.Enabled == nil || *e.Enabled }
func (e Emergency) pinned(id peer.ID) bool {
	for _, s := range e.Peers {
		if p, err := peer.Decode(s); err == nil && id == p {
			return true
		}
	}
	return false
}
func (c *Config) policyDefaults() error {
	if c.Strategy == "" {
		c.Strategy = "adaptive"
	}
	switch c.Strategy {
	case "adaptive", "upstream-first", "peer-first":
	default:
		return fmt.Errorf("unknown strategy %q", c.Strategy)
	}
	if c.Emergency.Hours == 0 {
		c.Emergency.Hours = 24
	}
	if c.Emergency.Hours < 1 || c.Emergency.Hours > 72 {
		return fmt.Errorf("emergency.max_age_hours must be 1..72")
	}
	seen := map[peer.ID]bool{}
	for _, s := range c.Emergency.Peers {
		id, e := peer.Decode(s)
		if e != nil || seen[id] || len(seen) >= 8 || !c.Emergency.enabled() || c.Sharing == "off" {
			return fmt.Errorf("emergency exchange requires sharing, emergency enabled and up to 8 distinct pinned peers")
		}
		seen[id] = true
	}
	return nil
}

// Time discontinuities invalidate assumptions about cached validity intervals.
// Latch until an operator checks the clock and restarts the process.
func (r *resolver) clockOK() bool {
	if !r.started.IsZero() && (time.Now().Round(0).Sub(r.started.Round(0))-time.Since(r.started)).Abs() > time.Minute {
		r.clockBad.Store(true)
	}
	return !r.clockBad.Load()
}
func (r *resolver) offline() bool {
	for _, u := range r.pool {
		if u.status().DownSince.IsZero() {
			return false
		}
	}
	return true
}
func (r *resolver) emergencyReady() bool {
	if !r.cfg.Emergency.enabled() || !r.clockOK() {
		return false
	}
	for _, u := range r.pool {
		since := u.status().DownSince
		if since.IsZero() || time.Since(since) < 30*time.Second {
			return false
		}
	}
	return true
}

func (r *resolver) resolve(ctx context.Context, n string, t uint16, do bool) (cacheEntry, error) {
	if r.cfg.local(n) != "" {
		return r.fetch(ctx, n, t, do)
	}
	if !r.clockOK() {
		return cacheEntry{}, invalid
	}
	mesh := r.lookup != nil && r.cfg.dynamicName(n, t)
	first := mesh && (r.cfg.Strategy == "peer-first" || r.cfg.Strategy == "adaptive" && r.offline())
	if first {
		if v := r.lookup(ctx, n, t); v.until > time.Now().Unix() {
			return v, nil
		}
	}
	// Preserve a fallback budget even with a long list of slow providers.
	budget := 6 * time.Second
	remote := r.remoteLookup != nil && r.cfg.remoteName(n, t)
	if remote {
		budget = 3 * time.Second
	}
	upstreamCtx, cancel := context.WithTimeout(ctx, budget)
	v, err := r.fetch(upstreamCtx, n, t, do)
	cancel()
	if err == nil {
		return v, nil
	}
	if ctx.Err() != nil {
		return cacheEntry{}, invalid
	}
	if mesh && !first {
		if v := r.lookup(ctx, n, t); v.until > time.Now().Unix() && (err != invalid || v.shared) {
			return v, nil
		}
	}
	if err == invalid {
		return cacheEntry{}, invalid
	}
	if v := r.trust.lookup(key(n, t)); v.until > time.Now().Unix() {
		return v, nil
	}
	if remote {
		if v := r.remoteLookup(ctx, n, t); v.until > time.Now().Unix() {
			if v.shared {
				r.discardExpired(n, t)
			}
			return v, nil
		}
	}
	if r.emergencyReady() && (t == dns.TypeA || t == dns.TypeAAAA) {
		if v := r.expired(ctx, n, t); v.until > time.Now().Unix() {
			return v, nil
		}
	}
	return cacheEntry{}, err
}
