package main

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
)

// Give the native DCUtR implementation a full three-attempt cycle.
// Keep working relay connections while a peer pair is cooling down.
type punchHistory struct {
	failures int
	retry    time.Time
}
type punchControl struct {
	mu      sync.Mutex
	states  map[peer.ID]punchHistory
	skipped atomic.Uint64
}

func (p *punchControl) record(id peer.ID, success bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if success {
		delete(p.states, id)
		return
	}
	if p.states == nil {
		p.states = make(map[peer.ID]punchHistory)
	}
	h := p.states[id]
	if len(p.states) >= 512 && h.failures == 0 {
		for k := range p.states {
			delete(p.states, k)
			break
		}
	}
	h.failures++
	if h.failures >= 3 {
		h.retry = time.Now().Add(time.Minute << min(h.failures-3, 4))
	}
	p.states[id] = h
}
func (p *punchControl) FilterLocal(id peer.ID, a []ma.Multiaddr) []ma.Multiaddr {
	p.mu.Lock()
	defer p.mu.Unlock()
	if time.Now().Before(p.states[id].retry) {
		p.skipped.Add(1)
		return nil
	}
	return a
}
func (p *punchControl) FilterRemote(_ peer.ID, a []ma.Multiaddr) []ma.Multiaddr { return a }
func (p *punchControl) reset()                                                  { p.mu.Lock(); clear(p.states); p.mu.Unlock() }

type announcementState struct {
	mu                              sync.Mutex
	failures                        int
	lastError                       string
	lastAttempt, lastSuccess, retry time.Time
}

func (a *announcementState) report() map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	return map[string]any{"consecutiveFailures": a.failures, "lastError": a.lastError, "lastAttempt": a.lastAttempt, "lastSuccess": a.lastSuccess, "retryInSeconds": max(0, int64(time.Until(a.retry).Seconds()))}
}
func (a *announcementState) finish(now time.Time, e error) time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.lastAttempt = now
	if e == nil {
		a.failures = 0
		a.lastSuccess = now
		a.lastError = ""
		a.retry = time.Time{}
		return 2 * time.Hour
	}
	a.failures++
	switch {
	case errors.Is(e, context.DeadlineExceeded):
		a.lastError = "timeout"
	case strings.Contains(e.Error(), "routing table") || strings.Contains(e.Error(), "find any peer"):
		a.lastError = "no-route"
	case strings.Contains(e.Error(), "address"):
		a.lastError = "address"
	default:
		a.lastError = "provide"
	}
	delay := 15 * time.Second << min(a.failures-1, 4)
	a.retry = now.Add(delay)
	return delay
}

func (m *mesh) announce(ctx context.Context, ns string, state *announcementState) time.Duration {
	task, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	_, e := m.disc.Advertise(task, ns)
	if ctx.Err() != nil {
		return 0
	}
	delay := state.finish(time.Now(), e)
	if e != nil {
		m.links.announceErrors.Add(1)
		slog.Warn("DHT advertisement failed", "group", ns, "error", e, "retry", delay)
	} else if ns == room {
		m.links.announcements.Add(1)
	} else if ns != room+".relay" {
		m.resolver.exchange.announcements.Add(1)
	}
	return delay
}

// A private node can have hundreds of DHT contacts before AutoRelay has
// supplied a single usable address. Avoid repeatedly advertising empty routes.
func (m *mesh) readyToAnnounce() bool {
	return m.router.RoutingTable().Size() > 0 && len(filterRoutes(m.h.Addrs(), m.config.lab)) > 0
}
func (m *mesh) advertiseLoop(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	var next, nextRelay time.Time
	var prior string
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			if !m.readyToAnnounce() {
				continue
			}
			current := m.advertisement()
			if current != prior || !now.Before(next) {
				prior = current
				delay := m.announce(ctx, room, &m.roomAds)
				next = time.Now().Add(delay)
				if m.relayPublic() {
					nextRelay = time.Time{}
				}
			}
			if m.relayPublic() && !time.Now().Before(nextRelay) {
				delay := m.announce(ctx, room+".relay", &m.relayAds)
				nextRelay = time.Now().Add(delay)
			}
		}
	}
}
