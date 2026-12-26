package main

import (
	"context"
	"encoding/json"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/miekg/dns"
)

// Attestations are covered by the fresh v2 snapshot signature. Only direct
// observations from explicitly pinned identities count, never forwarded votes.
type attestation struct {
	Name  string
	Type  uint16
	IPs   []string
	Until int64
}
type trustCache struct {
	sync.Mutex
	publishers map[peer.ID]bool
	threshold  int
	allowed    map[string]bool
	local      map[string]attestation
	votes      map[string]map[peer.ID]attestation
}

func newTrust(c Config) *trustCache {
	t := &trustCache{publishers: map[peer.ID]bool{}, threshold: c.Trust.Threshold, allowed: map[string]bool{}, local: map[string]attestation{}, votes: map[string]map[peer.ID]attestation{}}
	for _, s := range c.Trust.Publishers {
		id, e := peer.Decode(s)
		if e == nil {
			t.publishers[id] = true
		}
	}
	for _, n := range c.Trust.Domains {
		for _, typ := range []uint16{dns.TypeA, dns.TypeAAAA} {
			t.allowed[key(n, typ)] = true
		}
	}
	return t
}
func (t *trustCache) observe(id peer.ID, a attestation) bool {
	k := key(a.Name, a.Type)
	now := time.Now().Unix()
	if !t.publishers[id] || !t.allowed[k] || a.Name != strings.ToLower(a.Name) || len(a.IPs) == 0 || len(a.IPs) > 16 || a.Until <= now || a.Until > now+300 {
		return false
	}
	for _, s := range a.IPs {
		ip, e := netip.ParseAddr(s)
		if e != nil || !publicIP(ip) || ip.Zone() != "" || ip.Is4In6() || ip.String() != s || ip.Is4() != (a.Type == dns.TypeA) {
			return false
		}
	}
	sort.Strings(a.IPs)
	t.Lock()
	defer t.Unlock()
	if t.votes[k] == nil {
		t.votes[k] = map[peer.ID]attestation{}
	}
	t.votes[k][id] = a
	return true
}
func (t *trustCache) lookup(k string) cacheEntry {
	t.Lock()
	defer t.Unlock()
	if t.threshold < 1 {
		return cacheEntry{}
	}
	groups := map[string][]attestation{}
	now := time.Now().Unix()
	for id, a := range t.votes[k] {
		if a.Until <= now {
			delete(t.votes[k], id)
			continue
		}
		s := strings.Join(a.IPs, ",")
		groups[s] = append(groups[s], a)
	}
	var result cacheEntry
	for _, group := range groups {
		if len(group) < t.threshold {
			continue
		}
		if result.until != 0 {
			return cacheEntry{}
		} // conflicting quorums
		a := group[0]
		until := a.Until
		for _, v := range group {
			until = min(until, v.Until)
		}
		m := question(a.Name, a.Type, false)
		m.Response = true
		for _, s := range a.IPs {
			ip := netip.MustParseAddr(s).AsSlice()
			h := dns.RR_Header{Name: a.Name, Rrtype: a.Type, Class: 1, Ttl: uint32(until - now)}
			if a.Type == dns.TypeA {
				m.Answer = append(m.Answer, &dns.A{Hdr: h, A: ip})
			} else {
				m.Answer = append(m.Answer, &dns.AAAA{Hdr: h, AAAA: ip})
			}
		}
		b, e := m.Pack()
		if e == nil {
			result = cacheEntry{b, until, false, "trusted"}
		}
	}
	return result
}
func (t *trustCache) offers() []json.RawMessage {
	t.Lock()
	defer t.Unlock()
	var offers []json.RawMessage
	for _, a := range t.local {
		if a.Until > time.Now().Unix() {
			b, _ := json.Marshal(a)
			offers = append(offers, b)
		}
	}
	return offers
}
func (r *resolver) warmTrusted(ctx context.Context) bool {
	changed := false
	for k := range r.trust.allowed {
		if ctx.Err() != nil {
			return changed
		}
		n, typ := splitKey(k)
		r.trust.Lock()
		prior := r.trust.local[k]
		r.trust.Unlock()
		if prior.Until > time.Now().Unix()+30 {
			continue
		}
		raw, err := r.query(ctx, n, typ, true)
		var m dns.Msg
		if err != nil || m.Unpack(raw) != nil || m.AuthenticatedData || m.Rcode != 0 || len(m.Answer) < 1 || len(m.Answer) > 16 || !safeRecords(m.Answer) {
			continue
		}
		a := attestation{Name: n, Type: typ, Until: time.Now().Unix() + 300}
		for _, rr := range m.Answer {
			h := rr.Header()
			if h.Class != 1 || h.Rrtype != typ || !strings.EqualFold(h.Name, n) {
				break
			}
			a.Until = min(a.Until, time.Now().Unix()+int64(h.Ttl))
			switch v := rr.(type) {
			case *dns.A:
				a.IPs = append(a.IPs, v.A.String())
			case *dns.AAAA:
				a.IPs = append(a.IPs, v.AAAA.String())
			}
		}
		if len(a.IPs) != len(m.Answer) {
			continue
		}
		r.trust.Lock()
		r.trust.local[k] = a
		r.trust.Unlock()
		changed = true
	}
	return changed
}
