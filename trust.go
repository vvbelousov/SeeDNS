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
	cfg        Config
	publishers map[peer.ID]bool
	region     map[peer.ID]int
	threshold  int
	allowed    map[string]bool
	local      map[string]attestation
	votes      map[string]map[peer.ID]attestation
}

func newTrust(c Config) *trustCache {
	t := &trustCache{cfg: c, publishers: map[peer.ID]bool{}, threshold: c.Trust.Threshold, allowed: map[string]bool{}, local: map[string]attestation{}, votes: map[string]map[peer.ID]attestation{}}
	t.region = map[peer.ID]int{}
	for i, g := range c.Trust.Regions {
		for _, s := range g.Publishers {
			if id, e := peer.Decode(s); e == nil {
				t.region[id] = i
			}
		}
	}
	for _, s := range c.Trust.allPublishers() {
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
	if len(a.Name) > 255 || !t.publishers[id] || (!t.allowed[k] && (!t.cfg.Trust.Dynamic || !t.cfg.contributes(a.Name, a.Type) || t.static(a.Name))) || a.Name != strings.ToLower(a.Name) || len(a.IPs) == 0 || len(a.IPs) > 16 || a.Until <= now || a.Until > now+300 {
		return false
	}
	for _, s := range a.IPs {
		ip, e := netip.ParseAddr(s)
		if e != nil || !publicIP(ip) || ip.Zone() != "" || ip.Is4In6() || ip.String() != s || ip.Is4() != (a.Type == dns.TypeA) {
			return false
		}
	}
	sort.Strings(a.IPs)
	for i := 1; i < len(a.IPs); i++ {
		if a.IPs[i] == a.IPs[i-1] {
			return false
		}
	}
	t.Lock()
	defer t.Unlock()
	if t.votes[k] == nil {
		if !t.allowed[k] && len(t.votes) >= len(t.allowed)+t.cfg.dynamicLimit() {
			t.prune(now)
			if len(t.votes) >= len(t.allowed)+t.cfg.dynamicLimit() {
				return false
			}
		}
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
	for region := 0; region < max(1, len(t.cfg.Trust.Regions)); region++ {
		groups := map[string][]attestation{}
		voters := map[string][]string{}
		now := time.Now().Unix()
		for id, a := range t.votes[k] {
			if t.region[id] != region {
				continue
			}
			if a.Until <= now {
				delete(t.votes[k], id)
				continue
			}
			s := strings.Join(a.IPs, ",")
			groups[s] = append(groups[s], a)
			voters[s] = append(voters[s], id.String())
		}
		var result cacheEntry
		for ips, group := range groups {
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
				sort.Strings(voters[ips])
				result = cacheEntry{b, until, false, "trusted", voters[ips]}
			}
		}
		if result.until > 0 {
			return result
		}
	}
	return cacheEntry{}
}
func (t *trustCache) offers() []json.RawMessage { return t.offersFor(allBuckets) }
func (t *trustCache) offersFor(group byte) []json.RawMessage {
	t.Lock()
	defer t.Unlock()
	t.prune(time.Now().Unix())
	var offers []json.RawMessage
	for k, a := range t.local {
		if group != allBuckets && bucket(k) != group {
			continue
		}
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
		if err != nil || m.Unpack(raw) != nil {
			continue
		}
		a, ok := unsigned(n, typ, &m)
		if !ok {
			continue
		}
		r.trust.publish(a)
		changed = true
	}
	return changed
}
func unsigned(n string, typ uint16, m *dns.Msg) (attestation, bool) {
	var a attestation
	if (typ != dns.TypeA && typ != dns.TypeAAAA) || m.AuthenticatedData || m.Rcode != 0 || len(m.Answer) == 0 || len(m.Answer) > 16 || !safeRecords(m.Answer) {
		return a, false
	}
	now := time.Now().Unix()
	a = attestation{Name: n, Type: typ, Until: now + 300}
	for _, rr := range m.Answer {
		h := rr.Header()
		if h.Class != dns.ClassINET || h.Rrtype != typ || !strings.EqualFold(h.Name, n) {
			return a, false
		}
		a.Until = min(a.Until, now+int64(h.Ttl))
		switch v := rr.(type) {
		case *dns.A:
			a.IPs = append(a.IPs, v.A.String())
		case *dns.AAAA:
			a.IPs = append(a.IPs, v.AAAA.String())
		default:
			return a, false
		}
	}
	return a, a.Until > now
}
func (t *trustCache) static(n string) bool {
	for _, v := range t.cfg.Catalog {
		if n == v {
			return true
		}
	}
	return false
}
func (t *trustCache) publish(a attestation) {
	t.Lock()
	defer t.Unlock()
	t.prune(time.Now().Unix())
	k := key(a.Name, a.Type)
	if t.allowed[k] || t.cfg.Trust.PublishUnsigned && !t.static(a.Name) && (t.local[k].Until != 0 || len(t.local) < len(t.allowed)+t.cfg.dynamicLimit()) {
		t.local[k] = a
	}
}

// Caller holds the trust lock.
func (t *trustCache) prune(now int64) {
	for k, a := range t.local {
		if a.Until <= now {
			delete(t.local, k)
		}
	}
	for k, group := range t.votes {
		for id, a := range group {
			if a.Until <= now {
				delete(group, id)
			}
		}
		if len(group) == 0 {
			delete(t.votes, k)
		}
	}
}
func (t *trustCache) keys() []string {
	t.Lock()
	defer t.Unlock()
	t.prune(time.Now().Unix())
	keys := make([]string, 0, len(t.votes))
	for k := range t.votes {
		keys = append(keys, k)
	}
	return keys
}
