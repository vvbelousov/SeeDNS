package main

import (
	"context"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// Reuse key material in memory only. Revalidate it for every new answer.
// The remaining TTL in a reused packet must never reset to the original TTL.
func (r *resolver) material(ctx context.Context, n string, t uint16) ([]byte, error) {
	if r.cfg.local(n) != "" {
		return nil, invalid
	}
	k := "validation/" + key(n, t)
	r.mu.RLock()
	v := r.private[k]
	r.mu.RUnlock()
	var m dns.Msg
	if left := v.until - time.Now().Unix(); left > 0 && m.Unpack(v.packet) == nil {
		for _, rr := range m.Answer {
			rr.Header().Ttl = min(rr.Header().Ttl, uint32(left))
		}
		return m.Pack()
	}
	result, err, _ := r.group.Do(k, func() (any, error) {
		raw, e := r.query(ctx, n, t, true)
		if e == nil {
			if _, _, ok := rrset(raw, n, t); ok == nil && m.Unpack(raw) == nil {
				ttl := uint32(300)
				for _, rr := range m.Answer {
					ttl = min(ttl, rr.Header().Ttl)
				}
				r.putPrivate(k, cacheEntry{raw, time.Now().Unix() + int64(ttl), false, "validation", nil})
			}
		}
		return raw, e
	})
	if err != nil {
		return nil, err
	}
	return result.([]byte), nil
}

// Follow only complete, exact, individually signed links. Never query a
// CNAME target obtained from a peer, including during offline assembly.
func (r *resolver) verifiedAnswer(ctx context.Context, n string, t uint16, m *dns.Msg) (cacheEntry, error) {
	return r.buildAnswer(ctx, n, t, m, nil)
}
func (r *resolver) buildAnswer(ctx context.Context, n string, t uint16, m *dns.Msg, export *[]Proof) (cacheEntry, error) {
	if m == nil || len(m.Answer) > 128 {
		return cacheEntry{}, invalid
	}
	original := key(n, t)
	var proofs []Proof
	out := question(n, t, false)
	out.Response = true
	expiry := time.Now().Unix() + 3600
	seen := map[string]bool{}
	for i := 0; i < 9; i++ {
		if seen[n] || r.cfg.local(n) != "" || export != nil && !r.cfg.publicName(n) {
			return cacheEntry{}, invalid
		}
		seen[n] = true
		typ := t
		for _, rr := range m.Answer {
			if rr.Header().Rrtype == dns.TypeCNAME && strings.EqualFold(rr.Header().Name, n) {
				typ = dns.TypeCNAME
			}
		}
		part := question(n, typ, false)
		part.Response = true
		for _, rr := range m.Answer {
			if !strings.EqualFold(rr.Header().Name, n) {
				continue
			}
			sig, ok := rr.(*dns.RRSIG)
			if rr.Header().Rrtype == typ || ok && sig.TypeCovered == typ {
				part.Answer = append(part.Answer, rr)
			}
		}
		b, e := part.Pack()
		if e != nil {
			return cacheEntry{}, invalid
		}
		_, sigs, e := rrset(b, n, typ)
		if e != nil {
			for _, rr := range part.Answer {
				if _, signed := rr.(*dns.RRSIG); signed {
					return cacheEntry{}, invalid
				}
			}
			return cacheEntry{}, nil
		}
		if int(sigs[0].Labels) != dns.CountLabel(n) {
			return cacheEntry{}, nil
		}
		get := func(ctx context.Context, name string, kind uint16) ([]byte, error) {
			if name == n && kind == typ {
				return b, nil
			}
			if export != nil && r.cfg.excluded(name) {
				return nil, invalid
			}
			return r.material(ctx, name, kind)
		}
		proof, e := makeProof(ctx, n, typ, get)
		if e != nil {
			return cacheEntry{}, e
		}
		answer, until, e := verify(proof, r.roots, time.Now())
		if e != nil {
			return cacheEntry{}, e
		}
		proof.Until = until
		proofs = append(proofs, proof)
		out.Answer = append(out.Answer, answer.Answer...)
		expiry = min(expiry, until)
		if typ == t {
			packet, e := out.Pack()
			if export != nil {
				*export = proofs
			} else if e == nil {
				r.stage(original, candidate{proofs: proofs, until: expiry})
			}
			return cacheEntry{packet, expiry, true, "upstream", nil}, e
		}
		if len(answer.Answer) != 2 {
			return cacheEntry{}, invalid
		}
		target, ok := aliasTarget(answer)
		if !ok {
			return cacheEntry{}, invalid
		}
		n = target
	}
	return cacheEntry{}, invalid
}

// Called while holding the cache lock.
func (r *resolver) alias(n string, t uint16, now int64) cacheEntry {
	if t == dns.TypeCNAME || !portable[t] {
		return cacheEntry{}
	}
	if r.shared[key(n, dns.TypeCNAME)].until <= now {
		return cacheEntry{}
	}
	out := question(n, t, false)
	out.Response = true
	until := now + 3600
	source := "disk"
	var providers []string
	seen := map[string]bool{}
	for i := 0; i < 9; i++ {
		if seen[n] {
			return cacheEntry{}
		}
		seen[n] = true
		entry := r.shared[key(n, t)]
		alias := entry.until <= now
		if alias {
			entry = r.shared[key(n, dns.TypeCNAME)]
		}
		var m dns.Msg
		if entry.until <= now || m.Unpack(entry.packet) != nil {
			return cacheEntry{}
		}
		out.Answer = append(out.Answer, m.Answer...)
		until = min(until, entry.until)
		providers = append(providers, entry.providers...)
		if entry.source == "p2p" {
			source = "p2p"
		}
		if !alias {
			b, err := out.Pack()
			if err != nil || len(b) > 65535 {
				return cacheEntry{}
			}
			return cacheEntry{b, until, true, source, providers}
		}
		target, ok := aliasTarget(&m)
		if !ok {
			return cacheEntry{}
		}
		n = target
	}
	return cacheEntry{}
}

func aliasTarget(m *dns.Msg) (string, bool) {
	if m == nil || len(m.Answer) == 0 {
		return "", false
	}
	rr, ok := m.Answer[0].(*dns.CNAME)
	if !ok || rr == nil || rr.Target == "" {
		return "", false
	}
	return strings.ToLower(rr.Target), true
}
