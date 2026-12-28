package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cockroachdb/pebble"
	"github.com/miekg/dns"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sync/singleflight"
)

type cacheEntry struct {
	packet    []byte
	until     int64
	shared    bool
	source    string
	providers []string
}
type resolver struct {
	started      time.Time
	clockBad     atomic.Bool
	remoteLookup func(context.Context, string, uint16) cacheEntry
	staleLookup  func(context.Context, string, uint16) cacheEntry
	archive      map[string]int64
	validation   chan struct{}
	importCount  atomic.Uint64
	interests    map[string]interest
	pending      map[string]candidate
	exchange     exchangeStats
	lookup       func(context.Context, string, uint16) cacheEntry
	db           *pebble.DB
	roots        []*dns.DS
	cfg          Config
	pool         []*upstream
	stats        *statistics
	trust        *trustCache
	hot          map[string]uint64
	bytes        int64

	allowed                          map[string]bool
	mu                               sync.RWMutex
	private                          map[string]cacheEntry
	shared                           map[string]cacheEntry
	group                            singleflight.Group
	requests, hits, imports, invalid prometheus.Counter
	slots                            chan struct{}
}

func metric(name string) prometheus.Counter {
	return prometheus.NewCounter(prometheus.CounterOpts{Name: "seedns_" + name + "_total", Help: "SeeDNS " + name})
}
func newResolver(db *pebble.DB, c Config, roots []*dns.DS) *resolver {
	_ = c.sharingDefaults()
	_ = c.policyDefaults()
	if c.Remote.MaxTTL == 0 {
		c.Remote.MaxTTL = 60
	}
	if c.Resources.ram == 0 {
		_ = c.Resources.defaults()
	}
	r := &resolver{started: time.Now(), archive: map[string]int64{}, validation: make(chan struct{}, 4), interests: map[string]interest{}, pending: map[string]candidate{}, db: db, roots: roots, cfg: c, stats: newStatistics(db), hot: map[string]uint64{}, trust: newTrust(c), allowed: map[string]bool{}, private: map[string]cacheEntry{}, shared: map[string]cacheEntry{}, requests: metric("requests"), hits: metric("cache_hits"), imports: metric("peer_imports"), invalid: metric("rejected_proofs"), slots: make(chan struct{}, 32)}
	for _, raw := range c.endpoints() {
		u, _ := url.Parse(raw)
		r.pool = append(r.pool, &upstream{raw: raw, info: endpointInfo{Address: u.Scheme + "://" + u.Host, State: "unknown"}})
	}
	for _, name := range c.Catalog {
		for _, typ := range c.types() {
			k := key(name, typ)
			r.allowed[k] = true
			if p, ok := r.stored(k); ok && !r.retain(k, p, time.Now().Unix()) {
				r.accept(p, false, false)
			}
		}
	}
	r.restoreDynamic()

	return r
}
func key(name string, t uint16) string { return fmt.Sprintf("proof/%s/%d", strings.ToLower(name), t) }
func (r *resolver) accept(p Proof, persist, remote bool) bool {
	return r.acceptFrom(p, persist, remote, "")
}
func (r *resolver) acceptFrom(p Proof, persist, remote bool, provider string) bool {
	k := key(p.Name, p.Type)
	if !r.clockOK() || p.Name != strings.ToLower(p.Name) || (!r.allowed[k] && !r.cfg.dynamicName(p.Name, p.Type)) || p.Until <= time.Now().Unix() {
		return false
	}
	r.mu.RLock()
	stale := r.shared[k].until >= p.Until
	r.mu.RUnlock()
	if stale {
		return false
	}
	m, until, err := verify(p, r.roots, time.Now())
	if err != nil {
		r.invalid.Inc()
		r.stats.bogus.Add(1)
		return false
	}
	if p.Type == dns.TypeCNAME {
		target, ok := aliasTarget(m)
		if !ok || !r.cfg.publicName(target) {
			return false
		}
	}
	p.Until = until
	b, err := m.Pack()
	if err != nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.shared[k].until >= until || r.bytes+int64(len(b)-len(r.shared[k].packet)) > r.cfg.Resources.ram/4 {
		return false
	}
	if !r.allowed[k] && r.shared[k].until == 0 && len(r.shared) >= r.cfg.dynamicLimit() {
		count := 0
		var cold string
		for id, entry := range r.shared {
			if !r.allowed[id] {
				count++
				if cold == "" || r.interests[id].count < r.interests[cold].count || (r.interests[id].count == r.interests[cold].count && entry.until < r.shared[cold].until) {
					cold = id
				}
			}
		}
		if count >= r.cfg.dynamicLimit() {
			if remote && r.shared[cold].until >= until && r.interests[k].count == 0 {
				return false
			}
			if r.deletePublic(cold) != nil {
				return false
			}
			r.bytes -= int64(len(r.shared[cold].packet))
			delete(r.shared, cold)
		}
	}
	source := "upstream"
	if remote {
		source = "p2p"
	} else if !persist {
		source = "disk"
	}
	if !persist {
		provider = r.origin(k, until).Peer
	}
	var providers []string
	if provider != "" {
		providers = []string{provider}
	}
	if persist {
		if r.db.Metrics().DiskSpaceUsage()+maxProof > uint64(r.cfg.Resources.disk) {
			return false
		}
		p, err = cleanProof(p)
		if err != nil {
			return false
		}
		raw, e := json.Marshal(p)
		if e != nil || len(raw) > maxProof || r.savePublic(k, raw, provenance{source, provider, time.Now().Unix(), until}) != nil {
			return false
		}
	}
	// Do not retain duplicate per-DO copies of a newly public verified set.
	for _, suffix := range []string{"/true", "/false", "/remote"} {
		if prev, ok := r.private[k+suffix]; ok {
			r.bytes -= int64(len(prev.packet))
			delete(r.private, k+suffix)
		}
	}
	r.bytes += int64(len(b) - len(r.shared[k].packet))
	delete(r.archive, k)
	r.shared[k] = cacheEntry{b, until, true, source, providers}
	if remote {
		r.imports.Inc()
		r.importCount.Add(1)
	}
	return true
}

var httpClient = &http.Client{Timeout: 6 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func (r *resolver) warm(ctx context.Context) bool {
	if len(r.pool) == 0 || !r.clockOK() {
		return false
	}
	changed := false
	memo := map[string][]byte{}
	get := func(ctx context.Context, n string, t uint16) ([]byte, error) {
		k := key(n, t)
		if b, ok := memo[k]; ok {
			return b, nil
		}
		b, err := r.query(ctx, n, t, true)
		if err == nil && (t == dns.TypeDNSKEY || t == dns.TypeDS) && len(memo) < 512 && len(b) <= 16384 {
			memo[k] = b
		}
		return b, err
	}
	for _, k := range r.priorities() {
		if ctx.Err() != nil {
			break
		}
		r.mu.RLock()
		until := r.shared[k].until
		hot := r.hot[k]
		r.mu.RUnlock()
		if until > time.Now().Unix()+15+int64(min(hot, 45)) {
			continue
		}
		name, t := splitKey(k)
		p, err := makeProof(ctx, name, t, get)
		if err == nil && r.accept(p, true, false) {
			changed = true
		}
	}
	return r.warmTrusted(ctx) || changed
}
func splitKey(k string) (string, uint16) {
	parts := strings.Split(k, "/")
	v, _ := strconv.ParseUint(parts[2], 10, 16)
	return parts[1], uint16(v)
}
func (r *resolver) priorities() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	keys := make([]string, 0, len(r.allowed))
	for k := range r.allowed {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if r.shared[a].until != r.shared[b].until {
			return r.shared[a].until < r.shared[b].until
		}
		return r.hot[a] > r.hot[b]
	})
	for k, h := range r.hot {
		r.hot[k] = h / 2
	}
	return keys
}

// Keep ordinary answers local. A separate opt-in batch promotes eligible popular sets.
func (r *resolver) fetch(ctx context.Context, n string, t uint16, do bool) (cacheEntry, error) {
	local := r.cfg.local(n) != ""
	raw, err := r.query(ctx, n, t, do || (!local && portable[t]))
	if err != nil {
		return cacheEntry{}, err
	}
	var m dns.Msg
	if m.Unpack(raw) != nil {
		return cacheEntry{}, invalid
	}
	entry := cacheEntry{packet: raw, source: "upstream"}
	if local {
		entry.source = "local"
	} else {
		if !safeRecords(m.Answer) || !safeRecords(m.Ns) {
			r.stats.reject()
			return cacheEntry{}, invalid
		}
		if portable[t] && m.Rcode == 0 && len(m.Answer) > 0 {
			verified, e := r.verifiedAnswer(ctx, n, t, &m)
			if e == invalid {
				r.invalid.Inc()
				r.stats.bogus.Add(1)
				return cacheEntry{}, invalid
			}
			if e == nil && !verified.shared && r.cfg.Trust.PublishUnsigned {
				if a, ok := unsigned(n, t, &m); ok {
					r.stage(key(n, t), candidate{vote: &a, until: a.Until})
				}
			}
			if e != nil {
				return cacheEntry{}, invalid
			}
			if verified.shared {
				r.discardExpired(n, t)
				return verified, nil
			}
		}
	}
	if !local {
		r.discardExpired(n, t)
	}
	if m.Rcode == 0 && len(m.Answer) > 0 {
		ttl := uint32(300)
		for _, rr := range m.Answer {
			ttl = min(ttl, rr.Header().Ttl)
		}
		entry.until = time.Now().Unix() + int64(ttl)
	}
	if len(m.Answer) == 0 && (m.Rcode == dns.RcodeNameError || m.Rcode == dns.RcodeSuccess) {
		for _, rr := range m.Ns {
			if soa, ok := rr.(*dns.SOA); ok && soa.Hdr.Class == dns.ClassINET && dns.IsSubDomain(soa.Hdr.Name, n) {
				ttl := min(soa.Hdr.Ttl, soa.Minttl, uint32(300))
				for _, other := range m.Ns {
					ttl = min(ttl, other.Header().Ttl)
				}
				entry.until = time.Now().Unix() + int64(ttl)
				break
			}
		}
	}
	return entry, nil
}
func (r *resolver) putPrivate(k string, e cacheEntry) {
	if e.until <= time.Now().Unix() {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.bytes -= int64(len(r.private[k].packet))
	delete(r.private, k)
	for len(r.private) > 0 && (len(r.private) >= int(r.cfg.Resources.ram>>13) || r.bytes+int64(len(e.packet)) > r.cfg.Resources.ram/4) {
		for old, item := range r.private {
			r.bytes -= int64(len(item.packet))
			delete(r.private, old)
			break
		}
	}
	if r.bytes+int64(len(e.packet)) <= r.cfg.Resources.ram/4 {
		r.private[k] = e
		r.bytes += int64(len(e.packet))
	}
}
func (r *resolver) answer(ctx context.Context, q *dns.Msg) (out *dns.Msg) {
	start := time.Now()
	r.requests.Inc()
	source := "error"
	cached := false
	defer func() { r.stats.record(start, source, cached, out.Rcode) }()
	fail := func(code int) *dns.Msg { m := new(dns.Msg); m.SetRcode(q, code); m.AuthenticatedData = false; return m }
	if len(q.Question) != 1 || q.Opcode != dns.OpcodeQuery || q.Response {
		return fail(dns.RcodeFormatError)
	}
	question := q.Question[0]
	name := strings.ToLower(question.Name)
	typ := question.Qtype
	if question.Qclass != dns.ClassINET || typ == dns.TypeAXFR || typ == dns.TypeIXFR || typ == dns.TypeANY || special(name) && r.cfg.local(name) == "" {
		r.stats.reject()
		return fail(dns.RcodeRefused)
	}
	if !r.clockOK() && r.cfg.local(name) == "" {
		return fail(dns.RcodeServerFailure)
	}
	do := q.IsEdns0() != nil && q.IsEdns0().Do()
	k := key(name, typ)
	priv := fmt.Sprintf("%s/%t", k, do)
	now := time.Now().Unix()
	eligible := !r.allowed[k] && r.cfg.dynamicName(name, typ)
	r.mu.Lock()
	if eligible && (r.cfg.Sharing == "popular" || r.shared[k].until > now || r.shared[key(name, dns.TypeCNAME)].until > now) {
		r.demand(k, now)
	}
	if r.allowed[k] {
		r.hot[k]++
	}
	entry := r.shared[k]
	if entry.until <= now {
		entry = r.alias(name, typ, now)
	}
	if entry.until <= now {
		entry = r.private[priv]
	}
	if entry.until <= now {
		entry = r.private[k+"/remote"]
	}
	r.mu.Unlock()
	cached = entry.until > now
	if cached {
		r.hits.Inc()
		source = "cache"
		if entry.source == "p2p" || strings.HasPrefix(entry.source, "remote-") {
			source = entry.source
		}
	} else {
		v, err, _ := r.group.Do(priv, func() (any, error) {
			select {
			case r.slots <- struct{}{}:
				defer func() { <-r.slots }()
			default:
				return nil, fmt.Errorf("busy")
			}
			return r.resolve(ctx, name, typ, do)
		})
		if err != nil {
			return fail(dns.RcodeServerFailure)
		}
		entry = v.(cacheEntry)
		source = entry.source
		if strings.HasPrefix(source, "remote-") {
			r.putPrivate(k+"/remote", entry)
		} else if source == "upstream" || source == "local" {
			r.putPrivate(priv, entry)
		}
	}
	stale := source == "stale" || source == "stale-peer"
	if stale && !r.emergencyReady() || !r.clockOK() && r.cfg.local(name) == "" {
		return fail(dns.RcodeServerFailure)
	}
	var m dns.Msg
	if m.Unpack(entry.packet) != nil {
		return fail(dns.RcodeServerFailure)
	}
	m.Id = q.Id
	m.Question = q.Question
	m.RecursionAvailable = true
	m.RecursionDesired = q.RecursionDesired
	m.Authoritative = false
	m.AuthenticatedData = entry.shared && (do || q.AuthenticatedData)
	if !do && typ != dns.TypeRRSIG {
		strip := func(rrs []dns.RR) []dns.RR {
			keep := rrs[:0]
			for _, rr := range rrs {
				switch rr.Header().Rrtype {
				case dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNSEC3:
					if typ != rr.Header().Rrtype {
						continue
					}
				}
				keep = append(keep, rr)
			}
			return keep
		}
		m.Answer = strip(m.Answer)
		m.Ns = strip(m.Ns)
	}
	if entry.until > 0 {
		remaining := entry.until - time.Now().Unix()
		if remaining < 0 || remaining == 0 && (cached || stale || entry.shared || source == "trusted" || strings.HasPrefix(source, "remote-")) {
			return fail(dns.RcodeServerFailure)
		}
		for _, rr := range m.Answer {
			rr.Header().Ttl = min(rr.Header().Ttl, uint32(remaining))
		}
	}
	if entry.until > 0 && len(m.Answer) == 0 {
		remaining := max(0, entry.until-time.Now().Unix())
		for _, rr := range m.Ns {
			rr.Header().Ttl = min(rr.Header().Ttl, uint32(remaining))
		}
	} else if cached {
		m.Ns = nil
	}
	m.Extra = nil
	if q.IsEdns0() != nil {
		m.SetEdns0(1232, do)
		if stale {
			m.IsEdns0().Option = append(m.IsEdns0().Option, &dns.EDNS0_EDE{InfoCode: 3})
		}
	}
	return &m
}
func (r *resolver) ServeDNS(w dns.ResponseWriter, q *dns.Msg) {
	if !r.cfg.allow(w.RemoteAddr()) {
		r.stats.reject()
		_ = w.WriteMsg(new(dns.Msg).SetRcode(q, dns.RcodeRefused))
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
	defer cancel()
	m := r.answer(ctx, q)
	if strings.HasPrefix(w.RemoteAddr().Network(), "udp") {
		size := 512
		if opt := q.IsEdns0(); opt != nil {
			size = max(512, min(1232, int(opt.UDPSize())))
		}
		m.Truncate(size)
	}
	_ = w.WriteMsg(m)
}

func cleanProof(p Proof) (Proof, error) {
	var err error
	p.Chain = append([][]byte(nil), p.Chain...)
	// Strip unrelated sections before storage and redistribution.
	for i, packet := range p.Chain {
		var clean dns.Msg
		if clean.Unpack(packet) != nil {
			return Proof{}, invalid
		}
		clean.MsgHdr = dns.MsgHdr{Response: true}
		clean.Question = nil
		clean.Ns = nil
		clean.Extra = nil
		p.Chain[i], err = clean.Pack()
		if err != nil {
			return Proof{}, invalid
		}
	}
	return p, nil
}
