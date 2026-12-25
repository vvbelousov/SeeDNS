package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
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
	packet []byte
	until  int64
	shared bool
}
type resolver struct {
	importCount                      atomic.Uint64
	db                               *pebble.DB
	roots                            []*dns.DS
	upstream                         string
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
	r := &resolver{db: db, roots: roots, upstream: c.DoH, allowed: map[string]bool{}, private: map[string]cacheEntry{}, shared: map[string]cacheEntry{}, requests: metric("requests"), hits: metric("cache_hits"), imports: metric("peer_imports"), invalid: metric("rejected_proofs"), slots: make(chan struct{}, 32)}
	for _, name := range c.Catalog {
		for _, typ := range []uint16{dns.TypeA, dns.TypeAAAA} {
			k := key(name, typ)
			r.allowed[k] = true
			if b, closer, e := db.Get([]byte(k)); e == nil {
				var p Proof
				err := json.Unmarshal(b, &p)
				closer.Close()
				if err == nil {
					r.accept(p, false, false)
				}
			}
		}
	}
	return r
}
func key(name string, t uint16) string { return fmt.Sprintf("proof/%s/%d", strings.ToLower(name), t) }
func (r *resolver) accept(p Proof, persist, remote bool) bool {
	k := key(p.Name, p.Type)
	if p.Name != strings.ToLower(p.Name) || !r.allowed[k] || p.Until <= time.Now().Unix() {
		return false
	}
	m, until, err := verify(p, r.roots, time.Now())
	if err != nil {
		r.invalid.Inc()
		return false
	}
	p.Until = until
	b, err := m.Pack()
	if err != nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.shared[k].until >= until {
		return false
	}
	if persist {
		p.Chain = append([][]byte(nil), p.Chain...)
		// Strip unrelated sections before storage and redistribution.
		for i, packet := range p.Chain {
			var clean dns.Msg
			if clean.Unpack(packet) != nil {
				return false
			}
			clean.MsgHdr = dns.MsgHdr{Response: true}
			clean.Question = nil
			clean.Ns = nil
			clean.Extra = nil
			p.Chain[i], err = clean.Pack()
			if err != nil {
				return false
			}
		}
		raw, e := json.Marshal(p)
		if e != nil || len(raw) > maxProof || r.db.Set([]byte(k), raw, pebble.Sync) != nil {
			return false
		}
	}
	r.shared[k] = cacheEntry{b, until, true}
	if remote {
		r.imports.Inc()
		r.importCount.Add(1)
	}
	return true
}

var httpClient = &http.Client{Timeout: 6 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func (r *resolver) query(ctx context.Context, name string, t uint16, do bool) ([]byte, error) {
	if r.upstream == "off" {
		return nil, fmt.Errorf("offline")
	}
	q := new(dns.Msg)
	q.SetQuestion(name, t)
	q.Id = 0
	if do {
		q.SetEdns0(1232, true)
	}
	wire, e := q.Pack()
	if e != nil {
		return nil, e
	}
	req, e := http.NewRequestWithContext(ctx, "POST", r.upstream, bytes.NewReader(wire))
	if e != nil {
		return nil, e
	}
	req.Header.Set("Accept", "application/dns-message")
	req.Header.Set("Content-Type", "application/dns-message")
	res, e := httpClient.Do(req)
	if e != nil {
		return nil, e
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, fmt.Errorf("DoH HTTP %d", res.StatusCode)
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, 65536))
	if e != nil {
		return nil, e
	}
	var m dns.Msg
	if len(raw) > 65535 || m.Unpack(raw) != nil || !m.Response || m.Truncated || m.Id != 0 || len(m.Question) != 1 || m.Question[0] != q.Question[0] {
		return nil, invalid
	}
	return raw, nil
}

func (r *resolver) warm(ctx context.Context) bool {
	if r.upstream == "off" {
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
		if err == nil {
			memo[k] = b
		}
		return b, err
	}
	for k := range r.allowed {
		if ctx.Err() != nil {
			break
		}
		r.mu.RLock()
		until := r.shared[k].until
		r.mu.RUnlock()
		if until > time.Now().Unix()+45 {
			continue
		}
		name, t := splitKey(k)
		p, err := makeProof(ctx, name, t, get)
		if err == nil && r.accept(p, true, false) {
			changed = true
		}
	}
	return changed
}
func splitKey(k string) (string, uint16) {
	parts := strings.Split(k, "/")
	if parts[2] == "1" {
		return parts[1], dns.TypeA
	}
	return parts[1], dns.TypeAAAA
}

func (r *resolver) answer(ctx context.Context, q *dns.Msg) *dns.Msg {
	r.requests.Inc()
	fail := func(code int) *dns.Msg { m := new(dns.Msg); m.SetRcode(q, code); m.AuthenticatedData = false; return m }
	if len(q.Question) != 1 || q.Opcode != dns.OpcodeQuery || q.Response {
		return fail(dns.RcodeFormatError)
	}
	question := q.Question[0]
	name := strings.ToLower(question.Name)
	typ := question.Qtype
	if question.Qclass != dns.ClassINET || typ == dns.TypeAXFR || typ == dns.TypeIXFR || typ == dns.TypeANY {
		return fail(dns.RcodeRefused)
	}
	do := q.IsEdns0() != nil && q.IsEdns0().Do()
	k := key(name, typ)
	priv := fmt.Sprintf("%s/%t", k, do)
	now := time.Now().Unix()
	r.mu.RLock()
	entry := r.shared[k]
	if entry.until <= now {
		entry = r.private[priv]
	}
	r.mu.RUnlock()
	cached := entry.until > now
	if cached {
		r.hits.Inc()
	} else {
		v, err, _ := r.group.Do(priv, func() (any, error) {
			select {
			case r.slots <- struct{}{}:
				defer func() { <-r.slots }()
			default:
				return nil, fmt.Errorf("busy")
			}
			return r.query(ctx, name, typ, do)
		})
		if err != nil {
			return fail(dns.RcodeServerFailure)
		}
		entry.packet = v.([]byte)
	}
	var m dns.Msg
	if m.Unpack(entry.packet) != nil {
		return fail(dns.RcodeServerFailure)
	}
	if !cached && m.Rcode == 0 && len(m.Answer) > 0 {
		ttl := uint32(300)
		for _, rr := range m.Answer {
			ttl = min(ttl, rr.Header().Ttl)
		}
		if ttl > 0 {
			entry.until = now + int64(ttl)
			r.mu.Lock()
			if len(r.private) >= 4096 {
				for old := range r.private {
					delete(r.private, old)
					break
				}
			}
			r.private[priv] = entry
			r.mu.Unlock()
		}
	}
	m.Id = q.Id
	m.Question = q.Question
	m.RecursionAvailable = true
	m.RecursionDesired = q.RecursionDesired
	m.Authoritative = false
	m.AuthenticatedData = entry.shared && (do || q.AuthenticatedData)
	if entry.shared && !do {
		m.Answer = m.Answer[:len(m.Answer)-1]
	}
	if cached {
		remaining := uint32(entry.until - now)
		for _, rr := range m.Answer {
			rr.Header().Ttl = min(rr.Header().Ttl, remaining)
		}
		m.Ns = nil
	}
	m.Extra = nil
	if q.IsEdns0() != nil {
		m.SetEdns0(1232, do)
	}
	return &m
}
func (r *resolver) ServeDNS(w dns.ResponseWriter, q *dns.Msg) {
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
