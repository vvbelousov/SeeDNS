package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/miekg/dns"
	ma "github.com/multiformats/go-multiaddr"
)

func unsignedServer(t *testing.T, ip string) (string, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		b, _ := io.ReadAll(r.Body)
		var q dns.Msg
		if q.Unpack(b) != nil || len(q.Question) != 1 {
			w.WriteHeader(400)
			return
		}
		m := new(dns.Msg).SetReply(&q)
		rr, _ := dns.NewRR(q.Question[0].Name + " 120 IN A " + ip)
		m.Answer = []dns.RR{rr}
		raw, _ := m.Pack()
		_, _ = w.Write(raw)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, &calls
}
func remoteLab(t *testing.T, root []*dns.DS, n string, threshold int, urls ...string) (*mesh, []*mesh) {
	t.Helper()
	var providers []*mesh
	dst, _ := labCatalog(t, root, "tcp/0", nil, "off", func(c *Config) {
		priv, err := identity(c.Data)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := peer.IDFromPrivateKey(priv)
		for _, url := range urls {
			src, _ := labCatalog(t, root, "tcp/0", nil, url, func(s *Config) {
				popular(s)
				s.Remote.Clients = []string{id.String()}
				s.Remote.Domains = []string{n}
				if e := s.remoteDefaults(); e != nil {
					t.Fatal(e)
				}
			})
			providers = append(providers, src)
			c.Peers = append(c.Peers, src.addresses()...)
			c.Remote.Providers = append(c.Remote.Providers, src.h.ID().String())
		}
		popular(c)
		c.Remote.Threshold = threshold
		c.Remote.Domains = []string{n}
		c.Remote.MaxTTL = 15
		if e := c.remoteDefaults(); e != nil {
			t.Fatal(e)
		}
	})
	return dst, providers
}
func TestRemoteVerifiedAndPrivate(t *testing.T) {
	p, root := fixture(t)
	url, calls := proofServer(t, p)
	dst, src := remoteLab(t, root, p.Name, 0, url)
	r := dst.resolver
	for _, do := range []bool{false, true, true, true} {
		a := r.answer(t.Context(), question(p.Name, p.Type, do))
		if a.Rcode != 0 || a.AuthenticatedData != do || len(a.Answer) != map[bool]int{false: 1, true: 2}[do] || a.Answer[0].Header().Ttl > 15 {
			t.Fatal(a, dst.remote.status())
		}
	}
	if calls.Load() == 0 || dst.remote.asked.Load() != 1 || dst.remote.verified.Load() != 1 {
		t.Fatal(dst.remote.status())
	}
	for _, m := range []*mesh{dst, src[0]} {
		if m.resolver.maintain(t.Context()) || len(m.resolver.snapshot(nil)) != 0 || newResolver(m.resolver.db, m.config, root).inspect(p.Name, p.Type, true)["status"] != "miss" {
			t.Fatal("private result was published or persisted")
		}
	}
	rr := httptest.NewRecorder()
	dst.dashboard().ServeHTTP(rr, httptest.NewRequest("GET", "http://127.0.0.1/v1/cache?name=example.test&type=A", nil))
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), src[0].h.ID().String()) || !strings.Contains(rr.Body.String(), "remote-secure") {
		t.Fatal(rr.Body)
	}
	p.Chain[0] = []byte("broken")
	if r.remoteProof(p.Name, p.Type, []Proof{p}, src[0].h.ID()).until != 0 {
		t.Fatal("accepted invalid proof")
	}
}
func TestRemoteUnsignedPolicy(t *testing.T) {
	a, _ := unsignedServer(t, "192.0.2.7")
	b, _ := unsignedServer(t, "192.0.2.8")
	for _, test := range []struct {
		name      string
		threshold int
		urls      []string
		ok        bool
	}{
		{"default", 0, []string{a}, false}, {"explicit", 1, []string{a}, true}, {"agreement", 2, []string{a, a}, true}, {"conflict", 2, []string{a, b}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			dst, src := remoteLab(t, anchors, "vk.com.", test.threshold, test.urls...)
			r := dst.resolver
			q := question("vk.com.", dns.TypeA, true)
			ans := r.answer(t.Context(), q)
			if !test.ok {
				if ans.Rcode != dns.RcodeServerFailure || len(ans.Answer) != 0 {
					t.Fatal(ans)
				}
				return
			}
			if ans.Rcode != 0 || ans.AuthenticatedData || len(ans.Answer) != 1 || ans.Answer[0].Header().Ttl > 15 || dst.remote.trusted.Load() != 1 {
				t.Fatal(ans, dst.remote.status())
			}
			v := r.inspect("vk.com.", dns.TypeA, false)
			if v["source"] != "remote-trusted" || len(v["providers"].([]string)) != len(src) || len(r.snapshot(nil)) != 0 || len(r.trust.offers()) != 0 {
				t.Fatal(v)
			}
			if r.remoteLookup(t.Context(), "www.vk.com.", dns.TypeA).until > 0 || dst.remote.asked.Load() != uint64(len(src)) {
				t.Fatal("domain scope")
			}
		})
	}
}
func TestRemoteAuthorization(t *testing.T) {
	url, calls := unsignedServer(t, "192.0.2.7")
	dst, providers := remoteLab(t, anchors, "ya.ru.", 1, url)
	src := providers[0]
	other, _ := labCatalog(t, anchors, "tcp/0", nil, "off", func(c *Config) { c.Peers = src.addresses() })
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	if _, e := other.askRemote(ctx, src.h.ID(), "ya.ru.", dns.TypeA); e == nil {
		t.Fatal("unauthorized peer")
	}
	if _, e := dst.askRemote(ctx, src.h.ID(), "vk.com.", dns.TypeA); e == nil || calls.Load() != 0 {
		t.Fatal("unapproved name reached upstream")
	}
	id := dst.h.ID().String()
	for _, rc := range []RemoteConfig{
		{Providers: []string{id}, Threshold: 1}, {Providers: []string{id}, Threshold: 2}, {Clients: []string{id, id}}, {Domains: []string{"home.arpa"}}, {Domains: []string{"corp.example.org"}}, {Domains: []string{"internal.example.org"}}, {MaxTTL: 301},
	} {
		c := Config{Remote: rc, Forward: map[string]string{"corp.example.org.": "127.0.0.1:53"}, Exclude: []string{"internal.example.org."}}
		if c.remoteDefaults() == nil {
			t.Fatal(rc)
		}
	}
}
func TestOriginAndRefreshAfterExpiry(t *testing.T) {
	p, root := fixture(t)
	url, calls := proofServer(t, p)
	m, r := labCatalog(t, root, "tcp/0", nil, url)
	id := m.h.ID().String()
	if !r.acceptFrom(p, true, true, id) {
		t.Fatal("import")
	}
	k := key(p.Name, p.Type)
	rest := newResolver(r.db, m.config, root)
	out := rest.inspect(p.Name, p.Type, true)
	if out["origin"].(provenance).Peer != id || out["source"] != "disk" {
		t.Fatal(out)
	}
	p.Until = time.Now().Unix() - 10
	raw, cl, e := r.db.Get(r.storageKey(k))
	if e != nil {
		t.Fatal(e)
	}
	if strings.Contains(string(raw), id) {
		t.Fatal("provider leaked into proof")
	}
	cl.Close()
	storeExpired(t, rest, p)
	delete(rest.shared, k)
	if rest.maintain(t.Context()) || calls.Load() != 0 {
		t.Fatal("no demand")
	}
	for range 3 {
		rest.demand(k, time.Now().Unix())
	}
	if !rest.maintain(t.Context()) || calls.Load() == 0 || rest.origin(k, rest.shared[k].until).Peer != "" {
		t.Fatal("expired set not refreshed")
	}
	if e := rest.flush(); e != nil {
		t.Fatal(e)
	}
	if _, c, e := r.db.Get(r.originKey(k)); e == nil {
		c.Close()
		t.Fatal("metadata retained")
	}
}
func TestNetworkBackoff(t *testing.T) {
	var a announcementState
	if a.finish(time.Now(), context.DeadlineExceeded) != 15*time.Second || a.report()["lastError"] != "timeout" {
		t.Fatal(a.report())
	}
	a.finish(time.Now(), nil)
	if a.report()["consecutiveFailures"] != 0 {
		t.Fatal(a.report())
	}
	var p punchControl
	id := peer.ID("a")
	addr := []ma.Multiaddr{ma.StringCast("/ip4/127.0.0.1/tcp/1")}
	for range 3 {
		if p.FilterLocal(id, addr) == nil {
			t.Fatal("early throttle")
		}
		p.record(id, false)
	}
	if p.FilterLocal(id, addr) != nil || p.FilterLocal("b", addr) == nil {
		t.Fatal("backoff scope")
	}
	p.record(id, true)
	if p.FilterLocal(id, addr) == nil {
		t.Fatal("no reset")
	}
}

func TestMeshOnlyStaleDeadline(t *testing.T) {
	p, root := fixture(t)
	m, r := labCatalog(t, root, "tcp/0", nil, "off")
	storeExpired(t, r, p)
	b := bucket(key(p.Name, p.Type))
	// Simulate another request waiting on an unresponsive provider.
	m.routes.mu.Lock()
	m.routes.busy[b] = make(chan struct{})
	m.routes.mu.Unlock()
	start := time.Now()
	requireStale(t, r.answer(t.Context(), question(p.Name, p.Type, true)))
	elapsed := time.Since(start)
	t.Log("stale fallback", elapsed)
	if elapsed > time.Second {
		t.Fatal(elapsed)
	}
}
