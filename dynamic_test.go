package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/miekg/dns"
)

func proofServer(t *testing.T, p Proof) (string, *atomic.Int32) {
	t.Helper()
	wire := map[string][]byte{}
	for _, b := range p.Chain {
		var m dns.Msg
		if e := m.Unpack(b); e != nil {
			t.Fatal(e)
		}
		h := m.Answer[0].Header()
		wire[key(h.Name, h.Rrtype)] = b
	}
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		b, _ := io.ReadAll(r.Body)
		var q dns.Msg
		if q.Unpack(b) != nil || len(q.Question) != 1 {
			w.WriteHeader(400)
			return
		}
		var m dns.Msg
		if m.Unpack(wire[key(q.Question[0].Name, q.Question[0].Qtype)]) != nil {
			w.WriteHeader(404)
			return
		}
		m.Question = q.Question
		m.Id = q.Id
		raw, _ := m.Pack()
		_, _ = w.Write(raw)
	}))
	t.Cleanup(server.Close)
	return server.URL, &calls
}
func popular(c *Config)          { c.Sharing = "popular"; c.MinHits = 3 }
func info(m *mesh) peer.AddrInfo { return peer.AddrInfo{ID: m.h.ID(), Addrs: m.h.Addrs()} }

func TestPopularPromotionAndColdBootstrap(t *testing.T) {
	p, root := signedFixture(t, "www.example.test.", "A 192.0.2.77")
	url, calls := proofServer(t, p)
	src, r := labCatalog(t, root, "tcp/0", nil, url, popular)
	ctx := t.Context()
	q := question(p.Name, p.Type, true)
	for i := 1; i <= 3; i++ {
		if !r.answer(ctx, q).AuthenticatedData {
			t.Fatal("failed local verification")
		}
		if changed := r.maintain(ctx); changed != (i == 3) {
			t.Fatalf("promotion on query %d: %v", i, changed)
		}
	}
	if calls.Load() != int32(len(p.Chain)) || r.exchange.promotions.Load() != 1 {
		t.Fatal("unexpected origin requests")
	}
	records := r.snapshot(&bloom{})
	if len(records) != 1 {
		t.Fatal("no promoted record")
	}
	var proof Proof
	_ = json.Unmarshal(records[0], &proof)
	for _, wire := range proof.Chain {
		var m dns.Msg
		if m.Unpack(wire) != nil || len(m.Question)+len(m.Ns)+len(m.Extra) != 0 || m.Id != 0 {
			t.Fatal("unsanitized proof")
		}
	}
	dst, client := labCatalog(t, root, "tcp/0", nil, "off")
	if err := dst.pull(ctx, info(src)); err != nil {
		t.Fatal(err)
	}
	if len(client.allowed) > 0 || client.importCount.Load() != 1 || !client.answer(ctx, q).AuthenticatedData {
		t.Fatal("empty catalog failed")
	}
	if !newResolver(client.db, dst.config, root).answer(ctx, q).AuthenticatedData {
		t.Fatal("dynamic disk restore")
	}
	if e := client.flush(); e != nil || newResolver(client.db, dst.config, root).importsValue() != 0 {
		t.Fatal("dynamic flush")
	}
}
func TestPrivacyAndAdmission(t *testing.T) {
	cfg := Config{Sharing: "popular", Exclude: []string{"corp.example.org."}, Forward: map[string]string{"vpn.example.org.": "10.1.1.1:53"}}
	for _, n := range []string{"localhost.", "nas.home.arpa.", "private.lan.", "x.internal.", "_acme-challenge.example.org.", "secret.corp.example.org.", "vpn.example.org.", "1.0.0.127.in-addr.arpa.", "a.onion.", "foo.invalid.", "foo.test.", "bad/name.org."} {
		if cfg.dynamicName(n, dns.TypeA) {
			t.Errorf("leaked %q", n)
		}
	}
	for _, n := range []string{"uuid.example.org.", "foo.github.io.", "vpn.example.org.", "app.example.com."} {
		if cfg.contributes(n, dns.TypeAAAA) {
			t.Error("private host eligible", n)
		}
	}
	if !cfg.contributes("www.example.co.uk.", dns.TypeA) || cfg.contributes("example.org.", dns.TypeTXT) {
		t.Fatal("contribution filter")
	}
	p, root := fixture(t)
	for _, opt := range []func(*Config){func(c *Config) { c.Sharing = "off" }, func(c *Config) { c.Exclude = []string{"example.test."} }, func(c *Config) { c.Forward = map[string]string{"example.test.": "10.1.2.3:53"} }} {
		_, r := labCatalog(t, root, "tcp/0", nil, "off", opt)
		if r.accept(p, true, true) || len(r.snapshot(nil)) != 0 {
			t.Fatal("policy bypass")
		}
	}
	_, r := labCatalog(t, root, "tcp/0", nil, "off")
	p.Chain[len(p.Chain)-1][20] ^= 1
	if r.accept(p, true, true) || r.importCount.Load() != 0 {
		t.Fatal("accepted corrupt proof")
	}
}
func TestPeerBeforeUpstream(t *testing.T) {
	p, root := fixture(t)
	src, s := labCatalog(t, root, "tcp/0", nil, "off")
	if !s.accept(p, true, false) {
		t.Fatal("fixture")
	}
	url, calls := proofServer(t, p)
	dst, r := labCatalog(t, root, "tcp/0", nil, url, func(c *Config) { c.Strategy = "peer-first" })
	if e := dst.h.Connect(t.Context(), info(src)); e != nil {
		t.Fatal(e)
	}
	dst.lock.Lock()
	dst.known[src.h.ID()] = info(src)
	dst.lock.Unlock()
	if ans := r.answer(t.Context(), question(p.Name, p.Type, true)); !ans.AuthenticatedData || r.exchange.hits.Load() != 1 || calls.Load() != 0 {
		t.Fatalf("upstream calls %d, peer hits %d, response %v", calls.Load(), r.exchange.hits.Load(), ans)
	}
	if n := bucket(key(p.Name, p.Type)); len(s.section(&bloom{}, (n+1)%bucketCount)) != 0 || strings.Contains(namespace(n), p.Name) {
		t.Fatal("wrong bucket")
	}
}
func TestDHTGroupLookup(t *testing.T) {
	p, root := fixture(t)
	hub, _ := labCatalog(t, root, "tcp/0", nil, "off")
	src, s := labCatalog(t, root, "tcp/0", nil, "off")
	dst, r := labCatalog(t, root, "tcp/0", nil, "off")
	if !s.accept(p, true, false) {
		t.Fatal("seed")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	for _, m := range []*mesh{src, dst} {
		if e := m.h.Connect(ctx, info(hub)); e != nil {
			t.Fatal(e)
		}
	}
	for hub.router.RoutingTable().Size() < 2 || src.router.RoutingTable().Size() == 0 || dst.router.RoutingTable().Size() == 0 {
		if ctx.Err() != nil {
			t.Fatal("DHT routes")
		}
		time.Sleep(50 * time.Millisecond)
	}
	// Only announce the group to the shared router. The client never receives
	// the source address from the test or a list of domain names.
	b := bucket(key(p.Name, p.Type))
	if src.announce(ctx, namespace(b), &src.bucketAds) != 2*time.Hour || src.resolver.exchange.announcements.Load() != 1 {
		t.Fatal(src.bucketAds.report())
	}
	if r.importCount.Load() != 0 {
		t.Fatal("preloaded")
	}
	if a := r.answer(ctx, question(p.Name, p.Type, true)); !a.AuthenticatedData || r.exchange.searches.Load() == 0 || r.exchange.hits.Load() == 0 {
		t.Fatalf("DHT lookup %v %v", a, r.dynamicStats())
	}
}
func TestRefreshDrivenOnlyByDemand(t *testing.T) {
	p, root := fixture(t)
	url, calls := proofServer(t, p)
	_, r := labCatalog(t, root, "tcp/0", nil, url)
	p.Until = time.Now().Unix() + 20
	if !r.accept(p, true, true) {
		t.Fatal("fixture")
	}
	if r.maintain(t.Context()) || calls.Load() != 0 {
		t.Fatal("peer triggered outbound query")
	}
	for range 3 {
		r.answer(t.Context(), question(p.Name, p.Type, true))
	}
	if !r.maintain(t.Context()) || r.exchange.refreshes.Load() != 1 || calls.Load() == 0 {
		t.Fatal("refresh failed")
	}
}
func TestDynamicPublisherTrust(t *testing.T) {
	a, ar := labCatalog(t, anchors, "tcp/0", nil, "off", func(c *Config) { popular(c); c.Trust.PublishUnsigned = true })
	b, br := labCatalog(t, anchors, "tcp/0", nil, "off", func(c *Config) { popular(c); c.Trust.PublishUnsigned = true })
	dst, d := labCatalog(t, anchors, "tcp/0", nil, "off", func(c *Config) {
		c.UI = "127.0.0.1:53057"
		c.DNS = "127.0.0.1:53053"
		c.Trust = Trust{Dynamic: true, Publishers: []string{a.h.ID().String(), b.h.ID().String()}, Threshold: 2}
		if e := c.validate(); e != nil {
			t.Fatal(e)
		}
	})
	n := "unsigned.test."
	k := key(n, dns.TypeA)
	q := question(n, dns.TypeA, true)
	m := new(dns.Msg).SetReply(q)
	rr, _ := dns.NewRR("unsigned.test. 50 IN A 192.0.2.42")
	m.Answer = []dns.RR{rr}
	v, ok := unsigned(n, dns.TypeA, m)
	if !ok {
		t.Fatal("unsigned set")
	}
	for _, p := range []*resolver{ar, br} {
		p.mu.Lock()
		for range 3 {
			p.demand(k, time.Now().Unix())
		}
		p.mu.Unlock()
		p.stage(k, candidate{vote: &v, until: v.Until})
		if !p.maintain(t.Context()) {
			t.Fatal("not promoted")
		}
	}
	if e := dst.pull(t.Context(), info(a)); e != nil || d.trust.lookup(k).until > 0 {
		t.Fatal("single publisher accepted", e)
	}
	if e := dst.pull(t.Context(), info(b)); e != nil {
		t.Fatal(e)
	}
	ans := d.answer(t.Context(), q)
	if ans.AuthenticatedData || len(ans.Answer) != 1 || len(d.trust.offers()) > 0 || d.importsValue() != 0 {
		t.Fatal(ans)
	}
	v.Until = time.Now().Unix() - 1
	if d.trust.observe(a.h.ID(), v) {
		t.Fatal("expired vote")
	}
}

func TestBlockedPeerFallsBack(t *testing.T) {
	p, root := fixture(t)
	src, _ := labCatalog(t, root, "tcp/0", nil, "off")
	url, calls := proofServer(t, p)
	dst, r := labCatalog(t, root, "tcp/0", nil, url, func(c *Config) { c.Strategy = "peer-first" })
	release := make(chan struct{})
	defer close(release)
	src.h.SetStreamHandler(bucketID, func(s network.Stream) { defer s.Close(); <-release })
	if err := dst.h.Connect(t.Context(), info(src)); err != nil {
		t.Fatal(err)
	}
	dst.lock.Lock()
	dst.known[src.h.ID()] = info(src)
	dst.lock.Unlock()
	started := time.Now()
	ans := r.answer(t.Context(), question(p.Name, p.Type, true))
	if !ans.AuthenticatedData || calls.Load() == 0 || time.Since(started) > 2*time.Second || r.exchange.hits.Load() != 0 {
		t.Fatal("slow peer blocked fallback", ans)
	}
}
func TestDynamicExpiryAndExclusion(t *testing.T) {
	p, root := fixture(t)
	node, r := labCatalog(t, root, "tcp/0", nil, "off")
	if !r.accept(p, true, true) {
		t.Fatal("fixture")
	}
	k := key(p.Name, p.Type)
	r.mu.Lock()
	v := r.shared[k]
	v.until = time.Now().Unix() - 1
	r.shared[k] = v
	r.mu.Unlock()
	r.maintain(t.Context())
	if r.importsValue() != 0 || newResolver(r.db, node.config, root).importsValue() != 0 {
		t.Fatal("expired dynamic proof retained")
	}
	if !r.accept(p, true, true) {
		t.Fatal("fixture")
	}
	c := node.config
	c.Exclude = []string{p.Name}
	restored := newResolver(r.db, c, root)
	if len(restored.snapshot(nil)) != 0 || restored.importsValue() != 0 {
		t.Fatal("excluded proof restored")
	}
}
func TestPublicDefaultsAndTrustBoundaries(t *testing.T) {
	p, root := fixture(t)
	url, _ := proofServer(t, p)
	_, r := labCatalog(t, root, "tcp/0", nil, url)
	for range 4 {
		r.answer(t.Context(), question(p.Name, p.Type, true))
	}
	if r.maintain(t.Context()) || len(r.snapshot(nil)) > 0 {
		t.Fatal("default shared a private lookup")
	}
	c := Config{Mode: "private", Data: "data", UI: "127.0.0.1:53057", DNS: "127.0.0.1:53053", Listen: []string{"test"}}
	for _, edit := range []func(*Config){func(c *Config) { c.Sharing = "yes" }, func(c *Config) { c.MinHits = -1 }, func(c *Config) { c.Trust.Dynamic = true }, func(c *Config) { c.Trust.PublishUnsigned = true }, func(c *Config) { c.Exclude = []string{"example.org"}; c.Catalog = []string{"www.example.org"} }} {
		v := c
		edit(&v)
		if v.validate() == nil {
			t.Error("invalid sharing policy was accepted")
		}
	}
}
