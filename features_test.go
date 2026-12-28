package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	client "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/client"
	"github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/relay"
	"github.com/miekg/dns"
	ma "github.com/multiformats/go-multiaddr"
)

func TestSignedHostTypes(t *testing.T) {
	for _, record := range []string{"A 192.0.2.42", "AAAA 2001:db8::1", "NS ns.example.test.", "MX 10 mx.example.test.", "TXT hello", "SRV 1 1 443 host.example.test.", "CNAME target.example.test.", "HTTPS 1 . alpn=h2", "SVCB 1 . port=8443"} {
		p, root := signedFixture(t, "deep.web.example.test.", record)
		store := map[string][]byte{}
		for _, b := range p.Chain {
			var msg dns.Msg
			if e := msg.Unpack(b); e != nil {
				t.Fatal(e)
			}
			h := msg.Answer[0].Header()
			store[key(h.Name, h.Rrtype)] = b
		}
		rebuilt, e := makeProof(t.Context(), p.Name, p.Type, func(_ context.Context, n string, typ uint16) ([]byte, error) { return store[key(n, typ)], nil })
		if e != nil {
			t.Fatal(record, e)
		}
		if _, _, e = verify(rebuilt, root, time.Now()); e != nil {
			t.Fatal(record, e)
		}
		rebuilt.Name = "wrong.example.test."
		if _, _, e = verify(rebuilt, root, time.Now()); e == nil {
			t.Fatal("owner substitution")
		}
	}
	p, root := fixture(t)
	for _, typ := range []uint16{dns.TypeDNSKEY, dns.TypeDS} {
		test := p
		test.Type = typ
		if typ == dns.TypeDNSKEY {
			test.Chain = append(p.Chain[:5:5], p.Chain[4])
		} else {
			test.Chain = p.Chain[:4]
		}
		if _, _, e := verify(test, root, time.Now()); e != nil {
			t.Fatal(typ, e)
		}
	}
}
func TestProfileACLAndZoneIsolation(t *testing.T) {
	for profile, count := range map[string]int{"lite": 16, "home": 64, "full": 256, "infrastructure": 512} {
		c := Resources{Profile: profile}
		if e := c.defaults(); e != nil || c.Peers != count || c.down <= 0 {
			t.Fatal(c, e)
		}
	}
	base := func() Config {
		return Config{Data: "data", Mode: "public", DNS: "127.0.0.1:53053", UI: "127.0.0.1:53057", Listen: []string{"test"}, LAN: []string{"192.168.9.4:53"}, ACL: []string{"192.168.9.0/24"}, Forward: map[string]string{"corp.example": "10.1.1.1:53", "team.corp.example": "10.1.1.2:53"}}
	}
	c := base()
	if e := c.validate(); e != nil {
		t.Fatal(e)
	}
	if !c.allow(&net.UDPAddr{IP: net.ParseIP("192.168.9.10")}) || c.allow(&net.TCPAddr{IP: net.ParseIP("192.168.10.1")}) || c.local("x.team.corp.example.") != "10.1.1.2:53" {
		t.Fatal("bad access or suffix")
	}
	for _, edit := range []func(*Config){func(c *Config) { c.ACL = nil }, func(c *Config) { c.ACL = []string{"0.0.0.0/0"} }, func(c *Config) { c.UI = "10.0.0.1:53" }, func(c *Config) { c.Catalog = []string{"vpn.corp.example"} }, func(c *Config) { c.Trust.Domains = []string{"device.home.arpa"} }, func(c *Config) { c.DNS = "0.0.0.0:53" }, func(c *Config) { c.Upstreams = []string{"http://test"} }} {
		b := base()
		edit(&b)
		if b.validate() == nil {
			t.Fatal("unsafe config accepted")
		}
	}
}
func TestFailoverRebindingAndForwarding(t *testing.T) {
	var calls atomic.Int32
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) }))
	defer bad.Close()
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		b, _ := io.ReadAll(r.Body)
		var q dns.Msg
		_ = q.Unpack(b)
		m := new(dns.Msg).SetReply(&q)
		n := q.Question[0].Name
		ip := "192.0.2.1"
		if n == "bad.test." {
			ip = "10.1.2.3"
		}
		rr, _ := dns.NewRR(n + " 60 IN A " + ip)
		m.Answer = []dns.RR{rr}
		raw, _ := m.Pack()
		_, _ = w.Write(raw)
	}))
	defer good.Close()
	_, r := labNode(t, anchors, "tcp/0")
	r.pool = []*upstream{{raw: bad.URL}, {raw: good.URL}}
	ask := func(n string) *dns.Msg { return r.answer(t.Context(), question(n, dns.TypeA, false)) }
	if ask("a.test.").Rcode != 0 || r.pool[0].status().State != "degraded" || r.pool[1].status().State != "up" {
		t.Fatal("failover")
	}
	if ask("bad.test.").Rcode != dns.RcodeServerFailure || ask("device.local.").Rcode != dns.RcodeRefused {
		t.Fatal("rebind or local leak")
	}
	l, e := net.ListenPacket("udp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	s := dns.Server{PacketConn: l, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg).SetReply(q)
		rr, _ := dns.NewRR("device.local. 15 IN A 192.168.42.1")
		m.Answer = []dns.RR{rr}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = s.ActivateAndServe() }()
	r.cfg.Forward = map[string]string{"local.": l.LocalAddr().String()}
	if a := ask("device.local."); len(a.Answer) != 1 || a.Answer[0].(*dns.A).A.String() != "192.168.42.1" {
		t.Fatal(a)
	}
	_ = s.Shutdown()
	if ask("offline.local.").Rcode != dns.RcodeServerFailure || calls.Load() != 2 {
		t.Fatal("private lookup escaped")
	}
	for _, s := range []string{"A 127.0.0.1", "AAAA ::ffff:192.168.1.2", "HTTPS 1 . ipv4hint=10.1.2.3", "SVCB 1 . ipv6hint=fd00::1"} {
		rr, e := dns.NewRR("test.example. 60 IN " + s)
		if e != nil || safeRecords([]dns.RR{rr}) {
			t.Fatal(s, e)
		}
	}
}
func TestDeltaLegacyAndFlush(t *testing.T) {
	p, root := fixture(t)
	src, r := labNode(t, root, "tcp/0")
	dst, d := labNode(t, root, "tcp/0")
	if !r.accept(p, true, false) {
		t.Fatal("fixture")
	}
	target := peer.AddrInfo{ID: src.h.ID(), Addrs: src.h.Addrs()}
	if e := dst.pull(t.Context(), target); e != nil {
		t.Fatal(e)
	}
	filter := dst.inventory()
	if len(r.snapshot(&filter)) != 0 || len(r.snapshot(nil)) != 1 || d.importCount.Load() != 1 {
		t.Fatal("delta failed")
	}
	if e := d.flush(); e != nil || d.importsValue() != 0 || newResolver(d.db, dst.config, root).importsValue() != 0 {
		t.Fatal("flush did not clear disk", e)
	}
	src.h.RemoveStreamHandler(deltaID)
	dst, d = labNode(t, root, "tcp/0")
	if e := dst.pull(t.Context(), target); e != nil || d.importsValue() != 1 {
		t.Fatal("legacy failed", e)
	}
}
func TestTrustedThreshold(t *testing.T) {
	a, ar := labNode(t, anchors, "tcp/0")
	b, br := labNode(t, anchors, "tcp/0")
	dst, d := labNode(t, anchors, "tcp/0")
	n := "unsigned.test."
	k := key(n, dns.TypeA)
	a1 := attestation{n, dns.TypeA, []string{"192.0.2.1"}, time.Now().Unix() + 60}
	ar.trust.local[k] = a1
	br.trust.local[k] = a1
	d.trust = newTrust(Config{Trust: Trust{Domains: []string{n}, Publishers: []string{a.h.ID().String(), b.h.ID().String()}, Threshold: 2}})
	pull := func(m *mesh) {
		if e := dst.pull(t.Context(), peer.AddrInfo{ID: m.h.ID(), Addrs: m.h.Addrs()}); e != nil {
			t.Fatal(e)
		}
	}
	pull(a)
	pull(a)
	q := question(n, dns.TypeA, true)
	if d.answer(t.Context(), q).Rcode == 0 || d.trust.observe(dst.h.ID(), a1) {
		t.Fatal("untrusted or duplicate vote")
	}
	pull(b)
	if m := d.answer(t.Context(), q); m.Rcode != 0 || m.AuthenticatedData || len(m.Answer) != 1 || len(d.trust.offers()) != 0 {
		t.Fatal(m)
	}
	a1.IPs = []string{"192.0.2.2"}
	d.trust.observe(b.h.ID(), a1)
	if d.answer(t.Context(), q).Rcode == 0 {
		t.Fatal("disagreement accepted")
	}
}
func TestCircuitRelay(t *testing.T) {
	p, root := fixture(t)
	hub, _ := labNode(t, root, "tcp/0")
	src, r := labNode(t, root, "tcp/0")
	dst, d := labNode(t, root, "tcp/0")
	svc, err := relay.New(hub.h)
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	if _, err = client.Reserve(ctx, src.h, peer.AddrInfo{ID: hub.h.ID(), Addrs: hub.h.Addrs()}); err != nil {
		t.Fatal(err)
	}
	if !r.accept(p, true, false) {
		t.Fatal("seed")
	}
	// Both endpoints can dial out but neither accepts direct TCP.
	for _, node := range []*mesh{src, dst} {
		nw := node.h.Network()
		for _, addr := range nw.ListenAddresses() {
			if _, e := addr.ValueForProtocol(ma.P_TCP); e == nil {
				nw.(interface{ ListenClose(...ma.Multiaddr) }).ListenClose(addr)
			}
		}
	}
	via := ma.StringCast(fmt.Sprintf("%s/p2p/%s/p2p-circuit", hub.h.Addrs()[0], hub.h.ID()))
	if err = dst.pull(ctx, peer.AddrInfo{ID: src.h.ID(), Addrs: []ma.Multiaddr{via}}); err != nil {
		t.Fatal(err)
	}
	if _, _, n := dst.peers(); n != 1 || d.importCount.Load() != 1 {
		rows, _, _ := dst.peers()
		t.Fatalf("relay not used: %+v, imports=%d, conns=%v", rows, d.importCount.Load(), dst.h.Network().ConnsToPeer(src.h.ID()))
	}
}
func TestStatsAndDashboard(t *testing.T) {
	m, r := labNode(t, anchors, "tcp/0")
	r.answer(t.Context(), question("personal.example.", dns.TypeA, false))
	r.stats.save(r.db)
	s := newStatistics(r.db)
	if len(s.history["month"]) == 0 {
		t.Fatal("history missing")
	}
	h := m.dashboard()
	for _, path := range []string{"/v1/status", "/metrics", "/"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", "http://localhost"+path, nil))
		if rec.Code != 200 || strings.Contains(rec.Body.String(), "personal.example") || path == "/v1/status" && !json.Valid(rec.Body.Bytes()) {
			t.Fatal(path, rec.Code)
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "http://localhost/flush", nil))
	if rec.Code == 200 {
		t.Fatal("exposed flush")
	}
}
func TestLocalVerificationDoesNotPublish(t *testing.T) {
	p, root := signedFixture(t, "deep.web.example.test.", "A 192.0.2.45")
	wire := map[string][]byte{}
	for _, b := range p.Chain {
		var msg dns.Msg
		_ = msg.Unpack(b)
		h := msg.Answer[0].Header()
		wire[key(h.Name, h.Rrtype)] = b
	}
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		b, _ := io.ReadAll(r.Body)
		var q dns.Msg
		_ = q.Unpack(b)
		var m dns.Msg
		_ = m.Unpack(wire[key(q.Question[0].Name, q.Question[0].Qtype)])
		m.Question = q.Question
		m.Id = q.Id
		raw, _ := m.Pack()
		_, _ = w.Write(raw)
	}))
	defer server.Close()
	_, r := labCatalog(t, root, "tcp/0", nil, server.URL)
	for _, do := range []bool{false, true} {
		q := question(p.Name, p.Type, do)
		q.AuthenticatedData = true
		m := r.answer(t.Context(), q)
		if !m.AuthenticatedData || m.Rcode != 0 || do != (len(m.Answer) == 2) {
			t.Fatal(m)
		}
	}
	if requests.Load() != int32(len(p.Chain)+1) || len(r.snapshot(&bloom{})) != 0 {
		t.Fatal(requests.Load(), "unexpected DNS traffic or publication")
	}
}
func TestAliasOffline(t *testing.T) {
	alias, aroot := signedFixture(t, "alias.example.test.", "CNAME target.example.test.")
	end, eroot := signedFixture(t, "target.example.test.", "A 192.0.2.51")
	_, r := labCatalog(t, append(aroot, eroot...), "tcp/0", []string{alias.Name, end.Name}, "off")
	r.allowed[key(alias.Name, dns.TypeCNAME)] = true
	if !r.accept(alias, true, true) || !r.accept(end, true, true) {
		t.Fatal("seed")
	}
	q := question(alias.Name, dns.TypeA, true)
	a := r.answer(t.Context(), q)
	if !a.AuthenticatedData || len(a.Answer) != 4 || a.Answer[2].(*dns.A).A.String() != "192.0.2.51" {
		t.Fatal(a)
	}
}

// Use a subprocess so the synthetic root never affects other TLS tests.
func TestDoT(t *testing.T) {
	if addr := os.Getenv("SEEDNS_TEST_TLS_ADDRESS"); addr != "" {
		u := &upstream{raw: addr}
		defer u.closeIdle()
		for range 2 {
			raw, err := u.exchange(t.Context(), question("test.example.", dns.TypeA, false), 2*time.Second)
			var m dns.Msg
			if err != nil || m.Unpack(raw) != nil || len(m.Answer) != 1 {
				t.Fatal(err)
			}
		}
		if len(u.idle) != 1 {
			t.Fatal("idle pool")
		}
		return
	}
	fixture := httptest.NewTLSServer(http.NotFoundHandler())
	defer fixture.Close()
	l, e := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: fixture.TLS.Certificates, MinVersion: tls.VersionTLS12})
	if e != nil {
		t.Fatal(e)
	}
	srv := dns.Server{Listener: l, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg).SetReply(q)
		rr, _ := dns.NewRR("test.example. 20 IN A 192.0.2.1")
		m.Answer = []dns.RR{rr}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	defer srv.Shutdown()
	file := filepath.Join(t.TempDir(), "test-ca.pem")
	if e = os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fixture.Certificate().Raw}), 0600); e != nil {
		t.Fatal(e)
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestDoT$")
	cmd.Env = append(os.Environ(), "SSL_CERT_FILE="+file, "SEEDNS_TEST_TLS_ADDRESS=tls://"+l.Addr().String())
	if b, e := cmd.CombinedOutput(); e != nil {
		t.Fatal(string(b), e)
	}
}

// A single resolver has no failover candidate. Slow cold starts must have
// enough time to complete under the client deadline.
func TestSlowSingleProvider(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var q dns.Msg
		_ = q.Unpack(b)
		select {
		case <-r.Context().Done():
			return
		case <-time.After(2600 * time.Millisecond):
		}
		m := new(dns.Msg).SetReply(&q)
		rr, _ := dns.NewRR("cold.test. 10 IN A 192.0.2.1")
		m.Answer = []dns.RR{rr}
		raw, _ := m.Pack()
		_, _ = w.Write(raw)
	}))
	defer server.Close()
	_, r := labCatalog(t, anchors, "tcp/0", nil, server.URL)
	if m := r.answer(t.Context(), question("cold.test.", dns.TypeA, false)); m.Rcode != 0 || len(m.Answer) != 1 {
		t.Fatal(m)
	}
}

func TestRemoteOverInboundCircuit(t *testing.T) {
	hub, _ := labCatalog(t, anchors, "tcp/0", nil, "off")
	svc, e := relay.New(hub.h)
	if e != nil {
		t.Fatal(e)
	}
	defer svc.Close()
	var src *mesh
	url, calls := unsignedServer(t, "192.0.2.7")
	names := []string{"example.test."}
	dst, r := labCatalog(t, anchors, "tcp/0", nil, "off", func(c *Config) {
		priv, err := identity(c.Data)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := peer.IDFromPrivateKey(priv)
		src, _ = labCatalog(t, anchors, "tcp/0", nil, url, func(s *Config) {
			s.Remote.Clients = []string{id.String()}
			s.Remote.Domains = names
		})
		c.Remote.Providers = []string{src.h.ID().String()}
		c.Remote.Domains = names
		c.Remote.Threshold = 1
	})
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	if _, e = client.Reserve(ctx, dst.h, info(hub)); e != nil {
		t.Fatal(e)
	}
	for _, node := range []*mesh{src, dst} {
		nw := node.h.Network()
		for _, addr := range nw.ListenAddresses() {
			if _, e := addr.ValueForProtocol(ma.P_TCP); e == nil {
				nw.(interface{ ListenClose(...ma.Multiaddr) }).ListenClose(addr)
			}
		}
	}
	via := ma.StringCast(fmt.Sprintf("%s/p2p/%s/p2p-circuit", hub.h.Addrs()[0], hub.h.ID()))
	if e = src.pull(ctx, peer.AddrInfo{ID: dst.h.ID(), Addrs: []ma.Multiaddr{via}}); e != nil {
		t.Fatal(e)
	}

	// Resolve in the reverse direction using the existing inbound circuit.
	ans := r.answer(ctx, question(names[0], dns.TypeA, true))
	conns := dst.h.Network().ConnsToPeer(src.h.ID())
	if len(conns) != 1 || !conns[0].Stat().Limited || ans.Rcode != 0 || len(ans.Answer) != 1 || ans.AuthenticatedData || calls.Load() != 1 || dst.remote.trusted.Load() != 1 {
		t.Fatal(ans, dst.remote.status())
	}
}
