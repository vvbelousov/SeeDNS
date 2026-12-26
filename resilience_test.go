package main

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cockroachdb/pebble"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/miekg/dns"
	ma "github.com/multiformats/go-multiaddr"
)

func TestAdaptiveOrder(t *testing.T) {
	p, root := fixture(t)
	url, calls := proofServer(t, p)
	_, r := labCatalog(t, root, "tcp/0", nil, url)
	var lookups atomic.Int32
	r.lookup = func(context.Context, string, uint16) cacheEntry { lookups.Add(1); return cacheEntry{} }
	q := question(p.Name, p.Type, true)
	if !r.answer(t.Context(), q).AuthenticatedData || calls.Load() == 0 || lookups.Load() != 0 {
		t.Fatal("upstream must win without contacting peers")
	}
	if err := r.flush(); err != nil {
		t.Fatal(err)
	}
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) }))
	defer bad.Close()
	r.pool = []*upstream{{raw: bad.URL}}
	r.lookup = func(context.Context, string, uint16) cacheEntry {
		lookups.Add(1)
		r.accept(p, true, true)
		return r.fromMesh(p.Name, p.Type)
	}
	if !r.answer(t.Context(), q).AuthenticatedData || lookups.Load() != 1 {
		t.Fatal("fresh fallback")
	}
}

func TestBreakerRecovery(t *testing.T) {
	var down atomic.Bool
	down.Store(true)
	var calls atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if down.Load() {
			w.WriteHeader(503)
			return
		}
		b, _ := io.ReadAll(r.Body)
		var q dns.Msg
		_ = q.Unpack(b)
		reply := new(dns.Msg).SetRcode(&q, dns.RcodeServerFailure)
		b, _ = reply.Pack()
		_, _ = w.Write(b)
	}))
	defer s.Close()
	u := &upstream{raw: s.URL}
	r := &resolver{pool: []*upstream{u}}
	ask := func() { _, _ = r.query(t.Context(), "example.test.", dns.TypeA, true) }
	ask()
	ask()
	if r.offline() {
		t.Fatal("premature outage")
	}
	ask()
	ask()
	if !r.offline() || r.emergencyReady() || calls.Load() != 3 {
		t.Fatal("breaker or grace period", u.status())
	}
	u.mu.Lock()
	u.info.DownSince = time.Now().Add(-time.Minute)
	u.retry = time.Now().Add(-time.Second)
	u.mu.Unlock()
	if !r.emergencyReady() {
		t.Fatal("outage undetected")
	}
	down.Store(false)
	ask()
	if r.offline() || r.emergencyReady() || calls.Load() != 4 {
		t.Fatal("DNS errors are not transport outages")
	}
}

func TestNegativeSOA(t *testing.T) {
	var calls atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		b, _ := io.ReadAll(r.Body)
		var q dns.Msg
		_ = q.Unpack(b)
		reply := new(dns.Msg).SetReply(&q)
		if q.Question[0].Qtype == dns.TypeA {
			reply.Rcode = dns.RcodeNameError
		}
		soa, _ := dns.NewRR("example.test. 90 IN SOA ns.example.test. a.example.test. 1 2 3 4 20")
		reply.Ns = []dns.RR{soa}
		b, _ = reply.Pack()
		_, _ = w.Write(b)
	}))
	defer s.Close()
	_, r := labCatalog(t, anchors, "tcp/0", nil, s.URL)
	for _, typ := range []uint16{dns.TypeA, dns.TypeAAAA} {
		for range 2 {
			a := r.answer(t.Context(), question("x.example.test.", typ, true))
			if (a.Rcode == dns.RcodeNameError) != (typ == dns.TypeA) || len(a.Ns) != 1 || a.Ns[0].Header().Ttl > 20 || a.AuthenticatedData {
				t.Fatal(a)
			}
		}
	}
	if calls.Load() != 2 || r.exchange.lookups.Load() != 0 {
		t.Fatal("negative cache or fallback")
	}
}

func storeExpired(t *testing.T, r *resolver, p Proof) {
	t.Helper()
	p.Until = time.Now().Unix() - 10
	raw, e := json.Marshal(p)
	if e != nil {
		t.Fatal(e)
	}
	k := key(p.Name, p.Type)
	if e = r.db.Set(r.storageKey(k), raw, pebble.Sync); e != nil {
		t.Fatal(e)
	}
	r.mu.Lock()
	r.archive[k] = p.Until
	r.mu.Unlock()
}
func requireStale(t *testing.T, a *dns.Msg) {
	t.Helper()
	opt := a.IsEdns0()
	if a.Rcode != 0 || a.AuthenticatedData || len(a.Answer) != 2 || a.Answer[0].Header().Ttl == 0 || a.Answer[0].Header().Ttl > 30 || opt == nil || len(opt.Option) != 1 {
		t.Fatal(a)
	}
	ede, ok := opt.Option[0].(*dns.EDNS0_EDE)
	if !ok || ede.InfoCode != 3 {
		t.Fatal("missing stale EDE")
	}
	if _, err := a.Pack(); err != nil {
		t.Fatal(err)
	}
}
func TestEmergencyRestart(t *testing.T) {
	p, root := fixture(t)
	m, r := labCatalog(t, root, "tcp/0", nil, "off")
	storeExpired(t, r, p)
	restored := newResolver(r.db, m.config, root)
	q := question(p.Name, p.Type, true)
	requireStale(t, restored.answer(t.Context(), q))
	if len(restored.archive) != 1 || len(restored.private) != 0 || len(restored.snapshot(nil)) != 0 || len(restored.shared) != 0 {
		t.Fatal("resurrection")
	}
	p.Until = time.Now().Unix() - 1
	if restored.revalidate(p, time.Now().Add(time.Hour), "stale").until != 0 {
		t.Fatal("expired signature")
	}
	p.Until = time.Now().Unix() + 120
	if _, _, e := verify(p, root, time.Now().Add(-time.Minute)); e == nil {
		t.Fatal("future signature")
	}
	p.Until = time.Now().Unix() - 86401
	if restored.revalidate(p, time.Now(), "stale").until != 0 {
		t.Fatal("stale age exceeded")
	}
	restored.clockBad.Store(true)
	if restored.answer(t.Context(), q).Rcode != dns.RcodeServerFailure {
		t.Fatal("clock guard")
	}
	if err := restored.flush(); err != nil {
		t.Fatal(err)
	}
	if _, ok := restored.stored(key(p.Name, p.Type)); ok {
		t.Fatal("flush retained proof")
	}
}
func TestEmergencyPinnedStream(t *testing.T) {
	p, root := fixture(t)
	var dstID peer.ID
	dst, client := labCatalog(t, root, "tcp/0", nil, "off", func(c *Config) {
		priv, err := identity(c.Data)
		if err != nil {
			t.Fatal(err)
		}
		dstID, _ = peer.IDFromPrivateKey(priv)
		src, server := labCatalog(t, root, "tcp/0", nil, "off", func(s *Config) { s.Emergency.Peers = []string{dstID.String()} })
		storeExpired(t, server, p)
		c.Peers = src.addresses()
		c.Emergency.Peers = []string{src.h.ID().String()}
	})
	if dst.h.ID() != dstID {
		t.Fatal("identity")
	}
	q := question(p.Name, p.Type, true)
	requireStale(t, client.answer(t.Context(), q))
	if len(client.staleSection(bucket(key(p.Name, p.Type)))) > 0 || client.importCount.Load() != 0 || client.stats.summary()["sources"].(map[string]uint64)["stale-peer"] != 1 {
		t.Fatal("stale import or source")
	}
}

func TestRegionsAndBootstrap(t *testing.T) {
	var ids []peer.ID
	for range 4 {
		priv, _, _ := crypto.GenerateEd25519Key(rand.Reader)
		id, _ := peer.IDFromPrivateKey(priv)
		ids = append(ids, id)
	}
	off := false
	addr := "/ip4/192.168.10.5/tcp/53054"
	c := Config{Mode: "public", lab: true, Data: "data", UI: "127.0.0.1:53057", DNS: "127.0.0.1:53053", Listen: []string{"test"}, Bootstrap: Bootstrap{&off, []string{addr + "/p2p/" + ids[0].String()}}, Trust: Trust{Dynamic: true, Threshold: 2, Regions: []Region{
		{"near", []string{ids[0].String(), ids[1].String()}},
		{"far", []string{ids[2].String(), ids[3].String()}},
	}}}
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	seeds, err := c.bootstrapPeers()
	if err != nil || len(seeds) != 1 {
		t.Fatal(seeds, err)
	}
	g := gate{pinned: seeds}
	a := ma.StringCast(addr)
	if !g.InterceptAddrDial(ids[0], a) || g.InterceptAddrDial(ids[1], a) || g.InterceptAddrDial(ids[0], ma.StringCast("/ip4/192.168.10.6/tcp/53054")) || validRoute(a, false) {
		t.Fatal("bootstrap isolation")
	}
	tr := newTrust(c)
	k := key("example.test.", dns.TypeA)
	observe := func(i int, ip string) {
		if !tr.observe(ids[i], attestation{"example.test.", dns.TypeA, []string{ip}, time.Now().Unix() + 60}) {
			t.Fatal("vote")
		}
	}
	observe(0, "192.0.2.1")
	observe(2, "192.0.2.1")
	if tr.lookup(k).until > 0 {
		t.Fatal("mixed regions")
	}
	observe(2, "192.0.2.2")
	observe(3, "192.0.2.2")
	if tr.lookup(k).until == 0 {
		t.Fatal("missing fallback")
	}
	observe(1, "192.0.2.1")
	var msg dns.Msg
	if msg.Unpack(tr.lookup(k).packet) != nil || msg.Answer[0].(*dns.A).A.String() != "192.0.2.1" {
		t.Fatal("regional priority")
	}
	c.Trust.Regions[1].Publishers[0] = ids[0].String()
	if c.validate() == nil {
		t.Fatal("overlapping groups")
	}
}
func TestDiversity(t *testing.T) {
	known := map[peer.ID]peer.AddrInfo{}
	for _, ip := range []string{"1", "2", "3", "4"} {
		p := peer.AddrInfo{ID: peer.ID(ip), Addrs: []ma.Multiaddr{ma.StringCast("/ip4/9.9.9." + ip + "/tcp/443")}}
		if !diverse(known, p) {
			t.Fatal("too early")
		}
		known[p.ID] = p
	}
	p := peer.AddrInfo{ID: "other", Addrs: []ma.Multiaddr{ma.StringCast("/ip4/9.9.9.9/udp/443/quic-v1")}}
	if diverse(known, p) {
		t.Fatal("prefix budget")
	}
	p.Addrs = []ma.Multiaddr{ma.StringCast("/ip4/9.9.10.1/tcp/443")}
	if !diverse(known, p) {
		t.Fatal("other subnet")
	}
}

func TestWebSocketTLS(t *testing.T) {
	if file := os.Getenv("SEEDNS_TEST_WSS"); file != "" {
		p, root := fixture(t)
		src, s := labCatalog(t, root, "tcp/0/tls/ws", nil, "off", func(c *Config) { c.WSS = WSS{file, file + ".key"} })
		if !s.accept(p, true, false) {
			t.Fatal("proof")
		}
		dst, r := labCatalog(t, root, "tcp/0", nil, "off")
		if err := dst.pull(t.Context(), info(src)); err != nil {
			t.Fatal(err)
		}
		if r.importCount.Load() != 1 || !strings.Contains(dst.h.Network().ConnsToPeer(src.h.ID())[0].RemoteMultiaddr().String(), "ws") {
			t.Fatal("WSS transfer")
		}
		return
	}
	fixture := httptest.NewTLSServer(http.NotFoundHandler())
	defer fixture.Close()
	file := filepath.Join(t.TempDir(), "cert.pem")
	pair := fixture.TLS.Certificates[0]
	key, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(file+".key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestWebSocketTLS$")
	cmd.Env = append(os.Environ(), "SSL_CERT_FILE="+file, "SEEDNS_TEST_WSS="+file)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatal(err, string(b))
	}
}

func FuzzSnapshot(f *testing.F) {
	f.Add([]byte("[]"))
	f.Add([]byte("[{}]"))
	f.Fuzz(func(t *testing.T, b []byte) {
		entries, ok := decodeEntries(b)
		if ok && (len(entries) > 32 || !json.Valid(b)) {
			t.Fatal("invalid framing")
		}
	})
}
func FuzzProofPacket(f *testing.F) {
	msg := question("example.test.", dns.TypeA, true)
	packet, _ := msg.Pack()
	f.Add(packet)
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _, _ = rrset(b, "example.test.", dns.TypeA)
		_, _, _ = verify(Proof{"example.test.", dns.TypeA, time.Now().Unix() + 5, [][]byte{b, b}}, anchors, time.Now())
	})
}

func TestStaleLifecycle(t *testing.T) {
	p, root := fixture(t)
	_, r := labCatalog(t, root, "tcp/0", nil, "off")
	if !r.accept(p, true, false) {
		t.Fatal("fresh proof")
	}
	k := key(p.Name, p.Type)
	r.mu.Lock()
	r.expire(p.Until + 1)
	retained := r.archive[k] == p.Until && r.shared[k].until == 0
	r.mu.Unlock()
	if !retained {
		t.Fatal("expired proof missing")
	}
	if v, ok := r.stored(k); !ok || v.Until != p.Until {
		t.Fatal("original deadline changed")
	}
	r.mu.Lock()
	r.expire(p.Until + 86400)
	r.mu.Unlock()
	if _, ok := r.stored(k); ok {
		t.Fatal("out-of-window proof retained")
	}
}

func TestNoStaleOnNegative(t *testing.T) {
	p, root := fixture(t)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var q dns.Msg
		_ = q.Unpack(b)
		a := new(dns.Msg).SetRcode(&q, dns.RcodeNameError)
		b, _ = a.Pack()
		_, _ = w.Write(b)
	}))
	defer s.Close()
	_, r := labCatalog(t, root, "tcp/0", nil, s.URL)
	storeExpired(t, r, p)
	if got := r.answer(t.Context(), question(p.Name, p.Type, true)); got.Rcode != dns.RcodeNameError {
		t.Fatal(got)
	}
	if _, ok := r.stored(key(p.Name, p.Type)); ok {
		t.Fatal("obsolete proof retained")
	}
}

func TestStalePolicyGates(t *testing.T) {
	p, root := fixture(t)
	off := false
	_, r := labCatalog(t, root, "tcp/0", nil, "off", func(c *Config) { c.Emergency.Enabled = &off })
	storeExpired(t, r, p)
	if got := r.answer(t.Context(), question(p.Name, p.Type, true)); got.Rcode != dns.RcodeServerFailure {
		t.Fatal("disabled", got)
	}
	for _, c := range []Config{{Strategy: "undefined"}, {Emergency: Emergency{Hours: 73}}, {Emergency: Emergency{Hours: -1}}, {Emergency: Emergency{Peers: []string{"bad"}}}} {
		if c.policyDefaults() == nil {
			t.Fatal("bad emergency configuration accepted")
		}
	}
	if _, ok := decodeEntries([]byte("[" + strings.Repeat("{},", 32) + "{}]")); ok {
		t.Fatal("too many entries")
	}
	if _, ok := decodeEntries([]byte("[] []")); ok {
		t.Fatal("trailing data")
	}
	if _, ok := aliasTarget(&dns.Msg{}); ok {
		t.Fatal("missing alias")
	}
}

func TestRejectUnavailableAndSuperseded(t *testing.T) {
	p, root := fixture(t)
	url, _ := proofServer(t, p)
	_, r := labCatalog(t, root, "tcp/0", nil, url)
	storeExpired(t, r, p)
	if !r.answer(t.Context(), question(p.Name, p.Type, true)).AuthenticatedData {
		t.Fatal("fresh answer")
	}
	if _, ok := r.stored(key(p.Name, p.Type)); ok {
		t.Fatal("superseded proof retained")
	}
	if len(r.snapshot(nil)) != 0 {
		t.Fatal("private query became public")
	}
}
