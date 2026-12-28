package main

import (
	"context"
	"crypto"
	"path/filepath"
	"testing"
	"time"

	"github.com/cockroachdb/pebble"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/miekg/dns"
)

func fixture(t *testing.T) (Proof, []*dns.DS) {
	return signedFixture(t, "example.test.", "A 192.0.2.42")
}
func signedFixture(t *testing.T, name, record string) (Proof, []*dns.DS) {
	t.Helper()
	now := time.Now()
	p := Proof{Name: name, Type: dns.TypeA, Until: now.Unix() + 80}
	var root *dns.DS
	var parent *dns.DNSKEY
	var parentSigner crypto.Signer
	sign := func(rr dns.RR, k *dns.DNSKEY, priv crypto.Signer) {
		sig := &dns.RRSIG{Hdr: dns.RR_Header{Name: rr.Header().Name, Rrtype: dns.TypeRRSIG, Class: 1, Ttl: 120}, Algorithm: k.Algorithm, KeyTag: k.KeyTag(), SignerName: k.Hdr.Name, Inception: uint32(now.Unix() - 10), Expiration: uint32(now.Unix() + 180)}
		if e := sig.Sign(priv, []dns.RR{rr}); e != nil {
			t.Fatal(e)
		}
		m := new(dns.Msg)
		m.Response = true
		m.Answer = []dns.RR{rr, sig}
		b, e := m.Pack()
		if e != nil {
			t.Fatal(e)
		}
		p.Chain = append(p.Chain, b)
	}
	for _, zone := range []string{".", "test.", "example.test."} {
		k := &dns.DNSKEY{Hdr: dns.RR_Header{Name: zone, Rrtype: dns.TypeDNSKEY, Class: 1, Ttl: 120}, Protocol: 3, Flags: 257, Algorithm: dns.ED25519}
		signer, e := k.Generate(256)
		// miekg/dns RRSIG.Sign rejects a zero KeyTag. Regenerate only
		// synthetic test keys with that tag before constructing the DS.
		for e == nil && k.KeyTag() == 0 {
			signer, e = k.Generate(256)
		}
		if e != nil {
			t.Fatal(e)
		}
		ds := k.ToDS(2)
		if parent == nil {
			root = ds
		} else {
			sign(ds, parent, parentSigner)
		}
		parent = k
		parentSigner = signer.(crypto.Signer)
		sign(k, parent, parentSigner)
	}
	answer, e := dns.NewRR(name + " 120 IN " + record)
	if e != nil {
		t.Fatal(e)
	}
	p.Type = answer.Header().Rrtype
	sign(answer, parent, parentSigner)
	return p, []*dns.DS{root}
}

func TestProof(t *testing.T) {
	p, root := fixture(t)
	if _, until, e := verify(p, root, time.Now()); e != nil || until != p.Until {
		t.Fatalf("valid chain: %v expiry: %d", e, until)
	}
	if _, _, e := verify(p, anchors, time.Now()); e == nil {
		t.Fatal("untrusted root accepted")
	}
	if _, _, e := verify(p, root, time.Now().Add(4*time.Minute)); e == nil {
		t.Fatal("expired")
	}
	for _, packet := range p.Chain {
		packet[len(packet)-1] ^= 1
		if _, _, e := verify(p, root, time.Now()); e == nil {
			t.Fatal("altered chain")
		}
		packet[len(packet)-1] ^= 1
	}
}

func labNode(t *testing.T, root []*dns.DS, transport string) (*mesh, *resolver) {
	return labCatalog(t, root, transport, []string{"example.test."}, "off")
}
func labCatalog(t *testing.T, root []*dns.DS, transport string, catalog []string, upstream string, options ...func(*Config)) (*mesh, *resolver) {
	t.Helper()
	c := Config{Mode: "public", lab: true, Data: t.TempDir(), DoH: upstream, Catalog: catalog, Listen: []string{"/ip4/127.0.0.1/" + transport}}
	for _, f := range options {
		f(&c)
	}
	db, e := pebble.Open(filepath.Join(c.Data, "catalog"), &pebble.Options{})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { db.Close() })
	r := newResolver(db, c, root)
	m, e := startMesh(context.Background(), c, r)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(m.close)
	return m, r
}

func TestDHTBootstrap(t *testing.T) {
	p, root := fixture(t)
	hub, _ := labNode(t, root, "tcp/0")
	seed, sr := labNode(t, root, "tcp/0")
	client, cr := labNode(t, root, "tcp/0")
	if !sr.accept(p, true, false) {
		t.Fatal("seed failed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	ai := peer.AddrInfo{ID: hub.h.ID(), Addrs: hub.h.Addrs()}
	for _, m := range []*mesh{seed, client} {
		if e := m.h.Connect(ctx, ai); e != nil {
			t.Fatal(e)
		}
	}
	for hub.router.RoutingTable().Size() < 2 || seed.router.RoutingTable().Size() == 0 || client.router.RoutingTable().Size() == 0 {
		if ctx.Err() != nil {
			t.Fatal("no DHT routes")
		}
		time.Sleep(50 * time.Millisecond)
	}
	// From here only the normal announcement and discovery loops run.
	// No publisher address, explicit advertise or extra discovery call.
	for cr.importsValue() == 0 {
		if ctx.Err() != nil {
			t.Fatal("not imported")
		}
		time.Sleep(100 * time.Millisecond)
	}
	if seed.links.announcements.Load() == 0 || client.links.announcements.Load() == 0 {
		t.Fatal("missing automatic DHT advertisement")
	}
	if e := client.h.Network().ClosePeer(seed.h.ID()); e != nil {
		t.Fatal(e)
	}
	q := new(dns.Msg)
	q.SetQuestion(p.Name, p.Type)
	q.SetEdns0(1232, true)
	m := cr.answer(ctx, q)
	if !m.AuthenticatedData || len(m.Answer) != 2 || m.Answer[0].(*dns.A).A.String() != "192.0.2.42" {
		t.Fatalf("bad answer: %s", m)
	}
	restored := newResolver(cr.db, client.config, root)
	if !restored.answer(ctx, q).AuthenticatedData {
		t.Fatal("disk restore failed")
	}
}
func (r *resolver) importsValue() int { r.mu.RLock(); defer r.mu.RUnlock(); return len(r.shared) }

func TestQUIC(t *testing.T) {
	p, root := fixture(t)
	seed, sr := labNode(t, root, "udp/0/quic-v1")
	client, cr := labNode(t, root, "udp/0/quic-v1")
	if !sr.accept(p, true, false) {
		t.Fatal("seed failed")
	}
	if e := client.pull(context.Background(), peer.AddrInfo{ID: seed.h.ID(), Addrs: seed.h.Addrs()}); e != nil {
		t.Fatal(e)
	}
	if cr.importsValue() != 1 {
		t.Fatal("missing record")
	}
}
