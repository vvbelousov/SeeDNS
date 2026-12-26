package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cockroachdb/pebble"
	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/relay"
	ma "github.com/multiformats/go-multiaddr"
)

func TestPeerExchange(t *testing.T) {
	proof, root := fixture(t)
	a, ar := labNode(t, root, "tcp/0")
	hub, _ := labNode(t, root, "tcp/0")
	b, br := labNode(t, root, "tcp/0")
	// A signed route reaches the client via the hub. Only A has the proof.
	if hub.syncBatch(t.Context(), []peer.AddrInfo{info(a)}) != 1 {
		t.Fatal("hub pull")
	}
	if b.syncBatch(t.Context(), []peer.AddrInfo{info(hub)}) != 1 {
		t.Fatal("client pull")
	}
	b.lock.Lock()
	hint, ok := b.known[a.h.ID()]
	b.lock.Unlock()
	if !ok || b.links.pexLearned.Load() == 0 {
		t.Fatal("missing route", b.links.pexExchanges.Load())
	}
	if !ar.accept(proof, true, false) {
		t.Fatal("proof")
	}
	if err := b.pull(t.Context(), hint); err != nil || br.importCount.Load() == 0 {
		t.Fatal("independent import", err)
	}
}
func TestRouteBoundaries(t *testing.T) {
	a, _ := labNode(t, anchors, "tcp/0")
	ticket := a.selfTicket()
	if _, ok := decodeTicket(ticket, true); !ok {
		t.Fatal("valid owner")
	}
	if _, ok := decodeTicket(ticket, false); ok {
		t.Fatal("loopback leak")
	}
	ticket[0] ^= 1
	if _, ok := decodeTicket(ticket, true); ok {
		t.Fatal("tampered route")
	}
	body, _ := json.Marshal(introduction{info(a), time.Now().Unix() - 601})
	sig, _ := a.priv.Sign(signedFor(pexID, nil, body))
	if _, ok := decodeTicket(append(sig, body...), true); ok {
		t.Fatal("stale route")
	}
	for _, bad := range []string{"/ip4/127.0.0.1/tcp/123", "/ip4/10.0.0.3/tcp/1", "/ip4/100.64.0.1/tcp/1", "/ip6/::1/tcp/1", "/dns4/example.com/tcp/1", "/ip4/8.8.8.8/tcp/0", "/ip4/8.8.8.8/udp/53", "/ip4/8.8.8.8/tcp/1/p2p-circuit", "/ip4/8.8.8.8/tcp/1/ip4/127.0.0.1/tcp/2"} {
		if validRoute(ma.StringCast(bad), false) {
			t.Fatal(bad)
		}
	}
	priv, _ := labCatalog(t, anchors, "tcp/0", nil, "off", func(c *Config) { c.Mode = "private" })
	if priv.learn(info(a), "pex") || len(priv.links.relayPool.candidates()) != 0 {
		t.Fatal("private discovery")
	}
	for _, id := range priv.h.Mux().Protocols() {
		if id == pexID {
			t.Fatal("private PEX exposed")
		}
	}
}
func TestRetryAndPersistence(t *testing.T) {
	a, _ := labNode(t, anchors, "tcp/0")
	b, _ := labNode(t, anchors, "tcp/0")
	c, r := labNode(t, anchors, "tcp/0")
	if c.syncBatch(t.Context(), []peer.AddrInfo{info(a), info(b)}) != 2 {
		t.Fatal("sync")
	}
	c.saveRoutes()
	c.afterPull(info(a), errors.New("temporary outage"))
	c.saveRoutes()
	for _, p := range c.targets() {
		if p.ID == a.h.ID() {
			t.Fatal("backoff ignored")
		}
	}
	// Fresh state with an empty in-memory peer table, using the same Pebble store.
	clone := &mesh{config: c.config, h: c.h, known: map[peer.ID]peer.AddrInfo{}, resolver: r}
	clone.initConnectivity()
	clone.restoreRoutes()
	if clone.links.restored.Load() != 2 {
		t.Fatal("lost peers after transient failure")
	}
	c.networkChange()
	if len(c.targets()) != 2 {
		t.Fatal("stale backoff")
	}
	if c.syncBatch(t.Context(), []peer.AddrInfo{info(a)}) != 1 || c.links.reconnects.Load() == 0 {
		t.Fatal("no recovery")
	}
}
func TestAutomaticReservation(t *testing.T) {
	hub, _ := labNode(t, anchors, "tcp/0")
	svc, e := relay.New(hub.h)
	if e != nil {
		t.Fatal(e)
	}
	defer svc.Close()
	m := &mesh{}
	m.initConnectivity()
	pool := &m.links.relayPool
	pool.add(info(hub), true, true)
	h, e := libp2p.New(libp2p.DisableMetrics(), libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"), libp2p.ForceReachabilityPrivate(), libp2p.EnableAutoRelayWithPeerSource(pool.source, pool.options()...))
	if e != nil {
		t.Fatal(e)
	}
	defer h.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	for pool.tracker.accepted.Load() == 0 {
		select {
		case <-ctx.Done():
			t.Fatal("missing reservation", pool.offered.Load(), pool.tracker.rejected.Load())
		case <-time.After(50 * time.Millisecond):
		}
	}
}
func TestTransportFallback(t *testing.T) {
	proof, root := fixture(t)
	src, sr := labNode(t, root, "tcp/0")
	dst, _ := labNode(t, root, "tcp/0")
	if !sr.accept(proof, true, false) {
		t.Fatal("proof")
	}
	p := info(src)
	p.Addrs = append(p.Addrs, ma.StringCast("/ip4/127.0.0.1/udp/1/quic-v1"))
	if err := dst.pull(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	rows, _, _ := dst.peers()
	if len(rows) == 0 || rows[0].Transport != "tcp" {
		t.Fatal(rows)
	}
	via := "/ip4/8.8.8.8/tcp/444/p2p/" + src.h.ID().String() + "/p2p-circuit"
	list := []ma.Multiaddr{ma.StringCast("/ip4/8.8.8.8/udp/444/quic-v1"), ma.StringCast("/ip4/8.8.8.8/tcp/444"), ma.StringCast(via)}
	if len(filterRoutes(list, false)) != 3 || relayCount([]string{via, via}) != 1 {
		t.Fatal("relay addresses")
	}
	for _, item := range dialSchedule(list) {
		if item.Delay >= 200*time.Millisecond {
			t.Fatal("fallback too late", item)
		}
	}
}
func TestRedactedDiagnostics(t *testing.T) {
	m, _ := labCatalog(t, anchors, "tcp/0", nil, "https://secret.example/dns-query")
	m.failStage("dial", errors.New("TCP 10.1.1.1:1234 connection refused"))
	m.reach.Store(int32(network.ReachabilityPrivate))
	m.links.udpNAT.Store(int32(network.NATDeviceTypeEndpointDependent))
	rec := httptest.NewRecorder()
	m.dashboard().ServeHTTP(rec, httptest.NewRequest("GET", "http://localhost/v1/diagnostics", nil))
	b := rec.Body.String()
	if !json.Valid(rec.Body.Bytes()) || !strings.Contains(b, "refused") || !strings.Contains(b, "Endpoint Dependent") {
		t.Fatal(b)
	}
	for _, bad := range []string{"127.0.0.1", "10.1.1.1", m.h.ID().String(), "secret.example", "/ip4/", "peerId", "history", "addresses", "lastSnapshot"} {
		if strings.Contains(b, bad) {
			t.Fatal("diagnostics leak", bad)
		}
	}
}

// A process restarts with no manual peer list and no public bootstrap nodes.
// Its saved route must suffice to establish a new connection and import data.
func TestColdReconnect(t *testing.T) {
	proof, root := fixture(t)
	source, r := labNode(t, root, "tcp/0")
	cfg := Config{Mode: "public", lab: true, Data: t.TempDir(), DoH: "off", Catalog: []string{proof.Name}, Listen: []string{"/ip4/127.0.0.1/tcp/0"}}
	db, e := pebble.Open(filepath.Join(cfg.Data, "catalog"), &pebble.Options{})
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	initial, e := startMesh(t.Context(), cfg, newResolver(db, cfg, root))
	if e != nil {
		t.Fatal(e)
	}
	id := initial.h.ID()
	ok := initial.syncBatch(t.Context(), []peer.AddrInfo{info(source)})
	initial.close()
	if ok != 1 {
		t.Fatal("initial sync failed")
	}
	if !r.accept(proof, true, false) {
		t.Fatal("seed")
	}
	dst := newResolver(db, cfg, root)
	restarted, e := startMesh(t.Context(), cfg, dst)
	if e != nil {
		t.Fatal(e)
	}
	defer restarted.close()
	if restarted.h.ID() != id || restarted.links.restored.Load() != 1 {
		t.Fatal("lost identity or route")
	}
	deadline := time.Now().Add(10 * time.Second)
	for dst.importCount.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("no import after restart")
		}
		time.Sleep(50 * time.Millisecond)
	}
}
