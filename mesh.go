package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p"
	dht "github.com/libp2p/go-libp2p-kad-dht"
	ps "github.com/libp2p/go-libp2p-pubsub"
	"github.com/libp2p/go-libp2p/core/control"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/discovery"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/metrics"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/p2p/discovery/routing"
	"github.com/libp2p/go-libp2p/p2p/net/swarm"
	"github.com/libp2p/go-libp2p/p2p/protocol/holepunch"
	ma "github.com/multiformats/go-multiaddr"
	manet "github.com/multiformats/go-multiaddr/net"
	"golang.org/x/time/rate"
)

const (
	streamID    protocol.ID = "/seedns/snapshot/1.0.0"
	room                    = "seedns.v1.public.catalog"
	maxProof                = 96 << 10
	maxSnapshot             = 512 << 10
)

type gate struct {
	pinned  []peer.AddrInfo
	private bool
	allow   map[peer.ID]bool
	lab     bool
}

func (g gate) InterceptPeerDial(id peer.ID) bool { return !g.private || g.allow[id] }
func (g gate) InterceptAddrDial(id peer.ID, a ma.Multiaddr) bool {
	if g.private {
		return g.allow[id]
	}
	if g.lab {
		return true
	}
	return manet.IsPublicAddr(a) || g.pinnedAddr(id, a)
}
func (g gate) InterceptAccept(network.ConnMultiaddrs) bool { return true }
func (g gate) InterceptSecured(_ network.Direction, id peer.ID, _ network.ConnMultiaddrs) bool {
	return g.InterceptPeerDial(id)
}
func (g gate) InterceptUpgraded(network.Conn) (bool, control.DisconnectReason) { return true, 0 }

type mesh struct {
	links                                connectivity
	rediscover                           chan struct{}
	routes                               routes
	h                                    host.Host
	router                               *dht.IpfsDHT
	disc                                 *routing.RoutingDiscovery
	topic                                *ps.Topic
	sub                                  *ps.Subscription
	priv                                 crypto.PrivKey
	resolver                             *resolver
	config                               Config
	static                               []peer.AddrInfo
	trigger                              chan struct{}
	serve                                chan struct{}
	quota                                *rate.Limiter
	wg                                   sync.WaitGroup
	stop                                 context.CancelFunc
	lock                                 sync.Mutex
	known                                map[peer.ID]peer.AddrInfo
	lastPull                             time.Time
	closing                              bool
	ctx                                  context.Context
	bandwidth                            *metrics.BandwidthCounter
	upload, download                     *rate.Limiter
	round                                atomic.Uint64
	started                              time.Time
	records                              map[peer.ID]peerRecord
	failures, attempts, punches, punchOK atomic.Uint64
	reach                                atomic.Int32
	firstPull, firstImport               time.Time
}

func identity(dir string) (crypto.PrivKey, error) {
	path := filepath.Join(dir, "identity.key")
	raw, err := os.ReadFile(path)
	if err == nil {
		return crypto.UnmarshalPrivateKey(raw)
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	k, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		return nil, err
	}
	raw, err = crypto.MarshalPrivateKey(k)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	_, err = f.Write(raw)
	if e := f.Close(); err == nil {
		err = e
	}
	return k, err
}

func startMesh(parent context.Context, c Config, r *resolver) (*mesh, error) {
	ctx, cancel := context.WithCancel(parent)
	if c.Resources.ram == 0 {
		_ = c.Resources.defaults()
	}
	m := &mesh{ctx: ctx, started: time.Now(), records: map[peer.ID]peerRecord{}, bandwidth: metrics.NewBandwidthCounter(), upload: rate.NewLimiter(rate.Limit(c.Resources.up), 16384), download: rate.NewLimiter(rate.Limit(c.Resources.down), 16384), config: c, resolver: r, stop: cancel, trigger: make(chan struct{}, 1), serve: make(chan struct{}, 4), quota: rate.NewLimiter(2, 8), known: make(map[peer.ID]peer.AddrInfo)}
	ok := false
	defer func() {
		if !ok {
			m.close()
		}
	}()
	var err error
	m.priv, err = identity(c.Data)
	if err != nil {
		return nil, err
	}
	seeds, err := c.bootstrapPeers()
	if err != nil {
		return nil, err
	}
	g := gate{private: c.Mode == "private", allow: map[peer.ID]bool{}, lab: c.lab, pinned: seeds}
	for _, addr := range c.Peers {
		p, e := peer.AddrInfoFromString(addr)
		if e != nil {
			return nil, e
		}
		g.allow[p.ID] = true
		m.static = append(m.static, *p)
		g.pinned = append(g.pinned, *p)
	}
	m.initConnectivity()
	m.rediscover = make(chan struct{}, 1)
	opts := []libp2p.Option{libp2p.Identity(m.priv), libp2p.ListenAddrStrings(c.Listen...), libp2p.ConnectionGater(g), libp2p.DisableMetrics(), libp2p.SwarmOpts(swarm.WithDialRanker(dialSchedule)), libp2p.BandwidthReporter(m.bandwidth)}
	if !g.private && !g.lab {
		opts = append(opts, libp2p.EnableHolePunching(holepunch.WithTracer(m)), libp2p.EnableAutoRelayWithPeerSource(m.links.relayPool.source, m.links.relayPool.options()...))
		if c.Relay {
			opts = append(opts, libp2p.EnableRelayService(), libp2p.EnableNATService(), libp2p.AutoNATServiceRateLimit(30, 3, time.Minute))
		}
	}
	extra, err := c.wssOptions()
	if err != nil {
		return nil, err
	}
	m.h, err = libp2p.New(append(opts, extra...)...)
	if err != nil {
		return nil, err
	}
	var dopt []dht.Option
	if g.private || g.lab {
		dopt = []dht.Option{dht.Mode(dht.ModeServer), dht.ProtocolPrefix("/seedns/private"), dht.BootstrapPeers(m.static...)}
	} else {
		dopt = []dht.Option{dht.Mode(dht.ModeClient), dht.BootstrapPeers(seeds...), dht.RoutingTablePeerDiversityFilter(dht.NewRTPeerDiversityFilter(m.h, 2, 8))}
	}
	m.router, err = dht.New(m.h, dopt...)
	if err != nil {
		return nil, err
	}
	m.disc = routing.NewRoutingDiscovery(m.router)
	pub, err := ps.NewGossipSub(ctx, m.h, ps.WithMaxMessageSize(65536), ps.WithMessageSigning(true))
	if err != nil {
		return nil, err
	}
	m.topic, err = pub.Join("/seedns/refresh/1")
	if err != nil {
		return nil, err
	}
	m.sub, err = m.topic.Subscribe()
	if err != nil {
		return nil, err
	}
	m.restoreRoutes()
	if !g.private {
		m.h.SetStreamHandler(pexID, m.servePeers)
	}
	m.h.SetStreamHandler(streamID, m.handle)
	m.h.SetStreamHandler(deltaID, m.handle)
	if r.cfg.Sharing != "off" {
		m.startExchange(ctx)
		if len(c.Emergency.Peers) > 0 && c.Emergency.enabled() {
			m.h.SetStreamHandler(staleID, m.handle)
			r.staleLookup = m.remoteStale
		}
	}
	m.run(func() { m.maintenance(ctx) })
	m.run(func() { m.monitor(ctx) })
	if !g.lab {
		m.run(func() { r.probe(ctx) })
	}
	if err = m.router.Bootstrap(ctx); err != nil {
		return nil, err
	}
	m.run(func() { m.refresh(ctx) })
	m.run(func() { m.syncLoop(ctx) })
	m.run(func() {
		for {
			msg, e := m.sub.Next(ctx)
			if e != nil {
				return
			}
			if msg.ReceivedFrom != m.h.ID() && string(msg.Data) == "refresh" {
				m.wake()
			}
		}
	})
	if !g.private {
		m.run(func() { m.discover(ctx) })
		m.run(func() {
			for ctx.Err() == nil {
				// Publishing before Kademlia has a route immediately fails on
				// cold starts. Wait for the first route rather than a full retry.
				if m.router.RoutingTable().Size() == 0 {
					select {
					case <-ctx.Done():
						return
					case <-time.After(time.Second):
						continue
					}
				}
				prior := m.advertisement()
				delay := 15 * time.Second
				if _, e := m.disc.Advertise(ctx, room); e == nil {
					m.links.announcements.Add(1)
					delay = 2 * time.Hour
				} else {
					m.links.announceErrors.Add(1)
				}
				if c.Relay && network.Reachability(m.reach.Load()) == network.ReachabilityPublic {
					if _, err := m.disc.Advertise(ctx, room+".relay"); err != nil {
						m.links.announceErrors.Add(1)
						delay = time.Minute
					}
				}
				// Re-announce when AutoRelay obtains a reservation, rather than
				// leaving stale provider addresses until the next regular refresh.
				deadline := time.Now().Add(delay)
				generation := m.links.changes.Load()
				for time.Now().Before(deadline) {
					select {
					case <-ctx.Done():
						return
					case <-time.After(min(10*time.Second, time.Until(deadline))):
					}
					if prior != m.advertisement() || generation != m.links.changes.Load() {
						break
					}
				}
			}
		})
	}
	ok = true
	return m, nil
}
func (m *mesh) run(f func()) { m.wg.Add(1); go func() { defer m.wg.Done(); f() }() }
func (m *mesh) close() {
	m.lock.Lock()
	m.closing = true
	m.lock.Unlock()
	m.stop()
	if m.sub != nil {
		m.sub.Cancel()
	}
	if m.topic != nil {
		_ = m.topic.Close()
	}
	if m.router != nil {
		_ = m.router.Close()
	}
	if m.h != nil {
		_ = m.h.Close()
	}
	m.wg.Wait()
	for _, u := range m.resolver.pool {
		u.closeIdle()
	}
	if m.h != nil && m.router != nil {
		m.saveRoutes()
	}
}
func (m *mesh) wake() {
	select {
	case m.trigger <- struct{}{}:
	default:
	}
}
func (m *mesh) discover(ctx context.Context) {
	for ctx.Err() == nil {
		cold := m.router.RoutingTable().Size() == 0
		if cold {
			m.links.bootstrap.Add(1)
			_ = m.router.Bootstrap(ctx)
		}
		for _, ns := range []string{room, room + ".relay"} {
			query, cancel := context.WithTimeout(ctx, 10*time.Second)
			found, e := m.disc.FindPeers(query, ns, discovery.Limit(min(128, m.config.Resources.Peers)))
			if e == nil {
				for p := range found {
					if p.ID == m.h.ID() || len(p.Addrs) == 0 {
						continue
					}
					if ns != room {
						m.links.relayPool.add(p, true, m.config.lab)
						continue
					}
					if m.learn(p, "dht") {
						m.links.discoveries.Add(1)
						m.wake()
					}
				}
			}
			cancel()
		}
		pause := 45 * time.Second
		m.lock.Lock()
		if cold || time.Since(m.lastPull) > 150*time.Second {
			pause = 12 * time.Second
		}
		m.lock.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
		select {
		case <-ctx.Done():
			return
		case <-m.rediscover:
		case <-time.After(pause - 5*time.Second):
		}
	}
}
func (m *mesh) refresh(ctx context.Context) {
	// Give discovered peers a head start. Ordinary DNS requests never wait for bootstrap.
	select {
	case <-ctx.Done():
		return
	case <-time.After(12 * time.Second):
	}
	for {
		if m.resolver.warm(ctx) {
			_ = m.topic.Publish(ctx, []byte("refresh"))
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(20 * time.Second):
		}
	}
}
func (m *mesh) pull(parent context.Context, p peer.AddrInfo) error {
	return m.request(parent, p, allBuckets)
}
func (m *mesh) request(parent context.Context, p peer.AddrInfo, group byte) error {
	return m.transfer(parent, p, group, nil)
}
func (m *mesh) transfer(parent context.Context, p peer.AddrInfo, group byte, stale *staleQuery) (result error) {
	start := time.Now()
	m.attempts.Add(1)
	stage := "dial"
	defer func() {
		if result != nil {
			m.failures.Add(1)
			if parent.Err() == nil {
				m.failStage(stage, result)
			}
		}
	}()
	ctx, cancel := context.WithTimeout(network.WithAllowLimitedConn(parent, "catalog"), 9*time.Second)
	defer cancel()
	if err := m.h.Connect(ctx, p); err != nil {
		return err
	}
	stage = "stream"
	protocols := []protocol.ID{deltaID, streamID}
	if group != allBuckets {
		protocols = []protocol.ID{bucketID}
	}
	if stale != nil {
		protocols = []protocol.ID{staleID}
	}
	s, err := m.h.NewStream(ctx, p.ID, protocols...)
	if err != nil {
		return err
	}
	stage = "transfer"
	defer s.Close()
	defer setRequestDeadline(ctx, s)()
	nonce := make([]byte, 32)
	if _, err = rand.Read(nonce); err != nil {
		return err
	}
	if s.Protocol() == bucketID || s.Protocol() == staleID {
		nonce = append(nonce, group)
	}
	if s.Protocol() == deltaID || s.Protocol() == bucketID {
		b := m.inventoryFor(group)
		nonce = append(nonce, b[:]...)
	}
	if err = writeLimited(ctx, s, nonce, m.upload); err != nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(limitedReader{ctx, s, m.download}, maxSnapshot+65))
	if err != nil {
		return err
	}
	stage = "invalid-snapshot"
	if len(raw) < 66 || len(raw) > maxSnapshot+64 {
		return invalid
	}
	pub := s.Conn().RemotePublicKey()
	if pub == nil || pub.Type() != crypto.Ed25519 {
		return invalid
	}
	valid, err := pub.Verify(signedFor(s.Protocol(), nonce, raw[64:]), raw[:64])
	if err != nil || !valid {
		return invalid
	}
	select {
	case m.resolver.validation <- struct{}{}:
		defer func() { <-m.resolver.validation }()
	case <-ctx.Done():
		return ctx.Err()
	}
	entries, ok := decodeEntries(raw[64:])
	if !ok || !m.resolver.clockOK() {
		return invalid
	}
	accepted := 0
	seen := map[string]bool{}
	for _, b := range entries {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var item Proof
		if len(b) > maxProof || json.Unmarshal(b, &item) != nil {
			continue
		}
		if len(item.Name) > 255 {
			continue
		}
		if stale != nil {
			if item.Name == stale.name && item.Type == stale.typ {
				stale.answer = m.resolver.revalidate(item, time.Now(), "stale-peer")
				break
			}
			continue
		}
		k := key(item.Name, item.Type)
		if seen[k] || group != allBuckets && bucket(k) != group {
			continue
		}
		seen[k] = true
		if s.Protocol() != streamID && len(item.Chain) == 0 {
			var a attestation
			if json.Unmarshal(b, &a) == nil {
				m.resolver.trust.observe(p.ID, a)
			}
		} else if m.resolver.accept(item, true, true) {
			accepted++
		}
	}
	m.note(p.ID, true, accepted, time.Since(start))
	return nil
}
func (m *mesh) advertisement() string {
	a := m.addresses()
	sort.Strings(a)
	return network.Reachability(m.reach.Load()).String() + strings.Join(a, ",")
}
func (m *mesh) addresses() []string {
	var result []string
	for _, a := range m.h.Addrs() {
		result = append(result, fmt.Sprintf("%s/p2p/%s", a, m.h.ID()))
	}
	return result
}

func decodeEntries(raw []byte) ([]json.RawMessage, bool) {
	if len(raw) > maxSnapshot {
		return nil, false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	tok, err := d.Token()
	if err != nil || tok != json.Delim('[') {
		return nil, false
	}
	var out []json.RawMessage
	for d.More() {
		if len(out) == 32 {
			return nil, false
		}
		var item json.RawMessage
		if d.Decode(&item) != nil || len(item) > maxProof {
			return nil, false
		}
		out = append(out, item)
	}
	tok, err = d.Token()
	return out, err == nil && tok == json.Delim(']') && len(bytes.TrimSpace(raw[d.InputOffset():])) == 0
}
