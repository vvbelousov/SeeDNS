package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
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
	"github.com/libp2p/go-libp2p/p2p/host/autorelay"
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
	return manet.IsPublicAddr(a)
}
func (g gate) InterceptAccept(network.ConnMultiaddrs) bool { return true }
func (g gate) InterceptSecured(_ network.Direction, id peer.ID, _ network.ConnMultiaddrs) bool {
	return g.InterceptPeerDial(id)
}
func (g gate) InterceptUpgraded(network.Conn) (bool, control.DisconnectReason) { return true, 0 }

type mesh struct {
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
	g := gate{c.Mode == "private", map[peer.ID]bool{}, c.lab}
	for _, addr := range c.Peers {
		p, e := peer.AddrInfoFromString(addr)
		if e != nil {
			return nil, e
		}
		g.allow[p.ID] = true
		m.static = append(m.static, *p)
	}
	relayCandidates := make(chan peer.AddrInfo, 32)
	opts := []libp2p.Option{libp2p.Identity(m.priv), libp2p.ListenAddrStrings(c.Listen...), libp2p.ConnectionGater(g), libp2p.DisableMetrics(), libp2p.BandwidthReporter(m.bandwidth)}
	if !g.private && !g.lab {
		opts = append(opts, libp2p.EnableHolePunching(holepunch.WithTracer(m)), libp2p.EnableAutoRelayWithPeerSource(func(c context.Context, n int) <-chan peer.AddrInfo {
			out := make(chan peer.AddrInfo, n)
			for i := 0; i < n; i++ {
				select {
				case p := <-relayCandidates:
					out <- p
				default:
					close(out)
					return out
				}
			}
			close(out)
			return out
		}, autorelay.WithMinCandidates(1), autorelay.WithMinInterval(30*time.Second)))
		if c.Relay {
			opts = append(opts, libp2p.EnableRelayService())
		}
	}
	m.h, err = libp2p.New(opts...)
	if err != nil {
		return nil, err
	}
	var dopt []dht.Option
	if g.private || g.lab {
		dopt = []dht.Option{dht.Mode(dht.ModeServer), dht.ProtocolPrefix("/seedns/private"), dht.BootstrapPeers(m.static...)}
	} else {
		dopt = []dht.Option{dht.Mode(dht.ModeClient), dht.BootstrapPeers(dht.GetDefaultBootstrapPeerAddrInfos()...)}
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
	m.h.SetStreamHandler(streamID, m.handle)
	m.h.SetStreamHandler(deltaID, m.handle)
	if r.cfg.Sharing != "off" {
		m.startExchange(ctx)
	}
	m.run(func() { m.monitor(ctx) })
	if !g.lab {
		m.run(func() { r.probe(ctx) })
	}
	if !g.private && !g.lab {
		if b, cl, e := r.db.Get([]byte("neighbors")); e == nil {
			var prior []peer.AddrInfo
			if json.Unmarshal(b, &prior) == nil {
				for _, p := range prior {
					if len(m.known) >= c.Resources.Peers {
						break
					}
					m.known[p.ID] = p
				}
			}
			cl.Close()
		}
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
		m.run(func() { m.discover(ctx, relayCandidates) })
		m.run(func() {
			for ctx.Err() == nil {
				prior := m.advertisement()
				delay := time.Minute
				if _, e := m.disc.Advertise(ctx, room); e == nil {
					delay = 2 * time.Hour
				}
				if c.Relay && network.Reachability(m.reach.Load()) == network.ReachabilityPublic {
					_, _ = m.disc.Advertise(ctx, room+".relay")
				}
				// Re-announce when AutoRelay obtains a reservation, rather than
				// leaving stale provider addresses until the next regular refresh.
				deadline := time.Now().Add(delay)
				for time.Now().Before(deadline) {
					select {
					case <-ctx.Done():
						return
					case <-time.After(30 * time.Second):
					}
					if prior != m.advertisement() {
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
}
func (m *mesh) wake() {
	select {
	case m.trigger <- struct{}{}:
	default:
	}
}
func (m *mesh) discover(ctx context.Context, relays chan peer.AddrInfo) {
	for ctx.Err() == nil {
		for _, ns := range []string{room, room + ".relay"} {
			query, cancel := context.WithTimeout(ctx, 20*time.Second)
			found, e := m.disc.FindPeers(query, ns, discovery.Limit(min(128, m.config.Resources.Peers)))
			if e == nil {
				for p := range found {
					if p.ID == m.h.ID() || len(p.Addrs) == 0 {
						continue
					}
					if ns != room {
						select {
						case relays <- p:
						default:
						}
						continue
					}
					m.lock.Lock()
					if _, exists := m.known[p.ID]; exists || len(m.known) < m.config.Resources.Peers {
						m.known[p.ID] = p
					}
					m.lock.Unlock()
					m.wake()
				}
			}
			cancel()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(45 * time.Second):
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
func (m *mesh) request(parent context.Context, p peer.AddrInfo, group byte) (result error) {
	start := time.Now()
	m.attempts.Add(1)
	defer func() {
		if result != nil {
			m.failures.Add(1)
		}
	}()
	ctx, cancel := context.WithTimeout(network.WithAllowLimitedConn(parent, "catalog"), 9*time.Second)
	defer cancel()
	if err := m.h.Connect(ctx, p); err != nil {
		return err
	}
	protocols := []protocol.ID{deltaID, streamID}
	if group != allBuckets {
		protocols = []protocol.ID{bucketID}
	}
	s, err := m.h.NewStream(ctx, p.ID, protocols...)
	if err != nil {
		return err
	}
	defer s.Close()
	defer setRequestDeadline(ctx, s)()
	nonce := make([]byte, 32)
	if _, err = rand.Read(nonce); err != nil {
		return err
	}
	if s.Protocol() == bucketID {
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
	var entries []json.RawMessage
	if json.Unmarshal(raw[64:], &entries) != nil || len(entries) > 32 {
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
func (m *mesh) syncLoop(ctx context.Context) {
	for {
		m.lock.Lock()
		targets := append([]peer.AddrInfo(nil), m.static...)
		seen := map[peer.ID]bool{}
		for _, p := range targets {
			seen[p.ID] = true
		}
		for _, p := range m.known {
			if !seen[p.ID] {
				targets = append(targets, p)
				seen[p.ID] = true
			}
		}
		for id := range m.records {
			if !seen[id] && len(m.h.Network().ConnsToPeer(id)) > 0 {
				targets = append(targets, peer.AddrInfo{ID: id})
			}
		}
		m.lock.Unlock()
		if len(targets) > 3 {
			offset := int(m.round.Load()) % len(targets)
			targets = append(targets[offset:], targets[:offset]...)
		}
		before := m.resolver.importCount.Load()
		successes := []peer.AddrInfo{}
		for i, p := range targets {
			if ctx.Err() != nil {
				return
			}
			if i >= min(8, m.config.Resources.Peers) || len(successes) >= 3 {
				break
			}
			if err := m.pull(ctx, p); err == nil {
				if len(p.Addrs) == 0 {
					p.Addrs = m.h.Peerstore().Addrs(p.ID)
				}
				successes = append(successes, p)
			} else {
				slog.Debug("catalog unavailable", "peer", p.ID, "err", err)
				m.lock.Lock()
				delete(m.known, p.ID)
				m.lock.Unlock()
			}
		}
		if len(successes) > 0 && m.config.Mode == "public" && !m.config.lab {
			if b, err := json.Marshal(successes); err == nil {
				_ = m.resolver.db.Set([]byte("neighbors"), b, nil)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
		select {
		case <-ctx.Done():
			return
		case <-m.trigger:
		case <-time.After(m.interval(len(successes), m.resolver.importCount.Load() > before)):
		}
	}
}
func (m *mesh) advertisement() string {
	var relays []string
	for _, a := range m.addresses() {
		if strings.Contains(a, "/p2p-circuit") {
			relays = append(relays, a)
		}
	}
	sort.Strings(relays)
	return network.Reachability(m.reach.Load()).String() + strings.Join(relays, ",")
}
func (m *mesh) addresses() []string {
	var result []string
	for _, a := range m.h.Addrs() {
		result = append(result, fmt.Sprintf("%s/p2p/%s", a, m.h.ID()))
	}
	return result
}
