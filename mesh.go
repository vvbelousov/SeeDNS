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
	"sync"
	"time"

	"github.com/libp2p/go-libp2p"
	dht "github.com/libp2p/go-libp2p-kad-dht"
	ps "github.com/libp2p/go-libp2p-pubsub"
	"github.com/libp2p/go-libp2p/core/control"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/discovery"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/p2p/discovery/routing"
	"github.com/libp2p/go-libp2p/p2p/host/autorelay"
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
	h        host.Host
	router   *dht.IpfsDHT
	disc     *routing.RoutingDiscovery
	topic    *ps.Topic
	sub      *ps.Subscription
	priv     crypto.PrivKey
	resolver *resolver
	config   Config
	static   []peer.AddrInfo
	trigger  chan struct{}
	serve    chan struct{}
	quota    *rate.Limiter
	wg       sync.WaitGroup
	stop     context.CancelFunc
	lock     sync.Mutex
	known    map[peer.ID]peer.AddrInfo
	lastPull time.Time
	closing  bool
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
	m := &mesh{config: c, resolver: r, stop: cancel, trigger: make(chan struct{}, 1), serve: make(chan struct{}, 4), quota: rate.NewLimiter(2, 8), known: make(map[peer.ID]peer.AddrInfo)}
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
	opts := []libp2p.Option{libp2p.Identity(m.priv), libp2p.ListenAddrStrings(c.Listen...), libp2p.ConnectionGater(g), libp2p.DisableMetrics()}
	if !g.private && !g.lab {
		opts = append(opts, libp2p.EnableHolePunching(), libp2p.EnableAutoRelayWithPeerSource(func(c context.Context, n int) <-chan peer.AddrInfo {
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
	if !g.private && !g.lab {
		if b, cl, e := r.db.Get([]byte("neighbors")); e == nil {
			var prior []peer.AddrInfo
			if json.Unmarshal(b, &prior) == nil {
				for _, p := range prior {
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
				delay := time.Minute
				if _, e := m.disc.Advertise(ctx, room); e == nil {
					delay = 2 * time.Hour
				}
				if c.Relay {
					_, _ = m.disc.Advertise(ctx, room+".relay")
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(delay):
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
			found, e := m.disc.FindPeers(query, ns, discovery.Limit(24))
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
					if len(m.known) < 32 {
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
		case <-time.After(time.Minute):
		}
	}
}
func (m *mesh) handle(s network.Stream) {
	m.lock.Lock()
	if m.closing || !m.quota.Allow() {
		m.lock.Unlock()
		_ = s.Reset()
		return
	}
	m.wg.Add(1)
	m.lock.Unlock()
	defer m.wg.Done()
	select {
	case m.serve <- struct{}{}:
		defer func() { <-m.serve }()
	default:
		_ = s.Reset()
		return
	}
	defer s.Close()
	_ = s.SetDeadline(time.Now().Add(8 * time.Second))
	nonce := make([]byte, 32)
	if _, err := io.ReadFull(s, nonce); err != nil {
		return
	}
	data := make([]json.RawMessage, 0)
	size := 2
	r := m.resolver
	for k := range r.allowed {
		r.mu.RLock()
		until := r.shared[k].until
		r.mu.RUnlock()
		if until <= time.Now().Unix() {
			continue
		}
		if b, cl, e := r.db.Get([]byte(k)); e == nil {
			if size+len(b)+1 <= maxSnapshot {
				data = append(data, append([]byte(nil), b...))
				size += len(b) + 1
			}
			cl.Close()
		}
	}
	packet, e := json.Marshal(data)
	if e != nil {
		return
	}
	sig, e := m.priv.Sign(signed(nonce, packet))
	if e != nil {
		return
	}
	_, _ = s.Write(append(sig, packet...))
}
func signed(nonce, packet []byte) []byte {
	return append(append([]byte(streamID), nonce...), packet...)
}
func (m *mesh) pull(parent context.Context, p peer.AddrInfo) error {
	ctx, cancel := context.WithTimeout(network.WithAllowLimitedConn(parent, "catalog"), 9*time.Second)
	defer cancel()
	if err := m.h.Connect(ctx, p); err != nil {
		return err
	}
	s, err := m.h.NewStream(ctx, p.ID, streamID)
	if err != nil {
		return err
	}
	defer s.Close()
	_ = s.SetDeadline(time.Now().Add(8 * time.Second))
	nonce := make([]byte, 32)
	if _, err = rand.Read(nonce); err != nil {
		return err
	}
	if _, err = s.Write(nonce); err != nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(s, maxSnapshot+65))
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
	valid, err := pub.Verify(signed(nonce, raw[64:]), raw[:64])
	if err != nil || !valid {
		return invalid
	}
	var entries []json.RawMessage
	if json.Unmarshal(raw[64:], &entries) != nil || len(entries) > 32 {
		return invalid
	}
	seen := map[string]bool{}
	for _, b := range entries {
		var item Proof
		if len(b) > maxProof || json.Unmarshal(b, &item) != nil {
			continue
		}
		k := key(item.Name, item.Type)
		if seen[k] {
			continue
		}
		seen[k] = true
		m.resolver.accept(item, true, true)
	}
	m.lock.Lock()
	m.lastPull = time.Now()
	m.lock.Unlock()
	return nil
}
func (m *mesh) syncLoop(ctx context.Context) {
	for {
		m.lock.Lock()
		targets := append([]peer.AddrInfo(nil), m.static...)
		for _, p := range m.known {
			targets = append(targets, p)
		}
		m.lock.Unlock()
		successes := []peer.AddrInfo{}
		for i, p := range targets {
			if ctx.Err() != nil {
				return
			}
			if i >= 8 || len(successes) >= 3 {
				break
			}
			if err := m.pull(ctx, p); err == nil {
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
		case <-time.After(40 * time.Second):
		}
	}
}
func (m *mesh) addresses() []string {
	var result []string
	for _, a := range m.h.Addrs() {
		result = append(result, fmt.Sprintf("%s/p2p/%s", a, m.h.ID()))
	}
	return result
}
