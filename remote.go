package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/miekg/dns"
	"golang.org/x/time/rate"
)

// A separate, bilateral opt-in protocol. Neither discovery nor snapshot
// membership grants access to a resolver or permission to send exact names.
const resolveID protocol.ID = "/seedns/resolve/1.0.0"
const remoteLimit = 192 << 10

type RemoteConfig struct {
	Providers []string `yaml:"providers"`
	Clients   []string `yaml:"clients"`
	Domains   []string `yaml:"domains"`
	Threshold int      `yaml:"unsigned_threshold"`
	MaxTTL    int      `yaml:"max_ttl"`
}

func (c *Config) remoteDefaults() error {
	rc := &c.Remote
	for _, ids := range [][]string{rc.Providers, rc.Clients} {
		seen := map[peer.ID]bool{}
		for i, s := range ids {
			id, e := peer.Decode(s)
			if e != nil || seen[id] || len(seen) >= 8 {
				return fmt.Errorf("remote_resolution needs up to eight distinct Peer IDs per list")
			}
			seen[id] = true
			ids[i] = id.String()
		}
	}
	if rc.Threshold < 0 || rc.Threshold > len(rc.Providers) || rc.Threshold == 1 && (len(rc.Domains) == 0 || len(rc.Providers) != 1) {
		return fmt.Errorf("unsigned_threshold requires enough pinned providers and explicit domains for single-provider trust")
	}
	if rc.MaxTTL == 0 {
		rc.MaxTTL = 60
	}
	if rc.MaxTTL < 1 || rc.MaxTTL > 300 {
		return fmt.Errorf("remote_resolution.max_ttl must be 1..300")
	}
	if len(rc.Domains) > 1024 {
		return fmt.Errorf("remote_resolution allows at most 1024 exact names")
	}
	for i, v := range rc.Domains {
		n, e := domain(v)
		if e != nil || !c.publicName(n) {
			return fmt.Errorf("remote_resolution requires public non-excluded names")
		}
		rc.Domains[i] = n
	}
	return nil
}
func (c Config) remoteName(n string, t uint16) bool {
	if len(n) > 255 || t != dns.TypeA && t != dns.TypeAAAA || !c.publicName(n) {
		return false
	}
	for _, d := range c.Remote.Domains {
		if n == d {
			return true
		}
	}
	return len(c.Remote.Domains) == 0
}

type remoteState struct {
	clients                                            map[peer.ID]*rate.Limiter
	providers                                          []peer.ID
	outgoing                                           *rate.Limiter
	slots                                              chan struct{}
	asked, served, rejected, verified, trusted, misses atomic.Uint64
}
type remoteReply struct {
	Proofs []Proof      `json:"proofs,omitempty"`
	Vote   *attestation `json:"vote,omitempty"`
}

func (m *mesh) initRemote() {
	r := &m.remote
	r.clients = map[peer.ID]*rate.Limiter{}
	r.outgoing = rate.NewLimiter(6, 12)
	r.slots = make(chan struct{}, 4)
	for _, s := range m.config.Remote.Clients {
		if id, err := peer.Decode(s); err == nil && id != m.h.ID() {
			r.clients[id] = rate.NewLimiter(4, 8)
		}
	}
	for _, s := range m.config.Remote.Providers {
		if id, err := peer.Decode(s); err == nil && id != m.h.ID() {
			r.providers = append(r.providers, id)
		}
	}
	if len(r.clients) > 0 {
		m.h.SetStreamHandler(resolveID, m.serveResolve)
	}
	if len(r.providers) > 0 {
		m.resolver.remoteLookup = m.remoteLookup
	}
}

// Never recurse into peer discovery, local forwarding, promotion, or stale data.
func (r *resolver) localOrigin(ctx context.Context, n string, t uint16) (remoteReply, error) {
	if !r.cfg.remoteName(n, t) || !r.clockOK() || len(r.pool) == 0 {
		return remoteReply{}, invalid
	}
	raw, err := r.query(ctx, n, t, true)
	if err != nil {
		return remoteReply{}, err
	}
	var a dns.Msg
	if a.Unpack(raw) != nil || a.Rcode != dns.RcodeSuccess || len(a.Answer) == 0 || !safeRecords(a.Answer) || !safeRecords(a.Ns) {
		return remoteReply{}, invalid
	}
	if v, ok := unsigned(n, t, &a); ok {
		return remoteReply{Vote: &v}, nil
	}
	var out remoteReply
	entry, err := r.buildAnswer(ctx, n, t, &a, &out.Proofs)
	if err != nil || !entry.shared {
		return remoteReply{}, invalid
	}
	for i, p := range out.Proofs {
		out.Proofs[i], err = cleanProof(p)
		if err != nil {
			return remoteReply{}, err
		}
	}
	return out, nil
}

// Request is nonce[32], qtype[2], length[1], lower-case absolute name.
// The signature binds the response to the complete request and protocol.
func (m *mesh) serveResolve(s network.Stream) {
	lim := m.remote.clients[s.Conn().RemotePeer()]
	m.lock.Lock()
	if m.closing || lim == nil || !lim.Allow() {
		m.lock.Unlock()
		m.remote.rejected.Add(1)
		_ = s.Reset()
		return
	}
	m.wg.Add(1)
	m.lock.Unlock()
	defer m.wg.Done()
	select {
	case m.remote.slots <- struct{}{}:
		defer func() { <-m.remote.slots }()
	default:
		m.remote.rejected.Add(1)
		_ = s.Reset()
		return
	}
	ctx, cancel := context.WithTimeout(m.ctx, 6*time.Second)
	defer cancel()
	defer s.Close()
	defer setRequestDeadline(ctx, s)()
	req := make([]byte, 35+255)
	if _, err := io.ReadFull(s, req[:35]); err != nil {
		return
	}
	req = req[:35+int(req[34])]
	if _, err := io.ReadFull(s, req[35:]); err != nil {
		return
	}
	n, t := string(req[35:]), binary.BigEndian.Uint16(req[32:])
	if !m.resolver.cfg.remoteName(n, t) {
		m.remote.rejected.Add(1)
		return
	}
	// Coalesce only active requests. No name history or shared cache insertion.
	value, e, _ := m.resolver.group.Do("origin/"+key(n, t), func() (any, error) { return m.resolver.localOrigin(ctx, n, t) })
	if e != nil {
		return
	}
	wire, e := json.Marshal(value)
	if e != nil || len(wire) > remoteLimit {
		return
	}
	sig, e := m.priv.Sign(signedFor(resolveID, req, wire))
	if e == nil && writeLimited(ctx, s, append(sig, wire...), m.upload) == nil {
		m.remote.served.Add(1)
	}
}

func (m *mesh) pinnedRoute(id peer.ID) peer.AddrInfo {
	for _, p := range m.static {
		if p.ID == id {
			return p
		}
	}
	m.lock.Lock()
	defer m.lock.Unlock()
	if v, ok := m.known[id]; ok {
		return v
	}
	return peer.AddrInfo{ID: id}
}
func (m *mesh) askRemote(ctx context.Context, id peer.ID, n string, t uint16) (remoteReply, error) {
	ctx = network.WithAllowLimitedConn(ctx, "remote DNS")
	if err := m.h.Connect(ctx, m.pinnedRoute(id)); err != nil {
		return remoteReply{}, err
	}
	s, err := m.h.NewStream(ctx, id, resolveID)
	if err != nil {
		return remoteReply{}, err
	}
	defer s.Close()
	defer setRequestDeadline(ctx, s)()
	pub := s.Conn().RemotePublicKey()
	if s.Conn().RemotePeer() != id || pub == nil || pub.Type() != crypto.Ed25519 {
		return remoteReply{}, invalid
	}
	req := make([]byte, 35+len(n))
	if _, err = rand.Read(req[:32]); err != nil {
		return remoteReply{}, err
	}
	binary.BigEndian.PutUint16(req[32:], t)
	req[34] = byte(len(n))
	copy(req[35:], n)
	if err = writeLimited(ctx, s, req, m.upload); err != nil {
		return remoteReply{}, err
	}
	b, err := io.ReadAll(io.LimitReader(limitedReader{ctx, s, m.download}, remoteLimit+65))
	if err != nil || len(b) < 66 || len(b) > remoteLimit+64 {
		return remoteReply{}, invalid
	}
	valid, e := pub.Verify(signedFor(resolveID, req, b[64:]), b[:64])
	var v remoteReply
	if e != nil || !valid || json.Unmarshal(b[64:], &v) != nil || (v.Vote != nil) == (len(v.Proofs) > 0) {
		return remoteReply{}, invalid
	}
	return v, nil
}

func (r *resolver) remoteProof(n string, t uint16, proofs []Proof, id peer.ID) cacheEntry {
	if len(proofs) == 0 || len(proofs) > 9 || !r.clockOK() {
		return cacheEntry{}
	}
	now := time.Now()
	deadline := now.Unix() + int64(r.cfg.Remote.MaxTTL)
	answer := question(n, t, false)
	answer.Response = true
	seen := map[string]bool{}
	for i, p := range proofs {
		if seen[n] || p.Name != n || !r.cfg.publicName(n) {
			return cacheEntry{}
		}
		seen[n] = true
		last := i == len(proofs)-1
		if last && p.Type != t || !last && p.Type != dns.TypeCNAME {
			return cacheEntry{}
		}
		part, until, e := verify(p, r.roots, now)
		if e != nil {
			return cacheEntry{}
		}
		deadline = min(deadline, until)
		answer.Answer = append(answer.Answer, part.Answer...)
		if !last {
			target, ok := aliasTarget(part)
			if !ok {
				return cacheEntry{}
			}
			n = target
		}
	}
	packet, e := answer.Pack()
	if e != nil || len(packet) > 65535 {
		return cacheEntry{}
	}
	return cacheEntry{packet, deadline, true, "remote-secure", []string{id.String()}}
}

func (m *mesh) remoteLookup(parent context.Context, n string, t uint16) cacheEntry {
	r := m.resolver
	if !r.cfg.remoteName(n, t) || !r.clockOK() || !m.remote.outgoing.Allow() {
		return cacheEntry{}
	}
	ctx, cancel := context.WithTimeout(parent, 6300*time.Millisecond)
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	type result struct {
		id    peer.ID
		reply remoteReply
	}
	results := make(chan result, len(m.remote.providers))
	// Per-request vote set. Never mix with snapshot attestations or prior calls.
	policy := r.cfg.Remote
	votes := newTrust(Config{Trust: Trust{Domains: []string{n}, Publishers: policy.Providers, Threshold: policy.Threshold}})
	for _, id := range m.remote.providers {
		wg.Go(func() {
			m.remote.asked.Add(1)
			v, err := m.askRemote(ctx, id, n, t)
			if err != nil {
				v = remoteReply{}
			}
			results <- result{id, v}
		})
	}
	invalidProof := false
	for range m.remote.providers {
		select {
		case <-ctx.Done():
			m.remote.misses.Add(1)
			return cacheEntry{}
		case x := <-results:
			if v := x.reply.Vote; v != nil {
				if policy.Threshold > 0 && v.Name == n && v.Type == t {
					votes.observe(x.id, *v)
				}
				continue
			}
			if len(x.reply.Proofs) == 0 {
				continue
			}
			select {
			case r.validation <- struct{}{}:
			case <-ctx.Done():
				return cacheEntry{}
			}
			v := r.remoteProof(n, t, x.reply.Proofs, x.id)
			<-r.validation
			if v.until > time.Now().Unix() {
				m.remote.verified.Add(1)
				return v
			}
			invalidProof = true
			r.stats.bogus.Add(1)
			r.invalid.Inc()
		}
	}
	if invalidProof {
		m.remote.misses.Add(1)
		return cacheEntry{}
	}
	if v := votes.lookup(key(n, t)); v.until > time.Now().Unix() {
		v.source = "remote-trusted"
		v.until = min(v.until, time.Now().Unix()+int64(policy.MaxTTL))
		m.remote.trusted.Add(1)
		return v
	}
	m.remote.misses.Add(1)
	return cacheEntry{}
}

func (r *remoteState) status() map[string]any {
	return map[string]any{"providers": len(r.providers), "clients": len(r.clients), "asked": r.asked.Load(), "served": r.served.Load(), "trusted": r.trusted.Load(), "verified": r.verified.Load(), "misses": r.misses.Load(), "rejected": r.rejected.Load()}
}
