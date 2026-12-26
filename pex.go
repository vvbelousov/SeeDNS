package main

import (
	"context"
	"encoding/json"
	"io"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
)

const pexID protocol.ID = "/seedns/pex/4.0.0"
const pexMax = 32 << 10

// A route owner signs only its filtered external addresses. Never forward a
// third-party introduction until we have exchanged data with the owner.
type introduction struct {
	Peer   peer.AddrInfo
	Issued int64
}

func (m *mesh) selfTicket() []byte {
	a := filterRoutes(m.h.Addrs(), m.config.lab)
	if len(a) == 0 {
		return nil
	}
	body, err := json.Marshal(introduction{peer.AddrInfo{ID: m.h.ID(), Addrs: a}, time.Now().Unix()})
	if err != nil {
		return nil
	}
	sig, err := m.priv.Sign(signedFor(pexID, nil, body))
	if err != nil {
		return nil
	}
	return append(sig, body...)
}
func decodeTicket(b []byte, lab bool) (introduction, bool) {
	var v introduction
	if len(b) <= 64 || len(b) > 3072 || json.Unmarshal(b[64:], &v) != nil || len(v.Peer.Addrs) == 0 || len(v.Peer.Addrs) > 8 {
		return v, false
	}
	if age := time.Now().Unix() - v.Issued; age < -60 || age > 600 {
		return v, false
	}
	for _, a := range v.Peer.Addrs {
		if !validRoute(a, lab) {
			return v, false
		}
	}
	pub, e := v.Peer.ID.ExtractPublicKey()
	if e != nil || pub.Type() != crypto.Ed25519 {
		return v, false
	}
	ok, e := pub.Verify(signedFor(pexID, nil, b[64:]), b[:64])
	return v, e == nil && ok
}
func (m *mesh) takeTicket(b []byte, from peer.ID) {
	if m.config.Mode != "public" {
		return
	}
	v, ok := decodeTicket(b, m.config.lab)
	if !ok || v.Peer.ID == m.h.ID() {
		return
	}
	if from == v.Peer.ID {
		m.learn(v.Peer, "owner")
		m.lock.Lock()
		if s := m.links.routes[from]; s != nil {
			s.Ticket = b
		}
		m.lock.Unlock()
	} else if m.learn(v.Peer, "pex") {
		m.links.pexLearned.Add(1)
		m.wake()
	}
}
func (m *mesh) introductions(remote peer.ID) [][]byte {
	out := [][]byte{m.selfTicket()}
	m.lock.Lock()
	defer m.lock.Unlock()
	for id, s := range m.links.routes {
		if id != remote && len(s.Ticket) > 0 && time.Since(s.Success) < 10*time.Minute {
			if _, ok := decodeTicket(s.Ticket, m.config.lab); !ok {
				s.Ticket = nil
				continue
			}
			out = append(out, s.Ticket)
			if len(out) == 7 {
				break
			}
		}
	}
	return out
}
func (m *mesh) servePeers(s network.Stream) {
	m.lock.Lock()
	v, seen := m.records[s.Conn().RemotePeer()]
	if m.config.Mode != "public" || m.closing || !seen || time.Since(v.Last) > 10*time.Minute || !m.links.pexLimit.Allow() {
		m.lock.Unlock()
		_ = s.Reset()
		return
	}
	m.wg.Add(1)
	m.lock.Unlock()
	defer m.wg.Done()
	defer s.Close()
	ctx, cancel := context.WithTimeout(m.ctx, 3*time.Second)
	defer cancel()
	defer setRequestDeadline(ctx, s)()
	id := s.Conn().RemotePeer()
	raw, err := io.ReadAll(io.LimitReader(limitedReader{ctx, s, m.download}, 3073))
	if err != nil || len(raw) > 3072 {
		return
	}
	m.takeTicket(raw, id)
	b, e := json.Marshal(m.introductions(id))
	if e == nil && len(b) <= pexMax {
		_ = writeLimited(ctx, s, b, m.upload)
	}
}
func (m *mesh) exchangePeers(parent context.Context, id peer.ID) {
	if m.config.Mode != "public" {
		return
	}
	ctx, cancel := context.WithTimeout(network.WithAllowLimitedConn(network.WithNoDial(parent, "pex"), "pex"), 3*time.Second)
	defer cancel()
	s, err := m.h.NewStream(ctx, id, pexID)
	if err != nil {
		return
	}
	defer s.Close()
	defer setRequestDeadline(ctx, s)()
	if writeLimited(ctx, s, m.selfTicket(), m.upload) != nil || s.CloseWrite() != nil {
		return
	}
	b, e := io.ReadAll(io.LimitReader(limitedReader{ctx, s, m.download}, pexMax+1))
	var list [][]byte
	if e != nil || len(b) > pexMax || json.Unmarshal(b, &list) != nil || len(list) > 7 {
		return
	}
	m.links.pexExchanges.Add(1)
	for _, raw := range list {
		m.takeTicket(raw, id)
	}
}
