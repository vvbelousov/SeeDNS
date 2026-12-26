package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/miekg/dns"
	"golang.org/x/time/rate"
)

const deltaID protocol.ID = "/seedns/snapshot/2.0.0"
const bloomBytes = 2048

// The filter only describes fresh public catalog versions. No private cache keys.
type bloom [bloomBytes]byte

func (b *bloom) test(k string, until int64, add bool) bool {
	h := sha256.Sum256([]byte(fmt.Sprintf("%s@%d", k, until)))
	present := true
	for i := 0; i < 8; i += 2 {
		bit := int(binary.BigEndian.Uint16(h[i:])) % (8 * len(b))
		mask := byte(1 << (bit % 8))
		if b[bit/8]&mask == 0 {
			present = false
		}
		if add {
			b[bit/8] |= mask
		}
	}
	return present
}
func (m *mesh) inventory() bloom { return m.inventoryFor(allBuckets) }
func (m *mesh) inventoryFor(group byte) bloom {
	var b bloom
	if m.round.Add(1)%12 == 0 {
		return b
	}
	r := m.resolver
	r.mu.RLock()
	defer r.mu.RUnlock()
	for k, v := range r.shared {
		if v.until > time.Now().Unix() && (group == allBuckets || bucket(k) == group) {
			b.test(k, v.until, true)
		}
	}
	return b
}
func (r *resolver) snapshot(filter *bloom) []json.RawMessage { return r.section(filter, allBuckets) }
func (r *resolver) section(filter *bloom, group byte) []json.RawMessage {
	data := make([]json.RawMessage, 0)
	if !r.clockOK() {
		return data
	}
	size := 2
	add := func(raw []byte) bool {
		if len(data) >= 32 || size+len(raw)+1 > maxSnapshot {
			return false
		}
		data = append(data, append([]byte(nil), raw...))
		size += len(raw) + 1
		return true
	}
	r.mu.RLock()
	type versioned struct {
		k     string
		until int64
	}
	candidates := make([]versioned, 0, len(r.shared))
	for k, e := range r.shared {
		if e.until <= time.Now().Unix() || group != allBuckets && bucket(k) != group {
			continue
		}
		if filter == nil {
			_, typ := splitKey(k)
			if typ != dns.TypeA && typ != dns.TypeAAAA {
				continue
			}
		} else if filter.test(k, e.until, false) {
			continue
		}
		candidates = append(candidates, versioned{k, e.until})
	}
	r.mu.RUnlock()
	// Prefer long-lived records, with a rotating sample to prevent starvation.
	// Query popularity is strictly local and must not determine wire ordering.
	if len(candidates) > 8 {
		sort.SliceStable(candidates[4:], func(i, j int) bool {
			a, b := candidates[i+4], candidates[j+4]
			return a.until > b.until
		})
	}
	if filter != nil {
		for i, b := range r.trust.offersFor(group) {
			if i >= 16 {
				break
			}
			add(b)
		}
	}
	for _, v := range candidates {
		if len(data) >= 32 {
			break
		}
		if b, cl, e := r.db.Get(r.storageKey(v.k)); e == nil {
			add(b)
			cl.Close()
		}
	}
	return data
}
func signedFor(id protocol.ID, request, packet []byte) []byte {
	return append(append([]byte(id), request...), packet...)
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
	ctx, cancel := context.WithTimeout(m.ctx, 8*time.Second)
	defer cancel()
	_ = s.SetDeadline(time.Now().Add(8 * time.Second))
	request := make([]byte, 32)
	var filter *bloom
	group := allBuckets
	if s.Protocol() == staleID {
		if !m.config.Emergency.pinned(s.Conn().RemotePeer()) {
			return
		}
		request = make([]byte, 33)
	} else if s.Protocol() == bucketID {
		request = make([]byte, 33+bloomBytes)
		filter = (*bloom)(request[33:])
	} else if s.Protocol() == deltaID {
		request = make([]byte, 32+bloomBytes)
		filter = (*bloom)(request[32:])
	}
	if _, err := io.ReadFull(s, request); err != nil {
		return
	}
	if s.Protocol() == bucketID || s.Protocol() == staleID {
		group = request[32]
		if group >= bucketCount {
			return
		}
	}
	var entries []json.RawMessage
	if s.Protocol() == staleID {
		entries = m.resolver.staleSection(group)
	} else {
		entries = m.resolver.section(filter, group)
	}
	packet, err := json.Marshal(entries)
	if err != nil {
		return
	}
	sig, err := m.priv.Sign(signedFor(s.Protocol(), request, packet))
	if err != nil {
		return
	}
	if err = writeLimited(ctx, s, append(sig, packet...), m.upload); err == nil {
		m.note(s.Conn().RemotePeer(), false, 0, 0)
	}
}
func writeLimited(ctx context.Context, w io.Writer, b []byte, l *rate.Limiter) error {
	for len(b) > 0 {
		n := min(16384, len(b))
		if err := l.WaitN(ctx, n); err != nil {
			return err
		}
		got, e := w.Write(b[:n])
		if e != nil {
			return e
		}
		if got != n {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

type limitedReader struct {
	ctx context.Context
	r   io.Reader
	l   *rate.Limiter
}

func (lr limitedReader) Read(b []byte) (int, error) {
	n, err := lr.r.Read(b[:min(16384, len(b))])
	if e := lr.l.WaitN(lr.ctx, n); e != nil {
		return 0, e
	}
	return n, err
}
